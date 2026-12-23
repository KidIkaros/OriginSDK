// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Streaming AEAD over `Read`/`Write` with a self-describing wire format.
//!
//! **This module replaces a pre-v0.17 design that was broken by construction**
//! (one nonce reused across all chunks, no framing, reliance on `read()`
//! returning exactly-sized buffers). The current design:
//!
//! - **No caller-supplied nonce.** `encrypt_stream` generates a random
//!   16-byte base nonce internally and prepends it to the stream, so nonce
//!   reuse across streams is impossible by construction.
//! - **Per-chunk nonces.** Chunk `i` encrypts under `base ‖ i` (24 bytes,
//!   big-endian u64 counter) — nonce reuse within a stream is impossible and
//!   chunk reordering or splicing fails authentication, because a displaced
//!   chunk decrypts under the wrong nonce.
//! - **Length-prefixed framing.** Each frame is `[u32 BE ciphertext_len]
//!   [ciphertext]`. Parsing uses `read_exact` — partial reads cannot split
//!   frames silently.
//! - **Explicit termination.** The encryptor appends a final frame whose
//!   plaintext is empty. The decryptor requires it: a stream that ends
//!   without the terminator was truncated, and any byte after it is an
//!   error. Truncation and trailing-garbage attacks are detected.
//!
//! Wire format:
//! ```text
//! [16-byte base nonce]
//! [u32 ct_len][ct]  — chunk 0
//! [u32 ct_len][ct]  — chunk 1
//! ...
//! [u32 ct_len][ct]  — terminator: empty-plaintext chunk
//! ```

use super::XChaCha20Poly1305;
use crate::error::{CryptoError, Result};
use std::io::{Read, Write};

const BASE_NONCE_LEN: usize = 16;
const TAG_LEN: usize = 16;

fn chunk_nonce(base: &[u8; BASE_NONCE_LEN], counter: u64) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    nonce[..BASE_NONCE_LEN].copy_from_slice(base);
    nonce[BASE_NONCE_LEN..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

fn write_frame<W: Write>(writer: &mut W, ct: &[u8]) -> Result<()> {
    let len = u32::try_from(ct.len())
        .map_err(|_| CryptoError::InvalidParameter("chunk ciphertext length overflow".into()))?;
    writer
        .write_all(&len.to_be_bytes())
        .map_err(CryptoError::Io)?;
    writer.write_all(ct).map_err(CryptoError::Io)?;
    Ok(())
}

/// Encrypt every byte from `reader` as a framed stream into `writer`.
///
/// Returns the total plaintext byte count. `chunk_size` bounds per-frame
/// memory; it is a performance parameter, not a security parameter — the
/// format is self-describing, so decryption does not need it to match.
pub fn encrypt_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    key: &[u8; 32],
    chunk_size: usize,
) -> Result<u64> {
    if chunk_size == 0 {
        return Err(CryptoError::InvalidParameter(
            "chunk_size must be nonzero".into(),
        ));
    }
    let mut base = [0u8; BASE_NONCE_LEN];
    crate::internal::getrandom::fill(&mut base)
        .map_err(|error| CryptoError::Io(std::io::Error::other(error)))?;
    writer.write_all(&base).map_err(CryptoError::Io)?;

    let mut buffer = vec![0u8; chunk_size];
    let mut total_bytes = 0u64;
    let mut counter = 0u64;

    loop {
        // Fill the buffer as fully as the reader allows; only EOF (0 bytes
        // with nothing read) or a full buffer ends the chunk assembly.
        let mut filled = 0usize;
        while filled < chunk_size {
            let n = reader
                .read(&mut buffer[filled..])
                .map_err(CryptoError::Io)?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }
        let ct = XChaCha20Poly1305::encrypt(key, &chunk_nonce(&base, counter), &buffer[..filled])?;
        write_frame(&mut writer, &ct)?;
        total_bytes += filled as u64;
        counter += 1;
    }

    // Terminator: empty plaintext under its own unique nonce.
    let ct = XChaCha20Poly1305::encrypt(key, &chunk_nonce(&base, counter), &[])?;
    write_frame(&mut writer, &ct)?;
    Ok(total_bytes)
}

/// Decrypt a framed stream produced by [`encrypt_stream`].
///
/// Returns the total plaintext byte count. Fails on any tampering, chunk
/// reordering, truncation (missing terminator), trailing garbage, or frame
/// corruption — no plaintext for a corrupted region is ever emitted because
/// authentication precedes the write of each chunk.
pub fn decrypt_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    key: &[u8; 32],
    chunk_size: usize,
) -> Result<u64> {
    if chunk_size == 0 {
        return Err(CryptoError::InvalidParameter(
            "chunk_size must be nonzero".into(),
        ));
    }
    let mut base = [0u8; BASE_NONCE_LEN];
    reader
        .read_exact(&mut base)
        .map_err(|_| CryptoError::Decryption("stream truncated before nonce header".into()))?;

    let max_ct_len = chunk_size + TAG_LEN;
    let mut total_bytes = 0u64;
    let mut counter = 0u64;

    loop {
        let mut len_bytes = [0u8; 4];
        if reader.read_exact(&mut len_bytes).is_err() {
            return Err(CryptoError::Decryption(
                "stream truncated: missing termination frame".into(),
            ));
        }
        let ct_len = u32::from_be_bytes(len_bytes) as usize;
        if ct_len < TAG_LEN || ct_len > max_ct_len {
            return Err(CryptoError::Decryption(format!(
                "invalid frame length {ct_len} (bounds {TAG_LEN}..={max_ct_len})"
            )));
        }
        let mut ct = vec![0u8; ct_len];
        reader
            .read_exact(&mut ct)
            .map_err(|_| CryptoError::Decryption("stream truncated inside frame".into()))?;
        let pt = XChaCha20Poly1305::decrypt(key, &chunk_nonce(&base, counter), &ct)?;
        if pt.is_empty() {
            // Terminator authenticated. Nothing may follow it.
            let mut probe = [0u8; 1];
            if reader.read(&mut probe).map_err(CryptoError::Io)? != 0 {
                return Err(CryptoError::Decryption(
                    "trailing data after termination frame".into(),
                ));
            }
            return Ok(total_bytes);
        }
        writer.write_all(&pt).map_err(CryptoError::Io)?;
        total_bytes += pt.len() as u64;
        counter += 1;
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;
    use std::io::Cursor;

    const KEY: [u8; 32] = [7u8; 32];

    fn roundtrip(data: &[u8], chunk_size: usize) -> (Vec<u8>, Vec<u8>) {
        let mut encrypted = Vec::new();
        encrypt_stream(Cursor::new(data), &mut encrypted, &KEY, chunk_size).expect("encrypt");
        let mut decrypted = Vec::new();
        decrypt_stream(Cursor::new(&encrypted), &mut decrypted, &KEY, chunk_size).expect("decrypt");
        (encrypted, decrypted)
    }

    #[test]
    fn roundtrip_various_sizes_and_chunks() {
        for (data_len, chunk) in [
            (0usize, 64usize),
            (1, 64),
            (64, 64),
            (65, 64),
            (1000, 64),
            (1000, 1000),
            (4097, 128),
        ] {
            let data: Vec<u8> = (0..data_len).map(|i| (i % 251) as u8).collect();
            let (_, decrypted) = roundtrip(&data, chunk);
            assert_eq!(
                decrypted, data,
                "roundtrip failed for len={data_len} chunk={chunk}"
            );
        }
    }

    #[test]
    fn wrong_key_rejected() {
        let data = b"payload payload payload";
        let mut encrypted = Vec::new();
        encrypt_stream(Cursor::new(data), &mut encrypted, &KEY, 16).expect("encrypt");
        let wrong = [8u8; 32];
        let mut out = Vec::new();
        assert!(decrypt_stream(Cursor::new(&encrypted), &mut out, &wrong, 16).is_err());
    }

    #[test]
    fn tampered_ciphertext_rejected() {
        let data = b"some data that spans chunks easily";
        let mut encrypted = Vec::new();
        encrypt_stream(Cursor::new(data), &mut encrypted, &KEY, 8).expect("encrypt");
        // flip a bit in the middle of the stream
        let mid = encrypted.len() / 2;
        encrypted[mid] ^= 0x01;
        let mut out = Vec::new();
        assert!(decrypt_stream(Cursor::new(&encrypted), &mut out, &KEY, 8).is_err());
    }

    #[test]
    fn truncation_detected() {
        let data = b"truncate me anywhere";
        let mut encrypted = Vec::new();
        encrypt_stream(Cursor::new(data), &mut encrypted, &KEY, 8).expect("encrypt");
        for cut in [5, 17, 20, encrypted.len() - 1, encrypted.len() - 20] {
            if cut >= encrypted.len() {
                continue;
            }
            let mut out = Vec::new();
            assert!(
                decrypt_stream(Cursor::new(&encrypted[..cut]), &mut out, &KEY, 8).is_err(),
                "truncation at {cut} must fail"
            );
        }
    }

    #[test]
    fn trailing_garbage_rejected() {
        let data = b"clean stream";
        let mut encrypted = Vec::new();
        encrypt_stream(Cursor::new(data), &mut encrypted, &KEY, 16).expect("encrypt");
        encrypted.push(0xAA);
        let mut out = Vec::new();
        assert!(decrypt_stream(Cursor::new(&encrypted), &mut out, &KEY, 16).is_err());
    }

    #[test]
    fn chunk_reordering_detected() {
        // two equal-sized chunks so frames can be swapped bytewise
        let data: Vec<u8> = (0..32u8).collect();
        let mut encrypted = Vec::new();
        encrypt_stream(Cursor::new(&data), &mut encrypted, &KEY, 16).expect("encrypt");
        // layout: base(16) [len(4)+ct(32)] [len(4)+ct(32)] [len(4)+ct(16)]
        let frame_len = 4 + 32;
        let f0 = 16;
        let f1 = 16 + frame_len;
        let mut swapped = encrypted.clone();
        for i in 0..frame_len {
            swapped[f0 + i] = encrypted[f1 + i];
            swapped[f1 + i] = encrypted[f0 + i];
        }
        let mut out = Vec::new();
        assert!(
            decrypt_stream(Cursor::new(&swapped), &mut out, &KEY, 16).is_err(),
            "reordered frames must fail authentication"
        );
    }

    #[test]
    fn nonce_header_randomized_across_streams() {
        let data = b"same plaintext twice";
        let (e1, _) = roundtrip(data, 16);
        let (e2, _) = roundtrip(data, 16);
        assert_ne!(e1, e2, "each stream must randomize its base nonce");
        assert_ne!(&e1[..16], &e2[..16]);
    }

    #[test]
    fn zero_chunk_size_rejected() {
        let mut out = Vec::new();
        assert!(encrypt_stream(Cursor::new(b"x"), &mut out, &KEY, 0).is_err());
        assert!(decrypt_stream(Cursor::new(&out), &mut Vec::new(), &KEY, 0).is_err());
    }

    #[test]
    fn short_reads_do_not_split_frames() {
        // a reader that yields one byte at a time must still roundtrip
        struct DripFeed<'a> {
            data: &'a [u8],
            pos: usize,
        }
        impl Read for DripFeed<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.pos >= self.data.len() || buf.is_empty() {
                    return Ok(0);
                }
                buf[0] = self.data[self.pos];
                self.pos += 1;
                Ok(1)
            }
        }
        let data: Vec<u8> = (0..100u8).collect();
        let mut encrypted = Vec::new();
        encrypt_stream(
            DripFeed {
                data: &data,
                pos: 0,
            },
            &mut encrypted,
            &KEY,
            32,
        )
        .expect("encrypt");
        let mut decrypted = Vec::new();
        decrypt_stream(
            DripFeed {
                data: &encrypted,
                pos: 0,
            },
            &mut decrypted,
            &KEY,
            32,
        )
        .expect("decrypt");
        assert_eq!(decrypted, data, "partial reads must not corrupt the stream");
    }
}
