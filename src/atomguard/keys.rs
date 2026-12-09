// SPDX-License-Identifier: Apache-2.0

//! Faithful port of `cryp/core/keys.py` — Argon2id derivation of SipHash keys.
//!
//! Parameters preserved exactly from the Python original:
//! - time cost: 3 iterations
//! - memory cost: 65536 KiB (64 MiB)
//! - parallelism: 4
//! - output: 32 bytes (4 keys) or 64 bytes (8 keys, for `SipHash512`)
//!
//! The Python original silently fell back to BLAKE2b when Argon2id was
//! unavailable. In Rust Argon2id is a hard dependency of the SDK, so there is
//! no fallback — failure is reported as an error instead of silently
//! downgrading the construction. This is the one deliberate deviation from
//! the prototype (a fail-open path is not worth porting).

use argon2::{Algorithm, Argon2, Params, Version};

use super::AtomguardError;

const TIME_COST: u32 = 3;
const MEMORY_COST_KIB: u32 = 65536;
const PARALLELISM: u32 = 4;

fn argon2id_raw(secret: &[u8], salt: &[u8], out: &mut [u8]) -> Result<(), AtomguardError> {
    let params = Params::new(
        MEMORY_COST_KIB,
        TIME_COST,
        PARALLELISM,
        Some(out.len()),
    )
    .map_err(|_| AtomguardError::KeyDerivation)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    argon2
        .hash_password_into(secret, salt, out)
        .map_err(|_| AtomguardError::KeyDerivation)
}

fn fresh_salt() -> Result<[u8; 16], AtomguardError> {
    let mut salt = [0u8; 16];
    crate::internal::getrandom::fill(&mut salt).map_err(|_| AtomguardError::Rng)?;
    Ok(salt)
}

fn words_from_bytes(raw: &[u8]) -> Vec<u64> {
    raw.chunks_exact(8)
        .map(|chunk| {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(chunk);
            u64::from_le_bytes(bytes)
        })
        .collect()
}

/// Derive four 64-bit keys using Argon2id (256 bits total).
///
/// If `salt` is `None`, a fresh random 16-byte salt is generated — faithful
/// to the Python default, meaning output is nondeterministic in that case.
///
/// # Errors
/// Returns `AtomguardError` if the OS RNG or Argon2id fails.
pub fn derive_keys(seed: &[u8], salt: Option<&[u8]>) -> Result<[u64; 4], AtomguardError> {
    let owned_salt;
    let salt = match salt {
        Some(s) => s,
        None => {
            owned_salt = fresh_salt()?;
            &owned_salt
        }
    };

    let mut raw = [0u8; 32];
    argon2id_raw(seed, salt, &mut raw)?;
    let words = words_from_bytes(&raw);
    crate::internal::zeroize::secure_zero_memory(&mut raw);

    Ok([words[0], words[1], words[2], words[3]])
}

/// Derive eight 64-bit keys using Argon2id (512 bits total) — the key schedule
/// for the four parallel states of `SipHash512`.
///
/// # Errors
/// Returns `AtomguardError` if the OS RNG or Argon2id fails.
pub fn derive_keys8(seed: &[u8], salt: Option<&[u8]>) -> Result<[u64; 8], AtomguardError> {
    let owned_salt;
    let salt = match salt {
        Some(s) => s,
        None => {
            owned_salt = fresh_salt()?;
            &owned_salt
        }
    };

    let mut raw = [0u8; 64];
    argon2id_raw(seed, salt, &mut raw)?;
    let words = words_from_bytes(&raw);
    crate::internal::zeroize::secure_zero_memory(&mut raw);

    let mut keys = [0u64; 8];
    keys.copy_from_slice(&words[..8]);
    Ok(keys)
}
