// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Hybrid (classical + post-quantum) key encapsulation.
//!
//! A *hybrid* KEM runs several component KEMs in parallel between the same two
//! parties and combines their shared secrets into one key. It is secure if
//! **any** component is secure, so it survives the break of a single primitive
//! — the same "both must hold" philosophy as [`crate::signing::hybrid`], applied
//! to key establishment.
//!
//! # Construction
//!
//! For a recipient public key `pk = (pk_1, …, pk_n)`, the sender produces one
//! ciphertext/shared-secret pair per leg and combines:
//!
//! ```text
//! (ct_i, ss_i) ← KEM_i.Encap(pk_i)            for i = 1 … n
//! K            ← Combine(context, (ct_1 … ct_n), (ss_1 … ss_n))
//! ```
//!
//! [`combine_shared_secrets`] is the v1 combiner (`HKDF-SHA3-256`), and
//! [`combine_shared_secrets_v2`] + [`derive_confirmation_tag`] are the
//! hardened v2 combiner (`HKDF-SHA3-512` binding `suite_id`, `output.len()`,
//! `transcript_context`, `SHA3-256(pk_i)`, `ct_i`, and optional `psk`):
//!
//! - **IKM**  = `ss_1 ‖ ss_2 ‖ … ‖ ss_n`
//! - **salt** = `len(context) ‖ context ‖ len(ct_1) ‖ ct_1 ‖ …` — binds the
//!   caller's context (e.g. a handshake transcript hash) and every ciphertext
//! - **info** = a fixed domain label
//!
//! Ever input is length-prefixed, so `("ab","c")` and `("a","bc")` cannot
//! collide, and no leg is silently dropped or reordered.
//!
//! ## Combiner lemma (informal)
//!
//! If at least one component KEM is IND-CCA, then no efficient adversary can
//! distinguish `K` from uniform **unless** it also breaks HKDF-SHA3-256 as a
//! PRF with adversarially-influenced IKM (the dual-PRF property). The
//! ciphertext binding prevents mix-and-match across sessions. The remaining
//! assumption is standard for hybrid KEMs; this module does not prove it.
//!
//! # Suites
//!
//! | id | suite | feature |
//! |----|-------|---------|
//! | `0x0001` | X25519 + sntrup761 | always |
//! | `0x0002` | X25519 + ML-KEM-768 | `ml-kem` |
//! | `0x0003` | X25519 + sntrup761 + ML-KEM-768 | `ml-kem` |
//! | `0x0004` | X25519 + sntrup761 + HQC-128 | `hqc` |
//! | `0x0006` | X25519 + sntrup761 + HQC-128, dual-KDF combiner (**preferred**) | `hqc` |
//! | `0x0007` | decaf448 + sntrup761 + HQC-128, dual-KDF combiner (opt-in ~224-bit classical) | `hqc` |
//!
//! Suite `0x0006` shares the exact wire formats of `0x0004`; only the final
//! combiner differs. **Adopted 2026-12-04 as the preferred posture**: the
//! dual-KDF funnel removes the single hash construction every KEM family's
//! security otherwise converges on, completing the multi-family doctrine
//! through the combiner. Wire semantics are committed — frozen vectors pin
//! the byte-exact behavior — and downstream consumers may rely on them.
//! Suite `0x0004` remains published and supported as the SHA-3-only posture.
//! Id `0x0005` is retired: it belonged to the BLAKE3-only variant, evaluated
//! in the combiner experiment and rejected pre-publication (strictly
//! dominated — it relocates the single hash funnel rather than removing it).
//!
//! The suite id is a *label*; it is fed into the combiner's `context` so two
//! suites can never derive the same key from the same secrets.
//!
//! # Experimental
//!
//! This is a novel composition (see [`crate::kem`] docs). The X25519 and NTRU
//! Prime components come from the SDK's own implementations; ML-KEM is the
//! pinned RustCrypto crate. None of the *compositions* have been independently
//! reviewed.

#[cfg(feature = "hqc")]
use crate::decaf448::{
    Decaf448KeyPair, Decaf448PublicKey, UNIFORM_BYTES_SIZE as DECAF448_UNIFORM_SIZE,
};
use crate::error::{CryptoError, Result};
use crate::internal::zeroize::Zeroize;
use crate::x25519::{X25519KeyPair, X25519PublicKey};
use rand::{CryptoRng, RngCore};

// ──────────────────────────────────────────────────────────────────────
// Suite identifiers
// ──────────────────────────────────────────────────────────────────────

/// Suite id: `X25519 + sntrup761`.
pub const SUITE_X25519_SNTRUP761: u16 = 0x0001;
/// Suite id: `X25519 + ML-KEM-768`.
#[cfg(feature = "ml-kem")]
pub const SUITE_X25519_MLKEM768: u16 = 0x0002;
/// Suite id: `X25519 + sntrup761 + ML-KEM-768`.
#[cfg(feature = "ml-kem")]
pub const SUITE_X25519_SNTRUP761_MLKEM768: u16 = 0x0003;
/// Suite id: `X25519 + sntrup761 + HQC-128` (non-cyclotomic, non-lattice PQ diversity).
#[cfg(feature = "hqc")]
pub const SUITE_X25519_SNTRUP761_HQC128: u16 = 0x0004;
/// Suite id: `X25519 + sntrup761 + HQC-128` with the dual-KDF combiner
/// (preferred posture — see [`combine_shared_secrets_v2_dual`]).
///
/// Note: id `0x0005` is retired — it was assigned to the BLAKE3-only combiner
/// variant evaluated in the combiner experiment and rejected pre-publication
/// (strictly dominated: relocates the single hash point instead of removing
/// it, and trades scrutiny depth without buying diversity). The id will not
/// be reused.
#[cfg(feature = "hqc")]
pub const SUITE_X25519_SNTRUP761_HQC128_DUAL: u16 = 0x0006;
/// Suite id: `decaf448 + sntrup761 + HQC-128` with the dual-KDF combiner
/// (opt-in 448-bit classical security margin).
#[cfg(feature = "hqc")]
pub const SUITE_DECAF448_SNTRUP761_HQC128_DUAL: u16 = 0x0007;

/// Fixed domain label for the combiner HKDF `info` (v1).
const COMBINER_INFO: &[u8] = b"origin-crypto-sdk:kem:hybrid:v1";
/// Fixed domain label for the transcript- and public-key-bound combiner (v2).
const COMBINER_V2_INFO: &[u8] = b"origin-crypto-sdk:kem:hybrid:v2";
/// Domain label for the SHA-3 channel of the dual-KDF combiner.
const COMBINER_V2_DUAL_SHA3_INFO: &[u8] = b"origin-crypto-sdk:kem:hybrid:v2-dual:sha3";
/// Domain label for the BLAKE3 channel of the dual-KDF combiner.
const COMBINER_V2_DUAL_BLAKE3_INFO: &[u8] = b"origin-crypto-sdk:kem:hybrid:v2-dual:blake3";
/// Fixed domain label for explicit key-confirmation MAC tags.
const CONFIRM_V2_INFO: &[u8] = b"origin-crypto-sdk:kem:confirm:v2";
/// Domain label for seed-derived sub-key material.
const DERIVE_INFO: &[u8] = b"origin-crypto-sdk:kem:hybrid:derive:v1";

/// Maximum HKDF-SHA3-256 output (255 × 32 bytes).
const MAX_OUTPUT: usize = 255 * 32;
/// Maximum HKDF-SHA3-512 output (255 × 64 bytes).
const MAX_OUTPUT_V2: usize = 255 * 64;
/// Maximum HKDF-BLAKE3 output (255 × 32 bytes) — the binding constraint for
/// the BLAKE3 and dual-KDF combiner variants.
const MAX_OUTPUT_V2_BLAKE3: usize = 255 * 32;

// ──────────────────────────────────────────────────────────────────────
// The combiner
// ──────────────────────────────────────────────────────────────────────

/// Combine component KEM shared secrets into a single key.
///
/// See the [module docs](self) for the exact input layout and the security
/// argument. `context` binds caller-supplied data (e.g. a transcript hash) into
/// the derivation; pass an empty slice when there is none.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidParameter`] if there are no component secrets,
/// if `output` is empty, or if `output` exceeds 8160 bytes
/// (255 × SHA3-256 output).
///
/// # Example
///
/// ```
/// use origin_crypto_sdk::kem::hybrid::combine_shared_secrets;
///
/// let mut key = [0u8; 32];
/// combine_shared_secrets(
///     b"transcript-hash",
///     &[&[0x11u8; 32]],
///     &[&[0x22u8; 32]],
///     &mut key,
/// )
/// .unwrap();
/// assert_ne!(key, [0u8; 32]);
/// ```
pub fn combine_shared_secrets(
    context: &[u8],
    ciphertexts: &[&[u8]],
    shared_secrets: &[&[u8]],
    output: &mut [u8],
) -> Result<()> {
    if shared_secrets.is_empty() {
        return Err(CryptoError::InvalidParameter(
            "hybrid KEM combiner: no component shared secrets".to_string(),
        ));
    }
    if output.is_empty() || output.len() > MAX_OUTPUT {
        return Err(CryptoError::InvalidParameter(format!(
            "hybrid KEM combiner: invalid output length {} (must be 1..={MAX_OUTPUT})",
            output.len()
        )));
    }

    // salt = len(context) ‖ context ‖ (len(ct) ‖ ct)* — binds transcript + cts.
    let mut salt = Vec::with_capacity(context.len() + 64 * (ciphertexts.len() + 1));
    salt.extend_from_slice(&(context.len() as u32).to_be_bytes());
    salt.extend_from_slice(context);
    for ct in ciphertexts {
        salt.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        salt.extend_from_slice(ct);
    }

    // IKM = ss_1 ‖ ss_2 ‖ … — the component secrets.
    let mut ikm = Vec::with_capacity(64 * shared_secrets.len());
    for ss in shared_secrets {
        ikm.extend_from_slice(ss);
    }

    let result = crate::kdf::hkdf::hkdf_sha3_256(&ikm, Some(&salt), COMBINER_INFO, output);

    ikm.zeroize();
    salt.zeroize();

    result
}

/// Transcript- and public-key-bound hybrid KEM combiner (v2).
///
/// Hardens [`combine_shared_secrets`] per `arXiv:2609.21273` and `arXiv:2605`
/// guidance:
/// - Binds `suite_id` and `output.len()` (output-length domain separation).
/// - Binds full `transcript_context` (e.g., advertised/selected suite negotiation).
/// - Binds `SHA3-256(pk_i)` for every recipient public key (key-substitution protection)
///   alongside every ciphertext `ct_i`.
/// - Optionally mixes a symmetric pre-shared key `psk` in the IKM.
/// - Derives via `HKDF-SHA3-512` (512-bit PRK security margin).
pub fn combine_shared_secrets_v2(
    suite_id: u16,
    transcript_context: &[u8],
    public_keys: &[&[u8]],
    ciphertexts: &[&[u8]],
    shared_secrets: &[&[u8]],
    psk: Option<&[u8]>,
    output: &mut [u8],
) -> Result<()> {
    if output.is_empty() || output.len() > MAX_OUTPUT_V2 {
        return Err(CryptoError::InvalidParameter(format!(
            "hybrid KEM combiner v2: invalid output length {} (must be 1..={MAX_OUTPUT_V2})",
            output.len()
        )));
    }
    let (mut salt, mut ikm) = build_v2_inputs(
        suite_id,
        transcript_context,
        public_keys,
        ciphertexts,
        shared_secrets,
        psk,
        output.len(),
        PkHash::Sha3,
    )?;
    let result = crate::kdf::hkdf::hkdf_sha3_512(&ikm, Some(&salt), COMBINER_V2_INFO, output);
    ikm.zeroize();
    salt.zeroize();
    result
}

/// Dual-KDF combiner (Suite `0x0006`, preferred posture).
///
/// The v2 combiner is the single funnel where every component KEM family's
/// security converges on one hash construction. This variant removes that
/// single point: two fully independent derivation channels —
///
/// - `K1 = HKDF-SHA3-512(IKM, salt_with_SHA3-256(pk))`
/// - `K2 = HKDF-BLAKE3(IKM, salt_with_BLAKE3(pk))`
///
/// each with its own domain label and its own public-key binding hash, are
/// XOR-combined: `K = K1 ⊕ K2`. An attacker must then break *both* hash
/// constructions as PRFs to distinguish the session key — the funnel itself
/// becomes hybrid, consistent with the multi-family doctrine of the suites it
/// serves. Cost: one extra HKDF expansion per encapsulation/decapsulation.
///
/// Maximum output is 8160 bytes (the BLAKE3 channel is the binding
/// constraint).
pub fn combine_shared_secrets_v2_dual(
    suite_id: u16,
    transcript_context: &[u8],
    public_keys: &[&[u8]],
    ciphertexts: &[&[u8]],
    shared_secrets: &[&[u8]],
    psk: Option<&[u8]>,
    output: &mut [u8],
) -> Result<()> {
    if output.is_empty() || output.len() > MAX_OUTPUT_V2_BLAKE3 {
        return Err(CryptoError::InvalidParameter(format!(
            "hybrid KEM combiner v2-dual: invalid output length {} (must be 1..={MAX_OUTPUT_V2_BLAKE3})",
            output.len()
        )));
    }
    validate_secrets(shared_secrets)?;

    let mut salt_sha3 = build_v2_salt(
        suite_id,
        transcript_context,
        public_keys,
        ciphertexts,
        output.len(),
        PkHash::Sha3,
    )?;
    let mut salt_blake3 = build_v2_salt(
        suite_id,
        transcript_context,
        public_keys,
        ciphertexts,
        output.len(),
        PkHash::Blake3,
    )?;
    let mut ikm = build_v2_ikm(shared_secrets, psk)?;

    let mut k1 = vec![0u8; output.len()];
    let r1 = crate::kdf::hkdf::hkdf_sha3_512(
        &ikm,
        Some(&salt_sha3),
        COMBINER_V2_DUAL_SHA3_INFO,
        &mut k1,
    );
    let mut k2 = vec![0u8; output.len()];
    let r2 = crate::kdf::hkdf::hkdf_blake3(
        &ikm,
        Some(&salt_blake3),
        COMBINER_V2_DUAL_BLAKE3_INFO,
        &mut k2,
    );

    salt_sha3.zeroize();
    salt_blake3.zeroize();
    ikm.zeroize();

    let result = r1.and(r2);
    if result.is_ok() {
        for i in 0..output.len() {
            output[i] = k1[i] ^ k2[i];
        }
    }
    k1.zeroize();
    k2.zeroize();
    result
}

/// Public-key hash primitive selection for the v2-family combiner salts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PkHash {
    Sha3,
    Blake3,
}

fn validate_secrets(shared_secrets: &[&[u8]]) -> Result<()> {
    if shared_secrets.is_empty() {
        return Err(CryptoError::InvalidParameter(
            "hybrid KEM combiner v2: no component shared secrets".to_string(),
        ));
    }
    Ok(())
}

fn push_len_prefixed(buf: &mut Vec<u8>, len: usize) -> Result<()> {
    let len_u32 = u32::try_from(len)
        .map_err(|_| CryptoError::InvalidParameter("combiner input exceeds u32".to_string()))?;
    buf.extend_from_slice(&len_u32.to_be_bytes());
    Ok(())
}

/// Salt construction for the v2-family combiners: binds suite id, output
/// length, transcript context, hashed recipient public keys, and ciphertexts.
/// The only parameterized difference is the hash applied to each public key.
fn build_v2_salt(
    suite_id: u16,
    transcript_context: &[u8],
    public_keys: &[&[u8]],
    ciphertexts: &[&[u8]],
    output_len: usize,
    pk_hash_kind: PkHash,
) -> Result<Vec<u8>> {
    let mut salt = Vec::with_capacity(
        16 + transcript_context.len() + 32 * public_keys.len() + 64 * ciphertexts.len(),
    );
    salt.extend_from_slice(&suite_id.to_be_bytes());
    push_len_prefixed(&mut salt, output_len)?;
    push_len_prefixed(&mut salt, transcript_context.len())?;
    salt.extend_from_slice(transcript_context);

    push_len_prefixed(&mut salt, public_keys.len())?;
    for pk in public_keys {
        let pk_hash: [u8; 32] = match pk_hash_kind {
            PkHash::Sha3 => crate::internal::sha3::Sha3_256::digest(pk),
            PkHash::Blake3 => *blake3::hash(pk).as_bytes(),
        };
        salt.extend_from_slice(&pk_hash);
    }

    push_len_prefixed(&mut salt, ciphertexts.len())?;
    for ct in ciphertexts {
        push_len_prefixed(&mut salt, ct.len())?;
        salt.extend_from_slice(ct);
    }
    Ok(salt)
}

/// IKM construction for the v2-family combiners: length-prefixed component
/// shared secrets with an explicit PSK-presence discriminant.
fn build_v2_ikm(shared_secrets: &[&[u8]], psk: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut ikm = Vec::with_capacity(64 * shared_secrets.len() + psk.map_or(1, |p| 5 + p.len()));
    push_len_prefixed(&mut ikm, shared_secrets.len())?;
    for ss in shared_secrets {
        push_len_prefixed(&mut ikm, ss.len())?;
        ikm.extend_from_slice(ss);
    }
    match psk {
        Some(p) => {
            ikm.push(0x01);
            push_len_prefixed(&mut ikm, p.len())?;
            ikm.extend_from_slice(p);
        }
        None => ikm.push(0x00),
    }
    Ok(ikm)
}

/// Shared input construction for the v2-family combiners.
///
/// Produces `(salt, ikm)` with the exact layout documented on
/// [`combine_shared_secrets_v2`]; the only parameterized difference is the
/// hash applied to each recipient public key in the salt.
fn build_v2_inputs(
    suite_id: u16,
    transcript_context: &[u8],
    public_keys: &[&[u8]],
    ciphertexts: &[&[u8]],
    shared_secrets: &[&[u8]],
    psk: Option<&[u8]>,
    output_len: usize,
    pk_hash_kind: PkHash,
) -> Result<(Vec<u8>, Vec<u8>)> {
    validate_secrets(shared_secrets)?;
    let salt = build_v2_salt(
        suite_id,
        transcript_context,
        public_keys,
        ciphertexts,
        output_len,
        pk_hash_kind,
    )?;
    let ikm = build_v2_ikm(shared_secrets, psk)?;
    Ok((salt, ikm))
}

/// Derive a 32-byte key-confirmation MAC tag binding `session_key` and
/// `transcript_context` via `HMAC-SHA3-256`.
pub fn derive_confirmation_tag(session_key: &[u8], transcript_context: &[u8]) -> [u8; 32] {
    let ctx_len = u32::try_from(transcript_context.len()).unwrap_or(u32::MAX);
    crate::internal::hmac::hmac_sha3_256_multi(
        session_key,
        &[CONFIRM_V2_INFO, &ctx_len.to_be_bytes(), transcript_context],
    )
}

// ──────────────────────────────────────────────────────────────────────
// Shared leg helpers
// ──────────────────────────────────────────────────────────────────────

/// X25519 encapsulation leg: samples an ephemeral scalar, returns
/// `(ephemeral_public, shared_secret)`.
fn x25519_encaps<R: RngCore + CryptoRng>(
    pk: &[u8; 32],
    rng: &mut R,
) -> Result<([u8; 32], [u8; 32])> {
    let mut scalar = [0u8; 32];
    rng.fill_bytes(&mut scalar);
    let eph = X25519KeyPair::from_secret_key(&scalar)?;
    scalar.zeroize();

    let peer = X25519PublicKey::from_bytes(*pk);
    let ss = eph.diffie_hellman(&peer)?;

    let mut out_pk = [0u8; 32];
    out_pk.copy_from_slice(eph.public_key().as_bytes());
    let mut out_ss = [0u8; 32];
    out_ss.copy_from_slice(ss.as_bytes());
    Ok((out_pk, out_ss))
}

/// X25519 decapsulation leg: `X25519(sk, ct_ephemeral_public)`.
fn x25519_decaps(sk: &[u8; 32], ct_pk: &[u8; 32]) -> Result<[u8; 32]> {
    let sk = X25519KeyPair::from_secret_key(sk)?;
    let peer = X25519PublicKey::from_bytes(*ct_pk);
    let ss = sk.diffie_hellman(&peer)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(ss.as_bytes());
    Ok(out)
}

/// Derive `N` bytes of sub-key material from a master seed and a `label`.
fn derive_n(master: &[u8], label: &[u8], out: &mut [u8]) -> Result<()> {
    let info = [DERIVE_INFO, label].concat();
    crate::kdf::hkdf::hkdf_sha3_256(master, None, &info, out)
}

/// Suite-id bytes as combiner context.
fn suite_context(suite: u16) -> [u8; 2] {
    suite.to_be_bytes()
}

// ──────────────────────────────────────────────────────────────────────
// Suite 0x0001 — X25519 + sntrup761
// ──────────────────────────────────────────────────────────────────────

mod ntru {
    pub use crate::pqc::ntru_prime::{Ciphertext, NtruPrime, PrivateKey, PublicKey};
}

/// Public key for the `X25519 + sntrup761` suite.
///
/// Wire form: `x25519 (32 B) ‖ ntru (1158 B)` = **1190 bytes**.
#[derive(Clone, PartialEq, Eq)]
pub struct X25519NtruPublicKey {
    /// X25519 public key (32 bytes).
    pub x25519: [u8; 32],
    /// sntrup761 public key (1158 bytes, NIST wire format).
    pub ntru: ntru::PublicKey,
}

impl std::fmt::Debug for X25519NtruPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X25519NtruPublicKey")
            .field("x25519", &"32-byte key")
            .field("ntru", &"1158-byte key")
            .finish()
    }
}

/// Secret key for the `X25519 + sntrup761` suite. Zeroizes on drop.
#[derive(Clone)]
pub struct X25519NtruSecretKey {
    x25519: [u8; 32],
    ntru: ntru::PrivateKey,
}

impl Drop for X25519NtruSecretKey {
    fn drop(&mut self) {
        self.x25519.zeroize();
        self.ntru.as_mut_slice().zeroize();
    }
}

impl std::fmt::Debug for X25519NtruSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X25519NtruSecretKey")
            .finish_non_exhaustive()
    }
}

/// Ciphertext for the `X25519 + sntrup761` suite.
///
/// Wire form: `x25519 (32 B) ‖ ntru (1039 B)` = **1071 bytes**.
#[derive(Clone, PartialEq, Eq)]
pub struct X25519NtruCiphertext {
    /// Ephemeral X25519 public key (32 bytes).
    pub x25519: [u8; 32],
    /// sntrup761 ciphertext (1039 bytes, NIST wire format).
    pub ntru: ntru::Ciphertext,
}

impl std::fmt::Debug for X25519NtruCiphertext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X25519NtruCiphertext")
            .field("x25519", &"32-byte ct")
            .field("ntru", &"1039-byte ct")
            .finish()
    }
}

/// `X25519 + sntrup761` hybrid KEM (suite `0x0001`).
#[derive(Debug)]
pub struct X25519NtruKem;

impl X25519NtruKem {
    /// Generate a key pair from OS entropy.
    pub fn generate_keypair() -> Result<(X25519NtruPublicKey, X25519NtruSecretKey)> {
        let mut seed = [0u8; 32];
        crate::fill_random(&mut seed)?;
        let kp = Self::generate_keypair_from_seed(&seed)?;
        seed.zeroize();
        Ok(kp)
    }

    /// Deterministically derive a key pair from a 32-byte seed.
    pub fn generate_keypair_from_seed(
        seed: &[u8; 32],
    ) -> Result<(X25519NtruPublicKey, X25519NtruSecretKey)> {
        let mut x_scalar = [0u8; 32];
        derive_n(seed, b"x25519", &mut x_scalar)?;
        // Validate/clamp by constructing a pair; keep the derived scalar as the
        // storage form — `from_secret_key` clamps on use, so it agrees.
        let x_public = X25519KeyPair::from_secret_key(&x_scalar)?
            .public_key()
            .as_bytes()
            .to_owned();

        let mut ntru_seed = [0u8; 32];
        derive_n(seed, b"ntru-prime", &mut ntru_seed)?;
        let (ntru_pk, ntru_sk) = ntru::NtruPrime::generate_keypair_from_seed(&ntru_seed);
        ntru_seed.zeroize();

        let public = X25519NtruPublicKey {
            x25519: x_public,
            ntru: ntru_pk,
        };
        Ok((
            public,
            X25519NtruSecretKey {
                x25519: x_scalar,
                ntru: ntru_sk,
            },
        ))
    }

    /// Encapsulate to a peer public key. Returns `(ciphertext, 32-byte key)`.
    pub fn encapsulate<R: RngCore + CryptoRng>(
        pk: &X25519NtruPublicKey,
        rng: &mut R,
    ) -> Result<(X25519NtruCiphertext, [u8; 32])> {
        let (x_ct, ss_x) = x25519_encaps(&pk.x25519, rng)?;
        let (ntru_ct, ss_n) = ntru::NtruPrime::encapsulate(&pk.ntru, rng);

        let ct = X25519NtruCiphertext {
            x25519: x_ct,
            ntru: ntru_ct,
        };
        let mut key = [0u8; 32];
        combine_shared_secrets(
            &suite_context(SUITE_X25519_SNTRUP761),
            &[&ct.x25519, &ct.ntru],
            &[&ss_x, &ss_n],
            &mut key,
        )?;
        Ok((ct, key))
    }

    /// Decapsulate a ciphertext to the 32-byte key.
    pub fn decapsulate(sk: &X25519NtruSecretKey, ct: &X25519NtruCiphertext) -> Result<[u8; 32]> {
        let ss_x = x25519_decaps(&sk.x25519, &ct.x25519)?;
        let ss_n = ntru::NtruPrime::decapsulate(&ct.ntru, &sk.ntru)?;
        let mut key = [0u8; 32];
        combine_shared_secrets(
            &suite_context(SUITE_X25519_SNTRUP761),
            &[&ct.x25519, &ct.ntru],
            &[&ss_x, &ss_n],
            &mut key,
        )?;
        Ok(key)
    }
}

// ──────────────────────────────────────────────────────────────────────
// Suite 0x0002/0x0003 — X25519 + ML-KEM-768 (+ sntrup761)
// ──────────────────────────────────────────────────────────────────────

#[cfg(feature = "ml-kem")]
mod mlkem {
    pub use crate::pqc::ml_kem::{
        Ciphertext, CiphertextBytes, DecapsulationKey, EncapsulationKey, EncapsulationKeyBytes,
        MlKem768Kem, Seed, SEED_SIZE,
    };
}

/// Public key for the hybrid ML-KEM suites.
///
/// Wire form (suite `0x0003`):
/// `x25519 (32 B) ‖ ntru (1158 B) ‖ ml-kem (1184 B)` = **2374 bytes**.
#[cfg(feature = "ml-kem")]
#[derive(Clone, PartialEq, Eq)]
pub struct X25519NtruMlKemPublicKey {
    /// X25519 public key (32 bytes).
    pub x25519: [u8; 32],
    /// sntrup761 public key (1158 bytes).
    pub ntru: ntru::PublicKey,
    /// ML-KEM-768 encapsulation key (1184 bytes).
    pub ml_kem: mlkem::EncapsulationKeyBytes,
}

#[cfg(feature = "ml-kem")]
impl std::fmt::Debug for X25519NtruMlKemPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X25519NtruMlKemPublicKey")
            .field("x25519", &"32-byte key")
            .field("ntru", &"1158-byte key")
            .field("ml_kem", &"1184-byte key")
            .finish()
    }
}

/// Secret key for the hybrid ML-KEM suites. Zeroizes on drop.
///
/// ML-KEM is stored as its 64-byte FIPS 203 seed (`d ‖ z`), the storage form.
#[cfg(feature = "ml-kem")]
#[derive(Clone)]
pub struct X25519NtruMlKemSecretKey {
    x25519: [u8; 32],
    ntru: ntru::PrivateKey,
    ml_kem: mlkem::Seed,
}

#[cfg(feature = "ml-kem")]
impl Drop for X25519NtruMlKemSecretKey {
    fn drop(&mut self) {
        self.x25519.zeroize();
        self.ntru.as_mut_slice().zeroize();
        self.ml_kem.as_mut_slice().zeroize();
    }
}

#[cfg(feature = "ml-kem")]
impl std::fmt::Debug for X25519NtruMlKemSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X25519NtruMlKemSecretKey")
            .finish_non_exhaustive()
    }
}

/// Ciphertext for the hybrid ML-KEM suites.
///
/// Wire form (suite `0x0003`):
/// `x25519 (32 B) ‖ ntru (1039 B) ‖ ml-kem (1088 B)` = **2159 bytes**.
#[cfg(feature = "ml-kem")]
#[derive(Clone, PartialEq, Eq)]
pub struct X25519NtruMlKemCiphertext {
    /// Ephemeral X25519 public key (32 bytes).
    pub x25519: [u8; 32],
    /// sntrup761 ciphertext (1039 bytes).
    pub ntru: ntru::Ciphertext,
    /// ML-KEM-768 ciphertext (1088 bytes).
    pub ml_kem: mlkem::CiphertextBytes,
}

#[cfg(feature = "ml-kem")]
impl std::fmt::Debug for X25519NtruMlKemCiphertext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X25519NtruMlKemCiphertext")
            .field("x25519", &"32-byte ct")
            .field("ntru", &"1039-byte ct")
            .field("ml_kem", &"1088-byte ct")
            .finish()
    }
}

/// `X25519 + sntrup761 + ML-KEM-768` hybrid KEM (suite `0x0003`).
///
/// The triple composition is deliberate: the two post-quantum legs are
/// *independently implemented* (SDK NTRU Prime vs pinned RustCrypto ML-KEM), so
/// an implementation fault in either is covered by the other. It does **not**
/// protect against a break of the lattice family itself — both PQ legs are
/// lattice-lineage. See [`crate::kem`].
#[cfg(feature = "ml-kem")]
#[derive(Debug)]
pub struct X25519NtruMlKemKem;

#[cfg(feature = "ml-kem")]
impl X25519NtruMlKemKem {
    /// Generate a key pair from OS entropy.
    pub fn generate_keypair() -> Result<(X25519NtruMlKemPublicKey, X25519NtruMlKemSecretKey)> {
        let mut seed = [0u8; 32];
        crate::fill_random(&mut seed)?;
        let kp = Self::generate_keypair_from_seed(&seed)?;
        seed.zeroize();
        Ok(kp)
    }

    /// Deterministically derive a key pair from a 32-byte seed.
    pub fn generate_keypair_from_seed(
        seed: &[u8; 32],
    ) -> Result<(X25519NtruMlKemPublicKey, X25519NtruMlKemSecretKey)> {
        let mut x_scalar = [0u8; 32];
        derive_n(seed, b"x25519", &mut x_scalar)?;
        // Validate/clamp by constructing a pair; keep the derived scalar as the
        // storage form — `from_secret_key` clamps on use, so it agrees.
        let x_public = X25519KeyPair::from_secret_key(&x_scalar)?
            .public_key()
            .as_bytes()
            .to_owned();

        let mut ntru_seed = [0u8; 32];
        derive_n(seed, b"ntru-prime", &mut ntru_seed)?;
        let (ntru_pk, ntru_sk) = ntru::NtruPrime::generate_keypair_from_seed(&ntru_seed);
        ntru_seed.zeroize();

        let mut ml_seed = [0u8; mlkem::SEED_SIZE];
        derive_n(seed, b"ml-kem-768", &mut ml_seed)?;
        let (ml_dk, ml_ek) = mlkem::MlKem768Kem::generate_keypair_from_seed(&ml_seed);
        ml_seed.zeroize();

        let public = X25519NtruMlKemPublicKey {
            x25519: x_public,
            ntru: ntru_pk,
            ml_kem: ml_ek.as_bytes(),
        };
        let secret = X25519NtruMlKemSecretKey {
            x25519: x_scalar,
            ntru: ntru_sk,
            ml_kem: ml_dk.to_seed(),
        };
        Ok((public, secret))
    }

    /// Encapsulate to a peer public key. Returns `(ciphertext, 32-byte key)`.
    pub fn encapsulate<R: RngCore + CryptoRng>(
        pk: &X25519NtruMlKemPublicKey,
        rng: &mut R,
    ) -> Result<(X25519NtruMlKemCiphertext, [u8; 32])> {
        let (x_ct, ss_x) = x25519_encaps(&pk.x25519, rng)?;
        let (ntru_ct, ss_n) = ntru::NtruPrime::encapsulate(&pk.ntru, rng);

        let ek = mlkem::EncapsulationKey::from_bytes(&pk.ml_kem)?;
        let (ml_ct, ss_m) = mlkem::MlKem768Kem::encapsulate(&ek);

        let ct = X25519NtruMlKemCiphertext {
            x25519: x_ct,
            ntru: ntru_ct,
            ml_kem: ml_ct.as_bytes(),
        };
        let mut key = [0u8; 32];
        combine_shared_secrets(
            &suite_context(SUITE_X25519_SNTRUP761_MLKEM768),
            &[&ct.x25519, &ct.ntru, &ct.ml_kem],
            &[&ss_x, &ss_n, &ss_m],
            &mut key,
        )?;
        Ok((ct, key))
    }

    /// Decapsulate a ciphertext to the 32-byte key.
    pub fn decapsulate(
        sk: &X25519NtruMlKemSecretKey,
        ct: &X25519NtruMlKemCiphertext,
    ) -> Result<[u8; 32]> {
        let ss_x = x25519_decaps(&sk.x25519, &ct.x25519)?;
        let ss_n = ntru::NtruPrime::decapsulate(&ct.ntru, &sk.ntru)?;

        let dk = mlkem::DecapsulationKey::from_seed(&sk.ml_kem);
        let ml_ct = mlkem::Ciphertext::from_bytes(&ct.ml_kem)?;
        let ss_m = mlkem::MlKem768Kem::decapsulate(&dk, &ml_ct);

        let mut key = [0u8; 32];
        combine_shared_secrets(
            &suite_context(SUITE_X25519_SNTRUP761_MLKEM768),
            &[&ct.x25519, &ct.ntru, &ct.ml_kem],
            &[&ss_x, &ss_n, &ss_m],
            &mut key,
        )?;
        Ok(key)
    }
}

// ──────────────────────────────────────────────────────────────────────
// Suite 0x0004 — X25519 + sntrup761 + HQC-128 (post-lattice PQ diversity)
// ──────────────────────────────────────────────────────────────────────

#[cfg(feature = "hqc")]
mod hqc {
    pub use crate::pqc::hqc::{
        CiphertextBytes, EncapsulationKeyBytes, Hqc128Ciphertext, Hqc128DecapsulationKey,
        Hqc128EncapsulationKey, Hqc128Kem, Seed, SEED_SIZE,
    };
}

/// Public key for the `X25519 + sntrup761 + HQC-128` suite (`0x0004`).
///
/// Wire form: `x25519 (32 B) ‖ ntru (1158 B) ‖ hqc128 (2241 B)` = **3431 bytes**.
#[cfg(feature = "hqc")]
#[derive(Clone, PartialEq, Eq)]
pub struct X25519NtruHqcPublicKey {
    /// X25519 public key (32 bytes).
    pub x25519: [u8; 32],
    /// sntrup761 public key (1158 bytes, NIST wire format).
    pub ntru: ntru::PublicKey,
    /// HQC-128 encapsulation key (2241 bytes).
    pub hqc: hqc::EncapsulationKeyBytes,
}

#[cfg(feature = "hqc")]
impl std::fmt::Debug for X25519NtruHqcPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X25519NtruHqcPublicKey")
            .field("x25519", &"32-byte key")
            .field("ntru", &"1158-byte key")
            .field("hqc", &"2241-byte key")
            .finish()
    }
}

/// Secret key for the `X25519 + sntrup761 + HQC-128` suite (`0x0004`). Zeroizes on drop.
#[cfg(feature = "hqc")]
#[derive(Clone)]
pub struct X25519NtruHqcSecretKey {
    x25519: [u8; 32],
    ntru: ntru::PrivateKey,
    hqc: hqc::Seed,
}

#[cfg(feature = "hqc")]
impl Drop for X25519NtruHqcSecretKey {
    fn drop(&mut self) {
        self.x25519.zeroize();
        self.ntru.as_mut_slice().zeroize();
        self.hqc.zeroize();
    }
}

#[cfg(feature = "hqc")]
impl std::fmt::Debug for X25519NtruHqcSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X25519NtruHqcSecretKey")
            .finish_non_exhaustive()
    }
}

/// Ciphertext for the `X25519 + sntrup761 + HQC-128` suite (`0x0004`).
///
/// Wire form: `x25519 (32 B) ‖ ntru (1039 B) ‖ hqc128 (4433 B)` = **5504 bytes**.
#[cfg(feature = "hqc")]
#[derive(Clone, PartialEq, Eq)]
pub struct X25519NtruHqcCiphertext {
    /// Ephemeral X25519 public key (32 bytes).
    pub x25519: [u8; 32],
    /// sntrup761 ciphertext (1039 bytes).
    pub ntru: ntru::Ciphertext,
    /// HQC-128 ciphertext (4433 bytes).
    pub hqc: hqc::CiphertextBytes,
}

#[cfg(feature = "hqc")]
impl std::fmt::Debug for X25519NtruHqcCiphertext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X25519NtruHqcCiphertext")
            .field("x25519", &"32-byte ct")
            .field("ntru", &"1039-byte ct")
            .field("hqc", &"4433-byte ct")
            .finish()
    }
}

/// `X25519 + sntrup761 + HQC-128` hybrid KEM (suite `0x0004`).
///
/// Combines three genuinely independent mathematical foundations:
/// classical ECC (`X25519`), non-cyclotomic lattice (`sntrup761`), and
/// quasi-cyclic code-based syndrome decoding (`HQC-128`), plus optional
/// symmetric pre-shared key (`psk`) mixing via [`combine_shared_secrets_v2`].
#[cfg(feature = "hqc")]
#[derive(Debug)]
pub struct X25519NtruHqcKem;

#[cfg(feature = "hqc")]
impl X25519NtruHqcKem {
    /// Generate a key pair from OS entropy.
    pub fn generate_keypair() -> Result<(X25519NtruHqcPublicKey, X25519NtruHqcSecretKey)> {
        let mut seed = [0u8; 32];
        crate::fill_random(&mut seed)?;
        let kp = Self::generate_keypair_from_seed(&seed)?;
        seed.zeroize();
        Ok(kp)
    }

    /// Deterministically derive a key pair from a 32-byte seed.
    pub fn generate_keypair_from_seed(
        seed: &[u8; 32],
    ) -> Result<(X25519NtruHqcPublicKey, X25519NtruHqcSecretKey)> {
        let mut x_scalar = [0u8; 32];
        derive_n(seed, b"x25519", &mut x_scalar)?;
        let x_public = X25519KeyPair::from_secret_key(&x_scalar)?
            .public_key()
            .as_bytes()
            .to_owned();

        let mut ntru_seed = [0u8; 32];
        derive_n(seed, b"ntru-prime", &mut ntru_seed)?;
        let (ntru_pk, ntru_sk) = ntru::NtruPrime::generate_keypair_from_seed(&ntru_seed);
        ntru_seed.zeroize();

        let mut hqc_seed = [0u8; hqc::SEED_SIZE];
        derive_n(seed, b"hqc-128", &mut hqc_seed)?;
        let (hqc_dk, hqc_ek) = hqc::Hqc128Kem::generate_keypair_from_seed(&hqc_seed);
        hqc_seed.zeroize();

        let public = X25519NtruHqcPublicKey {
            x25519: x_public,
            ntru: ntru_pk,
            hqc: hqc_ek.as_bytes(),
        };
        let secret = X25519NtruHqcSecretKey {
            x25519: x_scalar,
            ntru: ntru_sk,
            hqc: hqc_dk.to_seed(),
        };
        Ok((public, secret))
    }

    /// Encapsulate to a peer public key with empty transcript context and no PSK.
    pub fn encapsulate<R: RngCore + CryptoRng>(
        pk: &X25519NtruHqcPublicKey,
        rng: &mut R,
    ) -> Result<(X25519NtruHqcCiphertext, [u8; 32])> {
        Self::encapsulate_with_psk(pk, b"", None, rng)
    }

    /// Encapsulate to a peer public key, binding `transcript_context`, all
    /// recipient public keys, all ciphertexts, and optional `psk` into a 32-byte key.
    pub fn encapsulate_with_psk<R: RngCore + CryptoRng>(
        pk: &X25519NtruHqcPublicKey,
        transcript_context: &[u8],
        psk: Option<&[u8]>,
        rng: &mut R,
    ) -> Result<(X25519NtruHqcCiphertext, [u8; 32])> {
        hqc_suite_encapsulate_with_psk(
            SUITE_X25519_SNTRUP761_HQC128,
            HqcCombiner::Sha3V2,
            pk,
            transcript_context,
            psk,
            rng,
        )
    }

    /// Decapsulate a ciphertext with empty transcript context and no PSK.
    pub fn decapsulate(
        sk: &X25519NtruHqcSecretKey,
        ct: &X25519NtruHqcCiphertext,
    ) -> Result<[u8; 32]> {
        Self::decapsulate_with_psk(sk, ct, b"", None)
    }

    /// Decapsulate a ciphertext binding `transcript_context`, recipient public
    /// keys (reconstructed from `sk`), ciphertexts, and optional `psk`.
    pub fn decapsulate_with_psk(
        sk: &X25519NtruHqcSecretKey,
        ct: &X25519NtruHqcCiphertext,
        transcript_context: &[u8],
        psk: Option<&[u8]>,
    ) -> Result<[u8; 32]> {
        hqc_suite_decapsulate_with_psk(
            SUITE_X25519_SNTRUP761_HQC128,
            HqcCombiner::Sha3V2,
            sk,
            ct,
            transcript_context,
            psk,
        )
    }
}

// ──────────────────────────────────────────────────────────────────────
// Dual-KDF combiner suite (0x0006) — the preferred posture
//
// Same KEM legs and identical wire formats as Suite 0x0004 — only the final
// combiner differs. Adopted 2026-12-04 (operator decision): the funnel is
// hybrid, consistent with the multi-family doctrine of the suites it serves.
// (Id 0x0005 — the BLAKE3-only variant — is retired: evaluated in the
// combiner experiment and rejected pre-publication as strictly dominated.)
// ──────────────────────────────────────────────────────────────────────

/// Combiner selection for the HQC-suite family.
#[cfg(feature = "hqc")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum HqcCombiner {
    Sha3V2,
    Dual,
}

#[cfg(feature = "hqc")]
impl HqcCombiner {
    fn combine(
        self,
        suite_id: u16,
        transcript_context: &[u8],
        public_keys: &[&[u8]],
        ciphertexts: &[&[u8]],
        shared_secrets: &[&[u8]],
        psk: Option<&[u8]>,
        output: &mut [u8],
    ) -> Result<()> {
        match self {
            HqcCombiner::Sha3V2 => combine_shared_secrets_v2(
                suite_id,
                transcript_context,
                public_keys,
                ciphertexts,
                shared_secrets,
                psk,
                output,
            ),
            HqcCombiner::Dual => combine_shared_secrets_v2_dual(
                suite_id,
                transcript_context,
                public_keys,
                ciphertexts,
                shared_secrets,
                psk,
                output,
            ),
        }
    }
}

/// Shared encapsulation logic for the HQC-suite family. Identical legs and
/// wire format across suites; only `combiner` and the bound `suite_id` differ.
#[cfg(feature = "hqc")]
fn hqc_suite_encapsulate_with_psk<R: RngCore + CryptoRng>(
    suite_id: u16,
    combiner: HqcCombiner,
    pk: &X25519NtruHqcPublicKey,
    transcript_context: &[u8],
    psk: Option<&[u8]>,
    rng: &mut R,
) -> Result<(X25519NtruHqcCiphertext, [u8; 32])> {
    let (x_ct, mut ss_x) = x25519_encaps(&pk.x25519, rng)?;
    let (ntru_ct, mut ss_n) = ntru::NtruPrime::encapsulate(&pk.ntru, rng);

    let hqc_ek = hqc::Hqc128EncapsulationKey::from_bytes(&pk.hqc)?;
    let (hqc_ct, mut ss_h) = hqc::Hqc128Kem::encapsulate(&hqc_ek, rng)?;

    let ct = X25519NtruHqcCiphertext {
        x25519: x_ct,
        ntru: ntru_ct,
        hqc: hqc_ct.as_bytes(),
    };
    let mut key = [0u8; 32];
    let res = combiner.combine(
        suite_id,
        transcript_context,
        &[&pk.x25519, &pk.ntru, &pk.hqc],
        &[&ct.x25519, &ct.ntru, &ct.hqc],
        &[&ss_x, &ss_n, &ss_h],
        psk,
        &mut key,
    );
    ss_x.zeroize();
    ss_n.zeroize();
    ss_h.zeroize();
    res?;
    Ok((ct, key))
}

/// Shared decapsulation logic for the HQC-suite family.
#[cfg(feature = "hqc")]
fn hqc_suite_decapsulate_with_psk(
    suite_id: u16,
    combiner: HqcCombiner,
    sk: &X25519NtruHqcSecretKey,
    ct: &X25519NtruHqcCiphertext,
    transcript_context: &[u8],
    psk: Option<&[u8]>,
) -> Result<[u8; 32]> {
    let x_pk = X25519KeyPair::from_secret_key(&sk.x25519)?
        .public_key()
        .as_bytes()
        .to_owned();
    let ntru_pk = ntru::NtruPrime::public_key(&sk.ntru);
    let hqc_dk = hqc::Hqc128DecapsulationKey::from_seed(&sk.hqc);
    let hqc_pk = hqc_dk.encapsulation_key().as_bytes();

    let mut ss_x = x25519_decaps(&sk.x25519, &ct.x25519)?;
    let mut ss_n = ntru::NtruPrime::decapsulate(&ct.ntru, &sk.ntru)?;
    let hqc_ct = hqc::Hqc128Ciphertext::from_bytes(&ct.hqc)?;
    let mut ss_h = hqc::Hqc128Kem::decapsulate(&hqc_dk, &hqc_ct);

    let mut key = [0u8; 32];
    let res = combiner.combine(
        suite_id,
        transcript_context,
        &[&x_pk, &ntru_pk, &hqc_pk],
        &[&ct.x25519, &ct.ntru, &ct.hqc],
        &[&ss_x, &ss_n, &ss_h],
        psk,
        &mut key,
    );
    ss_x.zeroize();
    ss_n.zeroize();
    ss_h.zeroize();
    res?;
    Ok(key)
}

macro_rules! hqc_variant_kem {
    ($name:ident, $suite:expr, $combiner:expr, $doc:expr) => {
        #[doc = $doc]
        #[cfg(feature = "hqc")]
        #[derive(Debug)]
        pub struct $name;

        #[cfg(feature = "hqc")]
        impl $name {
            /// Generate a key pair from OS entropy.
            pub fn generate_keypair() -> Result<(X25519NtruHqcPublicKey, X25519NtruHqcSecretKey)> {
                X25519NtruHqcKem::generate_keypair()
            }

            /// Deterministically derive a key pair from a 32-byte seed.
            pub fn generate_keypair_from_seed(
                seed: &[u8; 32],
            ) -> Result<(X25519NtruHqcPublicKey, X25519NtruHqcSecretKey)> {
                X25519NtruHqcKem::generate_keypair_from_seed(seed)
            }

            /// Encapsulate with empty transcript context and no PSK.
            pub fn encapsulate<R: RngCore + CryptoRng>(
                pk: &X25519NtruHqcPublicKey,
                rng: &mut R,
            ) -> Result<(X25519NtruHqcCiphertext, [u8; 32])> {
                Self::encapsulate_with_psk(pk, b"", None, rng)
            }

            /// Encapsulate binding `transcript_context` and optional `psk`.
            pub fn encapsulate_with_psk<R: RngCore + CryptoRng>(
                pk: &X25519NtruHqcPublicKey,
                transcript_context: &[u8],
                psk: Option<&[u8]>,
                rng: &mut R,
            ) -> Result<(X25519NtruHqcCiphertext, [u8; 32])> {
                hqc_suite_encapsulate_with_psk($suite, $combiner, pk, transcript_context, psk, rng)
            }

            /// Decapsulate with empty transcript context and no PSK.
            pub fn decapsulate(
                sk: &X25519NtruHqcSecretKey,
                ct: &X25519NtruHqcCiphertext,
            ) -> Result<[u8; 32]> {
                Self::decapsulate_with_psk(sk, ct, b"", None)
            }

            /// Decapsulate binding `transcript_context` and optional `psk`.
            pub fn decapsulate_with_psk(
                sk: &X25519NtruHqcSecretKey,
                ct: &X25519NtruHqcCiphertext,
                transcript_context: &[u8],
                psk: Option<&[u8]>,
            ) -> Result<[u8; 32]> {
                hqc_suite_decapsulate_with_psk($suite, $combiner, sk, ct, transcript_context, psk)
            }
        }
    };
}

hqc_variant_kem!(
    X25519NtruHqcDualKem,
    SUITE_X25519_SNTRUP761_HQC128_DUAL,
    HqcCombiner::Dual,
    "`X25519 + sntrup761 + HQC-128` hybrid KEM with the dual-KDF combiner (suite `0x0006`, preferred)."
);

// ──────────────────────────────────────────────────────────────────────
// Suite 0x0007 — decaf448 + sntrup761 + HQC-128 (dual-KDF combiner)
// ──────────────────────────────────────────────────────────────────────

/// Public key for the `decaf448 + sntrup761 + HQC-128` suite (`0x0007`).
///
/// Wire form: `decaf448 (56 B) ‖ ntru (1158 B) ‖ hqc128 (2241 B)` = **3455 bytes**.
#[cfg(feature = "hqc")]
#[derive(Clone, PartialEq, Eq)]
pub struct Decaf448NtruHqcPublicKey {
    /// Canonical compressed decaf448 public key (56 bytes).
    pub decaf448: [u8; 56],
    /// sntrup761 public key (1158 bytes, NIST wire format).
    pub ntru: ntru::PublicKey,
    /// HQC-128 encapsulation key (2241 bytes).
    pub hqc: hqc::EncapsulationKeyBytes,
}

#[cfg(feature = "hqc")]
impl std::fmt::Debug for Decaf448NtruHqcPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decaf448NtruHqcPublicKey")
            .field("decaf448", &"56-byte key")
            .field("ntru", &"1158-byte key")
            .field("hqc", &"2241-byte key")
            .finish()
    }
}

/// Secret key for the `decaf448 + sntrup761 + HQC-128` suite (`0x0007`). Zeroizes on drop.
#[cfg(feature = "hqc")]
#[derive(Clone)]
pub struct Decaf448NtruHqcSecretKey {
    decaf448: [u8; 56],
    ntru: ntru::PrivateKey,
    hqc: hqc::Seed,
}

#[cfg(feature = "hqc")]
impl Drop for Decaf448NtruHqcSecretKey {
    fn drop(&mut self) {
        self.decaf448.zeroize();
        self.ntru.as_mut_slice().zeroize();
        self.hqc.zeroize();
    }
}

#[cfg(feature = "hqc")]
impl std::fmt::Debug for Decaf448NtruHqcSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decaf448NtruHqcSecretKey")
            .finish_non_exhaustive()
    }
}

/// Ciphertext for the `decaf448 + sntrup761 + HQC-128` suite (`0x0007`).
///
/// Wire form: `decaf448 (56 B) ‖ ntru (1039 B) ‖ hqc128 (4433 B)` = **5528 bytes**.
#[cfg(feature = "hqc")]
#[derive(Clone, PartialEq, Eq)]
pub struct Decaf448NtruHqcCiphertext {
    /// Ephemeral canonical compressed decaf448 public key (56 bytes).
    pub decaf448: [u8; 56],
    /// sntrup761 ciphertext (1039 bytes).
    pub ntru: ntru::Ciphertext,
    /// HQC-128 ciphertext (4433 bytes).
    pub hqc: hqc::CiphertextBytes,
}

#[cfg(feature = "hqc")]
impl std::fmt::Debug for Decaf448NtruHqcCiphertext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decaf448NtruHqcCiphertext")
            .field("decaf448", &"56-byte ct")
            .field("ntru", &"1039-byte ct")
            .field("hqc", &"4433-byte ct")
            .finish()
    }
}

#[cfg(feature = "hqc")]
fn decaf448_encaps<R: RngCore + CryptoRng>(
    peer_bytes: &[u8; 56],
    rng: &mut R,
) -> Result<([u8; 56], [u8; 56])> {
    let peer = Decaf448PublicKey::from_bytes(*peer_bytes)?;
    let mut uniform = [0u8; DECAF448_UNIFORM_SIZE];
    rng.fill_bytes(&mut uniform);
    let eph = Decaf448KeyPair::from_wide_bytes(&uniform);
    uniform.zeroize();
    let eph = eph?;
    let ct = *eph.public_key().as_bytes();
    let ss = eph.diffie_hellman(&peer)?;
    Ok((ct, *ss.as_bytes()))
}

#[cfg(feature = "hqc")]
fn decaf448_decaps(secret: &[u8; 56], ct_bytes: &[u8; 56]) -> Result<[u8; 56]> {
    let pair = Decaf448KeyPair::from_secret_key(secret)?;
    let peer = Decaf448PublicKey::from_bytes(*ct_bytes)?;
    let ss = pair.diffie_hellman(&peer)?;
    Ok(*ss.as_bytes())
}

/// `decaf448 + sntrup761 + HQC-128` hybrid KEM with the dual-KDF combiner (suite `0x0007`).
#[cfg(feature = "hqc")]
#[derive(Debug)]
pub struct Decaf448NtruHqcDualKem;

#[cfg(feature = "hqc")]
impl Decaf448NtruHqcDualKem {
    /// Generate a key pair from OS entropy.
    pub fn generate_keypair() -> Result<(Decaf448NtruHqcPublicKey, Decaf448NtruHqcSecretKey)> {
        let mut seed = [0u8; 32];
        crate::fill_random(&mut seed)?;
        let kp = Self::generate_keypair_from_seed(&seed)?;
        seed.zeroize();
        Ok(kp)
    }

    /// Deterministically derive a key pair from a 32-byte seed.
    pub fn generate_keypair_from_seed(
        seed: &[u8; 32],
    ) -> Result<(Decaf448NtruHqcPublicKey, Decaf448NtruHqcSecretKey)> {
        let mut decaf_wide = [0u8; DECAF448_UNIFORM_SIZE];
        derive_n(seed, b"decaf448", &mut decaf_wide)?;
        let pair_res = Decaf448KeyPair::from_wide_bytes(&decaf_wide);
        decaf_wide.zeroize();
        let pair = pair_res?;
        let decaf_public = *pair.public_key().as_bytes();
        let decaf_secret = pair.secret_key_bytes();

        let mut ntru_seed = [0u8; 32];
        derive_n(seed, b"ntru-prime", &mut ntru_seed)?;
        let (ntru_pk, ntru_sk) = ntru::NtruPrime::generate_keypair_from_seed(&ntru_seed);
        ntru_seed.zeroize();

        let mut hqc_seed = [0u8; hqc::SEED_SIZE];
        derive_n(seed, b"hqc-128", &mut hqc_seed)?;
        let (hqc_dk, hqc_ek) = hqc::Hqc128Kem::generate_keypair_from_seed(&hqc_seed);
        hqc_seed.zeroize();

        let public = Decaf448NtruHqcPublicKey {
            decaf448: decaf_public,
            ntru: ntru_pk,
            hqc: hqc_ek.as_bytes(),
        };
        let secret = Decaf448NtruHqcSecretKey {
            decaf448: decaf_secret,
            ntru: ntru_sk,
            hqc: hqc_dk.to_seed(),
        };
        Ok((public, secret))
    }

    /// Encapsulate with empty transcript context and no PSK.
    pub fn encapsulate<R: RngCore + CryptoRng>(
        pk: &Decaf448NtruHqcPublicKey,
        rng: &mut R,
    ) -> Result<(Decaf448NtruHqcCiphertext, [u8; 32])> {
        Self::encapsulate_with_psk(pk, b"", None, rng)
    }

    /// Encapsulate binding `transcript_context`, all recipient public keys, ciphertexts, and optional `psk`.
    pub fn encapsulate_with_psk<R: RngCore + CryptoRng>(
        pk: &Decaf448NtruHqcPublicKey,
        transcript_context: &[u8],
        psk: Option<&[u8]>,
        rng: &mut R,
    ) -> Result<(Decaf448NtruHqcCiphertext, [u8; 32])> {
        let (d_ct, mut ss_d) = decaf448_encaps(&pk.decaf448, rng)?;
        let (ntru_ct, mut ss_n) = ntru::NtruPrime::encapsulate(&pk.ntru, rng);

        let hqc_ek = hqc::Hqc128EncapsulationKey::from_bytes(&pk.hqc)?;
        let (hqc_ct, mut ss_h) = hqc::Hqc128Kem::encapsulate(&hqc_ek, rng)?;

        let ct = Decaf448NtruHqcCiphertext {
            decaf448: d_ct,
            ntru: ntru_ct,
            hqc: hqc_ct.as_bytes(),
        };
        let mut key = [0u8; 32];
        let res = combine_shared_secrets_v2_dual(
            SUITE_DECAF448_SNTRUP761_HQC128_DUAL,
            transcript_context,
            &[&pk.decaf448, &pk.ntru, &pk.hqc],
            &[&ct.decaf448, &ct.ntru, &ct.hqc],
            &[&ss_d, &ss_n, &ss_h],
            psk,
            &mut key,
        );
        ss_d.zeroize();
        ss_n.zeroize();
        ss_h.zeroize();
        res?;
        Ok((ct, key))
    }

    /// Decapsulate with empty transcript context and no PSK.
    pub fn decapsulate(
        sk: &Decaf448NtruHqcSecretKey,
        ct: &Decaf448NtruHqcCiphertext,
    ) -> Result<[u8; 32]> {
        Self::decapsulate_with_psk(sk, ct, b"", None)
    }

    /// Decapsulate binding `transcript_context`, recipient public keys, ciphertexts, and optional `psk`.
    pub fn decapsulate_with_psk(
        sk: &Decaf448NtruHqcSecretKey,
        ct: &Decaf448NtruHqcCiphertext,
        transcript_context: &[u8],
        psk: Option<&[u8]>,
    ) -> Result<[u8; 32]> {
        let d_pk = Decaf448KeyPair::from_secret_key(&sk.decaf448)?
            .public_key()
            .as_bytes()
            .to_owned();
        let ntru_pk = ntru::NtruPrime::public_key(&sk.ntru);
        let hqc_dk = hqc::Hqc128DecapsulationKey::from_seed(&sk.hqc);
        let hqc_pk = hqc_dk.encapsulation_key().as_bytes();

        let mut ss_d = decaf448_decaps(&sk.decaf448, &ct.decaf448)?;
        let mut ss_n = ntru::NtruPrime::decapsulate(&ct.ntru, &sk.ntru)?;
        let hqc_ct = hqc::Hqc128Ciphertext::from_bytes(&ct.hqc)?;
        let mut ss_h = hqc::Hqc128Kem::decapsulate(&hqc_dk, &hqc_ct);

        let mut key = [0u8; 32];
        let res = combine_shared_secrets_v2_dual(
            SUITE_DECAF448_SNTRUP761_HQC128_DUAL,
            transcript_context,
            &[&d_pk, &ntru_pk, &hqc_pk],
            &[&ct.decaf448, &ct.ntru, &ct.hqc],
            &[&ss_d, &ss_n, &ss_h],
            psk,
            &mut key,
        );
        ss_d.zeroize();
        ss_n.zeroize();
        ss_h.zeroize();
        res?;
        Ok(key)
    }
}

// ──────────────────────────────────────────────────────────────────────
// Tests
// ──────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drbg::ChaCha20Rng;

    fn rng(seed: u8) -> ChaCha20Rng {
        ChaCha20Rng::from_seed([seed; 32])
    }

    // ── Combiner ──

    #[test]
    fn combiner_is_deterministic() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        combine_shared_secrets(b"ctx", &[&[1u8; 32]], &[&[2u8; 32]], &mut a).unwrap();
        combine_shared_secrets(b"ctx", &[&[1u8; 32]], &[&[2u8; 32]], &mut b).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn combiner_binds_context_ciphertexts_and_secrets() {
        let base = |ctx: &[u8], ct: &[u8], ss: &[u8]| {
            let mut out = [0u8; 32];
            combine_shared_secrets(ctx, &[ct], &[ss], &mut out).unwrap();
            out
        };
        let reference = base(b"ctx", &[1u8; 32], &[2u8; 32]);
        assert_ne!(reference, base(b"other", &[1u8; 32], &[2u8; 32]), "context");
        assert_ne!(
            reference,
            base(b"ctx", &[9u8; 32], &[2u8; 32]),
            "ciphertext"
        );
        assert_ne!(reference, base(b"ctx", &[1u8; 32], &[9u8; 32]), "secret");
    }

    /// Length-prefixing must make `("ab","c")` and `("a","bc")` distinguishable.
    #[test]
    fn combiner_is_unambiguous_under_concatenation() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        combine_shared_secrets(b"", &[b"ab", b"c"], &[&[1u8; 32]], &mut a).unwrap();
        combine_shared_secrets(b"", &[b"a", b"bc"], &[&[1u8; 32]], &mut b).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn combiner_rejects_empty_secrets_and_bad_output() {
        let mut out = [0u8; 32];
        assert!(combine_shared_secrets(b"", &[], &[], &mut out).is_err());
        assert!(combine_shared_secrets(b"", &[], &[&[1u8; 32]], &mut []).is_err());
        let mut huge = [0u8; MAX_OUTPUT + 1];
        assert!(combine_shared_secrets(b"", &[], &[&[1u8; 32]], &mut huge).is_err());
    }

    /// Frozen construction vector — protects against accidental changes to the
    /// combiner. Bump the `v1` label if this must ever change.
    #[test]
    fn combiner_frozen_vector() {
        let mut out = [0u8; 32];
        combine_shared_secrets(
            b"vallum/test/context",
            &[&[0x11u8; 32], &[0x22u8; 40]],
            &[&[0x33u8; 32], &[0x44u8; 32]],
            &mut out,
        )
        .unwrap();
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "9617883a11f3205a29d45295d97d10172d30f2794ad266aa5f18c283fe67795d"
        );
    }

    // ── Suite 0x0001 ──

    #[test]
    fn x25519_ntru_roundtrip() {
        let (pk, sk) = X25519NtruKem::generate_keypair().unwrap();
        let (ct, k_send) = X25519NtruKem::encapsulate(&pk, &mut rng(1)).unwrap();
        let k_recv = X25519NtruKem::decapsulate(&sk, &ct).unwrap();
        assert_eq!(k_send, k_recv);
        assert_ne!(k_send, [0u8; 32]);
    }

    #[test]
    fn x25519_ntru_keygen_is_deterministic() {
        let seed = [7u8; 32];
        let (pk1, _) = X25519NtruKem::generate_keypair_from_seed(&seed).unwrap();
        let (pk2, _) = X25519NtruKem::generate_keypair_from_seed(&seed).unwrap();
        assert_eq!(pk1, pk2);

        let (pk3, _) = X25519NtruKem::generate_keypair_from_seed(&[8u8; 32]).unwrap();
        assert_ne!(pk1, pk3);
    }

    #[test]
    fn x25519_ntru_tampering_changes_key() {
        let (pk, sk) = X25519NtruKem::generate_keypair().unwrap();
        let (mut ct, k) = X25519NtruKem::encapsulate(&pk, &mut rng(2)).unwrap();

        // Flip a byte in each leg; the recovered key must differ each time.
        ct.x25519[0] ^= 1;
        assert_ne!(X25519NtruKem::decapsulate(&sk, &ct).unwrap(), k);
        ct.x25519[0] ^= 1;

        ct.ntru[0] ^= 1;
        assert_ne!(X25519NtruKem::decapsulate(&sk, &ct).unwrap(), k);
    }

    /// Debug must never surface secret material.
    #[test]
    fn secret_key_debug_redacts() {
        let (_, sk) = X25519NtruKem::generate_keypair().unwrap();
        let rendered = format!("{sk:?}");
        assert!(
            !rendered.contains("1763"),
            "Debug leaked length: {rendered}"
        );
    }

    // ── Suite 0x0003 ──

    #[cfg(feature = "ml-kem")]
    #[test]
    fn tri_hybrid_roundtrip() {
        let (pk, sk) = X25519NtruMlKemKem::generate_keypair().unwrap();
        let (ct, k_send) = X25519NtruMlKemKem::encapsulate(&pk, &mut rng(3)).unwrap();
        let k_recv = X25519NtruMlKemKem::decapsulate(&sk, &ct).unwrap();
        assert_eq!(k_send, k_recv);
        assert_ne!(k_send, [0u8; 32]);
    }

    #[cfg(feature = "ml-kem")]
    #[test]
    fn tri_hybrid_requires_every_leg() {
        let (pk, sk) = X25519NtruMlKemKem::generate_keypair().unwrap();
        let (mut ct, k) = X25519NtruMlKemKem::encapsulate(&pk, &mut rng(4)).unwrap();

        ct.ml_kem[0] ^= 1;
        assert_ne!(X25519NtruMlKemKem::decapsulate(&sk, &ct).unwrap(), k);
        ct.ml_kem[0] ^= 1;

        ct.ntru[0] ^= 1;
        assert_ne!(X25519NtruMlKemKem::decapsulate(&sk, &ct).unwrap(), k);
        ct.ntru[0] ^= 1;

        ct.x25519[0] ^= 1;
        assert_ne!(X25519NtruMlKemKem::decapsulate(&sk, &ct).unwrap(), k);
    }

    #[cfg(feature = "ml-kem")]
    #[test]
    fn tri_hybrid_keygen_is_deterministic() {
        let seed = [0xABu8; 32];
        let (pk1, _) = X25519NtruMlKemKem::generate_keypair_from_seed(&seed).unwrap();
        let (pk2, _) = X25519NtruMlKemKem::generate_keypair_from_seed(&seed).unwrap();
        assert_eq!(pk1, pk2);
    }

    // ── Combiner v2 & Suite 0x0004 ──

    #[test]
    fn combiner_v2_binds_suite_len_transcript_pk_ct_psk() {
        let mut base32 = [0u8; 32];
        combine_shared_secrets_v2(
            0x0004,
            b"tx",
            &[b"pk1"],
            &[b"ct1"],
            &[&[2u8; 32]],
            Some(b"psk"),
            &mut base32,
        )
        .unwrap();

        // Output-length separation (32-byte key is NOT prefix of 64-byte key)
        let mut out64 = [0u8; 64];
        combine_shared_secrets_v2(
            0x0004,
            b"tx",
            &[b"pk1"],
            &[b"ct1"],
            &[&[2u8; 32]],
            Some(b"psk"),
            &mut out64,
        )
        .unwrap();
        assert_ne!(&out64[..32], &base32[..]);

        // Suite ID separation
        let mut other_suite = [0u8; 32];
        combine_shared_secrets_v2(
            0x0003,
            b"tx",
            &[b"pk1"],
            &[b"ct1"],
            &[&[2u8; 32]],
            Some(b"psk"),
            &mut other_suite,
        )
        .unwrap();
        assert_ne!(other_suite, base32);

        // Public-key binding separation
        let mut other_pk = [0u8; 32];
        combine_shared_secrets_v2(
            0x0004,
            b"tx",
            &[b"pk2"],
            &[b"ct1"],
            &[&[2u8; 32]],
            Some(b"psk"),
            &mut other_pk,
        )
        .unwrap();
        assert_ne!(other_pk, base32);

        // PSK vs no-PSK separation
        let mut no_psk = [0u8; 32];
        combine_shared_secrets_v2(
            0x0004,
            b"tx",
            &[b"pk1"],
            &[b"ct1"],
            &[&[2u8; 32]],
            None,
            &mut no_psk,
        )
        .unwrap();
        assert_ne!(no_psk, base32);

        // Confirmation tag matches deterministically and rejects transcript tampering
        let tag1 = derive_confirmation_tag(&base32, b"tx");
        let tag2 = derive_confirmation_tag(&base32, b"tx");
        assert_eq!(tag1, tag2);
        assert_ne!(tag1, derive_confirmation_tag(&base32, b"tx-tampered"));
    }

    #[cfg(feature = "hqc")]
    #[test]
    fn suite_0004_roundtrip_psk_and_all_legs_required() {
        let seed = [0xC3u8; 32];
        let (pk, sk) = X25519NtruHqcKem::generate_keypair_from_seed(&seed).unwrap();
        let (pk2, _) = X25519NtruHqcKem::generate_keypair_from_seed(&seed).unwrap();
        assert_eq!(pk, pk2);

        let tx = b"vallum-suite-0x0004-transcript";
        let psk = b"team-preshared-secret";
        let (mut ct, k_send) =
            X25519NtruHqcKem::encapsulate_with_psk(&pk, tx, Some(psk), &mut rng(9)).unwrap();
        let k_recv = X25519NtruHqcKem::decapsulate_with_psk(&sk, &ct, tx, Some(psk)).unwrap();
        assert_eq!(k_send, k_recv);
        assert_ne!(k_send, [0u8; 32]);

        // Transcript, PSK, and each leg must all be required
        assert_ne!(
            X25519NtruHqcKem::decapsulate_with_psk(&sk, &ct, b"wrong-tx", Some(psk)).unwrap(),
            k_send
        );
        assert_ne!(
            X25519NtruHqcKem::decapsulate_with_psk(&sk, &ct, tx, Some(b"wrong-psk")).unwrap(),
            k_send
        );
        assert_ne!(
            X25519NtruHqcKem::decapsulate_with_psk(&sk, &ct, tx, None).unwrap(),
            k_send
        );

        ct.x25519[0] ^= 1;
        assert_ne!(
            X25519NtruHqcKem::decapsulate_with_psk(&sk, &ct, tx, Some(psk)).unwrap(),
            k_send
        );
        ct.x25519[0] ^= 1;

        ct.ntru[0] ^= 1;
        assert_ne!(
            X25519NtruHqcKem::decapsulate_with_psk(&sk, &ct, tx, Some(psk)).unwrap(),
            k_send
        );
        ct.ntru[0] ^= 1;

        ct.hqc[0] ^= 1;
        assert_ne!(
            X25519NtruHqcKem::decapsulate_with_psk(&sk, &ct, tx, Some(psk)).unwrap(),
            k_send
        );
    }

    // ── Dual-KDF combiner-variant suite (0x0006) ────────────────────────

    macro_rules! hqc_variant_tests {
        ($kem:ty, $name:ident) => {
            #[cfg(feature = "hqc")]
            #[test]
            fn $name() {
                let seed = [0xC3u8; 32];
                let (pk, sk) = <$kem>::generate_keypair_from_seed(&seed).unwrap();
                let (pk2, _) = <$kem>::generate_keypair_from_seed(&seed).unwrap();
                assert_eq!(pk, pk2);

                let tx = b"vallum-dual-suite-transcript";
                let psk = b"team-preshared-secret";
                let (mut ct, k_send) =
                    <$kem>::encapsulate_with_psk(&pk, tx, Some(psk), &mut rng(9)).unwrap();
                let k_recv = <$kem>::decapsulate_with_psk(&sk, &ct, tx, Some(psk)).unwrap();
                assert_eq!(k_send, k_recv);
                assert_ne!(k_send, [0u8; 32]);

                assert_ne!(
                    <$kem>::decapsulate_with_psk(&sk, &ct, b"wrong-tx", Some(psk)).unwrap(),
                    k_send
                );
                assert_ne!(
                    <$kem>::decapsulate_with_psk(&sk, &ct, tx, Some(b"wrong-psk")).unwrap(),
                    k_send
                );
                assert_ne!(
                    <$kem>::decapsulate_with_psk(&sk, &ct, tx, None).unwrap(),
                    k_send
                );

                ct.x25519[0] ^= 1;
                assert_ne!(
                    <$kem>::decapsulate_with_psk(&sk, &ct, tx, Some(psk)).unwrap(),
                    k_send
                );
                ct.x25519[0] ^= 1;
                ct.ntru[0] ^= 1;
                assert_ne!(
                    <$kem>::decapsulate_with_psk(&sk, &ct, tx, Some(psk)).unwrap(),
                    k_send
                );
                ct.ntru[0] ^= 1;
                ct.hqc[0] ^= 1;
                assert_ne!(
                    <$kem>::decapsulate_with_psk(&sk, &ct, tx, Some(psk)).unwrap(),
                    k_send
                );
            }
        };
    }

    hqc_variant_tests!(
        X25519NtruHqcDualKem,
        suite_0006_roundtrip_psk_and_all_legs_required
    );

    #[cfg(feature = "hqc")]
    #[test]
    fn combiner_variant_suites_share_wire_but_derive_distinct_keys() {
        // Identical seed, keys, transcript, and deterministic encapsulation rng:
        // the ciphertext legs must be byte-identical across both suites
        // (same wire format), while the derived session keys must all differ —
        // the suite id and combiner flavor are properly bound.
        let seed = [0x5Au8; 32];
        let (pk, sk) = X25519NtruHqcKem::generate_keypair_from_seed(&seed).unwrap();
        let tx = b"same-transcript";

        let (ct4, k4) = X25519NtruHqcKem::encapsulate(&pk, &mut rng(7)).unwrap();
        let (ct6, k6) = X25519NtruHqcDualKem::encapsulate(&pk, &mut rng(7)).unwrap();

        assert_eq!(ct4, ct6);
        assert_ne!(k4, k6);

        // But decapsulation is coherent within each suite.
        assert_eq!(X25519NtruHqcKem::decapsulate(&sk, &ct4).unwrap(), k4);
        assert_eq!(X25519NtruHqcDualKem::decapsulate(&sk, &ct6).unwrap(), k6);

        // Cross-suite decapsulation of the same wire bytes must NOT collide:
        // the suite binding makes each combiner read the same ciphertext as a
        // different key.
        assert_ne!(X25519NtruHqcDualKem::decapsulate(&sk, &ct4).unwrap(), k4);
        assert_ne!(X25519NtruHqcKem::decapsulate(&sk, &ct6).unwrap(), k6);

        let _ = tx;
    }

    #[test]
    fn combiner_v2_dual_binds_and_differs_from_both_channels() {
        let mut dual = [0u8; 32];
        combine_shared_secrets_v2_dual(
            0x0006,
            b"tx",
            &[b"pk1"],
            &[b"ct1"],
            &[&[2u8; 32]],
            Some(b"psk"),
            &mut dual,
        )
        .unwrap();
        assert_ne!(dual, [0u8; 32]);

        // must differ from the single-channel SHA3 combiner on identical inputs
        // (BLAKE3-channel dependence is pinned by the frozen vector below)
        let mut sha3_only = [0u8; 32];
        combine_shared_secrets_v2(
            0x0006,
            b"tx",
            &[b"pk1"],
            &[b"ct1"],
            &[&[2u8; 32]],
            Some(b"psk"),
            &mut sha3_only,
        )
        .unwrap();
        assert_ne!(dual, sha3_only);

        // determinism
        let mut dual2 = [0u8; 32];
        combine_shared_secrets_v2_dual(
            0x0006,
            b"tx",
            &[b"pk1"],
            &[b"ct1"],
            &[&[2u8; 32]],
            Some(b"psk"),
            &mut dual2,
        )
        .unwrap();
        assert_eq!(dual, dual2);

        // binding: suite, transcript, psk
        for (suite, tx, psk) in [
            (0x00FFu16, b"tx" as &[u8], Some(b"psk" as &[u8])),
            (0x0006, b"tx2", Some(b"psk")),
            (0x0006, b"tx", None),
        ] {
            let mut other = [0u8; 32];
            combine_shared_secrets_v2_dual(
                suite,
                tx,
                &[b"pk1"],
                &[b"ct1"],
                &[&[2u8; 32]],
                psk,
                &mut other,
            )
            .unwrap();
            assert_ne!(other, dual);
        }
    }

    #[test]
    fn combiner_v2_dual_frozen_vector() {
        let mut out = [0u8; 32];
        combine_shared_secrets_v2_dual(
            0x0006,
            b"vallum/test/context",
            &[&[0x11u8; 32]],
            &[&[0x33u8; 32]],
            &[&[0x22u8; 32]],
            None,
            &mut out,
        )
        .unwrap();
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "b842e3e792fc800f4ee4964255fb497db87c83d4d8341eff30f287ce382ec3ba"
        );
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    fn inputs() -> (Vec<&'static [u8]>, Vec<&'static [u8]>, Vec<&'static [u8]>) {
        let pks: Vec<&[u8]> = vec![b"pk-x25519-32bytes-padded-to-len!", b"pk-ntru"];
        let cts: Vec<&[u8]> = vec![b"ct-x", b"ct-ntru"];
        let secrets: Vec<&[u8]> = vec![b"ss-x25519-32-byte-secret-value!", b"ss-ntru"];
        (pks, cts, secrets)
    }

    #[test]
    fn v2_output_length_bounds_enforced() {
        let (pks, cts, secrets) = inputs();
        let mut empty = [];
        assert!(
            combine_shared_secrets_v2(0x0004, b"t", &pks, &cts, &secrets, None, &mut empty)
                .is_err(),
            "empty output rejected"
        );
        let mut oversized = vec![0u8; MAX_OUTPUT_V2 + 1];
        assert!(
            combine_shared_secrets_v2(0x0004, b"t", &pks, &cts, &secrets, None, &mut oversized)
                .is_err(),
            "oversized output rejected"
        );
        let mut ok = [0u8; 32];
        assert!(
            combine_shared_secrets_v2(0x0004, b"t", &pks, &cts, &secrets, None, &mut ok).is_ok()
        );
    }

    #[test]
    fn v2_dual_output_length_bounds_enforced() {
        let (pks, cts, secrets) = inputs();
        let mut empty = [];
        assert!(combine_shared_secrets_v2_dual(
            0x0006, b"t", &pks, &cts, &secrets, None, &mut empty
        )
        .is_err());
        let mut ok = [0u8; 32];
        assert!(
            combine_shared_secrets_v2_dual(0x0006, b"t", &pks, &cts, &secrets, None, &mut ok)
                .is_ok()
        );
    }

    #[test]
    fn v2_empty_secrets_rejected() {
        let (pks, cts, _) = inputs();
        let mut out = [0u8; 32];
        let no_secrets: Vec<&[u8]> = vec![];
        assert!(
            combine_shared_secrets_v2(0x0004, b"t", &pks, &cts, &no_secrets, None, &mut out)
                .is_err(),
            "no secrets must fail"
        );
    }

    #[test]
    fn v2_determinism_and_input_sensitivity() {
        let (pks, cts, secrets) = inputs();
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        combine_shared_secrets_v2(0x0004, b"transcript", &pks, &cts, &secrets, None, &mut a)
            .expect("ok");
        combine_shared_secrets_v2(0x0004, b"transcript", &pks, &cts, &secrets, None, &mut b)
            .expect("ok");
        assert_eq!(a, b, "same inputs deterministic");
        let mut c = [0u8; 32];
        combine_shared_secrets_v2(0x0005, b"transcript", &pks, &cts, &secrets, None, &mut c)
            .expect("ok");
        assert_ne!(a, c, "suite_id must be bound");
        let mut d = [0u8; 32];
        combine_shared_secrets_v2(
            0x0004,
            b"other-transcript",
            &pks,
            &cts,
            &secrets,
            None,
            &mut d,
        )
        .expect("ok");
        assert_ne!(a, d, "transcript must be bound");
        let mut e = [0u8; 32];
        combine_shared_secrets_v2(
            0x0004,
            b"transcript",
            &pks,
            &cts,
            &secrets,
            Some(b"psk"),
            &mut e,
        )
        .expect("ok");
        assert_ne!(a, e, "psk must change output");
        // dual differs from single-channel at identical inputs
        let mut dual = [0u8; 32];
        combine_shared_secrets_v2_dual(
            0x0004,
            b"transcript",
            &pks,
            &cts,
            &secrets,
            None,
            &mut dual,
        )
        .expect("ok");
        assert_ne!(a, dual, "dual-KDF channel must differ from single");
    }

    #[test]
    fn confirmation_tag_transcript_bound() {
        let key = [7u8; 32];
        let t1 = derive_confirmation_tag(&key, b"transcript-1");
        let t2 = derive_confirmation_tag(&key, b"transcript-1");
        let t3 = derive_confirmation_tag(&key, b"transcript-2");
        assert_eq!(t1, t2);
        assert_ne!(t1, t3, "tag must bind the transcript");
        let key2 = [8u8; 32];
        assert_ne!(
            t1,
            derive_confirmation_tag(&key2, b"transcript-1"),
            "tag must bind the key"
        );
    }
}
