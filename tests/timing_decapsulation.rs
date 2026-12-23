// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! dudect-style timing measurement on KEM decapsulation paths.
//!
//! This harness exists because of what the LS-1 report proved: static gates
//! certify the absence of *visible* branches, but defect D8 — a non-constant-time
//! confirmation comparison in the sntrup761 failure path — passed all 18 of them.
//! Measurement catches what reading misses. This is the measurement layer for
//! the two decapsulation surfaces the strengthened-matrix review flags as
//! side-channel-critical:
//!
//! - **HQC-128 decapsulation** — RS/RM decode time must not depend on whether
//!   decoding succeeds or how many errors were corrected, or the implicit-
//!   rejection API leaks a plaintext-checking oracle (`arXiv:2609.35205` OT-PCA)
//!   regardless of how clean the API looks.
//! - **sntrup761 decapsulation** — the CCA failure-select is documented to be
//!   arithmetic; this harness is how we know the compiled reality agrees.
//!
//! # Method (dudect lineage, honest about its limits)
//!
//! Two input classes — *valid* ciphertexts vs *corrupted* ciphertexts — are
//! measured in randomly interleaved order so that low-frequency machine noise
//! (frequency scaling, thermal drift, scheduler migrations) becomes common-mode
//! rather than signal. Distributions are compared with Welch's t-statistic on
//! 5%-clipped samples; the classic dudect significance threshold is |t| > 4.5.
//! A **negative control** (valid-vs-valid) must show no separation: if it fails,
//! the environment is noise-dominated and every other measurement here is
//! unreliable — the control failing is a loud test failure on purpose, because
//! silently trusting noise-invalid measurements is worse than no measurement.
//!
//! # Limits — read before relying
//!
//! - PASS means "no leak detectable at this effect size, sample count, and
//!   machine" — never constant-time certification. FAIL means "investigate."
//! - Wall-clock nanosecond timing on a shared machine resolves effects of
//!   perhaps microseconds and up. Sub-microsecond leakage channels (cache,
//!   branch-predictor microstructure) are below this harness's floor.
//! - Meaningful only in `--release` (CI runs it that way). Debug-profile
//!   timing measures the unoptimized arithmetic, not the production shape.

use std::hint::black_box;
use std::time::Instant;

use origin_crypto_sdk::drbg::ChaCha20Rng;
use origin_crypto_sdk::pqc::ntru_prime::NtruPrime;

// ── Deterministic xorshift64 (ordering/corruption only, never secrets) ──

struct XorShift64(u64);

impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn bit(&mut self) -> bool {
        self.next() & 1 == 1
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

// ── Statistics ─────────────────────────────────────────────────────────

fn mean(xs: &[f64]) -> f64 {
    xs.iter().sum::<f64>() / xs.len() as f64
}

fn variance(xs: &[f64], m: f64) -> f64 {
    xs.iter().map(|x| (x - m).powi(2)).sum::<f64>() / (xs.len() - 1) as f64
}

/// Welch's t-statistic for two samples of unequal variance.
fn welch_t(a: &[f64], b: &[f64]) -> f64 {
    let (ma, mb) = (mean(a), mean(b));
    let (va, vb) = (variance(a, ma), variance(b, mb));
    let (na, nb) = (a.len() as f64, b.len() as f64);
    (ma - mb) / (va / na + vb / nb).sqrt()
}

/// Discard the outer `pct` of both tails. Scheduler noise in shared CI is
/// heavy-tailed and positive-sided; without clipping, a handful of 100x
/// outliers dominates the variance estimate. Clipping is symmetric across
/// both classes — it cannot manufacture separation, only remove noise.
fn clip_tails(xs: &[u64], pct: f64) -> Vec<f64> {
    let mut sorted = xs.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    let lo = (n as f64 * pct) as usize;
    let hi = n - lo;
    sorted[lo..hi].iter().map(|&v| v as f64).collect()
}

// ── Interleaved measurement engine ─────────────────────────────────────

struct ClassSamples {
    valid: Vec<u64>,
    corrupted: Vec<u64>,
}

/// Measure `valid_op` and `corrupted_op` in randomly interleaved order.
/// Interleaving is the core noise defense: drift slow enough to span both
/// members of a pair affects both classes and cancels in the difference.
fn measure_interleaved(
    pairs: usize,
    rng: &mut XorShift64,
    mut valid_op: impl FnMut(),
    mut corrupted_op: impl FnMut(),
) -> ClassSamples {
    let mut valid = Vec::with_capacity(pairs);
    let mut corrupted = Vec::with_capacity(pairs);

    for _ in 0..50 {
        valid_op();
        corrupted_op();
    }

    for _ in 0..pairs {
        if rng.bit() {
            let t = Instant::now();
            valid_op();
            valid.push(t.elapsed().as_nanos() as u64);
            let t = Instant::now();
            corrupted_op();
            corrupted.push(t.elapsed().as_nanos() as u64);
        } else {
            let t = Instant::now();
            corrupted_op();
            corrupted.push(t.elapsed().as_nanos() as u64);
            let t = Instant::now();
            valid_op();
            valid.push(t.elapsed().as_nanos() as u64);
        }
    }
    ClassSamples { valid, corrupted }
}

/// Sample budget: sized for the CI wall-clock, clamped to statistical meaning.
fn choose_pairs(est_op_ns: u64, budget_ms: u64) -> usize {
    let per_pair = est_op_ns.max(1) * 2;
    let target = (budget_ms * 1_000_000) / per_pair;
    (target as usize).clamp(300, 3_000)
}

fn report_and_assert(label: &str, samples: &ClassSamples) {
    let valid_c = clip_tails(&samples.valid, 0.05);
    let corr_c = clip_tails(&samples.corrupted, 0.05);
    let t = welch_t(&valid_c, &corr_c);
    let (mv, mc) = (mean(&valid_c), mean(&corr_c));
    eprintln!(
        "[{label}] valid_mean={mv:.0}ns corrupted_mean={mc:.0}ns ratio={ratio:.3} t={t:.2} (n={n})",
        ratio = mc / mv,
        n = valid_c.len()
    );
    assert!(
        t.abs() < 4.5,
        "{label}: decapsulation timing separates valid from corrupted ciphertexts \
         (|t|={:.2} >= 4.5, valid_mean={mv:.0}ns corrupted_mean={mc:.0}ns). \
         This is measurement evidence of a validity-oracle timing channel — \
         investigate decode and failure-select paths before dismissing as noise.",
        t.abs()
    );
}

// ── Negative control: valid-vs-valid must not separate ─────────────────

#[test]
fn timing_control_sntrup761_valid_vs_valid_clean() {
    let mut drbg = ChaCha20Rng::from_seed([0x42u8; 32]);
    let mut rng = XorShift64(0x853c_49e6_748f_ea9b | 1);

    let (pk, sk) = NtruPrime::generate_keypair(&mut drbg);
    let (ct_a, _ssa) = NtruPrime::encapsulate(&pk, &mut drbg);
    let (ct_b, _ssb) = NtruPrime::encapsulate(&pk, &mut drbg);

    let samples = measure_interleaved(
        500,
        &mut rng,
        || {
            let _ = black_box(NtruPrime::decapsulate(black_box(&ct_a), black_box(&sk)));
        },
        || {
            let _ = black_box(NtruPrime::decapsulate(black_box(&ct_b), black_box(&sk)));
        },
    );
    report_and_assert("control sntrup761 valid-vs-valid", &samples);
}

// ── sntrup761: valid vs corrupted ──────────────────────────────────────

#[test]
fn timing_sntrup761_decap_valid_vs_corrupted() {
    let mut drbg = ChaCha20Rng::from_seed([0x07u8; 32]);
    let mut rng = XorShift64(0x2545_f491_4f6d_dd1d | 1);

    let (pk, sk) = NtruPrime::generate_keypair(&mut drbg);
    let (ct_valid, _ss) = NtruPrime::encapsulate(&pk, &mut drbg);
    // Pre-build corrupted ciphertexts outside the measurement, same method
    // as the HQC test — see the note there.
    let mut corruption_rng = XorShift64(0x6a09_e667_f3bc_c909 | 1);
    let corrupted_cts: Vec<_> = (0..64)
        .map(|_| {
            let mut bytes = ct_valid.clone();
            let pos = corruption_rng.below(bytes.len());
            bytes[pos] ^= 0x01;
            bytes
        })
        .collect();
    let mut pick = 0usize;

    let samples = measure_interleaved(
        choose_pairs(2_000_000, 8_000),
        &mut rng,
        || {
            let _ = black_box(NtruPrime::decapsulate(black_box(&ct_valid), black_box(&sk)));
        },
        || {
            let ct_bad = &corrupted_cts[pick & 63];
            pick = pick.wrapping_add(1);
            let r = black_box(NtruPrime::decapsulate(black_box(ct_bad), black_box(&sk)));
            let _ = black_box(r);
        },
    );
    report_and_assert("sntrup761 valid-vs-corrupted", &samples);
}

// ── HQC-128: valid vs corrupted ────────────────────────────────────────

#[cfg(feature = "hqc")]
#[test]
fn timing_hqc128_decap_valid_vs_corrupted() {
    use origin_crypto_sdk::pqc::hqc::{Hqc128Ciphertext, Hqc128Kem};

    let mut drbg = ChaCha20Rng::from_seed([0xC1u8; 32]);
    let mut rng = XorShift64(0x9e37_79b9_7f4a_7c15 | 1);

    let seed = [0x5Au8; 32];
    let (dk, ek) = Hqc128Kem::generate_keypair_from_seed(&seed);
    let (ct_valid, _ss) = Hqc128Kem::encapsulate(&ek, &mut drbg).expect("encapsulate");

    // Pre-build corrupted ciphertext objects OUTSIDE the measurement: the
    // timed region must contain nothing but `decapsulate`. (An earlier
    // revision parsed inside the measured closure — asymmetric harness noise.)
    // 64 single-bit-flip variants spread across the ciphertext body; samples
    // cycle round-robin, so the class covers the corruption space while every
    // iteration does identical bookkeeping work.
    let base_bytes = ct_valid.as_bytes();
    let mut corruption_rng = XorShift64(0xbb67_ae85_84ca_a73b | 1);
    let corrupted_cts: Vec<Hqc128Ciphertext> = (0..64)
        .map(|_| {
            let mut bytes = base_bytes;
            let pos = corruption_rng.below(bytes.len());
            bytes[pos] ^= 0x01;
            Hqc128Ciphertext::from_bytes(&bytes).expect("fixed-length encoding always parses")
        })
        .collect();
    let mut pick = 0usize;

    let samples = measure_interleaved(
        choose_pairs(2_000_000, 8_000),
        &mut rng,
        || {
            let _ = black_box(Hqc128Kem::decapsulate(black_box(&dk), black_box(&ct_valid)));
        },
        || {
            let ct_bad = &corrupted_cts[pick & 63];
            pick = pick.wrapping_add(1);
            let _ = black_box(Hqc128Kem::decapsulate(black_box(&dk), black_box(ct_bad)));
        },
    );
    report_and_assert("hqc128 valid-vs-corrupted", &samples);
}
