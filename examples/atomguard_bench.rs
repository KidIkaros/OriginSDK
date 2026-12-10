// SPDX-License-Identifier: Apache-2.0

//! Atomguard benchmark — Rust port performance vs the cryp Python baseline.
//! Run with: cargo run --release --features atomguard --example atomguard_bench

#![cfg(feature = "atomguard")]

use origin_crypto_sdk::atomguard::rng::Rng;
use origin_crypto_sdk::atomguard::secure_bytes::keyed_xor_wipe_in_place;
use origin_crypto_sdk::atomguard::siphash::SipHash;
use std::hint::black_box;
use std::time::Instant;

fn bench(name: &str, iterations: usize, mut f: impl FnMut()) {
    for _ in 0..100.min(iterations) {
        f();
    }
    let start = Instant::now();
    for _ in 0..iterations {
        f();
    }
    let ns = start.elapsed().as_nanos() as f64 / iterations as f64;
    println!("{name}: {ns:.0} ns/op");
}

fn main() {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
    key[8..].copy_from_slice(&0x99aa_bbcc_ddee_ff00u64.to_le_bytes());

    let secret16: Vec<u8> = (0x10u8..0x20).collect();
    let secret24: Vec<u8> = (0x50u8..0x68).collect();
    let secret32: Vec<u8> = (0x30u8..0x50).collect();
    let secret64 = vec![0u8; 64];
    let big1m = vec![0u8; 1024 * 1024];

    println!("== atomguard (Rust port) ==");
    bench("wipe 16B @128(2-4) ", 20_000, || {
        let mut b = secret16.clone();
        keyed_xor_wipe_in_place(black_box(&mut b), 128, black_box(&key));
    });
    bench("wipe 24B @192(3-6) ", 20_000, || {
        let mut b = secret24.clone();
        keyed_xor_wipe_in_place(black_box(&mut b), 192, black_box(&key));
    });
    bench("wipe 32B @256(4-8) ", 20_000, || {
        let mut b = secret32.clone();
        keyed_xor_wipe_in_place(black_box(&mut b), 256, black_box(&key));
    });
    bench("wipe 64B @512(8-16)", 20_000, || {
        let mut b = secret64.clone();
        keyed_xor_wipe_in_place(black_box(&mut b), 512, black_box(&key));
    });
    bench("wipe 64B @cryp(4-8)", 20_000, || {
        let mut b = secret64.clone();
        keyed_xor_wipe_in_place(black_box(&mut b), 256, black_box(&key));
    });
    bench("wipe 1MiB @256     ", 20, || {
        let mut b = big1m.clone();
        keyed_xor_wipe_in_place(black_box(&mut b), 256, black_box(&key));
    });

    bench("sipround x1000     ", 500, || {
        let mut sip = SipHash::with_keys_2(0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908);
        for _ in 0..1000 {
            black_box(&mut sip).sipround();
        }
        black_box(sip.get_state());
    });

    bench("rng fill 64B       ", 5_000, || {
        let mut rng = Rng::from_seed(&[0x42u8; 32]).expect("seed");
        let mut buf = [0u8; 64];
        rng.fill_bytes(black_box(&mut buf)).expect("fill");
        black_box(buf);
    });

    let mut rng = Rng::from_seed(&[0x42u8; 32]).expect("seed");
    let mut buf = vec![0u8; 1024 * 1024];
    bench("rng fill 1MiB      ", 20, || {
        rng.fill_bytes(black_box(&mut buf)).expect("fill");
    });
    black_box(&buf);
}
