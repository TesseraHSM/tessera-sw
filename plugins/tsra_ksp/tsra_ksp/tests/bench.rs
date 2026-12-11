// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Latency and throughput of provider operations, called through the
//! function table as NCrypt calls them. Ignored by default; run it in
//! release with output shown:
//!
//! ```text
//! $env:TSRA_TEST_ARGS = 'transport=sock'   # simulator; omit to use the pinned device
//! $env:TSRA_KSP_BENCH_MODE = 'ex'          # legacy (default), ex or fips
//! cargo test --release -p tsra_ksp --test bench -- --ignored --nocapture
//! ```
//!
//! `TSRA_KSP_BENCH_ITERS` sets the samples per row (default 200),
//! `TSRA_KSP_BENCH_FILTER` limits the run to rows whose names contain one
//! of its comma-separated parts, and `TSRA_KSP_BENCH_OUT` names a file that
//! receives the rows as JSON. The last row repeats the first ECDSA timing,
//! so drift across the run shows. On the simulator the numbers cover the
//! provider, SDK and transport path, with the emulated device's crypto on
//! the host CPU; compare like with like.

#![allow(unsafe_code)]
#![cfg(windows)]

mod common;

use std::ffi::c_void;
use std::fmt::Write as _;
use std::sync::Barrier;
use std::time::Duration;
use std::time::Instant;

use common::*;
use tsra_ksp::testing;
use tsra_ksp::testing::TestMode;
use windows::Win32::Security::Cryptography::KDF_HASH_ALGORITHM;
use windows::Win32::Security::Cryptography::KDF_HKDF_INFO;
use windows::Win32::Security::Cryptography::KDF_HKDF_SALT;
use windows::core::HRESULT;

const NULL: *const c_void = std::ptr::null();
const IV: [u8; 16] = [7; 16];
const THREADS: [usize; 4] = [1, 2, 4, 8];
const WARMUP: usize = 5;

struct Row {
    op: String,
    threads: usize,
    samples: usize,
    mean_us: f64,
    p50_us: f64,
    p95_us: f64,
    ops_per_sec: f64,
}

fn fixture() -> &'static Fixture {
    match std::env::var("TSRA_KSP_BENCH_MODE").as_deref() {
        Ok("ex") => ex(),
        Ok("fips") => fips(),
        _ => legacy(),
    }
}

fn iterations() -> usize {
    std::env::var("TSRA_KSP_BENCH_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(200)
}

/// Whether `TSRA_KSP_BENCH_FILTER` (if set) selects the row `name`.
fn wanted(name: &str) -> bool {
    std::env::var("TSRA_KSP_BENCH_FILTER").map_or(true, |filter| {
        filter
            .split(',')
            .map(str::trim)
            .any(|part| !part.is_empty() && name.contains(part))
    })
}

fn micros(d: Duration) -> f64 {
    d.as_secs_f64() * 1e6
}

fn row(op: &str, threads: usize, mut samples: Vec<Duration>, wall: Duration) -> Row {
    samples.sort_unstable();
    let n = samples.len();
    let total: Duration = samples.iter().sum();
    let at = |q: f64| micros(samples[((n - 1) as f64 * q).round() as usize]);
    Row {
        op: op.to_owned(),
        threads,
        samples: n,
        mean_us: micros(total) / n as f64,
        p50_us: at(0.5),
        p95_us: at(0.95),
        ops_per_sec: n as f64 / wall.as_secs_f64(),
    }
}

/// Times `n` calls of `op` after `warmup` untimed ones.
fn time(name: &str, n: usize, warmup: usize, mut op: impl FnMut(usize)) -> Row {
    for i in 0..warmup.min(n) {
        op(i);
    }
    let mut samples = Vec::with_capacity(n);
    let wall = Instant::now();
    for i in 0..n {
        let start = Instant::now();
        op(i);
        samples.push(start.elapsed());
    }
    row(name, 1, samples, wall.elapsed())
}

/// Times `op` unless the row is filtered out or its first call fails, which
/// skips the row (the operation is not offered in this mode or on this
/// device). Returns whether the operation works.
fn bench(
    rows: &mut Vec<Row>,
    name: &str,
    n: usize,
    mut op: impl FnMut() -> Result<(), HRESULT>,
) -> bool {
    if !wanted(name) {
        return false;
    }
    if let Err(hr) = op() {
        println!("skipped {name}: {hr:?}");
        return false;
    }
    rows.push(time(name, n, WARMUP, |_| op().expect(name)));
    true
}

/// Times `n` calls of `op` on each of `threads` threads started together.
fn time_threads(name: &str, threads: usize, n: usize, op: impl Fn() + Sync) -> Row {
    let barrier = Barrier::new(threads + 1);
    let (samples, wall) = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                let (barrier, op) = (&barrier, &op);
                scope.spawn(move || {
                    for _ in 0..WARMUP {
                        op();
                    }
                    barrier.wait();
                    (0..n)
                        .map(|_| {
                            let start = Instant::now();
                            op();
                            start.elapsed()
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        barrier.wait();
        let wall = Instant::now();
        let samples: Vec<Duration> = workers
            .into_iter()
            .flat_map(|worker| worker.join().expect("worker"))
            .collect();
        (samples, wall.elapsed())
    });
    row(name, threads, samples, wall)
}

fn print(mode: &str, rows: &[Row]) {
    let build = if cfg!(debug_assertions) {
        "debug (use --release for comparable numbers)"
    } else {
        "release"
    };
    println!("\nmode {mode}, {build} build");
    println!(
        "{:<48} {:>3} {:>6} {:>10} {:>10} {:>10} {:>10}",
        "operation", "thr", "n", "mean us", "p50 us", "p95 us", "ops/s"
    );
    for r in rows {
        println!(
            "{:<48} {:>3} {:>6} {:>10.1} {:>10.1} {:>10.1} {:>10.0}",
            r.op, r.threads, r.samples, r.mean_us, r.p50_us, r.p95_us, r.ops_per_sec
        );
    }
}

fn write_json(path: &str, mode: &str, rows: &[Row]) {
    let release = !cfg!(debug_assertions);
    let mut out = format!("{{\"mode\":\"{mode}\",\"release\":{release},\"rows\":[");
    for (i, r) in rows.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "\n{{\"op\":\"{}\",\"threads\":{},\"samples\":{},\"mean_us\":{:.1},\
             \"p50_us\":{:.1},\"p95_us\":{:.1},\"ops_per_sec\":{:.1}}}",
            r.op, r.threads, r.samples, r.mean_us, r.p50_us, r.p95_us, r.ops_per_sec
        );
    }
    out.push_str("\n]}\n");
    std::fs::write(path, out).expect("write the benchmark output");
}

#[test]
#[ignore = "benchmark; run explicitly in release with --nocapture"]
fn provider_operations() {
    let f = fixture();
    let mode = match (f.mode, f.fips) {
        (TestMode::Legacy, _) => "legacy",
        (TestMode::Ex, false) => "ex",
        (TestMode::Ex, true) => "fips",
    };
    let n = iterations();
    let p = Provider::open();
    let mut rows = Vec::new();

    // Keys: generation, the first open of a record (the device unmasks and
    // validates it) and reopening it unchanged (the open-key cache).
    bench(
        &mut rows,
        "generate ECDSA P-256 (ephemeral)",
        n.min(50),
        || p.generate("ECDSA_P256", None, 0).map(drop),
    );
    let names: Vec<String> = if wanted("open persisted key") {
        (0..n.min(32)).map(|_| unique_name("Bench")).collect()
    } else {
        Vec::new()
    };
    for name in &names {
        drop(p.generate("ECDSA_P256", Some(name), 0).expect("create"));
    }
    if !names.is_empty() {
        rows.push(time(
            "open persisted key, first open",
            names.len(),
            0,
            |i| {
                drop(p.open_key(&names[i], 0).expect("open"));
            },
        ));
        rows.push(time("open persisted key, reopened", n, WARMUP, |_| {
            drop(p.open_key(&names[0], 0).expect("open"));
        }));
    }

    let p256 = p.generate("ECDSA_P256", None, 0).expect("P-256");
    let p384 = p.generate("ECDSA_P384", None, 0).expect("P-384");
    let (d32, d48) = (sha(32, b"bench"), sha(48, b"bench"));
    let sig = p256.sign(NULL, &d32, 0).expect("sign");
    bench(&mut rows, "ECDSA P-256 sign", n, || {
        p256.sign(NULL, &d32, 0).map(drop)
    });
    bench(&mut rows, "ECDSA P-256 verify", n, || {
        p256.verify(NULL, &d32, &sig, 0)
    });
    bench(&mut rows, "ECDSA P-384 sign", n, || {
        p384.sign(NULL, &d48, 0).map(drop)
    });

    let aes = p.generate("AES", None, 0).expect("AES");
    for (name, len) in [
        ("AES-256-CBC encrypt 64 B", 64),
        ("AES-256-CBC encrypt 1 KiB", 1024),
        ("AES-256-CBC encrypt 4 KiB", 4096),
    ] {
        let plain = bytes(len, 3);
        bench(&mut rows, name, n, || {
            aes.encrypt(CipherInfo::new(&IV, false).ptr(), &plain, PAD_CIPHER)
                .map(drop)
        });
    }

    match p.generate("HMAC-SHA256", None, 0) {
        Ok(hmac) => {
            let message = bytes(64, 5);
            bench(&mut rows, "HMAC-SHA256 sign 64 B", n, || {
                hmac.sign(NULL, &message, 0).map(drop)
            });
        }
        Err(hr) => println!("skipped HMAC-SHA256: {hr:?}"),
    }

    let a = p.generate("ECDH_P256", None, 0).expect("ECDH");
    let b = p.generate("ECDH_P256", None, 0).expect("ECDH");
    bench(&mut rows, "ECDH P-256 secret agreement", n, || {
        a.agree(&b).map(drop)
    });
    let hkdf = vec![
        (KDF_HASH_ALGORITHM, wbytes("SHA256")),
        (KDF_HKDF_SALT, b"bench salt".to_vec()),
        (KDF_HKDF_INFO, b"bench info".to_vec()),
    ];
    let secret = a.agree(&b).expect("agree");
    bench(&mut rows, "HKDF-SHA256 derive from ECDH secret", n, || {
        secret.derive("HKDF", &hkdf).map(drop)
    });

    if p.is_alg_supported("ML-DSA").is_ok() {
        let key = p.create("ML-DSA", None, 0).expect("ML-DSA");
        key.set_str("ParameterSetName", "65").expect("set");
        key.finalize().expect("finalize");
        let message = bytes(32, 9);
        let sig = key.sign(NULL, &message, 0).expect("sign");
        bench(&mut rows, "ML-DSA-65 sign", n, || {
            key.sign(NULL, &message, 0).map(drop)
        });
        bench(&mut rows, "ML-DSA-65 verify", n, || {
            key.verify(NULL, &message, &sig, 0)
        });
    }
    if p.is_alg_supported("ML-KEM").is_ok() {
        let key = p.create("ML-KEM", None, 0).expect("ML-KEM");
        key.set_str("ParameterSetName", "768").expect("set");
        key.finalize().expect("finalize");
        let (_, ciphertext) = key.encapsulate().expect("encapsulate");
        bench(&mut rows, "ML-KEM-768 encapsulate", n, || {
            key.encapsulate().map(drop)
        });
        bench(&mut rows, "ML-KEM-768 decapsulate", n, || {
            key.decapsulate(&ciphertext).map(drop)
        });
    }

    // Scaling: threads sharing one provider and key handle.
    let (ph, sign_key, aes_key) = (p.h, p256.h, aes.h);
    let plain = bytes(4096, 3);
    let aes_4k = aes
        .encrypt(CipherInfo::new(&IV, false).ptr(), &plain, PAD_CIPHER)
        .is_ok();
    let sign_threads = if wanted("ECDSA P-256 sign, shared") {
        &THREADS[..]
    } else {
        &[]
    };
    for &threads in sign_threads {
        rows.push(time_threads(
            "ECDSA P-256 sign, shared handle",
            threads,
            n,
            || {
                let mut sig = [0u8; 64];
                let mut len = 0u32;
                call!(SignHash(
                    ph,
                    sign_key,
                    NULL,
                    d32.as_ptr(),
                    32,
                    sig.as_mut_ptr(),
                    64,
                    &mut len,
                    0
                ))
                .expect("sign");
            },
        ));
    }
    if aes_4k && wanted("AES-256-CBC 4 KiB, shared") {
        for threads in THREADS {
            rows.push(time_threads(
                "AES-256-CBC 4 KiB, shared handle",
                threads,
                n,
                || {
                    let mut out = vec![0u8; plain.len()];
                    let mut len = 0u32;
                    let info = CipherInfo::new(&IV, false);
                    call!(Encrypt(
                        ph,
                        aes_key,
                        plain.as_ptr(),
                        plain.len() as u32,
                        info.ptr(),
                        out.as_mut_ptr(),
                        out.len() as u32,
                        &mut len,
                        PAD_CIPHER
                    ))
                    .expect("encrypt");
                },
            ));
        }
    }

    bench(&mut rows, "ECDSA P-256 sign, end of run", n, || {
        p256.sign(NULL, &d32, 0).map(drop)
    });

    for name in &names {
        p.open_key(name, 0).expect("open").delete().expect("delete");
    }
    print(mode, &rows);
    let (hits, misses, entries) = testing::key_cache_stats();
    println!("open-key cache: {hits} hits, {misses} misses, {entries} entries held");
    if let Ok(path) = std::env::var("TSRA_KSP_BENCH_OUT") {
        write_json(&path, mode, &rows);
        println!("wrote {path}");
    }
}
