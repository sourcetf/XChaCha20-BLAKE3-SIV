#!/usr/bin/env python3
"""Execute the crate on WebAssembly SIMD128 runtimes and pin its wasm contract.

Called by CI's `wasm32-simd` and `wasm64-simd` jobs (and runnable locally on a
machine with Python 3, Wasmtime and a Rust toolchain that has the wasm targets).
Every check here is blocking: if Wasmtime, clang (for wasm64), rust-lld or a
required toolchain target is missing, the script exits non-zero rather than
reporting a skip.

`--target wasm32-wasip1` runs the crate's real unit tests and behaviour suites
under Wasmtime's WASI preview1 sandbox, checks `pure` on a runtime with SIMD
disabled, verifies bare `wasm32-unknown-unknown` builds (SIMD, `pure`,
`--no-default-features`), and pins the documented failure of `rng` on bare
`wasm32-unknown-unknown` (`getrandom` 0.4 backend requirement).

`--target wasm64-unknown-unknown` builds and runs a `no_std` `cdylib` probe of
this crate (plus `blake3::platform::Platform::detect().simd_degree()`) with
nightly `-Z build-std`, checking published KATs from `tests/vectors_v06.txt`,
round-trips, in-place equality and forgery/wrong-key rejection. It runs three
backends: clang SIMD (`simd_degree == 4`), a missing/non-SIMD C compiler (must
fall back to portable scalar, `simd_degree == 1`), and `pure` (`simd_degree == 1`).
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Tests that read `CARGO_MANIFEST_DIR` on the host or spawn host-specific thread
# stacks. They run natively on every host job in CI; under WASI's sandbox they
# are not portable execution tests (WASI threads have their own stack model, and
# host absolute paths such as `C:\\...` or `/home/runner/...` are outside the
# preopened directory).
WASI_SKIP = [
    "--skip", "the_reported_stack_requirement_is_sufficient",
]
UNIT_FEATURES = "ultra,v04,v05,v06"
# Integration targets whose tests all execute inside the WASI sandbox.
WASI_TARGETS_ALL = [
    ("ultra", None),
    ("v04", None),
    ("v05", None),
    ("v06", None),
    ("decision", None),
    ("decision_scope", None),
    ("differential_reference", None),
    ("variable_latency", None),
    ("blake3_fork_equivalence", ["--skip", "the_vendored_fork_is_wired_in_by_path"]),
    ("counter_range", ["--skip", "every_source_file_is_scanned"]),
    ("security", ["--skip", "every_source_file_is_accounted_for"]),
]
WASI_MASKING_TARGETS = [
    ("masking", None),
    ("locked", None),
    ("mac_commitment", None),
    ("plaintext_drop", None),
    ("plaintext_wipe", None),
    ("encrypt_fault", None),
]


def run(cmd: list[str], *, env: dict[str, str] | None = None, cwd: Path | None = None,
        expect_ok: bool = True, timeout: int = 900) -> subprocess.CompletedProcess[str]:
    print("+", " ".join(cmd), flush=True)
    proc = subprocess.run(
        cmd, env=env, cwd=cwd or ROOT, capture_output=True, text=True, timeout=timeout
    )
    out = proc.stdout + proc.stderr
    print(out, end="", flush=True)
    if expect_ok and proc.returncode != 0:
        raise RuntimeError(f"command failed (exit {proc.returncode}): {' '.join(cmd)}")
    return proc


def check_log_non_vacuous(log: str, label: str) -> int:
    """Count `N passed; 0 failed` summaries and refuse any `0 passed` target."""
    clean = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", log).replace("\r", "")
    summaries = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed;", clean)
    if not summaries:
        raise RuntimeError(f"{label}: no `test result:` summary lines found; nothing ran")
    total = 0
    for passed_s, failed_s in summaries:
        passed, failed = int(passed_s), int(failed_s)
        if passed == 0 or failed != 0:
            raise RuntimeError(f"{label}: bad summary `{passed} passed; {failed} failed`")
        total += passed
    if "Running" not in clean and "running " not in clean:
        raise RuntimeError(f"{label}: log has no test-binary run lines")
    print(f"[wasm_check] {label}: {total} tests passed across {len(summaries)} harness(es)")
    return total


def run_cargo_test(cargo_cmd: list[str], wasmtime: str, extra_features: str | None,
                   targets: list[tuple[str, list[str] | None]], wasm_flags: str,
                   label: str) -> int:
    env = os.environ.copy()
    # libtest's CARGO_TARGET_*_RUNNER string is split on whitespace, so pass the
    # runner via Cargo's config `target.<triple>.runner = [...]` (argv array, no
    # whitespace splitting on paths with spaces).
    exe_q = wasmtime.replace("\\", "\\\\").replace('"', '\\"')
    args_q = "".join(f', "{w}"' for w in ["run", "--wasm", wasm_flags, "--dir", ".::."])
    config_arg = f'target.wasm32-wasip1.runner=["{exe_q}"{args_q}]'
    env.pop("CARGO_TARGET_WASM32_WASIP1_RUNNER", None)
    cmd = cargo_cmd + [
        "test", "--locked", "--release", "--target", "wasm32-wasip1",
        "--config", config_arg,
    ]
    if not targets:
        cmd.append("--lib")
    else:
        for t, _ in targets:
            cmd.extend(["--test", t])
    if extra_features:
        cmd.extend(["--features", extra_features])
    cmd.append("--")
    cmd.extend(["--test-threads", "1", *WASI_SKIP])
    for _, extra in targets:
        if extra:
            cmd.extend(extra)
    proc = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=1800)
    out = proc.stdout + proc.stderr
    print(out, end="", flush=True)
    if proc.returncode != 0:
        raise RuntimeError(f"{label}: cargo test failed with exit {proc.returncode}")
    return check_log_non_vacuous(out, label)


def check_wasm32(cargo_cmd: list[str], wasmtime: str, work: Path) -> None:
    # 1. Behaviour suites on wasm32-wasip1 (SIMD enabled in Wasmtime).
    run_cargo_test(
        cargo_cmd, wasmtime, UNIT_FEATURES, [], "simd",
        "wasm32-wasip1 unit tests (ultra,v04,v05,v06)"
    )
    run_cargo_test(
        cargo_cmd, wasmtime, UNIT_FEATURES, WASI_TARGETS_ALL, "simd",
        "wasm32-wasip1 integration suites"
    )
    run_cargo_test(
        cargo_cmd, wasmtime, "ultra,masking,v04,v05,v06", WASI_MASKING_TARGETS, "simd",
        "wasm32-wasip1 masking/locked suites"
    )
    run_cargo_test(
        cargo_cmd, wasmtime, "pure", [], "simd=n,relaxed-simd=n",
        "wasm32-wasip1 `pure` unit tests with SIMD disabled"
    )

    # 2. Bare wasm32-unknown-unknown builds (stable, no WASI needed).
    for label, extra in [
        ("default", []),
        ("hardened+dual-mac", ["--features", "hardened,dual-mac"]),
        ("no-default-features", ["--no-default-features"]),
        ("pure", ["--features", "pure"]),
    ]:
        run(cargo_cmd + [
            "check", "--locked", "--lib", "--target", "wasm32-unknown-unknown", *extra,
        ])
        print(f"[wasm_check] bare wasm32 check passed: {label}")

    # 3. `pure` module must load and run with SIMD disabled; default module must
    # NOT load with SIMD disabled (proves v128 instructions really are emitted
    # without relying on global RUSTFLAGS=+simd128 or on byte-pattern guesses).
    probe_dir = work / "bare32"
    make_bare_probe(probe_dir, "wasm32")
    default_wasm = build_bare32_probe(cargo_cmd, probe_dir, None, "simd")
    pure_wasm = build_bare32_probe(cargo_cmd, probe_dir, "xchacha20-blake3-siv/pure", "pure")
    if default_wasm == pure_wasm:
        raise RuntimeError("probe paths collided: SIMD and pure builds share one output file")
    invoke_kat_wasm32(wasmtime, default_wasm, simd_on=True, expect_degree=4)
    # Default module must fail validation with SIMD off.
    proc_nosimd = run([wasmtime, "run", "--wasm", "simd=n,relaxed-simd=n",
                       "--invoke", "check_kat", str(default_wasm)], expect_ok=False)
    if proc_nosimd.returncode == 0:
        raise RuntimeError(
            "default wasm32 module loaded with SIMD disabled: SIMD ChaCha20/BLAKE3 is not active"
        )
    invoke_kat_wasm32(wasmtime, pure_wasm, simd_on=False, expect_degree=1)
    print("[wasm_check] bare wasm32: default module uses v128, `pure` module runs with SIMD off")

    # 4. Pin the documented `rng` contract on bare wasm32: without a host
    # getrandom backend, `rng` (and therefore `ultra`/`masking`) must fail to
    # compile inside getrandom, never silently fall back to weak randomness.
    proc = run(cargo_cmd + [
        "check", "--locked", "--lib", "--target", "wasm32-unknown-unknown", "--features", "rng"
    ], expect_ok=False)
    combined = proc.stdout + proc.stderr
    if proc.returncode == 0 or "The wasm32/64-unknown-unknown are not supported" not in combined:
        raise RuntimeError(
            "expected `cargo check --features rng` on wasm32-unknown-unknown to fail "
            "with getrandom's unsupported-bare-wasm error; if getrandom added a default "
            "backend, update README/Cargo.toml docs and this check deliberately"
        )
    print("[wasm_check] bare wasm32 `rng` correctly refused without a host entropy backend")


def make_bare_probe(work_dir: Path, arch: str) -> None:
    (work_dir / "src").mkdir(parents=True, exist_ok=True)
    if arch == "wasm32":
        target = "wasm32-unknown-unknown"
        b3_features = '["zeroize", "wasm32_simd"]'
    else:
        target = "wasm64-unknown-unknown"
        b3_features = '["zeroize", "wasm32_simd"]'
    manifest = f'''[package]
name = "xsivwasmprobe"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib"]

[dependencies]
xchacha20-blake3-siv = {{ path = "{ROOT.as_posix()}" }}
blake3 = {{ path = "{(ROOT / 'blake3').as_posix()}", default-features = false, features = {b3_features} }}

[patch.crates-io]
subtle = {{ path = "{(ROOT / 'subtle').as_posix()}" }}

[workspace]
'''
    (work_dir / "Cargo.toml").write_text(manifest, encoding="utf-8", newline="\n")
    (work_dir / "src" / "lib.rs").write_text(
        bare_probe_lib_rs(arch), encoding="utf-8", newline="\n"
    )


def bare_probe_lib_rs(arch: str) -> str:
    # Fixed KAT rows come from tests/vectors_v06.txt (key, nonce, formula
    # plaintext[i] = i*37+11, aad[i] = i*91+7), generated by tools/ref_impl.py
    # (independent Python implementation). Cover 128-byte SIMD boundaries,
    # partial blocks, AAD and large tag-hash inputs.
    rows = select_kat_rows()
    rows_rs = "\n".join(
        f'            ({m}, {a}, "{c}", "{t}"),' for (m, a, c, t) in rows
    )
    # A tiny bump allocator over `memory.grow(0, ...)` needs only stable features
    # (no `#[alloc_error_handler]`, which is still unstable on stable Rust; rustc
    # synthesises the default one for cdylib targets).
    # A tiny bump allocator with stable-only Rust: `memory_grow` lives inside
    # `core::arch::wasm64`, which is unstable (`simd_wasm64`) on wasm64, so on
    # wasm64 use a static byte arena instead (16 MiB is plenty for the KAT sizes).
    if arch == "wasm64":
        alloc_impl = """
static mut ARENA: [u8; 16 * 1024 * 1024] = [0; 16 * 1024 * 1024];
unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let base = core::ptr::addr_of_mut!(ARENA) as usize;
        let cur = HEAP_OFF.load(Ordering::SeqCst);
        let aligned = (cur + layout.align() - 1) & !(layout.align() - 1);
        let next = aligned + layout.size().max(1);
        if next > 16 * 1024 * 1024 { return core::ptr::null_mut(); }
        HEAP_OFF.store(next, Ordering::SeqCst);
        (base + aligned) as *mut u8
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}
"""
    else:
        alloc_impl = """
unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align_mask = layout.align() - 1;
        static BASE: AtomicUsize = AtomicUsize::new(0);
        static SIZE: AtomicUsize = AtomicUsize::new(0);
        loop {
            let cur_off = HEAP_OFF.load(Ordering::SeqCst);
            let cur_size = SIZE.load(Ordering::SeqCst);
            let base = if BASE.load(Ordering::SeqCst) == 0 {
                let ret = core::arch::wasm32::memory_grow(0, 256);
                if ret == usize::MAX { return core::ptr::null_mut(); }
                let b = ret * 65536;
                BASE.store(b, Ordering::SeqCst);
                SIZE.store(256 * 65536, Ordering::SeqCst);
                b
            } else {
                BASE.load(Ordering::SeqCst)
            };
            let aligned = (cur_off + align_mask) & !align_mask;
            let next_off = aligned + layout.size().max(1);
            if next_off > cur_size {
                let pages = (layout.size() / 65536) + 64;
                let ret = core::arch::wasm32::memory_grow(0, pages);
                if ret == usize::MAX { return core::ptr::null_mut(); }
                SIZE.store((ret + pages) * 65536 - base, Ordering::SeqCst);
                continue;
            }
            if HEAP_OFF.compare_exchange(cur_off, next_off, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                return (base + aligned) as *mut u8;
            }
        }
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}
"""
    return f'''#![no_std]
extern crate alloc;
use core::alloc::{{GlobalAlloc, Layout}};
use core::sync::atomic::{{AtomicUsize, Ordering}};

struct Bump;
static HEAP_OFF: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static ALLOC: Bump = Bump;
{alloc_impl}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {{
    loop {{ core::hint::spin_loop(); }}
}}

fn check_kat_rows(expect_simd: i32) -> i32 {{
    let deg = blake3::platform::Platform::detect().simd_degree() as i32;
    if expect_simd >= 0 && deg != expect_simd {{
        return 100 + deg;
    }}
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 24];
    hex_bytes("{kat_hex('key')}", &mut key);
    hex_bytes("{kat_hex('nonce')}", &mut nonce);
    let cases: &[(usize, usize, &str, &str)] = &[
{rows_rs}
    ];
    for &(mlen, alen, c_hex, t_hex) in cases {{
        let mut msg = alloc::vec![0u8; mlen];
        let mut aad = alloc::vec![0u8; alen];
        for i in 0..mlen {{ msg[i] = (i * 37 + 11) as u8; }}
        for i in 0..alen {{ aad[i] = (i * 91 + 7) as u8; }}
        let (ct, tag) = match xchacha20_blake3_siv::encrypt(&key, &nonce, &aad, &msg) {{
            Ok(v) => v,
            Err(_) => return 20,
        }};
        if ct.len() != mlen {{ return 21; }}
        if mlen > 0 {{
            let expected: alloc::vec::Vec<u8> = hex_vec(c_hex);
            if ct != expected {{ return 30; }}
        }}
        let expected_tag = hex65(t_hex);
        if tag != expected_tag {{ return 31; }}
        match xchacha20_blake3_siv::decrypt(&key, &nonce, &aad, &ct, &tag) {{
            Ok(pt) => if pt.as_slice() != msg.as_slice() {{ return 40; }},
            Err(_) => return 41,
        }}
        let mut inplace = msg.clone();
        let t2 = match xchacha20_blake3_siv::encrypt_in_place_detached(&key, &nonce, &aad, &mut inplace) {{
            Ok(t) => t,
            Err(_) => return 42,
        }};
        if t2 != tag || inplace != ct {{ return 43; }}
        if xchacha20_blake3_siv::decrypt_in_place_detached(&key, &nonce, &aad, &mut inplace, &t2).is_err() {{
            return 44;
        }}
        if inplace != msg {{ return 45; }}
        let mut bad_ct = ct.clone();
        if !bad_ct.is_empty() {{
            bad_ct[0] ^= 1;
            if xchacha20_blake3_siv::decrypt(&key, &nonce, &aad, &bad_ct, &tag).is_ok() {{
                return 50;
            }}
        }}
        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        if xchacha20_blake3_siv::decrypt(&key, &nonce, &aad, &ct, &bad_tag).is_ok() {{
            return 51;
        }}
        let wrong_key = [0x99u8; 32];
        if xchacha20_blake3_siv::decrypt(&wrong_key, &nonce, &aad, &ct, &tag).is_ok() {{
            return 52;
        }}
    }}
    0
}}

fn hex_vec(s: &str) -> alloc::vec::Vec<u8> {{
    let b = s.as_bytes();
    let mut v = alloc::vec::Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    while i + 1 < b.len() {{
        let hi = (b[i] as char).to_digit(16).unwrap() as u8;
        let lo = (b[i + 1] as char).to_digit(16).unwrap() as u8;
        v.push((hi << 4) | lo);
        i += 2;
    }}
    v
}}
fn hex_bytes(s: &str, out: &mut [u8]) {{
    let b = s.as_bytes();
    let mut i = 0;
    while i < out.len() {{
        let hi = (b[2 * i] as char).to_digit(16).unwrap() as u8;
        let lo = (b[2 * i + 1] as char).to_digit(16).unwrap() as u8;
        out[i] = (hi << 4) | lo;
        i += 1;
    }}
}}
fn hex65(s: &str) -> [u8; 65] {{
    let mut out = [0u8; 65];
    hex_bytes(s, &mut out);
    out
}}

#[no_mangle]
pub extern "C" fn check_kat() -> i32 {{
    check_kat_rows(-1)
}}

#[no_mangle]
pub extern "C" fn check_simd(expect_simd: i32) -> i32 {{
    check_kat_rows(expect_simd)
}}
'''


def kat_text() -> tuple[dict[str, str], list[tuple[int, int, str, str]]]:
    text = (ROOT / "tests" / "vectors_v06.txt").read_text(encoding="utf-8")
    meta = {}
    rows = []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("# key") or s.startswith("# nonce"):
            k, v = s[1:].split("=", 1)
            meta[k.strip()] = v.strip()
        elif s and not s.startswith("#"):
            parts = s.split()
            mlen, alen, c, t = parts[0], parts[1], parts[2], parts[3]
            rows.append((int(mlen), int(alen), c, t))
    return meta, rows


def kat_hex(field: str) -> str:
    meta, _ = kat_text()
    return meta[field]


def select_kat_rows() -> list[tuple[int, int, str, str]]:
    _, rows = kat_text()
    wanted = {0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 255, 256, 1024, 2049}
    selected = [(m, a, c, t) for (m, a, c, t) in rows if m in wanted and (a in (0, m) or m in (0, 1))]
    if len(selected) < 8:
        raise RuntimeError(f"unexpectedly few selected v06 KAT rows: {len(selected)}")
    return selected


def build_bare32_probe(cargo_cmd: list[str], probe_dir: Path, feature: str | None,
                       subdir: str) -> Path:
    target_dir = probe_dir / f"target-{subdir}"
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    # Never inherit global RUSTFLAGS (e.g. +simd128) that would pull v128 into `pure`.
    env.pop("RUSTFLAGS", None)
    for key in list(env):
        if key.startswith("CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS"):
            env.pop(key, None)
    cmd = cargo_cmd + ["build", "--release", "--target-dir", str(target_dir),
                       "--target", "wasm32-unknown-unknown"]
    if feature:
        cmd.extend(["--features", feature])
    run(cmd, env=env, cwd=probe_dir)
    return target_dir / "wasm32-unknown-unknown" / "release" / "xsivwasmprobe.wasm"


def invoke_kat_wasm32(wasmtime: str, wasm: Path, *, simd_on: bool, expect_degree: int) -> None:
    flag = "simd" if simd_on else "simd=n,relaxed-simd=n"
    out = subprocess.check_output(
        [wasmtime, "run", "--wasm", flag, "--invoke", "check_simd", str(wasm), str(expect_degree)],
        stderr=subprocess.DEVNULL, text=True, timeout=120,
    ).strip()
    if out != "0":
        raise RuntimeError(
            f"{wasm} check_simd({expect_degree}) returned {out!r} (expected 0: KAT mismatch or "
            f"BLAKE3 simd_degree did not equal {expect_degree})"
        )


def find_lld_for_rustc(rustc_bin: str) -> str:
    r = subprocess.check_output([rustc_bin, "-vV"], text=True)
    host = re.search(r"^host: (\S+)$", r, re.M).group(1)
    sysroot = subprocess.check_output([rustc_bin, "--print", "sysroot"], text=True).strip()
    exe = ".exe" if os.name == "nt" else ""
    lld = Path(sysroot) / "lib" / "rustlib" / host / "bin" / f"rust-lld{exe}"
    if not lld.is_file():
        raise RuntimeError(f"rust-lld not found at {lld}")
    return str(lld)


def check_wasm64(cargo_cmd: list[str], rustc_bin: str, wasmtime: str, clang: str | None,
                 work: Path) -> None:
    lld = find_lld_for_rustc(rustc_bin)
    probe_dir = work / "bare64"
    make_bare_probe(probe_dir, "wasm64")

    env_base = os.environ.copy()
    env_base.pop("RUSTFLAGS", None)
    env_base["RUSTC"] = rustc_bin
    env_base["CARGO_TARGET_DIR"] = str(probe_dir / "target")
    rustflags = " ".join([
        f"-C linker={lld}",
        "-C linker-flavor=wasm-ld",
        "-C link-arg=--no-entry",
        "-C link-arg=--export=check_kat",
        "-C link-arg=--export=check_simd",
        "-C link-arg=-z",
        "-C link-arg=stack-size=4194304",
    ])
    env_base["CARGO_TARGET_WASM64_UNKNOWN_UNKNOWN_RUSTFLAGS"] = rustflags

    def build_and_run(label: str, cc_value: str | None, features: str | None,
                      expect_degree: int, must_need_simd: bool, subdir: str) -> Path:
        env = dict(env_base)
        # Ensure cargo/rustc resolve from the chosen toolchain when not on PATH.
        env["PATH"] = str(Path(rustc_bin).parent) + os.pathsep + env.get("PATH", "")
        if cc_value is not None:
            env["CC"] = cc_value
            env["CC_wasm64_unknown_unknown"] = cc_value
        else:
            env.pop("CC", None)
            env.pop("CC_wasm64_unknown_unknown", None)
        td = probe_dir / f"target-{subdir}"
        env["CARGO_TARGET_DIR"] = str(td)
        cmd = cargo_cmd + [
            "build", "-Z", "build-std=core,alloc,compiler_builtins",
            "--target-dir", str(td), "--target", "wasm64-unknown-unknown", "--release",
        ]
        if features:
            cmd.extend(["--features", features])
        run(cmd, env=env, cwd=probe_dir)
        wasm = td / "wasm64-unknown-unknown" / "release" / "xsivwasmprobe.wasm"
        if not wasm.is_file():
            raise RuntimeError(f"{label}: expected wasm module not produced at {wasm}")
        for simd_on in ([True, False] if not must_need_simd else [True]):
            flag = "simd" if simd_on else "simd=n,relaxed-simd=n"
            args = [
                wasmtime, "run", "--wasm", "memory64", "--wasm", flag,
                "--invoke", "check_simd", str(wasm), str(expect_degree),
            ]
            out = subprocess.run(args, capture_output=True, text=True, timeout=180)
            stdout = out.stdout.strip()
            print(f"[wasm_check] wasm64 {label} (runtime simd={simd_on}) -> stdout={stdout!r} rc={out.returncode}")
            if not simd_on and must_need_simd:
                if out.returncode == 0:
                    raise RuntimeError(f"{label}: SIMD module loaded with Wasmtime SIMD disabled")
                continue
            if out.returncode != 0 or stdout != "0":
                raise RuntimeError(
                    f"{label} failed (simd_on={simd_on}): expected stdout '0', got {stdout!r} "
                    f"(rc={out.returncode}, stderr: {out.stderr[-400:]})"
                )
        return wasm

    # 1. clang with -msimd128: both BLAKE3 (simd_degree == 4) and this crate's C
    # ChaCha20 SIMD kernels must be active, and outputs must match the KATs.
    if clang is not None and Path(clang).is_file():
        cc_clang = clang
    else:
        cc_clang = "clang"
        # Verify clang really exists before trusting the default feature gate.
        probe = subprocess.run([cc_clang, "--version"], capture_output=True, text=True)
        if probe.returncode != 0:
            raise RuntimeError("clang is required for the wasm64 SIMD probe (set --clang)")
    build_and_run("wasm64 SIMD (clang)", cc_clang, None, 4, True, "simd")

    # 2. A compiler that does not exist must trigger graceful scalar fallback
    # (both our ChaCha20 `build.rs` and BLAKE3's `build.rs`), not a build failure,
    # and the resulting module must contain zero v128 instructions (it loads and
    # passes all KATs with Wasmtime's SIMD proposal disabled) and produce the
    # exact same wire bytes (`simd_degree == 1`).
    build_and_run(
        "wasm64 fallback (no C compiler)", str(work / "nonexistent-clang.exe"),
        None, 1, False, "fallback",
    )

    # 3. `pure` overrides SIMD even when clang IS available.
    build_and_run(
        "wasm64 pure (overrides clang)", cc_clang,
        "xchacha20-blake3-siv/pure", 1, False, "pure",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, choices=["wasm32-wasip1", "wasm64-unknown-unknown"])
    parser.add_argument("--wasmtime", default="wasmtime", help="wasmtime binary (default: wasmtime on PATH)")
    parser.add_argument("--cargo", default=None, help="cargo command prefix (e.g. 'cargo +nightly')")
    parser.add_argument("--rustc", default=None, help="rustc binary (used for wasm64 build-std)")
    parser.add_argument("--clang", default=None, help="clang binary with -msimd128 support (wasm64)")
    parser.add_argument("--keep-work", default=None, help="directory for temporary probes (default: system temp, cleaned up)")
    args = parser.parse_args()

    wasmtime = args.wasmtime
    wt_path = shutil.which(wasmtime) if not os.path.isfile(wasmtime) else wasmtime
    if not wt_path:
        print(f"error: wasmtime not found ({wasmtime})", file=sys.stderr)
        return 1

    cargo_cmd = args.cargo.split() if args.cargo else [shutil.which("cargo") or "cargo"]
    # `+toolchain` overrides are a rustup-proxy feature. In GitHub Actions,
    # `dtolnay/rust-toolchain` prepends a direct symlink to the toolchain's cargo
    # binary on PATH, which rejects `cargo +nightly` ("no such command: +nightly").
    # Rewrite `<cargo> +toolchain` to `rustup run <toolchain> <cargo>` so it works
    # through both rustup proxies and direct toolchain cargo binaries.
    if len(cargo_cmd) == 2 and cargo_cmd[1].startswith("+"):
        toolchain = cargo_cmd[1][1:]
        cargo_cmd = ["rustup", "run", toolchain, cargo_cmd[0]]

    # Keep scratch build directories off the repository so `git status` stays clean.
    if args.keep_work:
        work = Path(args.keep_work)
        work.mkdir(parents=True, exist_ok=True)
        cleanup = False
    else:
        tmp = tempfile.mkdtemp(prefix="xsiv-wasm-check-")
        work = Path(tmp)
        cleanup = True

    try:
        if args.target == "wasm32-wasip1":
            check_wasm32(cargo_cmd, wt_path, work)
        else:
            rustc_bin = args.rustc or find_toolchain_rustc(cargo_cmd)
            clang = args.clang or shutil.which("clang")
            check_wasm64(cargo_cmd, rustc_bin, wt_path, clang, work)
    finally:
        if cleanup:
            shutil.rmtree(work, ignore_errors=True)
    print(f"[wasm_check] ALL {args.target} checks passed.")
    return 0


def find_toolchain_rustc(cargo_cmd: list[str]) -> str:
    sysroot = subprocess.check_output(cargo_cmd + ["rustc", "--", "--print", "sysroot"], text=True).strip()
    exe = "rustc.exe" if os.name == "nt" else "rustc"
    p = Path(sysroot) / "bin" / exe
    if not p.is_file():
        raise RuntimeError(f"rustc not found under sysroot {sysroot}")
    return str(p)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001 - CI gate reports a concise error and exits 1
        print(f"::error::{exc}", file=sys.stderr)
        sys.exit(1)
