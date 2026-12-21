//! Differential tests for the vendored BLAKE3 fork.
//!
//! The fork's `Platform::hash_many` sends complete SIMD groups to the widest kernel and
//! sub-group tails to safe kernels: AVX-512 peels an 8-wide `hash8` group before the
//! final 1..=7 inputs go to SSE2/SSE4.1, all of whose loads end at the block's last
//! byte. The original tail path over-read the last 64-byte block at +16/+32/+48; the
//! Linux `hash_many_tail_does_not_cross_a_guard_page` test puts inputs against a
//! `PROT_NONE` page, and the output comparisons below use distinct bytes per input and
//! check every counter mode and both input widths.
//!
//! `Platform::xof_many`'s multi-block path is also forced through the documented Rust
//! construction in the fork (the unix AVX-512 assembly does not zero-extend
//! `block_len`/`flags`). Its expected bytes are built here from `compress_xof`, one
//! block at a time, so the comparison does not call the loop under test on both sides.

use blake3::hazmat::{left_subtree_len, HasherExt};
use blake3::platform::Platform;
use blake3::{Hasher, IncrementCounter};

/// Every backend this host can actually execute, not only `detect()`'s widest one.
/// The fork's routing differs per backend (`hash16`/`hash8`/`hash4`/`hash1`), and a
/// runner whose CPU has AVX-512 would otherwise leave the AVX2 and SSE routes untested.
fn platforms_to_test() -> Vec<Platform> {
    // The `extend`s below are all target- or feature-gated, so on a target with no
    // backend to add (anything but x86/x86_64) the binding is never mutated and
    // `cargo check --target <other>` reported the unused `mut`. Allowed only there.
    #[cfg_attr(
        not(any(target_arch = "x86", target_arch = "x86_64")),
        allow(unused_mut)
    )]
    let mut platforms = vec![Platform::portable(), Platform::detect()];
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        platforms.extend(
            [Platform::sse2(), Platform::sse41(), Platform::avx2()]
                .into_iter()
                .flatten(),
        );
    }
    // AVX-512 is deliberately not added by name here: `Platform::detect()` above already
    // returns the AVX-512 kernel whenever it is both compiled in and executable on this
    // host (it is the widest case `detect` checks first), so a `Platform::avx512()` entry
    // would never add a backend that `detect()` did not already include. Naming it also
    // broke the build in the supported no-C-compiler fallback: that constructor only exists
    // under `#[cfg(blake3_avx512_ffi)]`, which the fork's build script omits when it falls
    // back to the portable Rust backends, while the test's `not(feature = "pure")` gate does
    // not track that (BLAKE3 can fall back with `pure` off, e.g. on a host with no C
    // compiler). The 8-wide AVX-512 peel is still exercised on every host that can run it,
    // through `detect()`.
    platforms
}

#[test]
fn reset_clears_the_hazmat_input_offset() {
    let mut hasher = Hasher::new();
    hasher.set_input_offset(blake3::CHUNK_LEN as u64);
    hasher.reset();
    hasher.update(b"abc");
    assert_eq!(
        hasher.finalize().as_bytes(),
        blake3::hash(b"abc").as_bytes(),
        "reset left initial_chunk_counter behind (upstream D-04)"
    );
}

#[test]
fn left_subtree_len_is_total_at_u64_max() {
    assert_eq!(
        left_subtree_len(u64::MAX),
        1u64 << 63,
        "u64::MAX + 1 overflowed in left_subtree_len (upstream D-05)"
    );
}

/// The fork routes sub-group tails differently by width: 64-byte parent blocks and
/// 1 KiB chunks both use safe kernels for 1..=15 inputs, and complete groups keep the
/// widest dispatcher. Every input has distinct bytes, so a kernel that reads the wrong
/// lane (or returns `inputs[0]`'s CV for every lane) cannot pass by matching a shared
/// constant buffer.
fn check_hash_many_tail<const N: usize>(platform: Platform, last_n: usize) {
    let key = [0x0102_0304u32; 8];

    for n in 0..=last_n {
        let arrays: Vec<[u8; N]> = (0..n)
            .map(|lane| [lane.wrapping_mul(7).wrapping_add(3) as u8; N])
            .collect();
        let inputs: Vec<&[u8; N]> = arrays.iter().collect();
        for (increment, mode) in [(IncrementCounter::Yes, "Yes"), (IncrementCounter::No, "No")] {
            let mut got = vec![0u8; n * 32];
            let mut want = vec![0u8; n * 32];
            platform.hash_many(&inputs, &key, 7, increment, 0x11, 0x22, 0x33, &mut got);
            Platform::portable()
                .hash_many(&inputs, &key, 7, increment, 0x11, 0x22, 0x33, &mut want);
            assert_eq!(
                got, want,
                "hash_many diverged from portable on {platform:?} at N={N}, n={n}, counter mode {mode}"
            );
        }
    }
}

#[test]
fn hash_many_tail_matches_portable() {
    for platform in platforms_to_test() {
        check_hash_many_tail::<64>(platform, 40);
        check_hash_many_tail::<1024>(platform, 40);
    }
}

/// Build the expected XOF stream one block at a time from `compress_xof`.
///
/// Calling `Platform::portable().xof_many` as the reference is tautological: both
/// `xof_many` calls take the same multi-block loop in `platform.rs`, so a wrong block
/// counter inside that loop would appear on both sides. `compress_xof` is the
/// per-block primitive and takes the counter explicitly.
fn expected_xof(
    cv: &[u32; 8],
    block: &[u8; 64],
    block_len: u8,
    counter: u64,
    flags: u8,
    len: usize,
) -> Vec<u8> {
    let mut want = vec![0u8; len];
    for (index, chunk) in want.chunks_mut(64).enumerate() {
        let produced = Platform::portable().compress_xof(
            cv,
            block,
            block_len,
            counter.wrapping_add(index as u64),
            flags,
        );
        chunk.copy_from_slice(&produced[..chunk.len()]);
    }
    want
}

#[test]
fn xof_many_multiblock_matches_independent_blocks() {
    let cv = [0x0102_0304u32; 8];
    let block = [0x5Au8; 64];
    for platform in platforms_to_test() {
        for blocks in 1..=4usize {
            let mut got = vec![0u8; blocks * 64];
            platform.xof_many(&cv, &block, 64, 9, 0x44, &mut got);
            let want = expected_xof(&cv, &block, 64, 9, 0x44, got.len());
            assert_eq!(
                got, want,
                "xof_many diverged on {platform:?} at {blocks} block(s)"
            );
        }
    }
}

/// The safe API accepts a short output slice. The single-block AVX-512 path wrote a
/// whole 64-byte block for a 1..=63-byte request in release (the `debug_assert` was
/// compiled out), up to 63 bytes past the caller's slice. The fork computes the
/// partial block through `compress_xof`; this test canaries the write and checks the
/// stream against independently computed blocks for every length.
#[test]
fn xof_many_short_output_stays_in_bounds_and_matches_independent_blocks() {
    let cv = [0x0102_0304u32; 8];
    let block = [0x5Au8; 64];

    for platform in platforms_to_test() {
        for len in 1..64usize {
            let mut backing = [0xAAu8; 64];
            platform.xof_many(&cv, &block, 64, 9, 0x44, &mut backing[..len]);
            assert!(
                backing[len..].iter().all(|&b| b == 0xAA),
                "xof_many on {platform:?} wrote past a {len}-byte output slice"
            );
        }

        for len in 0..=130usize {
            let mut got = vec![0u8; len];
            platform.xof_many(&cv, &block, 64, 9, 0x44, &mut got);
            let want = expected_xof(&cv, &block, 64, 9, 0x44, len);
            assert_eq!(
                got, want,
                "short xof_many diverged on {platform:?} at len={len}"
            );
        }
    }
}

/// The fork's tail policy must be safe at a real page boundary, on Linux.
///
/// `tests/blake3_fork_equivalence.rs`'s output comparisons cannot see an over-read:
/// the original AVX2/AVX-512 tails produced correct values while reading past the
/// 64-byte block. This test puts the input block at the end of a page and `mprotect`s
/// the next page `PROT_NONE`; a single byte past the block faults the test process.
/// It covers both input widths and the 8-wide AVX-512 peel plus the 1..=7 SSE tail.
#[cfg(target_os = "linux")]
#[test]
fn hash_many_tail_does_not_cross_a_guard_page() {
    use std::alloc::{alloc, dealloc, Layout};

    let page = 4096usize;
    let layout = Layout::from_size_align(2 * page, page).expect("layout");
    // SAFETY: `layout` is a valid two-page allocation; the first page is initialised
    // before any reference is formed, and the second is made inaccessible only while
    // the calls below run, which never dereference it unless the kernel is buggy.
    unsafe {
        let base = alloc(layout);
        assert!(!base.is_null(), "two-page allocation failed");
        core::ptr::write_bytes(base, 0xA5, page);
        let guard = base.add(page);
        assert_eq!(
            libc::mprotect(guard.cast(), page, libc::PROT_NONE),
            0,
            "mprotect(PROT_NONE) failed"
        );

        let key = [0x0102_0304u32; 8];
        let mut out = [0u8; 40 * 32];

        // 64-byte parent blocks: the sizes that faulted with the original AVX2/AVX-512
        // tails. On AVX-512, 8 and 15 exercise the hash8 peel and the SSE remainder.
        for platform in platforms_to_test() {
            for &n in &[1usize, 2, 3, 4, 5, 6, 7, 8, 15, 16, 17, 23, 24, 31, 32, 40] {
                let block: &[u8; 64] = &*guard.sub(64).cast::<[u8; 64]>();
                let inputs = vec![block; n];
                platform.hash_many(
                    &inputs,
                    &key,
                    0,
                    IncrementCounter::Yes,
                    0,
                    0,
                    0,
                    &mut out[..n * 32],
                );
            }
        }

        // 1 KiB chunks: the same tail routing, with the last block's +48-byte load
        // ending at the guard page.
        for platform in platforms_to_test() {
            for &n in &[1usize, 2, 3, 4, 5, 8, 9, 15, 16] {
                let block: &[u8; 1024] = &*guard.sub(1024).cast::<[u8; 1024]>();
                let inputs = vec![block; n];
                platform.hash_many(
                    &inputs,
                    &key,
                    7,
                    IncrementCounter::No,
                    0x11,
                    0x22,
                    0x33,
                    &mut out[..n * 32],
                );
            }
        }

        assert_eq!(
            libc::mprotect(guard.cast(), page, libc::PROT_READ | libc::PROT_WRITE),
            0,
            "mprotect restore failed"
        );
        dealloc(base, layout);
    }
}

/// The same guard-page witness on Windows, where the original D-01 fault was first
/// reproduced. The Linux test's `mprotect` is not available there, so this uses
/// `VirtualAlloc`/`VirtualProtect` from kernel32 in a self-contained test.
#[cfg(target_os = "windows")]
#[test]
fn hash_many_tail_does_not_cross_a_guard_page_windows() {
    use core::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn VirtualAlloc(
            lpaddress: *mut c_void,
            dwsize: usize,
            flallocationtype: u32,
            flprotect: u32,
        ) -> *mut c_void;
        fn VirtualProtect(
            lpaddress: *mut c_void,
            dwsize: usize,
            flnewprotect: u32,
            lpfloldprotect: *mut u32,
        ) -> i32;
        fn VirtualFree(lpaddress: *mut c_void, dwsize: usize, dwfreetype: u32) -> i32;
    }

    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_NOACCESS: u32 = 0x01;
    let page = 4096usize;

    // SAFETY: `VirtualAlloc` returns a two-page region or null (checked). The first
    // page is written before references are formed; the second is made inaccessible
    // only for the duration of the calls, and the region is released exactly once.
    unsafe {
        let base = VirtualAlloc(
            core::ptr::null_mut(),
            2 * page,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        assert!(!base.is_null(), "VirtualAlloc failed");
        core::ptr::write_bytes(base.cast::<u8>(), 0xA5, page);
        let guard = base.cast::<u8>().add(page);
        let mut old = 0u32;
        assert_ne!(
            VirtualProtect(guard.cast(), page, PAGE_NOACCESS, &mut old),
            0,
            "VirtualProtect(PAGE_NOACCESS) failed"
        );

        let key = [0x0102_0304u32; 8];
        let mut out = [0u8; 40 * 32];
        for platform in platforms_to_test() {
            for &n in &[1usize, 2, 3, 4, 5, 6, 7, 8, 15, 16, 17, 23, 24, 31, 32, 40] {
                let block: &[u8; 64] = &*guard.sub(64).cast::<[u8; 64]>();
                let inputs = vec![block; n];
                platform.hash_many(
                    &inputs,
                    &key,
                    0,
                    IncrementCounter::Yes,
                    0,
                    0,
                    0,
                    &mut out[..n * 32],
                );
            }
            for &n in &[1usize, 2, 3, 4, 5, 8, 9, 15, 16] {
                let block: &[u8; 1024] = &*guard.sub(1024).cast::<[u8; 1024]>();
                let inputs = vec![block; n];
                platform.hash_many(
                    &inputs,
                    &key,
                    7,
                    IncrementCounter::No,
                    0x11,
                    0x22,
                    0x33,
                    &mut out[..n * 32],
                );
            }
        }

        assert_ne!(VirtualFree(base, 0, MEM_RELEASE), 0, "VirtualFree failed");
    }
}

/// `hash_many` must match the assembly's silent wrap at `u64::MAX`.
///
/// The portable and Rust-SIMD implementations used `counter += 1`, which panics in a
/// debug build at the end of the counter space while the C/assembly kernels wrap. The
/// public `Platform::hash_many` counter is caller-supplied, so this is reachable with
/// the hazmat API even though the crate's own callers start at zero.
#[test]
fn hash_many_counter_wraps_at_u64_max() {
    let key = [0x0102_0304u32; 8];

    let arrays64: Vec<[u8; 64]> = (0u8..17)
        .map(|lane| [lane.wrapping_mul(11).wrapping_add(5); 64])
        .collect();
    for platform in platforms_to_test() {
        for n in [1usize, 2, 3, 4, 8, 17] {
            let inputs: Vec<&[u8; 64]> = arrays64[..n].iter().collect();
            let mut got = vec![0u8; n * 32];
            let mut want = vec![0u8; n * 32];
            platform.hash_many(
                &inputs,
                &key,
                u64::MAX,
                IncrementCounter::Yes,
                0,
                0,
                0,
                &mut got,
            );
            Platform::portable().hash_many(
                &inputs,
                &key,
                u64::MAX,
                IncrementCounter::Yes,
                0,
                0,
                0,
                &mut want,
            );
            assert_eq!(
                got, want,
                "64-byte counter wrap diverged on {platform:?} at n={n}"
            );
        }

        let arrays1024: Vec<[u8; 1024]> = (0u8..16)
            .map(|lane| [lane.wrapping_mul(13).wrapping_add(7); 1024])
            .collect();
        for n in [1usize, 2, 4, 5, 8, 16] {
            let inputs: Vec<&[u8; 1024]> = arrays1024[..n].iter().collect();
            let mut got = vec![0u8; n * 32];
            let mut want = vec![0u8; n * 32];
            platform.hash_many(
                &inputs,
                &key,
                u64::MAX,
                IncrementCounter::Yes,
                0,
                0,
                0,
                &mut got,
            );
            Platform::portable().hash_many(
                &inputs,
                &key,
                u64::MAX,
                IncrementCounter::Yes,
                0,
                0,
                0,
                &mut want,
            );
            assert_eq!(
                got, want,
                "1 KiB counter wrap diverged on {platform:?} at n={n}"
            );
        }
    }
}

/// `Platform::hash_many` is a safe function whose only length control is the const
/// generic `N`. Every kernel reads whole 64-byte blocks, and the AVX2/AVX-512 assembly
/// over-reads when `N = 0`, so a full SIMD group of empty inputs used to reach the
/// kernels and read past each slice (upstream 1.8.9 adds the same assertion). The
/// guard-page tests below cover non-zero widths; this is the `N = 0` case.
#[test]
#[should_panic(expected = "at least one block")]
fn hash_many_rejects_zero_byte_inputs() {
    let empty: [u8; 0] = [];
    let degree = Platform::detect().simd_degree();
    let inputs: Vec<&[u8; 0]> = (0..degree).map(|_| &empty).collect();
    let mut out = vec![0u8; degree * 32];
    Platform::detect().hash_many(
        &inputs,
        &[0u32; 8],
        0,
        IncrementCounter::Yes,
        0,
        0,
        0,
        &mut out,
    );
}

/// The vendored fork must be reached through a `path` dependency edge, not resolved from
/// crates.io under the same name and version.
///
/// `build.rs` guards the *output* of `cargo package` by requiring `blake3/Cargo.toml` to
/// exist. That check cannot see the other failure mode: dropping `path = "blake3"` from the
/// dependency leaves the directory in the tree, so the guard passes and `cargo build`
/// silently links unpatched registry BLAKE3 1.8.7. Measured on this tree: with both `path`
/// keys removed, `cargo build --offline` succeeds (`Compiling blake3 v1.8.7`, no path
/// suffix) and only the tests in this file fail -- a run that selects other targets, or a
/// consumer that runs only its own tests, would not notice.
///
/// The manifest is parsed structurally rather than substring-matched, because a
/// `path = "blake3"` inside a comment or a reformatted inline table must not satisfy the
/// check -- the same reason `build.rs` moved away from substring matching. Negative
/// controls: deleting either `path = "blake3"`, changing its value, or moving the entry to
/// a non-dependency section all fail here.
#[test]
fn the_vendored_fork_is_wired_in_by_path() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));

    // Primary, and deliberately *independent* of the parser below: `cargo metadata` is the
    // resolver itself, so it cannot be fooled by a comment, a reformatted inline table or a
    // spelling this file's scanner does not know. A `path` dependency has `source: null`;
    // a registry dependency carries `source: "registry+…"`.
    //
    // `--no-deps` is load-bearing, and it is what makes this deterministic. Without it,
    // `cargo metadata` reads the manifest of *every* package in the resolved graph --
    // including the bench-only `criterion` tree -- so each of those crates has to be in the
    // local registry cache, and the same command then passes on a warm cache and fails
    // offline on a cold one. Measured in CI: a fresh test-matrix leg could not download
    // `crunchy v0.2.4` (via `criterion` -> `half`), so this assertion failed while every
    // other target in the same leg passed. With `--no-deps` cargo reads this workspace's
    // own manifest and nothing else, and both `blake3` edges are still reported -- as
    // *dependency* objects of this package, which is the form matched below.
    let metadata = std::process::Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--locked",
            "--offline",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
        ])
        .arg(root.join("Cargo.toml"))
        .output()
        .expect("`cargo metadata` must be runnable from a test (CARGO is always set)");
    assert!(
        metadata.status.success(),
        "`cargo metadata --locked --offline --no-deps` failed: {}",
        String::from_utf8_lossy(&metadata.stderr)
    );
    let json = String::from_utf8(metadata.stdout).expect("metadata is UTF-8");
    // A dependency object is `{"name":"blake3","source":…}`. A vendored fork is excluded
    // from the workspace, so a *package* object for it (`"name":"blake3","version"`) does
    // not appear under `--no-deps` at all: every match below is one of this crate's own
    // edges, and there are exactly two of them (normal + dev).
    fn dependency_sources(json: &str, name: &str) -> Vec<String> {
        let needle = format!("\"name\":\"{name}\",\"source\":");
        let mut sources = Vec::new();
        for part in json.split(&needle).skip(1) {
            let value = part.trim_start();
            if value.starts_with("null") {
                sources.push("<path>".to_string());
            } else {
                let end = value.find(',').unwrap_or(value.len());
                sources.push(value[..end].trim().trim_matches('"').to_string());
            }
        }
        sources
    }

    // Secondary, and cheap: the manifest text, with whole-line comments skipped. It is
    // *not* the oracle -- the metadata above is -- but it fails with a message that names
    // the entry, and it is what catches the case where `cargo metadata` itself would refuse
    // to run. Both matter: the first version of this test was this parser alone, and a
    // trailing `# path = "blake3"` comment satisfied it (measured).
    //
    // Limit, stated rather than implied: `dependency_entries` skips only comments that
    // occupy a whole line, so a *trailing* comment on a real `[dependencies]` line is not
    // removed. That is why this is not the oracle: the `cargo metadata` check above is
    // authoritative, and a trailing comment could only make this parser *see* an entry
    // that is not there, which the metadata check would already have failed on.
    let manifest = std::fs::read_to_string(root.join("Cargo.toml"))
        .expect("the parent manifest must be readable");
    let entries = dependency_entries(&manifest);

    for (name, expected_edges, upstream) in [
        ("blake3", 2usize, "BLAKE3 1.8.7"),
        ("subtle", 3usize, "subtle 2.6.1"),
    ] {
        let sources = dependency_sources(&json, name);
        assert_eq!(
            sources.len(),
            expected_edges - usize::from(name == "subtle"),
            "`cargo metadata` reported {} `{name}` edge(s) ({sources:?}), expected the two \
             this workspace declares directly (normal + dev). The fork is excluded from the \
             workspace, so a *registry* `{name}` pulled in by some other package cannot be \
             what is counted here.",
            sources.len()
        );
        for src in &sources {
            assert_eq!(
                src, "<path>",
                "`cargo metadata` resolves `{name}` from {src}, not from the vendored path: \
                 the build would link unpatched crates.io {upstream} and every fix in \
                 `{name}/PATCHES.md` would be silently absent. Restore `path = \"{name}\"`."
            );
        }

        let matching: Vec<&(String, String, String)> =
            entries.iter().filter(|(_, key, _)| key == name).collect();
        assert_eq!(
            matching.len(),
            expected_edges,
            "expected exactly {expected_edges} `{name}` dependency entries (normal + dev{}\
             ); found {}. All entries: {entries:?}",
            if name == "subtle" {
                " + [patch.crates-io]"
            } else {
                ""
            },
            matching.len()
        );
        if name == "subtle" {
            assert!(
                matching
                    .iter()
                    .any(|(section, _, _)| section == "patch.crates-io"),
                "the `subtle` fork needs a `[patch.crates-io]` edge so transitive dev \
                 consumers (`chacha20poly1305 -> universal-hash`) resolve the fork rather \
                 than crates.io subtle 2.6.1; entries: {matching:?}"
            );
        }
        for (section, _, value) in &matching {
            assert_eq!(
                inline_value(value, "path").as_deref(),
                Some(name),
                "the `{name}` entry in [{section}] is missing `path = \"{name}\"` (value: \
                 `{value}`). Without it the build resolves crates.io {upstream} and every \
                 fix in `{name}/PATCHES.md` is silently absent."
            );
        }

        // `publish = false` on the fork, matched as a *key* rather than as a substring: the
        // previous `contains("publish = false")` was satisfied by `# publish = false`.
        let fork_manifest = std::fs::read_to_string(root.join(name).join("Cargo.toml"))
            .expect("the vendored fork manifest must be readable");
        let publishable = fork_manifest
            .lines()
            .map(strip_toml_comment)
            .map(|l| l.trim().to_string())
            .find_map(|l| {
                l.strip_prefix("publish")?
                    .split_once('=')
                    .map(|(_, v)| v.trim().to_string())
            });
        assert_eq!(
            publishable.as_deref(),
            Some("false"),
            "the vendored `{name}` fork must declare `publish = false` as a key (found \
             {publishable:?}); a release of this patched tree could otherwise be published \
             under upstream's name and version. A commented-out `# publish = false` does not \
             count."
        );
    }
}

/// Remove a TOML comment (an unquoted `#` to end of line), leaving quoted strings alone.
///
/// Shared by the manifest assertions and by `build.rs`'s parser in spirit: a trailing comment
/// is where `# path = "blake3"` hid, and both halves have to strip it.
fn strip_toml_comment(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        match quote {
            Some(q) => {
                if q == b'"' && c == b'\\' {
                    out.push(c as char);
                    i += 1;
                    if i < bytes.len() {
                        out.push(bytes[i] as char);
                        i += 1;
                    }
                    continue;
                }
                if c == q {
                    quote = None;
                }
                out.push(c as char);
            }
            None => {
                if c == b'#' {
                    break;
                }
                if c == b'"' || c == b'\'' {
                    quote = Some(c);
                }
                out.push(c as char);
            }
        }
        i += 1;
    }
    out
}

/// `(section, key, value)` for every `key = value` entry in a dependency section of a
/// Cargo manifest, following the section header that governs it and joining continuation
/// lines of a multi-line inline table.
fn dependency_entries(manifest: &str) -> Vec<(String, String, String)> {
    // The same whitelist as `build.rs`'s `is_dependency_section`: a dot-path, not a
    // suffix. `ends_with(".dependencies")` also matched
    // `[package.metadata.<any>.dependencies]`, where a decoy satisfied this parser while
    // the real edge was a registry dependency.
    fn is_dependency_section(name: &str) -> bool {
        if name == "patch.crates-io" {
            return true;
        }
        let (prefix, last) = match name.rsplit_once('.') {
            Some((p, l)) => (Some(p), l),
            None => (None, name),
        };
        if !matches!(
            last,
            "dependencies" | "dev-dependencies" | "build-dependencies"
        ) {
            return false;
        }
        match prefix {
            None => true,
            Some(p) => p == "workspace" || p.starts_with("target."),
        }
    }

    let mut section = String::new();
    let mut out = Vec::new();
    let mut pending: Option<(String, String)> = None;
    let mut depth = 0i32;

    for raw in manifest.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((_key, value)) = pending.as_mut() {
            value.push(' ');
            value.push_str(line);
            depth += opening_brackets(line) - closing_brackets(line);
            if depth <= 0 {
                let (key, value) = pending.take().expect("checked above");
                if is_dependency_section(&section) {
                    out.push((section.clone(), key, value));
                }
            }
            continue;
        }
        if line.starts_with('[') {
            section = line.trim_matches(['[', ']']).trim().to_string();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim().to_string(), value.trim().to_string());
        depth = opening_brackets(&value) - closing_brackets(&value);
        if depth <= 0 {
            if is_dependency_section(&section) {
                out.push((section.clone(), key, value));
            }
        } else {
            pending = Some((key, value));
        }
    }
    out
}

fn opening_brackets(s: &str) -> i32 {
    s.matches(['{', '[']).count() as i32
}

fn closing_brackets(s: &str) -> i32 {
    s.matches(['}', ']']).count() as i32
}

/// The manifest parser above, pointed at synthetic manifests rather than at the crate.
///
/// Its only other input is the real `Cargo.toml`, which contains one inline table with one
/// `path`, so a regression in the depth or delimiter rules would leave every assertion
/// green -- measured: with `|| depth == 1` deleted, this file's own assertions still passed
/// and only the decoy manifest below became invisible again.
#[test]
fn the_manifest_parser_sees_a_nested_path_and_only_an_own_level_one() {
    for (name, table, want) in [
        // The decoy `build.rs` refuses: cargo accepts it (with an "unused manifest key"
        // warning) and resolves crates.io BLAKE3, so a parser that reports `Some` here
        // says the vendored edge exists when it does not.
        (
            "a path one table deep",
            r#"{ version = "1.8.7", note = { path = "blake3" } }"#,
            None,
        ),
        (
            "a path at the entry's own level",
            r#"{ version = "1.8.7", path = "blake3", features = ["zeroize"] }"#,
            Some("blake3"),
        ),
        // The depth accounting must return to the entry's level after the nested table
        // closes, or a *real* `path` is missed -- a false refusal.
        (
            "a nested table above a real path",
            r#"{ version = "1", note = { a = 1 }, path = "blake3" }"#,
            Some("blake3"),
        ),
        // A brace inside a string does not open a table.
        (
            "a brace inside a string",
            r#"{ note = "}", path = "blake3" }"#,
            Some("blake3"),
        ),
        (
            "an array of scalars",
            r#"{ version = "1", x = [1, 2], path = "blake3" }"#,
            Some("blake3"),
        ),
        ("no path key", r#"{ version = "1.8.7" }"#, None),
        // The delimiter rule: a key that merely *ends* in `path`. `xpath = "blake3"`
        // matches the substring `path` followed by ` = `, so without the
        // preceding-delimiter test the parser answers for a key that is not `path`.
        // (`apathetic` does not exercise this: after its `path` comes `etic`, which is not
        // `=`, so the parser rejects it either way -- measured, and the doc example on
        // `inline_value` used to name it.)
        (
            "an xpath key",
            r#"{ version = "1", xpath = "blake3" }"#,
            None,
        ),
    ] {
        assert_eq!(
            inline_value(table, "path").as_deref(),
            want,
            "the manifest parser read {table} as {want:?} for `path` ({name})"
        );
    }
}

/// The string value of `key` in an inline table such as `{ version = "1", path = "blake3" }`.
/// The key has to start at a delimiter so `apathetic = "x"` cannot answer for `path`, and it
/// has to be at the entry's own level so a *nested* table's key cannot either.
///
/// The depth rule is `build.rs::inline_value`'s, and it is here for the same measured
/// reason: `blake3 = { version = "1.8.7", note = { path = "blake3" } }` is valid TOML that
/// cargo accepts with a warning, and cargo resolves the registry crate -- while a scan that
/// matched `path` anywhere in the value reported the edge as present. `build.rs` refuses that
/// manifest now; this parser is the *secondary* half of the same assertion (the oracle is
/// `cargo metadata`), so leaving it blind would mean the two halves of one check disagreed
/// about what a `path` key is.
fn inline_value(table: &str, key: &str) -> Option<String> {
    let mut from = 0usize;
    // Braces and brackets opened so far. The entry is one inline table, so its own `{` is
    // depth 1 and only text at that level is a key of the dependency.
    let mut depth = 0i32;
    while from < table.len() {
        let b = table.as_bytes();
        // A brace inside a quoted string does not open a table.
        if b[from] == b'"' || b[from] == b'\'' {
            let quote = b[from];
            from += 1;
            while from < b.len() {
                if quote == b'"' && b[from] == b'\\' {
                    from += 2;
                    continue;
                }
                if b[from] == quote {
                    from += 1;
                    break;
                }
                from += 1;
            }
            continue;
        }
        match b[from] {
            b'{' | b'[' => {
                depth += 1;
                from += 1;
                continue;
            }
            b'}' | b']' => {
                depth -= 1;
                from += 1;
                continue;
            }
            _ => {}
        }
        if !table[from..].starts_with(key) {
            from += 1;
            continue;
        }
        let at = from;
        let starts_word =
            at == 0 || matches!(table.as_bytes()[at - 1], b' ' | b',' | b'{' | b'(' | b'\t');
        let rest = table[at + key.len()..].trim_start();
        if starts_word && depth == 1 {
            if let Some(rest) = rest.strip_prefix('=') {
                let rest = rest.trim_start();
                if let Some(rest) = rest.strip_prefix('"') {
                    if let Some(end) = rest.find('"') {
                        return Some(rest[..end].to_string());
                    }
                }
            }
        }
        from = at + key.len();
    }
    None
}

/// The root tests link the vendored `subtle/` fork (the path edge plus
/// `[patch.crates-io]`), so these assertions fail if the fork is not the crate
/// under test. They exercise the two upstream fixes directly: #155's invalid
/// `Ordering` discriminant from a non-boolean `Choice`, and #156's slice
/// accumulation (behaviorally; the timing property is guarded by the fork's
/// own code and the ctgrind suite).
#[test]
fn vendored_subtle_normalizes_choice_from_and_compares_slices() {
    use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

    for byte in 0u8..=255 {
        assert_eq!(Choice::from(byte).unwrap_u8(), u8::from(byte != 0));
    }
    let noncanonical = Choice::from(2);
    assert_eq!(u8::conditional_select(&7, &9, noncanonical), 9);
    assert_eq!(
        core::cmp::Ordering::conditional_select(
            &core::cmp::Ordering::Less,
            &core::cmp::Ordering::Greater,
            noncanonical
        ),
        core::cmp::Ordering::Greater
    );
    let base: [u8; 65] = core::array::from_fn(|i| (i as u8).wrapping_mul(37));
    assert_eq!(base.ct_eq(&base).unwrap_u8(), 1);
    let mut other = base;
    other[64] ^= 1;
    assert_eq!(base.ct_eq(&other).unwrap_u8(), 0);
    let none = CtOption::new("fork-secret-payload", Choice::from(0));
    assert!(!format!("{none:?}").contains("fork-secret-payload"));
}

/// `dependency_entries` must read `[patch.crates-io]` and still ignore metadata
/// decoy dependency tables; the real-manifest assertion above relies on both.
#[test]
fn dependency_entries_reads_patch_crates_io_and_only_real_sections() {
    let manifest = "\
[patch.crates-io]
subtle = { path = \"subtle\" }

[package.metadata.note.dependencies]
subtle = { path = \"subtle\" }
";
    let entries = dependency_entries(manifest);
    assert_eq!(entries.len(), 1, "entries: {entries:?}");
    assert_eq!(entries[0].0, "patch.crates-io");
    assert_eq!(entries[0].1, "subtle");
    assert_eq!(
        inline_value(&entries[0].2, "path").as_deref(),
        Some("subtle")
    );
}
