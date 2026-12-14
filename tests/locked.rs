//! `locked` on its own, not only as part of `ultra`.
//!
//! `locked` is a feature a caller can turn on by itself, so it needs its own witness: the
//! module used to be gated on `ultra`, which made `--features locked` compile nothing at
//! all — the README lists `locked` as a layer, and a reader who enabled exactly that got
//! no module, no error, and no protection. This file is compiled whenever the feature is
//! on, and `tests/ultra.rs` covers the bundled case.
//!
//! The judgment is per-*mapping*, deliberately. `mlock` locks pages, so "locked memory
//! went up" is satisfied by locking anything at all — including a stack local that is
//! then moved into the return value, which leaves the caller's
//! key on an unlocked page while the totals look right. `/proc/self/smaps` reports
//! `Locked:` for the mapping that *contains the key's address*, which is the claim.

#![cfg(feature = "locked")]

mod common;

use xchacha20_blake3_siv::locked::{deny_debugging, is_dumpable, LockedKey, SUPPORTED};
use xchacha20_blake3_siv::{decrypt, encrypt};

const KEY: [u8; 32] = [0x11u8; 32];
const NONCE: [u8; 24] = [0x22u8; 24];

/// Locked kB in the mapping containing `ptr`, from `/proc/self/smaps`.
fn locked_kb_at(ptr: usize) -> Option<u64> {
    let smaps = std::fs::read_to_string("/proc/self/smaps").ok()?;
    let mut range: Option<(usize, usize)> = None;
    for line in smaps.lines() {
        let head = line.split_whitespace().next().unwrap_or("");
        let mut parts = head.split('-');
        if let (Some(lo), Some(hi)) = (parts.next(), parts.next()) {
            if let (Ok(lo), Ok(hi)) = (usize::from_str_radix(lo, 16), usize::from_str_radix(hi, 16))
            {
                range = Some((lo, hi));
                continue;
            }
        }
        if let Some(rest) = line.trim().strip_prefix("Locked:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            if let Some((lo, hi)) = range {
                if (lo..hi).contains(&ptr) {
                    return Some(kb);
                }
            }
        }
    }
    None
}

/// The `VmFlags` of the mapping containing `ptr`, from `/proc/self/smaps`.
///
/// The flags are where `VM_DONTDUMP` shows up as `dd`, which is the only place a process
/// can see that it is excluded from core dumps — `Locked:` tells you about `mlock`, not
/// about the dump advice, and the two are set and cleared by different syscalls.
fn flags_at(ptr: usize) -> Option<String> {
    let smaps = std::fs::read_to_string("/proc/self/smaps").ok()?;
    let mut range: Option<(usize, usize)> = None;
    for line in smaps.lines() {
        let head = line.split_whitespace().next().unwrap_or("");
        let mut parts = head.split('-');
        if let (Some(lo), Some(hi)) = (parts.next(), parts.next()) {
            if let (Ok(lo), Ok(hi)) = (usize::from_str_radix(lo, 16), usize::from_str_radix(hi, 16))
            {
                range = Some((lo, hi));
                continue;
            }
        }
        if let Some(rest) = line.trim().strip_prefix("VmFlags:") {
            if let Some((lo, hi)) = range {
                if (lo..hi).contains(&ptr) {
                    return Some(rest.trim().to_string());
                }
            }
        }
    }
    None
}

/// Serialises the tests in this file.
///
/// `VmLck` is a *process-wide* counter, and `cargo test` runs the tests in a file
/// concurrently by default: without this guard, one test locking a key while another
/// measures the delta makes the delta meaningless — which is how `dropping_releases_the_lock`
/// failed under one feature set and passed under another. A per-mapping check (as in
/// `the_key_itself_is_locked`) is immune to it; a counter delta is not.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Whether `XSIV_ALLOW_UNLOCKED` *affirmatively* says this host knowingly runs a
/// `locked` build with nothing locked.
///
/// Only `1`, `true` and `yes` (case-insensitive) count. `0`, `false`, `no`, the empty
/// string and an unset variable all mean "do not allow", so a kernel refusal is then a
/// *failure* — the old `is_ok()` parse made `XSIV_ALLOW_UNLOCKED=0` and an empty value
/// behave exactly like `=1`, i.e. the "refuse" setting could not be requested at all. A
/// value that is neither affirmative nor one of those recognisable denials is printed and
/// then treated as "do not allow": refusing to reinterpret a typo silently is the same
/// rule the `SKIPPED` lines below follow — a skip or an override must be recorded, never
/// inferred.
fn allow_unlocked() -> bool {
    match std::env::var("XSIV_ALLOW_UNLOCKED") {
        Ok(v)
            if ["1", "true", "yes"]
                .iter()
                .any(|a| v.eq_ignore_ascii_case(a)) =>
        {
            true
        }
        Ok(v)
            if ["0", "false", "no", ""]
                .iter()
                .any(|n| v.eq_ignore_ascii_case(n)) =>
        {
            false
        }
        Ok(v) => {
            eprintln!(
                "NOTE: XSIV_ALLOW_UNLOCKED={v:?} is neither an affirmative value \
                 (1/true/yes) nor a recognised denial (0/false/no/empty), so it is treated \
                 as *not* allowing an unlocked `locked` build: a kernel refusal will fail \
                 the tests that meet it."
            );
            false
        }
        Err(_) => false,
    }
}

/// Returning early because the environment refuses to lock is indistinguishable, in a
/// test report, from having verified the lock — both print `ok`. So a refusal is a
/// *failure* unless `XSIV_ALLOW_UNLOCKED=1` says this host knowingly runs a `locked`
/// build with nothing locked (the same convention `tests/ultra.rs` uses). When the
/// escape hatch is used the skip is *printed*, with the test's own name.
///
/// Six tests reach a return through this function. Three more return early through their
/// own `!SUPPORTED` / refusal branches (`a_refused_lock_is_reported_and_returns_the_
/// allowance`, `unlocking_restores_core_dump_inclusion`,
/// `deny_debugging_is_enforced_by_the_kernel_and_reversible`), and each of those prints
/// its own `SKIPPED [<name>]` line. Counting "six tests" undercounts the surface the
/// printed skip has to cover.
fn lock_or_skip(test: &str) -> Option<LockedKey> {
    let allowed = allow_unlocked();
    if !SUPPORTED {
        // `SUPPORTED == false` is a *compile-time* property of the target, not a failure:
        // this crate only wires the syscalls for Linux x86_64/aarch64, the README says so,
        // and CI runs this file on i686 where it is always false. Failing here would make
        // the i686 job red for a documented platform limit.
        eprintln!(
            "SKIPPED [{test}]: memory locking is unsupported on this target/architecture \
             (`locked::SUPPORTED == false` is a compile-time property). This is not a pass; \
             no environment variable can exercise it on this target — on a supported target \
             the test runs, and XSIV_ALLOW_UNLOCKED=1 records a kernel refusal there."
        );
        return None;
    }
    match LockedKey::new(&KEY) {
        Ok(k) => Some(k),
        Err(e) => {
            assert!(
                allowed,
                "the kernel refused to lock memory (errno {}): raise RLIMIT_MEMLOCK, or \
                 set XSIV_ALLOW_UNLOCKED=1 to record that this host runs unlocked. \
                 [test: {test}]",
                -e
            );
            // The allowed branch must not be silent. Every caller of this function returns
            // `ok` without testing its lock, and libtest's summary line cannot tell that
            // from a verified one -- the same failure mode the `XSIV_ALLOW_UNEXERCISED_
            // REFUSAL` branches below avoid by printing. An audit measured this branch
            // printing nothing at all.
            eprintln!(
                "SKIPPED [{test}]: the kernel refused to lock memory (errno {}), so no \
                 locked key was available to test. This is NOT a pass: it was reached only \
                 because XSIV_ALLOW_UNLOCKED=1 records that this host knowingly runs a \
                 `locked` build unlocked.",
                -e
            );
            None
        }
    }
}

#[test]
fn the_key_itself_is_locked() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());

    // The lock is created *inside* the measurement, so the process-wide delta is
    // attributable to this key rather than to whatever ran before it.
    let before = LockedKey::locked_bytes();
    let Some(key) = lock_or_skip("the_key_itself_is_locked") else {
        return;
    };
    let after = LockedKey::locked_bytes();
    let ptr = key.as_bytes().as_ptr() as usize;

    // Strongest evidence, where the environment reports it: the mapping that *contains
    // the key* is marked locked. `qemu-user` populates `VmLck` but leaves smaps'
    // per-mapping `Locked:` at zero, so a zero there is only evidence when the channel is
    // known to work — which is what `smaps_reports_locks` probes.
    //
    // Without that distinction this test could not fail on the bug it exists for: an audit
    // mutated `LockedKey::new` to lock a decoy stack buffer and leave the key's page
    // unlocked, and `Some(0)` for the key's mapping was treated as "no information" while
    // the process-wide `VmLck` delta below was satisfied by the decoy's lock. The test
    // passed. Now a zero from a channel that demonstrably reports locks is a failure.
    // `locked_kb_at` returns `None` when `/proc/self/smaps` is unreadable or carries no
    // `Locked:` field, i.e. the strongest check was not evaluated at all. Falling through
    // to the `VmLck` fallback below is a false green -- any lock (a decoy's) satisfies it
    // -- so the missing channel is loud, with the same recorded override the sibling
    // `unlocking_restores_core_dump_inclusion` uses. (An audit stubbed `locked_kb_at` to
    // `None` and the decoy mutant passed.)
    let Some(kb) = locked_kb_at(ptr) else {
        assert!(
            allow_unobservable_dump_flags(),
            "/proc/self/smaps is unreadable or reports no `Locked:` field, so the \
             per-mapping lock check -- the only check that can see a lock placed on the \
             wrong address -- was not evaluated, and the `VmLck` fallback alone is \
             satisfied by a decoy lock. Set XSIV_ALLOW_UNOBSERVABLE_DUMP_FLAGS=1 to record \
             that this host cannot observe it."
        );
        return;
    };
    if kb > 0 {
        return;
    }
    let reporting = smaps_reports_locks();
    // A probe that could not lock means the strong check was not evaluated at all; say
    // so instead of falling through to the weak fallback, which a decoy lock satisfies.
    assert_ne!(
        reporting,
        LockReporting::CouldNotProbe,
        "the per-mapping `Locked:` probe could not lock its own page, so the strongest \
         check beneath this one was never evaluated and the `VmLck` fallback alone \
         cannot see a lock placed on the wrong address. Raise `RLIMIT_MEMLOCK` (the \
         probe needs one page *in addition to* the key's) and re-run; this is a \
         could-not-run, reported as a failure because silence here is how the decoy \
         mutant passed before"
    );
    assert!(
        reporting != LockReporting::Reported,
        "the mapping containing the key ({ptr:#x}) reports `Locked: 0` while this \
         environment does report per-mapping locks (a probe range locked here shows \
         one), so the key's own page is not locked — locking any *other* address \
         satisfies the `VmLck` fallback below, which is how this test was blind"
    );

    // Fallback, and still not vacuous: the kernel's own accounting must have risen when
    // this key was locked. A no-op `lock_range`, a wrong syscall number or a lock on an
    // address the value was moved away from all fail this.
    let (before, after) = (before.unwrap_or(0), after.unwrap_or(0));
    assert!(
        after > before,
        "neither the mapping containing the key ({ptr:#x}) nor the kernel's `VmLck` \
         accounting shows a lock ({before} -> {after} bytes): the bytes the caller uses are \
         not the bytes that were locked"
    );
}

/// Whether `/proc/self/smaps` reports per-mapping `Locked:` for a range this process
/// locked. `qemu-user` keeps the guest's mappings in its own bookkeeping and leaves the
/// field at zero, so "the key's mapping says 0" is only evidence of a missing lock in an
/// environment where a *known*-locked range says otherwise. Measured on this host: a
/// successful `mlock` through `lock_range` shows up in `Locked:`; under `qemu-aarch64` it
/// does not.
///
/// The probe range is **page-aligned inside an over-allocated buffer**, because
/// `lock_range` expands a misaligned range to whole pages: a heap allocation is page-aligned
/// only by luck, so a `Vec<u8>` of one page starting at offset 0x10 spans *two* pages and
/// costs two pages of `RLIMIT_MEMLOCK` — under a tight allowance it then fails with ENOMEM
/// while the key's own (page-aligned) lock succeeded, and this function would answer "the
/// channel is unreliable" when it is only out of allowance. An audit measured exactly that
/// at `ulimit -l 12`, where the strong check this probe guards silently degraded to the
/// process-wide fallback. Aligning here makes the probe cost what a `LockedKey` costs.
fn smaps_reports_locks() -> LockReporting {
    let mut backing = vec![0u8; 8192];
    let base = backing.as_mut_ptr() as usize;
    let aligned = (base + 4095) & !4095;
    // SAFETY: `aligned` is `base + k` for some `k` in `0..=4095` (the mask rounds up to the
    // next page boundary at most one page away), and the allocation is two pages, so
    // `aligned + 4096 <= base + 8192` — the slice is inside the live allocation. The bytes
    // are initialised and nothing else aliases them.
    let probe = unsafe { core::slice::from_raw_parts_mut(aligned as *mut u8, 4096) };
    let ptr = probe.as_ptr() as usize;
    // SAFETY: `probe` is a live, exclusively borrowed page inside `backing`, and it
    // stays alive until after the unlock below.
    match unsafe { xchacha20_blake3_siv::locked::lock_range(probe.as_ptr(), probe.len()) } {
        Ok(()) => {
            let reported = locked_kb_at(ptr).unwrap_or(0) > 0;
            // SAFETY: the range was just locked above, and `probe` is still live.
            unsafe { xchacha20_blake3_siv::locked::unlock_range(probe.as_ptr(), probe.len()) };
            if reported {
                LockReporting::Reported
            } else {
                LockReporting::NotReported
            }
        }
        // The probe could not lock, which is *not* the same as "this channel does not
        // report locks": the key's own page is still locked while the probe runs, so a
        // tight `RLIMIT_MEMLOCK` (one page, measured at `ulimit -l 4`) leaves no allowance
        // for a second page. Treating that as `false` silently degraded the strong check to
        // the process-wide `VmLck` fallback, which a lock on a decoy buffer satisfies --
        // exactly the mutant this check exists to catch. The caller now sees the difference.
        Err(_) => LockReporting::CouldNotProbe,
    }
}

/// What [`smaps_reports_locks`] found, with "the probe itself could not lock" kept apart
/// from "this environment does not report per-mapping locks".
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LockReporting {
    /// The probe locked a page and `/proc/self/smaps` showed it as `Locked:`.
    Reported,
    /// The probe locked a page and smaps showed zero, i.e. this channel is uninformative
    /// here (qemu-user).
    NotReported,
    /// The probe could not lock at all, so the channel was never tested.
    CouldNotProbe,
}

/// Being boxed and locked must not change what the key does.
#[test]
fn a_locked_key_encrypts_and_decrypts() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let Some(key) = lock_or_skip("a_locked_key_encrypts_and_decrypts") else {
        return;
    };
    let (ct, tag) = encrypt(&key, &NONCE, b"aad", b"message").unwrap();
    assert_eq!(
        decrypt(&key, &NONCE, b"aad", &ct, &tag).unwrap(),
        b"message"
    );
}

/// `Debug` must render the documented redacted form **exactly** — this type has its own
/// `Debug`, so `Key`'s is not evidence about it.
#[test]
fn debug_prints_nothing_derived_from_the_key() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let Some(key) = lock_or_skip("debug_prints_nothing_derived_from_the_key") else {
        return;
    };
    // Pinned with `assert_eq!` on the whole rendering, the way `src/lib.rs`'s
    // `test_key_zeroizes_on_drop_and_hides_itself` pins `Key([REDACTED; 32])`. The
    // earlier form of this test rejected only the substrings `11`, `17` and `0x` and
    // required `REDACTED`; a `Debug` that appended the whole 32-byte key in **octal**
    // left it green, because `0x11` renders as `21` (as does decimal 17) and no
    // substring list written for the key's byte value happens to reject it. An exact
    // comparison accepts only the shipped form `LockedKey([REDACTED; 32], locked)`.
    assert_eq!(
        format!("{key:?}"),
        "LockedKey([REDACTED; 32], locked)",
        "`Debug` must print nothing derived from the key -- not a prefix, not a hash, \
         and not the bytes in another radix (hex, decimal and octal all pass a \
         substring search for one spelling)"
    );
}

/// The lock is released when the value is dropped: a `locked` build must not leak its
/// `RLIMIT_MEMLOCK` allowance over a long-running process that creates and drops keys.
#[test]
fn dropping_releases_the_lock() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let Some(key) = lock_or_skip("dropping_releases_the_lock") else {
        return;
    };
    let held = LockedKey::locked_bytes().expect("VmLck is readable on Linux");
    drop(key);
    let released = LockedKey::locked_bytes().expect("VmLck is readable on Linux");
    assert!(
        released < held,
        "dropping a `LockedKey` must unlock it: VmLck stayed at {released}"
    );
}

/// Open file descriptors, from `/proc/self/fd`. `None` if the directory cannot be read.
fn fd_count() -> Option<usize> {
    std::fs::read_dir("/proc/self/fd").ok().map(|d| d.count())
}

/// A file-descriptor reading that two consecutive samples agreed on, reported as the
/// **quietest** reading seen while waiting for them.
///
/// `/proc/self/fd` is process-wide, and four tests in this file (`*_by_hand`, the two
/// `deny_debugging` cases and the drop-order case) do not take `SERIAL`, so libtest runs
/// them on other threads while the fd assertion below is live. A single reading taken
/// while a sibling holds a temporary descriptor reads one too high, which is why
/// comparing one reading before against one reading after flaked (measured: about once
/// in twenty-one parallel runs). Two things make the sample robust against that:
///
///   * it does not stop at one reading -- it waits (bounded) for two consecutive
///     readings to agree, which is the quiet state rather than a moment mid-open; and
///   * it reports the *minimum* of every reading taken, not the agreeing pair itself.
///     A sibling's descriptor only ever adds to the count while it is held and is gone
///     by the next quiet sample, so it cannot pull the minimum up; a descriptor this
///     test's own code leaked is present in **every** sample and pushes the minimum to
///     `baseline + 1`, which the caller's `assert_eq!` still catches. (Minima rather
///     than the pair means even a sibling that churns without pause cannot raise the
///     reported value.)
///
/// The retry is bounded so a stuck caller cannot hang: after `SAMPLES` attempts without
/// two agreeing readings the minimum of what was seen is returned. A count that instead
/// keeps *growing* (a leak per iteration) is never settled, but its first post-leak
/// reading already exceeds the baseline, so the minimum still fails the assertion --
/// the fail-closed side.
fn steady_fd_count() -> Option<usize> {
    const SAMPLES: usize = 200;
    const DELAY: std::time::Duration = std::time::Duration::from_millis(5);
    let mut min = fd_count()?;
    let mut last = min;
    for _ in 0..SAMPLES {
        std::thread::sleep(DELAY);
        let next = fd_count()?;
        if next < min {
            min = next;
        }
        if next == last {
            return Some(min);
        }
        last = next;
    }
    Some(min)
}

/// The kernel's page size, from `/proc/self/auxv`'s `AT_PAGESZ` -- the same source
/// `locked::page_size` reads, and read the same way: native-endian words, and the value has
/// to be at least 4096 and a power of two. Both details matter. The module's reader uses
/// `from_ne_bytes`, so a little-endian-only reader here would compute nonsense on a
/// big-endian target -- and `SUPPORTED`'s gate is `target_arch = "aarch64"`, which
/// `aarch64_be` also satisfies. The module also *rejects* a page size below 4096 or not a
/// power of two (failing closed), so accepting any non-zero value here would compare
/// against a number `locked::page_size` would have refused.
///
/// `None` when auxv is unreadable or carries no usable `AT_PAGESZ`, in which case the caller
/// skips the comparison rather than asserting against a guessed 4096.
fn at_pagesz() -> Option<usize> {
    const AT_PAGESZ: usize = 6;
    let raw = std::fs::read("/proc/self/auxv").ok()?;
    // The array is `(a_type, a_val)` pairs of pointer-sized words, terminated by a zero
    // `a_type`.
    let word = core::mem::size_of::<usize>();
    let read = |at: usize| -> Option<usize> {
        let bytes = raw.get(at..at + word)?;
        let mut buf = [0u8; core::mem::size_of::<usize>()];
        buf.copy_from_slice(bytes);
        Some(usize::from_ne_bytes(buf))
    };
    let mut at = 0;
    loop {
        let ty = read(at)?;
        let val = read(at + word)?;
        if ty == 0 {
            return None;
        }
        if ty == AT_PAGESZ {
            return if val >= 4096 && val.is_power_of_two() {
                Some(val)
            } else {
                None
            };
        }
        at += 2 * word;
    }
}

/// The soft `RLIMIT_MEMLOCK` in **bytes**, from `/proc/self/limits`, or `None` when the file
/// cannot be read or the limit is `unlimited`.
///
/// The units are read off the line rather than assumed. This kernel prints `bytes` there
/// while `ulimit -l` answers in kB, and the first version of the test below took the number
/// for kB: that made the cap it computes 1024 times too large, and a mutant that swallowed
/// the refusal held a million pages before the OOM killer ended the run instead of failing
/// the test.
fn memlock_limit_bytes() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/limits").ok()?;
    let line = text
        .lines()
        .find(|line| line.starts_with("Max locked memory"))?;
    let mut fields = line.split_whitespace();
    fields.next()?; // "Max"
    fields.next()?; // "locked"
    fields.next()?; // "memory"
    let soft = fields.next()?;
    let _hard = fields.next()?;
    let unit = fields.next()?;
    let value: u64 = soft.parse().ok()?; // "unlimited" does not parse
    match unit {
        "bytes" => Some(value),
        "kilobytes" => value.checked_mul(1024),
        _ => None,
    }
}

/// Whether this host has recorded, with `XSIV_ALLOW_UNEXERCISED_REFUSAL=1`, that
/// `a_refused_lock_is_reported_and_returns_the_allowance` may return without reaching the
/// refusal path.
///
/// That test exists for the one arm of `LockedKey::new` no other test can reach, and libtest
/// prints `ok` for a returned test whether or not it got there. A host whose allowance is too
/// large to exhaust (or is unlimited) cannot reach the arm, so returning vacuously is a
/// failure unless the operator says otherwise — the same convention `XSIV_ALLOW_UNLOCKED`
/// uses for a host that cannot lock at all, and the same parse: only an affirmative value
/// counts, so `=0` here means *refuse* rather than being read as consent by `is_ok()` (the
/// defect `allow_unlocked` above records for the sibling variable).
fn allow_unexercised_refusal() -> bool {
    affirmative("XSIV_ALLOW_UNEXERCISED_REFUSAL")
}

/// Whether this host has recorded, with `XSIV_ALLOW_UNOBSERVABLE_DUMP_FLAGS=1`, that
/// `/proc/self/smaps` cannot show the dump flags of *this* process's mappings — either
/// the file is unreadable, or an emulator (`qemu-user`) does not reflect the guest's
/// `madvise` advice in `VmFlags`.
///
/// Either condition makes `unlocking_restores_core_dump_inclusion` return before it can
/// observe `MADV_DODUMP`, and libtest prints `ok` for a returned test exactly like one
/// that observed it, so the return is a failure unless this variable records the gap —
/// the same convention as `XSIV_ALLOW_UNLOCKED`/`XSIV_ALLOW_UNEXERCISED_REFUSAL`.
/// `XSIV_ALLOW_UNLOCKED` is deliberately *not* reused here: it means "this host runs the
/// `locked` layer with nothing locked", and under `qemu-user` locking itself works (the
/// lock shows up in `VmLck`); what is missing is the observation channel for the dump
/// advice, which is a different, separately recorded condition.
fn allow_unobservable_dump_flags() -> bool {
    affirmative("XSIV_ALLOW_UNOBSERVABLE_DUMP_FLAGS")
}

/// Whether this host has recorded, with `XSIV_ALLOW_UNINJECTED_CORRUPTION=1`, that
/// `/proc/self/mem` cannot be written, so
/// `the_integrity_check_fails_stop_on_a_corrupted_page` cannot inject the corruption it
/// exists for and would return without observing the fail-stop check.
///
/// Loud by default for the same reason as the skips above: a returned test is reported as
/// `ok` whether or not the corruption was ever written.
fn allow_uninjected_corruption() -> bool {
    affirmative("XSIV_ALLOW_UNINJECTED_CORRUPTION")
}

/// The shared parse for the `XSIV_ALLOW_*` escapes that do not carry their own parse
/// (`XSIV_ALLOW_UNLOCKED` does): `1`, `true` or `yes` (case-insensitive)
/// is consent, everything else — including `0`, an empty value and an unrecognised one — is
/// not, and an unrecognised value says so rather than being silently reinterpreted.
fn affirmative(name: &str) -> bool {
    match std::env::var(name) {
        Ok(v)
            if v.eq_ignore_ascii_case("1")
                || v.eq_ignore_ascii_case("true")
                || v.eq_ignore_ascii_case("yes") =>
        {
            true
        }
        Ok(v)
            if ["0", "false", "no", ""]
                .iter()
                .any(|n| v.eq_ignore_ascii_case(n)) =>
        {
            false
        }
        Ok(v) => {
            eprintln!(
                "NOTE: {name}={v:?} is neither an affirmative value (1/true/yes) nor a \
                 recognised denial (0/false/no/empty), so it is treated as *not* set: the \
                 test that reads it will refuse rather than skip."
            );
            false
        }
        Err(_) => false,
    }
}

/// A refused lock must be **reported**, and it must not consume the allowance.
///
/// The tests above only ever *skip* when the kernel refuses (`lock_or_skip`), so the failure
/// arm of `LockedKey::new` had no witness: an implementation that returned `Ok` holding an
/// unlocked page, or that freed the page without returning its charge, would have been
/// reported as "not applicable on this host". An audit named exactly that gap. The allowance
/// is exhausted here through the public API — one page per key, which is what `LockedKey`
/// allocates — so the refusal is the kernel's own (`ENOMEM` over `RLIMIT_MEMLOCK`; a zero
/// soft limit answers `EPERM` instead, which is the other shape of the same check).
///
/// The assertions are the accounting, because that is what a refusal can silently get
/// wrong: every held key charged exactly one page, a refused call charged nothing, and
/// dropping the holders returns `VmLck` to exactly where it started — after which the
/// call that just failed succeeds again with nothing else held.
///
/// What it cannot see is a leaked *unlocked* page: a failure path that dropped the mapping
/// on the floor would leave it resident but uncharged, which `VmLck` and the fd count cannot
/// distinguish from the allocator reusing the memory. (The shipped failure path frees the
/// page through its `Drop`, and this test's charge accounting is what would notice a
/// version that kept the lock instead.)
///
/// A host whose allowance is **too large to exhaust** — unlimited, or more than the
/// `MAX_KEYS` ceiling below is willing to lock — cannot reach the refusal, and returning
/// early there says `ok` in libtest's summary exactly like a test that exercised it. That
/// was another audit finding, so it is now a *failure* unless
/// `XSIV_ALLOW_UNEXERCISED_REFUSAL=1` records that this host knowingly leaves the refusal
/// path untested.
#[test]
fn a_refused_lock_is_reported_and_returns_the_allowance() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());

    if !SUPPORTED {
        eprintln!(
            "SKIPPED [a_refused_lock_is_reported_and_returns_the_allowance]: memory locking \
             is unsupported on this target/architecture (`locked::SUPPORTED == false` is a \
             compile-time property). This is not a pass; no environment variable can \
             exercise it on this target."
        );
        return;
    }
    // The soft limit in bytes. `None` covers "unlimited" (nothing to exhaust) and
    // "unreadable" — guessing a number and looping to it would be worse.
    let Some(limit_bytes) = memlock_limit_bytes() else {
        // "Unlimited" is the largest allowance of all, and an unreadable file has the same
        // consequence: the failure arm cannot be reached, so the test would assert nothing
        // about it. Loud by default, with the same recorded escape hatch as below.
        assert!(
            allow_unexercised_refusal(),
            "RLIMIT_MEMLOCK is unlimited (or /proc/self/limits is unreadable), so the \
             refusal path of `LockedKey::new` cannot be reached here and this test would \
             return vacuously. Set XSIV_ALLOW_UNEXERCISED_REFUSAL=1 to record that this \
             host knowingly leaves the refusal path untested"
        );
        eprintln!(
            "SKIPPED [a_refused_lock_is_reported_and_returns_the_allowance]: RLIMIT_MEMLOCK \
             is unlimited (or /proc/self/limits is unreadable), so this test cannot exhaust \
             it to reach the refusal path. This is NOT a pass: it was reached only because \
             XSIV_ALLOW_UNEXERCISED_REFUSAL=1 records that this host knowingly leaves the \
             refusal path untested."
        );
        return;
    };

    let baseline = LockedKey::locked_bytes().expect("VmLck is readable on Linux");
    // A settled reading, not a single sample: see `steady_fd_count`.
    let fds_before = steady_fd_count();

    if limit_bytes == 0 {
        // The other shape of the refusal, and the one the audit measured by setting the
        // limit to zero itself: a zero allowance must come back as an error, with nothing
        // charged and no descriptor taken. It is asserted whenever a host runs with one
        // (some hardened containers do), rather than skipped.
        assert!(
            LockedKey::new(&KEY).is_err(),
            "RLIMIT_MEMLOCK is zero and `LockedKey::new` still returned a key, so a refused \
             lock is not reported"
        );
        assert_eq!(
            LockedKey::locked_bytes().expect("VmLck is readable on Linux"),
            baseline,
            "a refused lock charged VmLck"
        );
        if let (Some(before), Some(after)) = (fds_before, steady_fd_count()) {
            assert_eq!(after, before, "a refused lock leaked a file descriptor");
        }
        eprintln!(
            "note [a_refused_lock_is_reported_and_returns_the_allowance]: RLIMIT_MEMLOCK is \
             zero on this host, so the EPERM shape of the refusal was asserted rather than \
             the ENOMEM one"
        );
        return;
    }

    // What one key charges, measured rather than assumed: it is the kernel's page size
    // (`VmLck` counts bytes), and this crate locks one page per key.
    let per_key = {
        let Ok(probe) = LockedKey::new(&KEY) else {
            // The third exit, and the one an audit found still silent: the baseline charge is
            // already within a page of the limit, so even the probe cannot be locked. Same
            // rule as the branches above and below — libtest prints `ok` for a returned test
            // whether or not it reached the failure arm — so it is loud unless the operator
            // records that this host accepts the gap.
            assert!(
                allow_unexercised_refusal(),
                "a single lock already fails (baseline {baseline} bytes against a \
                 {limit_bytes} byte allowance), so there is no headroom to exhaust and the \
                 refusal path of `LockedKey::new` goes untested here. Raise \
                 RLIMIT_MEMLOCK, or set XSIV_ALLOW_UNEXERCISED_REFUSAL=1 to record that this \
                 host knowingly leaves the refusal path untested"
            );
            eprintln!(
                "SKIPPED [a_refused_lock_is_reported_and_returns_the_allowance]: a single \
                 lock already fails (baseline {baseline} bytes against a {limit_bytes} byte \
                 allowance), so there is no headroom to exhaust here. This is NOT a pass: it \
                 was reached only because XSIV_ALLOW_UNEXERCISED_REFUSAL=1 records that this \
                 host knowingly leaves the refusal path untested."
            );
            return;
        };
        let with_one = LockedKey::locked_bytes().expect("VmLck is readable on Linux");
        drop(probe);
        with_one.saturating_sub(baseline)
    };
    assert!(
        per_key > 0,
        "locking one key did not move VmLck, so this test cannot tell a charged page from \
         an uncharged one"
    );
    // `per_key` is the kernel's page size, and the source comment said so ("measured rather
    // than assumed: it is the kernel's page size") while nothing checked it: a two-page
    // charge per key satisfied every assertion below, because they only require the total to
    // be self-consistent with `per_key`. `AT_PAGESZ` from `/proc/self/auxv` is what
    // `locked::page_size` reads, so comparing against it is comparing against the same
    // number rather than against a hard-coded 4096 (which would fail on a 16/64 KiB-page
    // kernel, the case the crate's own doc calls out).
    if let Some(page_size) = at_pagesz() {
        assert_eq!(
            per_key, page_size as u64,
            "one key charged {per_key} bytes of VmLck but the kernel's page is {page_size} \
             bytes: `LockedKey` locks one page per key, and a charge that is a multiple of \
             the page size means the allocation or the lock range covers more than one page"
        );
    }

    let mut held: Vec<LockedKey> = Vec::new();
    let mut refusal: Option<isize> = None;
    // The allowance cannot hold more than `limit_bytes` worth of pages; the slack covers a
    // baseline charge that `VmLck` does not report. (On this host the limit is 64 MiB and a
    // page is 4 KiB, so the loop holds 16384 keys and the 16385th call is the one that
    // refuses.) The absolute ceiling keeps a host with a *very* large allowance from
    // making the test itself an OOM risk: beyond it, the refusal is out of reach and the
    // run says so rather than holding hundreds of megabytes.
    const MAX_KEYS: u64 = 32_768;
    let allowance_cap = limit_bytes / per_key + 8;
    for _ in 0..allowance_cap.min(MAX_KEYS) {
        match LockedKey::new(&KEY) {
            Ok(key) => held.push(key),
            Err(e) => {
                refusal = Some(e);
                break;
            }
        }
    }
    let Some(errno) = refusal else {
        // No refusal within a count the allowance cannot hold *if* the loop was bounded by
        // the allowance; then a call that keeps succeeding is a refusal that is not being
        // reported. When `MAX_KEYS` is the smaller bound the refusal is simply out of reach.
        if allowance_cap <= MAX_KEYS {
            let charged_now = LockedKey::locked_bytes().expect("VmLck is readable on Linux");
            assert!(
                charged_now.saturating_sub(baseline) + per_key <= limit_bytes,
                "the allowance is spent ({} bytes charged against a {limit_bytes} byte \
                 limit) and yet `LockedKey::new` kept succeeding, so a refused lock is not \
                 reported",
                charged_now.saturating_sub(baseline),
            );
        }
        // Out of reach is not a pass: libtest prints `ok` for a returned test whether or not
        // it reached the failure arm it exists for, and an audit named this return as the one
        // silently-vacuous outcome in this file. It is not the only one — the unlimited-limit
        // branch above, and the per-key probe between them, are the other two, and all three
        // are loud by default now — so it is a failure unless the operator records that this
        // host accepts the gap.
        assert!(
            allow_unexercised_refusal(),
            "the refusal path was not exercised: {} keys ({per_key} bytes charged each) were \
             locked and the allowance ({limit_bytes} bytes) was still not exhausted, so the \
             failure arm of `LockedKey::new` went untested and this test is vacuous on this \
             host. Bound RLIMIT_MEMLOCK so the allowance is exhaustible, or set \
             XSIV_ALLOW_UNEXERCISED_REFUSAL=1 to record that this host knowingly leaves the \
             refusal path untested",
            held.len()
        );
        eprintln!(
            "SKIPPED [a_refused_lock_is_reported_and_returns_the_allowance]: {} keys ({} \
             bytes charged each) were locked with no refusal, so the allowance here is not \
             exhaustible the way this test assumes. This is NOT a pass: it was reached only \
             because XSIV_ALLOW_UNEXERCISED_REFUSAL=1 records that this host knowingly \
             leaves the refusal path untested.",
            held.len(),
            per_key
        );
        return;
    };
    assert!(
        matches!(errno, -1 | -11 | -12),
        "a refused lock must come back as a negative errno -- EPERM (-1) at a zero limit, \
         ENOMEM (-12) once the allowance is spent, EAGAIN (-11) on kernels that answer the \
         charge that way -- not {errno}"
    );

    let charged = LockedKey::locked_bytes().expect("VmLck is readable on Linux");
    assert_eq!(
        charged,
        baseline + per_key * held.len() as u64,
        "each held key must charge exactly one page: {} keys charge {} bytes each, but \
         VmLck moved by {} bytes against a baseline of {} bytes",
        held.len(),
        per_key,
        charged.saturating_sub(baseline),
        baseline
    );
    // The refused call must not have taken anything: with the allowance spent, the next
    // calls have to refuse too.
    for _ in 0..3 {
        assert!(
            LockedKey::new(&KEY).is_err(),
            "the allowance grew after a refusal, so a refused call did not return what it \
             had taken"
        );
    }

    drop(held);
    let released = LockedKey::locked_bytes().expect("VmLck is readable on Linux");
    assert_eq!(
        released, baseline,
        "a dropped key's charge stayed in VmLck ({baseline} -> {released} bytes)"
    );
    // The allowance is *usable* again: with nothing else held, the call that just failed
    // succeeds, which is the property a caller depends on.
    let fresh = LockedKey::new(&KEY).expect("the allowance was not returned after the refusals");
    drop(fresh);
    assert_eq!(
        LockedKey::locked_bytes().expect("VmLck is readable on Linux"),
        baseline
    );
    if let (Some(before), Some(after)) = (fds_before, steady_fd_count()) {
        assert_eq!(
            after, before,
            "the refusal path leaked a file descriptor ({before} -> {after})"
        );
    }
}

/// Unlocking must also **undo the core-dump exclusion**.
///
/// This is the test that was missing, and its absence let a documented behaviour not exist:
/// `madvise(MADV_DONTDUMP)` sets `VM_DONTDUMP` on the *mapping*, that flag is sticky, and
/// `munlock` cannot clear it — only `MADV_DODUMP` (17) can. So an `unlock_range` that only
/// calls `munlock` leaves the page excluded from core dumps, and because `LockedKey` gives
/// its page back to the allocator on drop, **unrelated** data that later lands there is
/// silently excluded too, for the rest of the process's life.
///
/// The assertion has to be about the kernel's own view, which is why it reads `VmFlags`
/// from `/proc/self/smaps`: no API of this crate exposes the dump advice, and a test that
/// merely called `unlock_range` and checked nothing would have passed against the bug for
/// as long as it existed (it did: `CHANGELOG.md` claimed the `MADV_DODUMP` call was there).
#[test]
fn unlocking_restores_core_dump_inclusion() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());

    if !SUPPORTED {
        // Same convention as `lock_or_skip`: `SUPPORTED == false` is a compile-time property
        // of the target (the module compiles its `ENOSYS` arm on i686, ppc64 and anything
        // not Linux x86_64/aarch64), so `lock_range` here returns `-ENOSYS` by construction
        // and asserting on it would make the i686 and big-endian jobs red for a documented
        // platform limit. Measured: they were, before this branch existed.
        eprintln!(
            "SKIPPED [unlocking_restores_core_dump_inclusion]: memory locking is unsupported \
             on this target/architecture (`locked::SUPPORTED == false` is a compile-time \
             property). This is not a pass; no environment variable can exercise it on this \
             target."
        );
        return;
    }

    // A live buffer: `lock_range`/`unlock_range` page-align the range themselves, so this
    // need not be page-aligned. It is deliberately not a `LockedKey`, because that type
    // frees its page on drop and this test wants to read the mapping's flags after
    // unlocking.
    let buf = vec![0u8; 4096];
    let ptr = buf.as_ptr() as usize;

    let Some(before) = flags_at(ptr) else {
        // A returned test reports `ok` whether or not it observed anything, and this
        // return observes nothing at all: smaps *is* the measurement. It is therefore a
        // failure unless the operator records the gap, the same rule as the other skips
        // in this file. (`XSIV_ALLOW_UNLOCKED` does not fit: locking may work fine here;
        // it is the dump-flag channel that is missing.)
        assert!(
            allow_unobservable_dump_flags(),
            "/proc/self/smaps is not readable here, so the kernel's view of the dump flags \
             cannot be read and this test would return without observing MADV_DODUMP at \
             all. Set XSIV_ALLOW_UNOBSERVABLE_DUMP_FLAGS=1 to record that this host \
             knowingly leaves the dump-advice effect unobserved. [test: \
             unlocking_restores_core_dump_inclusion]"
        );
        eprintln!(
            "SKIPPED [unlocking_restores_core_dump_inclusion]: /proc/self/smaps is not \
             readable here, so the kernel's view of the dump flags cannot be read. This is \
             NOT a pass: it was reached only because XSIV_ALLOW_UNOBSERVABLE_DUMP_FLAGS=1 \
             records that this host knowingly leaves the dump-advice effect unobserved; the \
             MADV_DODUMP call itself is pinned at source level by \
             `the_dump_advice_is_issued_on_the_right_range`."
        );
        return;
    };
    assert!(
        !before.split_whitespace().any(|f| f == "dd"),
        "the buffer starts out excluded from core dumps, so this test cannot tell the \
         exclusion it sets from one that was already there: {before}"
    );

    // SAFETY: `buf` is a live, exclusively owned allocation for the rest of this test.
    match unsafe { xchacha20_blake3_siv::locked::lock_range(buf.as_ptr(), buf.len()) } {
        Ok(()) => {}
        Err(e) => {
            assert!(
                allow_unlocked(),
                "the kernel refused to lock memory (errno {}); raise RLIMIT_MEMLOCK or set \
                 XSIV_ALLOW_UNLOCKED=1 to record that this host runs unlocked. \
                 [test: unlocking_restores_core_dump_inclusion]",
                -e
            );
            // Silent until an audit measured it: the assert above records the refusal as
            // an accepted one, and a returned test still prints `ok` in libtest's summary,
            // so without this line nothing in the report says the dump advice was never
            // observed. Same wording convention as the `XSIV_ALLOW_UNEXERCISED_REFUSAL`
            // skips above.
            eprintln!(
                "SKIPPED [unlocking_restores_core_dump_inclusion]: the kernel refused to \
                 lock memory (errno {}), so the effect of MADV_DODUMP was never observed. \
                 This is NOT a pass: it was reached only because XSIV_ALLOW_UNLOCKED=1 \
                 records that this host knowingly runs a `locked` build unlocked.",
                -e
            );
            return;
        }
    }

    let locked = flags_at(ptr).expect("smaps is readable");
    if !locked.split_whitespace().any(|f| f == "lo") {
        // The channel is not describing *our own* mapping, so nothing below would mean
        // anything. Measured, under `qemu-aarch64` on this host: a successful `mlock`
        // leaves `VmFlags` at `rd wr mr mw` with neither `lo` nor `dd`, and the raw
        // `madvise` result is not visible in the file either — the emulator keeps the
        // guest's mappings in its own bookkeeping and does not synthesize this field.
        //
        // Skipping here cannot hide the defect this test exists for: a broken `mlock` is
        // caught earlier and elsewhere (`the_key_itself_is_locked` reads `Locked:`, which
        // *is* reported, and this function refuses to proceed unless `lock_range` returned
        // `Ok`), and the *call itself* — the `MADV_DODUMP` line that was missing for as
        // long as the bug existed — is pinned against the shipped source by
        // `the_dump_advice_is_issued_on_the_right_range` below, which needs no kernel
        // cooperation at all. What is genuinely not verified on such a host is the
        // *effect*, and saying so is the point of printing this. The return is also a
        // *failure* unless `XSIV_ALLOW_UNOBSERVABLE_DUMP_FLAGS=1` records the gap: an
        // audit measured this branch returning `ok` with nothing observed, which is
        // indistinguishable in a test report from having verified the effect.
        // SAFETY: `buf` was locked above and is still live.
        unsafe { xchacha20_blake3_siv::locked::unlock_range(buf.as_ptr(), buf.len()) };
        assert!(
            allow_unobservable_dump_flags(),
            "VmFlags does not report `lo` for the mapping that holds the buffer, so this \
             environment does not reflect its memory advice (qemu-user does not) and the \
             effect of MADV_DODUMP is unobservable — this test would return without \
             observing its property. Set XSIV_ALLOW_UNOBSERVABLE_DUMP_FLAGS=1 to record \
             that this host knowingly leaves the dump-advice effect unobserved. [test: \
             unlocking_restores_core_dump_inclusion]"
        );
        eprintln!(
            "SKIPPED [unlocking_restores_core_dump_inclusion]: VmFlags does not report `lo` \
             for the mapping that holds the buffer, so this environment does not reflect the \
             guest's memory advice here (qemu-user does not); the effect of MADV_DODUMP is \
             then unobservable, and the call is checked at source level by \
             `the_dump_advice_is_issued_on_the_right_range` instead. This is NOT a pass: it \
             was reached only because XSIV_ALLOW_UNOBSERVABLE_DUMP_FLAGS=1 records that this \
             host knowingly leaves the dump-advice effect unobserved. flags: {locked}"
        );
        return;
    }
    assert!(
        locked.split_whitespace().any(|f| f == "dd"),
        "locking left the range in core dumps: `lo` and `dd` are set by two different \
         syscalls and only one of them is the lock. flags: {locked}"
    );

    // SAFETY: `buf` was locked above and is still live.
    unsafe { xchacha20_blake3_siv::locked::unlock_range(buf.as_ptr(), buf.len()) };

    let unlocked = flags_at(ptr).expect("smaps is readable");
    assert!(
        !unlocked.split_whitespace().any(|f| f == "dd"),
        "the range is still excluded from core dumps after `unlock_range`: VM_DONTDUMP is \
         per-mapping and sticky, and `munlock` cannot clear it — that is what this test \
         exists for. Unrelated allocations that reuse the page inherit the exclusion for \
         the rest of the process's life. flags: {unlocked}"
    );
    assert!(
        !unlocked.split_whitespace().any(|f| f == "lo"),
        "the range is still locked after `unlock_range`: {unlocked}"
    );

    // `buf` stays alive to the end of this function, so neither `flags_at` read could have
    // been of a freed mapping that happened to be re-mapped. (This spot used to hold
    // `buf[0] = 1; assert_eq!(buf[0], 1);` — an assertion that could not fail, and that did
    // not keep anything alive: the binding's scope does. An audit noticed.)
}

/// The text of the shipped source, so the assertions below are about what a user compiles
/// rather than about a copy that can drift.
const LIB: &str = include_str!("../src/lib.rs");

/// The non-test source of `LIB`: everything outside the body of its `#[cfg(test)]
/// mod tests` module, wherever that module sits in the file.
///
/// Every source-shape assertion below runs on this rather than on the raw file. The raw text
/// made each `contains` satisfiable without the code: an audit replaced the guarded
/// `MADV_DODUMP` restore in `unlock_range` with an *unconditional* one, wrote the removed
/// condition out as a comment, and `the_dump_advice_is_issued_on_the_right_range` stayed
/// green — the exact regression that test exists to catch. `libtest` cannot share items
/// between test binaries, so the scanner is copied from `tests/decision_scope.rs` and
/// `tests/counter_range.rs` rather than imported.
///
/// The obvious way to get the cut — truncate at the first `mod tests {` — hides code
/// that is textually *after* the module, because the cut is at the module's first
/// line, not at its closing brace: a production function appended below the test
/// module (legal Rust, compiled in normal builds) is skipped entirely. Measured: a
/// second syscall-backed `pub unsafe fn lock_range(` carrying `NR_MLOCK`, appended after the
/// test module, left this file's suite green, though
/// `the_dump_advice_is_issued_on_the_right_range` asserts there is exactly one such
/// definition. It also hid a `mod tests {` *mentioned in a comment* before the real
/// one, since the old `find` ran on the raw text; stripping comments and literals
/// first removes that.
///
/// This finds the module on the stripped text, requires it to carry `#[cfg(test)]`,
/// brace-matches its body (braces inside comments and string literals are already gone,
/// so they cannot unbalance the count), and removes exactly the body and the module's own
/// `#[cfg(test)]` attribute — blanking those lines rather than deleting them, so line
/// numbers in the scans' failure messages keep pointing at the source. Everything else,
/// before *and* after the module, is what the scans read.
///
/// What the scans read is then further restricted to source a consumer's build compiles:
/// [`blank_cfg_test_items`] blanks every remaining `#[cfg(test)]`-attributed item, and
/// [`non_test_source`] asserts no `#[cfg(test)]` survives. That invariant falls out of
/// this function's own definition — everything left is non-test source — and it closes the
/// second-module planting: a `#[cfg(test)] mod planting { … }` beside the real test module
/// with the real guarded statement deleted kept the count of the planted text green,
/// because the planted text lies outside the one module body this cut removed.
fn non_test_source() -> String {
    let stripped = strip_comments(LIB);
    let at = stripped
        .find("mod tests {")
        .expect("the test module must exist (`mod tests {`)");
    assert_eq!(
        stripped.matches("mod tests {").count(),
        1,
        "src/lib.rs holds more than one `mod tests {{`: which one is the test module, and \
         what the scan cut, would be ambiguous"
    );
    let before = stripped[..at].trim_end();
    assert!(
        before.ends_with("#[cfg(test)]"),
        "the scanned `mod tests {{` is not `#[cfg(test)]`: it is production code being \
         mistaken for the test module, so the scan would skip it"
    );
    // The attribute goes with the body: it is `#[cfg(test)]`, so it is not text a
    // consumer's build compiles either, and keeping it would trip the invariant below.
    let attr_start = before.len() - "#[cfg(test)]".len();
    let open = at + "mod tests {".len() - 1;
    let mut depth = 0usize;
    let mut close = None;
    for (i, c) in stripped[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close.expect("the test module's body is unterminated");
    let mut out = String::with_capacity(stripped.len());
    out.push_str(&stripped[..attr_start]);
    for _ in 0..stripped[attr_start..=close].matches('\n').count() {
        out.push('\n');
    }
    out.push_str(&stripped[close + 1..]);
    // Everything left must be non-test source. The crate's *other* `#[cfg(test)]` items
    // (`test_counters`, `extern crate std`, the `flip_byte_for_test` impl, the counter
    // call in `derive_tag`) do not ship either, and a test-gated item left in the scan is
    // exactly the planting surface.
    let out = blank_cfg_test_items(&out);
    match crate::common::find_cfg_test_attribute(&out, 0) {
        None => {}
        Some((at, _, false)) => panic!(
            "a `#[cfg(test)]` at byte {at} of the cut source survived the blanking pass; \
             the cut is no longer non-test source and the counts below cannot be trusted"
        ),
        Some((at, _, true)) => panic!(
            "the scanned file carries an inner `#![cfg(test)]` at byte {at}: it gates the \
             enclosing block rather than an item, so this scanner cannot blank the right \
             span; rewrite it as `#[cfg(test)]` on the item it gates"
        ),
    }
    out
}

/// `source` with every `#[cfg(test)]`-attributed **item** blanked to spaces (newlines
/// kept, so line numbers stay comparable): the test-only text that lies outside the one
/// `mod tests` module.
///
/// The item's extent is found by skipping any further attributes, then taking the first
/// `{` (brace-matched, so a `;` inside the item's body cannot end it) or the first `;`
/// outside parentheses and brackets. What this does **not** cover is spelled out where the
/// result is asserted: only the plain `test` predicate is matched (`all(test, …)`,
/// `cfg_attr(test, …)` are not), and the item must end in a brace block or a `;`. A shape
/// this cannot blank is not silently kept: the caller's assertion rejects any surviving
/// `#[cfg(test)]`, and an item whose extent cannot be found is a panic, not a skip.
fn blank_cfg_test_items(source: &str) -> String {
    let mut out = source.as_bytes().to_vec();
    let mut from = 0usize;
    while let Some((start, close, inner)) = crate::common::find_cfg_test_attribute(source, from) {
        if inner {
            // An inner attribute gates its enclosing block, so there is no item span to
            // blank; the caller rejects the source rather than cutting the wrong thing.
            break;
        }
        let end = cfg_test_item_end(source, close);
        for byte in &mut out[start..end] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
        from = end;
    }
    String::from_utf8(out).expect("blanking whole spans between ASCII tokens keeps valid UTF-8")
}

/// The byte just past the item the `#[cfg(test)]` attribute ending at `close` applies to:
/// the matching `}` of its body, or its terminating `;`.
fn cfg_test_item_end(source: &str, close: usize) -> usize {
    let mut at = close;
    // Further attributes can sit between this one and the item (`#[cfg(test)] #[inline]
    // fn …`).
    loop {
        let rest = &source[at..];
        let trimmed = rest.trim_start();
        at += rest.len() - trimmed.len();
        if trimmed.starts_with("#[") || trimmed.starts_with("#![") {
            let open = source[at..].find('[').map_or(at, |n| at + n + 1);
            at = source[open..].find(']').map_or(open, |n| open + n + 1);
        } else {
            break;
        }
    }
    let mut depth = 0i64;
    for (n, c) in source[at..].char_indices() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            '{' if depth == 0 => {
                // The item's body: brace-match it.
                let open = at + n;
                let mut inner = 0i64;
                for (m, c) in source[open..].char_indices() {
                    match c {
                        '{' => inner += 1,
                        '}' => {
                            inner -= 1;
                            if inner == 0 {
                                return open + m + 1;
                            }
                        }
                        _ => {}
                    }
                }
                panic!("the `#[cfg(test)]` item at byte {at} has an unterminated body");
            }
            ';' if depth == 0 => return at + n + 1,
            _ => {}
        }
    }
    panic!(
        "the `#[cfg(test)]` attribute ending at byte {close} has no `{{` or `;` \
         terminating the item it attributes, so this scanner cannot blank that item; a \
         test-gated item left in the scan is text a consumer's build never compiles"
    );
}

/// See [`non_test_source`]: comments and string-literal contents are removed, with newlines
/// kept so line positions stay comparable.
///
/// A small state machine rather than `find("//")`, because a `//` inside a string literal
/// used to cut the rest of the line out of the scan, and a `/* … */` block was scanned as
/// code. Literal contents are dropped (the quotes remain, so a literal becomes `""`), so a
/// *string* carrying the text cannot stand in for a statement either.
///
/// Block comments are tracked with their **nesting depth**: Rust nests them, and a scanner
/// that exits at the first `*/` reads the rest of the comment as code. Measured before this
/// depth was tracked: `/* /* */ crate::zeroize_array(&mut expected); /* */ */` was a
/// comment to rustc and a wipe statement to the assertions here — `check_integrity`'s wipe
/// could be commented out of the shipped library while every count in this file stayed
/// green.
fn strip_comments(text: &str) -> String {
    #[derive(PartialEq)]
    enum Mode {
        Code,
        Line,
        /// Inside a block comment, with its **nesting depth**. See the doc above.
        Block(usize),
        Str,
        /// Inside a raw string (`r"…"`, `r#"…"#`), whose contents are dropped.
        RawStr(u8),
    }
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut mode = Mode::Code;
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        match mode {
            Mode::Code => {
                if c == b'/' && b.get(i + 1) == Some(&b'/') {
                    mode = Mode::Line;
                    i += 2;
                } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
                    mode = Mode::Block(1);
                    i += 2;
                } else if let Some((prefix, hashes)) = raw_string_prefix(&b[i..]) {
                    // A raw string (`r"…"`, `r#"…"#`, `br#"…"#`): its contents are
                    // dropped like any other literal's, with the prefix and the closing
                    // quotes kept. Without this the scanner re-enters code mode at the
                    // first `"` inside the string, and the text between two quotes is
                    // scanned as code — `let _ = r#"x" scrub_stack(); "x"#;` used to
                    // satisfy a `scrub_stack();` count while the real call was spelled
                    // with a space.
                    for k in 0..=prefix {
                        out.push(b[i + k] as char);
                    }
                    i += prefix + 1;
                    mode = Mode::RawStr(hashes);
                } else if c == b'\'' {
                    // A char literal is opaque, and this must come before the `"` case:
                    // `'"'` is a char literal whose *closing* quote would otherwise open
                    // `Mode::Str` and swallow the rest of the scan. A lifetime (`&'a`)
                    // and a lone apostrophe have no closing quote, so the look-ahead
                    // tests for one of the two literal shapes and otherwise treats the
                    // `'` as an ordinary byte.
                    let escaped = b.get(i + 1) == Some(&b'\\') && b.get(i + 3) == Some(&b'\'');
                    if escaped || b.get(i + 2) == Some(&b'\'') {
                        i += if escaped { 4 } else { 3 };
                    } else {
                        out.push('\'');
                        i += 1;
                    }
                } else if c == b'"' {
                    // Keep the opening quote; the contents are dropped in `Mode::Str`
                    // and the closing quote is kept there.
                    out.push('"');
                    mode = Mode::Str;
                    i += 1;
                } else {
                    out.push(c as char);
                    i += 1;
                }
            }
            Mode::Line => {
                if c == b'\n' {
                    out.push('\n');
                    mode = Mode::Code;
                }
                i += 1;
            }
            Mode::Block(depth) => {
                if c == b'/' && b.get(i + 1) == Some(&b'*') {
                    // A nested comment: Rust counts these, so the scanner must too.
                    mode = Mode::Block(depth + 1);
                    i += 2;
                } else if c == b'*' && b.get(i + 1) == Some(&b'/') {
                    mode = if depth == 1 {
                        Mode::Code
                    } else {
                        Mode::Block(depth - 1)
                    };
                    i += 2;
                } else {
                    if c == b'\n' {
                        out.push('\n'); // keep line numbers aligned
                    }
                    i += 1;
                }
            }
            Mode::Str => {
                if c == b'\\' {
                    // A newline escaped this way still ends a source line, so it is
                    // emitted: dropping it makes this output have fewer lines than its
                    // input, and every scan's failure message reports a source line
                    // number from this text (an audit measured a 14-line drift).
                    if b.get(i + 1) == Some(&b'\n') {
                        out.push('\n');
                    }
                    i += 2; // skip the escaped byte (including `\"`)
                } else if c == b'"' {
                    out.push('"');
                    mode = Mode::Code;
                    i += 1;
                } else {
                    // Drop the contents so no byte inside a literal is scanned.
                    if c == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            Mode::RawStr(hashes) => {
                let h = hashes as usize;
                // The terminator is `"` followed by as many `#`s as opened the string;
                // until then every byte (quotes included) is contents, so it is dropped.
                // Newlines are kept so line positions stay comparable.
                if c == b'"'
                    && b.len() >= i + 1 + h
                    && b[i + 1..i + 1 + h].iter().all(|&x| x == b'#')
                {
                    out.push('"');
                    for _ in 0..h {
                        out.push('#');
                    }
                    i += 1 + h;
                    mode = Mode::Code;
                } else {
                    if c == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
        }
    }
    out
}

/// `(bytes before the opening quote, hash count)` when `b` starts a raw string literal
/// (`r"…"`, `r#"…"#`, `br"…"`, `br#"…"#`); `None` otherwise.
///
/// A raw identifier (`r#name`) is not a string — the byte after its hashes is not a
/// quote — and a plain `"…"` is handled by `Mode::Str`.
fn raw_string_prefix(b: &[u8]) -> Option<(usize, u8)> {
    let mut i = 0usize;
    if b.get(i) == Some(&b'b') {
        if b.get(i + 1) != Some(&b'r') {
            return None;
        }
        i += 2;
    } else if b.get(i) == Some(&b'r') {
        i += 1;
    } else {
        return None;
    }
    let start = i;
    while b.get(i) == Some(&b'#') {
        i += 1;
    }
    if b.get(i) != Some(&b'"') {
        return None;
    }
    // A raw string's hash count is tiny (the compiler caps it far below 256).
    Some((i, (i - start) as u8))
}

/// Every brace-matched block in the non-test source that starts at `needle`, `needle`
/// included.
///
/// The same helper `tests/decision_scope.rs` uses; it is duplicated rather than shared
/// because a test binary cannot import another test binary's items, and a third file
/// existing only to hold it would be a file to keep in `tests/README.md` for four lines.
/// It reads [`non_test_source`], so a block ending in a comment that contains `{` or a `}`
/// cannot unbalance the brace walk, and a needle mentioned in prose is not a definition.
fn brace_blocks(needle: &str) -> Vec<String> {
    brace_blocks_in(&non_test_source(), needle)
}

/// [`brace_blocks`] over a source slice the caller already holds: every brace-matched
/// block that starts at `needle`, `needle` included.
///
/// The split exists because the assertions below need to ask a question about a block
/// *inside* another block — is `MADV_DODUMP` in the body of `if ok(u) { … }`, or merely
/// somewhere after it? A whole-file needle returns both guards (one in `lock_range`'s
/// rollback, one in `unlock_range_with`) with no way to say which function they are in,
/// and comparing string offsets (`dodump > guard`) accepts an unconditional restore that
/// merely comes later — the exact injection an audit used to keep this suite green.
fn brace_blocks_in(text: &str, needle: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find(needle) {
        let after = &rest[i..];
        let open = after.find('{').expect("block without a body");
        let mut depth = 0usize;
        let mut end = None;
        for (n, c) in after[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(open + n);
                        break;
                    }
                }
                _ => {}
            }
        }
        let end = end.expect("unbalanced braces");
        out.push(after[..=end].to_string());
        rest = &after[end + 1..];
    }
    out
}

/// The brace-nesting depth at byte `at` in `body`: the number of `{` opened and not yet
/// closed before it. A statement at the top level of a function body is depth 1 (the
/// body's own `{`); one wrapped in any block — `if … { … }`, `while`, `match`, a closure
/// — is deeper. `body` comes from [`non_test_source`], whose literal contents are blanked
/// and comments removed, so no `{` inside a string or a comment can move the count.
fn brace_depth_at(body: &str, at: usize) -> usize {
    let mut depth = 0usize;
    for (i, c) in body.char_indices() {
        if i >= at {
            break;
        }
        match c {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    depth
}

/// A wipe that a text count (or an ordering assertion) can see must also be a *live*
/// top-level statement of its function, not deadened code.
///
/// This exists because `if core::hint::black_box(false) { crate::zeroize_array(&mut tag); }`
/// leaves every `find`/`matches` assertion in this file green — the call is still text —
/// while the wipe never executes, and a wiped stack local has no behavioural signature
/// that could notice. Two ways to deaden a statement without removing it are rejected:
/// * enclosing it in a block (`if black_box(false) { … }`, depth 2), which the depth
///   check catches for *any* conditional or other unreachable-looking construct; and
/// * attaching an attribute to it (`#[cfg(any())] …`, or `#[cfg(any())] { … }`), which
///   the directly-preceding-line check catches. The blanket always-false-`cfg` scan over
///   the crypto source lives in `tests/security.rs`; this is the per-site pin.
fn assert_wipe_is_live(caller: &str, body: &str, wipe: &str) {
    let at = body
        .find(wipe)
        .unwrap_or_else(|| panic!("`{caller}` no longer contains the wipe `{wipe}`"));
    assert_eq!(
        body.matches(wipe).count(),
        1,
        "`{caller}` contains the wipe `{wipe}` more than once, so the depth check below \
         would be about an arbitrary one of them"
    );
    let depth = brace_depth_at(body, at);
    assert_eq!(
        depth, 1,
        "the wipe `{wipe}` in `{caller}` is nested inside a block (brace depth {depth}, \
         top level is 1): `if core::hint::black_box(false) {{ {wipe} }}` — or any other \
         conditional construct — keeps every count in this file green while the wipe never \
         runs. The wipe must be an unconditional top-level statement."
    );
    let before = body[..at].trim_end();
    let last_line = before.lines().last().unwrap_or("").trim();
    assert!(
        !last_line.starts_with("#["),
        "the wipe `{wipe}` in `{caller}` is immediately preceded by the attribute line \
         `{last_line}`, which can deaden it (`#[cfg(any())] {wipe}`) without changing any \
         text this file counts. Remove the attribute or move the wipe out of its scope."
    );
}

/// The `BLAKE3(key)` integrity tag is wiped in **both** callers, before any early exit.
///
/// The value is a hash of the key — key material by this crate's own classification — and
/// `integrity_tag` returning it leaves a copy in the caller's frame that the function cannot
/// reach. `check_integrity` is `#[inline(never)]` and runs on every `as_bytes()`, i.e. on
/// every encryption and decryption through a `LockedKey`, so a missed wipe there is a residue
/// on the ordinary stack on the hot path; and its `panic!` path unwinds without running any
/// statement after it, so the wipe has to come *before* the branch. A wiped stack local is not
/// observable from a test, so this is a source-shape assertion, like the ones above.
#[test]
fn the_integrity_tag_is_wiped_in_both_callers() {
    // `integrity_tag` must not *return* the tag: a returning version kept a copy in its own
    // frame, which no caller can reach, and `tools/stack_residue.sh` measured exactly that as
    // an 8-byte residue in the `locked` case. Writing through the caller's slice is what
    // leaves a single copy for the caller to wipe.
    // Comments stripped: a signature mentioned in prose is not a signature, and the wipe
    // this test exists for is a statement.
    let code = non_test_source();
    assert!(
        code.contains("fn integrity_tag(key: &[u8], out: &mut [u8; KEY_TAG_LEN])"),
        "integrity_tag no longer writes through a caller slice, so it keeps its own copy of \
         a hash of the key in a frame no wipe reaches"
    );

    let news = brace_blocks("pub fn new(key: &[u8; crate::KEY_LEN])");
    assert_eq!(news.len(), 1, "expected exactly one `LockedKey::new`");
    let new = &news[0];
    let wipe = new
        .find("crate::zeroize_array(&mut tag);")
        .expect("LockedKey::new no longer wipes the integrity tag it computed");
    // The lock must be taken before *any* key byte enters the page. Writing first leaves
    // the key in an ordinary, swappable page until `mlock` returns; a preemption in that
    // window can send the page to swap, which is exactly what this layer prevents.
    let lock = new
        .find("lock_range(page.as_ptr(), page.len())")
        .expect("LockedKey::new no longer calls lock_range");
    // `lock_range` can fail *after* `mlock` succeeded (its own `madvise` error path, or a
    // partially locked range), and the page then returns to the allocator still locked
    // and dump-excluded unless the caller releases it. Pin the release to the failure arm:
    // it must come after the lock attempt and before the `return Err`.
    let release = new
        .find("unlock_range(page.as_ptr(), page.len())")
        .expect("LockedKey::new no longer releases the page when lock_range fails");
    let lock_err = new
        .find("return Err(e);")
        .expect("LockedKey::new no longer returns lock_range's error");
    assert!(
        lock < release && release < lock_err,
        "the page must be released between the failed lock and the early return"
    );
    let key_copy = new
        .find("page.bytes_mut()[..crate::KEY_LEN].copy_from_slice(key);")
        .expect("LockedKey::new no longer copies the key into the page");
    assert!(
        lock < key_copy,
        "the key must not enter the page before `lock_range` is called: the page is \
         ordinary, swappable memory until the lock succeeds"
    );
    // The tag is computed after the lock, so there is no fallible call between its copy
    // into the page and the wipe of the caller's local; the wipe still has to follow the
    // copy, or the only remaining local copy would be the one that is never cleared.
    let tag_copy = new
        .find(
            "page.bytes_mut()[crate::KEY_LEN..crate::KEY_LEN + KEY_TAG_LEN]\
             .copy_from_slice(&tag);",
        )
        .expect("LockedKey::new no longer copies the tag into the page");
    assert!(
        tag_copy < wipe,
        "the tag wipe must follow the copy into the page"
    );

    let checks = brace_blocks("fn check_integrity(&self, bytes: &[u8; crate::KEY_LEN])");
    assert_eq!(checks.len(), 1, "expected exactly one `check_integrity`");
    let check = &checks[0];
    let wipe = check
        .find("crate::zeroize_array(&mut expected);")
        .expect("check_integrity no longer wipes the tag it computed");
    let branch = check
        .find("if !bool::from(ok)")
        .expect("check_integrity no longer branches on the comparison");
    assert!(
        wipe < branch,
        "the wipe must precede the `if`, or the panic path leaves the tag in the frame"
    );

    // Both wipes are live statements, not deadened code. The counts above cannot see the
    // difference: `if core::hint::black_box(false) { crate::zeroize_array(&mut tag); }`
    // and `#[cfg(any())] { crate::zeroize_array(&mut expected); }` both keep the text —
    // and the ordering relative to `lock_range`/the branch — exactly as they were, while
    // the compiler removes the wipe. A wiped stack local is not observable from a test,
    // which is why this pin is a shape and not an assertion about bytes.
    assert_wipe_is_live("LockedKey::new", new, "crate::zeroize_array(&mut tag);");
    assert_wipe_is_live(
        "LockedKey::check_integrity",
        check,
        "crate::zeroize_array(&mut expected);",
    );
}

/// The integrity check those wipes belong to is **live**, observed from outside the crate.
///
/// The wipes themselves have no behavioural signature — they clear stack locals no test
/// can name (which is why the test above is a source-shape guard). What is observable is
/// the check they serve: `as_bytes` must recompute the page's tag and fail stop when the
/// page no longer holds the key that was put there. This test injects that corruption the
/// way the fault model does — a write through `/proc/self/mem`, so no API of this crate
/// is involved — and requires the panic to name the integrity failure. The healthy page
/// is read and checked against the key first, so the corruption is the only thing the
/// panic can be about.
#[test]
fn the_integrity_check_fails_stop_on_a_corrupted_page() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let Some(key) = lock_or_skip("the_integrity_check_fails_stop_on_a_corrupted_page") else {
        return;
    };

    // Healthy page: the check passes and returns the key (the assertion `as_bytes` would
    // otherwise have nothing to compare against).
    assert_eq!(
        key.as_bytes(),
        &KEY,
        "an intact key must read back unchanged"
    );
    let ptr = key.as_bytes().as_ptr() as usize;

    // `Seek` + `Write` rather than `std::os::unix::fs::FileExt`, so this file still
    // *compiles* on a non-unix target; there the open below fails and the return is a
    // failure unless the operator records the gap.
    use std::io::{Seek, SeekFrom, Write};
    let mut mem = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/proc/self/mem")
    {
        Ok(f) => f,
        Err(e) => {
            // A returned test reports `ok` whether or not it corrupted anything. The
            // corruption *is* the measurement, so this is a failure unless the operator
            // records that this host cannot inject it — the same convention as the other
            // skips in this file.
            assert!(
                allow_uninjected_corruption(),
                "/proc/self/mem is not writable here ({e}), so a byte in the live page \
                 cannot be corrupted and this test would return without observing the \
                 fail-stop integrity check. Set XSIV_ALLOW_UNINJECTED_CORRUPTION=1 to \
                 record that this host knowingly leaves the corrupted-page path unobserved. \
                 [test: the_integrity_check_fails_stop_on_a_corrupted_page]"
            );
            eprintln!(
                "SKIPPED [the_integrity_check_fails_stop_on_a_corrupted_page]: \
                 /proc/self/mem is not writable here ({e}), so a byte in the live page \
                 cannot be corrupted and the integrity check cannot be observed. This is \
                 NOT a pass: it was reached only because XSIV_ALLOW_UNINJECTED_CORRUPTION=1 \
                 records that this host knowingly leaves the corrupted-page path \
                 unobserved; the check's call sites stay pinned by \
                 `the_integrity_tag_is_wiped_in_both_callers` and the in-crate \
                 `a_corrupted_locked_page_is_detected_on_use`."
            );
            return;
        }
    };
    // Flip one byte of the key in the live page, exactly like a hardware fault: the write
    // goes through the kernel, not through any `&mut` this crate hands out.
    let flipped = [KEY[7] ^ 0x01];
    if let Err(e) = mem
        .seek(SeekFrom::Start((ptr + 7) as u64))
        .and_then(|_| mem.write_all(&flipped))
    {
        // Same rule as the open above: nothing was corrupted, so nothing was tested.
        assert!(
            allow_uninjected_corruption(),
            "writing to /proc/self/mem failed ({e}), so the page could not be corrupted and \
             this test would return without observing the fail-stop integrity check. Set \
             XSIV_ALLOW_UNINJECTED_CORRUPTION=1 to record that this host knowingly leaves \
             the corrupted-page path unobserved. [test: \
             the_integrity_check_fails_stop_on_a_corrupted_page]"
        );
        eprintln!(
            "SKIPPED [the_integrity_check_fails_stop_on_a_corrupted_page]: writing to \
             /proc/self/mem failed ({e}), so the page could not be corrupted. This is NOT a \
             pass: it was reached only because XSIV_ALLOW_UNINJECTED_CORRUPTION=1 records \
             that this host knowingly leaves the corrupted-page path unobserved."
        );
        return;
    }

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = key.as_bytes();
    }))
    .expect_err("a corrupted key page must make `as_bytes` fail stop, not return the key");
    let message = panicked
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| panicked.downcast_ref::<&str>().copied())
        .unwrap_or("");
    assert!(
        message.contains("no longer holds the key"),
        "the panic must name the integrity failure (\"...no longer holds the key...\"), \
         not some other condition: {message}"
    );
}

/// The two `LockedKey` paths that derive key material still scrub the stack.
///
/// `tests/ultra.rs` counts the same two sites, but it is compiled only under `ultra`;
/// `locked` is a feature a caller can enable alone, so the guarantee needs a witness in
/// this file too. The sites are `LockedKey::new` (the integrity tag's keyed-BLAKE3
/// finalize) and `check_integrity` (the same finalize, on every `as_bytes()`, i.e. every
/// use of the key). An audit deleted both calls and the whole `--all-features` suite
/// stayed green, because the previous count covered only the four AEAD entry points.
#[test]
fn the_locked_key_paths_scrub_the_stack() {
    /// Count occurrences of `call` that are direct statements of `body`'s outer block
    /// (brace depth 1), not nested in an `if`, a closure, or a local `fn`. `body` comes
    /// from `non_test_source`, so comments/strings cannot fake a nesting token.
    fn top_level_calls(body: &str, call: &str) -> usize {
        let mut count = 0usize;
        let mut from = 0usize;
        while let Some(i) = body[from..].find(call) {
            let at = from + i;
            if brace_depth_at(body, at) == 1 {
                count += 1;
            }
            from = at + call.len();
        }
        count
    }

    let new = brace_blocks("pub fn new(key: &[u8; crate::KEY_LEN])");
    assert_eq!(new.len(), 1, "one `LockedKey::new` expected");
    let new = &new[0];
    assert_eq!(
        top_level_calls(new, "crate::scrub_stack();"),
        1,
        "LockedKey::new must scrub the stack as a direct statement after `integrity_tag`, \
         or the tag's keyed-BLAKE3 finalize leaves key-dependent temporaries in its frame; \
         a nested dead block keeps the text but never runs it:\n{new}"
    );
    let tag_wipe = new
        .find("zeroize_array(&mut tag)")
        .expect("LockedKey::new must wipe its tag local");
    let scrub = new.find("crate::scrub_stack();").expect("checked above");
    let ok = new
        .find("Ok(LockedKey(page))")
        .expect("LockedKey::new must return the page");
    assert!(
        tag_wipe < scrub && scrub < ok,
        "the scrub must come after the tag wipe and before the success return: a scrub on \
         an early-return path would protect nothing and one after `Ok(..)` would never run"
    );
    assert!(
        !new.contains("black_box(false)") && !new.contains("if false"),
        "the scrub must not be inside a constant-false block:\n{new}"
    );

    let check = brace_blocks("fn check_integrity(&self, bytes: &[u8; crate::KEY_LEN])");
    assert_eq!(check.len(), 1, "one `LockedKey::check_integrity` expected");
    let check = &check[0];
    assert_eq!(
        top_level_calls(check, "crate::scrub_stack();"),
        1,
        "check_integrity must scrub the stack as a direct statement: it runs on every \
         `as_bytes()`, and its keyed-BLAKE3 finalize is the same dependency residue every \
         AEAD entry point clears; a nested dead block keeps the text but never runs it:\n{check}"
    );
    let wipe = check
        .find("zeroize_array(&mut expected)")
        .expect("check_integrity must wipe the recomputed tag before branching");
    let scrub = check.find("crate::scrub_stack();").expect("checked above");
    let branch = check
        .find("if !bool::from(ok)")
        .expect("check_integrity must branch on the comparison");
    assert!(
        wipe < scrub && scrub < branch,
        "check_integrity must wipe and scrub before the fail-stop branch: the panic unwinds \
         without running later statements, so a scrub after it would cover only the success \
         path"
    );
    assert!(
        !check.contains("black_box(false)") && !check.contains("if false"),
        "the scrub must not be inside a constant-false block:\n{check}"
    );

    // `as_bytes` must actually call the checked path: a scrub in a helper nobody calls is
    // the shape a whole-file count cannot distinguish from the real one.
    let as_bytes = brace_blocks("pub fn as_bytes(&self) -> &[u8; crate::KEY_LEN]");
    assert_eq!(as_bytes.len(), 1, "one `LockedKey::as_bytes` expected");
    assert!(
        as_bytes[0].contains("self.check_integrity(bytes);"),
        "as_bytes must run the integrity check (and its scrub) on every use"
    );
}

/// `LockedKey::drop` must wipe the page **before** it unlocks and restores dumpability.
///
/// The order is the point: `munlock` makes the page swappable again, so unlocking first
/// reopens the window in which a live key can be written to swap. A drop that calls
/// `unlock_range_with` first, or that replaces it with a bare `munlock`, leaves every
/// behavioural test green (the `VmLck` total still falls), so pin the two statements and
/// their order in the shipped source.
#[test]
fn the_locked_key_drop_wipes_before_unlocking() {
    let drop = brace_blocks("impl Drop for LockedKey {");
    assert_eq!(drop.len(), 1, "one `impl Drop for LockedKey` expected");
    let body = &drop[0];
    let wipe = "crate::zeroize_slice(self.0.bytes_mut());";
    let unlock = "unlock_range_with(self.0.page_size(), self.0.as_ptr(), self.0.len());";
    assert_eq!(
        body.matches(wipe).count(),
        1,
        "Drop must wipe the whole page exactly once:\n{body}"
    );
    assert_eq!(
        body.matches(unlock).count(),
        1,
        "Drop must release the lock through `unlock_range_with`, which restores \
         `MADV_DODUMP`, exactly once:\n{body}"
    );
    let wipe_at = body.find(wipe).expect("asserted above");
    let unlock_at = body.find(unlock).expect("asserted above");
    assert!(
        wipe_at < unlock_at,
        "Drop must wipe before unlocking: unlocking first makes the page swappable with the \
         key still in it:\n{body}"
    );
    assert!(
        !body.contains("NR_MUNLOCK") && !body.contains("syscall2("),
        "Drop must not bypass `unlock_range_with` with a bare `munlock` (that would leave \
         `VM_DONTDUMP` set on the freed page):\n{body}"
    );
}

/// The advice constants are the ABI's, and both are actually passed to `madvise`.
///
/// This exists because the effect of `MADV_DODUMP` is only *observable* on a host whose
/// `/proc/self/smaps` describes this process's own mappings — see the skip in
/// `unlocking_restores_core_dump_inclusion` — and because the original defect was invisible
/// to every other kind of check: the constant did not exist and the call was never made,
/// while a commit message said it was. Three things are pinned against the shipped text,
/// each of which is a defect the crate has had or could have:
///
/// * **the values.** `MADV_DONTDUMP` is 16 and `MADV_DODUMP` is 17
///   (`asm-generic/mman-common.h`). A wrong one is not an error the kernel reports — 4 is
///   `MADV_DONTNEED`, which *discards* the pages it is applied to, and this module shipped
///   with 4 at one point (`CHANGELOG.md`);
/// * **the call, with three arguments.** `madvise(addr, length, advice)` takes three, and
///   the module also shipped a version that passed two through `syscall2` — which put the
///   advice in the *length* slot and left the advice undefined;
/// * **a page-aligned range**, because `madvise` (unlike `mlock`) rejects an unaligned
///   address with `EINVAL`. The third shipped defect.
#[test]
fn the_dump_advice_is_issued_on_the_right_range() {
    // Comments stripped: each assertion here pins a *statement*, and the injection an audit
    // used (an unconditional `MADV_DODUMP` restore with the removed condition left as prose)
    // was exactly a statement turned into a comment. The raw text would accept it.
    let code = non_test_source();
    assert!(
        code.contains("const MADV_DONTDUMP: usize = 16;"),
        "MADV_DONTDUMP must be 16 (asm-generic/mman-common.h)"
    );
    assert!(
        code.contains("const MADV_DODUMP: usize = 17;"),
        "MADV_DODUMP must be 17 (asm-generic/mman-common.h)"
    );

    // Two definitions each: the real one, and the `ENOSYS` stub for other targets. The
    // real one is the block that names the syscall.
    let lock: Vec<String> = brace_blocks("pub unsafe fn lock_range(")
        .into_iter()
        .filter(|b| b.contains("NR_MLOCK"))
        .collect();
    assert_eq!(lock.len(), 1, "one syscall-backed `lock_range` expected");
    assert!(
        lock[0].contains("syscall3(NR_MADVISE, start, end - start, MADV_DONTDUMP)"),
        "lock_range must set the dump exclusion with a three-argument madvise over the \
         page-aligned range"
    );

    let unlock: Vec<String> = brace_blocks("fn unlock_range_with(")
        .into_iter()
        .filter(|b| b.contains("NR_MUNLOCK"))
        .collect();
    assert_eq!(
        unlock.len(),
        1,
        "one syscall-backed `unlock_range_with` expected"
    );
    assert!(
        unlock[0].contains("syscall3(NR_MADVISE, start, end - start, MADV_DODUMP)"),
        "unlock_range must undo the dump exclusion with `MADV_DODUMP`: `VM_DONTDUMP` is \
         per-mapping and sticky, so `munlock` alone leaves the range — and whatever the \
         allocator puts there next — out of every core dump the process writes afterwards"
    );
    assert!(
        unlock[0].contains("syscall2(NR_MUNLOCK"),
        "unlock_range must still unlock; reverting the advice is an addition, not a \
         replacement"
    );
    // The *order* is documented (`munlock` first, then restore the advice, and only if
    // the unlock succeeded), and presence-only checks cannot see it: reversing the two
    // statements, or restoring the advice unconditionally, recreates the
    // locked-and-dumpable window and the leaked `VmLck` charge that an audit reproduced
    // under a `munlock`-refusing syscall filter.
    let munlock = unlock[0]
        .find("syscall2(NR_MUNLOCK")
        .expect("unlock_range no longer unlocks");
    let dodump = unlock[0]
        .find("syscall3(NR_MADVISE, start, end - start, MADV_DODUMP)")
        .expect("unlock_range no longer restores the advice");
    assert!(
        munlock < dodump,
        "unlock_range must munlock before restoring MADV_DODUMP: the page stays \
         non-dumpable until the lock is released"
    );
    let guard_blocks = brace_blocks_in(&unlock[0], "if ok(u) {");
    assert_eq!(
        guard_blocks.len(),
        1,
        "unlock_range_with must have exactly one `if ok(u)` guard around the advice restore"
    );
    assert!(
        guard_blocks[0].contains("syscall3(NR_MADVISE, start, end - start, MADV_DODUMP)"),
        "MADV_DODUMP must be *inside* the `if ok(u)` block, not merely after it: restoring \
         it after a refused munlock leaves the page locked *and* dumpable, with the lock \
         quota never returned\n{}",
        guard_blocks[0]
    );
    let inner = &guard_blocks[0]
        [guard_blocks[0].find('{').unwrap() + 1..guard_blocks[0].rfind('}').unwrap()];
    assert_eq!(
        inner.trim(),
        "let _ = syscall3(NR_MADVISE, start, end - start, MADV_DODUMP);",
        "the guard body must be the single top-level DODUMP statement: a nested \
         `black_box(false)` block keeps the substring but never executes the restore:\n{inner}"
    );
    // The mirror image in `lock_range`: a refused `MADV_DONTDUMP` must undo the mlock.
    // The order is munlock first, then `MADV_DODUMP`: if the unlock is refused, the range
    // must stay non-dumpable rather than becoming locked *and* dumpable with a live key.
    // `contains` on the whole function was not enough: the three statements could be
    // reordered, or the `DODUMP` rollback deleted, while all three substrings stayed
    // present (measured). Pin the failure block itself and the order inside it.
    let rollback = brace_blocks("if !ok(d) {");
    assert_eq!(
        rollback.len(),
        1,
        "expected exactly one refused-`MADV_DONTDUMP` rollback block in `lock_range`"
    );
    let rollback = &rollback[0];
    let munlock = rollback
        .find("syscall2(NR_MUNLOCK, ptr as usize, len)")
        .expect("the rollback must undo the mlock");
    let dodump = rollback
        .find("syscall3(NR_MADVISE, start, end - start, MADV_DODUMP)")
        .expect("the rollback must restore MADV_DODUMP after releasing the lock");
    let guard = rollback
        .find("if ok(u) {")
        .expect("the rollback must restore MADV_DODUMP only when munlock succeeded");
    // `dodump > guard` compared string offsets, so it accepted an *empty* guard followed
    // by an unconditional restore -- exactly the injection an audit measured green. The
    // block itself must contain the call.
    let rollback_guard = brace_blocks_in(rollback, "if ok(u) {");
    assert_eq!(
        rollback_guard.len(),
        1,
        "the rollback must have exactly one `if ok(u)` guard around the advice restore"
    );
    assert!(
        rollback_guard[0].contains("syscall3(NR_MADVISE, start, end - start, MADV_DODUMP)"),
        "MADV_DODUMP must be *inside* the `if ok(u)` block, not merely after it: a refused \
         munlock must leave the range non-dumpable\n{rollback}"
    );
    let inner = &rollback_guard[0]
        [rollback_guard[0].find('{').unwrap() + 1..rollback_guard[0].rfind('}').unwrap()];
    assert_eq!(
        inner.trim(),
        "let _ = syscall3(NR_MADVISE, start, end - start, MADV_DODUMP);",
        "the guard body must be the single top-level DODUMP statement: a nested \
         `black_box(false)` block keeps the substring but never executes the restore:\n{inner}"
    );
    assert!(
        munlock < guard && guard < dodump,
        "the rollback must munlock, then enter the `if ok(u)` guard that restores \
         MADV_DODUMP: if the unlock is refused, the range must remain non-dumpable instead \
         of becoming locked and dumpable\n{rollback}"
    );
    assert!(
        rollback.contains("return Err(d);"),
        "lock_range must return the MADV_DONTDUMP error after rolling back, or the range \
         stays locked while core dumps still include it\n{rollback}"
    );
    for (name, body) in [("lock_range", &lock[0]), ("unlock_range", &unlock[0])] {
        assert!(
            body.contains("& !(ps - 1)") && body.contains("saturating_add(ps - 1)"),
            "{name} must expand its range to whole pages: madvise rejects unaligned \
             addresses, and mlock does not"
        );
    }
}

/// A locked key can be moved to a worker thread, read there, and dropped there.
///
/// `LockedKey` owns a raw pointer, so the compiler derives neither `Send` nor `Sync`, and the
/// module states both by hand. A `SAFETY` comment is not evidence, so this test uses the
/// capability instead: the key is created on the test thread, read on another, and dropped
/// there — which is where the wipe, `munlock`, `MADV_DODUMP` and the free all run, i.e. the
/// whole of the type's interaction with the kernel happens off the creating thread. Before
/// the impls existed this file did not compile, so the failure mode is a build error rather
/// than a subtle one; the impls are `unsafe`, which is why the claim is exercised at all.
#[test]
fn a_locked_key_can_move_to_another_thread() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());

    // Compile-time half: runs on every target and under every feature set, including the
    // ones where `SUPPORTED` is false and the runtime half below returns early.
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<LockedKey>();

    let Some(key) = lock_or_skip("a_locked_key_can_move_to_another_thread") else {
        return;
    };

    let handle = std::thread::spawn(move || {
        // Read through `&self` here, then let `key` drop here.
        let first = key.as_bytes()[0];
        let deref_first = key[0];
        (first, deref_first)
    });
    assert_eq!(handle.join().unwrap(), (KEY[0], KEY[0]));
}

/// `deny_debugging` changes what the *kernel* allows, and the change can be undone.
///
/// This is the one attack class from `SECURITY-ANALYSIS.md` §8.2 that a library can answer in
/// software. Power, EM, laser faults, cold boot, Rowhammer and speculative execution are
/// properties of the machine; ptrace is not — the kernel refuses `PTRACE_MODE_ATTACH` for a
/// non-dumpable process even from the same user, and `/proc/<pid>/mem` goes with it.
///
/// The flag is read back from the kernel (`PR_GET_DUMPABLE`) rather than trusted from our own
/// bookkeeping, and **every path restores it**: this test runs inside the shared test binary,
/// and leaving it non-dumpable would remove core dumps for every other test in the process and
/// stop `strace`/`gdb` from attaching to a run that is failing — which is exactly when someone
/// wants them.
///
/// The environment can make the test vacuous in three ways (no `PR_GET_DUMPABLE`, a process
/// that starts non-dumpable, a refused `PR_SET_DUMPABLE`), and each of them used to return
/// `ok` with nothing asserted — a broken `deny_debugging` shipped silently through all three.
/// They are now refusals unless `XSIV_ALLOW_UNLOCKED=1` records that this host knowingly runs
/// the `locked` layer without its kernel-side half, the same convention as `lock_or_skip`.
#[test]
fn deny_debugging_is_enforced_by_the_kernel_and_reversible() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());

    if !SUPPORTED {
        eprintln!(
            "SKIPPED [deny_debugging_is_enforced_by_the_kernel_and_reversible]: prctl is not \
             wired for this target/architecture (`locked::SUPPORTED == false` is a \
             compile-time property). This is not a pass; no environment variable can \
             exercise it on this target."
        );
        return;
    }

    // The three exits below all return `ok` without asserting anything about
    // `deny_debugging`, and a broken implementation lands on one of them rather than failing
    // anything: with `deny_debugging` changed to `return Err(-1);`, this test printed one
    // `SKIPPED` line and libtest reported `ok`. They are therefore refusals by default, on
    // the same terms as `lock_or_skip`'s: `XSIV_ALLOW_UNLOCKED=1` is the recorded way to say
    // this host knowingly leaves the `locked` layer's kernel behaviour untested.
    let allow_unlocked = allow_unlocked();

    let Some(before) = is_dumpable() else {
        assert!(
            allow_unlocked,
            "the kernel would not report the dumpable flag (PR_GET_DUMPABLE), so this test \
             cannot observe `deny_debugging`. Set XSIV_ALLOW_UNLOCKED=1 to record that this \
             host knowingly leaves `deny_debugging` untested. [test: \
             deny_debugging_is_enforced_by_the_kernel_and_reversible]"
        );
        eprintln!(
            "SKIPPED [deny_debugging_is_enforced_by_the_kernel_and_reversible]: the kernel \
             would not report the dumpable flag here. This is NOT a pass: it was reached \
             only because XSIV_ALLOW_UNLOCKED=1 records that this host knowingly leaves \
             `deny_debugging` untested."
        );
        return;
    };
    if !before {
        // An environment that started the test non-dumpable, not a kernel refusal -- but it
        // makes the test exactly as vacuous, and an implementation that always answered
        // "non-dumpable" would land here instead of failing anything.
        assert!(
            allow_unlocked,
            "the process was already non-dumpable before the test (something in the \
             environment set the flag), so the 1 -> 0 transition `deny_debugging` performs \
             cannot be observed. Set XSIV_ALLOW_UNLOCKED=1 to record that this host \
             knowingly leaves `deny_debugging` untested. [test: \
             deny_debugging_is_enforced_by_the_kernel_and_reversible]"
        );
        eprintln!(
            "SKIPPED [deny_debugging_is_enforced_by_the_kernel_and_reversible]: the process \
             was already non-dumpable, so the 1 -> 0 transition was not observed. This is \
             NOT a pass: it was reached only because XSIV_ALLOW_UNLOCKED=1 records that this \
             host knowingly leaves `deny_debugging` untested."
        );
        return;
    }

    let previous = match deny_debugging() {
        Ok(p) => p,
        Err(e) => {
            assert!(
                allow_unlocked,
                "prctl(PR_SET_DUMPABLE, 0) was refused with errno {} on a target where this \
                 file's `SUPPORTED` is true: the kernel-side half of `deny_debugging` is \
                 absent here, and a returned `ok` would report that as a pass. Set \
                 XSIV_ALLOW_UNLOCKED=1 to record that this host knowingly leaves \
                 `deny_debugging` untested. [test: \
                 deny_debugging_is_enforced_by_the_kernel_and_reversible]",
                -e
            );
            eprintln!(
                "SKIPPED [deny_debugging_is_enforced_by_the_kernel_and_reversible]: \
                 prctl(PR_SET_DUMPABLE, 0) was refused with errno {}, so the kernel-side half \
                 was not observed. This is NOT a pass: it was reached only because \
                 XSIV_ALLOW_UNLOCKED=1 records that this host knowingly leaves \
                 `deny_debugging` untested.",
                -e
            );
            return;
        }
    };
    // Arm the restore *now*, so it happens on a panic as well as on the success path. The doc
    // above says every path restores the flag, and until this guard existed that was false:
    // the two assertions below, or anything else that panicked in between, would have returned
    // through `Drop` without ever reaching the explicit restore at the end — leaving the whole
    // test binary non-dumpable, which costs every later test its core dump and stops `gdb` and
    // `strace` attaching to a run that is failing. That is exactly when someone wants them.
    let _armed = RestoresDumpable;
    assert_eq!(previous, 1, "the previous state should have been dumpable");
    assert_eq!(
        is_dumpable(),
        Some(false),
        "the kernel still reports the process as dumpable after `deny_debugging`"
    );

    // The consequence, observed rather than assumed: a non-dumpable process cannot open its
    // own memory through procfs. (Same-user `ptrace` fails for the same kernel check, which
    // would take a second process to demonstrate.)
    let mem = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/proc/self/mem");
    let denied = mem.is_err();
    if !denied {
        // Not asserted: procfs behaviour differs between kernels and container
        // configurations (an early kernel, or a namespace where the check passes). What *is*
        // asserted is the flag, which is the kernel's own account of the policy.
        eprintln!("NOTE: /proc/self/mem still opened while non-dumpable; flag check is the assert");
    }

    // Undo, and verify the undo. There is deliberately no public API for setting the flag
    // back — a library that can make a process *more* debuggable is a footgun — so the test
    // issues the syscall itself.
    let restored = set_dumpable(1);
    assert!(
        restored,
        "could not restore the dumpable flag: the rest of this test binary now runs without \
         core dumps or ptrace"
    );
    assert_eq!(is_dumpable(), Some(true), "the restore did not take");
}

/// `prctl(PR_SET_DUMPABLE, value)`, for the test's own cleanup.
///
/// `#[cfg]`-selected inline asm rather than a crate API: see the comment above.
fn set_dumpable(value: usize) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        let ret: isize;
        // SAFETY: prctl with PR_SET_DUMPABLE takes integers only and reads no pointer.
        unsafe {
            core::arch::asm!(
                "syscall",
                inlateout("rax") 157isize => ret,
                in("rdi") 4usize,
                in("rsi") value,
                lateout("rcx") _,
                lateout("r11") _,
                options(nostack),
            );
        }
        return ret >= 0;
    }
    #[cfg(target_arch = "aarch64")]
    {
        let ret: isize;
        // SAFETY: as above; 167 is prctl in the generic syscall table.
        unsafe {
            core::arch::asm!(
                "svc 0",
                inlateout("x8") 167isize => _,
                inlateout("x0") 4isize => ret,
                in("x1") value,
                options(nostack),
            );
        }
        return ret >= 0;
    }
    #[allow(unreachable_code)]
    {
        let _ = value;
        false
    }
}

/// Puts the process's dumpable flag back to `1` when it goes out of scope.
///
/// The safety net behind `deny_debugging_is_enforced_by_the_kernel_and_reversible`: a test that
/// flips process-wide state and then panics would otherwise leave every *later* test in the same
/// binary without core dumps and without a debuggable process, which is the opposite of what a
/// failing test needs. `Drop` runs on the panic path, so "every path restores it" is true by
/// construction rather than by discipline.
struct RestoresDumpable;

impl Drop for RestoresDumpable {
    fn drop(&mut self) {
        let _ = set_dumpable(1);
    }
}
