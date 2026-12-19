//! ctgrind-style constant-time verification, using valgrind's memcheck.
//!
//! # What this is
//!
//! `ctgrind` is an *approach*, not a tool: mark secret bytes as **undefined**
//! (poisoned) in valgrind's shadow memory, run the code, and let memcheck report
//! any conditional jump, memory access or syscall argument that depends on them.
//! Both classes are measured here rather than assumed, by the negative control
//! below: `secret_dependent_branch` (a branch on a poisoned byte) and
//! `secret_dependent_index` (a load whose *address* comes from one) each produce a
//! `COUNT_ERRORS` delta of 1 under valgrind. The opposite claim for the index case --
//! that memcheck "tolerates undefined values flowing into address arithmetic" and
//! that `TABLE[poisoned as usize]` is not reported, attributing that to a
//! measurement in `secret_dependent_branch`, which only ever branched -- is wrong. Measured
//! with this file's own client-request code on valgrind 3.26.0, at
//! `-C opt-level=2/3`: the load is reported as `Use of uninitialised value of size
//! 8`, attributed to the function doing the load, with delta 1. The two shapes
//! differ in one respect worth knowing, and it is why the control asserts on each
//! separately: a *narrow* load the compiler can constant-fold away (a table of one
//! repeated value) reports nothing, while the same load with the value discarded
//! still reports -- the report is about the address, not about where the loaded
//! value goes.
//!
//! What remains outside memcheck's reach is arithmetic whose latency varies with
//! the operand but which touches neither control flow nor memory: division,
//! remainder, and the float unit. That half of the constant-time argument rests on
//! the source inventory in `tests/variable_latency.rs` and on
//! `tools/cache_profile.sh --trace`, not on this file. What this file does answer
//! is still mechanical -- "does this branch on, or index by, secret data?" --
//! which is stronger than reading the source, because it does not depend on the
//! reader spotting every path.
//!
//! The `ctgrind` crate is not available in this environment, and neither is
//! `ctgrind`'s C macro. But the machinery underneath is just a documented
//! valgrind *client request*: a magic instruction sequence that valgrind
//! recognises at translation time. That is reimplemented below, with the
//! instruction sequence and the request codes taken verbatim from valgrind
//! 3.24.0's own `valgrind.h` / `memcheck.h` (see the comments) rather than
//! recalled from memory.
//!
//! Outside valgrind the sequence executes as four rotates that cancel and a
//! no-op `xchg`, so every function here returns its default and has no effect:
//! a plain `cargo test` of this file would report four `ok`s with nothing
//! tested. That is why the four tests below are `#[ignore]`d unless the build
//! is the *static* one `tools/ctgrind.sh` makes with
//! `-C target-feature=+crt-static` (that script needs a static binary for an
//! unrelated reason: valgrind cannot redirect `strcmp` in a dynamic linker
//! without root-installed libc debuginfo). A plain run therefore reports the
//! four as `ignored` rather than `passed` — libtest's summary line reads
//! `0 passed; 5 ignored`, the fifth being the always-ignored negative control —
//! and the static build runs them, with every one calling
//! `require_live_valgrind` first, which fails unless valgrind is present *and*
//! the poison request took effect -- so even a direct run of the static binary
//! without valgrind cannot report a vacuous `ok`. The verdict comes from
//! running that binary under valgrind, which `tools/ctgrind.sh` does.
//!
//! # The valgrind run must be a **release** build
//!
//! `subtle`'s `Choice` runs invariant checks in debug builds — a `debug_assert!`
//! inside `From<u8> for Choice` (and `From<Choice> for bool`) on the byte it
//! wraps. Those asserts *branch on that byte*, so a debug build under valgrind
//! reports a conditional jump on the poisoned operands of every comparison and
//! every `bool::from`, which is the harness's own taint and not a leak in this
//! crate: measured, `constant_time_eq_does_not_branch_on_operands` fails here
//! with 66 memcheck errors under a debug build and passes under
//! `cargo test --release`. The crate documents the same property ("The guarantees
//! hold in release builds", `src/lib.rs`), and `tools/ctgrind.sh` builds release
//! for exactly this reason — run this file by hand only with `--release`.
//!
//! # Why there is a test that is *supposed* to fail
//!
//! `deliberate_leak_is_detected` branches on a poisoned byte on purpose. Under
//! valgrind it must be reported, which is what proves the harness can see a leak
//! at all — a poisoning test that never fires is worse than none, because it
//! reads as a clean bill of health. It is `#[ignore]`d so the default run stays
//! green, and `verify.sh --ctgrind` runs it separately and *requires* valgrind to
//! report an error.

// ── valgrind client request ───────────────────────────────────────────

/// The magic instruction sequence valgrind recognises as a client request.
///
/// Verbatim from valgrind 3.24.0 `valgrind.h`, the `PLAT_amd64_linux` branch:
///
/// ```text
/// #define __SPECIAL_INSTRUCTION_PREAMBLE
///              "rolq $3,  %%rdi ; rolq $13, %%rdi\n\t"
///              "rolq $61, %%rdi ; rolq $51, %%rdi\n\t"
/// ...
///   "xchgq %%rbx,%%rbx"     /* %RDX = client_request ( %RAX ) */
/// ```
///
/// The four rotates sum to 128, so `%rdi` is restored to its original value —
/// they exist only to be an otherwise-impossible sequence that valgrind can
/// spot.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn client_request(default: usize, args: &mut [usize; 6]) -> usize {
    let result: usize;
    core::arch::asm!(
        "rolq $3,  %rdi",
        "rolq $13, %rdi",
        "rolq $61, %rdi",
        "rolq $51, %rdi",
        "xchgq %rbx, %rbx",
        in("rax") args.as_mut_ptr(),
        inout("rdx") default => result,
        // `%rdi` is clobbered from the compiler's point of view: the four
        // rotates cancel mathematically, but the compiler must not assume that.
        // Flags need no declaration — omitting `preserves_flags` tells the
        // compiler they may be clobbered, which is what `rolq` does. `%rbx` is
        // not declared because `xchgq %rbx,%rbx` does not change it, and LLVM
        // reserves the register and rejects it as an operand.
        lateout("rdi") _,
        // AT&T syntax, so the instruction text matches valgrind's own header
        // verbatim. Rust's default is Intel, where `$3` is not a valid immediate
        // and the sequence fails to assemble.
        options(att_syntax, nostack),
    );
    result
}

/// `VG_USERREQ__MAKE_MEM_NOACCESS = VG_USERREQ_TOOL_BASE('M','C')`, and the two
/// we want are the next entries in that enum — so `UNDEFINED` is `base + 1`, not
/// `base`. Getting this wrong would silently mark memory *inaccessible* instead
/// of undefined, which valgrind reports as a different (and noisier) class.
///
/// From valgrind 3.24.0 `memcheck.h`:
///
/// ```text
/// VG_USERREQ__MAKE_MEM_NOACCESS = VG_USERREQ_TOOL_BASE('M','C'),
/// VG_USERREQ__MAKE_MEM_UNDEFINED,
/// VG_USERREQ__MAKE_MEM_DEFINED,
/// ```
/// The client-request codes are only reached through the x86_64 `asm!` path: on
/// other targets `poison`/`unpoison`/`all_bytes_undefined`/`count_errors` are
/// no-ops or absent, so all four of these would otherwise be dead code and every
/// non-x86_64 build prints a `dead_code` warning for them -- which is what a
/// cross-interpreted Miri run and `cargo check --target ...` both did.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
const MAKE_MEM_UNDEFINED: usize = 0x4d43_0001;
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
const MAKE_MEM_DEFINED: usize = 0x4d43_0002;
/// `VG_USERREQ__GET_VBITS` — read back the definedness bitmap, so a test can
/// check that the poisoning above actually took effect instead of trusting that
/// memcheck will report something later.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
const GET_VBITS: usize = 0x4d43_0008;
/// `VG_USERREQ__COUNT_ERRORS` (a core request, not tool-specific) — how many
/// errors the tool has recorded so far.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
const COUNT_ERRORS: usize = 0x1201;

/// Mark `len` bytes at `ptr` as undefined, so valgrind reports any branch or
/// index that depends on them.
///
/// A no-op outside valgrind.
#[cfg(target_arch = "x86_64")]
pub fn poison(ptr: *const u8, len: usize) {
    // SAFETY: the request is a documented valgrind ABI; the pointer is only read
    // by valgrind, and only for `len` bytes which the caller guarantees are
    // valid. Outside valgrind the sequence touches nothing.
    unsafe {
        let mut args = [MAKE_MEM_UNDEFINED, ptr as usize, len, 0, 0, 0];
        let _ = client_request(0, &mut args);
    }
}

/// Mark `len` bytes at `ptr` as defined again — used on the *public* outputs so
/// that the test itself may legitimately branch on them.
///
/// A no-op outside valgrind.
#[cfg(target_arch = "x86_64")]
pub fn unpoison(ptr: *const u8, len: usize) {
    // SAFETY: as `poison`.
    unsafe {
        let mut args = [MAKE_MEM_DEFINED, ptr as usize, len, 0, 0, 0];
        let _ = client_request(0, &mut args);
    }
}

#[cfg(not(target_arch = "x86_64"))]
pub fn poison(_ptr: *const u8, _len: usize) {}
#[cfg(not(target_arch = "x86_64"))]
pub fn unpoison(_ptr: *const u8, _len: usize) {}

/// Whether every byte in `ptr[..len]` is currently marked *undefined* (the vbit
/// for each byte is 0xff). Outside valgrind `GET_VBITS` returns the default, so
/// this reports `false` and the control below is skipped there.
#[cfg(target_arch = "x86_64")]
pub fn all_bytes_undefined(ptr: *const u8, len: usize) -> bool {
    let mut vbits = vec![0u8; len];
    // SAFETY: as `poison` — the request only reads `len` valid bytes, and writes
    // `len` bytes into a buffer this function owns.
    //
    // The return value is not inspected: memcheck's documented convention here is
    // "1 on success", but it is the *vbitmap* that answers the question, and it is
    // only written when the request succeeded. (Checking `rc == 0` was the first
    // version of this function and it reported "poisoning did not take effect"
    // for a request that had worked.)
    unsafe {
        let mut args = [
            GET_VBITS,
            ptr as usize,
            vbits.as_mut_ptr() as usize,
            len,
            0,
            0,
        ];
        let _ = client_request(0, &mut args);
    }
    vbits.iter().all(|&b| b == 0xff)
}

/// Whether this process is running under valgrind (`VG_USERREQ__RUNNING_ON_VALGRIND`).
#[cfg(target_arch = "x86_64")]
pub fn valgrind_present() -> bool {
    // SAFETY: as `poison` — a request with no arguments.
    unsafe {
        let mut args = [0x1001usize, 0, 0, 0, 0, 0];
        client_request(0, &mut args) > 0
    }
}

#[cfg(not(target_arch = "x86_64"))]
pub fn valgrind_present() -> bool {
    false
}

/// Number of errors the tool has recorded so far (`0` outside valgrind).
#[cfg(target_arch = "x86_64")]
pub fn count_errors() -> usize {
    // SAFETY: as `poison` — a request with no arguments.
    unsafe {
        let mut args = [COUNT_ERRORS, 0, 0, 0, 0, 0];
        client_request(0, &mut args)
    }
}

#[cfg(not(target_arch = "x86_64"))]
pub fn all_bytes_undefined(_ptr: *const u8, _len: usize) -> bool {
    false
}
#[cfg(not(target_arch = "x86_64"))]
pub fn count_errors() -> usize {
    0
}

/// The leak itself: a branch on a poisoned byte, in its own `#[inline(never)]`
/// function, with a *different* observable effect in each arm.
///
/// The shape is load-bearing, and two cheaper formulations were measured to fail:
///
/// * a comparison the optimizer can fold emits a branchless `setcc`, which
///   memcheck does not report at all -- that is what made the first version of
///   this control vacuous;
/// * one sink shared by both arms is compiled to `cmov` plus a single store,
///   which is branchless too, so it is not reported either (measured: a poisoned
///   branch with one sink produced `COUNT_ERRORS` delta 0).
///
/// A third formulation used to be listed here -- an address derived from a
/// poisoned byte, `TABLE[poisoned as usize]`, "not reported either". That was
/// never measured; `secret_dependent_index` below is the measurement, and it
/// contradicts it (delta 1, reported as `Use of uninitialised value`).
///
/// Two distinct store targets cannot be expressed without a branch, because x86
/// has no conditional store. Measured on the same build: delta 1.
#[inline(never)]
fn secret_dependent_branch(byte: u8, threshold: u8) -> u8 {
    static SINK_HI: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
    static SINK_LO: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
    if byte > threshold {
        SINK_HI.store(1, core::sync::atomic::Ordering::Relaxed);
        1
    } else {
        SINK_LO.store(1, core::sync::atomic::Ordering::Relaxed);
        2
    }
}

/// The second leak class: a load whose **address** is derived from a poisoned byte.
///
/// What keeps the load real is the `black_box` on the *reference*: it hides the address
/// from the optimizer, so the load cannot be folded away. (The table itself is a `static`
/// initializer, i.e. evaluated at compile time and placed in `.rodata` -- an earlier
/// revision of this doc said "built at run time", which is not what the code does and is
/// not what makes the control work.) Measured: the same shape read without `black_box`
/// reported nothing at all (`COUNT_ERRORS` delta 0), and a control built that way would be
/// vacuous. The loaded byte is stored *and* returned, so it cannot be eliminated as dead.
///
/// Measured on valgrind 3.26.0 at `-C opt-level=2` and `=3`: memcheck reports
/// `Use of uninitialised value of size 8` attributed to this function, with
/// `COUNT_ERRORS` delta 1.
#[inline(never)]
fn secret_dependent_index(byte: u8) -> u8 {
    static TABLE: [u8; 256] = {
        let mut t = [0u8; 256];
        let mut i = 0;
        while i < 256 {
            t[i] = (i as u8).wrapping_mul(7);
            i += 1;
        }
        t
    };
    static SINK: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
    let v = core::hint::black_box(&TABLE)[byte as usize];
    SINK.store(v, core::sync::atomic::Ordering::Relaxed);
    v
}

/// Fails unless valgrind is running this process *and* the memory-poisoning
/// client request actually reaches it.
///
/// The four tests below are `#[ignore]`d outside the static build
/// `tools/ctgrind.sh` makes, so when they do execute they must not be able to
/// run vacuously: without this, running that binary directly -- no valgrind --
/// would leave every `poison` call inert, every assertion trivially true, and
/// all four tests green with nothing measured. This is also stricter than
/// `valgrind_present()` alone: the probe is the same request path the tests
/// rely on, so a valgrind that is running but not answering client requests
/// (a wrong instruction sequence, an incompatible tool) fails here instead of
/// leaving four tests to pass against unpoisoned memory.
fn require_live_valgrind() {
    assert!(
        valgrind_present(),
        "this static build runs these tests only under valgrind, and it is not under \
         valgrind now: run tools/ctgrind.sh (or start this binary under valgrind by hand); \
         a plain `cargo test` reports them `ignored` instead"
    );
    let probe = [0u8; 8];
    poison(probe.as_ptr(), probe.len());
    assert!(
        all_bytes_undefined(probe.as_ptr(), probe.len()),
        "valgrind is present but the poison client request did not take effect, so every \
         assertion in this file would be vacuous"
    );
    unpoison(probe.as_ptr(), probe.len());
}

// ── Tests ─────────────────────────────────────────────────────────────

use xchacha20_blake3_siv::{
    decrypt, decrypt_in_place_detached, encrypt, encrypt_in_place_detached, NONCE_LEN, TAG_LEN,
};

/// No branch, index or comparison in `encrypt` may depend on `key`, `nonce` or
/// the AAD **contents**.
///
/// The secrets are poisoned, the operation runs, and only then are the *public*
/// outputs unpoisoned so this test can inspect them. Anything inside the library
/// that branched on a secret would be reported by memcheck.
///
/// Run under valgrind (see `tools/ctgrind.sh`); a plain `cargo test` reports
/// this test `ignored` rather than passing it vacuously, and
/// `require_live_valgrind` fails if the build it does run in is started
/// without valgrind.
#[test]
#[cfg_attr(
    not(target_feature = "crt-static"),
    ignore = "valgrind-only: runs in the static build tools/ctgrind.sh makes"
)]
fn encrypt_does_not_branch_on_secrets() {
    require_live_valgrind();
    let key = [0x5Au8; 32];
    let nonce = [0x3Cu8; NONCE_LEN];
    let aad = *b"poisoned aad";
    // 4 KiB lands in the tag's concatenation window, so that path is checked too.
    let pt: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();

    // The plaintext is public here (an attacker-chosen message), so it stays
    // defined. The key, nonce and AAD are the secrets.
    poison(key.as_ptr(), key.len());
    poison(nonce.as_ptr(), nonce.len());
    poison(aad.as_ptr(), aad.len());

    let (ct, tag) = encrypt(&key, &nonce, &aad, &pt).unwrap();

    // Public outputs: safe to branch on from here.
    unpoison(ct.as_ptr(), ct.len());
    unpoison(tag.as_ptr(), TAG_LEN);
    unpoison(key.as_ptr(), key.len());
    unpoison(nonce.as_ptr(), nonce.len());
    unpoison(aad.as_ptr(), aad.len());

    // Assertions go through a fresh, unpoisoned call: `ct`/`tag` were computed
    // from poisoned secrets, so branching on them directly would report against
    // this file rather than against the library.
    assert_eq!(ct.len(), pt.len());
    let back = decrypt(&key, &nonce, &aad, &ct, &tag).unwrap();
    assert_eq!(back.as_slice(), pt.as_slice());
}

/// The same for `decrypt`, where the *tag* is additionally secret-adjacent: the
/// comparison must not reveal which byte differs.
///
/// The tag is public in the protocol, so it stays defined; what is poisoned is
/// the key, nonce and AAD. The point is that authenticating must not branch on
/// any of them beyond the unavoidable final decision.
#[test]
#[cfg_attr(
    not(target_feature = "crt-static"),
    ignore = "valgrind-only: runs in the static build tools/ctgrind.sh makes"
)]
fn decrypt_does_not_branch_on_secrets() {
    require_live_valgrind();
    let key = [0x11u8; 32];
    let nonce = [0x22u8; NONCE_LEN];
    let aad = *b"aad";
    let pt: Vec<u8> = (0..4096).map(|i| (i % 241) as u8).collect();
    let (ct, tag) = encrypt(&key, &nonce, &aad, &pt).unwrap();

    let mut bad_tag = tag;
    bad_tag[TAG_LEN - 1] ^= 1;

    // Poison the key material for the call under test.
    let k = key;
    let n = nonce;
    let a = aad;
    poison(k.as_ptr(), k.len());
    poison(n.as_ptr(), n.len());
    poison(a.as_ptr(), a.len());

    // The failure path wipes the plaintext and must not branch on the key or
    // AAD either.  The *result* is derived from poisoned bytes, so the test must
    // not branch on it: it is consumed through `black_box` instead.  Asserting on
    // it here would produce a valgrind report against this file rather than
    // against the library, which is noise that hides a real finding.
    let r = decrypt(&k, &n, &a, &ct, &bad_tag);
    core::hint::black_box(&r);

    unpoison(k.as_ptr(), k.len());
    unpoison(n.as_ptr(), n.len());
    unpoison(a.as_ptr(), a.len());

    // And the in-place variant, whose failure path zeroizes the caller's buffer.
    let mut buf = ct.clone();
    poison(k.as_ptr(), k.len());
    poison(n.as_ptr(), n.len());
    poison(a.as_ptr(), a.len());
    let r2 = decrypt_in_place_detached(&k, &n, &a, &mut buf, &bad_tag);
    core::hint::black_box(&r2);
    unpoison(k.as_ptr(), k.len());
    unpoison(n.as_ptr(), n.len());
    unpoison(a.as_ptr(), a.len());

    // Both decisions have to be *reached* with poisoned inputs, not just the
    // rejection: the branch is the same in either direction, and a leak on the
    // acceptance path is exactly as invisible as one on the rejection path if the
    // tests only ever reject. `tag` is the real tag for this ciphertext, computed
    // above while the key material was still defined, so these two calls
    // authenticate.
    poison(k.as_ptr(), k.len());
    poison(n.as_ptr(), n.len());
    poison(a.as_ptr(), a.len());
    let accepted = decrypt(&k, &n, &a, &ct, &tag);
    core::hint::black_box(&accepted);
    let mut buf_accepted = ct.clone();
    let accepted_in_place = decrypt_in_place_detached(&k, &n, &a, &mut buf_accepted, &tag);
    core::hint::black_box(&accepted_in_place);
    unpoison(k.as_ptr(), k.len());
    unpoison(n.as_ptr(), n.len());
    unpoison(a.as_ptr(), a.len());
    drop((accepted, accepted_in_place, buf_accepted));

    // Now the same calls with nothing poisoned, so the assertions are ordinary.
    assert!(decrypt(&key, &nonce, &aad, &ct, &bad_tag).is_err());
    let mut buf2 = ct.clone();
    assert_eq!(
        decrypt_in_place_detached(&key, &nonce, &aad, &mut buf2, &bad_tag),
        Err(xchacha20_blake3_siv::Error::AuthenticationFailed)
    );
    assert!(
        buf2.iter().all(|&b| b == 0),
        "failure must zeroize the buffer"
    );
}

/// The detached encryption entry point, so the in-place XOR path is covered too
/// (it takes a different code path through `chacha20_apply`).
#[test]
#[cfg_attr(
    not(target_feature = "crt-static"),
    ignore = "valgrind-only: runs in the static build tools/ctgrind.sh makes"
)]
fn encrypt_in_place_does_not_branch_on_secrets() {
    require_live_valgrind();
    let key = [0x77u8; 32];
    let nonce = [0x88u8; NONCE_LEN];
    let aad = *b"in-place aad";
    let mut buf: Vec<u8> = (0..4096).map(|i| (i % 253) as u8).collect();
    let expect = buf.clone();

    poison(key.as_ptr(), key.len());
    poison(nonce.as_ptr(), nonce.len());
    poison(aad.as_ptr(), aad.len());
    let tag = encrypt_in_place_detached(&key, &nonce, &aad, &mut buf).unwrap();
    unpoison(buf.as_ptr(), buf.len());
    unpoison(tag.as_ptr(), TAG_LEN);
    unpoison(key.as_ptr(), key.len());
    unpoison(nonce.as_ptr(), nonce.len());
    unpoison(aad.as_ptr(), aad.len());

    assert_ne!(
        buf, expect,
        "in-place encryption should have changed the buffer"
    );
}

/// `subtle::ConstantTimeEq` itself must not branch on the bytes it compares —
/// this is the property the tag comparison rests on.
///
/// The comparison result is derived from poisoned bytes and is therefore itself
/// undefined, so it is unpoisoned before being branched on. That is exactly the
/// situation in `decrypt`: the comparison must be branchless, and only the
/// resulting decision may branch.
#[test]
#[cfg_attr(
    not(target_feature = "crt-static"),
    ignore = "valgrind-only: runs in the static build tools/ctgrind.sh makes"
)]
fn constant_time_eq_does_not_branch_on_operands() {
    require_live_valgrind();
    let mut a = [0u8; TAG_LEN];
    let mut b = [0u8; TAG_LEN];
    for i in 0..TAG_LEN {
        a[i] = (i * 7) as u8;
        b[i] = if i == TAG_LEN - 1 { 1 } else { (i * 7) as u8 };
    }

    use subtle::ConstantTimeEq;

    poison(a.as_ptr(), a.len());
    poison(b.as_ptr(), b.len());
    // The comparison is measured with valgrind's own error counter rather than by looking
    // for a report in the run's output: `subtle`'s `ct_eq` is inlined into *this* test crate,
    // so a report from it is attributed to `subtle`/`ctgrind` and not to
    // `xchacha20_blake3_siv` — and `tools/ctgrind.sh` counts only reports whose stack names
    // this crate, which means such a report would be filed as noise and the run would print
    // PASS. An audit found that hole; this counter closes it inside the test, the same way
    // `deliberate_leak_is_detected` proves itself.
    let before = count_errors();
    let choice = a.ct_eq(&b);
    let after = count_errors();
    // The decision is output, not input; it may legitimately branch.
    unpoison(
        &choice as *const _ as *const u8,
        core::mem::size_of_val(&choice),
    );
    unpoison(a.as_ptr(), a.len());
    unpoison(b.as_ptr(), b.len());

    assert_eq!(
        after,
        before,
        "`subtle::ConstantTimeEq` produced {} memcheck error(s), so the comparison the tag \
         gate rests on is not constant-time",
        after - before
    );
    assert!(!bool::from(choice));
}

/// **Negative control.** Deliberately leaks secret data, and checks *itself*
/// that the harness can see it.
///
/// This test is the only thing standing between the check above and a vacuous
/// result, and it has to work on any Rust, glibc and valgrind the project is
/// built with. Two earlier versions did not:
///
/// * the obvious "branch on a poisoned byte" was compiled into a branchless
///   `setcc`, which memcheck does not report, so the control produced nothing;
/// * requiring the report to *name* this function then depended on frame naming,
///   which differs per toolchain.
///
/// So it now verifies itself with valgrind's own API instead of inspecting
/// output: `GET_VBITS` confirms the bytes really are marked undefined, and
/// `COUNT_ERRORS` confirms that memcheck recorded at least one error while the
/// leak was executed. Both are checked *inside* the test, so a toolchain change
/// makes this test fail loudly rather than silently pass.
#[test]
#[ignore = "deliberately leaks; run under valgrind to confirm the harness detects it"]
fn deliberate_leak_is_detected() {
    // Run-time-filled so nothing here can be constant-folded.
    let secret: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(13)).collect();
    core::hint::black_box(&secret);

    if !valgrind_present() {
        // Outside valgrind there is nothing to detect; the script runs this
        // under valgrind, and `tools/ctgrind.sh` says so if that ever changes.
        eprintln!("CONTROL_SKIPPED (not running under valgrind)");
        return;
    }

    poison(secret.as_ptr(), secret.len());
    assert!(
        all_bytes_undefined(secret.as_ptr(), secret.len()),
        "poisoning did not take effect: the client request is not reaching \
         valgrind, so every other test in this file would be vacuous"
    );

    let before = count_errors();
    let byte = core::hint::black_box(secret[3]);
    let threshold = core::hint::black_box(128u8);
    let leaked = core::hint::black_box(secret_dependent_branch(byte, threshold));
    core::hint::black_box(leaked);
    let after = count_errors();
    assert!(
        after > before,
        "memcheck recorded no error for a secret-dependent address: the leak \
         was optimized away, so this control proves nothing"
    );

    // The second class: the same poisoned byte used as an *index*. This is the
    // measurement the header and `secret_dependent_branch`'s doc used to state
    // without having taken, and they stated the wrong answer; asserting it here is
    // what keeps the prose tied to the tool.
    let index_before = count_errors();
    let indexed = core::hint::black_box(secret_dependent_index(byte));
    core::hint::black_box(indexed);
    let index_after = count_errors();
    assert!(
        index_after > index_before,
        "memcheck recorded no error for a secret-dependent *index* \
         (`TABLE[poisoned as usize]`). The constant-time claim in this file's \
         header covers address-derived leaks because this measurement says \
         memcheck reports them; if that stops being true for a valgrind or \
         toolchain change, the header has to say what is actually covered \
         instead of this test silently passing."
    );

    unpoison(secret.as_ptr(), secret.len());
    eprintln!(
        "CONTROL_LEAK_OBSERVED ({} new memcheck error(s) for the branch, {} for the index)",
        after - before,
        index_after - index_before
    );
}

/// Shared exercise for the opt-in revision modules: poison key, nonce and AAD, run all
/// four entry points (allocating encrypt/decrypt and the detached in-place pair, on
/// both the accept and reject paths), and unpoison every public output before branching.
#[cfg(any(feature = "v04", feature = "v05"))]
type RevEncrypt = fn(
    &[u8; 32],
    &[u8; NONCE_LEN],
    &[u8],
    &[u8],
) -> Result<(Vec<u8>, [u8; TAG_LEN]), xchacha20_blake3_siv::Error>;
#[cfg(any(feature = "v04", feature = "v05"))]
type RevDecrypt = fn(
    &[u8; 32],
    &[u8; NONCE_LEN],
    &[u8],
    &[u8],
    &[u8; TAG_LEN],
) -> Result<xchacha20_blake3_siv::Plaintext, xchacha20_blake3_siv::Error>;
#[cfg(any(feature = "v04", feature = "v05"))]
type RevEncryptInPlace = fn(
    &[u8; 32],
    &[u8; NONCE_LEN],
    &[u8],
    &mut [u8],
) -> Result<[u8; TAG_LEN], xchacha20_blake3_siv::Error>;
#[cfg(any(feature = "v04", feature = "v05"))]
type RevDecryptInPlace = fn(
    &[u8; 32],
    &[u8; NONCE_LEN],
    &[u8],
    &mut [u8],
    &[u8; TAG_LEN],
) -> Result<(), xchacha20_blake3_siv::Error>;

#[cfg(any(feature = "v04", feature = "v05"))]
fn exercise_revision_entry_points(
    encrypt: RevEncrypt,
    decrypt: RevDecrypt,
    encrypt_in_place: RevEncryptInPlace,
    decrypt_in_place: RevDecryptInPlace,
) {
    require_live_valgrind();
    let key = [0x5Au8; 32];
    let nonce = [0x3Cu8; NONCE_LEN];
    let aad = *b"poisoned revision aad";
    let pt: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();

    let k = key;
    let n = nonce;
    let a = aad;
    poison(k.as_ptr(), k.len());
    poison(n.as_ptr(), n.len());
    poison(a.as_ptr(), a.len());
    let (ct, tag) = encrypt(&k, &n, &a, &pt).unwrap();
    unpoison(ct.as_ptr(), ct.len());
    unpoison(tag.as_ptr(), TAG_LEN);
    unpoison(k.as_ptr(), k.len());
    unpoison(n.as_ptr(), n.len());
    unpoison(a.as_ptr(), a.len());

    let mut buf = pt.clone();
    poison(k.as_ptr(), k.len());
    poison(n.as_ptr(), n.len());
    poison(a.as_ptr(), a.len());
    let tag2 = encrypt_in_place(&k, &n, &a, &mut buf).unwrap();
    unpoison(buf.as_ptr(), buf.len());
    unpoison(tag2.as_ptr(), TAG_LEN);
    unpoison(k.as_ptr(), k.len());
    unpoison(n.as_ptr(), n.len());
    unpoison(a.as_ptr(), a.len());
    assert_eq!(buf, ct);
    assert_eq!(tag2, tag);

    let mut bad_tag = tag;
    bad_tag[TAG_LEN - 1] ^= 1;

    // Rejecting decryptions, allocating and in-place, with poisoned inputs.
    poison(k.as_ptr(), k.len());
    poison(n.as_ptr(), n.len());
    poison(a.as_ptr(), a.len());
    let rejected = decrypt(&k, &n, &a, &ct, &bad_tag);
    core::hint::black_box(&rejected);
    let mut rejected_buf = ct.clone();
    let rejected_in_place = decrypt_in_place(&k, &n, &a, &mut rejected_buf, &bad_tag);
    core::hint::black_box(&rejected_in_place);
    unpoison(k.as_ptr(), k.len());
    unpoison(n.as_ptr(), n.len());
    unpoison(a.as_ptr(), a.len());

    // Accepting decryptions, allocating and in-place, with poisoned inputs.
    poison(k.as_ptr(), k.len());
    poison(n.as_ptr(), n.len());
    poison(a.as_ptr(), a.len());
    let accepted = decrypt(&k, &n, &a, &ct, &tag);
    core::hint::black_box(&accepted);
    let mut accepted_buf = ct.clone();
    let accepted_in_place = decrypt_in_place(&k, &n, &a, &mut accepted_buf, &tag);
    core::hint::black_box(&accepted_in_place);
    unpoison(k.as_ptr(), k.len());
    unpoison(n.as_ptr(), n.len());
    unpoison(a.as_ptr(), a.len());
    drop((accepted, accepted_in_place, accepted_buf, rejected_buf));

    assert!(decrypt(&key, &nonce, &aad, &ct, &bad_tag).is_err());
    let mut buf2 = ct.clone();
    assert!(decrypt_in_place(&key, &nonce, &aad, &mut buf2, &bad_tag).is_err());
    assert!(
        buf2.iter().all(|&b| b == 0),
        "rejected in-place decrypt must zeroize the caller buffer"
    );
}

/// v0.4's four entry points with poisoned key/nonce/AAD: ctgrind must see no
/// secret-dependent branch or index in the module, not only in the crate root.
#[cfg(feature = "v04")]
#[test]
#[cfg_attr(
    not(target_feature = "crt-static"),
    ignore = "valgrind-only: runs in the static build tools/ctgrind.sh makes"
)]
fn v04_entry_points_do_not_branch_on_secrets() {
    use xchacha20_blake3_siv::v04;
    exercise_revision_entry_points(
        v04::encrypt,
        v04::decrypt,
        v04::encrypt_in_place_detached,
        v04::decrypt_in_place_detached,
    );
}

/// v0.5's four entry points with poisoned key/nonce/AAD, same constant-time check.
#[cfg(feature = "v05")]
#[test]
#[cfg_attr(
    not(target_feature = "crt-static"),
    ignore = "valgrind-only: runs in the static build tools/ctgrind.sh makes"
)]
fn v05_entry_points_do_not_branch_on_secrets() {
    use xchacha20_blake3_siv::v05;
    exercise_revision_entry_points(
        v05::encrypt,
        v05::decrypt,
        v05::encrypt_in_place_detached,
        v05::decrypt_in_place_detached,
    );
}
