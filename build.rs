//! Refuse to be packaged as a crates.io-style `.crate`, or to be built against
//! a `blake3` or `subtle` dependency edge that no longer points at its vendored
//! tree.
//!
//! `publish = false` stops `cargo publish`, but `cargo package` rewrites the
//! `blake3 = { version = ..., path = "blake3" }` and
//! `subtle = { version = ..., path = "subtle" }` dependencies to registry
//! requirements. The resulting package would silently build against unpatched
//! crates.io BLAKE3 and subtle, so this build script requires both vendored trees
//! themselves: a normative path in the manifest is not a dependency edge, and a
//! comment or a reformatted `path  =  "blake3"` can satisfy a substring check
//! without the vendored code being present.
//!
//! Two checks per fork, because they fail on different mutations and the
//! *combination* is what covers the case that was measured:
//!
//! * `blake3/Cargo.toml` and `subtle/Cargo.toml` must exist. `cargo package`
//!   strips the path dependency and does not ship either directory, so an
//!   extracted `.crate` fails here.
//! * each `blake3`/`subtle` entry in a dependency or `[patch.*]` section
//!   of this manifest must carry a matching `path`. Existence alone does not
//!   cover a manifest edit that drops the `path` key while leaving the directory
//!   in place -- measured: `cargo build --offline` succeeds against crates.io
//!   BLAKE3 1.8.7 and only the `blake3_fork_equivalence` tests notice, which a
//!   run selecting other targets would miss. For `subtle`, dropping
//!   `[patch.crates-io]` would resolve the dev graph's `universal-hash -> subtle`
//!   edge from crates.io instead of the fork.
//!
//! The second check parses the manifest rather than substring-matching it --
//! comments are stripped, *including trailing ones* (which is what
//! `# path = "blake3"` on a dependency line is), and the value has to be a
//! `path = "..."` key in the entry -- so a comment cannot satisfy it. The parser
//! also handles aliased dependencies (`alias = { package = "subtle" }`),
//! dotted keys (`subtle.path = "subtle"`), quoted or whitespace-padded section
//! headers, literal strings (where backslash is not an escape), and multi-line
//! strings/values, so none of those can hide a registry edge behind a decoy
//! passing entry.
//!
//! `[workspace.dependencies]` is not a dependency edge of this package and is
//! deliberately not counted; a package using `workspace = true` still fails the
//! per-entry `path` check unless its own entry carries the vendored path.
//!
//! `cargo package --no-verify` writes the archive without running this script.
//! Nothing can prevent that locally; such an archive is untrusted, is never
//! published or attached by CI, and does not contain the vendored fix sets.

use std::collections::BTreeMap;
use std::env;
use std::path::PathBuf;

/// `(dependency name, vendored directory, upstream version label, expected package
/// version, patch ledger)`.
const VENDORED_FORKS: [(&str, &str, &str, &str, &str); 2] = [
    (
        "blake3",
        "blake3",
        "BLAKE3 1.8.7",
        "1.8.7",
        "blake3/PATCHES.md",
    ),
    (
        "subtle",
        "subtle",
        "subtle 2.6.1",
        "2.6.1",
        "subtle/PATCHES.md",
    ),
];

fn main() {
    // Read the manifest directory at *run* time, not through `env!`: cargo may reuse a
    // build-script binary it compiled for another package copy (a `cargo package`
    // verification builds the same package/version in the same target dir), and the
    // compile-time `CARGO_MANIFEST_DIR` baked into that binary then points at the
    // package copy while the run-time variable points at the tree being built.
    let manifest_dir = PathBuf::from(
        env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR for build scripts"),
    );
    if manifest_dir.join("blake3/upstream-sync").exists() {
        panic!(
            "this is the unpatched upstream-sync comparison branch; it is not a merge \
             candidate and the build intentionally refuses it. Apply the documented local \
             patches before using this tree."
        );
    }
    // Each vendored fork's own manifest, checked by existence rather than by a substring
    // of the parent manifest: `cargo package` strips the path dependency and does not ship
    // the directory, so an extracted `.crate` fails here; the git checkout has it and passes.
    // Also check the fork's package name and version against the version the fork's local
    // patch ledger is written against: the existence check alone accepted any tree dropped
    // in its place while the panic text still claimed unpatched BLAKE3 1.8.7 / subtle 2.6.1.
    for (name, dir, upstream, version, ledger) in VENDORED_FORKS {
        let fork_manifest = manifest_dir.join(dir).join("Cargo.toml");
        let text = match std::fs::read_to_string(&fork_manifest) {
            Ok(text) => text,
            Err(error) => panic!(
                "this crate is source-only and requires the vendored `{dir}/` tree; \
                 reading {} failed ({error}). `cargo package` would rewrite the path \
                 dependency to unpatched crates.io {upstream}. Use the git checkout (or a \
                 repository archive) instead.",
                fork_manifest.display()
            ),
        };
        check_vendored_package(&text, name, upstream, version, ledger);
    }
    // The dependency edges themselves. `cargo package` is caught by the existence check
    // above; this catches a source-tree manifest whose `path` key was dropped, which would
    // compile and resolve crates.io crates while the vendored trees sit unused beside it.
    let manifest = std::fs::read_to_string(manifest_dir.join("Cargo.toml"))
        .expect("the parent manifest must be readable");
    for (name, dir, upstream, _, ledger) in VENDORED_FORKS {
        check_is_a_path_dependency(&manifest, name, dir, upstream, ledger);
    }
    println!("cargo:rerun-if-changed=Cargo.toml");
    // Watch `blake3` (the parent directory) rather than `blake3/upstream-sync`: Cargo
    // reruns a build script unconditionally on every build when a rerun-if-changed path
    // is absent, while watching the existing parent still fires when the comparison
    // branch's `upstream-sync/` directory is created or removed. That keeps the
    // upstream-sync refusal below from silently going stale across a branch switch.
    // The vendored manifests' own identity is checked above too, so a swapped tree's
    // changed Cargo.toml must retrigger this script as well.
    println!("cargo:rerun-if-changed=blake3");
    println!("cargo:rerun-if-changed=blake3/Cargo.toml");
    println!("cargo:rerun-if-changed=subtle/Cargo.toml");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-check-cfg=cfg(xsiv_wasm64_chacha_simd)");
    println!("cargo:rerun-if-changed=src/wasm64_chacha.c");
    configure_wasm64_chacha_simd(&manifest_dir);
}

/// Build `src/wasm64_chacha.c` with `-msimd128` for `wasm64-*` targets when the
/// `pure` feature is off and a supporting C compiler (clang) is available.
///
/// `wasm64` cannot use `core::arch::wasm64` on stable Rust (`simd_wasm64` is
/// unstable), so its ChaCha20 SIMD128 kernels are compiled here without adding a
/// `cc` build-dependency (which would alter `Cargo.lock`). The object file is
/// wrapped into an `ar` static archive with a symbol index in `OUT_DIR` and
/// linked with `cargo:rustc-link-lib=static`, which propagates from this crate's
/// rlib to downstream `cdylib` and binary targets.
///
/// If no compiler accepts `-msimd128`, fall back to the scalar ChaCha20 core with
/// a build warning instead of failing the build. Callers cross-compiling on a
/// host whose default `cc` cannot target wasm64 SIMD can point `CC` (or
/// `CC_<target>`) at `clang`.
fn configure_wasm64_chacha_simd(manifest_dir: &std::path::Path) {
    let target = env::var("TARGET").unwrap_or_default();
    if !target.starts_with("wasm64") || env::var_os("CARGO_FEATURE_PURE").is_some() {
        return;
    }
    let underscored = target.replace('-', "_");
    for key in [
        format!("CC_{target}"),
        format!("CC_{underscored}"),
        "TARGET_CC".to_string(),
        "CC".to_string(),
    ] {
        println!("cargo:rerun-if-env-changed={key}");
    }
    let cc_candidates = compiler_candidates(&target, |k| env::var(k).ok());

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("Cargo sets OUT_DIR"));
    let obj = out_dir.join("xsiv_wasm64_chacha.o");
    let src_file = manifest_dir.join("src/wasm64_chacha.c");
    let triple_arg = format!("--target={target}");

    let mut compiled = false;
    for cc in &cc_candidates {
        // A bare path that exists on disk (`C:\Program Files\LLVM\bin\clang.exe`
        // without surrounding quotes) must not be split on its internal space;
        // only wrapper/flag spellings (`ccache clang -foo`, `"/path a/clang" -x`)
        // are tokenised by `split_cc_command`.
        let trimmed = cc.trim();
        let tokens = if std::path::Path::new(trimmed).is_file() {
            vec![trimmed.to_string()]
        } else {
            split_cc_command(trimmed)
        };
        let Some((prog, args)) = tokens.split_first() else {
            continue;
        };
        let mut cmd = std::process::Command::new(prog);
        cmd.args(args);
        cmd.args([
            triple_arg.as_str(),
            "-msimd128",
            "-std=c11",
            "-O2",
            "-fno-builtin",
            "-c",
            src_file.to_str().expect("utf-8 source path"),
            "-o",
            obj.to_str().expect("utf-8 object path"),
        ]);
        cmd.stderr(std::process::Stdio::null());
        if let Ok(st) = cmd.status() {
            if st.success() {
                compiled = true;
                break;
            }
        }
    }

    if !compiled {
        println!(
            "cargo:warning=no C compiler supporting `-msimd128` found for {target} \
             (set CC=clang to enable wasm64 ChaCha20 SIMD128); using scalar ChaCha20"
        );
        return;
    }

    let bytes = match std::fs::read(&obj) {
        Ok(b) => b,
        Err(error) => {
            println!(
                "cargo:warning=could not read compiled wasm64 ChaCha object ({error}); using scalar ChaCha20"
            );
            return;
        }
    };
    let archive = out_dir.join("libxsiv_wasm64_chacha.a");
    if let Err(error) = write_chacha_archive(&archive, &bytes) {
        println!(
            "cargo:warning=could not write wasm64 ChaCha archive ({error}); using scalar ChaCha20"
        );
        return;
    }
    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=xsiv_wasm64_chacha");
    println!("cargo:rustc-cfg=xsiv_wasm64_chacha_simd");
}

/// Ordered compiler candidates for the `wasm64` ChaCha C kernel.
///
/// An explicitly configured compiler (`CC_<target>`, `CC_<underscored>`,
/// `TARGET_CC`, `CC`, in that precedence order) is authoritative: if the caller
/// sets `CC=/nonexistent` (e.g. deliberately testing or forcing the scalar
/// fallback, or cross-compiling with a specific toolchain) we must NOT ignore
/// that choice and silently compile v128 code with some unrelated `clang` found
/// on `PATH`. `clang` is only the default when the caller configured none of
/// the compiler environment variables.
fn compiler_candidates<F>(target: &str, lookup: F) -> Vec<String>
where
    F: Fn(&str) -> Option<String>,
{
    let underscored = target.replace('-', "_");
    let explicit: Vec<String> = [
        format!("CC_{target}"),
        format!("CC_{underscored}"),
        "TARGET_CC".to_string(),
        "CC".to_string(),
    ]
    .into_iter()
    .filter_map(|key| {
        lookup(&key)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    })
    .collect();
    if explicit.is_empty() {
        vec!["clang".to_string()]
    } else {
        explicit
    }
}

/// Split a `CC` environment value (`"clang"`, `"ccache clang -target …"`, or
/// `"/path with spaces/clang"` with optional surrounding quotes) into program
/// and argument tokens.
fn split_cc_command(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote = None;
    for ch in s.chars() {
        match (quote, ch) {
            (Some(q), c) if c == q => quote = None,
            (None, '"') | (None, '\'') => quote = Some(ch),
            (None, c) if c.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            (_, c) => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Write a Unix `ar` archive holding the object and a standard symbol index
/// (`/` member: big-endian u32 count, member offsets, NUL-terminated names) for
/// the ChaCha C kernel's two exported symbols. `wasm-ld` resolves static
/// archives through this index.
fn write_chacha_archive(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let symbols = [
        "xsiv_chacha20_xor_blocks2_wasm64",
        "xsiv_chacha20_block1_wasm64",
    ];
    let names_bytes: usize = symbols.iter().map(|s| s.len() + 1).sum();
    let index_body_len = 4 + symbols.len() * 4 + names_bytes;
    let index_padded = index_body_len + (index_body_len % 2);
    let obj_offset = 8 + 60 + index_padded;

    let mut f = std::fs::File::create(path)?;
    f.write_all(b"!<arch>\n")?;
    write_ar_header(&mut f, "/", index_body_len)?;

    let mut idx = Vec::with_capacity(index_body_len);
    idx.extend_from_slice(&(symbols.len() as u32).to_be_bytes());
    for _ in &symbols {
        idx.extend_from_slice(&(obj_offset as u32).to_be_bytes());
    }
    for sym in &symbols {
        idx.extend_from_slice(sym.as_bytes());
        idx.push(0);
    }
    f.write_all(&idx)?;
    if index_body_len % 2 != 0 {
        f.write_all(b"\n")?;
    }

    write_ar_header(&mut f, "chacha.o", data.len())?;
    f.write_all(data)?;
    if data.len() % 2 != 0 {
        f.write_all(b"\n")?;
    }
    Ok(())
}

fn write_ar_header(f: &mut std::fs::File, name: &str, size: usize) -> std::io::Result<()> {
    use std::io::Write;
    // System V / GNU `ar` terminates regular member names with `/` inside the
    // 16-byte name field (`/` alone names the symbol-index member).
    let field_name = if name == "/" {
        "/".to_string()
    } else {
        format!("{name}/")
    };
    assert!(field_name.len() <= 16, "ar member name too long: {name}");
    let hdr = format!(
        "{field_name:<16}{:<12}{:<6}{:<8}{:<6}{:<10}`\n",
        0, 0, 0, 0o100644, size
    );
    assert_eq!(hdr.len(), 60);
    f.write_all(hdr.as_bytes())
}

/// The `(name, version)` fields of the `[package]` table in a Cargo manifest.
///
/// Uses the same comment/string-aware lexer as the dependency parser, so a commented
/// `version = "..."` or a version-shaped string in another table cannot satisfy it.
/// Cargo accepts table headers, dotted keys, quoted keys, inline tables and literal
/// strings for the same package identity; the legal spellings are all handled here so a
/// valid manifest is not misread as an unreviewed fork.
fn package_name_and_version(manifest: &str) -> (Option<String>, Option<String>) {
    let mut lex = StringLexState::default();
    let mut in_root = true;
    let mut in_package = false;
    let mut name = None;
    let mut version = None;

    fn assign_package_field(
        name: &mut Option<String>,
        version: &mut Option<String>,
        field: &str,
        value: &str,
    ) {
        match field {
            "name" => *name = parse_value_string(value),
            "version" => *version = parse_value_string(value),
            _ => {}
        }
    }

    for raw in manifest.lines() {
        let Some(sanitized) = sanitize_line(raw, &mut lex) else {
            continue;
        };
        let line = sanitized.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            in_root = false;
            in_package = parse_header_inner(line)
                .and_then(parse_dotted_key)
                .is_some_and(|segments| segments.len() == 1 && segments[0] == "package");
            continue;
        }
        let Some((key, value)) = split_key_value(line) else {
            continue;
        };
        let Some(segments) = parse_dotted_key(key) else {
            continue;
        };
        let value = value.trim();
        if !in_package {
            // Dotted key at the document root (not inside another table):
            // `package.name = "..."`, `"package".version = "..."`, or
            // `package = { name = "...", ... }`. A dotted key inside `[dependencies]`
            // is relative to that table and must not be mistaken for the package
            // identity.
            if in_root {
                if segments.len() == 2 && segments[0] == "package" {
                    assign_package_field(&mut name, &mut version, &segments[1], value);
                } else if segments.len() == 1 && segments[0] == "package" && value.starts_with('{')
                {
                    for field in inline_table_fields(value) {
                        if field.key.len() == 1 {
                            assign_package_field(
                                &mut name,
                                &mut version,
                                &field.key[0],
                                &field.raw,
                            );
                        }
                    }
                }
            }
            continue;
        }
        // Inside `[package]`, a dotted key is relative to that table:
        // `package.name = ...` would mean `package.package.name`, not the field.
        if segments.len() == 1 {
            assign_package_field(&mut name, &mut version, &segments[0], value);
        }
    }
    (name, version)
}

/// Require the vendored fork manifest to be the named package at the expected version.
fn check_vendored_package(
    manifest: &str,
    expected_name: &str,
    upstream: &str,
    expected_version: &str,
    ledger: &str,
) {
    let (name, version) = package_name_and_version(manifest);
    if name.as_deref() != Some(expected_name) || version.as_deref() != Some(expected_version) {
        panic!(
            "the vendored fork manifest declares package {:?} version {:?}, expected \
             `{expected_name}` {expected_version} ({upstream}). The local fixes recorded in \
             {ledger} are written against that upstream base; a different tree must be \
             audited and its patch ledger updated before use.",
            name, version
        );
    }
}

/// Whether a `path` value names the vendored fork.
///
/// Normalised rather than compared byte for byte, because the *legal* spellings of the same
/// edge were rejected as if they were a missing one: `path = './blake3'` (TOML literal
/// string), `path = "./blake3"` (cargo resolves a leading `./`) and `path = "blake3/"` (a
/// trailing separator) all point at the fork, and each panicked this check. A false refusal
/// is not a security hole -- it fails the build -- but "the manifest must be written one
/// specific way" is not what this check is for, and the earlier fix for
/// `[dependencies."blake3"]` was the same class.
fn path_is_the_vendored_fork(value: &str, fork_dir: &str) -> bool {
    let mut v = value.trim();
    while let Some(rest) = v.strip_prefix("./") {
        v = rest;
    }
    v.trim_end_matches('/') == fork_dir
}

/// A sentence appended when the entry inherits its `path` from a workspace table this check
/// cannot see, so the failure names the real problem instead of a missing key that is not
/// missing in the manifest being read.
fn workspace_hint(fork_dir: &str) -> String {
    format!(
        " (`workspace = true` moves the edge into a `[workspace.dependencies]` table \
         outside this manifest, which this check cannot read; keep `path = \"{fork_dir}\"` \
         here.)"
    )
}

struct ForkInfo<'a> {
    crate_name: &'a str,
    fork_dir: &'a str,
    upstream: &'a str,
    ledger: &'a str,
}

/// Every `name` entry (including aliases whose `package` names it) in a dependency or
/// `[patch.*]` section of `manifest` must read `path = "dir"`.
///
/// Panics otherwise, so a build fails rather than silently linking unpatched registry
/// crates. Mirrors `the_vendored_fork_is_wired_in_by_path` in
/// `tests/blake3_fork_equivalence.rs`, which asserts the same property from the test side;
/// the duplication is deliberate -- the test needs a test run to fire, and this fires on the
/// first `cargo build`.
fn check_is_a_path_dependency(
    manifest: &str,
    crate_name: &str,
    fork_dir: &str,
    upstream: &str,
    ledger: &str,
) {
    let fork = ForkInfo {
        crate_name,
        fork_dir,
        upstream,
        ledger,
    };
    let mut checked = 0usize;
    let mut lex = StringLexState::default();
    let mut current = SectionState::Other;
    // Only a multi-line value in a dependency container needs accumulation; table-form
    // headers track their nested depth directly on `SectionState::Entry`.
    let mut pending: Option<(Vec<String>, String, i32)> = None;

    for raw in manifest.lines() {
        let Some(sanitized) = sanitize_line(raw, &mut lex) else {
            continue;
        };
        let line = sanitized.trim();
        if line.is_empty() {
            continue;
        }

        if let Some((_, value, depth)) = pending.as_mut() {
            value.push(' ');
            value.push_str(line);
            *depth += bracket_delta(line);
            if *depth <= 0 {
                let (key, value, _) = pending.take().expect("checked above");
                if let SectionState::Container { entries, .. } = &mut current {
                    record_dependency(&mut entries.entries, &key, &value);
                }
            }
            continue;
        }
        if let SectionState::Entry { depth, .. } = &mut current {
            if *depth > 0 {
                *depth += bracket_delta(line);
                continue;
            }
        }

        if line.starts_with("[[") && line.ends_with("]]") {
            finish_section(&mut current, &mut checked, &fork);
            current = SectionState::Other;
            continue;
        }
        if let Some(inner) = parse_header_inner(line) {
            finish_section(&mut current, &mut checked, &fork);
            let segments = parse_dotted_key(inner).unwrap_or_default();
            current = section_from_segments(&segments);
            continue;
        }

        match &mut current {
            SectionState::Other => {}
            SectionState::Container { label: _, entries } => {
                let Some((key, value)) = split_key_value(line) else {
                    continue;
                };
                let Some(segments) = parse_dotted_key(key) else {
                    continue;
                };
                let value = value.trim();
                let delta = bracket_delta(value);
                if delta > 0 {
                    pending = Some((segments, value.to_string(), delta));
                } else {
                    record_dependency(&mut entries.entries, &segments, value);
                }
            }
            SectionState::Entry {
                label: _,
                key: _,
                entry,
                depth,
            } => {
                let Some((key, value)) = split_key_value(line) else {
                    continue;
                };
                let Some(segments) = parse_dotted_key(key) else {
                    continue;
                };
                let value = value.trim();
                let delta = bracket_delta(value);
                if delta > 0 {
                    *depth = delta;
                    continue;
                }
                if segments.len() != 1 {
                    continue;
                }
                match segments[0].as_str() {
                    "path" => entry.path = parse_value_string(value),
                    "package" => entry.package = parse_value_string(value),
                    "workspace" => entry.workspace = value == "true",
                    _ => {}
                }
            }
        }
    }

    if pending.is_some() {
        panic!("manifest has an unterminated multi-line dependency value");
    }
    if let SectionState::Entry { depth, .. } = &current {
        if *depth > 0 {
            panic!("manifest has an unterminated multi-line value in a dependency table");
        }
    }
    finish_section(&mut current, &mut checked, &fork);
    if checked == 0 {
        // `cargo` itself rejects a manifest with no `{crate_name}` dependency at all (it
        // is imported by `src/lib.rs`), so reaching here means the parser above stopped
        // recognising dependency entries -- which would make the check vacuous rather than
        // failing it. Refuse to build instead of pretending it passed.
        panic!(
            "no `{crate_name}` dependency entry was found in this manifest; the \
             dependency-edge check cannot have run, so the vendored fork is unverified. \
             This means the manifest parser in build.rs no longer matches the manifest's \
             shape."
        );
    }
}

#[derive(Default)]
struct DepEntry {
    package: Option<String>,
    path: Option<String>,
    workspace: bool,
}

#[derive(Default)]
struct EntryMap {
    entries: BTreeMap<String, DepEntry>,
}

enum SectionState {
    Other,
    Container {
        label: String,
        entries: EntryMap,
    },
    Entry {
        label: String,
        key: String,
        entry: DepEntry,
        depth: i32,
    },
}

fn dep_kind(name: &str) -> bool {
    matches!(
        name,
        "dependencies" | "dev-dependencies" | "build-dependencies"
    )
}

fn is_dep_container(segments: &[String]) -> bool {
    match segments {
        [one] => dep_kind(one),
        [target, _, kind] if target == "target" => dep_kind(kind),
        _ => false,
    }
}

fn is_patch_container(segments: &[String]) -> bool {
    // Cargo accepts both the `crates-io` alias and explicit registry URLs
    // (e.g. `[patch."https://github.com/rust-lang/crates.io-index"]`); check
    // every patch table so a spelling change cannot hide a fork edge.
    segments.len() == 2 && segments[0] == "patch"
}

fn dep_table_entry(segments: &[String]) -> Option<&str> {
    if segments.len() == 2 && dep_kind(&segments[0]) {
        Some(&segments[1])
    } else if segments.len() == 4 && segments[0] == "target" && dep_kind(&segments[2]) {
        Some(&segments[3])
    } else if segments.len() == 3 && segments[0] == "patch" {
        Some(&segments[2])
    } else {
        None
    }
}

fn section_from_segments(segments: &[String]) -> SectionState {
    if is_dep_container(segments) || is_patch_container(segments) {
        SectionState::Container {
            label: segments.join("."),
            entries: EntryMap::default(),
        }
    } else if let Some(key) = dep_table_entry(segments) {
        SectionState::Entry {
            label: segments.join("."),
            key: key.to_string(),
            entry: DepEntry::default(),
            depth: 0,
        }
    } else {
        SectionState::Other
    }
}

fn finish_section(section: &mut SectionState, checked: &mut usize, fork: &ForkInfo<'_>) {
    let old = std::mem::replace(section, SectionState::Other);
    match old {
        SectionState::Container { label, entries } => {
            for (key, entry) in entries.entries {
                check_entry(&label, &key, &entry, checked, fork);
            }
        }
        SectionState::Entry {
            label,
            key,
            entry,
            depth: _,
        } => {
            check_entry(&label, &key, &entry, checked, fork);
        }
        SectionState::Other => {}
    }
}

fn check_entry(label: &str, key: &str, entry: &DepEntry, checked: &mut usize, fork: &ForkInfo<'_>) {
    let crate_name = fork.crate_name;
    let fork_dir = fork.fork_dir;
    let upstream = fork.upstream;
    let ledger = fork.ledger;
    let targets_fork = key == crate_name || entry.package.as_deref() == Some(crate_name);
    if !targets_fork {
        return;
    }
    *checked += 1;
    if !entry
        .path
        .as_deref()
        .is_some_and(|p| path_is_the_vendored_fork(p, fork_dir))
    {
        let hint = if entry.workspace {
            workspace_hint(fork_dir)
        } else {
            String::new()
        };
        panic!(
            "the `{crate_name}` entry `{key}` in [{label}] does not carry a `path` pointing \
             at the vendored fork (path is {:?}). Without the path edge the build resolves \
             crates.io {upstream} and none of the fixes in {ledger} are present. Restore the \
             `path` key (see the distribution policy in PATCHES.md).{hint}",
            entry.path
        );
    }
}

struct InlineField {
    key: Vec<String>,
    raw: String,
    value: Option<String>,
}

fn record_dependency(entries: &mut BTreeMap<String, DepEntry>, segments: &[String], value: &str) {
    let Some(first) = segments.first() else {
        return;
    };
    let entry = entries.entry(first.clone()).or_default();
    match segments.len() {
        1 => {
            let trimmed = value.trim();
            if trimmed.starts_with('{') {
                for field in inline_table_fields(trimmed) {
                    if field.key.len() != 1 {
                        continue;
                    }
                    match field.key[0].as_str() {
                        "path" => entry.path = field.value,
                        "package" => entry.package = field.value,
                        "workspace" => entry.workspace = field.raw.trim() == "true",
                        _ => {}
                    }
                }
            }
        }
        2 => match segments[1].as_str() {
            "path" => entry.path = parse_value_string(value),
            "package" => entry.package = parse_value_string(value),
            "workspace" => entry.workspace = value.trim() == "true",
            _ => {}
        },
        _ => {}
    }
}

/// State of a multi-line TOML string while lines are scanned.
#[derive(Default)]
struct StringLexState {
    multi: Option<u8>,
}

/// Remove a TOML comment (an unquoted `#` to end of line) and handle strings spanning
/// lines. Returns `None` when the line contains no code outside a multi-line string.
fn sanitize_line(raw: &str, state: &mut StringLexState) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(q) = state.multi {
            let mut closed = false;
            while i < bytes.len() {
                if q == b'"' && bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == q && i + 2 < bytes.len() && bytes[i + 1] == q && bytes[i + 2] == q {
                    i += 3;
                    state.multi = None;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return if out.is_empty() { None } else { Some(out) };
            }
            continue;
        }
        let c = bytes[i];
        if c == b'#' {
            break;
        }
        if c == b'"' || c == b'\'' {
            if i + 2 < bytes.len() && bytes[i + 1] == c && bytes[i + 2] == c {
                out.push(c as char);
                out.push(c as char);
                out.push(c as char);
                i += 3;
                let mut closed = false;
                while i < bytes.len() {
                    if c == b'"' && bytes[i] == b'\\' {
                        out.push('\\');
                        i += 1;
                        if i < bytes.len() {
                            out.push(bytes[i] as char);
                            i += 1;
                        }
                        continue;
                    }
                    if bytes[i] == c
                        && i + 2 < bytes.len()
                        && bytes[i + 1] == c
                        && bytes[i + 2] == c
                    {
                        out.push(c as char);
                        out.push(c as char);
                        out.push(c as char);
                        i += 3;
                        closed = true;
                        break;
                    }
                    out.push(bytes[i] as char);
                    i += 1;
                }
                if !closed {
                    state.multi = Some(c);
                    return Some(out);
                }
                continue;
            }
            out.push(c as char);
            i += 1;
            while i < bytes.len() {
                if c == b'"' && bytes[i] == b'\\' {
                    out.push('\\');
                    i += 1;
                    if i < bytes.len() {
                        out.push(bytes[i] as char);
                        i += 1;
                    }
                    continue;
                }
                let ch = bytes[i];
                out.push(ch as char);
                i += 1;
                if ch == c {
                    break;
                }
            }
            continue;
        }
        out.push(c as char);
        i += 1;
    }
    Some(out)
}

fn bracket_delta(s: &str) -> i32 {
    let b = s.as_bytes();
    let mut delta = 0i32;
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if c == b'"' || c == b'\'' {
            if i + 2 < b.len() && b[i + 1] == c && b[i + 2] == c {
                i += 3;
                while i < b.len() {
                    if c == b'"' && b[i] == b'\\' {
                        i = (i + 2).min(b.len());
                        continue;
                    }
                    if b[i] == c && i + 2 < b.len() && b[i + 1] == c && b[i + 2] == c {
                        i += 3;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            i += 1;
            while i < b.len() {
                if c == b'"' && b[i] == b'\\' {
                    i = (i + 2).min(b.len());
                    continue;
                }
                if b[i] == c {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        match c {
            b'{' | b'[' => delta += 1,
            b'}' | b']' => delta -= 1,
            _ => {}
        }
        i += 1;
    }
    delta
}

fn skip_string(b: &[u8], start: usize) -> usize {
    let q = b[start];
    if start + 2 < b.len() && b[start + 1] == q && b[start + 2] == q {
        let mut i = start + 3;
        while i < b.len() {
            if q == b'"' && b[i] == b'\\' {
                i = (i + 2).min(b.len());
                continue;
            }
            if b[i] == q && i + 2 < b.len() && b[i + 1] == q && b[i + 2] == q {
                return i + 3;
            }
            i += 1;
        }
        return b.len();
    }
    let mut i = start + 1;
    while i < b.len() {
        if q == b'"' && b[i] == b'\\' {
            i = (i + 2).min(b.len());
            continue;
        }
        if b[i] == q {
            return i + 1;
        }
        i += 1;
    }
    b.len()
}

fn split_key_value(line: &str) -> Option<(&str, &str)> {
    let b = line.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if c == b'"' || c == b'\'' {
            i = skip_string(b, i);
            continue;
        }
        if c == b'=' {
            return Some((&line[..i], &line[i + 1..]));
        }
        i += 1;
    }
    None
}

fn parse_header_inner(line: &str) -> Option<&str> {
    let b = line.as_bytes();
    if b.first() != Some(&b'[') || b.get(1) == Some(&b'[') {
        return None;
    }
    let mut i = 1usize;
    while i < b.len() {
        let c = b[i];
        if c == b'"' || c == b'\'' {
            i = skip_string(b, i);
            continue;
        }
        if c == b']' {
            let rest = line[i + 1..].trim();
            if rest.is_empty() {
                return Some(&line[1..i]);
            }
            return None;
        }
        i += 1;
    }
    None
}

fn parse_hex_digits(s: &str) -> Option<u32> {
    u32::from_str_radix(s, 16).ok()
}

/// Parse one TOML string literal starting at `start`, returning its value and the next
/// byte index. Supports basic `"..."` with escapes and literal `'...'` where backslash is
/// data.
fn parse_string_at(b: &[u8], start: usize) -> Option<(String, usize)> {
    if start >= b.len() {
        return None;
    }
    let q = b[start];
    if q != b'"' && q != b'\'' {
        return None;
    }
    let mut out = String::new();
    let mut i = start + 1;
    while i < b.len() {
        let c = b[i];
        if q == b'"' {
            if c == b'\\' {
                i += 1;
                if i >= b.len() {
                    return None;
                }
                let e = b[i];
                match e {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b't' => out.push('\t'),
                    b'r' => out.push('\r'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'u' | b'U' => {
                        let n = if e == b'u' { 4 } else { 8 };
                        if i + 1 + n > b.len() {
                            return None;
                        }
                        let digits = std::str::from_utf8(&b[i + 1..i + 1 + n]).ok()?;
                        let code = parse_hex_digits(digits)?;
                        out.push(char::from_u32(code)?);
                        i += 1 + n;
                        continue;
                    }
                    other => out.push(other as char),
                }
                i += 1;
                continue;
            }
            if c == b'"' {
                return Some((out, i + 1));
            }
            out.push(c as char);
            i += 1;
        } else {
            if c == b'\'' {
                return Some((out, i + 1));
            }
            out.push(c as char);
            i += 1;
        }
    }
    None
}

fn parse_value_string(value: &str) -> Option<String> {
    let t = value.trim();
    if t.starts_with("\"\"\"") || t.starts_with("'''") {
        let q = t.as_bytes()[0];
        let delim = if q == b'"' { "\"\"\"" } else { "'''" };
        if t.len() >= 6 && t.ends_with(delim) {
            let inner = &t[3..t.len() - 3];
            if q == b'"' {
                return parse_string_at(format!("\"{inner}\"").as_bytes(), 0).map(|(v, _)| v);
            }
            return Some(inner.to_string());
        }
        return None;
    }
    let b = t.as_bytes();
    if b.first() != Some(&b'"') && b.first() != Some(&b'\'') {
        return None;
    }
    let (val, next) = parse_string_at(b, 0)?;
    if t[next..].trim().is_empty() {
        Some(val)
    } else {
        None
    }
}

fn skip_inline_value(b: &[u8], mut i: usize) -> usize {
    let mut depth = 0i32;
    while i < b.len() {
        let c = b[i];
        if c == b'"' || c == b'\'' {
            i = skip_string(b, i);
            continue;
        }
        match c {
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
                i += 1;
            }
            b',' if depth == 0 => break,
            _ => i += 1,
        }
    }
    i
}

fn inline_table_fields(table: &str) -> Vec<InlineField> {
    let b = table.as_bytes();
    let mut i = 0usize;
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= b.len() || b[i] != b'{' {
        return Vec::new();
    }
    i += 1;
    let mut fields = Vec::new();
    loop {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() || b[i] == b'}' {
            break;
        }
        let key_start = i;
        let mut j = i;
        while j < b.len() {
            let c = b[j];
            if c == b'"' || c == b'\'' {
                j = skip_string(b, j);
                continue;
            }
            if c == b'=' || c == b',' || c == b'}' {
                break;
            }
            j += 1;
        }
        if j >= b.len() || b[j] != b'=' {
            break;
        }
        let key = table[key_start..j].trim();
        let key = parse_dotted_key(key).unwrap_or_default();
        i = j + 1;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let val_start = i;
        let mut value = None;
        if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
            if let Some((v, next)) = parse_string_at(b, i) {
                value = Some(v);
                i = next;
            } else {
                i = skip_inline_value(b, i);
            }
        } else {
            i = skip_inline_value(b, i);
        }
        let raw = table[val_start..i].trim().to_string();
        fields.push(InlineField { key, raw, value });
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < b.len() && b[i] == b',' {
            i += 1;
            continue;
        }
        if i < b.len() && b[i] == b'}' {
            break;
        }
        if i >= b.len() {
            break;
        }
        i += 1;
    }
    fields
}

/// A TOML bare or quoted key as its bare form: `"blake3"` -> `blake3`. Cargo accepts
/// `[dependencies."blake3"]` and `"blake3" = ...`, and a parser that compared the raw text
/// missed them: a *valid* manifest spelled that way made `checked == 0` and this build
/// script panic (a false positive), and the entry was invisible to the path check
/// (measured).
fn parse_dotted_key(key: &str) -> Option<Vec<String>> {
    let b = key.as_bytes();
    let mut i = 0usize;
    let mut segments = Vec::new();
    loop {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let segment = if b[i] == b'"' || b[i] == b'\'' {
            let (value, next) = parse_string_at(b, i)?;
            i = next;
            value
        } else {
            let start = i;
            while i < b.len() && b[i] != b'.' && !b[i].is_ascii_whitespace() {
                i += 1;
            }
            if start == i {
                return None;
            }
            key[start..i].to_string()
        };
        segments.push(segment);
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        if b[i] == b'.' {
            i += 1;
            continue;
        }
        return None;
    }
    if segments.is_empty() {
        None
    } else {
        Some(segments)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(manifest: &str) -> Result<(), String> {
        let result = std::panic::catch_unwind(|| {
            check_is_a_path_dependency(
                manifest,
                "subtle",
                "subtle",
                "subtle 2.6.1",
                "subtle/PATCHES.md",
            );
        });
        result.map_err(|e| {
            e.downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_else(|| "panic".to_string())
        })
    }

    #[test]
    fn accepts_normal_path_forms() {
        for manifest in [
            "[dependencies]\nsubtle = { path = \"subtle\" }\n",
            "[dependencies]\nsubtle = { path = './subtle' }\n",
            "[dependencies.subtle]\npath = \"subtle/\"\n",
            "[\"dependencies\"]\n\"subtle\" = { path = \"subtle\" }\n",
            "[dependencies]\nsubtle.path = \"subtle\"\n",
            "[dependencies]\ns2 = { package = \"subtle\", path = \"subtle\" }\n",
            "[dependencies]\nsubtle = { note = 'a\\', path = \"subtle\" }\n",
            "[dependencies]\nsubtle = { path = \"subtle\" }\n[dev-dependencies]\nlibc = { version = \"0.2\", note = \"{{{\" }\n",
            "[dependencies]\nsubtle = { path = \"subtle\" }\n[dev-dependencies]\nlibc = \"\"\"\nsubtle = { version = \"2.6\" }\n\"\"\"\n",
            "[patch . \"crates-io\"]\nsubtle = { path = \"subtle\" }\n",
            "[patch.\"https://github.com/rust-lang/crates.io-index\"]\nsubtle = { path = \"subtle\" }\n",
            "[target.'cfg(unix)'.dependencies]\nsubtle = { path = \"subtle\" }\n",
        ] {
            assert!(check(manifest).is_ok(), "rejected valid manifest: {manifest}");
        }
    }

    #[test]
    fn rejects_aliases_without_path() {
        let err = check("[dependencies]\nsubtle = { path = \"subtle\" }\nfoo = { package = \"subtle\", version = \"2.5\" }\n")
            .expect_err("alias should be rejected");
        assert!(err.contains("foo"), "{err}");
    }

    #[test]
    fn rejects_dotted_key_after_workspace_decoy() {
        let err = check("[workspace.dependencies]\nsubtle = { path = \"subtle\" }\n[dependencies]\nsubtle.version = \"2.6.1\"\n")
            .expect_err("dotted registry edge should be rejected");
        assert!(err.contains("subtle"), "{err}");
    }

    #[test]
    fn rejects_string_brace_swallowing_following_entry() {
        let err = check("[dependencies]\nsubtle = { path = \"subtle\" }\n[dev-dependencies]\nlibc = { note = \"{{{\" }\nsubtle = { version = \"2.6.1\" }\n")
            .expect_err("later registry entry should not be swallowed");
        assert!(err.contains("subtle"), "{err}");
    }

    #[test]
    fn rejects_quoted_patch_registry_without_path() {
        let err = check("[dependencies]\nsubtle = { path = \"subtle\" }\n[patch.\"crates-io\"]\nsubtle = { git = \"https://example.invalid/subtle\" }\n")
            .expect_err("patch registry edge should be checked");
        assert!(err.contains("patch"), "{err}");
    }

    #[test]
    fn rejects_url_patch_registry_without_path() {
        let err = check("[dependencies]\nsubtle = { path = \"subtle\" }\n[patch.\"https://github.com/rust-lang/crates.io-index\"]\nsubtle = { git = \"https://example.invalid/subtle\" }\n")
            .expect_err("URL patch registry edge should be checked");
        assert!(err.contains("patch"), "{err}");
    }

    #[test]
    fn rejects_alias_table_without_path() {
        let err = check("[dependencies]\nsubtle = { path = \"subtle\" }\n[dependencies.s2]\npackage = \"subtle\"\nversion = \"2.5\"\n")
            .expect_err("alias table should be rejected");
        assert!(err.contains("s2"), "{err}");
    }

    #[test]
    fn rejects_nested_inline_table_path() {
        let err = check("[dependencies]\nsubtle = { note = { path = \"subtle\" } }\n")
            .expect_err("nested path should not count");
        assert!(err.contains("subtle"), "{err}");
    }

    #[test]
    fn accepts_matching_vendored_package_identity() {
        let manifest = "[package]\nname = \"subtle\"\nversion = \"2.6.1\"\n";
        check_vendored_package(
            manifest,
            "subtle",
            "subtle 2.6.1",
            "2.6.1",
            "subtle/PATCHES.md",
        );
    }

    #[test]
    fn rejects_wrong_vendored_version_or_name() {
        let wrong_version = "[package]\nname = \"subtle\"\nversion = \"2.6.0\"\n";
        assert!(std::panic::catch_unwind(|| check_vendored_package(
            wrong_version,
            "subtle",
            "subtle 2.6.1",
            "2.6.1",
            "subtle/PATCHES.md"
        ))
        .is_err());
        let wrong_name = "[package]\nname = \"other\"\nversion = \"2.6.1\"\n";
        assert!(std::panic::catch_unwind(|| check_vendored_package(
            wrong_name,
            "subtle",
            "subtle 2.6.1",
            "2.6.1",
            "subtle/PATCHES.md"
        ))
        .is_err());
    }

    #[test]
    fn accepts_dotted_and_quoted_package_keys() {
        // Cargo accepts all of these legal TOML spellings for the package identity.
        for manifest in [
            "package.name = \"blake3\"
package.version = \"1.8.7\"
",
            "[package]
\"name\" = \"blake3\"
\"version\" = \"1.8.7\"
",
            "\"package\".name = \"blake3\"
\"package\".version = \"1.8.7\"
",
            "[package]
name = 'blake3'
version = '1.8.7'
",
            "package = { name = \"blake3\", version = \"1.8.7\" }
",
        ] {
            assert_eq!(
                package_name_and_version(manifest),
                (Some("blake3".to_string()), Some("1.8.7".to_string())),
                "manifest was {manifest:?}"
            );
        }
    }

    #[test]
    fn package_identity_ignores_package_prefix_inside_package_table() {
        // `[package] package.name = ...` is a nested table key, not package.name; Cargo
        // would still read the real `name = "other"`, so treating the dotted key as
        // identity would let a mismatched tree pass this check.
        let manifest = "[package]
name = \"other\"
version = \"0.0.0\"
package.name = \"blake3\"
package.version = \"1.8.7\"
";
        assert_eq!(
            package_name_and_version(manifest),
            (Some("other".to_string()), Some("0.0.0".to_string()))
        );
    }

    #[test]
    fn package_identity_ignores_dotted_keys_in_other_tables() {
        let manifest = "[dependencies]
package.name = \"not-the-fork\"
package.version = \"0.0.0\"
[package]
name = \"blake3\"
version = \"1.8.7\"
";
        assert_eq!(
            package_name_and_version(manifest),
            (Some("blake3".to_string()), Some("1.8.7".to_string()))
        );
        let manifest = "[dependencies]
package.name = \"not-the-fork\"
package.version = \"0.0.0\"
";
        assert_eq!(package_name_and_version(manifest), (None, None));
    }

    #[test]
    fn compiler_candidates_respect_explicit_cc_and_default_to_clang() {
        let t = "wasm64-unknown-unknown";
        let none = |_: &str| None;
        assert_eq!(compiler_candidates(t, none), vec!["clang"]);
        // Explicit CC must suppress the clang-on-PATH fallback.
        let with_cc = |k: &str| (k == "CC").then(|| "/nonexistent/clang".to_string());
        assert_eq!(
            compiler_candidates(t, with_cc),
            vec!["/nonexistent/clang".to_string()]
        );
        // Target-specific CC wins over generic CC, with underscores variant second.
        let all = |k: &str| match k {
            "CC" => Some("cc-generic".to_string()),
            "CC_wasm64_unknown_unknown" => Some("cc-underscore".to_string()),
            "CC_wasm64-unknown-unknown" => Some("cc-dashed".to_string()),
            _ => None,
        };
        assert_eq!(
            compiler_candidates(t, all),
            vec!["cc-dashed", "cc-underscore", "cc-generic"]
        );
        // Whitespace-only CC is treated as unset.
        let blank = |k: &str| (k == "CC").then(|| "   ".to_string());
        assert_eq!(compiler_candidates(t, blank), vec!["clang"]);
    }

    #[test]
    fn split_cc_command_handles_quotes_wrappers_and_space_paths() {
        assert_eq!(split_cc_command("clang"), vec!["clang"]);
        assert_eq!(
            split_cc_command("ccache clang -O2"),
            vec!["ccache", "clang", "-O2"]
        );
        let win = r"C:\Program Files\LLVM\bin\clang.exe";
        let quoted = format!("\"{}\" --target=x", win);
        assert_eq!(split_cc_command(&quoted), vec![win, "--target=x"]);
        assert!(split_cc_command("   ").is_empty());
    }

    #[test]
    fn write_chacha_archive_emits_valid_ar_with_symbol_index() {
        let dir = std::env::temp_dir().join(format!(
            "xsiv-ar-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("libxsiv_wasm64_chacha.a");
        // Fake object bytes of odd length to exercise odd-byte newline padding.
        let obj: Vec<u8> = (0u8..201).collect();
        write_chacha_archive(&path, &obj).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(&bytes[..8], b"!<arch>\n");
        // First member: symbol index ("/").
        assert_eq!(&bytes[8..24], b"/               ");
        assert_eq!(&bytes[66..68], b"`\n");
        let idx_size: usize = std::str::from_utf8(&bytes[56..66])
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let idx_end = 8 + 60 + idx_size + (idx_size % 2);
        let idx = &bytes[68..68 + idx_size];
        assert_eq!(u32::from_be_bytes(idx[..4].try_into().unwrap()), 2);
        let obj_offset = idx_end;
        assert_eq!(
            u32::from_be_bytes(idx[4..8].try_into().unwrap()) as usize,
            obj_offset
        );
        assert_eq!(
            u32::from_be_bytes(idx[8..12].try_into().unwrap()) as usize,
            obj_offset
        );
        let expected_names = b"xsiv_chacha20_xor_blocks2_wasm64\0xsiv_chacha20_block1_wasm64\0";
        assert_eq!(&idx[12..], expected_names.as_slice());

        // Second member: the object itself.
        assert_eq!(&bytes[obj_offset..obj_offset + 60][58..60], b"`\n");
        assert!(std::str::from_utf8(&bytes[obj_offset..obj_offset + 16])
            .unwrap()
            .starts_with("chacha.o/"));
        let obj_size: usize = std::str::from_utf8(&bytes[obj_offset + 48..obj_offset + 58])
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(obj_size, obj.len());
        assert_eq!(
            &bytes[obj_offset + 60..obj_offset + 60 + obj.len()],
            &obj[..]
        );
        assert_eq!(bytes.len(), obj_offset + 60 + obj.len() + (obj.len() % 2));
    }

    #[test]
    fn package_version_ignores_comments_and_other_tables() {
        let manifest = "[dependencies]\nversion = \"9.9.9\"\n[package]\nname = \"blake3\"\n# version = \"0.0.0\"\nversion = \"1.8.7\"\n";
        assert_eq!(
            package_name_and_version(manifest),
            (Some("blake3".to_string()), Some("1.8.7".to_string()))
        );
    }
}
