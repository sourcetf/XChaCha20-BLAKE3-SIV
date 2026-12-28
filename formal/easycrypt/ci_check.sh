#!/usr/bin/env bash
# Build a pinned EasyCrypt (r2022.04) on Why3 1.4.0 and check formal/easycrypt.
#
# Versions are pinned because the proofs are checked against this pairing:
# EasyCrypt r2022.04 requires Why3 >= 1.4 and < 1.5, and the Ubuntu jammy
# packages provide OCaml 4.13 / dune 2.9, which that release supports.  The
# runner is ubuntu-22.04 for the same reason.
#
# Why3 1.4.0 is the official release tarball served through opam's
# content-addressed cache (the GitLab tag archive is behind an anti-bot
# interstitial).  EasyCrypt's is GitHub's codeload archive.  The checksums
# below are pinned: if a source serves a different archive the check fails and
# the pin must be updated deliberately, not silently.
set -euo pipefail

WHY3_VERSION=1.4.0
WHY3_URL="https://opam.ocaml.org/cache/sha256/68/68e7c1ae54b6f3cdb48e633ea64d68da01a45f5f7545ccf74eff1f32fa658053"
WHY3_SHA=68e7c1ae54b6f3cdb48e633ea64d68da01a45f5f7545ccf74eff1f32fa658053

EC_VERSION=r2022.04
EC_URL="https://codeload.github.com/EasyCrypt/easycrypt/tar.gz/refs/tags/${EC_VERSION}"
EC_SHA=39d0e84d77f6cbcb86f1ae5ffb23ccd7f6a3ba421637472f54d4028958f78200

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="${EASYCRYPT_BUILD_DIR:-$HOME/easycrypt-build}"
mkdir -p "$WORK"

export DEBIAN_FRONTEND=noninteractive
# `sudo` is absent when this runs inside a container as root (the Formal workflow
# does that to keep the Ubuntu 22.04 toolchain on a newer runner image), so make
# the privilege wrapper optional.
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  SUDO="sudo"
fi
$SUDO apt-get update
# `curl`, `ca-certificates` and `python3` are present on the hosted runner image
# but not in a bare `ubuntu:22.04` container, and the fetches and the source
# patch below need them.
$SUDO apt-get install -y --no-install-recommends \
  curl ca-certificates python3 \
  ocaml ocaml-findlib dune menhir libmenhir-ocaml-dev \
  libzarith-ocaml-dev libbatteries-ocaml-dev libyojson-ocaml-dev \
  libinifiles-ocaml-dev libpcre-ocaml-dev libzip-ocaml-dev \
  build-essential autoconf z3

# One dune on the runner is not necessarily the distro one; use the distro
# build that matches OCaml 4.13 (dune 2.9) explicitly.
DUNE=/usr/bin/dune

fetch() { # url sha dest
  local url="$1" sha="$2" dest="$3"
  if [ ! -f "$dest" ] || ! echo "$sha  $dest" | sha256sum -c --status -; then
    curl -fsSL --retry 3 -o "$dest" "$url"
    echo "$sha  $dest" | sha256sum -c -
  fi
}

cd "$WORK"
fetch "$WHY3_URL" "$WHY3_SHA" why3.tar.gz
fetch "$EC_URL" "$EC_SHA" easycrypt.tar.gz

if ! command -v why3 >/dev/null 2>&1; then
  rm -rf "why3-${WHY3_VERSION}"
  tar xzf why3.tar.gz
  cd "why3-${WHY3_VERSION}"
  # The release tarball ships a generated configure script.
  [ -f configure ] || autoconf
  ./configure --prefix=/usr/local
  make -j"$(nproc)"
  $SUDO make install
  $SUDO make install-lib
  cd "$WORK"
fi

rm -rf easycrypt-src
mkdir easycrypt-src
tar xzf easycrypt.tar.gz -C easycrypt-src --strip-components=1
cd easycrypt-src

# Minimal build patch: the release lists dune-build-info and dune-site, which
# the distro dune does not ship.  Neither is needed at runtime (src/ecRelocate
# locates the theories from Sys.executable_name; src/ecVersion only prints the
# version), so the unused references are removed.  The .ec proofs are not
# touched.  See formal/easycrypt/README.md.
python3 - <<'PY'
import re
p = 'dune-project'
s = open(p, encoding='utf-8').read()
s = s.replace('(using dune_site 0.1)\n', '')
s = s.replace(' (sites (lib theories))\n', '')
s = s.replace('  dune-build-info\n', '').replace('  dune-site\n', '')
open(p, 'w', encoding='utf-8').write(s)

p = 'src/dune'
s = open(p, encoding='utf-8').read()
s = s.replace('(libraries batteries dune-build-info inifiles why3 yojson zarith)',
              '(libraries batteries inifiles why3 yojson zarith pcre)')
open(p, 'w', encoding='utf-8').write(s)

p = 'src/ecVersion.ml'
s = open(p, encoding='utf-8').read()
s = re.sub(r'match Build_info\.V1\.version \(\) with\n'
           r'  \| None   -> "n/a"\n'
           r'  \| Some v -> Build_info\.V1\.Version\.to_string v',
           '"r2022.04"', s)
open(p, 'w', encoding='utf-8').write(s)

p = 'theories/dune'
s = open(p, encoding='utf-8').read()
s = s.replace('(section (site (easycrypt theories)))', '(section lib)')
open(p, 'w', encoding='utf-8').write(s)
PY

# OCAMLPATH entries contain package directories, so take the META parent.
# (-print -quit: no pipe, so pipefail cannot see a SIGPIPE from head.)
META="$(find /usr/local/lib/ocaml "$(ocamlc -where)" -path '*why3/META' -print -quit 2>/dev/null || true)"
[ -n "$META" ] || { echo "why3 META not found after install" >&2; exit 1; }
W3LIB="$(dirname "$(dirname "$META")")"
export OCAMLPATH="$W3LIB${OCAMLPATH:+:$OCAMLPATH}"

make -j"$(nproc)" DUNE="$DUNE"

why3 config detect

for f in SIV Stream Forge Union Collision Target; do
  # -no-eco: never accept a stale .eco cache; recheck the proof itself.
  ./ec.native -no-eco -I "$ROOT/formal/easycrypt" "$ROOT/formal/easycrypt/$f.ec"
  echo "ok   formal/easycrypt/$f.ec"
done
