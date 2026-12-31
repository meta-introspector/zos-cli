#!/usr/bin/env bash
# Bring the zos self-hosting distribution onto a machine.
#
#   distribution/sync.sh list [PATTERN]      what the distribution contains
#   distribution/sync.sh fetch [PATTERN]     get each tool's source
#   distribution/sync.sh build [PATTERN]     build the fetched sources that need it
#   distribution/sync.sh crates [LOCKFILE]   pull this repo's crates into nora
#   distribution/sync.sh publish [PATTERN]   put sources and builds into nora
#   distribution/sync.sh all [PATTERN]       fetch, then build, then publish
#
# PATTERN is a substring matched against the source key in distribution.toml,
# so `sync.sh fetch tracker` touches only the tracker.
#
# Fetching asks in this order and stops at the first that answers:
#
#   1. the checkout this host already has — what is running came from it, so
#      there is nothing to download;
#   2. the cache an earlier sync left behind;
#   3. nora, the local registry — a package another machine already published
#      is the cheapest source there is, and the only one that works with no
#      internet at all;
#   4. the GitHub archive — public, so a GitHub-hosted runner that cannot
#      reach nora can still fetch every source in the manifest. Whatever had
#      to come from the internet is published back to nora under dist/, so
#      the next machine (or the next build) gets it locally.
#
# Building is per-source and only happens where there is something to build:
# a nix package already in the store is used as it stands, a cargo source is
# built once, and something that runs straight from a script needs no build
# at all. Nothing is rebuilt that a machine already has.
#
# Env: NORA_URL (default http://127.0.0.1:4000), ZOS_DIST_CACHE
# (default distribution/cache), NORA_PREFIX (default dist).

set -euo pipefail

NORA_URL="${NORA_URL:-http://127.0.0.1:4000}"
NORA_PREFIX="${NORA_PREFIX:-dist}"
CACHE="${ZOS_DIST_CACHE:-distribution/cache}"
MANIFEST="${ZOS_DIST_MANIFEST:-distribution/distribution.toml}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

cd "$ROOT"
[ -f "$MANIFEST" ] || { echo "no $MANIFEST — run: python3 distribution/scan.py" >&2; exit 1; }

# One row per source: source|path|github|build. The manifest
# is TOML and the shell is not, so the parser lives in the interpreter we
# already depend on.
rows() {
  python3 - "$MANIFEST" "${1:-}" <<'PY'
import sys
path, pattern = sys.argv[1], sys.argv[2]
try:
    import tomllib
    def load(p):
        with open(p, "rb") as fh:
            return tomllib.load(fh)
except ImportError:
    try:
        import tomli
        def load(p):
            with open(p, "rb") as fh:
                return tomli.load(fh)
    except ImportError:
        import toml
        def load(p):
            return toml.load(p)

data = load(path)
for key, entry in sorted(data.get("source", {}).items()):
    if pattern and pattern.lower() not in key.lower():
        continue
    print("|".join([
        key,
        entry.get("path", "-"),
        entry.get("github", "-"),
        entry.get("build", "-"),
    ]))
PY
}

slug_of() {
  printf '%s' "$1" | sed -E 's#^[a-z]+://##; s#^git@github\.com:##; s#[^A-Za-z0-9._-]+#_#g'
}

nora_get() { # $1 = key → stdout body, fails when absent
  curl -fsS --max-time 60 "$NORA_URL/raw/$1"
}

nora_put() { # $1 = key, $2 = file
  curl -fsS --max-time 300 -X PUT --data-binary @"$2" "$NORA_URL/raw/$1" >/dev/null
}

have_nora() { curl -fsS --max-time 5 "$NORA_URL/health" >/dev/null 2>&1; }

cmd_list() {
  local origin
  printf 'nora: %s\n' "$(have_nora && echo "reachable ($NORA_URL)" || echo "unreachable ($NORA_URL)")"
  printf 'cache: %s\n\n' "$CACHE"
  printf '%-9s %-8s %s\n' BUILD ORIGIN SOURCE
  rows "${1:-}" | while IFS='|' read -r src path github build; do
    [ -n "$src" ] || continue
    origin=remote
    case "$src" in nix:*) origin=store;; esac
    [ "$path" != "-" ] && [ -e "$path" ] && origin=local
    [[ "$src" != http* ]] && [ -e "$src" ] && origin=local
    [ "$github" = "-" ] && [ "$path" = "-" ] && origin=here
    printf '%-9s %-8s %s\n' "$build" "$origin" "$src"
    if [ "$github" != "-" ]; then
      printf '%-9s %-8s %s\n' "" "" "└─ $github"
    fi
  done
}

cmd_fetch() {
  local pattern="${1:-}" fetched=0 skipped=0 failed=0
  mkdir -p "$CACHE"
  while IFS='|' read -r src path github build; do
    [ -n "$src" ] || continue
    local slug key cache
    slug="$(slug_of "$src")"
    key="$NORA_PREFIX/$slug.tar.gz"
    cache="$CACHE/$slug.tar.gz"

    # A checkout this machine already has is the cheapest source of all.
    if { [ "$path" != "-" ] && [ -e "$path" ]; } || { [[ "$src" != http* ]] && [ -e "$src" ]; }; then
      echo "local   ${path:-$src}"
      skipped=$((skipped + 1))
      continue
    fi
    if [ -f "$cache" ]; then
      echo "cached  $cache"
      skipped=$((skipped + 1))
      continue
    fi
    if [ "$github" = "-" ]; then
      # No archive exists for it: a distro file, an installed prebuilt, or a
      # script this host already has. Nothing to fetch, nothing missing.
      echo "host    $src"
      skipped=$((skipped + 1))
      continue
    fi
    if have_nora && nora_get "$key" >"$cache" 2>/dev/null; then
      echo "nora    $key"
    elif curl -fsSL --max-time 120 "$github" -o "$cache"; then
      echo "github  $github"
      # Publish what we had to go to the internet for: the next machine, or
      # the next build, then gets it from nora instead.
      if have_nora; then nora_put "$key" "$cache" 2>/dev/null || true; fi
    else
      rm -f "$cache"
      echo "MISSING $src (nora has no copy and $github failed)" >&2
      failed=$((failed + 1))
      continue
    fi
    fetched=$((fetched + 1))
  done < <(rows "$pattern")
  echo "fetch: $fetched fetched, $skipped already present, $failed missing"
  [ "$failed" -eq 0 ]
}

cmd_build() {
  local pattern="${1:-}" built=0 skipped=0 failed=0
  while IFS='|' read -r src path github build; do
    [ -n "$src" ] || continue
    local slug dir here
    slug="$(slug_of "$src")"
    dir="$CACHE/$slug"
    here="$src"
    if [[ "$src" == http* ]]; then here="$path"; fi
    if [ "$here" = "-" ]; then here=""; fi

    case "$build" in
      nix)
        # Already in the store — that is why it is running. Only a source
        # that carries its own flake has anything left to build.
        local target=""
        [ -f "$dir/flake.nix" ] && target="$dir"
        [ -z "$target" ] && [ -n "$here" ] && [ "$here" != "-" ] && [ -f "$here/flake.nix" ] && target="$here"
        if [ -n "$target" ]; then
          if nix build "$target" --no-link --print-out-paths >/dev/null; then
            echo "built    nix   $target"; built=$((built + 1))
          else
            echo "FAIL     nix   $target" >&2; failed=$((failed + 1))
          fi
        else
          echo "in store $src"; skipped=$((skipped + 1))
        fi
        ;;
      cargo)
        local target=""
        [ -f "$dir/Cargo.toml" ] && target="$dir"
        [ -z "$target" ] && [ -n "$here" ] && [ "$here" != "-" ] && [ -f "$here/Cargo.toml" ] && target="$here"
        if [ -n "$target" ]; then
          if [ -d "$target/target/release" ]; then
            echo "built    cargo $target (already)"; skipped=$((skipped + 1))
          elif (cd "$target" && cargo build --release --locked); then
            echo "built    cargo $target"; built=$((built + 1))
          else
            echo "FAIL     cargo $target" >&2; failed=$((failed + 1))
          fi
        else
          echo "in place $src"; skipped=$((skipped + 1))
        fi
        ;;
      *)
        # git, script and prebuilt all run from where they already are.
        echo "in place $src"; skipped=$((skipped + 1))
        ;;
    esac
  done < <(rows "$pattern")
  echo "build: $built built, $skipped already satisfied, $failed failed"
  [ "$failed" -eq 0 ]
}

cmd_publish() {
  local pattern="${1:-}" published=0 failed=0
  if ! have_nora; then
    echo "nora unreachable at $NORA_URL — nothing to publish to" >&2
    return 1
  fi
  while IFS='|' read -r src path github build; do
    [ -n "$src" ] || continue
    local slug cache key
    slug="$(slug_of "$src")"
    cache="$CACHE/$slug.tar.gz"
    key="$NORA_PREFIX/$slug.tar.gz"
    [ -f "$cache" ] || continue
    if nora_put "$key" "$cache"; then
      echo "put     $key ($(wc -c <"$cache") bytes)"
      published=$((published + 1))
    else
      echo "FAIL    $key" >&2
      failed=$((failed + 1))
    fi
  done < <(rows "$pattern")
  echo "publish: $published put, $failed failed"
  [ "$failed" -eq 0 ]
}

# The crates this repository needs, pulled into nora through its cargo proxy
# (Cloudflare-fronted crates.io). nora keeps whatever it fetches, so this is
# the one place a crate has to come from the internet: after it, and after
# `nora mirror cargo` has run for any other repo, every build on this network
# is served locally. Only the crates in the lockfile are fetched — the ones
# needed, not the registry.
cmd_crates() {
  local lockfile="${1:-Cargo.lock}"
  if [ ! -f "$lockfile" ]; then
    echo "no $lockfile — pass one, or run this from the repository root" >&2
    return 1
  fi
  if ! have_nora; then
    echo "nora unreachable at $NORA_URL — crates come from nora or not at all" >&2
    return 1
  fi

  local nora_bin
  nora_bin="$(command -v nora || true)"
  if [ -z "$nora_bin" ]; then
    # The registry runs out of the ci root's store, not off PATH.
    nora_bin="$(ls -d /mnt/data3/ci-root/nix/store/*/bin/nora 2>/dev/null | head -n 1)"
  fi
  if [ -z "$nora_bin" ]; then
    echo "the nora binary is not installed here — install nora to mirror crates" >&2
    return 1
  fi

  "$nora_bin" mirror cargo --lockfile "$lockfile" --registry "$NORA_URL"
}

usage() { sed -n '2,32p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

case "${1:-list}" in
  list)    cmd_list "${2:-}";;
  fetch)   cmd_fetch "${2:-}";;
  build)   cmd_build "${2:-}";;
  crates)  cmd_crates "${2:-}";;
  publish) cmd_publish "${2:-}";;
  all)     cmd_fetch "${2:-}" && cmd_build "${2:-}" && cmd_publish "${2:-}";;
  -h|--help|help) usage;;
  *) echo "unknown command: $1" >&2; usage >&2; exit 2;;
esac
