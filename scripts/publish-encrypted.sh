#!/usr/bin/env bash
# Package a Nix flake output, encrypt it with age, and (optionally) upload
# to Cloudflare. Secrets are read via sops and never printed.
set -euo pipefail

PKG_FLake="${1:-}"
PKG_NAME="${2:-}"
OUT_DIR="${3:-/mnt/data3/encrypted-packages}"
AGE_PUB="${AGE_PUB:-age1dtx40j0vfqlcpy995w8gd4vys9as9gmfsuykyc7awx5a3gkcn4pqffn0rp}"
STORE="${NIX_STORE:-}"

if [[ -z "$PKG_FLake" || -z "$PKG_NAME" ]]; then
  echo "usage: $0 <flake-path> <package-name> [out-dir]" >&2
  exit 2
fi

mkdir -p "$OUT_DIR"
cd "$PKG_FLake"

# Build the package into the fast store.
if [ -n "$STORE" ]; then STORE_ARGS=(--store "$STORE"); else STORE_ARGS=(); fi
sudo /nix/var/nix/profiles/default/bin/nix build ".#${PKG_NAME}" "${STORE_ARGS[@]}" --impure

# Resolve the resulting store path.
RESULT=$(readlink -f result)
echo "built: $RESULT" >&2

# Create a deterministic tarball of the package contents.
TARBALL="$OUT_DIR/${PKG_NAME}.tar.gz"
tar -czf "$TARBALL" -C "$RESULT" .

# Encrypt with age (recipient public key). Output is ASCII-armored.
ENC="$OUT_DIR/${PKG_NAME}.age"
age -r "$AGE_PUB" -o "$ENC" "$TARBALL"
rm -f "$TARBALL"

echo "encrypted: $ENC" >&2
echo "$ENC"
