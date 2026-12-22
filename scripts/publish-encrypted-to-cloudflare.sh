#!/usr/bin/env bash
# Decrypt a Cloudflare token via sops, then deploy the encrypted-packages
# directory to Cloudflare Pages. Secrets are never printed.
set -euo pipefail

ENC_DIR="${1:-/mnt/data3/encrypted-packages}"
PROJECT="${CF_PAGES_PROJECT:-zos-encrypted-packages}"
TOKEN_FILE="${CF_TOKEN_FILE:-/etc/tracker-vault/secrets/cloudflare-pages-token.enc.json}"

# Decrypt token into env (not stdout).
CF_TOKEN=$(sudo sops --decrypt "$TOKEN_FILE" 2>/dev/null | python3 -c "import json,sys; print(json.load(sys.stdin)[\"value\"])")
export CLOUDFLARE_API_TOKEN="$CF_TOKEN"

# Build a staging dir with the encrypted files + an index.
STAGE=$(mktemp -d)
cp "$ENC_DIR"/*.age "$STAGE"/ 2>/dev/null || true
cp "$ENC_DIR"/*.terms.txt "$STAGE"/ 2>/dev/null || true
cp "$ENC_DIR"/room.json "$STAGE"/ 2>/dev/null || true
ls -la "$STAGE" >&2

wrangler pages deploy "$STAGE" --project-name "$PROJECT" --commit-dirty=true
rm -rf "$STAGE"
