#!/usr/bin/env bash
# chroot-terrars.sh — build a chroot via nix + terrars + zos.
#
# Flow:
#   1. (optional) nix build the flake attribute to get a toplevel
#   2. zos chroot create <name> --terrars (terrars crate builds stack.tf.json
#      with a kagenti-native AgentRuntime for the chroot + unit resources)
#   3. (optional) plugin scaffold + MANIFEST
#   4. zos chroot deploy <name> (POSTs the AgentRuntime to kagenti-native; the
#      unit runs `zos chroot materialise` to write the toplevel into the root)
#
# ENV:
#   NAME          chroot name (default: chroot-terrars)
#   FLAKE         flake dir (default: /mnt/data3/projects_real/system-manager)
#   ATTR          flake attr (default: systemConfigs.all-services)
#   ROOT          chroot root dir (default: /mnt/data3/chroot/$NAME)
#   TERRARS_CFG   terrars config json (optional)
#   SKIP_BUILD    1 to skip nix build
#   SKIP_DEPLOY   1 to skip deploy
set -euo pipefail

NAME="${NAME:-chroot-terrars}"
FLAKE="${FLAKE:-/mnt/data3/projects_real/system-manager}"
ATTR="${ATTR:-systemConfigs.all-services}"
ROOT="${ROOT:-/mnt/data3/chroot/$NAME}"
TERRARS_CFG="${TERRARS_CFG:-}"
SKIP_BUILD="${SKIP_BUILD:-0}"
SKIP_DEPLOY="${SKIP_DEPLOY:-0}"
ZOS="${ZOS_BIN:-/mnt/data3/zos-cli-target/release/zos}"

echo "=== chroot-terrars: $NAME ==="

TOPLEVEL=""
if [[ "$SKIP_BUILD" != "1" ]]; then
  echo "-- nix build $FLAKE#$ATTR"
  TOPLEVEL=$(nix build --no-link --print-out-paths "$FLAKE#$ATTR" 2>/dev/null | tail -1)
  echo "   toplevel: $TOPLEVEL"
fi

CREATE_ARGS=("$NAME" --root "$ROOT/root" --terrars)
[[ -n "$TOPLEVEL" ]] && CREATE_ARGS+=(--toplevel "$TOPLEVEL")
[[ -n "$TERRARS_CFG" ]] && CREATE_ARGS+=(--terrars-config "$TERRARS_CFG")
echo "-- zos chroot create ${CREATE_ARGS[*]}"
"$ZOS" chroot create "${CREATE_ARGS[@]}"

echo "-- zos plugin new ${NAME}-chroot (rust plugin)"
"$ZOS" plugin new "${NAME}-chroot" --dir "${ROOT}/plugins" --description "chroot ${NAME} via terrars (rust plugin)" --ops "state,create,deploy,terrars" --build 2>&1 | tail -3 || true

if [[ "$SKIP_DEPLOY" != "1" && -n "$TOPLEVEL" ]]; then
  echo "-- zos chroot deploy $NAME"
  "$ZOS" chroot deploy "$NAME" --root "$ROOT/root" --toplevel "$TOPLEVEL"
fi

if [[ "${DEPLOY_CF:-0}" == "1" ]]; then
  echo "-- cloudflare deploy (zos deploy press)"
  "$ZOS" deploy press --note "chroot-terrars $NAME" || true
fi

echo "=== done: $NAME ==="
