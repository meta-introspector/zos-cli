#!/usr/bin/env bash
# Test the built zos-cli and its plugins inside a deployed chroot root.
#
# The chroot driver binds the host /nix read-only, so the built binary and its
# store closure are visible inside the root without copying them into /nix.
# This script copies the binary, the repo plugins and a test registry into the
# root's /tmp/zos-test, runs the real commands through `zos chroot enter`, and
# unmounts the driver's mounts and removes the stage when it finishes.
#
# ENV:
#   CHROOT_NAME    chroot to enter (default: newtest)
#   ZOS_BUILD_OUT  build output dir (default: profile build, then .build-out)
#   ZOS_PROFILE    nix profile (default: /mnt/data3/zos-cli-profile)
#   ZOS_TEST_PLUGINS  plugin names to test (default: docs introspect recent search signal terms)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHROOT_NAME="${CHROOT_NAME:-newtest}"
CHROOT_DIR="${ZOS_CHROOT_DIR:-/mnt/data3/chroot}"
ROOTDIR="$CHROOT_DIR/$CHROOT_NAME/root"
ROOTREAL="$(readlink -f "$ROOTDIR" 2>/dev/null || echo "$ROOTDIR")"
PROFILE="${ZOS_PROFILE:-/mnt/data3/zos-cli-profile}"
PLUGIN_NAMES="${ZOS_TEST_PLUGINS:-docs introspect recent search signal terms}"
ZOS_DRIVER="${ZOS_DRIVER:-$(command -v zos || true)}"
if [ -z "$ZOS_DRIVER" ]; then
    for candidate in "$PROFILE/bin/zos" /mnt/data3/zos-cli-target/release/zos; do
        if [ -x "$candidate" ]; then ZOS_DRIVER="$candidate"; break; fi
    done
fi
[ -n "$ZOS_DRIVER" ] || { echo "chroot-test: no zos driver binary" >&2; exit 1; }

[ -d "$ROOTDIR" ] || { echo "chroot-test: no chroot root at $ROOTDIR" >&2; exit 1; }

OUT="${ZOS_BUILD_OUT:-}"
if [ -z "$OUT" ] && [ -x "$PROFILE/bin/zos" ]; then
    OUT="$(dirname "$(dirname "$(readlink -f "$PROFILE/bin/zos")")")"
fi
if [ -z "$OUT" ] && [ -f "$ROOT/.build-out" ]; then
    OUT="$(cat "$ROOT/.build-out")"
fi
[ -n "$OUT" ] && [ -x "$OUT/bin/zos" ] || {
    echo "chroot-test: no built zos binary; run nix build .#zos-cli or scripts/profile.sh install" >&2
    exit 1
}

STAGE="$ROOTDIR/tmp/zos-test"

# The chroot driver mounts proc/sys/dev/nix into the root and leaves them.
# Unmount only what is under this root; -R -l is recursive and lazy so a busy
# bind cannot block the exit.
cleanup() {
    local d
    for d in nix dev sys proc; do
        sudo -n umount -R -l "$ROOTREAL/$d" 2>/dev/null || true
    done
    rm -rf "$STAGE"
}
trap cleanup EXIT
cleanup

mkdir -p "$STAGE/bin" "$STAGE/plugins"
cp "$OUT/bin/zos" "$STAGE/bin/zos"
chmod +x "$STAGE/bin/zos"

copied=()
for name in $PLUGIN_NAMES; do
    src=""
    for base in "$OUT/share/zos/plugins/$name" "$HOME/zos-server/plugins/$name"; do
        if [ -f "$base/manifest.json" ] && ls "$base"/libzos_plugin_*.so >/dev/null 2>&1; then
            src="$base"
            break
        fi
    done
    if [ -z "$src" ]; then
        echo "chroot-test: plugin '$name' not found in the build or ~/zos-server/plugins" >&2
        exit 1
    fi
    mkdir -p "$STAGE/plugins/$name"
    cp "$src"/manifest.json "$src"/libzos_plugin_*.so "$STAGE/plugins/$name/"
    copied+=("$name")
done

# A registry whose paths are the chroot's, not the host's.
STAGE="$STAGE" PLUGIN_NAMES="${copied[*]}" python3 - <<'PY'
import json, os, pathlib

stage = pathlib.Path(os.environ["STAGE"])
names = os.environ["PLUGIN_NAMES"].split()
entries = []
for name in names:
    d = stage / "plugins" / name
    manifest = json.loads((d / "manifest.json").read_text())
    so = sorted(d.glob("libzos_plugin_*.so"))[0]
    entries.append({
        "name": manifest.get("name", name),
        "version": manifest.get("version", "0.1.0"),
        "description": manifest.get("description", ""),
        "type": manifest.get("type", "ffi"),
        "path": str(d).replace(str(stage), "/tmp/zos-test"),
        "manifest": str(d / "manifest.json").replace(str(stage), "/tmp/zos-test"),
        "binary": str(so).replace(str(stage), "/tmp/zos-test"),
        "integration": manifest.get("integration", {}),
        "commands": manifest.get("commands", {}),
    })
(stage / "registry.json").write_text(json.dumps(entries, indent=2) + "\n")
PY

# The chroot root has only /bin/bash and the host /nix bound read-only, so the
# test script uses bash builtins for every check and calls only the binary.
cat > "$STAGE/test.sh" <<EOF
export ZOS_PLUGIN_REGISTRY=/tmp/zos-test/registry.json
set -e
ver=\$(/tmp/zos-test/bin/zos --version)
echo "  binary: \$ver"
case "\$ver" in zos\ *) ;; *) echo "version check failed: \$ver"; exit 1;; esac
for p in ${copied[*]}; do
  out=\$(/tmp/zos-test/bin/zos verify "\$p" 2>&1 || true)
  echo "  verify \$p: \${out##*\$'\\n'}"
  case "\$out" in *"0 disagreement"*) ;; *) echo "verify failed for \$p"; exit 1;; esac
done
out=\$(/tmp/zos-test/bin/zos introspect 2>&1 || true)
case "\$out" in *"zos introspect:"*) echo "  dispatch introspect: ok";; *) echo "introspect dispatch failed: \$out"; exit 1;; esac
out=\$(/tmp/zos-test/bin/zos search 2>&1 || true)
case "\$out" in *"zos search:"*) echo "  dispatch search: ok";; *) echo "search dispatch failed: \$out"; exit 1;; esac
out=\$(/tmp/zos-test/bin/zos signal nope nope 2>&1 || true)
case "\$out" in *"use github|relay"*) echo "  dispatch signal: ok";; *) echo "signal dispatch failed: \$out"; exit 1;; esac
echo CHROOT-TEST-OK
EOF
chmod +x "$STAGE/test.sh"

echo "== chroot-test: $CHROOT_NAME ($ROOTDIR)"
echo "  binary:  $OUT/bin/zos"
echo "  plugins: ${copied[*]}"
echo "  stage:   $STAGE"
"$ZOS_DRIVER" chroot enter "$CHROOT_NAME" -- "/bin/bash /tmp/zos-test/test.sh"
