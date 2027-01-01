#!/usr/bin/env bash
# Build the plugins that live in this repository and register them, so
# `zos docs` and `zos terms` answer through the registry instead of the
# binary carrying them.
#
#   scripts/build-plugins.sh            build every plugins/* crate
#   scripts/build-plugins.sh docs       just one
#
# What it does, in order:
#   1. `cargo build --release -p zos-plugin-<name>` for each plugin crate
#   2. copies the shared object and the manifest into $ZOS_PLUGINS_DIR/<name>
#      (default ~/zos-server/plugins), with `binary` rewritten to the
#      absolute path — the registry says where the code is, and a relative
#      path would mean "relative to wherever zos happened to be started"
#   3. merges the installed manifests into the registry file, adding a
#      plugin that is not there yet and refreshing one that is
#
# The merge is idempotent: running it twice leaves the registry as it was.
# `zos plugin discover` shows the same set from the other side.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLUGINS_DIR="${ZOS_PLUGINS_DIR:-$HOME/zos-server/plugins}"
REGISTRY="${ZOS_PLUGIN_REGISTRY:-$PLUGINS_DIR/zos-plugin-registry.json}"
# Where cargo put the shared objects: the repo's own target, or wherever
# CARGO_TARGET_DIR points when the build ran somewhere else.
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
case "$TARGET_DIR" in
    /*) ;;
    *) TARGET_DIR="$ROOT/$TARGET_DIR" ;;
esac

cd "$ROOT"

if [ "$#" -gt 0 ]; then
    crates=("$@")
else
    crates=()
    for manifest in plugins/*/Cargo.toml; do
        [ -e "$manifest" ] || continue
        crates+=("$(basename "$(dirname "$manifest")")")
    done
fi

if [ "${#crates[@]}" -eq 0 ]; then
    echo "no plugin crates under $ROOT/plugins" >&2
    exit 1
fi

# The package name is the directory name with the `zos-plugin-` prefix the
# workspace already uses, so `docs` builds `-p zos-plugin-docs`.
packages=()
names=()
for name in "${crates[@]}"; do
    packages+=("zos-plugin-$name")
    names+=("$name")
done

echo "building: ${packages[*]}"
package_args=()
for package in "${packages[@]}"; do
    package_args+=(-p "$package")
done
cargo build --release "${package_args[@]}"

mkdir -p "$PLUGINS_DIR"
installed=()
for name in "${names[@]}"; do
    so="$TARGET_DIR/release/libzos_plugin_$(echo "$name" | tr '-' '_').so"
    if [ ! -f "$so" ]; then
        echo "expected $so after the build" >&2
        exit 1
    fi
    dest="$PLUGINS_DIR/$name"
    mkdir -p "$dest"
    cp "$so" "$dest/$(basename "$so")"
    # The manifest travels with the code: the registry points at the
    # installed copy, so moving the checkout does not orphan the entry.
    cp "plugins/$name/manifest.json" "$dest/manifest.json"
    installed+=("$name")
    echo "  $name -> $dest/$(basename "$so")"
done

# The manifests, with `binary` pointed at what was just installed.
PLUGINS_DIR="$PLUGINS_DIR" REGISTRY="$REGISTRY" NAMES="${installed[*]}" python3 - <<'PY'
import json, os, pathlib

plugins_dir = pathlib.Path(os.environ["PLUGINS_DIR"])
registry = pathlib.Path(os.environ["REGISTRY"])
names = os.environ["NAMES"].split()

entries = []
if registry.is_file():
    try:
        entries = json.loads(registry.read_text())
        if not isinstance(entries, list):
            entries = entries.get("plugins") or entries.get("entries") or []
    except json.JSONDecodeError as error:
        raise SystemExit(f"{registry}: {error}")

by_name = {e.get("name"): i for i, e in enumerate(entries) if isinstance(e, dict)}
added = refreshed = 0

for name in names:
    manifest_path = plugins_dir / name / "manifest.json"
    if not manifest_path.is_file():
        raise SystemExit(f"{manifest_path}: missing")
    manifest = json.loads(manifest_path.read_text())
    binary = plugins_dir / name / f"libzos_plugin_{name.replace('-', '_')}.so"
    if not binary.is_file():
        raise SystemExit(f"{binary}: missing")
    # The installed manifest names the installed object: a relative path
    # would mean "relative to wherever zos happened to be started".
    if manifest.get("binary") != str(binary):
        manifest["binary"] = str(binary)
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    entry = {
        "name": manifest.get("name", name),
        "version": manifest.get("version", "0.1.0"),
        "description": manifest.get("description", ""),
        "type": manifest.get("type", "ffi"),
        "path": str(plugins_dir / name),
        "manifest": str(manifest_path),
        "binary": str(binary),
        "integration": manifest.get("integration", {}),
        "commands": manifest.get("commands", {}),
    }
    index = by_name.get(entry["name"])
    if index is None:
        entries.append(entry)
        by_name[entry["name"]] = len(entries) - 1
        added += 1
    else:
        entries[index] = entry
        refreshed += 1

registry.parent.mkdir(parents=True, exist_ok=True)
tmp = registry.with_suffix(registry.suffix + ".tmp")
tmp.write_text(json.dumps(entries, indent=2, sort_keys=True) + "\n")
os.replace(tmp, registry)
print(f"registry: {registry} (+{added} new, {refreshed} refreshed, {len(entries)} total)")
PY

echo
echo "check: zos docs list   zos terms waves"
