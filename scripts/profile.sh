#!/usr/bin/env bash
# Manage the zos-cli version through its own nix profile.
#
#   scripts/profile.sh install   build the flake, install it into the profile,
#                                point ~/.local/bin/zos at it, and register the
#                                package's plugins in the plugin registry
#   scripts/profile.sh show      what the profile currently holds
#   scripts/profile.sh verify    run the profile's zos and check its version
#
# The profile is a separate nix profile on purpose: upgrading zos never moves
# the rest of the user's tools, and an old generation is one `nix profile
# rollback --profile ...` away.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="${ZOS_PROFILE:-/mnt/data3/zos-cli-profile}"
LINK="${ZOS_BIN_LINK:-$HOME/.local/bin/zos}"
REGISTRY="${ZOS_PLUGIN_REGISTRY:-$HOME/zos-server/plugins/zos-plugin-registry.json}"
FLAKE_REF="${ZOS_FLAKE_REF:-$ROOT}"

profile_has_zos() {
    nix profile list --profile "$PROFILE" 2>/dev/null | grep -q 'Name:.*zos-cli'
}

resolve_out() {
    local bin
    bin="$(readlink -f "$PROFILE/bin/zos")"
    [ -x "$bin" ] || return 1
    dirname "$(dirname "$bin")"
}

register_plugins() {
    local out="$1"
    OUT="$out" REGISTRY="$REGISTRY" python3 - <<'PY'
import json, os, pathlib

out = pathlib.Path(os.environ["OUT"])
plugins = out / "share/zos/plugins"
registry = pathlib.Path(os.environ["REGISTRY"])

entries = []
if registry.is_file():
    try:
        doc = json.loads(registry.read_text())
        entries = doc if isinstance(doc, list) else doc.get("plugins") or doc.get("entries") or []
    except json.JSONDecodeError as error:
        raise SystemExit(f"{registry}: {error}")
by_name = {e.get("name"): i for i, e in enumerate(entries) if isinstance(e, dict)}

added = refreshed = 0
if plugins.is_dir():
    for d in sorted(plugins.iterdir()):
        manifest_path = d / "manifest.json"
        if not manifest_path.is_file():
            continue
        manifest = json.loads(manifest_path.read_text())
        name = manifest.get("name", d.name)
        sos = sorted(d.glob("libzos_plugin_*.so"))
        if not sos:
            continue
        entry = {
            "name": name,
            "version": manifest.get("version", "0.1.0"),
            "description": manifest.get("description", ""),
            "type": manifest.get("type", "ffi"),
            "path": str(d),
            "manifest": str(manifest_path),
            "binary": str(sos[0]),
            "integration": manifest.get("integration", {}),
            "commands": manifest.get("commands", {}),
        }
        index = by_name.get(name)
        if index is None:
            entries.append(entry)
            by_name[name] = len(entries) - 1
            added += 1
        else:
            entries[index] = entry
            refreshed += 1

registry.parent.mkdir(parents=True, exist_ok=True)
tmp = registry.with_suffix(registry.suffix + ".tmp")
tmp.write_text(json.dumps(entries, indent=2, sort_keys=True) + "\n")
os.replace(tmp, registry)
print(f"profile plugins: {plugins} -> {registry} (+{added} new, {refreshed} refreshed)")
PY
}

case "${1:-install}" in
    install)
        if profile_has_zos; then
            nix profile remove --profile "$PROFILE" zos-cli >/dev/null 2>&1 || true
        fi
        echo "== nix profile add --profile $PROFILE .#zos-cli"
        (cd "$ROOT" && nix profile add --profile "$PROFILE" .#zos-cli)
        OUT="$(resolve_out)"
        mkdir -p "$(dirname "$LINK")"
        ln -sfn "$PROFILE/bin/zos" "$LINK"
        echo "  profile: $PROFILE -> $(readlink -f "$PROFILE")"
        echo "  binary:  $LINK -> $PROFILE/bin/zos"
        echo "  build:   $OUT"
        echo "  version: $("$PROFILE/bin/zos" --version)"
        register_plugins "$OUT"
        ;;
    show)
        nix profile list --profile "$PROFILE"
        ;;
    verify)
        OUT="$(resolve_out)"
        echo "profile: $PROFILE -> $(readlink -f "$PROFILE")"
        echo "build:   $OUT"
        "$PROFILE/bin/zos" --version
        ;;
    *)
        echo "usage: $0 [install|show|verify]" >&2
        exit 1
        ;;
esac
