#!/usr/bin/env python3
"""Automated package pipeline: nix build -> vendor -> encrypt -> nora -> ipfs -> cloudflare -> pastebin.

One entry point for every package.  Each stage is idempotent and reports what
it did.  Secrets are read via sops and never printed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

NORA_URL = os.environ.get("NORA_URL", "http://127.0.0.1:4000")
IPFS_URL = os.environ.get("IPFS_URL", "http://127.0.0.1:8094")
ENC_DIR = pathlib.Path(os.environ.get("ENC_DIR", "/mnt/data3/encrypted-packages"))
AGE_PUB = os.environ.get(
    "AGE_PUB",
    "age1dtx40j0vfqlcpy995w8gd4vys9as9gmfsuykyc7awx5a3gkcn4pqffn0rp",
)
AGE_KEY = os.environ.get("AGE_KEY", "/mnt/data3/DOCS/SOPS/age/cloudflare-packages.key")
CF_PROJECT = os.environ.get("CF_PAGES_PROJECT", "zos-encrypted-packages")
CF_TOKEN_FILE = os.environ.get(
    "CF_TOKEN_FILE", "/etc/tracker-vault/secrets/cloudflare-pages-token.enc.json"
)
ZOS_BIN = os.environ.get("ZOS_BIN", "/mnt/data3/zos-cli-target/release/zos")
NIX = os.environ.get("NIX", "/nix/var/nix/profiles/default/bin/nix")

# Licensing / terms per package.
LICENSE = {
    "zos-cli": "AGPL-3.0",
    "zos-minimal-server": "AGPL-3.0",
    "cloudflare-mock-server": "MIT",
}


def say(*a):
    print(*a, file=sys.stderr)


def run(cmd, cwd=None, env=None, capture=True):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=capture,
                          text=True, check=False)


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def http_put(url: str, data: bytes) -> int:
    req = urllib.request.Request(url, data=data, method="PUT")
    req.add_header("Content-Type", "application/octet-stream")
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except Exception as exc:
        say(f"put {url}: {exc}")
        return 0


def nora_put(key: str, data: bytes) -> None:
    url = f"{NORA_URL}/raw/{key}"
    code = http_put(url, data)
    if code in (200, 201, 204):
        return
    if code == 409:
        # Replace existing bytes.
        req = urllib.request.Request(url, method="DELETE")
        try:
            with urllib.request.urlopen(req, timeout=30):
                pass
        except Exception:
            pass
        code = http_put(url, data)
        if code in (200, 201, 204):
            return
    raise SystemExit(f"nora put failed for {key}: HTTP {code}")


def ipfs_add(data: bytes) -> str:
    req = urllib.request.Request(f"{IPFS_URL}/api/ipfs/add", data=data, method="POST")
    req.add_header("Content-Type", "application/octet-stream")
    with urllib.request.urlopen(req, timeout=180) as r:
        doc = json.loads(r.read())
    cid = doc.get("cid") or doc.get("Cid") or doc.get("Hash")
    if not cid:
        raise SystemExit(f"ipfs add returned no cid: {doc}")
    return cid


def publish_nora_ipfs(key: str, path: pathlib.Path) -> tuple[str, str]:
    data = path.read_bytes()
    nora_put(key, data)
    cid = ipfs_add(data)
    say(f"  {key}: {len(data)} bytes, ipfs {cid}")
    return key, cid


def write_terms(name: str) -> pathlib.Path:
    lic = LICENSE.get(name, "see package license")
    t = ENC_DIR / f"{name}.terms.txt"
    t.write_text(
        f"# Terms to enter the room: {name}\n\n"
        "This encrypted package is published to a private room on Cloudflare Pages.\n"
        "Access requires the recipient age key held by the base system client.\n\n"
        "## Terms\n"
        "1. The client is the only distribution channel; do not redistribute the decrypted binary.\n"
        "2. Decrypt only with the authorised age recipient key.\n"
        f"3. Use is governed by the package license ({lic}).\n"
        "4. Entering the room implies acceptance of these terms.\n\n"
        f"Room: {CF_PROJECT} (Cloudflare Pages)\n"
        f"Artifact: {name}.age\n"
        f"Recipient: {AGE_PUB}\n"
    )
    return t


def deploy_cloudflare() -> str:
    token = run(["sudo", "sops", "--decrypt", CF_TOKEN_FILE]).stdout
    try:
        cf_token = json.loads(token)["value"]
    except Exception:
        raise SystemExit("could not read cloudflare token")
    env = dict(os.environ)
    env["CLOUDFLARE_API_TOKEN"] = cf_token
    wrangler = run(["bash", "-lc", "command -v wrangler"]).stdout.strip() or \
        str(pathlib.Path.home() / ".nix-profile/bin/wrangler")
    stage = pathlib.Path(tempfile.mkdtemp())
    for pat in ("*.age", "*.terms.txt", "room.json"):
        for f in ENC_DIR.glob(pat):
            f2 = stage / f.name
            f2.write_bytes(f.read_bytes())
    proc = run([wrangler, "pages", "deploy", str(stage), "--project-name",
                CF_PROJECT, "--commit-dirty=true"], env=env)
    if proc.returncode != 0:
        say((proc.stderr or proc.stdout)[-800:])
        raise SystemExit("wrangler pages deploy failed")
    url = ""
    for line in (proc.stdout or "").splitlines():
        if "pages.dev" in line:
            url = [w for w in line.split() if "pages.dev" in w][-1]
    say(f"  cloudflare: {url}")
    return url


def post_status(name: str, body: str) -> str:
    if not pathlib.Path(ZOS_BIN).is_file():
        say("  pastebin: zos binary missing, skip")
        return ""
    with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False) as fh:
        fh.write(body)
        tmp = fh.name
    proc = run([ZOS_BIN, "paste", "upload", "--file", tmp, "--name",
                f"pipeline-{name}.md", "--title", f"Pipeline: {name}",
                "--description", f"Automated pipeline for {name}"])
    os.unlink(tmp)
    if proc.returncode != 0:
        say("  pastebin upload failed")
        return ""
    try:
        doc = json.loads(proc.stdout)
        say(f"  pastebin: {doc.get('url')}")
        return doc.get("ipfs_cid", "")
    except Exception:
        return ""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dir", required=True, help="flake directory")
    ap.add_argument("--package", required=True, help="nix package attr")
    ap.add_argument("--name", default="", help="package name (default: package)")
    ap.add_argument("--vendor", action="store_true", help="run cargo vendor")
    ap.add_argument("--no-publish", action="store_true")
    ap.add_argument("--skip-cloudflare", action="store_true")
    args = ap.parse_args()

    name = args.name or args.package
    flake_dir = pathlib.Path(args.dir).resolve()
    say(f"=== pipeline: {name} ({flake_dir}) ===")

    # 1. Nix build
    proc = run([NIX, "build", f".#{args.package}", "--no-link", "--print-out-paths"],
               cwd=str(flake_dir))
    if proc.returncode != 0:
        say((proc.stderr or proc.stdout)[-800:])
        raise SystemExit(f"nix build .#{args.package} failed")
    out_path = pathlib.Path(proc.stdout.strip().splitlines()[-1])
    say(f"  nix build: {out_path}")

    # 2. Vendor (Rust)
    if args.vendor and (flake_dir / "Cargo.toml").is_file() and \
            not (flake_dir / "vendor").is_dir():
        v = run(["cargo", "vendor", "vendor"], cwd=str(flake_dir))
        if v.returncode != 0:
            say((v.stderr or v.stdout)[-500:])
            raise SystemExit("cargo vendor failed")
        say("  cargo vendor: done")

    # 3. Tar the built output
    ENC_DIR.mkdir(parents=True, exist_ok=True)
    tarball = pathlib.Path(tempfile.mkdtemp()) / f"{name}.tar.gz"
    proc = run(["tar", "-czf", str(tarball), "-C", str(out_path), "."])
    if proc.returncode != 0:
        raise SystemExit("tar failed")

    # 4. Encrypt with age
    enc = ENC_DIR / f"{name}.age"
    proc = run(["age", "-r", AGE_PUB, "-o", str(enc), str(tarball)])
    if proc.returncode != 0:
        raise SystemExit("age encrypt failed")
    tarball.unlink()
    say(f"  encrypted: {enc} ({enc.stat().st_size} bytes)")

    # 5. Terms
    write_terms(name)

    if args.no_publish:
        say("no-publish: stopping before nora/ipfs/cloudflare")
        return 0

    # 6. nora + IPFS for encrypted artifact and terms
    publish_nora_ipfs(f"{name}/{name}.age", enc)
    publish_nora_ipfs(f"{name}/{name}.terms.txt", ENC_DIR / f"{name}.terms.txt")

    # 7. Vendor tarball to nora + IPFS (if vendor exists)
    vend = flake_dir / "vendor"
    if vend.is_dir():
        vt = pathlib.Path(tempfile.mkdtemp()) / f"{name}-vendor.tar.gz"
        run(["tar", "-czf", str(vt), "-C", str(flake_dir), "vendor"], cwd=str(flake_dir))
        publish_nora_ipfs(f"{name}/vendor/{name}-vendor.tar.gz", vt)
        vt.unlink()

    # 8. room.json manifest
    room = ENC_DIR / "room.json"
    if room.is_file():
        try:
            doc = json.loads(room.read_text())
            pkg_list = doc.setdefault("packages", {})
            pkg_list[name] = {
                "artifact": f"{name}.age",
                "terms": f"{name}.terms.txt",
                "sha256": sha256_file(enc),
            }
            room.write_text(json.dumps(doc, indent=2) + "\n")
        except Exception:
            pass

    # 9. Cloudflare Pages
    cf_url = ""
    if not args.skip_cloudflare:
        cf_url = deploy_cloudflare()

    # 10. Status to pastebin
    body = (
        f"# Pipeline run: {name}\n\n"
        f"- flake dir: `{flake_dir}`\n"
        f"- nix output: `{out_path}`\n"
        f"- encrypted: `{enc.name}` ({enc.stat().st_size} bytes)\n"
        f"- sha256: `{sha256_file(enc)}`\n"
        f"- cloudflare: {cf_url or 'skipped'}\n"
    )
    post_status(name, body)
    say(f"=== pipeline done: {name} ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
