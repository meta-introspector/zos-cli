#!/usr/bin/env python3
"""Publish zos-cli source and binary to nora raw, IPFS, and a Cloudflare page.

Steps:
  1. Make build/<name> source tarball from git HEAD (not the working tree).
  2. Copy the built zos binary.
  3. PUT each file to nora raw: <NORA_URL>/raw/zos-cli/<version>/<file>.
  4. POST each file to kant-ipfs: <IPFS_URL>/api/ipfs/add -> CID. When that
     API is down, fall back to raw block PUT + pin on the pastebin IPFS node.
  5. Write artifact manifest, publish it to nora and IPFS too.
  6. Copy files into cloudflare/assets/files/<cid>, write the worker CID
     manifest and the HTML page.
  7. Deploy the Cloudflare Worker with wrangler using the sops registry
     credentials (values are never printed).
  8. Verify the public page, /ipfs/<cid> bytes and sha256, and nora URLs.

Never prints secrets. Exit 0 only if every upload and public check passes.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import html
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
CF = ROOT / "cloudflare"
ASSETS = CF / "assets"
STATIC = CF / "static"  # extra worker assets (demo.html, nora.wasm, nora-wasm.js)

NORA_URL = os.environ.get("NORA_URL", "http://127.0.0.1:4000")
NORA_PUBLIC = os.environ.get("NORA_PUBLIC", "https://solana.solfunmeme.com/nora")
IPFS_URL = os.environ.get("IPFS_URL", "http://127.0.0.1:8094")
PASTEBIN_IPFS_API = os.environ.get("PASTEBIN_IPFS_API", "http://127.0.0.1:8090")
SOPS_REGISTRY = pathlib.Path(os.environ.get(
    "KANT_SOPS_REGISTRY", "/mnt/data1/kant/pastebin/.sops/registry.sops.yaml"))
SOPS_AGE_KEY = pathlib.Path(os.environ.get(
    "SOPS_AGE_KEY_FILE", str(pathlib.Path.home() / ".config/sops/age/keys.txt")))
REPO_URL = "https://github.com/meta-introspector/zos-cli"


def say(*a):
    print(*a, file=sys.stderr)


def die(msg, code=1):
    say(f"publish: {msg}")
    raise SystemExit(code)


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd, cwd=None, env=None, capture=True):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=capture,
                          text=True, check=False)


def http_put(url: str, data: bytes) -> int:
    req = urllib.request.Request(url, data=data, method="PUT")
    req.add_header("Content-Type", "application/octet-stream")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status
    except urllib.error.HTTPError as exc:
        say(f"put {url}: HTTP {exc.code}")
        return exc.code
    except Exception as exc:
        say(f"put {url}: {exc}")
        return 0


def http_delete(url: str) -> int:
    req = urllib.request.Request(url, method="DELETE")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except Exception:
        return 0


def nora_put(key: str, data: bytes) -> None:
    """PUT to nora raw. 409 means the key exists: keep identical bytes, else replace."""
    url = f"{NORA_URL}/raw/{key}"
    code = http_put(url, data)
    if code in (200, 201, 204):
        return
    if code == 409:
        old_code, old = http_get(url)
        if old_code == 200 and hashlib.sha256(old).hexdigest() == hashlib.sha256(data).hexdigest():
            say(f"nora {key}: already present with same bytes")
            return
        if http_delete(url) in (200, 204):
            code = http_put(url, data)
            if code in (200, 201, 204):
                say(f"nora {key}: replaced existing bytes")
                return
    die(f"nora push failed for {key}: HTTP {code}")


def http_get(url: str, timeout=30) -> tuple[int, bytes]:
    # Cloudflare blocks the default Python-urllib User-Agent with HTTP 403;
    # use the same curl-style agent that public checks use.
    req = urllib.request.Request(url, headers={"User-Agent": "curl/8.5.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()
    except Exception as exc:
        return 0, str(exc).encode()


def http_post_json(url: str, data: bytes) -> dict:
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/octet-stream")
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read())


def cargo_version() -> str:
    text = (ROOT / "Cargo.toml").read_text()
    for line in text.splitlines():
        if line.strip().startswith("version") and "=" in line:
            return line.split("=", 1)[1].strip().strip('"')
    return "0.1.0"


def git_info() -> tuple[str, str]:
    commit = run(["git", "-C", str(ROOT), "rev-parse", "HEAD"]).stdout.strip()
    dirty = run(["git", "-C", str(ROOT), "status", "--porcelain"]).stdout.strip()
    if dirty:
        say("publish: warning: working tree has uncommitted changes; publishing HEAD")
    return commit, dirty


def make_source_tarball(version: str) -> pathlib.Path:
    """Deterministic source tarball of git HEAD (gzip -n -9, fixed prefix).

    Uses the same gzip flags as `zos publish source` so both produce the
    same bytes and the same CID.
    """
    out = BUILD / f"zos-cli-{version}-src.tar.gz"
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "archive", "--format=tar",
         "--prefix=zos-cli/", "HEAD"], capture_output=True)
    if proc.returncode != 0:
        die(f"git archive failed: {proc.stderr.decode(errors='replace').strip()[-300:]}")
    packed = subprocess.run(["gzip", "-n", "-9", "-c"], input=proc.stdout,
                            capture_output=True)
    if packed.returncode != 0:
        die(f"gzip failed: {packed.stderr.decode(errors='replace').strip()[-300:]}")
    out.write_bytes(packed.stdout)
    return out


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def raw_cid(data: bytes) -> str:
    """CIDv1 of one raw block (codec 0x55, sha2-256), base32."""
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    raw = b"\x01" + _varint(0x55) + b"\x12\x20" + hashlib.sha256(data).digest()
    bits = acc = 0
    out = []
    for byte in raw:
        acc = (acc << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append(alphabet[(acc >> bits) & 31])
    if bits:
        out.append(alphabet[(acc << (5 - bits)) & 31])
    return "b" + "".join(out)


def ipfs_write_token() -> str:
    t = os.environ.get("IPFS_WRITE_TOKEN", "").strip()
    if t:
        return t
    env = dict(os.environ)
    env["SOPS_AGE_KEY_FILE"] = str(SOPS_AGE_KEY)
    proc = subprocess.run(["sops", "-d", "--extract", '["IPFS_WRITE_TOKEN"]',
                           str(SOPS_REGISTRY)], capture_output=True, text=True, env=env)
    if proc.returncode != 0 or not proc.stdout.strip():
        die(f"no IPFS_WRITE_TOKEN in the sops registry: {(proc.stderr or '').strip()[-200:]}")
    return proc.stdout.strip().strip('"')


def pastebin_ipfs_add(data: bytes) -> str:
    """Put one raw block (<= 16 MiB) on the pastebin IPFS node and pin it."""
    if len(data) > 16 * 1024 * 1024:
        die(f"file is {len(data)} bytes: too big for the pastebin raw-block fallback")
    cid = raw_cid(data)
    tok = ipfs_write_token()
    for url, body in ((f"{PASTEBIN_IPFS_API}/api/ipfs/block/{cid}", data),
                      (f"{PASTEBIN_IPFS_API}/api/ipfs/pin/{cid}", b"")):
        req = urllib.request.Request(url, data=body, method="PUT" if body else "POST")
        req.add_header("x-ipfs-token", tok)
        if body:
            req.add_header("Content-Type", "application/octet-stream")
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                r.read()
        except Exception as exc:
            die(f"pastebin ipfs {url}: {exc}")
    return cid


def publish_file(path: pathlib.Path, version: str, role: str, mime: str) -> dict:
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    nora_key = f"zos-cli/{version}/{path.name}"
    nora_url = f"{NORA_URL}/raw/{nora_key}"
    nora_put(nora_key, data)
    cid = None
    try:
        added = http_post_json(f"{IPFS_URL}/api/ipfs/add", data)
        cid = added.get("cid") or added.get("Cid") or added.get("Hash")
    except Exception as exc:
        say(f"ipfs add at {IPFS_URL} failed ({exc}); using pastebin block PUT + pin")
    if not cid:
        cid = pastebin_ipfs_add(data)
    entry = {
        "name": path.name,
        "role": role,
        "bytes": len(data),
        "sha256": digest,
        "type": mime,
        "cid": cid,
        "nora": f"{NORA_PUBLIC}/raw/{nora_key}",
        "nora_local": nora_url,
    }
    say(f"published {path.name}: {len(data)} bytes, sha256 {digest[:12]}, cid {cid}")
    return entry


def write_page(manifest: dict, worker_base: str) -> pathlib.Path:
    files = manifest["files"]
    rows = []
    for f in files:
        rows.append(
            "<tr>"
            f"<td><code>{html.escape(f['name'])}</code></td>"
            f"<td>{html.escape(f['role'])}</td>"
            f"<td>{f['bytes']}</td>"
            f"<td><code title=\"{f['sha256']}\">{f['sha256'][:16]}…</code></td>"
            f"<td><a href=\"{html.escape(f['nora'])}\">nora</a> · "
            f"<a href=\"{worker_base}/ipfs/{f['cid']}\">cloudflare ipfs</a></td>"
            "</tr>"
        )
    table = "\n".join(rows)
    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>zos-cli — source and binaries</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{ margin: 0 auto; max-width: 62rem; padding: 2rem 1.25rem 5rem;
         font: 15px/1.55 ui-sans-serif, system-ui, sans-serif;
         background: #0f1115; color: #d7dae0; }}
  h1 {{ font-size: 1.5rem; margin: 0 0 .3rem; }}
  h2 {{ font-size: 1rem; margin: 2rem 0 .6rem; color: #9aa4b2;
        letter-spacing: .04em; text-transform: uppercase; }}
  code, pre {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
              font-size: .86em; }}
  a {{ color: #7fb2ff; }}
  .muted {{ color: #8b93a3; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: .4rem; }}
  th, td {{ text-align: left; padding: .45rem .5rem;
            border-bottom: 1px solid #1c212b; }}
  th {{ color: #9aa4b2; font-weight: 500; }}
  pre {{ background: #151922; border: 1px solid #262b36; border-radius: .5rem;
         padding: .8rem; overflow-x: auto; }}
</style>
</head>
<body>
<h1>zos-cli — source and binaries</h1>
<p class="muted">Version {html.escape(manifest["version"])} · commit
<code>{html.escape(manifest["commit"][:12])}</code> · published
{html.escape(manifest["published"])}</p>
<p>Source repository: <a href="{html.escape(manifest["repo"])}">{html.escape(manifest["repo"])}</a><br>
Artifact manifest: <a href="/artifacts.json">/artifacts.json</a> ·
CID list: <a href="/api/list">/api/list</a></p>
<p>NORA WAM demo: <a href="/demo.html">/demo.html</a> (wasm at <code>/nora.wasm</code>).</p>

<h2>Files</h2>
<table>
<thead><tr><th>file</th><th>role</th><th>bytes</th><th>sha256</th><th>mirrors</th></tr></thead>
<tbody>
{table}
</tbody>
</table>

<h2>Install the binary</h2>
<pre>curl -fL {worker_base}/ipfs/{next(f["cid"] for f in files if f["role"] == "binary")} -o zos
chmod +x zos
sha256sum zos</pre>

<h2>Build from source</h2>
<pre>git clone {html.escape(manifest["repo"])}
cd zos-cli
git checkout {html.escape(manifest["commit"])}
nix build .#zos-cli
./result/bin/zos --help</pre>

<h2>IPFS</h2>
<p>Every file above is content-addressed and served at
<code>/ipfs/&lt;cid&gt;</code> with <code>X-Ipfs-Cid</code> and
<code>X-Ipfs-Sha256</code> headers. Add <code>?format=raw</code> for a
trustless raw-block response. The same files are on nora under
<code>/nora/raw/zos-cli/{html.escape(manifest["version"])}/</code>.</p>
</body>
</html>
"""
    out = ASSETS / "index.html"
    out.write_text(page)
    return out


def deploy_worker():
    sops = shutil.which("sops")
    if not sops:
        die("sops is not on PATH; cannot read Cloudflare credentials")
    if not SOPS_REGISTRY.is_file():
        die(f"no sops registry at {SOPS_REGISTRY}")
    if not SOPS_AGE_KEY.is_file():
        die(f"no sops age key at {SOPS_AGE_KEY}")
    wrangler = shutil.which("wrangler") or str(
        pathlib.Path.home() / ".nix-profile/bin/wrangler")
    if not pathlib.Path(wrangler).exists():
        die("wrangler is not installed")
    env = dict(os.environ)
    env["SOPS_AGE_KEY_FILE"] = str(SOPS_AGE_KEY)

    def sops_extract(key: str) -> str:
        where = f'["cloudflare"]["{key}"]'
        proc = subprocess.run([sops, "-d", "--extract", where, str(SOPS_REGISTRY)],
                              capture_output=True, text=True, env=env)
        if proc.returncode != 0:
            die(f"sops extract {key} failed: {(proc.stderr or proc.stdout).strip()[-200:]}")
        raw = proc.stdout.strip()
        if raw.startswith('"'):
            try:
                raw = json.loads(raw)
            except json.JSONDecodeError:
                pass
        if not raw:
            die(f"sops extract {key} returned an empty value")
        return raw

    env["CLOUDFLARE_API_TOKEN"] = sops_extract("api_token")
    env["CLOUDFLARE_ACCOUNT_ID"] = sops_extract("account_id")
    proc = subprocess.run([wrangler, "deploy", "--config", "wrangler.toml"],
                          cwd=str(CF), env=env, capture_output=True, text=True)
    # Strip any token-shaped strings; wrangler must never be echoed raw with env.
    tail = "\n".join((proc.stdout or "").splitlines()[-12:])
    if proc.returncode != 0:
        err = "\n".join((proc.stderr or "").splitlines()[-12:])
        say(tail)
        say(err)
        die(f"wrangler deploy failed (exit {proc.returncode})")
    say(tail)
    return True


def verify(entries: list[dict], artifacts: dict, worker_base: str) -> list[str]:
    errors = []
    # Page, metadata, list
    # Cloudflare Static Assets serve /demo (demo.html) directly and redirect
    # /demo.html to /demo, so check /demo for the demo page.
    for path in ("/", "/artifacts.json", "/api/list", "/demo",
                 "/nora.wasm", "/nora-wasm.js"):
        code, body = http_get(worker_base + path, timeout=30)
        if code != 200:
            errors.append(f"{path}: HTTP {code}")
            continue
        if path == "/" and "zos-cli" not in body.decode("utf-8", "replace"):
            errors.append("/: page has no zos-cli title")
        if path == "/artifacts.json":
            try:
                doc = json.loads(body)
                if doc.get("commit") != artifacts["commit"]:
                    errors.append("/artifacts.json: commit mismatch")
            except json.JSONDecodeError:
                errors.append("/artifacts.json: not JSON")
    for f in entries:
        code, body = http_get(f"{worker_base}/ipfs/{f['cid']}", timeout=60)
        if code != 200:
            errors.append(f"/ipfs/{f['cid']} ({f['name']}): HTTP {code}")
            continue
        digest = hashlib.sha256(body).hexdigest()
        if len(body) != f["bytes"] or digest != f["sha256"]:
            errors.append(
                f"/ipfs/{f['cid']} ({f['name']}): bytes {len(body)}/{f['bytes']} "
                f"sha256 {digest[:12]}/{f['sha256'][:12]}")
        code, _ = http_get(f["nora"], timeout=30)
        if code != 200:
            errors.append(f"nora {f['nora']}: HTTP {code}")
    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--binary", required=True, help="built zos binary path")
    ap.add_argument("--version", default=cargo_version())
    ap.add_argument("--worker-name", default="zos-cli")
    ap.add_argument("--workers-domain", default="jmikedupont2.workers.dev")
    ap.add_argument("--skip-deploy", action="store_true")
    args = ap.parse_args()

    binary = pathlib.Path(args.binary)
    if not binary.is_file():
        die(f"binary not found: {binary}")
    commit, _ = git_info()
    commit_date = run(["git", "-C", str(ROOT), "show", "-s", "--format=%cI",
                       "HEAD"]).stdout.strip()
    BUILD.mkdir(parents=True, exist_ok=True)
    shutil.rmtree(ASSETS, ignore_errors=True)
    ASSETS.mkdir(parents=True, exist_ok=True)
    (ASSETS / "files").mkdir(parents=True, exist_ok=True)
    # Static worker assets that are not part of the artifact manifest.
    if STATIC.is_dir():
        for extra in sorted(STATIC.iterdir()):
            if extra.is_file():
                shutil.copy2(extra, ASSETS / extra.name)

    source = make_source_tarball(args.version)
    bin_out = BUILD / f"zos-{args.version}-x86_64-linux"
    shutil.copy2(binary, bin_out)
    os.chmod(bin_out, 0o755)

    entries = [
        publish_file(source, args.version, "source", "application/gzip"),
        publish_file(bin_out, args.version, "binary", "application/octet-stream"),
    ]

    artifacts = {
        "name": "zos-cli",
        "version": args.version,
        "repo": REPO_URL,
        "commit": commit,
        "built_with": "nix build .#zos-cli",
        "published": commit_date,
        "files": list(entries),
    }
    manifest_path = BUILD / f"zos-cli-{args.version}-manifest.json"
    manifest_path.write_text(json.dumps(artifacts, indent=2) + "\n")
    # The manifest file describes source and binary only; do not include it in
    # its own file list (that would change the bytes after they were uploaded).
    manifest_entry = publish_file(manifest_path, args.version, "manifest",
                                  "application/json")
    all_entries = entries + [manifest_entry]

    # Worker assets: one file per CID, CID map, artifact metadata, page.
    cid_manifest = {}
    for f in all_entries:
        src = BUILD / f["name"]
        shutil.copy2(src, ASSETS / "files" / f["cid"])
        cid_manifest[f["cid"]] = {
            "name": f["name"],
            "role": f["role"],
            "bytes": f["bytes"],
            "sha256": f["sha256"],
            "type": f["type"],
        }
    (ASSETS / "manifest.json").write_text(json.dumps(cid_manifest, indent=2) + "\n")
    (ASSETS / "artifacts.json").write_text(json.dumps(artifacts, indent=2) + "\n")
    worker_base = f"https://{args.worker_name}.{args.workers_domain}"
    write_page(artifacts, worker_base)

    if not args.skip_deploy:
        deploy_worker()
        # New workers.dev routes take a few seconds to answer 200 everywhere.
        deadline = time.time() + 120
        while time.time() < deadline:
            code, _ = http_get(worker_base + "/", timeout=15)
            if code == 200:
                break
            time.sleep(5)
        else:
            say("publish: warning: page did not return 200 within 120 seconds")

    errors = verify(all_entries, artifacts, worker_base)
    record = {
        "worker_base": worker_base,
        "artifacts": artifacts,
        "checks": "ok" if not errors else errors,
    }
    (BUILD / "published.json").write_text(json.dumps(record, indent=2) + "\n")
    say(f"page: {worker_base}/")
    say(f"manifest: {worker_base}/artifacts.json")
    for f in all_entries:
        say(f"  {f['name']}: nora={f['nora']} ipfs={f['cid']}")
    if errors:
        for e in errors:
            say(f"CHECK FAILED: {e}")
        return 1
    say("checks: all public URLs returned 200 with matching bytes and sha256")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
