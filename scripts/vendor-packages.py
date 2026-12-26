#!/usr/bin/env python3
"""Per-vendor-package pipeline: vendormod -> .crate -> nora raw -> wasm -> chroot.

For every crate directory in `vendor/` (each has Cargo.toml and
.cargo-checksum.json) this script:

  1. runs `cargo-vendormod nora-index` on the crate (its dependency graph is
     indexed into the IPLD CAR cache/shmem),
  2. builds a deterministic `<name>-<version>.crate` tar.gz from the vendor dir,
  3. builds the crate for wasm32-unknown-unknown through a small cdylib wrapper
     (path dependency outside the wrapper workspace, vendored sources, lld
     wasm-ld linker) and keeps the .wasm when the build produces one; when it
     cannot build it records the real compiler/resolver error,
  4. publishes crate, wasm (when built) and the JSON record to nora raw under
     `vendor/<name>/<version>/`,
  5. installs the same files into the system-manager chroot root under
     `/var/lib/zos/vendor-packages/<name>/<version>/`,
  6. writes a per-package record and an aggregate index (local, nora, chroot).

Records are resumable: an existing record with the same crate sha256 is kept
unless --force is given.  Every failure is recorded and makes the exit code 1.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import gzip
import hashlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import time
try:
    import tomllib
except ModuleNotFoundError:  # python 3.10
    import tomli as tomllib
import urllib.error
import urllib.request

VENDOR_DIR = pathlib.Path("/home/mdupont/projects/zos-cli/vendor")
WORK_DIR = pathlib.Path("/mnt/data3/zos-vendor-packages")
BUILD_DIR = pathlib.Path("/mnt/data3/vendor-packages-build")
TARGET_DIR = pathlib.Path("/mnt/data3/vendor-wasm-target")
VENDORMOD_CACHE = pathlib.Path("/mnt/data3/vendormod-cache")
VENDORMOD = pathlib.Path(
    "/mnt/data1/nix/vendor/rust/cargo2nix/submodules/cargo-clean/tools/"
    "cargo-vendormod/target/release/cargo-vendormod"
)
SHMEM_SOCKET = "@ipld_car_shmem_data3_repos"
NORA_URL = os.environ.get("NORA_URL", "http://127.0.0.1:4000")
CHROOT_ROOT = pathlib.Path("/mnt/data3/chroot/system-manager/root")
CHROOT_REL = "var/lib/zos/vendor-packages"
WASM_TARGET = "wasm32-unknown-unknown"


def say(*a):
    print(*a, file=sys.stderr, flush=True)


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd, cwd=None, env=None, timeout=240):
    try:
        p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True,
                           timeout=timeout, check=False)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode() if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return 124, out, err + f"\n[timeout after {timeout}s]"


# ── nora raw ────────────────────────────────────────────────────────────────

def http_get(url: str, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": "curl/8.5.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()
    except Exception as exc:
        return 0, str(exc).encode()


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


def http_delete(url: str) -> int:
    req = urllib.request.Request(url, method="DELETE")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except Exception:
        return 0


def nora_put(key: str, data: bytes) -> tuple[bool, int, str]:
    url = f"{NORA_URL}/raw/{key}"
    code = http_put(url, data)
    if code in (200, 201, 204):
        return True, code, ""
    if code == 409:
        old_code, old = http_get(url)
        if old_code == 200 and hashlib.sha256(old).hexdigest() == hashlib.sha256(data).hexdigest():
            return True, 409, "already present with same bytes"
        if http_delete(url) in (200, 204):
            code = http_put(url, data)
            if code in (200, 201, 204):
                return True, code, "replaced existing bytes"
    return False, code, f"nora put failed for {key}: HTTP {code}"


def nora_verify(key: str, sha: str, size: int) -> tuple[bool, str]:
    url = f"{NORA_URL}/raw/{key}"
    code, data = http_get(url)
    if code != 200:
        return False, f"GET {key}: HTTP {code}"
    if len(data) != size:
        return False, f"GET {key}: {len(data)} bytes, expected {size}"
    got = hashlib.sha256(data).hexdigest()
    if got != sha:
        return False, f"GET {key}: sha256 {got}, expected {sha}"
    return True, ""


# ── package + vendormod + wasm ──────────────────────────────────────────────

def find_wasm_ld():
    env = os.environ.get("WASM_LD")
    if env and os.path.exists(env):
        return env
    found = sorted(pathlib.Path("/nix/store").glob("*-lld-*/bin/wasm-ld"))
    return str(found[-1]) if found else ""


def make_crate(cratedir: pathlib.Path, name: str, version: str, out: pathlib.Path) -> None:
    prefix = f"{name}-{version}"
    entries = []
    for root, dirs, files in os.walk(cratedir):
        dirs.sort()
        if ".git" in dirs:
            dirs.remove(".git")
        for fn in sorted(files):
            p = pathlib.Path(root) / fn
            rel = p.relative_to(cratedir).as_posix()
            entries.append((rel, p))
    entries.sort()
    raw = io.BytesIO()
    with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tf:
            for rel, p in entries:
                st = p.lstat()
                ti = tarfile.TarInfo(f"{prefix}/{rel}")
                ti.size = st.st_size
                ti.mtime = 0
                ti.uid = ti.gid = 0
                ti.uname = ti.gname = ""
                ti.mode = 0o755 if (st.st_mode & 0o111) else 0o644
                if p.is_symlink():
                    ti.type = tarfile.SYMTYPE
                    ti.linkname = os.readlink(p)
                    ti.size = 0
                    tf.addfile(ti)
                elif p.is_file():
                    with open(p, "rb") as fh:
                        tf.addfile(ti, fh)
    out.write_bytes(raw.getvalue())


def run_vendormod(cratedir: pathlib.Path, log_path: pathlib.Path) -> dict:
    cmd = [str(VENDORMOD), "nora-index", "--workspace-path", str(cratedir),
           "--cache-dir", str(VENDORMOD_CACHE), "--shmem-socket", SHMEM_SOCKET]
    rc, out, err = run(cmd, timeout=120)
    log_path.write_text(out + err)
    indexed = None
    for line in (out + err).splitlines():
        if "Total crates indexed:" in line:
            try:
                indexed = int(line.split(":")[-1].strip())
            except ValueError:
                pass
    return {
        "command": cmd,
        "rc": rc,
        "ok": rc == 0,
        "total_crates_indexed": indexed,
        "cache_dir": str(VENDORMOD_CACHE),
        "shmem_socket": SHMEM_SOCKET,
        "log": str(log_path),
        "tail": (out + err).strip().splitlines()[-3:],
    }


def clean_build_work(key: str):
    base = BUILD_DIR / key
    shutil.rmtree(base, ignore_errors=True)
    return base


def build_wasm(key: str, crate_dir: pathlib.Path, name: str, version: str,
               wasm_ld: str, log_path: pathlib.Path) -> dict:
    """Compile the crate for wasm32-unknown-unknown via a cdylib wrapper."""
    base = BUILD_DIR / key
    shutil.rmtree(base, ignore_errors=True)
    dep = base / "dep"
    ws = base / "ws"
    (ws / "src").mkdir(parents=True, exist_ok=True)
    shutil.copytree(crate_dir, dep, symlinks=True)
    lock = dep / "Cargo.lock"
    if lock.exists():
        lock.unlink()
    (ws / ".cargo").mkdir(exist_ok=True)
    (ws / ".cargo" / "config.toml").write_text(
        "[source.crates-io]\n"
        'replace-with = "vendored-sources"\n'
        "[source.vendored-sources]\n"
        f'directory = "{VENDOR_DIR}"\n'
    )
    ident = name.replace("-", "_")
    (ws / "Cargo.toml").write_text(
        "[package]\n"
        f'name = "wasm-{name}"\n'
        'version = "0.0.0"\n'
        'edition = "2021"\n'
        "[lib]\n"
        'crate-type = ["cdylib"]\n'
        "[workspace]\n"
        "[dependencies]\n"
        f'{name} = {{ path = "../dep" }}\n'
    )
    (ws / "src" / "lib.rs").write_text(f"pub use {ident}::*;\n")
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(TARGET_DIR)
    env["CARGO_NET_OFFLINE"] = "true"
    # Private cargo home so another cargo build on the host (shared ~/.cargo
    # package-cache lock) cannot block this wasm build.
    cargo_home = pathlib.Path("/mnt/data3/zos-vendor-cargo-home")
    cargo_home.mkdir(parents=True, exist_ok=True)
    env["CARGO_HOME"] = str(cargo_home)
    if wasm_ld:
        env[f"CARGO_TARGET_{WASM_TARGET.upper().replace('-', '_')}_LINKER"] = wasm_ld
    rc, out, err = run(
        ["cargo", "build", "--offline", "--release", "--target", WASM_TARGET,
         "--lib"],
        cwd=ws, env=env, timeout=int(os.environ.get("WASM_BUILD_TIMEOUT", "240")),
    )
    log_path.write_text(out + err)
    artifact = TARGET_DIR / WASM_TARGET / "release" / f"wasm_{ident}.wasm"
    result = {
        "target": WASM_TARGET,
        "wrapper": f"cdylib re-export of {name}",
        "linker": wasm_ld,
        "log": str(log_path),
        "command": ["cargo", "build", "--offline", "--release", "--target", WASM_TARGET, "--lib"],
        "rc": rc,
    }
    if rc == 0 and artifact.is_file():
        head = artifact.read_bytes()[:4]
        if head == b"\x00asm":
            out_wasm = WORK_DIR / "artifacts" / f"{key}.wasm"
            out_wasm.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(artifact, out_wasm)
            result.update({
                "status": "ok",
                "file": str(out_wasm),
                "bytes": out_wasm.stat().st_size,
                "sha256": sha256_file(out_wasm),
                "reason": "",
            })
            shutil.rmtree(base, ignore_errors=True)
            return result
        result.update({"status": "skip", "reason": f"artifact has bad magic {head!r}"})
    elif rc == 0:
        manifest = tomllib.loads((crate_dir / "Cargo.toml").read_text())
        lib = manifest.get("lib", {})
        if lib.get("proc-macro") or manifest.get("package", {}).get("build") == "proc-macro":
            reason = "proc-macro crate: builds for the host, produces no wasm artifact"
        elif not lib.get("path") and not (crate_dir / "src" / "lib.rs").exists():
            reason = "no library target in Cargo.toml or src/lib.rs"
        else:
            reason = "cargo build succeeded but no wasm artifact was produced"
        result.update({"status": "skip", "reason": reason, "rc": rc})
    else:
        lines = [l.strip() for l in (out + err).splitlines() if l.strip()]
        errs = [l for l in lines if l.lower().startswith("error")]
        specific = [l for l in errs if "could not compile" not in l and "aborting due to" not in l]
        reason = (specific or errs or lines[-1:] or ["cargo failed"])[0]
        result.update({"status": "skip", "reason": reason[:400]})
    shutil.rmtree(base, ignore_errors=True)
    return result


# ── chroot install ──────────────────────────────────────────────────────────

def chroot_install(files: list[tuple[pathlib.Path, str]]) -> dict:
    """Install files into CHROOT_ROOT/<CHROOT_REL>/<rel> with sudo -n install."""
    dest_root = CHROOT_ROOT / CHROOT_REL
    rc, out, err = run(["/usr/bin/sudo", "-n", "mkdir", "-p", str(dest_root)], timeout=30)
    if rc != 0:
        return {"ok": False, "error": f"mkdir {dest_root}: rc={rc} {err.strip()[:200]}", "path": str(dest_root)}
    for src, rel in files:
        dest = dest_root / rel
        d = dest.parent
        rc, out, err = run(["/usr/bin/sudo", "-n", "mkdir", "-p", str(d)], timeout=30)
        if rc != 0:
            return {"ok": False, "error": f"mkdir {d}: rc={rc} {err.strip()[:200]}", "path": str(dest_root)}
        rc, out, err = run(["/usr/bin/sudo", "-n", "install", "-m", "644", str(src), str(dest)], timeout=60)
        if rc != 0:
            return {"ok": False, "error": f"install {dest}: rc={rc} {err.strip()[:200]}", "path": str(dest_root)}
    return {"ok": True, "root": str(dest_root), "files": [rel for _, rel in files]}


# ── one package ─────────────────────────────────────────────────────────────

def load_crates(vendor_dir: pathlib.Path):
    out = []
    for d in sorted(vendor_dir.iterdir()):
        if not d.is_dir() or not (d / "Cargo.toml").is_file():
            continue
        try:
            m = tomllib.loads((d / "Cargo.toml").read_text())
            name = m["package"]["name"]
            version = m["package"]["version"]
        except Exception as exc:
            say(f"skip {d.name}: bad Cargo.toml: {exc}")
            continue
        out.append((name, version, d))
    return out


def process_one(item, args, wasm_ld):
    name, version, crate_dir = item
    key = f"{name}-{version}"
    logs = WORK_DIR / "logs"
    records = WORK_DIR / "records"
    crates = WORK_DIR / "crates"
    for d in (logs, records, crates):
        d.mkdir(parents=True, exist_ok=True)
    rec_path = records / f"{key}.json"

    crate_file = crates / f"{key}.crate"
    if not crate_file.is_file() or args.force:
        make_crate(crate_dir, name, version, crate_file)
    crate_sha = sha256_file(crate_file)
    crate_bytes = crate_file.stat().st_size

    if rec_path.is_file() and not args.force:
        try:
            old = json.loads(rec_path.read_text())
            if (old.get("crate", {}).get("sha256") == crate_sha
                    and old.get("publish", {}).get("ok")
                    and old.get("chroot", {}).get("ok")
                    and (old.get("wasm", {}).get("status") == "ok" or args.skip_wasm)):
                say(f"keep   {key} (record complete)")
                return old
        except Exception:
            pass

    rec = {
        "package": name,
        "version": version,
        "key": key,
        "vendor_dir": str(crate_dir),
        "at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "crate": {"file": str(crate_file), "name": crate_file.name,
                  "sha256": crate_sha, "bytes": crate_bytes},
    }

    say(f"start  {key}")
    rec["vendormod"] = run_vendormod(crate_dir, logs / f"vendormod-{key}.log")

    if args.skip_wasm:
        rec["wasm"] = {"status": "skipped", "reason": "--skip-wasm", "target": WASM_TARGET}
    else:
        rec["wasm"] = build_wasm(key, crate_dir, name, version, wasm_ld,
                                 logs / f"wasm-{key}.log")

    nkey = f"vendor/{name}/{version}"
    up = []
    files_to_ship = [(crate_file, f"{key}.crate")]
    if rec["wasm"]["status"] == "ok":
        files_to_ship.append((pathlib.Path(rec["wasm"]["file"]), f"{key}.wasm"))
    if not args.skip_nora:
        publish = {"ok": True, "files": []}
        for src, fname in files_to_ship + [(None, f"{key}.json")]:
            keyname = f"{nkey}/{fname}"
            if fname.endswith(".json"):
                continue  # uploaded after the record is final
            data = src.read_bytes()
            ok, code, msg = nora_put(keyname, data)
            publish["files"].append({"key": keyname, "http": code, "ok": ok, "note": msg,
                                     "url": f"{NORA_URL}/raw/{keyname}"})
            if not ok:
                publish["ok"] = False
                publish.setdefault("errors", []).append(msg)
            up.append(keyname)
        rec["publish"] = publish
    else:
        rec["publish"] = {"ok": True, "skipped": True, "files": []}

    rec["nora"] = {
        "base": NORA_URL,
        "crate": f"{NORA_URL}/raw/{nkey}/{key}.crate",
        "wasm": (f"{NORA_URL}/raw/{nkey}/{key}.wasm" if rec["wasm"]["status"] == "ok" else None),
        "record": f"{NORA_URL}/raw/{nkey}/{key}.json",
    }

    if not args.skip_chroot:
        rec["chroot"] = chroot_install(
            [(crate_file, f"{name}/{version}/{key}.crate")]
            + ([(pathlib.Path(rec["wasm"]["file"]), f"{name}/{version}/{key}.wasm")]
               if rec["wasm"]["status"] == "ok" else [])
        )
        if rec["chroot"].get("ok"):
            rec["chroot"]["abs"] = str(CHROOT_ROOT / CHROOT_REL / name / version)
    else:
        rec["chroot"] = {"ok": True, "skipped": True}

    rec_path.write_text(json.dumps(rec, indent=2) + "\n")
    # upload record + install record into chroot after final content is known
    if not args.skip_nora:
        ok, code, msg = nora_put(f"{nkey}/{key}.json", rec_path.read_bytes())
        rec["publish"]["files"].append({"key": f"{nkey}/{key}.json", "http": code, "ok": ok,
                                        "note": msg, "url": f"{NORA_URL}/raw/{nkey}/{key}.json"})
        if not ok:
            rec["publish"]["ok"] = False
            rec["publish"].setdefault("errors", []).append(msg)
    if not args.skip_chroot and rec["chroot"].get("ok"):
        rc, out, err = run(["/usr/bin/sudo", "-n", "install", "-m", "644", str(rec_path),
                            str(CHROOT_ROOT / CHROOT_REL / name / version / f"{key}.json")], timeout=60)
        if rc != 0:
            rec["chroot"] = {"ok": False, "error": f"record install rc={rc}: {err.strip()[:200]}"}
    rec_path.write_text(json.dumps(rec, indent=2) + "\n")

    # verify what nora serves (crate + wasm)
    if not args.skip_nora and rec["publish"].get("ok"):
        verify = []
        ok, msg = nora_verify(f"{nkey}/{key}.crate", crate_sha, crate_bytes)
        verify.append({"file": f"{key}.crate", "ok": ok, "error": msg})
        if rec["wasm"]["status"] == "ok":
            ok, msg = nora_verify(f"{nkey}/{key}.wasm", rec["wasm"]["sha256"], rec["wasm"]["bytes"])
            verify.append({"file": f"{key}.wasm", "ok": ok, "error": msg})
        rec["publish"]["verify"] = verify
        if not all(v["ok"] for v in verify):
            rec["publish"]["ok"] = False
            rec["publish"].setdefault("errors", []).extend(v["error"] for v in verify if not v["ok"])
        rec_path.write_text(json.dumps(rec, indent=2) + "\n")

    say(f"done   {key}  wasm={rec['wasm']['status']}  vendormod={rec['vendormod']['ok']}  "
        f"nora={rec['publish'].get('ok')}  chroot={rec['chroot'].get('ok')}")
    return rec


def write_index(results, args):
    results = sorted(results, key=lambda r: r["key"])
    index = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "vendor_dir": str(VENDOR_DIR),
        "nora_base": NORA_URL,
        "chroot_root": str(CHROOT_ROOT),
        "chroot_rel": CHROOT_REL,
        "count": len(results),
        "wasm_ok": sum(1 for r in results if r.get("wasm", {}).get("status") == "ok"),
        "wasm_skip": sum(1 for r in results if r.get("wasm", {}).get("status") == "skip"),
        "vendormod_ok": sum(1 for r in results if r.get("vendormod", {}).get("ok")),
        "nora_ok": sum(1 for r in results if r.get("publish", {}).get("ok")),
        "chroot_ok": sum(1 for r in results if r.get("chroot", {}).get("ok")),
        "packages": results,
    }
    path = WORK_DIR / "index.json"
    path.write_text(json.dumps(index, indent=2) + "\n")
    if not args.skip_nora:
        ok, code, msg = nora_put("vendor/index.json", path.read_bytes())
        say(f"index  nora vendor/index.json ok={ok} http={code} {msg}")
    if not args.skip_chroot and all(r.get("chroot", {}).get("ok") for r in results):
        rc, out, err = run(["/usr/bin/sudo", "-n", "install", "-D", "-m", "644", str(path),
                            str(CHROOT_ROOT / CHROOT_REL / "index.json")], timeout=60)
        say(f"index  chroot {CHROOT_ROOT / CHROOT_REL / 'index.json'} rc={rc}")
    say(f"index  {path}: {index['count']} packages, wasm ok {index['wasm_ok']}, "
        f"skip {index['wasm_skip']}, vendormod ok {index['vendormod_ok']}, "
        f"nora ok {index['nora_ok']}, chroot ok {index['chroot_ok']}")


def main():
    global WORK_DIR, VENDOR_DIR, VENDORMOD_CACHE, SHMEM_SOCKET
    ap = argparse.ArgumentParser()
    ap.add_argument("--vendor-dir", default=str(VENDOR_DIR))
    ap.add_argument("--work-dir", default=str(WORK_DIR))
    ap.add_argument("--only", default="", help="comma-separated crate dir or name-version keys")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--skip-wasm", action="store_true")
    ap.add_argument("--skip-nora", action="store_true")
    ap.add_argument("--skip-chroot", action="store_true")
    ap.add_argument("--no-index", action="store_true")
    args = ap.parse_args()

    VENDOR_DIR = pathlib.Path(args.vendor_dir)
    WORK_DIR = pathlib.Path(args.work_dir)
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    TARGET_DIR.mkdir(parents=True, exist_ok=True)
    VENDORMOD_CACHE.mkdir(parents=True, exist_ok=True)

    wasm_ld = "" if args.skip_wasm else find_wasm_ld()
    if not args.skip_wasm and not wasm_ld:
        say("error: wasm-ld not found (set WASM_LD or install nixpkgs#lld)")
        return 1
    if not args.skip_wasm and not VENDORMOD.is_file():
        say(f"error: vendormod binary missing: {VENDORMOD}")
        return 1

    crates = load_crates(VENDOR_DIR)
    if args.only:
        want = set(x.strip() for x in args.only.split(",") if x.strip())
        crates = [c for c in crates if c[0] in want or f"{c[0]}-{c[1]}" in want or c[2].name in want]
    if args.limit:
        crates = crates[: args.limit]
    say(f"vendor packages: {len(crates)} crates from {VENDOR_DIR}; work {WORK_DIR}; "
        f"wasm-ld {wasm_ld}")

    results = []
    failed = []
    for item in crates:
        try:
            rec = process_one(item, args, wasm_ld)
        except Exception as exc:
            say(f"ERROR  {item[0]}-{item[1]}: {exc}")
            failed.append(f"{item[0]}-{item[1]}: {exc}")
            continue
        results.append(rec)
        ok = (rec.get("vendormod", {}).get("ok") and rec.get("publish", {}).get("ok")
              and rec.get("chroot", {}).get("ok"))
        if not ok:
            failed.append(rec["key"])

    if not args.no_index:
        # include records from prior runs for the aggregate index
        all_recs = []
        for p in sorted((WORK_DIR / "records").glob("*.json")):
            try:
                all_recs.append(json.loads(p.read_text()))
            except Exception:
                pass
        if all_recs:
            write_index(all_recs, args)

    say(f"summary: processed {len(results)}, failures {len(failed)}")
    for f in failed:
        say(f"  FAIL {f}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
