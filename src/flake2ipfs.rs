//! `zos flake2ipfs` — build a flake with Nix and publish the result to IPFS.
//!
//! For any directory with a `flake.nix`:
//!   1. build every package output with `nix build`,
//!   2. tar each Nix store output deterministically (sorted, mtime 0, gzip -n),
//!   3. add each tar and the flake source tree to the chroot IPFS node
//!      (raw CIDv1 blocks, pinned),
//!   4. copy the blocks into the public ipfs-public Worker assets, deploy the
//!      Worker, and verify each public URL by sha256,
//!   5. write a manifest that records the git remote + rev, the locked Nix
//!      inputs, the store paths, NAR hashes and `nix build` commands.
//!
//! The IPFS content is the Nix build output itself, so a rebuild from the
//! recorded git rev and lock file reproduces the same hashes.

use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MAX_BLOCK: usize = 16 * 1024 * 1024;
const CHUNK_SIZE: usize = 15 * 1024 * 1024;
const DEFAULT_IPFS: &str = "http://127.0.0.1:8094";
const DEFAULT_PUBLIC_ROOT: &str = "/mnt/data3/kant/ipfs-public";
const DEFAULT_PUBLIC_BASE: &str = "https://ipfs-public.jmikedupont2.workers.dev";
const DEFAULT_REGISTRY: &str = "/mnt/data1/kant/pastebin/.sops/registry.sops.yaml";

fn usage() -> String {
    "\
zos flake2ipfs — build a flake and publish its Nix outputs and source to IPFS

  zos flake2ipfs [DIR] [--attr NAME]... [--out FILE]
                 [--ipfs-url URL] [--public-base URL] [--public-root DIR]
                 [--no-local] [--no-public] [--no-deploy] [--dry-run] [--json]

  DIR              directory with flake.nix (default: current directory)
  --attr NAME      build this package attribute (repeatable); default: every
                   packages.<system>.<name> output, else the default output
  --out FILE       manifest path (default: <DIR>/flake2ipfs.json)
  --ipfs-url URL   chroot IPFS node (default: $ZOS_CHROOT_IPFS_URL or
                   http://127.0.0.1:8094)
  --public-base U  public ipfs-public Worker base
  --public-root D  ipfs-public staging directory (/mnt/data3/kant/ipfs-public)
  --dry-run        build and print the manifest; publish and deploy nothing
  --no-local       skip the chroot IPFS node
  --no-public      skip the public ipfs-public Worker
  --no-deploy      write public assets but do not deploy the Worker

What it publishes:
  - one deterministic tar.gz per package store path (raw CIDv1, pinned)
  - one deterministic tar.gz of the flake source store tree
  - flake2ipfs.json: git remote + rev + commit URL, locked inputs from
    `nix flake metadata`, store path, NAR hash and `nix build` command for
    each package, CIDs and public URLs"
        .to_string()
}

#[derive(Clone)]
struct Options {
    dir: PathBuf,
    flake_name: String,
    attrs: Vec<String>,
    out: Option<PathBuf>,
    ipfs_url: String,
    public_base: String,
    public_root: PathBuf,
    dry_run: bool,
    no_local: bool,
    no_public: bool,
    no_deploy: bool,
    as_json: bool,
}

fn parse(rest: &[String], as_json: bool) -> Result<Option<Options>, String> {
    let mut dir: Option<PathBuf> = None;
    let mut attrs = Vec::new();
    let mut out: Option<PathBuf> = None;
    let mut ipfs_url = std::env::var("ZOS_CHROOT_IPFS_URL")
        .or_else(|_| std::env::var("ZOS_IPFS_API"))
        .unwrap_or_else(|_| DEFAULT_IPFS.to_string());
    let mut public_base = std::env::var("ZOS_CF_IPFS_URL")
        .unwrap_or_else(|_| DEFAULT_PUBLIC_BASE.to_string());
    let mut public_root = std::env::var("ZOS_CF_IPFS_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_PUBLIC_ROOT));
    let mut dry_run = false;
    let mut no_local = false;
    let mut no_public = false;
    let mut no_deploy = false;
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        match arg {
            "-h" | "--help" => return Ok(None),
            "--json" => {}
            "--dry-run" => dry_run = true,
            "--no-local" => no_local = true,
            "--no-public" => no_public = true,
            "--no-deploy" => no_deploy = true,
            "--attr" | "--attrs" => {
                i += 1;
                let value = rest
                    .get(i)
                    .ok_or("zos flake2ipfs: --attr needs a package name")?;
                attrs.push(value.clone());
            }
            "--out" | "--manifest" => {
                i += 1;
                let value = rest
                    .get(i)
                    .ok_or("zos flake2ipfs: --out needs a file path")?;
                out = Some(PathBuf::from(value));
            }
            "--ipfs-url" | "--url" => {
                i += 1;
                ipfs_url = rest
                    .get(i)
                    .ok_or("zos flake2ipfs: --ipfs-url needs a URL")?
                    .clone();
            }
            "--public-base" => {
                i += 1;
                public_base = rest
                    .get(i)
                    .ok_or("zos flake2ipfs: --public-base needs a URL")?
                    .clone();
            }
            "--public-root" => {
                i += 1;
                public_root = PathBuf::from(
                    rest.get(i)
                        .ok_or("zos flake2ipfs: --public-root needs a directory")?,
                );
            }
            other if other.starts_with('-') => {
                return Err(format!("zos flake2ipfs: unknown flag {other}\n\n{}", usage()));
            }
            other => {
                if dir.is_some() {
                    return Err(format!(
                        "zos flake2ipfs: unexpected argument {other}\n\n{}",
                        usage()
                    ));
                }
                dir = Some(PathBuf::from(other));
            }
        }
        i += 1;
    }
    let dir = match dir {
        Some(path) => path,
        None => std::env::current_dir().map_err(|e| format!("cwd: {e}"))?,
    };
    let dir = std::fs::canonicalize(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !dir.join("flake.nix").is_file() {
        return Err(format!("{}: no flake.nix", dir.join("flake.nix").display()));
    }
    let flake_name = dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("flake")
        .to_string();
    Ok(Some(Options {
        dir,
        flake_name,
        attrs,
        out,
        ipfs_url: ipfs_url.trim_end_matches('/').to_string(),
        public_base: public_base.trim_end_matches('/').to_string(),
        public_root,
        dry_run,
        no_local,
        no_public,
        no_deploy,
        as_json,
    }))
}

fn run_program(cwd: &Path, program: &str, args: &[&str]) -> Result<(bool, String, String), String> {
    let out = Command::new(program)
        .current_dir(cwd)
        .args(args)
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    ))
}

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .current_dir(dir)
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn git_web_url(remote: &str) -> Option<String> {
    let remote = remote.trim().trim_end_matches('/');
    if let Some(rest) = remote.strip_prefix("git@") {
        if let Some((host, path)) = rest.split_once(':') {
            return Some(format!(
                "https://{}/{}",
                host,
                path.trim_end_matches(".git").trim_start_matches('/')
            ));
        }
    }
    if let Some(rest) = remote.strip_prefix("ssh://") {
        let rest = rest.split_once('@').map(|(_, after)| after).unwrap_or(rest);
        if let Some((host, path)) = rest.split_once('/') {
            return Some(format!(
                "https://{}/{}",
                host,
                path.trim_end_matches(".git").trim_start_matches('/')
            ));
        }
    }
    if remote.starts_with("http://") || remote.starts_with("https://") {
        return Some(remote.trim_end_matches(".git").to_string());
    }
    None
}

fn nar_hash(store_path: &Path) -> Result<String, String> {
    let (ok, stdout, stderr) = run_program(
        Path::new("/"),
        "nix",
        &[
            "hash",
            "path",
            "--base32",
            &store_path.to_string_lossy(),
        ],
    )?;
    if !ok {
        return Err(format!(
            "nix hash path {}: {}",
            store_path.display(),
            stderr.trim()
        ));
    }
    Ok(stdout.trim().to_string())
}

/// Deterministic tar.gz of one store path: sorted names, mtime 0, root-owned,
/// gzip -n (no timestamp or name).
fn tar_store_path(store_path: &Path, dest: &Path) -> Result<(), String> {
    let parent = store_path
        .parent()
        .ok_or_else(|| format!("{}: no parent directory", store_path.display()))?;
    let base = store_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("{}: bad store path name", store_path.display()))?;
    let mut tar = Command::new("tar")
        .arg("-C")
        .arg(parent)
        .args([
            "--sort=name",
            "--mtime=@0",
            "--owner=0",
            "--group=0",
            "--numeric-owner",
            "-cf",
            "-",
            base,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("tar: {e}"))?;
    let tar_stdout = tar
        .stdout
        .take()
        .ok_or_else(|| "tar: no stdout".to_string())?;
    let file = std::fs::File::create(dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    let gzip = Command::new("gzip")
        .args(["-n", "-c"])
        .stdin(Stdio::from(tar_stdout))
        .stdout(Stdio::from(file))
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("gzip: {e}"))?;
    let gz_out = gzip.wait_with_output().map_err(|e| format!("gzip: {e}"))?;
    let tar_out = tar.wait_with_output().map_err(|e| format!("tar: {e}"))?;
    if !tar_out.status.success() {
        return Err(format!(
            "tar {}: {}",
            store_path.display(),
            String::from_utf8_lossy(&tar_out.stderr).trim()
        ));
    }
    if !gz_out.status.success() {
        return Err(format!(
            "gzip {}: {}",
            dest.display(),
            String::from_utf8_lossy(&gz_out.stderr).trim()
        ));
    }
    Ok(())
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let tmp = path.with_file_name(format!(
        "{}.tmp-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp"),
        std::process::id()
    ));
    std::fs::write(&tmp, data).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(())
}

fn sops_extract(registry: &Path, age_key: &Path, expr: &str) -> Result<String, String> {
    if !registry.is_file() {
        return Err(format!("no sops registry at {}", registry.display()));
    }
    let out = Command::new("sops")
        .args(["-d", "--extract", expr])
        .arg(registry)
        .env("SOPS_AGE_KEY_FILE", age_key)
        .output()
        .map_err(|e| format!("sops: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "sops extract {expr} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let mut value = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if value.starts_with('"') {
        if let Ok(parsed) = serde_json::from_str::<String>(&value) {
            value = parsed;
        }
    }
    if value.is_empty() {
        return Err(format!("sops extract {expr} returned an empty value"));
    }
    Ok(value)
}

fn ipfs_token() -> Result<String, String> {
    if let Ok(token) = std::env::var("IPFS_WRITE_TOKEN") {
        if !token.trim().is_empty() {
            return Ok(token.trim().to_string());
        }
    }
    let registry = std::env::var("KANT_SOPS_REGISTRY")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_REGISTRY));
    let age_key = std::env::var("SOPS_AGE_KEY_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| crate::home_dir().join(".config/sops/age/keys.txt"));
    sops_extract(&registry, &age_key, "[\"IPFS_WRITE_TOKEN\"]")
}

fn curl_request(
    method: &str,
    url: &str,
    token: Option<&str>,
    data: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    let mut cmd = Command::new("curl");
    cmd.args([
        "-sS",
        "--max-time",
        "300",
        "-w",
        "\n%{http_code}",
        "-X",
        method,
        "-H",
        "Content-Type: application/octet-stream",
    ]);
    if let Some(token) = token {
        cmd.args(["-H", &format!("x-ipfs-token: {token}")]);
    }
    cmd.args(["--data-binary", "@-"]).arg(url);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("curl: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(data);
    }
    let out = child.wait_with_output().map_err(|e| format!("curl: {e}"))?;
    if !out.status.success() {
        let mut err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if let Some(token) = token {
            err = err.replace(token, "<redacted>");
        }
        return Err(format!("{method} {url}: {err}"));
    }
    let mut body = out.stdout;
    let pos = body
        .iter()
        .rposition(|b| *b == b'\n')
        .ok_or_else(|| format!("{method} {url}: no HTTP status"))?;
    let status: u16 = String::from_utf8_lossy(&body[pos + 1..])
        .trim()
        .parse()
        .unwrap_or(0);
    body.truncate(pos);
    Ok((status, body))
}

fn local_put(api: &str, token: &str, data: &[u8]) -> Result<(String, String), String> {
    let cid = crate::archive_raw_cid(data)?;
    let (status, body) = curl_request("PUT", &format!("{api}/api/ipfs/block/{cid}"), Some(token), data)?;
    if !(200..300).contains(&status) {
        return Err(format!(
            "local ipfs block {cid}: HTTP {status}: {}",
            String::from_utf8_lossy(&body).trim()
        ));
    }
    let (status, body) = curl_request("POST", &format!("{api}/api/ipfs/pin/{cid}"), Some(token), b"")?;
    if !(200..300).contains(&status) {
        return Err(format!(
            "local ipfs pin {cid}: HTTP {status}: {}",
            String::from_utf8_lossy(&body).trim()
        ));
    }
    let sha = crate::sha256_hex(data);
    let url = format!("{api}/ipfs/{cid}");
    for attempt in 0..5 {
        match crate::curl_get_bytes(&url) {
            Ok((200, bytes)) if crate::sha256_hex(&bytes) == sha => {
                return Ok((cid.clone(), url));
            }
            Ok((code, _)) => {
                if attempt == 4 {
                    return Err(format!("local ipfs readback {cid}: HTTP {code}"));
                }
            }
            Err(e) => {
                if attempt == 4 {
                    return Err(format!("local ipfs readback {cid}: {e}"));
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    Ok((cid, url))
}

fn public_put(
    root: &Path,
    cid: &str,
    data: &[u8],
    label: &str,
    source: &str,
    mime: &str,
) -> Result<(), String> {
    let sha = crate::sha256_hex(data);
    let cf_root = root.join("cf");
    let assets = cf_root.join("assets");
    for dest in [root.join("files").join(cid), assets.join("files").join(cid)] {
        atomic_write(&dest, data)?;
    }
    let man_path = assets.join("manifest.json");
    let mut man: BTreeMap<String, Value> = match std::fs::read(&man_path) {
        Ok(bytes) => serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|v| v.as_object().cloned())
            .map(|obj| obj.into_iter().collect())
            .unwrap_or_default(),
        Err(_) => BTreeMap::new(),
    };
    man.insert(
        cid.to_string(),
        json!({"bytes": data.len(), "sha256": sha, "type": mime}),
    );
    atomic_write(
        &man_path,
        &serde_json::to_vec(&man).map_err(|e| e.to_string())?,
    )?;
    let tsv_path = root.join("public.tsv");
    let existing = std::fs::read_to_string(&tsv_path).unwrap_or_default();
    let present = existing
        .lines()
        .any(|line| line.starts_with(&format!("{cid}\t")));
    if !present {
        let mut next = existing;
        if !next.is_empty() && !next.ends_with('\n') {
            next.push('\n');
        }
        let stamp = crate::utc_stamp();
        next.push_str(&format!(
            "{cid}\t{}\t{sha}\t{label}\t{source}\t0\t{mime}\t{stamp}\t\n",
            data.len()
        ));
        atomic_write(&tsv_path, next.as_bytes())?;
    }
    Ok(())
}

fn verify_public(base: &str, cid: &str, want_sha: &str) -> Result<String, String> {
    let url = format!("{base}/ipfs/{cid}");
    let mut last = String::new();
    // A new Worker version can answer 403/404 for up to a minute.
    for attempt in 0..24 {
        match crate::curl_get_bytes(&url) {
            Ok((200, body)) => {
                let got = crate::sha256_hex(&body);
                if got == want_sha {
                    return Ok(url);
                }
                last = format!("sha mismatch {got}");
            }
            Ok((code, _)) => last = format!("HTTP {code}"),
            Err(e) => last = e,
        }
        if attempt < 23 {
            std::thread::sleep(std::time::Duration::from_secs(5));
        }
    }
    Err(format!("public verify failed for {url}: {last}"))
}

struct BuiltOut {
    path: PathBuf,
    attrs: Vec<String>,
}

struct PublishState {
    opts: Options,
    token: Option<String>,
    manifest_cids: Vec<(String, String, String)>, // cid, sha256, label
}

impl PublishState {
    fn publish_file(
        &mut self,
        path: &Path,
        label: &str,
        mime: &str,
    ) -> Result<Value, String> {
        let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let sha = crate::sha256_hex(&data);
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("artifact")
            .to_string();
        let mut entry = Map::new();
        entry.insert("file".into(), json!(file_name));
        entry.insert("bytes".into(), json!(data.len()));
        entry.insert("sha256".into(), json!(sha));
        let opts = self.opts.clone();
        if data.len() <= MAX_BLOCK {
            let cid = if opts.dry_run || opts.no_local {
                crate::archive_raw_cid(&data)?
            } else {
                let token = self.token.as_deref().unwrap_or("");
                local_put(&opts.ipfs_url, token, &data)?.0
            };
            if !opts.dry_run && !opts.no_public {
                public_put(&self.opts.public_root, &cid, &data, label, &opts.flake_name, mime)?;
            }
            let url = format!("{}/ipfs/{}", opts.public_base, cid);
            entry.insert("cid".into(), json!(cid));
            entry.insert("url".into(), json!(url));
            if !opts.dry_run {
                self.manifest_cids
                    .push((cid.clone(), sha.clone(), label.to_string()));
            }
        } else {
            let mut chunks = Vec::new();
            let mut offset = 0usize;
            let mut index = 0usize;
            while offset < data.len() {
                let end = (offset + CHUNK_SIZE).min(data.len());
                let part = &data[offset..end];
                let cid = if opts.dry_run || opts.no_local {
                    crate::archive_raw_cid(part)?
                } else {
                    let token = self.token.as_deref().unwrap_or("");
                    local_put(&opts.ipfs_url, token, part)?.0
                };
                if !opts.dry_run && !opts.no_public {
                    public_put(
                        &self.opts.public_root,
                        &cid,
                        part,
                        &format!("{label}.part{index}"),
                        &opts.flake_name,
                        mime,
                    )?;
                }
                chunks.push(json!({
                    "index": index,
                    "bytes": part.len(),
                    "sha256": crate::sha256_hex(part),
                    "cid": cid,
                    "url": format!("{}/ipfs/{}", opts.public_base, cid),
                }));
                if !opts.dry_run {
                    self.manifest_cids.push((
                        cid.clone(),
                        crate::sha256_hex(part),
                        format!("{label}.part{index}"),
                    ));
                }
                offset = end;
                index += 1;
            }
            entry.insert("chunk_size".into(), json!(CHUNK_SIZE));
            entry.insert("chunks".into(), json!(chunks));
            entry.insert(
                "note".into(),
                json!("file exceeds 16 MiB; fetch the chunks in order and join them"),
            );
        }
        Ok(Value::Object(entry))
    }
}

fn store_name(store_path: &Path) -> String {
    let base = store_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("output");
    let stripped = if base.len() > 33 && base.as_bytes().get(32) == Some(&b'-') {
        &base[33..]
    } else {
        base
    };
    if let Some((head, tail)) = stripped.rsplit_once('-') {
        if tail.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
            return head.to_string();
        }
    }
    stripped.to_string()
}

pub fn cmd(rest: &[String], as_json: bool) -> Result<(), String> {
    let Some(opts) = parse(rest, as_json)? else {
        println!("{}", usage());
        return Ok(());
    };
    let dir = opts.dir.clone();
    let flake_name = opts.flake_name.clone();

    // 1. Flake metadata (source tree, git rev, locked inputs).
    let (ok, meta_out, meta_err) = run_program(&dir, "nix", &["flake", "metadata", "--json", "."])?;
    if !ok {
        return Err(format!("nix flake metadata failed: {}", meta_err.trim()));
    }
    let meta: Value = serde_json::from_str(&meta_out)
        .map_err(|e| format!("nix flake metadata is not JSON: {e}"))?;
    let description = meta
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let mut source_store = meta
        .get("path")
        .and_then(Value::as_str)
        .map(PathBuf::from);
    if !source_store.as_ref().map(|p| p.is_dir()).unwrap_or(false) {
        // `nix flake metadata` may name a lazy source path; `nix flake
        // archive` copies the flake tree and its inputs into the store.
        let (ok, arch_out, arch_err) =
            run_program(&dir, "nix", &["flake", "archive", "--json", "."])?;
        if !ok {
            return Err(format!("nix flake archive failed: {}", arch_err.trim()));
        }
        let arch: Value = serde_json::from_str(&arch_out)
            .map_err(|e| format!("nix flake archive is not JSON: {e}"))?;
        source_store = arch
            .get("path")
            .and_then(Value::as_str)
            .map(PathBuf::from)
            .filter(|p| p.is_dir());
    }
    let source_store = match source_store {
        Some(path) if path.is_dir() => Some(path),
        _ => None,
    };
    if source_store.is_none() {
        return Err("could not materialise the flake source tree in the Nix store".to_string());
    }

    // 2. Git link: remote, rev, dirty state, commit URL, flake ref.
    let remote = git(&dir, &["remote", "get-url", "origin"]);
    let head_rev = git(&dir, &["rev-parse", "HEAD"]);
    let head_ref = git(&dir, &["symbolic-ref", "--short", "HEAD"]);
    let dirty = git(&dir, &["status", "--porcelain"])
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let locked_rev = meta
        .get("locked")
        .and_then(|l| l.get("rev"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let rev = head_rev.clone().or(locked_rev);
    let web_url = remote.as_deref().and_then(git_web_url);
    let commit_url = match (&web_url, &rev) {
        (Some(web), Some(rev)) => Some(format!("{web}/commit/{rev}")),
        _ => None,
    };
    let flake_ref = match (&web_url, &rev) {
        (Some(web), Some(rev)) => format!("git+{web}.git?rev={rev}"),
        _ => format!("path:{}", dir.display()),
    };
    if dirty {
        eprintln!(
            "warning: {} has uncommitted changes; nix builds the committed tree only",
            dir.display()
        );
    }

    // 3. Package attributes to build.
    let mut attrs = opts.attrs.clone();
    let mut root_default = false;
    if attrs.is_empty() {
        let (ok, sys_out, _) = run_program(
            &dir,
            "nix",
            &[
                "eval",
                "--impure",
                "--raw",
                "--expr",
                "builtins.currentSystem",
            ],
        )?;
        let system = if ok && !sys_out.trim().is_empty() {
            sys_out.trim().to_string()
        } else {
            "x86_64-linux".to_string()
        };
        let attr_ref = format!(".#packages.{system}");
        let (ok, names_out, _) = run_program(
            &dir,
            "nix",
            &[
                "eval",
                "--json",
                &attr_ref,
                "--apply",
                "builtins.attrNames",
            ],
        )?;
        if ok {
            if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&names_out) {
                for item in items {
                    if let Some(name) = item.as_str() {
                        attrs.push(name.to_string());
                    }
                }
            }
        }
        if attrs.is_empty() {
            attrs.push("default".to_string());
            root_default = true;
        }
    }

    // 4. Build every package output.
    let mut built: Vec<BuiltOut> = Vec::new();
    for attr in &attrs {
        let target = if root_default {
            ".".to_string()
        } else {
            format!(".#{attr}")
        };
        let (ok, stdout, stderr) = run_program(
            &dir,
            "nix",
            &["build", &target, "--no-link", "--print-out-paths"],
        )?;
        if !ok {
            return Err(format!(
                "nix build {target} failed in {}: {}",
                dir.display(),
                stderr.trim()
            ));
        }
        let mut paths: Vec<&str> = stdout
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("/nix/store/"))
            .collect();
        paths.dedup();
        if paths.is_empty() {
            return Err(format!("nix build {target} printed no store path"));
        }
        for out in paths {
            let path = PathBuf::from(out);
            if let Some(existing) = built.iter_mut().find(|b| b.path == path) {
                if !existing.attrs.contains(attr) {
                    existing.attrs.push(attr.clone());
                }
            } else {
                built.push(BuiltOut {
                    path,
                    attrs: vec![attr.clone()],
                });
            }
        }
    }
    if built.is_empty() {
        return Err("no package outputs were built".to_string());
    }

    // 5. Deterministic tarballs + NAR hashes, then publish.
    let work = std::env::temp_dir().join(format!("flake2ipfs-{}", std::process::id()));
    std::fs::create_dir_all(&work).map_err(|e| format!("{}: {e}", work.display()))?;
    let token = if opts.dry_run {
        None
    } else {
        Some(ipfs_token()?)
    };

    let mut state = PublishState {
        opts: opts.clone(),
        token,
        manifest_cids: Vec::new(),
    };

    let mut package_entries = Vec::new();
    for out in &built {
        let nar = nar_hash(&out.path)?;
        let attr = out
            .attrs
            .iter()
            .find(|a| a.as_str() != "default")
            .cloned()
            .unwrap_or_else(|| out.attrs[0].clone());
        let name = store_name(&out.path);
        let tar_path = work.join(format!("{name}-{nar}.tar.gz"));
        tar_store_path(&out.path, &tar_path)?;
        let published = state.publish_file(&tar_path, &name, "application/gzip")?;
        let rebuild_attr = if root_default || attr == "default" {
            flake_ref.clone()
        } else {
            format!("{flake_ref}#{attr}")
        };
        let mut entry = Map::new();
        entry.insert("attr".into(), json!(attr));
        entry.insert("attrs".into(), json!(out.attrs));
        entry.insert("name".into(), json!(name));
        entry.insert("store_path".into(), json!(out.path.display().to_string()));
        entry.insert("nar_hash".into(), json!(nar));
        entry.insert(
            "nix_build".into(),
            json!(format!("nix build '{}'", rebuild_attr)),
        );
        if let Value::Object(pub_entry) = published {
            for (k, v) in pub_entry {
                entry.insert(k, v);
            }
        }
        package_entries.push(Value::Object(entry));
    }

    // Source tree the flake evaluated (the committed git tree in the Nix store).
    let mut source_entry = Value::Null;
    if let Some(source_path) = &source_store {
        if source_path.is_dir() {
            let nar = nar_hash(source_path)?;
            let tar_path = work.join(format!("{flake_name}-source-{nar}.tar.gz"));
            tar_store_path(source_path, &tar_path)?;
            let published = state.publish_file(&tar_path, &format!("{flake_name}-source"), "application/gzip")?;
            let mut entry = Map::new();
            entry.insert("name".into(), json!("source"));
            entry.insert("store_path".into(), json!(source_path.display().to_string()));
            entry.insert("nar_hash".into(), json!(nar));
            entry.insert(
                "git_archive".into(),
                json!(match (&web_url, &rev) {
                    (Some(web), Some(rev)) => Some(format!("{web}/archive/{rev}.tar.gz")),
                    _ => None,
                }),
            );
            if let Value::Object(pub_entry) = published {
                for (k, v) in pub_entry {
                    entry.insert(k, v);
                }
            }
            source_entry = Value::Object(entry);
        }
    }

    // 6. Manifest linking the build to git via Nix.
    let flake_lock_sha = std::fs::read(dir.join("flake.lock"))
        .ok()
        .map(|bytes| crate::sha256_hex(&bytes));
    let git_doc = json!({
        "remote": remote,
        "web": web_url,
        "rev": rev,
        "ref": head_ref,
        "dirty": dirty,
        "commit_url": commit_url,
        "flake_ref": flake_ref,
    });
    let mut doc = Map::new();
    doc.insert("name".into(), json!(flake_name));
    doc.insert("description".into(), json!(description));
    doc.insert("published".into(), json!(crate::utc_stamp()));
    doc.insert("public_base".into(), json!(opts.public_base));
    doc.insert("ipfs_node".into(), json!(opts.ipfs_url));
    doc.insert("git".into(), git_doc);
    doc.insert(
        "flake".into(),
        json!({
            "dir": dir.display().to_string(),
            "source_store_path": source_store.as_ref().map(|p| p.display().to_string()),
            "locked": meta.get("locked").cloned().unwrap_or(Value::Null),
            "locks": meta.get("locks").cloned().unwrap_or(Value::Null),
            "original_url": meta.get("originalUrl").cloned().unwrap_or(Value::Null),
            "flake_lock_sha256": flake_lock_sha,
        }),
    );
    doc.insert("source".into(), source_entry);
    doc.insert("packages".into(), Value::Array(package_entries));

    let manifest_path = opts
        .out
        .clone()
        .unwrap_or_else(|| dir.join("flake2ipfs.json"));
    let manifest_bytes =
        (serde_json::to_string_pretty(&Value::Object(doc.clone())).map_err(|e| e.to_string())?
            + "\n")
            .into_bytes();
    atomic_write(&manifest_path, &manifest_bytes)?;

    // Publish the manifest itself.
    let manifest_value = state.publish_file(&manifest_path, "flake2ipfs-manifest", "application/json")?;
    let manifest_cid = manifest_value
        .get("cid")
        .and_then(Value::as_str)
        .map(str::to_string);
    let manifest_url = manifest_value
        .get("url")
        .and_then(Value::as_str)
        .map(str::to_string);

    // 7. Deploy the public Worker once, then verify every public URL.
    if !opts.dry_run && !opts.no_public && !opts.no_deploy && !state.manifest_cids.is_empty() {
        let log = crate::archive_cf_deploy(&opts.public_root.join("cf"))?;
        if !opts.as_json {
            println!("deployed ipfs-public Worker");
            for line in log.lines() {
                println!("  {line}");
            }
        }
    }
    let mut verified = Vec::new();
    if !opts.dry_run && !opts.no_public {
        for (cid, sha, label) in &state.manifest_cids {
            let url = verify_public(&opts.public_base, cid, sha)?;
            verified.push(json!({"cid": cid, "label": label, "url": url}));
        }
    }

    if opts.as_json {
        let mut printed = Value::Object(doc);
        if let Value::Object(map) = &mut printed {
            map.insert(
                "manifest_cid".into(),
                json!(manifest_cid.clone().unwrap_or_default()),
            );
            map.insert(
                "manifest_url".into(),
                json!(manifest_url.clone().unwrap_or_default()),
            );
            map.insert("verified".into(), json!(verified));
        }
        println!("{}", serde_json::to_string_pretty(&printed).unwrap());
    } else {
        for entry in printed_packages(&manifest_path) {
            let name = entry["attr"].as_str().unwrap_or("?");
            let cid = entry["cid"]
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| format!("{} chunks", entry["chunks"].as_array().map(|a| a.len()).unwrap_or(0)));
            let bytes = entry["bytes"].as_u64().unwrap_or(0);
            println!("ipfs {cid} -> {name} ({bytes} B)");
            if let Some(build) = entry["nix_build"].as_str() {
                println!("  rebuild: {build}");
            }
        }
        println!(
            "manifest {} -> {}",
            manifest_cid.as_deref().unwrap_or("(dry run)"),
            manifest_url.as_deref().unwrap_or("(dry run)")
        );
        if let Some(url) = &commit_url {
            println!("git {url}");
        }
        if opts.dry_run {
            println!("dry run: nothing was published; manifest at {}", manifest_path.display());
        } else {
            println!("manifest written to {}", manifest_path.display());
        }
    }

    let _ = std::fs::remove_dir_all(&work);
    Ok(())
}

fn printed_packages(manifest_path: &Path) -> Vec<Value> {
    std::fs::read(manifest_path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| v.get("packages").and_then(Value::as_array).cloned())
        .unwrap_or_default()
}
