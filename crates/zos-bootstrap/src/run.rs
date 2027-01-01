//! `zos bootstrap zos` — the sequence, on top of a [`Host`].
//!
//! This is the body of the CLI's `cmd_bootstrap_zos` with every filesystem,
//! HTTP and git call routed through the host instead of shelling out. The
//! order of operations, the checks, the manifest and the report shape are
//! unchanged: the CLI and a browser page are running the same function.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};

use crate::host::{Host, Opts, Report};
use crate::pure::{archive_raw_cid, bootstrap_zos_page, sha256_hex};

/// Run the bootstrap and report on it.
///
/// `progress` receives the human lines printed as the run goes; the CLI
/// passes a closure that prints them unless `--json` asked for silence, and a
/// browser passes one that appends them to a log. Nothing in here prints, and
/// nothing in here knows which of the two it is.
pub fn run(
    host: &mut dyn Host,
    opts: &Opts,
    progress: &mut dyn FnMut(&str),
) -> Result<Report, String> {
    let dir = bootstrap_zos_dir(host, opts.dir.as_deref())?;
    if !host.is_file(&dir.join("Cargo.toml")) {
        return Err(format!(
            "zos bootstrap zos: no Cargo.toml in {}",
            dir.display()
        ));
    }
    let binary = match &opts.binary {
        Some(path) => path.clone(),
        None => host.current_exe().map_err(|e| format!("current exe: {e}"))?,
    };
    if !host.is_file(&binary) {
        return Err(format!(
            "zos bootstrap zos: binary not found: {}",
            binary.display()
        ));
    }
    let version = opts
        .version
        .clone()
        .unwrap_or_else(|| publish_version(host, &dir));
    let commit = host
        .git(&dir, &["rev-parse", "HEAD"])
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let commit_date = host
        .git(&dir, &["show", "-s", "--format=%cI", "HEAD"])
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let dirty = host
        .git(&dir, &["status", "--porcelain"])
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let skip_publish = opts.skip_publish;
    let nora_base = opts.nora_base.clone();
    let nora_public = opts.nora_public.clone();
    let ipfs_url = opts.ipfs_url.clone();
    let pastebin_api = opts.pastebin_api.clone();

    let build = dir.join("build");
    host.mkdirs(&build)
        .map_err(|e| format!("{}: {e}", build.display()))?;
    let source_path = build.join(format!("zos-cli-{version}-src.tar.gz"));
    let source_bytes = host.source_tarball(&dir)?;
    host.write(&source_path, &source_bytes)
        .map_err(|e| format!("{}: {e}", source_path.display()))?;
    let bin_out = build.join(format!("zos-{version}-x86_64-linux"));
    // A previous run's binary is left behind read-only, and copy has to
    // truncate it, so the second run would fail with EACCES. Unlinking needs
    // only write permission on the directory, not on the file, so this works
    // whatever mode the last run or an operator left there. CI never sees it
    // because checkout cleans the workspace; a local re-run always does.
    let _ = host.remove_file(&bin_out);
    host.copy(&binary, &bin_out)
        .map_err(|e| format!("copy {}: {e}", binary.display()))?;

    // Takes the host as an argument rather than capturing it: the closure is
    // alive across the whole staging phase, and a captured `&mut dyn Host`
    // would be held exclusively while the loops below still need it.
    let mut stage_or_publish =
        |host: &mut dyn Host, path: &Path, role: &str, mime: &str| -> Result<Value, String> {
            if skip_publish {
                let data = host
                    .read(path)
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                let name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_string();
                let key = format!("zos-cli/{version}/{name}");
                Ok(json!({
                    "name": name,
                    "role": role,
                    "bytes": data.len(),
                    "sha256": sha256_hex(&data),
                    "type": mime,
                    "cid": archive_raw_cid(&data)?,
                    "nora": format!("{}/raw/{}", nora_public.trim_end_matches('/'), key),
                    "nora_local": format!("{}/raw/{}", nora_base.trim_end_matches('/'), key),
                }))
            } else {
                publish_file(
                    host,
                    path,
                    role,
                    mime,
                    &version,
                    &nora_base,
                    &nora_public,
                    &ipfs_url,
                    &pastebin_api,
                    progress,
                )
            }
        };

    let cf = dir.join("cloudflare");
    let static_dir = cf.join("static");
    let mut files: Vec<Value> = Vec::new();
    for (path, role, mime) in [
        (&source_path, "source", "application/gzip"),
        (&bin_out, "binary", "application/octet-stream"),
    ] {
        files.push(stage_or_publish(host, path, role, mime)?);
    }
    // The browser wasm runtime in cloudflare/static travels with the CLI: it
    // gets a nora key and a CID like every other artifact.
    for (name, role, mime) in [
        ("nora.wasm", "wasm", "application/wasm"),
        ("nora-wasm.js", "wasm-driver", "application/javascript"),
        ("demo.html", "wasm-demo", "text/html"),
    ] {
        let path = static_dir.join(name);
        if host.is_file(&path) {
            files.push(stage_or_publish(host, &path, role, mime)?);
        }
    }

    let artifacts = json!({
        "name": "zos-cli",
        "version": version,
        "repo": "https://github.com/meta-introspector/zos-cli",
        "commit": commit,
        "built_with": "nix build .#zos-cli",
        "published": commit_date,
        "files": files,
    });
    let manifest_path = build.join(format!("zos-cli-{version}-manifest.json"));
    host.write(
        &manifest_path,
        format!("{}\n", serde_json::to_string_pretty(&artifacts).unwrap()).as_bytes(),
    )
    .map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    let manifest_entry = stage_or_publish(host, &manifest_path, "manifest", "application/json")?;
    let mut all_entries = files.clone();
    all_entries.push(manifest_entry);

    let assets = cf.join("assets");
    if host.exists(&assets) {
        host.remove_dir_all(&assets)
            .map_err(|e| format!("{}: {e}", assets.display()))?;
    }
    host.mkdirs(&assets.join("files"))
        .map_err(|e| format!("{}: {e}", assets.display()))?;
    if host.is_dir(&static_dir) {
        if let Ok(entries) = host.list_files(&static_dir) {
            for p in entries {
                if host.is_file(&p) {
                    if let Some(name) = p.file_name() {
                        let _ = host.copy(&p, &assets.join(name));
                    }
                }
            }
        }
    }
    let mut cid_map = serde_json::Map::new();
    for e in &all_entries {
        let name = e.get("name").and_then(Value::as_str).unwrap_or("");
        let cid = e.get("cid").and_then(Value::as_str).unwrap_or("");
        let from_build = build.join(name);
        let source = if host.is_file(&from_build) {
            from_build
        } else {
            static_dir.join(name)
        };
        if let Err(err) = host.copy(&source, &assets.join("files").join(cid)) {
            return Err(format!("stage {name}: {err}"));
        }
        cid_map.insert(
            cid.to_string(),
            json!({
                "name": name,
                "role": e.get("role").cloned().unwrap_or(Value::Null),
                "bytes": e.get("bytes").cloned().unwrap_or(Value::Null),
                "sha256": e.get("sha256").cloned().unwrap_or(Value::Null),
                "type": e.get("type").cloned().unwrap_or(Value::Null),
            }),
        );
    }
    host.write(
        &assets.join("manifest.json"),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&Value::Object(cid_map)).unwrap()
        )
        .as_bytes(),
    )
    .map_err(|e| format!("manifest.json: {e}"))?;
    host.write(
        &assets.join("artifacts.json"),
        format!("{}\n", serde_json::to_string_pretty(&artifacts).unwrap()).as_bytes(),
    )
    .map_err(|e| format!("artifacts.json: {e}"))?;
    host.write(&assets.join("index.html"), bootstrap_zos_page(&artifacts).as_bytes())
        .map_err(|e| format!("index.html: {e}"))?;

    let mut errors: Vec<String> = Vec::new();
    let mut checked = 0usize;
    for e in &all_entries {
        let name = e.get("name").and_then(Value::as_str).unwrap_or("-");
        let cid = e.get("cid").and_then(Value::as_str).unwrap_or("");
        let want_sha = e.get("sha256").and_then(Value::as_str).unwrap_or("");
        let want_bytes = e.get("bytes").and_then(Value::as_u64).unwrap_or(0);
        match host.read(&assets.join("files").join(cid)) {
            Ok(bytes) if bytes.len() as u64 == want_bytes && sha256_hex(&bytes) == want_sha => {
                checked += 1;
            }
            Ok(bytes) => errors.push(format!(
                "staged {name}: bytes {}/{} sha256 {}/{}",
                bytes.len(),
                want_bytes,
                &sha256_hex(&bytes)[..12],
                &want_sha[..12.min(want_sha.len())]
            )),
            Err(err) => errors.push(format!("staged {name}: {err}")),
        }
        if !skip_publish {
            let nora_url = e.get("nora_local").and_then(Value::as_str).unwrap_or("");
            match host.request("GET", nora_url, None, None) {
                Ok((200, bytes)) if sha256_hex(&bytes) == want_sha => checked += 1,
                Ok((code, _)) => errors.push(format!("nora {nora_url}: HTTP {code}")),
                Err(err) => errors.push(err),
            }
        }
    }
    let mut cargo_info = Value::Null;
    match publish_crate(host, &dir, &version, &nora_base, skip_publish, progress) {
        Ok(info) => {
            if info.get("status").and_then(Value::as_str) == Some("not published") {
                errors.push(format!(
                    "nora cargo index has no zos-cli {version}: {}",
                    info.get("index").and_then(Value::as_str).unwrap_or("")
                ));
            } else {
                checked += 1;
            }
            cargo_info = info;
        }
        Err(err) => errors.push(err),
    }

    Ok(Report {
        version,
        commit,
        dirty,
        binary: binary.display().to_string(),
        manifest: manifest_path.display().to_string(),
        assets: assets.display().to_string(),
        deployed: false,
        published: !skip_publish,
        cargo: cargo_info,
        files: all_entries,
        checked,
        errors,
        ok: true, // recomputed by the caller once the deploy tail has run
        dir,
    })
}

/// `--dir`, then `$ZOS_CLI_DIR`, then the current directory if it is this
/// crate, then `~/projects/zos-cli`.
fn bootstrap_zos_dir(host: &mut dyn Host, explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        return Ok(PathBuf::from(path));
    }
    if let Some(path) = host.env("ZOS_CLI_DIR") {
        if !path.trim().is_empty() {
            return Ok(PathBuf::from(path));
        }
    }
    if let Ok(cwd) = host.cwd() {
        if let Ok(text) = host.read_to_string(&cwd.join("Cargo.toml")) {
            if text
                .lines()
                .any(|l| l.trim().replace(' ', "") == "name=\"zos-cli\"")
            {
                return Ok(cwd);
            }
        }
    }
    let home = host.env("HOME").unwrap_or_default();
    Ok(PathBuf::from(home).join("projects/zos-cli"))
}

/// The `version` line of the crate's `Cargo.toml`.
pub fn publish_version(host: &mut dyn Host, dir: &Path) -> String {
    let text = host
        .read_to_string(&dir.join("Cargo.toml"))
        .unwrap_or_default();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("version") {
            if let Some((_, value)) = line.split_once('=') {
                return value.trim().trim_matches('"').to_string();
            }
        }
    }
    "0.1.0".to_string()
}

/// The path nora's sparse index keeps for a crate name.
pub fn nora_index_path(name: &str) -> String {
    let lower = name.to_lowercase();
    let chars: Vec<char> = lower.chars().collect();
    match chars.len() {
        0 => lower,
        1 => format!("1/{lower}"),
        2 => format!("2/{lower}"),
        3 => format!("3/{}/{lower}", chars[0]),
        _ => format!(
            "{}/{}/{lower}",
            chars[0..2].iter().collect::<String>(),
            chars[2..4].iter().collect::<String>()
        ),
    }
}

/// The `cksum` nora's sparse index holds for one crate version, if any.
fn crate_cksum(host: &mut dyn Host, nora_base: &str, name: &str, version: &str) -> Option<String> {
    let url = format!(
        "{}/cargo/index/{}",
        nora_base.trim_end_matches('/'),
        nora_index_path(name)
    );
    let (code, body) = host.request("GET", &url, None, None).ok()?;
    if code != 200 {
        return None;
    }
    for line in String::from_utf8_lossy(&body).lines() {
        if let Ok(value) = serde_json::from_str::<Value>(line) {
            if value.get("vers").and_then(Value::as_str) == Some(version) {
                return Some(
                    value
                        .get("cksum")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                );
            }
        }
    }
    None
}

/// Publish the crate to nora's cargo registry when that version is not in the
/// sparse index yet, then check that the index `cksum` matches the downloaded
/// `.crate`.
fn publish_crate(
    host: &mut dyn Host,
    dir: &Path,
    version: &str,
    nora_base: &str,
    skip_publish: bool,
    progress: &mut dyn FnMut(&str),
) -> Result<Value, String> {
    let name = "zos-cli";
    let base = nora_base.trim_end_matches('/');
    let index_url = format!("{base}/cargo/index/{}", nora_index_path(name));
    let download_url = format!("{base}/cargo/api/v1/crates/{name}/{version}/download");
    let existing = crate_cksum(host, base, name, version);
    // A browser can PUT bytes but cannot run cargo, so it reports the index
    // state rather than publishing — the same answer `--skip-publish` gives.
    if skip_publish || existing.is_none() && !host.can_publish_crate() {
        return Ok(json!({
            "name": name,
            "version": version,
            "status": if existing.is_some() { "present" } else { "not published" },
            "cksum": existing,
            "index": index_url,
            "download": download_url,
        }));
    }
    let status = if existing.is_some() {
        "unchanged"
    } else {
        host.publish_crate(dir, base)?;
        "published"
    };
    let cksum = crate_cksum(host, base, name, version)
        .ok_or_else(|| format!("nora cargo index has no {name} {version} after publish"))?;
    let (code, bytes) = host.request("GET", &download_url, None, None)?;
    if code != 200 {
        return Err(format!("nora crate download {name} {version}: HTTP {code}"));
    }
    let got = sha256_hex(&bytes);
    if got != cksum {
        return Err(format!(
            "nora crate {name} {version}: download sha256 {got} != index cksum {cksum}"
        ));
    }
    progress(&format!(
        "{status}  cargo {name} {version}  cksum {cksum}  {download_url}"
    ));
    Ok(json!({
        "name": name,
        "version": version,
        "status": status,
        "cksum": cksum,
        "bytes": bytes.len(),
        "index": index_url,
        "download": download_url,
    }))
}

/// PUT one file to nora raw (replace when bytes differ), add it to IPFS (with
/// the pastebin raw-block fallback), and return the manifest entry.
fn publish_file(
    host: &mut dyn Host,
    path: &Path,
    role: &str,
    mime: &str,
    version: &str,
    nora_base: &str,
    nora_public: &str,
    ipfs_url: &str,
    pastebin_api: &str,
    progress: &mut dyn FnMut(&str),
) -> Result<Value, String> {
    let data = host
        .read(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let digest = sha256_hex(&data);
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("{}: no file name", path.display()))?;
    let key = format!("zos-cli/{version}/{name}");
    let url = format!("{}/raw/{}", nora_base.trim_end_matches('/'), key);
    let (status, _) = host.request("PUT", &url, Some(&data), None)?;
    let mut action = "created";
    if status == 409 {
        let (get_status, old) = host.request("GET", &url, None, None)?;
        if get_status == 200 && sha256_hex(&old) == digest {
            action = "unchanged";
        } else {
            let (del_status, _) = host.request("DELETE", &url, Some(b""), None)?;
            if !(200..300).contains(&del_status) {
                return Err(format!("nora {key}: DELETE returned HTTP {del_status}"));
            }
            let (put_status, _) = host.request("PUT", &url, Some(&data), None)?;
            if !(200..300).contains(&put_status) {
                return Err(format!("nora {key}: PUT returned HTTP {put_status}"));
            }
        }
    } else if !(200..300).contains(&status) {
        return Err(format!("nora {key}: PUT returned HTTP {status}"));
    }
    progress(&format!(
        "{action}  {key}  {} bytes  sha256 {digest}",
        data.len()
    ));
    let mut cid: Option<String> = None;
    let add_url = format!("{}/api/ipfs/add", ipfs_url.trim_end_matches('/'));
    if let Ok((st, body)) = host.request("POST", &add_url, Some(&data), None) {
        if (200..300).contains(&st) {
            if let Ok(value) = serde_json::from_slice::<Value>(&body) {
                cid = value
                    .get("cid")
                    .or_else(|| value.get("Cid"))
                    .or_else(|| value.get("Hash"))
                    .and_then(Value::as_str)
                    .map(String::from);
            }
        }
    }
    let cid = match cid {
        Some(cid) => cid,
        None => pastebin_block(host, pastebin_api, &data)?,
    };
    progress(&format!("published {name}: cid {cid}  nora {key}"));
    Ok(json!({
        "name": name,
        "role": role,
        "bytes": data.len(),
        "sha256": digest,
        "type": mime,
        "cid": cid,
        "nora": format!("{}/raw/{}", nora_public.trim_end_matches('/'), key),
        "nora_local": url,
    }))
}

/// Raw-block fallback when IPFS is down: store the block on the pastebin.
fn pastebin_block(host: &mut dyn Host, api: &str, data: &[u8]) -> Result<String, String> {
    if data.len() > 16 * 1024 * 1024 {
        return Err(format!(
            "file is {} bytes: too big for the pastebin raw-block fallback",
            data.len()
        ));
    }
    let cid = archive_raw_cid(data)?;
    let token = host.secret("IPFS_WRITE_TOKEN")?;
    let api = api.trim_end_matches('/');
    let header = format!("x-ipfs-token: {token}");
    let (status, body) = host.request(
        "PUT",
        &format!("{api}/api/ipfs/block/{cid}"),
        Some(data),
        Some(&header),
    )?;
    if !(200..300).contains(&status) {
        return Err(format!(
            "pastebin ipfs block {cid}: HTTP {status}: {}",
            String::from_utf8_lossy(&body).trim()
        ));
    }
    let (status, body) = host.request(
        "POST",
        &format!("{api}/api/ipfs/pin/{cid}"),
        Some(b""),
        Some(&header),
    )?;
    if !(200..300).contains(&status) {
        return Err(format!(
            "pastebin ipfs pin {cid}: HTTP {status}: {}",
            String::from_utf8_lossy(&body).trim()
        ));
    }
    Ok(cid)
}
