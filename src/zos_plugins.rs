//! `zos plugins` — automate the zos-plugins payload (149 vendor crates with
//! source + bin + wasm, 204 registry plugins), the IPFS packages and the ISO
//! layer rebuild.
//!
//!   zos plugins bins      build a native cdylib binary (<key>.so) for each
//!                         vendor crate (where it compiles)
//!   zos plugins payload   build the payload tree + packages/ + index.json +
//!                         manifest.json and copy it into the ISO flake dir
//!   zos plugins ipfs      upload packages + index/manifest to IPFS (raw blocks
//!                         <= 16 MiB, pinned) and write ipfs.json
//!   zos plugins iso       rebuild the ZOS chroot ISO (same nix build as
//!                         `zos zkperf iso`) with the payloads on top
//!   zos plugins iso2      build the add-on "packages 2" ISO (just the two new
//!                         payload layers) and copy it out with its sha256
//!   zos plugins iso2-ipfs upload that ISO to IPFS as raw chunks (<= 16 MiB)
//!                         and print the chunk-list CID
//!   zos plugins verify    check every payload file against manifest.json
//!   zos plugins all       bins, payload, ipfs, iso
//!   zos plugins doc       print the steps
//!
//! Scripts: ~/tools/build-zos-plugin-bins.py, ~/tools/build-zos-plugins-payload.py,
//! ~/tools/publish-zos-plugins-ipfs.py.

use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;

const VALUE_FLAGS: [&str; 8] = [
    "--payload",
    "--iso-dir",
    "--out",
    "--run-out",
    "--store",
    "--zos-cli-input",
    "--terrars",
    "--nix",
];

fn home() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/home/mdupont"))
}

fn opt(rest: &[String], name: &str) -> Option<String> {
    rest.iter()
        .position(|a| a == name)
        .and_then(|i| rest.get(i + 1))
        .cloned()
}

fn flag(rest: &[String], name: &str) -> bool {
    rest.iter().any(|a| a == name)
}

fn words(rest: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut skip = false;
    for arg in rest {
        if skip {
            skip = false;
            continue;
        }
        if VALUE_FLAGS.contains(&arg.as_str()) {
            skip = true;
            continue;
        }
        if arg.starts_with("--") {
            continue;
        }
        out.push(arg.clone());
    }
    out
}

fn say(as_json: bool, message: &str) {
    if as_json {
        eprintln!("[plugins] {message}");
    } else {
        println!("[plugins] {message}");
    }
}

fn run_step(as_json: bool, dry_run: bool, program: &str, args: &[String]) -> Result<(), String> {
    let shown = format!("{} {}", program, args.join(" "));
    if dry_run {
        say(as_json, &format!("would run: {shown}"));
        return Ok(());
    }
    say(as_json, &format!("run: {shown}"));
    let status = Command::new(program)
        .args(args)
        .status()
        .map_err(|e| format!("{program}: {e}"))?;
    if !status.success() {
        return Err(format!("step failed ({status}): {shown}"));
    }
    Ok(())
}

const DOC: &str = "\
zos plugins — zos plugin set (source + bin + wasm) on the chroot ISO and on IPFS

  1. bins      native cdylib binary per vendor crate (where it compiles)
               zos plugins bins [--force]
               ~/tools/build-zos-plugin-bins.py: for each of the 149 crates in
               zos-cli/vendor, build a cdylib wrapper (vendored sources, private
               CARGO_HOME) -> /mnt/data3/zos-vendor-packages/artifacts/<key>.so;
               records in /mnt/data3/zos-vendor-packages/bins.json.

  2. payload   assemble the payload tree
               zos plugins payload [--payload DIR] [--iso-dir DIR]
               ~/tools/build-zos-plugins-payload.py:
               vendor/<name>/<version>/{source .crate, wasm .wasm, bin .so, record .json}
               registry/<name>/{manifest.json, bin/<exe> when present, record.json}
               packages/*.tar.gz + SHA256SUMS, index.json, README.md, manifest.json;
               copied to /mnt/data3/zos-iso/zos-plugins for the flake.

  3. ipfs      upload the packages to IPFS (raw CIDv1 blocks, pinned)
               zos plugins ipfs [--payload DIR] [--dry]
               ~/tools/publish-zos-plugins-ipfs.py: every packages/*.tar.gz,
               index.json, manifest.json, README.md, packages/SHA256SUMS goes to
               the pastebin node (PUT /api/ipfs/block/<cid>, POST /api/ipfs/pin/<cid>);
               files over 16 MiB are split into chunks. Writes ipfs.json with
               cid/url per file (and chunk cids).

  4. iso       rebuild the ZOS chroot ISO with the payload layer
               zos plugins iso [--store DIR] [--zos-cli-input DIR] [--out FILE]
               same nix build as `zos zkperf iso`; the flake in /mnt/data3/zos-iso
               installs /etc/zos-plugins and the zos-plugins package.

  5. verify    check every payload file against manifest.json
               zos plugins verify [--payload DIR]

  6. iso2      add-on \"packages 2\" ISO with just the new package layers
               zos plugins iso2
               ~/tools/build-zos-packages2-iso.py: writes README.md, apply.sh,
               MANIFEST.json into /mnt/data3/zos-iso/zos-packages-2, builds the
               flake package zos-packages-2-iso (xorriso) and copies the ISO to
               /mnt/data3/zos-packages2-iso/zos-packages-2.iso (+ .sha256).
               Mount it and run ZOS_PACKAGES_2/apply.sh <root> to copy the layers.

  7. iso2-ipfs put that ISO on IPFS as raw chunks (<= 15 MiB each)
               zos plugins iso2-ipfs
               ~/tools/publish-chunked-ipfs.py: every chunk is uploaded, pinned
               and read back; writes zos-packages-2.iso.ipfs.json (chunk CIDs +
               whole-file sha256) and uploads it too; its CID is the entry point.

  8. all       bins, payload, ipfs, iso
               zos plugins all

  Common flags: --dry-run (print commands only), --json (machine summary).
";

fn run(rest: &[String], as_json: bool) -> Result<(), String> {
    let words = words(rest);
    let sub = words.first().map(String::as_str).unwrap_or("doc");
    let tools = home().join("tools");
    let payload = PathBuf::from(opt(rest, "--payload").unwrap_or_else(|| {
        "/mnt/data3/zos-plugins-payload/zos-plugins".to_string()
    }));
    let iso_dir = PathBuf::from(
        opt(rest, "--iso-dir").unwrap_or_else(|| "/mnt/data3/zos-iso".to_string()),
    );
    let dry_run = flag(rest, "--dry-run");
    let payload_script = tools.join("build-zos-plugins-payload.py");
    let bins_script = tools.join("build-zos-plugin-bins.py");
    let ipfs_script = tools.join("publish-zos-plugins-ipfs.py");
    let iso2_script = tools.join("build-zos-packages2-iso.py");
    let chunk_script = tools.join("publish-chunked-ipfs.py");
    let iso2_path = PathBuf::from(
        opt(rest, "--iso2").unwrap_or_else(|| "/mnt/data3/zos-packages2-iso/zos-packages-2.iso".to_string()),
    );

    let step_bins = || -> Result<(), String> {
        let mut args = vec![bins_script.display().to_string()];
        if flag(rest, "--force") {
            args.push("--force".to_string());
        }
        run_step(as_json, dry_run, "python3", &args)
    };
    let step_payload = || -> Result<(), String> {
        let args = vec![
            payload_script.display().to_string(),
            "--payload".to_string(),
            payload.display().to_string(),
        ];
        run_step(as_json, dry_run, "python3", &args)
    };
    let step_ipfs = || -> Result<(), String> {
        let mut args = vec![
            ipfs_script.display().to_string(),
            "--payload".to_string(),
            payload.display().to_string(),
        ];
        if dry_run {
            args.push("--dry".to_string());
        }
        run_step(as_json, dry_run, "python3", &args)
    };
    let step_iso = || -> Result<(), String> {
        let mut args: Vec<String> = vec!["iso".to_string()];
        args.push("--iso-dir".to_string());
        args.push(iso_dir.display().to_string());
        for name in ["--out", "--store", "--zos-cli-input", "--terrars", "--nix"] {
            if let Some(v) = opt(rest, name) {
                args.push(name.to_string());
                args.push(v);
            }
        }
        if dry_run {
            args.push("--dry-run".to_string());
        }
        if as_json {
            args.push("--json".to_string());
        }
        super::zkperf_iso::cmd(&args, as_json)
    };
    let step_verify = || -> Result<(), String> {
        let manifest = payload.join("manifest.json");
        let checker = payload.join("repro/verify-payload.py");
        let checker = if checker.is_file() {
            checker
        } else {
            tools.join("zkperf-repro-src/verify-payload.py")
        };
        if !dry_run && !manifest.is_file() {
            return Err(format!("missing {}", manifest.display()));
        }
        let args = vec![
            checker.display().to_string(),
            manifest.display().to_string(),
            payload.display().to_string(),
        ];
        run_step(as_json, dry_run, "python3", &args)
    };

    match sub {
        "doc" | "help" => {
            print!("{DOC}");
            Ok(())
        }
        "bins" => {
            step_bins()?;
            if as_json {
                println!("{}", json!({"ok": true, "step": "bins", "dry_run": dry_run}));
            }
            Ok(())
        }
        "payload" => {
            step_payload()?;
            if as_json {
                println!("{}", json!({"ok": true, "step": "payload",
                    "payload": payload.display().to_string(), "dry_run": dry_run}));
            }
            Ok(())
        }
        "ipfs" => {
            step_ipfs()?;
            if as_json {
                let ipfs_json = payload.join("ipfs.json");
                let files = std::fs::read_to_string(&ipfs_json)
                    .ok()
                    .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                    .map(|v| v.get("count").cloned().unwrap_or(json!(0)))
                    .unwrap_or(json!(0));
                println!("{}", json!({"ok": true, "step": "ipfs",
                    "ipfs_json": ipfs_json.display().to_string(), "files": files,
                    "dry_run": dry_run}));
            }
            Ok(())
        }
        "iso" => step_iso(),
        "iso2" => {
            let args = vec![iso2_script.display().to_string()];
            run_step(as_json, dry_run, "python3", &args)?;
            if as_json && !dry_run {
                let build = std::fs::read_to_string("/mnt/data3/zos-packages2-iso/build.json").unwrap_or_default();
                println!("{build}");
            }
            Ok(())
        }
        "iso2-ipfs" | "ipfs2" => {
            let args = vec![chunk_script.display().to_string(), iso2_path.display().to_string()];
            run_step(as_json, dry_run, "python3", &args)
        }
        "verify" => {
            step_verify()?;
            if as_json {
                let n = payload.join("manifest.json");
                let count = std::fs::read_to_string(&n).ok()
                    .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                    .and_then(|v| v.get("files").and_then(|f| f.as_object()).map(|m| m.len()))
                    .unwrap_or(0);
                println!("{}", json!({"ok": true, "step": "verify",
                    "payload": payload.display().to_string(), "files": count,
                    "dry_run": dry_run}));
            }
            Ok(())
        }
        "all" => {
            step_bins()?;
            step_payload()?;
            step_ipfs()?;
            step_iso()?;
            if as_json {
                println!("{}", json!({"ok": true, "step": "all",
                    "payload": payload.display().to_string(),
                    "iso_dir": iso_dir.display().to_string(), "dry_run": dry_run}));
            }
            Ok(())
        }
        other => Err(format!(
            "zos plugins {other}: use bins, payload, ipfs, iso, iso2, iso2-ipfs, verify, all or doc\n\n  zos plugins doc"
        )),
    }
}

pub fn cmd(rest: &[String], as_json: bool) -> Result<(), String> {
    run(rest, as_json)
}
