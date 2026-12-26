//! `zos zkperf` — automate the zkperf source + binary payload, the ZOS ISO
//! layer and the run-all reproducer.
//!
//! The procedure is written down in `~/DOCS/2026-12-26-zkperf-iso-payload.md`
//! and implemented by `~/tools/build-zkperf-iso-payload.sh`,
//! `~/tools/zkperf-repro-src/run-all.sh` and a nix build of the flake in
//! `/mnt/data3/zos-iso` against the separate store `/mnt/data3/nixroot/nix`
//! (the base ISO closure). These subcommands only sequence those steps and
//! report the paths and hashes; they do not carry a second copy of the logic.
//!
//!   zos zkperf payload   build packages/ + manifest.json + findings, copy the
//!                        payload into the ISO flake dir
//!   zos zkperf iso       build the ISO with the payload layer, copy it out
//!                        and write <iso>.sha256
//!   zos zkperf repro     run the payload run-all.sh (sudo -n) to reproduce
//!   zos zkperf verify    check every payload file against manifest.json
//!   zos zkperf all       payload, then iso, then repro
//!   zos zkperf doc       print the steps

use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;

const VALUE_FLAGS: [&str; 12] = [
    "--payload",
    "--iso-dir",
    "--out",
    "--run-out",
    "--store",
    "--zos-cli-input",
    "--terrars",
    "--nix",
    "--cf",
    "--min",
    "--tools",
    "--old-zos-cli",
];

const OLD_ZOS_CLI_SOURCE: &str = "nzlf8g5cs2j7vr9zpa2pb3rikm3pg620-source";
const ISO_ATTR: &str = ".#nixosConfigurations.zos-iso.config.system.build.isoImage";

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

/// Positional words: everything that is not a flag or the value of a flag.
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

fn sha256_of_file(path: &Path) -> Result<String, String> {
    let out = Command::new("sha256sum")
        .arg(path)
        .output()
        .map_err(|e| format!("sha256sum: {e}"))?;
    if !out.status.success() {
        return Err(format!("sha256sum failed for {}", path.display()));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.split_whitespace()
        .next()
        .map(|s| s.to_string())
        .ok_or_else(|| format!("sha256sum gave no hash for {}", path.display()))
}

fn say(as_json: bool, message: &str) {
    if as_json {
        eprintln!("[zkperf] {message}");
    } else {
        println!("[zkperf] {message}");
    }
}

/// Run one step. `--dry-run` prints the command line and returns Ok.
fn run_step(
    as_json: bool,
    dry_run: bool,
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
) -> Result<(), String> {
    let shown = format!("{} {}", program, args.join(" "));
    if dry_run {
        say(as_json, &format!("would run: {shown}"));
        return Ok(());
    }
    say(as_json, &format!("run: {shown}"));
    let mut cmd = Command::new(program);
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let status = cmd
        .status()
        .map_err(|e| format!("{program}: {e}"))?;
    if !status.success() {
        return Err(format!("step failed ({status}): {shown}"));
    }
    Ok(())
}

/// Options shared by the steps.
struct Cfg {
    payload: PathBuf,
    iso_dir: PathBuf,
    iso_out: PathBuf,
    run_out: PathBuf,
    store: PathBuf,
    zos_cli_input: PathBuf,
    terrars: PathBuf,
    nix: String,
    cf: PathBuf,
    min: PathBuf,
    tools: PathBuf,
    old_zos_cli: PathBuf,
    no_viewer: bool,
    dry_run: bool,
    as_json: bool,
}

impl Cfg {
    fn from_rest(rest: &[String], as_json: bool) -> Self {
        let home = home();
        let iso_dir = PathBuf::from(
            opt(rest, "--iso-dir").unwrap_or_else(|| "/mnt/data3/zos-iso".to_string()),
        );
        let iso_out = PathBuf::from(
            opt(rest, "--out")
                .map(PathBuf::from)
                .unwrap_or_else(|| iso_dir.join("zos-selfhost-zkperf.iso"))
                .to_string_lossy()
                .to_string(),
        );
        Cfg {
            payload: PathBuf::from(opt(rest, "--payload").unwrap_or_else(|| {
                "/mnt/data3/zkperf-iso-payload/zkperf-repro".to_string()
            })),
            iso_dir,
            iso_out,
            run_out: PathBuf::from(
                opt(rest, "--run-out").unwrap_or_else(|| "/tmp/zkperf-repro-run".to_string()),
            ),
            store: PathBuf::from(
                opt(rest, "--store").unwrap_or_else(|| "/mnt/data3/nixroot/nix".to_string()),
            ),
            zos_cli_input: PathBuf::from(opt(rest, "--zos-cli-input").unwrap_or_else(|| {
                "/mnt/data3/zos-iso-inputs/zos-cli".to_string()
            })),
            terrars: PathBuf::from(opt(rest, "--terrars").unwrap_or_else(|| {
                "/mnt/data1/time-2026/02-february/27/terrars".to_string()
            })),
            nix: opt(rest, "--nix")
                .unwrap_or_else(|| "/nix/var/nix/profiles/default/bin/nix".to_string()),
            cf: PathBuf::from(opt(rest, "--cf").unwrap_or_else(|| {
                format!("{}/projects/cloudflare-mock-server", home.display())
            })),
            min: PathBuf::from(opt(rest, "--min").unwrap_or_else(|| {
                format!("{}/projects/zos-minimal-server-pkg", home.display())
            })),
            tools: PathBuf::from(
                opt(rest, "--tools").unwrap_or_else(|| format!("{}/tools", home.display())),
            ),
            old_zos_cli: PathBuf::from(opt(rest, "--old-zos-cli").unwrap_or_else(|| {
                format!(
                    "{}/nix/store/{}",
                    opt(rest, "--store").unwrap_or_else(|| "/mnt/data3/nixroot/nix".to_string()),
                    OLD_ZOS_CLI_SOURCE
                )
            })),
            no_viewer: flag(rest, "--no-viewer"),
            dry_run: flag(rest, "--dry-run"),
            as_json,
        }
    }
}

// ── payload ─────────────────────────────────────────────────────────────────
fn step_payload(cfg: &Cfg) -> Result<(), String> {
    let script = cfg.tools.join("build-zkperf-iso-payload.sh");
    if !script.is_file() {
        return Err(format!("missing payload builder: {}", script.display()));
    }
    run_step(
        cfg.as_json,
        cfg.dry_run,
        "bash",
        &[script.display().to_string()],
        None,
    )?;
    if !cfg.dry_run {
        let manifest = cfg.payload.join("manifest.json");
        if !manifest.is_file() {
            return Err(format!(
                "payload build finished without {}",
                manifest.display()
            ));
        }
        let copied = cfg.iso_dir.join("zkperf-repro").join("manifest.json");
        if !copied.is_file() {
            return Err(format!(
                "payload was not copied into the ISO flake dir ({})",
                copied.display()
            ));
        }
        say(
            cfg.as_json,
            &format!(
                "payload ready: {} ({} files listed in manifest.json)",
                cfg.payload.display(),
                cfg.payload.join("manifest.json").display()
            ),
        );
    }
    Ok(())
}

// ── iso ─────────────────────────────────────────────────────────────────────
/// The old zos-cli flake source the base ISO closure was built from. Copy it
/// out of the nix store once so the ISO build does not depend on the current
/// (mid-edit) `~/projects/zos-cli` worktree.
fn ensure_zos_cli_input(cfg: &Cfg) -> Result<(), String> {
    if cfg.dry_run || cfg.zos_cli_input.join("Cargo.toml").is_file() {
        return Ok(());
    }
    let old = cfg.old_zos_cli.display().to_string();
    if !cfg.old_zos_cli.is_dir() {
        return Err(format!(
            "old zos-cli source not found: {old} (pass --old-zos-cli)"
        ));
    }
    let dst = cfg.zos_cli_input.display().to_string();
    say(
        cfg.as_json,
        &format!("copy old zos-cli source {old} -> {dst}"),
    );
    let mkdir = Command::new("sudo")
        .args(["-n", "mkdir", "-p", &dst])
        .status()
        .map_err(|e| format!("sudo mkdir: {e}"))?;
    if !mkdir.success() {
        return Err("sudo -n mkdir failed".to_string());
    }
    let rsync = Command::new("sudo")
        .args(["-n", "rsync", "-a", "--delete", &format!("{old}/"), &format!("{dst}/")])
        .status()
        .map_err(|e| format!("sudo rsync: {e}"))?;
    if !rsync.success() {
        return Err("sudo -n rsync failed".to_string());
    }
    Ok(())
}

fn step_iso(cfg: &Cfg) -> Result<Option<(PathBuf, String)>, String> {
    ensure_zos_cli_input(cfg)?;
    let out_link = cfg.iso_dir.join("result-zkperf");
    let args = vec![
        "-n".to_string(),
        "env".to_string(),
        "HOME=/root".to_string(),
        cfg.nix.clone(),
        "--store".to_string(),
        cfg.store.display().to_string(),
        "build".to_string(),
        "-L".to_string(),
        "--impure".to_string(),
        "--option".to_string(),
        "extra-sandbox-paths".to_string(),
        cfg.terrars.display().to_string(),
        "--override-input".to_string(),
        "zos-cli".to_string(),
        "path:".to_string() + &cfg.zos_cli_input.display().to_string(),
        "--override-input".to_string(),
        "cloudflare-mock-server".to_string(),
        "path:".to_string() + &cfg.cf.display().to_string(),
        "--override-input".to_string(),
        "zos-minimal-server".to_string(),
        "path:".to_string() + &cfg.min.display().to_string(),
        ISO_ATTR.to_string(),
        "--out-link".to_string(),
        out_link.display().to_string(),
    ];
    run_step(cfg.as_json, cfg.dry_run, "sudo", &args, Some(&cfg.iso_dir))?;
    if cfg.dry_run {
        return Ok(None);
    }
    // The out-link target is a path inside the separate store (`/nix/store/…`),
    // so map it onto <store>/nix/store/… on this filesystem.
    let target = std::fs::read_link(&out_link)
        .map_err(|e| format!("read link {}: {e}", out_link.display()))?;
    let target_text = target.display().to_string();
    let store_root = cfg.store.join("nix/store");
    let resolved = if let Some(rest) = target_text.strip_prefix("/nix/store/") {
        store_root.join(rest)
    } else if target.is_absolute() {
        target
    } else {
        cfg.iso_dir.join(target)
    };
    let iso_dir = resolved.join("iso");
    let iso_src = std::fs::read_dir(&iso_dir)
        .map_err(|e| format!("read {}: {e}", iso_dir.display()))?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().map(|x| x == "iso").unwrap_or(false))
        .ok_or_else(|| format!("no .iso file under {}", iso_dir.display()))?;
    say(
        cfg.as_json,
        &format!("copy {} -> {}", iso_src.display(), cfg.iso_out.display()),
    );
    // The previous ISO is a read-only copy: remove it before writing the new one.
    if cfg.iso_out.exists() {
        std::fs::remove_file(&cfg.iso_out)
            .map_err(|e| format!("remove old ISO {}: {e}", cfg.iso_out.display()))?;
    }
    std::fs::copy(&iso_src, &cfg.iso_out)
        .map_err(|e| format!("copy ISO to {}: {e}", cfg.iso_out.display()))?;
    let hex = sha256_of_file(&cfg.iso_out)?;
    let name = cfg
        .iso_out
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "zos-selfhost-zkperf.iso".to_string());
    let sha_path = PathBuf::from(format!("{}.sha256", cfg.iso_out.display()));
    std::fs::write(&sha_path, format!("{hex}  {name}\n"))
        .map_err(|e| format!("write {}: {e}", sha_path.display()))?;
    say(
        cfg.as_json,
        &format!("ISO ready: {} sha256={hex}", cfg.iso_out.display()),
    );
    Ok(Some((cfg.iso_out.clone(), hex)))
}

// ── repro ───────────────────────────────────────────────────────────────────
fn step_repro(cfg: &Cfg) -> Result<(), String> {
    let script = cfg.payload.join("run-all.sh");
    if !cfg.dry_run && !script.is_file() {
        return Err(format!("missing reproducer: {}", script.display()));
    }
    let mut args = vec![
        "-n".to_string(),
        "bash".to_string(),
        script.display().to_string(),
        "--out".to_string(),
        cfg.run_out.display().to_string(),
    ];
    if cfg.no_viewer {
        args.push("--no-viewer".to_string());
    }
    run_step(cfg.as_json, cfg.dry_run, "sudo", &args, None)?;
    if !cfg.dry_run {
        say(
            cfg.as_json,
            &format!(
                "reproduced (exit 0): sessions under {}, viewer {}",
                cfg.run_out.join("root/var/lib/zkperf/sessions").display(),
                if cfg.no_viewer {
                    "skipped (--no-viewer)".to_string()
                } else {
                    cfg.run_out.join("viewer/index.html").display().to_string()
                }
            ),
        );
    }
    Ok(())
}

// ── verify ──────────────────────────────────────────────────────────────────
fn step_verify(cfg: &Cfg) -> Result<ValueReport, String> {
    let manifest = cfg.payload.join("manifest.json");
    let verifier = cfg.payload.join("repro/verify-payload.py");
    if !manifest.is_file() {
        return Err(format!("missing {}", manifest.display()));
    }
    if !verifier.is_file() {
        return Err(format!("missing {}", verifier.display()));
    }
    run_step(
        cfg.as_json,
        cfg.dry_run,
        "python3",
        &[
            verifier.display().to_string(),
            manifest.display().to_string(),
            cfg.payload.display().to_string(),
        ],
        None,
    )?;
    let mut report = ValueReport::default();
    report.payload = cfg.payload.display().to_string();
    report.manifest = manifest.display().to_string();
    let n = std::fs::read_to_string(&manifest)
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.get("files").and_then(|f| f.as_object()).map(|m| m.len()))
        .unwrap_or(0);
    report.files = n;
    if cfg.iso_out.is_file() {
        report.iso = Some(cfg.iso_out.display().to_string());
        report.iso_bytes = std::fs::metadata(&cfg.iso_out).ok().map(|m| m.len());
        report.iso_sha256 = sha256_of_file(&cfg.iso_out).ok();
        let sha_file = PathBuf::from(format!("{}.sha256", cfg.iso_out.display()));
        if let Ok(text) = std::fs::read_to_string(&sha_file) {
            report.iso_sha256_file = Some(text.trim().to_string());
            let recorded = text.split_whitespace().next().unwrap_or("").to_string();
            report.iso_sha256_match = Some(report.iso_sha256.as_deref() == Some(recorded.as_str()));
        }
    }
    Ok(report)
}

#[derive(Default)]
struct ValueReport {
    payload: String,
    manifest: String,
    files: usize,
    iso: Option<String>,
    iso_bytes: Option<u64>,
    iso_sha256: Option<String>,
    iso_sha256_file: Option<String>,
    iso_sha256_match: Option<bool>,
}

const DOC: &str = "\
zos zkperf — zkperf source + binary packages on the ZOS ISO, and the run-all reproducer
(procedure: ~/DOCS/2026-12-26-zkperf-iso-payload.md)

  1. payload   source + binary packages, manifest, findings, packages/
               zos zkperf payload [--payload DIR] [--iso-dir DIR]
               runs ~/tools/build-zkperf-iso-payload.sh: copies zkperf source,
               binaries, perf, the chroot bundle, the 3 published sessions and
               the viewer; writes packages/ + SHA256SUMS, manifest.json,
               findings.json, FINDINGS.md; copies the tree into
               /mnt/data3/zos-iso/zkperf-repro for the flake.

  2. iso       build the ISO with the payload layer on top
               zos zkperf iso [--store DIR] [--zos-cli-input DIR] [--out FILE]
               copies the old zos-cli input source from
               <store>/nix/store/nzlf8g5cs2j7vr9zpa2pb3rikm3pg620-source when
               missing, then runs:
               sudo -n env HOME=/root <nix> --store /mnt/data3/nixroot/nix build -L --impure \\
                 --option extra-sandbox-paths /mnt/data1/time-2026/02-february/27/terrars \\
                 --override-input zos-cli path:/mnt/data3/zos-iso-inputs/zos-cli \\
                 --override-input cloudflare-mock-server path:~/projects/cloudflare-mock-server \\
                 --override-input zos-minimal-server path:~/projects/zos-minimal-server-pkg \\
                 .#nixosConfigurations.zos-iso.config.system.build.isoImage \\
                 --out-link /mnt/data3/zos-iso/result-zkperf
               then copies result-zkperf/iso/*.iso to
               /mnt/data3/zos-iso/zos-selfhost-zkperf.iso and writes .sha256.

  3. repro     reproduce the findings
               zos zkperf repro [--run-out DIR] [--no-viewer]
               sudo -n bash <payload>/run-all.sh --out <run-out>: verify payload,
               build a fresh chroot root from the bundle, record 3 sessions
               (perf -> DA51 shards -> audit chain), verify audit chains, rebuild
               the viewer, compare with data/findings.json, measure memory hogs.
               Inside the live ISO: /etc/zkperf-repro/run-all.sh or
               zkperf-repro-run-all.

  4. verify    check every payload file against manifest.json (+ ISO sha256)
               zos zkperf verify [--payload DIR]

  5. all       payload, then iso, then repro
               zos zkperf all [--run-out DIR] [--no-viewer]

  Common flags: --dry-run (print commands only), --json (machine summary).
";

fn run(rest: &[String], as_json: bool) -> Result<(), String> {
    let words = words(rest);
    let sub = words.first().map(String::as_str).unwrap_or("doc");
    let cfg = Cfg::from_rest(rest, as_json);
    match sub {
        "doc" | "help" => {
            print!("{DOC}");
            Ok(())
        }
        "payload" => {
            step_payload(&cfg)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "step": "payload",
                        "payload": cfg.payload.display().to_string(),
                        "iso_flake_copy": cfg.iso_dir.join("zkperf-repro").display().to_string(),
                        "dry_run": cfg.dry_run,
                    }))
                    .unwrap()
                );
            }
            Ok(())
        }
        "iso" => {
            let result = step_iso(&cfg)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "step": "iso",
                        "iso": result.as_ref().map(|(p, _)| p.display().to_string()),
                        "sha256": result.as_ref().map(|(_, h)| h.clone()),
                        "dry_run": cfg.dry_run,
                    }))
                    .unwrap()
                );
            }
            Ok(())
        }
        "repro" => {
            step_repro(&cfg)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "step": "repro",
                        "run_out": cfg.run_out.display().to_string(),
                        "viewer": if cfg.no_viewer { serde_json::Value::Null } else { json!(cfg.run_out.join("viewer/index.html").display().to_string()) },
                        "dry_run": cfg.dry_run,
                    }))
                    .unwrap()
                );
            }
            Ok(())
        }
        "verify" => {
            let report = step_verify(&cfg)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "step": "verify",
                        "payload": report.payload,
                        "manifest": report.manifest,
                        "files": report.files,
                        "iso": report.iso,
                        "iso_bytes": report.iso_bytes,
                        "iso_sha256": report.iso_sha256,
                        "iso_sha256_file": report.iso_sha256_file,
                        "iso_sha256_match": report.iso_sha256_match,
                        "dry_run": cfg.dry_run,
                    }))
                    .unwrap()
                );
            }
            Ok(())
        }
        "all" => {
            step_payload(&cfg)?;
            let iso = step_iso(&cfg)?;
            step_repro(&cfg)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "step": "all",
                        "payload": cfg.payload.display().to_string(),
                        "iso": iso.as_ref().map(|(p, _)| p.display().to_string()),
                        "sha256": iso.as_ref().map(|(_, h)| h.clone()),
                        "run_out": cfg.run_out.display().to_string(),
                        "dry_run": cfg.dry_run,
                    }))
                    .unwrap()
                );
            }
            Ok(())
        }
        other => Err(format!(
            "zos zkperf {other}: use payload, iso, repro, verify, all or doc\n\n  zos zkperf doc"
        )),
    }
}

pub fn cmd(rest: &[String], as_json: bool) -> Result<(), String> {
    run(rest, as_json)
}
