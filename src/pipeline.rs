//! `zos pipeline` — automate the repo -> vendormod -> zkperf -> wasm ->
//! chroot -> test -> publish chain.
//!
//! The stages call the existing host tools: `~/tools/onboard-recent-repos.sh`,
//! `zos vendormod ingest`, `zos chroot deploy/enter`, `zos publish ipfs`,
//! `zos archive upload`, `git`, `docker` and `hf`.
//!
//! The procedure is documented in
//! `~/DOCS/2026-12-26-zos-pipeline-vendormod-zkperf-publish.md`.
//!
//!   zos pipeline run [target] [--only STAGES] [--from STAGE] [--skip STAGES]
//!                    [--artifact FILE] [--targets ipfs,git,docker,archive.org,huggingface]
//!                    [--dry-run] [--json]
//!   zos pipeline doc
//!   zos pipeline stages

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

const STAGES: [&str; 7] = [
    "onboard",
    "vendormod",
    "zkperf",
    "wasm",
    "chroot",
    "test",
    "publish",
];

const VALUE_FLAGS: [&str; 22] = [
    "--only",
    "--stages",
    "--from",
    "--skip",
    "--out",
    "--repo-dir",
    "--artifact",
    "--targets",
    "--chroot",
    "--test-cmd",
    "--run-cmd",
    "--wasm-cmd",
    "--zkperf-cmd",
    "--vendormod-dir",
    "--docker-image",
    "--hf-repo",
    "--hf-type",
    "--archive-item",
    "--git-remote",
    "--vendormod-bin",
    "--wasm-target",
    "--chroot-cmd",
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

fn slug(text: &str) -> String {
    let name = Path::new(text)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(text);
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
            out.push(c);
        } else {
            out.push('-');
        }
    }
    if out.is_empty() {
        "pipeline".to_string()
    } else {
        out
    }
}

fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:=,@%+".contains(c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn cmd_text(program: &str, args: &[String], cwd: Option<&Path>) -> String {
    let mut parts = Vec::new();
    if let Some(dir) = cwd {
        parts.push(format!("cd {}", shell_quote(&dir.display().to_string())));
        parts.push("&&".to_string());
    }
    parts.push(shell_quote(program));
    for a in args {
        parts.push(shell_quote(a));
    }
    parts.join(" ")
}

struct Ctx {
    target: String,
    dir: PathBuf,
    repo_dir: Option<PathBuf>,
    artifact: Option<PathBuf>,
    chroot: String,
    chroot_cmd: Option<String>,
    test_cmd: Option<String>,
    run_cmd: Option<String>,
    wasm_cmd: Option<String>,
    zkperf_cmd: Option<String>,
    vendormod_dir: PathBuf,
    vendormod_bin: PathBuf,
    wasm_target: String,
    docker_image: Option<String>,
    hf_repo: Option<String>,
    hf_type: String,
    archive_item: String,
    git_remote: String,
    git_commit: bool,
    targets: Vec<String>,
    dry_run: bool,
    as_json: bool,
    out: PathBuf,
}

impl Ctx {
    fn from_rest(rest: &[String], target: String, as_json: bool) -> Self {
        let home = home();
        let name = slug(&target);
        let dir = pick_dir(rest, &target);
        let targets = opt(rest, "--targets")
            .or_else(|| Some("ipfs,git,docker,archive.org,huggingface".to_string()))
            .unwrap()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            target,
            dir,
            repo_dir: opt(rest, "--repo-dir").map(PathBuf::from),
            artifact: opt(rest, "--artifact").map(PathBuf::from),
            chroot: opt(rest, "--chroot")
                .or_else(|| std::env::var("ZOS_CHROOT_NAME").ok())
                .unwrap_or_else(|| "public".to_string()),
            chroot_cmd: opt(rest, "--chroot-cmd"),
            test_cmd: opt(rest, "--test-cmd"),
            run_cmd: opt(rest, "--run-cmd"),
            wasm_cmd: opt(rest, "--wasm-cmd"),
            zkperf_cmd: opt(rest, "--zkperf-cmd"),
            vendormod_dir: PathBuf::from(
                opt(rest, "--vendormod-dir")
                    .unwrap_or_else(|| format!("/mnt/data3/vendormod/pipeline-{name}")),
            ),
            vendormod_bin: PathBuf::from(
                opt(rest, "--vendormod-bin").unwrap_or_else(|| {
                    std::env::var("ZOS_VENDORMOD_BIN").unwrap_or_else(|_| {
                        "/mnt/data1/nix/vendor/rust/cargo2nix/submodules/cargo-clean/tools/cargo-vendormod/target/release/cargo-vendormod".to_string()
                    })
                }),
            ),
            wasm_target: opt(rest, "--wasm-target")
                .unwrap_or_else(|| format!("/mnt/data3/zos-pipeline-target/{name}")),
            docker_image: opt(rest, "--docker-image")
                .or_else(|| std::env::var("ZOS_DOCKER_IMAGE").ok()),
            hf_repo: opt(rest, "--hf-repo").or_else(|| std::env::var("HF_REPO").ok()),
            hf_type: opt(rest, "--hf-type").unwrap_or_else(|| "model".to_string()),
            archive_item: opt(rest, "--archive-item")
                .or_else(|| std::env::var("ZOS_ARCHIVE_ITEM").ok())
                .unwrap_or_else(|| "kant-zk-pastebin-zos-0.2.0".to_string()),
            git_remote: opt(rest, "--git-remote")
                .or_else(|| std::env::var("ZOS_GIT_REMOTE").ok())
                .unwrap_or_else(|| "origin".to_string()),
            git_commit: flag(rest, "--git-commit"),
            targets,
            dry_run: flag(rest, "--dry-run"),
            as_json,
            out: PathBuf::from(
                opt(rest, "--out").unwrap_or_else(|| {
                    format!("/mnt/data3/zos-pipeline/{}.json", name)
                }),
            ),
        }
    }

    fn repo(&self) -> &Path {
        self.repo_dir.as_deref().unwrap_or(&self.dir)
    }
}

fn pick_dir(rest: &[String], target: &str) -> PathBuf {
    if let Some(dir) = opt(rest, "--repo-dir") {
        return PathBuf::from(dir);
    }
    if target == "vendormod" || target.is_empty() {
        return PathBuf::from(".");
    }
    let p = PathBuf::from(target);
    if p.is_dir() {
        return p;
    }
    if let Some(found) = ledger_lookup(target) {
        return found;
    }
    PathBuf::from(target)
}

fn ledger_lookup(spec: &str) -> Option<PathBuf> {
    let repo = spec.trim_end_matches('/').rsplit('/').next().unwrap_or(spec);
    let repo = repo.trim_end_matches(".git");
    let ledger = home().join("git/master-list.tsv");
    let text = std::fs::read_to_string(ledger).ok()?;
    let lines: Vec<&str> = text.lines().collect();
    for line in lines.iter().rev() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() >= 4 && cols[0] == "worktree" && cols[2] == repo {
            let p = PathBuf::from(cols[3]);
            if p.is_dir() {
                return Some(p);
            }
        }
    }
    None
}

struct Run {
    status: &'static str,
    exit: i32,
    output: String,
}

fn run_cmd(ctx: &Ctx, program: &str, args: &[String], cwd: Option<&Path>, envs: &[(&str, String)]) -> Result<Run, String> {
    if ctx.dry_run {
        return Ok(Run {
            status: "planned",
            exit: 0,
            output: cmd_text(program, args, cwd),
        });
    }
    let mut cmd = Command::new(program);
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    let err = String::from_utf8_lossy(&out.stderr);
    if !err.trim().is_empty() {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(err.trim());
    }
    let tail: Vec<&str> = text.lines().rev().take(20).collect();
    let output = tail.into_iter().rev().collect::<Vec<_>>().join("\n");
    Ok(Run {
        status: if out.status.success() { "ok" } else { "failed" },
        exit: out.status.code().unwrap_or(1),
        output,
    })
}

fn plan(ctx: &Ctx, stage: &str) -> Result<Value, String> {
    let repo = ctx.repo();
    match stage {
        "onboard" => {
            if ctx.target == "vendormod" {
                let script = home().join("tools/onboard-vendormod.sh");
                if !script.is_file() {
                    return Ok(json!({"stage": stage, "status": "skipped", "note": format!("missing {}", script.display())}));
                }
                let args = vec![script.display().to_string()];
                return stage_result(ctx, stage, "bash", &args, None, &[]);
            }
            if repo.is_dir() {
                return Ok(json!({"stage": stage, "status": "skipped", "note": format!("local directory {}", repo.display())}));
            }
            let script = home().join("tools/onboard-recent-repos.sh");
            if !script.is_file() {
                return Ok(json!({"stage": stage, "status": "skipped", "note": format!("missing {}", script.display())}));
            }
            let args = vec![script.display().to_string(), ctx.target.clone()];
            stage_result(ctx, stage, "bash", &args, None, &[])
        }
        "vendormod" => {
            if !ctx.vendormod_bin.is_file() {
                return Ok(json!({"stage": stage, "status": "skipped", "note": format!("missing cargo-vendormod at {}", ctx.vendormod_bin.display())}));
            }
            let args = vec![
                "vendormod".to_string(),
                "ingest".to_string(),
                "--source-dir".to_string(),
                repo.display().to_string(),
                "--output-dir".to_string(),
                ctx.vendormod_dir.display().to_string(),
                "--no-git-status".to_string(),
            ];
            if ctx.dry_run {
                let mut args = args.clone();
                args.push("--dry-run".to_string());
                return stage_result(ctx, stage, "zos", &args, None, &[]);
            }
            stage_result(ctx, stage, "zos", &args, None, &[])
        }
        "zkperf" => {
            let cmd = ctx.zkperf_cmd.clone().or_else(|| {
                for rel in ["zkperf-augment.sh", "scripts/zkperf-augment.sh"] {
                    let p = repo.join(rel);
                    if p.is_file() {
                        return Some(format!("bash {}", shell_quote(&p.display().to_string())));
                    }
                }
                None
            });
            if let Some(cmd) = cmd {
                let args = vec!["-c".to_string(), cmd];
                return stage_result(ctx, stage, "bash", &args, Some(repo), &[]);
            }
            Ok(json!({"stage": stage, "status": "skipped", "note": "no zkperf augment command: pass --zkperf-cmd or add zkperf-augment.sh"}))
        }
        "wasm" => {
            let cargo = repo.join("Cargo.toml");
            if !cargo.is_file() {
                return Ok(json!({"stage": stage, "status": "skipped", "note": format!("no Cargo.toml in {}", repo.display())}));
            }
            if let Some(cmd) = &ctx.wasm_cmd {
                let args = vec!["-c".to_string(), cmd.clone()];
                return stage_result(ctx, stage, "bash", &args, Some(repo), &[]);
            }
            let target_dir = ctx.wasm_target.clone();
            let envs = vec![("CARGO_TARGET_DIR", target_dir)];
            let args = vec![
                "build".to_string(),
                "--release".to_string(),
                "--target".to_string(),
                "wasm32-unknown-unknown".to_string(),
            ];
            stage_result(ctx, stage, "cargo", &args, Some(repo), &envs)
        }
        "chroot" => {
            if let Some(cmd) = &ctx.chroot_cmd {
                let args = vec!["-c".to_string(), cmd.clone()];
                return stage_result(ctx, stage, "bash", &args, None, &[]);
            }
            let args = vec![
                "chroot".to_string(),
                "deploy".to_string(),
                ctx.chroot.clone(),
                "--build".to_string(),
            ];
            stage_result(ctx, stage, "zos", &args, None, &[])
        }
        "test" => {
            let mut results = Vec::new();
            let test_cmd = ctx.test_cmd.clone().or_else(|| {
                if repo.join("Cargo.toml").is_file() {
                    Some("cargo test --release".to_string())
                } else {
                    None
                }
            });
            if let Some(cmd) = test_cmd {
                let args = vec!["-c".to_string(), cmd];
                match stage_result(ctx, "test", "bash", &args, Some(repo), &[])? {
                    v if v["status"] == "failed" => return Ok(v),
                    v => results.push(v),
                }
            } else {
                results.push(json!({"stage": "test", "status": "skipped", "note": "no test command (pass --test-cmd)"}));
            }
            let run_cmd = ctx
                .run_cmd
                .clone()
                .unwrap_or_else(|| "zos list".to_string());
            let args = vec![
                "chroot".to_string(),
                "enter".to_string(),
                ctx.chroot.clone(),
                "--".to_string(),
                "bash".to_string(),
                "-lc".to_string(),
                run_cmd,
            ];
            match stage_result(ctx, "test-run-in-chroot", "zos", &args, None, &[])? {
                v if v["status"] == "failed" => return Ok(v),
                v => results.push(v),
            }
            Ok(json!({"stage": stage, "status": "ok", "steps": results}))
        }
        "publish" => {
            let mut results = Vec::new();
            for target in &ctx.targets {
                let v = match target.as_str() {
                    "ipfs" => match &ctx.artifact {
                        Some(a) => {
                            let args = vec!["publish".to_string(), "ipfs".to_string(), a.display().to_string()];
                            stage_result(ctx, "publish-ipfs", "zos", &args, None, &[])?
                        }
                        None => json!({"stage": "publish-ipfs", "status": "skipped", "note": "pass --artifact FILE"}),
                    },
                    "archive.org" | "archive" => match &ctx.artifact {
                        Some(a) => {
                            let args = vec![
                                "archive".to_string(),
                                "upload".to_string(),
                                a.display().to_string(),
                                "--item".to_string(),
                                ctx.archive_item.clone(),
                            ];
                            stage_result(ctx, "publish-archive.org", "zos", &args, None, &[])?
                        }
                        None => json!({"stage": "publish-archive.org", "status": "skipped", "note": "pass --artifact FILE"}),
                    },
                    "git" => {
                        let repo = ctx.repo();
                        if !repo.join(".git").exists() {
                            json!({"stage": "publish-git", "status": "skipped", "note": format!("{} is not a git repo", repo.display())})
                        } else {
                            let status = run_cmd(ctx, "git", &["status".into(), "--porcelain".into()], Some(repo), &[])?;
                            let dirty = !status.output.trim().is_empty();
                            if dirty && !ctx.git_commit {
                                json!({"stage": "publish-git", "status": "skipped", "note": "working tree is dirty; pass --git-commit to commit before push", "output": status.output})
                            } else {
                                let mut steps = Vec::new();
                                if dirty {
                                    for args in [
                                        vec!["add".to_string(), "-A".to_string()],
                                        vec![
                                            "commit".to_string(),
                                            "-m".to_string(),
                                            format!("zos pipeline: {}", slug(&ctx.target)),
                                        ],
                                    ] {
                                        match stage_result(ctx, "publish-git", "git", &args, Some(repo), &[])? {
                                            v if v["status"] == "failed" => { steps.push(v); break; }
                                            v => steps.push(v),
                                        }
                                    }
                                }
                                if !steps.iter().any(|v| v["status"] == "failed") {
                                    let args = vec![
                                        "push".to_string(),
                                        ctx.git_remote.clone(),
                                        "HEAD".to_string(),
                                    ];
                                    steps.push(stage_result(ctx, "publish-git", "git", &args, Some(repo), &[])?);
                                }
                                json!({"stage": "publish-git", "status": if steps.iter().any(|v| v["status"] == "failed") { "failed" } else { "ok" }, "steps": steps})
                            }
                        }
                    }
                    "docker" => match &ctx.docker_image {
                        Some(image) if ctx.repo().join("Dockerfile").is_file() => {
                            let mut steps = Vec::new();
                            let build = vec!["build".to_string(), "-t".to_string(), image.clone(), ".".to_string()];
                            match stage_result(ctx, "publish-docker", "docker", &build, Some(ctx.repo()), &[])? {
                                v if v["status"] == "failed" => steps.push(v),
                                v => {
                                    steps.push(v);
                                    let push = vec!["push".to_string(), image.clone()];
                                    steps.push(stage_result(ctx, "publish-docker", "docker", &push, Some(ctx.repo()), &[])?);
                                }
                            }
                            json!({"stage": "publish-docker", "status": if steps.iter().any(|v| v["status"] == "failed") { "failed" } else { "ok" }, "steps": steps})
                        }
                        Some(_) => json!({"stage": "publish-docker", "status": "skipped", "note": format!("no Dockerfile in {}", ctx.repo().display())}),
                        None => json!({"stage": "publish-docker", "status": "skipped", "note": "pass --docker-image IMAGE:TAG"}),
                    },
                    "huggingface" | "hf" => match &ctx.hf_repo {
                        Some(repo_id) => {
                            let path = ctx
                                .artifact
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_else(|| ctx.repo().display().to_string());
                            let upload = format!(
                                "hf upload {} {} --repo-type {}",
                                shell_quote(repo_id),
                                shell_quote(&path),
                                shell_quote(&ctx.hf_type)
                            );
                            let sops_run = PathBuf::from("/mnt/data1/kant/pastebin/scripts/sops-run.sh");
                            if std::env::var("HF_TOKEN").is_ok() || std::env::var("HF_API_TOKEN").is_ok() {
                                let args = vec!["-c".to_string(), upload];
                                stage_result(ctx, "publish-huggingface", "bash", &args, None, &[])?
                            } else if sops_run.is_file() {
                                let args = vec![
                                    sops_run.display().to_string(),
                                    "--only".to_string(),
                                    "HF_API_TOKEN".to_string(),
                                    "--".to_string(),
                                    "sh".to_string(),
                                    "-c".to_string(),
                                    format!("export HF_TOKEN=\"$HF_API_TOKEN\"; {upload}"),
                                ];
                                stage_result(ctx, "publish-huggingface", "bash", &args, None, &[])?
                            } else {
                                json!({"stage": "publish-huggingface", "status": "skipped", "note": "HF_TOKEN/HF_API_TOKEN not set and sops-run.sh missing"})
                            }
                        }
                        None => json!({"stage": "publish-huggingface", "status": "skipped", "note": "pass --hf-repo OWNER/NAME"}),
                    },
                    other => json!({"stage": format!("publish-{other}"), "status": "skipped", "note": "unknown publish target"}),
                };
                results.push(v);
            }
            Ok(json!({"stage": stage, "status": if results.iter().any(|v| v["status"] == "failed") { "failed" } else { "ok" }, "steps": results}))
        }
        other => Err(format!("unknown stage {other}")),
    }
}

fn stage_result(
    ctx: &Ctx,
    stage: &str,
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    envs: &[(&str, String)],
) -> Result<Value, String> {
    let run = run_cmd(ctx, program, args, cwd, envs)?;
    Ok(json!({
        "stage": stage,
        "status": run.status,
        "exit": run.exit,
        "command": cmd_text(program, args, cwd),
        "output": run.output,
    }))
}

fn selected(ctx: &Ctx, rest: &[String]) -> Vec<String> {
    let mut chosen: Vec<String> = STAGES.iter().map(|s| s.to_string()).collect();
    if let Some(only) = opt(rest, "--only").or_else(|| opt(rest, "--stages")) {
        let wanted: Vec<String> = only.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        chosen.retain(|s| wanted.contains(s));
    }
    if let Some(from) = opt(rest, "--from") {
        if let Some(pos) = STAGES.iter().position(|s| *s == from) {
            chosen = STAGES[pos..].iter().map(|s| s.to_string()).collect();
            if let Some(only) = opt(rest, "--only").or_else(|| opt(rest, "--stages")) {
                let wanted: Vec<String> = only.split(',').map(|s| s.trim().to_string()).collect();
                chosen.retain(|s| wanted.contains(s));
            }
        }
    }
    if let Some(skip) = opt(rest, "--skip") {
        let skipped: Vec<String> = skip.split(',').map(|s| s.trim().to_string()).collect();
        chosen.retain(|s| !skipped.contains(s));
    }
    chosen
}

fn usage() -> String {
    "\
zos pipeline — automate repo onboard -> vendormod -> zkperf -> wasm -> chroot -> test -> publish

  zos pipeline run [target] [options]   run the stages in order
  zos pipeline stages                   list the stage names
  zos pipeline doc                      print the procedure file path

Target: a local repo directory, owner/repo, or a GitHub URL. Default: current dir.
Onboard is skipped for a local directory. A repo spec uses
~/tools/onboard-recent-repos.sh and the worktree is looked up in
~/git/master-list.tsv. Use `target=vendormod` to run ~/tools/onboard-vendormod.sh.

Stages (default: all):
  onboard    onboard the repo (or skip when target is a local directory)
  vendormod  zos vendormod ingest --source-dir <repo> --output-dir <dir>
  zkperf     zkperf augment command: --zkperf-cmd, or <repo>/zkperf-augment.sh
  wasm       cargo build --release --target wasm32-unknown-unknown (or --wasm-cmd)
  chroot     zos chroot deploy <name> --build (or --chroot-cmd)
  test       test in the repo + run in the chroot (--test-cmd, --run-cmd)
  publish    targets from --targets (default ipfs,git,docker,archive.org,huggingface)

Options:
  --only STAGES, --from STAGE, --skip STAGES   select stages (comma-separated)
  --artifact FILE        file to publish to ipfs / archive.org / huggingface
  --targets LIST         publish targets: ipfs,git,docker,archive.org,huggingface
  --chroot NAME          chroot name (default $ZOS_CHROOT_NAME or public)
  --repo-dir DIR         use this directory as the repo (skip ledger lookup)
  --zkperf-cmd CMD       zkperf augment shell command
  --wasm-cmd CMD         wasm build shell command
  --chroot-cmd CMD       chroot shell command (default zos chroot deploy --build)
  --test-cmd CMD         test shell command (default cargo test --release)
  --run-cmd CMD          command to run inside the chroot (default zos list)
  --vendormod-dir DIR    vendormod ingest output dir
  --vendormod-bin FILE   cargo-vendormod binary
  --docker-image IMG     Docker image name:tag
  --hf-repo OWNER/NAME   Hugging Face repo id
  --hf-type TYPE         model|dataset|space (default model)
  --archive-item ID      archive.org item (default $ZOS_ARCHIVE_ITEM)
  --git-remote NAME      git remote to push (default origin)
  --git-commit           commit dirty changes before git push
  --out FILE             receipt JSON path (default /mnt/data3/zos-pipeline/<name>.json)
  --dry-run              print the plan; run nothing
  --json                 print the machine summary

Credentials: HF token from $HF_TOKEN/$HF_API_TOKEN or SOPS via
/mnt/data1/kant/pastebin/scripts/sops-run.sh --only HF_API_TOKEN.
Docker uses the local login; archive.org uses ~/.config/internetarchive/ia.ini.
Procedure: ~/DOCS/2026-12-26-zos-pipeline-vendormod-zkperf-publish.md"
        .to_string()
}

pub fn cmd(rest: &[String], as_json: bool) -> Result<(), String> {
    let pos = words(rest);
    let sub = pos.first().map(String::as_str).unwrap_or("");
    match sub {
        "" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        "doc" => {
            println!("~/DOCS/2026-12-26-zos-pipeline-vendormod-zkperf-publish.md");
            Ok(())
        }
        "stages" => {
            if as_json {
                println!("{}", serde_json::to_string_pretty(&json!({"stages": STAGES, "publish_targets": ["ipfs", "git", "docker", "archive.org", "huggingface"]})).unwrap());
            } else {
                for s in STAGES {
                    println!("{s}");
                }
            }
            Ok(())
        }
        "run" => {
            let target = pos
                .get(1)
                .cloned()
                .unwrap_or_else(|| ".".to_string());
            let ctx = Ctx::from_rest(rest, target, as_json);
            let stages = selected(&ctx, rest);
            if stages.is_empty() {
                return Err("no stages selected".to_string());
            }
            let mut results = Vec::new();
            let mut failed = false;
            for stage in &stages {
                if failed {
                    results.push(json!({"stage": stage, "status": "skipped", "note": "earlier stage failed"}));
                    continue;
                }
                let value = match plan(&ctx, stage) {
                    Ok(v) => v,
                    Err(e) => json!({"stage": stage, "status": "failed", "note": e}),
                };
                if value["status"] == "failed" {
                    failed = true;
                }
                if !as_json && !ctx.dry_run {
                    eprintln!("[pipeline] {stage}: {}", value["status"].as_str().unwrap_or(""));
                    if let Some(out) = value.get("output").and_then(Value::as_str) {
                        for line in out.lines().rev().take(3).collect::<Vec<_>>().into_iter().rev() {
                            eprintln!("  {line}");
                        }
                    }
                }
                results.push(value);
            }
            let ok = !failed;
            let summary = json!({
                "ok": ok,
                "target": ctx.target,
                "repo_dir": ctx.repo().display().to_string(),
                "dry_run": ctx.dry_run,
                "chroot": ctx.chroot,
                "stages": results,
            });
            let out_text = serde_json::to_string_pretty(&summary).unwrap();
            if let Some(parent) = ctx.out.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if !ctx.dry_run {
                let _ = std::fs::write(&ctx.out, format!("{out_text}\n"));
            }
            if as_json || ctx.dry_run {
                println!("{out_text}");
            } else {
                println!(
                    "pipeline {}: {} stage(s), receipt {}",
                    if ok { "ok" } else { "failed" },
                    results.len(),
                    if ctx.dry_run { "(dry-run, not written)".to_string() } else { ctx.out.display().to_string() }
                );
            }
            if ok {
                Ok(())
            } else {
                Err("pipeline failed at an earlier stage".to_string())
            }
        }
        other => Err(format!("zos pipeline {other}: use run, stages or doc\n\n{}", usage())),
    }
}
