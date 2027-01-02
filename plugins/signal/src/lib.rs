//! `zos signal` — send and poll messages over GitHub issues or a relay room.
//! A plugin: reached through the registry.

use serde_json::{json, Value};
use zos_plugin_sdk::{
    command_input, http_text, opt, positional_args, take_output, zos_out, zos_outln, zos_plugin,
};

const ZOS_PLUGIN_NAME: &str = "signal";
const ZOS_PLUGIN_VERSION: &str = "0.1.0";
const DESCRIPTION: &str = "send and poll messages over GitHub issues or a relay room";
const SUBCOMMANDS: &[&str] = &["github", "relay"];

struct Handle {
    #[allow(dead_code)]
    config: String,
}

fn init(config: String) -> Handle {
    Handle { config }
}

fn invoke(handle: &mut Handle, op: &str, input: &str) -> String {
    let _ = &handle.config;
    match op {
        "command" => match command(input) {
            Ok(()) => take_output(),
            Err(error) => {
                let _ = take_output();
                json!({ "stderr": format!("zos signal: {error}\n"), "code": 1 }).to_string()
            }
        },
        "about" => json!({
            "name": ZOS_PLUGIN_NAME,
            "version": ZOS_PLUGIN_VERSION,
            "description": DESCRIPTION,
            "commands": SUBCOMMANDS,
        })
        .to_string(),
        other => json!({ "ok": false, "error": format!("unknown op: {other}") }).to_string(),
    }
}

fn command(input: &str) -> Result<(), String> {
    let parsed = command_input(input)?;
    signal(&parsed.args)
}

fn signal_github_send(issue: &str, msg: &str, repo: &str) -> Result<(), String> {
    let out = std::process::Command::new("gh")
        .args(["issue", "comment", issue, "--repo", repo, "--body", msg])
        .output()
        .map_err(|e| format!("gh: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "gh comment: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    zos_out!("{}", String::from_utf8_lossy(&out.stdout));
    Ok(())
}

fn signal_github_poll(issue: &str, repo: &str) -> Result<(), String> {
    let url = format!("repos/{}/issues/{}/comments", repo, issue);
    let out = std::process::Command::new("gh")
        .args(["api", &url, "--paginate"])
        .output()
        .map_err(|e| format!("gh: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "gh api: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let value: Value = serde_json::from_str(&text).map_err(|e| format!("parse: {e}"))?;
    let arr = value.as_array().cloned().unwrap_or_default();
    for c in &arr {
        let id = c.get("id").and_then(Value::as_u64).unwrap_or(0);
        let user = c
            .get("user")
            .and_then(|u| u.get("login"))
            .and_then(Value::as_str)
            .unwrap_or("?");
        let created = c.get("created_at").and_then(Value::as_str).unwrap_or("");
        let body = c.get("body").and_then(Value::as_str).unwrap_or("");
        zos_outln!("#{id} {user} {created}\n{body}\n");
    }
    if arr.is_empty() {
        zos_outln!("no comments");
    }
    Ok(())
}

fn signal_relay_send(relay: &str, room: &str, msg: &str) -> Result<(), String> {
    let url = format!("{}/room/{}", relay.trim_end_matches('/'), room);
    let out = std::process::Command::new("curl")
        .args([
            "-sS",
            "-L",
            "--max-time",
            "60",
            "-X",
            "POST",
            "-H",
            "content-type: text/plain",
            "--data-binary",
            msg,
            "-w",
            "\n%{http_code}",
        ])
        .arg(&url)
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let status = text.trim().rsplit('\n').next().unwrap_or("").trim().to_string();
    if !status.starts_with('2') {
        return Err(format!("POST {url}: HTTP {status} {}", text.trim()));
    }
    zos_outln!("{}", text.trim());
    Ok(())
}

fn signal_relay_poll(relay: &str, room: &str, cursor: &str) -> Result<(), String> {
    let url = format!(
        "{}/room/{}?cursor={}",
        relay.trim_end_matches('/'),
        room,
        cursor
    );
    let text = http_text(&url)?;
    zos_outln!("{}", text);
    Ok(())
}

fn signal(rest: &[String]) -> Result<(), String> {
    let words = positional_args(
        rest,
        &[
            "--issue", "--repo", "--relay", "--room", "--cursor", "--since", "--limit", "--message",
        ],
    );
    let target = words.first().map(String::as_str).unwrap_or("github");
    let action = words.get(1).map(String::as_str).unwrap_or("poll");
    match (target, action) {
        ("github", "send") => {
            let issue = opt(rest, "--issue").ok_or_else(|| "need --issue".to_string())?;
            let repo = opt(rest, "--repo").unwrap_or("meta-introspector/zos-cli");
            let msg = opt(rest, "--message")
                .map(String::from)
                .unwrap_or_else(|| {
                    if words.len() > 2 {
                        words[2..].join(" ")
                    } else {
                        "signal".to_string()
                    }
                });
            signal_github_send(issue, &msg, repo)
        }
        ("github", "poll") => {
            let issue = opt(rest, "--issue").ok_or_else(|| "need --issue".to_string())?;
            let repo = opt(rest, "--repo").unwrap_or("meta-introspector/zos-cli");
            signal_github_poll(issue, repo)
        }
        ("relay", "send") => {
            let relay = opt(rest, "--relay").ok_or_else(|| "need --relay".to_string())?;
            let room = opt(rest, "--room").ok_or_else(|| "need --room".to_string())?;
            let msg = opt(rest, "--message")
                .map(String::from)
                .unwrap_or_else(|| {
                    if words.len() > 2 {
                        words[2..].join(" ")
                    } else {
                        "signal".to_string()
                    }
                });
            signal_relay_send(relay, room, &msg)
        }
        ("relay", "poll") => {
            let relay = opt(rest, "--relay").ok_or_else(|| "need --relay".to_string())?;
            let room = opt(rest, "--room").ok_or_else(|| "need --room".to_string())?;
            let cursor = opt(rest, "--cursor").unwrap_or("0");
            signal_relay_poll(relay, room, cursor)
        }
        _ => Err(format!(
            "zos signal {target} {action}: use github|relay and send|poll"
        )),
    }
}

zos_plugin!(Handle, init, invoke);
