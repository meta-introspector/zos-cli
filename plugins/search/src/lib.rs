//! `zos search` — full text over pastes, docs, git and chat, plus provider
//! probes (github, live relay). A plugin: reached through the registry.

use serde_json::{json, Value};
use zos_plugin_sdk::{
    command_input, format_answer, http_text, opt, positional_args, public_http, take_output,
    urlencode, zos_out, zos_outln, zos_plugin,
};

const ZOS_PLUGIN_NAME: &str = "search";
const ZOS_PLUGIN_VERSION: &str = "0.1.0";
const DESCRIPTION: &str = "full text over pastes, docs, git and chat, plus provider probes";
const SUBCOMMANDS: &[&str] = &["github", "live"];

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
                json!({ "stderr": format!("zos search: {error}\n"), "code": 1 }).to_string()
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
    let rest = &parsed.args;
    let as_json = parsed.as_json;

    if matches!(
        rest.first().map(String::as_str),
        Some("github" | "gh" | "live" | "relay" | "cf")
    ) {
        return search_cmd(rest, as_json);
    }
    let value_flags = ["--limit", "--mode", "--scope", "--sources"];
    let words = positional_args(rest, &value_flags);
    let query = words.join(" ");
    search_full(
        &query,
        opt(rest, "--limit"),
        opt(rest, "--mode"),
        opt(rest, "--scope"),
        opt(rest, "--sources"),
        as_json,
    )
}

fn search_full(
    query: &str,
    limit: Option<&str>,
    mode: Option<&str>,
    scope: Option<&str>,
    sources: Option<&str>,
    as_json: bool,
) -> Result<(), String> {
    if query.trim().is_empty() {
        return Err(
            "zos search <query> [--limit N] [--mode phrase|all|any] [--scope all|metadata|content] [--sources paste,doc,git,chat]".to_string(),
        );
    }
    let mut path = format!(
        "/api/search?q={}&limit={}",
        urlencode(query),
        limit.unwrap_or("20")
    );
    if let Some(mode) = mode {
        path.push_str(&format!("&mode={}", urlencode(mode)));
    }
    if let Some(scope) = scope {
        path.push_str(&format!("&scope={}", urlencode(scope)));
    }
    if let Some(sources) = sources {
        path.push_str(&format!("&sources={}", urlencode(sources)));
    }
    let answer = public_http("GET", &path, None)?;
    zos_out!("{}", format_answer(as_json, &answer));
    Ok(())
}

fn search_github(query: &str, limit: usize, as_json: bool) -> Result<(), String> {
    let out = std::process::Command::new("gh")
        .args([
            "search",
            "repos",
            query,
            "--limit",
            &limit.to_string(),
            "--json",
            "name,fullName,url,description,stargazersCount",
        ])
        .output()
        .map_err(|e| format!("gh: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "gh search failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let value: Value = serde_json::from_str(&text).map_err(|e| format!("gh output: {e}"))?;
    if as_json {
        zos_outln!("{}", serde_json::to_string_pretty(&value).unwrap());
        return Ok(());
    }
    let arr = value.as_array().cloned().unwrap_or_default();
    if arr.is_empty() {
        zos_outln!("no repositories found for {query:?}");
        return Ok(());
    }
    for r in &arr {
        let name = r.get("fullName").and_then(Value::as_str).unwrap_or("-");
        let desc = r.get("description").and_then(Value::as_str).unwrap_or("");
        let stars = r.get("stargazersCount").and_then(Value::as_u64).unwrap_or(0);
        let url = r.get("url").and_then(Value::as_str).unwrap_or("");
        zos_outln!("{name}  ★{stars}\n  {desc}\n  {url}");
    }
    Ok(())
}

fn search_live(relay: &str, query: &str, limit: usize, as_json: bool) -> Result<(), String> {
    let url = format!(
        "{}/search?q={}&limit={}",
        relay.trim_end_matches('/'),
        query.replace(' ', "+"),
        limit
    );
    let text = http_text(&url)?;
    let value: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({"raw": text}));
    if as_json {
        zos_outln!("{}", serde_json::to_string_pretty(&value).unwrap());
        return Ok(());
    }
    let count = value.get("count").and_then(Value::as_u64).unwrap_or(0);
    zos_outln!("live search via {} : {} result(s) for {:?}", relay, count, query);
    if let Some(arr) = value.get("results").and_then(Value::as_array) {
        for r in arr {
            let name = r.get("full_name").and_then(Value::as_str).unwrap_or("-");
            let desc = r.get("description").and_then(Value::as_str).unwrap_or("");
            let stars = r.get("stars").and_then(Value::as_u64).unwrap_or(0);
            let src = r.get("source").and_then(Value::as_str).unwrap_or("-");
            zos_outln!("{name}  ★{stars}  [{src}]\n  {desc}");
        }
    }
    Ok(())
}

fn search_cmd(rest: &[String], as_json: bool) -> Result<(), String> {
    let value_flags = ["--limit", "--relay"];
    let words = positional_args(rest, &value_flags);
    let sub = words.first().map(String::as_str).unwrap_or("github");
    match sub {
        "github" | "gh" => {
            let query = words.get(1).map(String::as_str).unwrap_or("zos relay");
            let limit = opt(rest, "--limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(10);
            search_github(query, limit, as_json)
        }
        "live" | "relay" | "cf" => {
            let query = words.get(1).map(String::as_str).unwrap_or("zos relay");
            let limit = opt(rest, "--limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(10);
            let relay = opt(rest, "--relay").unwrap_or("https://solana.solfunmeme.com/relay");
            search_live(relay, query, limit, as_json)
        }
        other => Err(format!("zos search {other}: use github, live")),
    }
}

zos_plugin!(Handle, init, invoke);
