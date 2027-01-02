//! `zos recent` — the newest things, one place per kind: chats, tasks,
//! commits, posts, sites. A plugin: reached through the registry.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use zos_plugin_sdk::{
    command_input, opt, positional_args, public_http, take_output, zos_outln, zos_plugin,
};

const ZOS_PLUGIN_NAME: &str = "recent";
const ZOS_PLUGIN_VERSION: &str = "0.1.0";
const DESCRIPTION: &str = "newest chats, tasks, commits, posts and sites";
const SUBCOMMANDS: &[&str] = &["chats", "tasks", "commits", "posts", "sites"];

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
                json!({ "stderr": format!("zos recent: {error}\n"), "code": 1 }).to_string()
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
    cmd_recent(&parsed.args, parsed.as_json)
}

fn recent_days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn recent_civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn recent_now_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `YYYY-MM-DD` or `YYYY-MM-DDTHH:MM[:SS]` with an optional `Z` or `±HH:MM`
/// offset. A bare date is midnight UTC.
fn recent_parse_iso(text: &str) -> Option<i64> {
    let text = text.trim();
    let bytes = text.as_bytes();
    if bytes.len() < 10 {
        return None;
    }
    let y: i64 = text.get(0..4)?.parse().ok()?;
    let m: u32 = text.get(5..7)?.parse().ok()?;
    let d: u32 = text.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let mut epoch = recent_days_from_civil(y, m, d) * 86400;
    if bytes.len() == 10 {
        return Some(epoch);
    }
    let rest = text.get(11..)?;
    let (clock, offset) = match rest.find(|c| c == 'Z' || c == 'z' || c == '+' || c == '-') {
        Some(i) => (&rest[..i], Some(&rest[i..])),
        None => (rest, None),
    };
    let mut parts = clock.split(':');
    let h: i64 = parts.next()?.parse().ok()?;
    let min: i64 = parts.next().unwrap_or("0").parse().ok()?;
    let sec: i64 = parts.next().unwrap_or("0").parse().ok()?;
    epoch += h * 3600 + min * 60 + sec;
    if let Some(offset) = offset {
        let sign = if offset.starts_with('-') { -1 } else { 1 };
        let body = offset.trim_start_matches(['Z', 'z', '+', '-']);
        if !body.is_empty() {
            let mut parts = body.split(':');
            let oh: i64 = parts.next().unwrap_or("0").parse().ok()?;
            let om: i64 = parts.next().unwrap_or("0").parse().ok()?;
            epoch -= sign * (oh * 3600 + om * 60);
        }
    }
    Some(epoch)
}

/// A paste timestamp `YYYYMMDD_HHMMSS` (UTC).
fn recent_parse_stamp(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() < 15 || bytes[8] != b'_' {
        return None;
    }
    let y: i64 = text.get(0..4)?.parse().ok()?;
    let mo: u32 = text.get(4..6)?.parse().ok()?;
    let d: u32 = text.get(6..8)?.parse().ok()?;
    let h: i64 = text.get(9..11)?.parse().ok()?;
    let mi: i64 = text.get(11..13)?.parse().ok()?;
    let s: i64 = text.get(13..15)?.parse().ok()?;
    Some(recent_days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s)
}

fn recent_epoch_stamp(epoch: i64) -> String {
    let days = epoch.div_euclid(86400);
    let rem = epoch.rem_euclid(86400);
    let (y, m, d) = recent_civil_from_days(days);
    format!(
        "{y:04}{m:02}{d:02}_{:02}{:02}{:02}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn recent_iso_utc(epoch: i64) -> String {
    let days = epoch.div_euclid(86400);
    let rem = epoch.rem_euclid(86400);
    let (y, m, d) = recent_civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// `--since`: `7d`/`24h` relative to now, `YYYY-MM-DD`, `YYYYMMDD_HHMMSS` or
/// an ISO timestamp. Returns the earliest epoch that counts as recent.
fn recent_since(text: &str) -> Result<i64, String> {
    let text = text.trim();
    if let Some(n) = text.strip_suffix('d').and_then(|n| n.parse::<i64>().ok()) {
        return Ok(recent_now_epoch() - n * 86400);
    }
    if let Some(n) = text.strip_suffix('h').and_then(|n| n.parse::<i64>().ok()) {
        return Ok(recent_now_epoch() - n * 3600);
    }
    recent_parse_stamp(text)
        .or_else(|| recent_parse_iso(text))
        .ok_or_else(|| {
            format!(
                "zos recent --since {text}: use 7d, 24h, YYYY-MM-DD, YYYYMMDD_HHMMSS or an ISO time"
            )
        })
}

/// Newest chat sessions: the `chat-meta.json` in every manicode project chat.
fn recent_chats(limit: usize, since: Option<i64>) -> Result<Vec<Value>, String> {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/home/mdupont".to_string());
    let mut roots = vec![format!("{home}/.config/manicode/projects")];
    let theseus = format!("/mnt/data3/kant/theseus/root{home}/.config/manicode/projects");
    if Path::new(&theseus).is_dir() {
        roots.push(theseus);
    }
    let mut rows: Vec<(i64, Value)> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let modified = |path: &Path| -> Option<i64> {
        std::fs::metadata(path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
    };
    for root in roots {
        let Ok(projects) = std::fs::read_dir(&root) else {
            continue;
        };
        for project in projects.flatten() {
            let chats = project.path().join("chats");
            let Ok(sessions) = std::fs::read_dir(&chats) else {
                continue;
            };
            for session in sessions.flatten() {
                let dir = session.path();
                let meta_path = dir.join("chat-meta.json");
                let meta: Value = std::fs::read_to_string(&meta_path)
                    .ok()
                    .and_then(|text| serde_json::from_str(&text).ok())
                    .unwrap_or_else(|| json!({}));
                let epoch = meta
                    .get("messagesMtimeMs")
                    .and_then(|v| v.as_f64().or_else(|| v.as_u64().map(|n| n as f64)))
                    .map(|ms| (ms / 1000.0) as i64)
                    .or_else(|| modified(&meta_path))
                    .or_else(|| modified(&dir))
                    .unwrap_or(0);
                if let Some(cut) = since {
                    if epoch < cut {
                        continue;
                    }
                }
                let project_name = project.file_name().to_str().unwrap_or("").to_string();
                let session_name = session.file_name().to_str().unwrap_or("").to_string();
                // The theseus root keeps another view of the same sessions.
                if !seen.insert(format!("{project_name}/{session_name}")) {
                    continue;
                }
                rows.push((
                    epoch,
                    json!({
                        "kind": "chat",
                        "time": recent_iso_utc(epoch),
                        "time_epoch": epoch,
                        "project": project_name,
                        "session": session_name,
                        "dir": dir.display().to_string(),
                        "first_prompt": meta.get("firstPrompt").and_then(Value::as_str).unwrap_or(""),
                        "messages": meta.get("messageCount").and_then(Value::as_u64).unwrap_or(0),
                    }),
                ));
            }
        }
    }
    rows.sort_by(|a, b| b.0.cmp(&a.0));
    rows.truncate(limit);
    Ok(rows.into_iter().map(|(_, v)| v).collect())
}

/// Newest tasks from the live board (`GET /api/tasks`), newest `opened` first.
fn recent_tasks(limit: usize, since: Option<i64>) -> Result<Vec<Value>, String> {
    let text = public_http("GET", "/api/tasks?limit=500", None)?;
    let value: Value = serde_json::from_str(&text).map_err(|e| format!("/api/tasks: {e}"))?;
    let mut rows: Vec<(i64, String, Value)> = Vec::new();
    for task in value
        .get("tasks")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        let opened = task.get("opened").and_then(Value::as_str).unwrap_or("");
        let epoch = recent_parse_iso(opened).unwrap_or(0);
        if let Some(cut) = since {
            if epoch < cut {
                continue;
            }
        }
        let slug = task.get("slug").and_then(Value::as_str).unwrap_or("").to_string();
        rows.push((
            epoch,
            slug.clone(),
            json!({
                "kind": "task",
                "time": opened,
                "time_epoch": epoch,
                "slug": slug,
                "title": task.get("title").cloned().unwrap_or(Value::Null),
                "priority": task.get("priority").cloned().unwrap_or(Value::Null),
                "status": task.get("status").cloned().unwrap_or(Value::Null),
                "opened": opened,
                "file": task.get("file").cloned().unwrap_or(Value::Null),
            }),
        ));
    }
    rows.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    rows.truncate(limit);
    Ok(rows.into_iter().map(|(_, _, v)| v).collect())
}

/// Newest commits across every git mount the pastebin indexes: `git log -n
/// limit` in each `root` from `/api/git-index`, merged by commit time.
fn recent_commits(limit: usize, since: Option<i64>) -> Result<Vec<Value>, String> {
    let text = public_http("GET", "/api/git-index", None)?;
    let value: Value = serde_json::from_str(&text).map_err(|e| format!("/api/git-index: {e}"))?;
    let mounts = value
        .get("mounts")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let count = limit.to_string();
    let mut rows: Vec<(i64, Value)> = Vec::new();
    for mount in &mounts {
        let root = mount.get("root").and_then(Value::as_str).unwrap_or("");
        let id = mount.get("id").and_then(Value::as_str).unwrap_or("");
        if root.is_empty() || !Path::new(root).is_dir() {
            continue;
        }
        let Ok(out) = std::process::Command::new("git")
            .args([
                "-C",
                root,
                "log",
                "-n",
                &count,
                "--format=%ct%x09%cI%x09%h%x09%s",
            ])
            .output()
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let mut cols = line.splitn(4, '\t');
            let epoch: i64 = cols.next().and_then(|v| v.parse().ok()).unwrap_or(0);
            let time = cols.next().unwrap_or("");
            let hash = cols.next().unwrap_or("");
            let subject = cols.next().unwrap_or("");
            if let Some(cut) = since {
                if epoch < cut {
                    continue;
                }
            }
            rows.push((
                epoch,
                json!({
                    "kind": "commit",
                    "time": time,
                    "time_epoch": epoch,
                    "mount": id,
                    "root": root,
                    "hash": hash,
                    "subject": subject,
                }),
            ));
        }
    }
    rows.sort_by(|a, b| b.0.cmp(&a.0));
    rows.truncate(limit);
    Ok(rows.into_iter().map(|(_, v)| v).collect())
}

/// Newest posts from the paste arrival feed (`GET /api/pastes`).
fn recent_posts(limit: usize, since: Option<i64>) -> Result<Vec<Value>, String> {
    let mut path = format!("/api/pastes?limit={limit}");
    if let Some(cut) = since {
        path.push_str(&format!("&since={}", recent_epoch_stamp(cut)));
    }
    let text = public_http("GET", &path, None)?;
    let value: Value = serde_json::from_str(&text).map_err(|e| format!("/api/pastes: {e}"))?;
    let mut out = Vec::new();
    for mut row in value.as_array().cloned().unwrap_or_default() {
        let stamp = row
            .get("timestamp")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let epoch = recent_parse_stamp(&stamp).unwrap_or(0);
        if let Some(object) = row.as_object_mut() {
            object.insert("kind".into(), json!("post"));
            object.insert("time".into(), json!(stamp));
            object.insert("time_epoch".into(), json!(epoch));
        }
        out.push(row);
        if out.len() >= limit {
            break;
        }
    }
    Ok(out)
}

/// Newest sites: the latest done job per slug in the microsite publish queue.
fn recent_sites(limit: usize, since: Option<i64>) -> Result<Vec<Value>, String> {
    let dir = std::env::var("ZOS_MICROSITE_QUEUE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/mnt/data3/kant/microsite-publish-queue/done"));
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Ok(Vec::new());
    };
    let mut latest: BTreeMap<String, (i64, Value)> = BTreeMap::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        let finished = value
            .get("finished")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let epoch = recent_parse_iso(&finished).unwrap_or(0);
        let slug = value.get("slug").and_then(Value::as_str).unwrap_or("").to_string();
        if slug.is_empty() {
            continue;
        }
        let row = json!({
            "kind": "site",
            "time": finished,
            "time_epoch": epoch,
            "slug": slug,
            "ok": value.get("ok").cloned().unwrap_or(Value::Bool(false)),
            "cf_url": value.get("cf_url").cloned().unwrap_or(Value::Null),
            "version_id": value.get("version_id").cloned().unwrap_or(Value::Null),
            "error": value.get("error").cloned().unwrap_or(Value::Null),
            "job": path.file_name().and_then(|n| n.to_str()).unwrap_or(""),
        });
        match latest.get(&slug) {
            Some((old, _)) if *old >= epoch => {}
            _ => {
                latest.insert(slug, (epoch, row));
            }
        }
    }
    let mut rows: Vec<(i64, Value)> = latest
        .into_values()
        .filter(|(epoch, _)| since.map(|cut| *epoch >= cut).unwrap_or(true))
        .collect();
    rows.sort_by(|a, b| b.0.cmp(&a.0));
    rows.truncate(limit);
    Ok(rows.into_iter().map(|(_, v)| v).collect())
}

const RECENT_KINDS: &[&str] = &["chats", "tasks", "commits", "posts", "sites"];

fn cmd_recent(rest: &[String], as_json: bool) -> Result<(), String> {
    let value_flags = ["--limit", "--since"];
    let words = positional_args(rest, &value_flags);
    let kind = match words.first().map(String::as_str).unwrap_or("all") {
        "" | "all" => "all",
        "chat" | "chats" => "chats",
        "task" | "tasks" => "tasks",
        "commit" | "commits" | "git" => "commits",
        "post" | "posts" => "posts",
        "site" | "sites" => "sites",
        other => {
            return Err(format!(
                "zos recent {other}: use chats, tasks, commits, posts, sites or no kind for all"
            ))
        }
    };
    let limit = opt(rest, "--limit")
        .map(|v| {
            v.parse::<usize>()
                .map_err(|_| format!("zos recent --limit {v}: not a number"))
        })
        .transpose()?
        .unwrap_or(20)
        .max(1);
    let since = opt(rest, "--since").map(recent_since).transpose()?;
    let mut doc = serde_json::Map::new();
    doc.insert("kind".into(), json!(kind));
    doc.insert("limit".into(), json!(limit));
    doc.insert(
        "since".into(),
        match since {
            Some(cut) => json!(recent_iso_utc(cut)),
            None => Value::Null,
        },
    );
    let kinds: Vec<&str> = if kind == "all" {
        RECENT_KINDS.to_vec()
    } else {
        vec![kind]
    };
    let mut plain: Vec<(&str, Vec<Value>, Option<String>)> = Vec::new();
    for k in &kinds {
        let result = match *k {
            "chats" => recent_chats(limit, since),
            "tasks" => recent_tasks(limit, since),
            "commits" => recent_commits(limit, since),
            "posts" => recent_posts(limit, since),
            "sites" => recent_sites(limit, since),
            _ => unreachable!(),
        };
        match result {
            Ok(rows) => {
                doc.insert((*k).to_string(), Value::Array(rows.clone()));
                plain.push((k, rows, None));
            }
            Err(error) => {
                if kind != "all" {
                    return Err(error);
                }
                doc.insert((*k).to_string(), Value::Null);
                doc.insert(format!("{k}_error"), json!(error));
                plain.push((k, Vec::new(), Some(error)));
            }
        }
    }
    if as_json {
        zos_outln!(
            "{}",
            serde_json::to_string_pretty(&Value::Object(doc)).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    for (k, rows, error) in plain {
        if let Some(error) = error {
            zos_outln!("{k}: error: {error}");
            continue;
        }
        if rows.is_empty() {
            zos_outln!("{k}: none");
            continue;
        }
        zos_outln!("{k} ({})", rows.len());
        for row in &rows {
            let field = |key: &str| {
                row.get(key)
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string()
            };
            let line = match k {
                "chats" => format!(
                    "  {}  {}/{}  [{} msgs]  {}",
                    field("time"),
                    field("project"),
                    field("session"),
                    row.get("messages").and_then(Value::as_u64).unwrap_or(0),
                    field("first_prompt"),
                ),
                "tasks" => format!(
                    "  {}  {:<12}  {:<28}  {}",
                    field("time"),
                    field("status"),
                    field("slug"),
                    field("title"),
                ),
                "commits" => format!(
                    "  {}  {}  {:<24}  {}",
                    field("time"),
                    field("hash"),
                    field("mount"),
                    field("subject"),
                ),
                "posts" => format!(
                    "  {}  {:<12}  {}  {}",
                    field("timestamp"),
                    field("author"),
                    field("title"),
                    field("id"),
                ),
                "sites" => format!(
                    "  {}  {:<4}  {:<28}  {}",
                    field("time"),
                    if row.get("ok").and_then(Value::as_bool) == Some(true) {
                        "ok"
                    } else {
                        "FAIL"
                    },
                    field("slug"),
                    field("cf_url"),
                ),
                _ => String::new(),
            };
            zos_outln!("{line}");
        }
    }
    Ok(())
}

zos_plugin!(Handle, init, invoke);
