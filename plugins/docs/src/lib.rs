//! `zos docs` — procedures with a header, or they are not procedures.
//!
//! This is a plugin, not a built-in: `zos docs ...` reaches it through the
//! registry (`commands: {"docs": ...}`), the host dlopens this crate and asks
//! for the `command` operation. The code is the same code the binary used
//! to carry — what changed is where it lives and who loads it.
//!
//! Every line it would have printed is written to the answer instead
//! (`zos_outln!`), so the host decides how the text reaches the terminal.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{json, Value};
use zos_plugin_sdk::{
    home_dir, opt, positional_args, take_output, today, use_stdin_if_dash, zos_out, zos_outln,
    zos_plugin,
};

const ZOS_PLUGIN_NAME: &str = "docs";
const ZOS_PLUGIN_VERSION: &str = "0.1.0";
const DESCRIPTION: &str = "procedures with a header, or they are not procedures";
const DOCS_ENV: &str = "ZOS_DOCS_DIR";

/// The subcommands this plugin answers, as `zos help` lists them.
const SUBCOMMANDS: &[&str] = &["new", "append", "list", "show", "index"];

struct Handle {
    /// The manifest's `config`, kept the way `zos_plugin_init` received it.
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
                // The host reads `stderr` and `code` as a failed command:
                // it prints the message and exits with that status, the
                // way a built-in would have.
                json!({ "stderr": format!("zos docs: {error}\n"), "code": 1 }).to_string()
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

// ---------------------------------------------------------------------------
// docs — procedures with a header, or they are not procedures
// ---------------------------------------------------------------------------

fn docs_dir() -> PathBuf {
    std::env::var(DOCS_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|_| home_dir().join("DOCS"))
}


const POLICIES: [&str; 3] = ["required", "recommended", "reference"];

/// The front-matter block, and the fields a procedure cannot omit. `policy`
/// says whether following it is mandatory; `owner` says who is asked when it is
/// wrong; `applies-to` says where it stops applying. A doc missing those is a
/// note in a directory of procedures.
fn doc_header(
    title: &str,
    slug: &str,
    date: &str,
    owner: &str,
    policy: &str,
    applies_to: &str,
    status: &str,
) -> String {
    format!(
        "---\ntitle: {title}\nslug: {slug}\ndate: {date}\nowner: {owner}\n\
         policy: {policy}\napplies-to: {applies_to}\nstatus: {status}\n---\n"
    )
}

/// `key: value` pairs between the first `---` and the next one. Returns the
/// map and the body that follows the header.
fn parse_front_matter(text: &str) -> (BTreeMap<String, String>, &str) {
    let mut fields = BTreeMap::new();
    let mut lines = text.lines();
    if lines.next().map(str::trim) != Some("---") {
        return (fields, text);
    }
    let mut consumed = "---".len();
    for line in text.lines().skip(1) {
        consumed += 1 + line.len();
        if line.trim() == "---" {
            let body_start = consumed.min(text.len());
            for entry in text.lines().skip(1).take_while(|l| l.trim() != "---") {
                if let Some((key, value)) = entry.split_once(':') {
                    fields.insert(key.trim().to_string(), value.trim().to_string());
                }
            }
            return (fields, &text[body_start..]);
        }
    }
    (BTreeMap::new(), text)
}

#[allow(clippy::too_many_arguments)]
fn cmd_docs_new(
    slug: &str,
    title: Option<&str>,
    policy: &str,
    owner: Option<&str>,
    applies_to: Option<&str>,
    status: &str,
    body: Option<&str>,
) -> Result<(), String> {
    if slug.is_empty()
        || !slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(format!("'{slug}' is not a doc slug (a-z, 0-9, -)"));
    }
    if !POLICIES.contains(&policy) {
        return Err(format!(
            "policy must be one of {}; '{policy}' is not",
            POLICIES.join(", ")
        ));
    }
    let applies_to = applies_to.map(str::trim).filter(|s| !s.is_empty()).ok_or(
        "--applies-to is required: a procedure that does not say where it applies is a note",
    )?;
    let owner = owner
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| std::env::var("USER").ok())
        .unwrap_or_else(|| "unassigned".to_string());
    let title = title.map(str::trim).filter(|s| !s.is_empty()).unwrap_or(slug);
    let date = today()?;

    let dir = docs_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let path = dir.join(format!("{date}-{slug}.md"));
    if path.exists() {
        return Err(format!("{} already exists", path.display()));
    }
    let body = body.unwrap_or("").trim();
    let document = format!(
        "{}\n# {title}\n\n{body}\n",
        doc_header(title, slug, &date, &owner, policy, applies_to, status)
    );
    std::fs::write(&path, document).map_err(|e| format!("{}: {e}", path.display()))?;
    zos_outln!("{}", path.display());
    Ok(())
}

/// Append a dated section to an existing doc and refresh the index. A doc is a
/// record that grows; rewriting it by hand loses the header every reader parses.
fn cmd_docs_append(
    slug: &str,
    heading: Option<&str>,
    body: Option<&str>,
    file: Option<&str>,
) -> Result<(), String> {
    let dir = docs_dir();
    let entries = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let suffix = format!("-{slug}.md");
    let path = entries
        .flatten()
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .map(|name| name.ends_with(&suffix))
                .unwrap_or(false)
        })
        .ok_or_else(|| format!("no doc with slug '{slug}' in {}", dir.display()))?;
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let body = if let Some(from) = file {
        std::fs::read_to_string(from).map_err(|e| format!("{from}: {e}"))?
    } else {
        body.map(str::to_string).unwrap_or_default()
    };
    let body = body.trim();
    if body.is_empty() {
        return Err("zos docs append <slug> --body TEXT|- | --file F: nothing to append".to_string());
    }
    let date = today()?;
    let heading = heading.map(str::trim).filter(|text| !text.is_empty()).unwrap_or(&date);
    let updated = format!("{}\n## {heading}\n\n{body}\n", text.trim_end());
    std::fs::write(&path, updated).map_err(|e| format!("{}: {e}", path.display()))?;
    cmd_docs_index()?;
    zos_outln!("{} (+ {heading})", path.display());
    Ok(())
}

/// Every `.md` in the docs root, its header, and whether it has one.
fn doc_entries() -> Result<Vec<(String, BTreeMap<String, String>)>, String> {
    let dir = docs_dir();
    let entries = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "INDEX.md" {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let (fields, _) = parse_front_matter(&text);
        out.push((name, fields));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn cmd_docs_list(as_json: bool) -> Result<(), String> {
    let entries = doc_entries()?;
    let with = entries.iter().filter(|(_, f)| !f.is_empty()).count();
    if as_json {
        let out: Vec<Value> = entries
            .iter()
            .map(|(name, fields)| {
                json!({
                    "file": name,
                    "title": fields.get("title"),
                    "policy": fields.get("policy"),
                    "owner": fields.get("owner"),
                    "applies_to": fields.get("applies-to"),
                    "date": fields.get("date"),
                    "status": fields.get("status"),
                })
            })
            .collect();
        zos_outln!("{}", serde_json::to_string_pretty(&out).unwrap());
        return Ok(());
    }
    for (name, fields) in &entries {
        if fields.is_empty() {
            zos_outln!("{name}  (no front-matter)");
        } else {
            zos_outln!(
                "{name}  {}  {}",
                fields.get("policy").map(String::as_str).unwrap_or("-"),
                fields.get("applies-to").map(String::as_str).unwrap_or("-")
            );
        }
    }
    zos_outln!(
        "\n{} document(s) in {}: {with} with front-matter, {} without",
        entries.len(),
        docs_dir().display(),
        entries.len() - with
    );
    Ok(())
}

fn cmd_docs_show(name: &str) -> Result<(), String> {
    let dir = docs_dir();
    let candidates = [
        dir.join(name),
        dir.join(format!("{name}.md")),
    ];
    for path in &candidates {
        if let Ok(text) = std::fs::read_to_string(path) {
            zos_out!("{text}");
            return Ok(());
        }
    }
    let entries = doc_entries()?;
    let mut near: Vec<&String> = entries
        .iter()
        .map(|(file, _)| file)
        .filter(|file| file.contains(name))
        .collect();
    near.truncate(10);
    if near.is_empty() {
        return Err(format!("no doc '{name}' in {}", dir.display()));
    }
    if near.len() > 1 {
        return Err(format!(
            "'{name}' matches {}; be more specific: {}",
            near.len(),
            near.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
        ));
    }
    let path = dir.join(near[0]);
    zos_out!("{}", std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?);
    Ok(())
}

/// The index is generated, never hand-edited: a hand-edited index drifts from
/// the directory on the next write, and the point of the header is that the
/// directory can be re-derived from the files alone.
fn cmd_docs_index() -> Result<(), String> {
    let entries = doc_entries()?;
    let date = today()?;
    let with: Vec<&(String, BTreeMap<String, String>)> =
        entries.iter().filter(|(_, f)| !f.is_empty()).collect();
    let without: Vec<&(String, BTreeMap<String, String>)> =
        entries.iter().filter(|(_, f)| f.is_empty()).collect();

    let mut out = format!(
        "# Procedure index\n\nGenerated by `zos docs index` on {date}. {} procedures, {} without \
         front-matter. Regenerate, do not edit.\n",
        entries.len(),
        without.len()
    );
    for policy in POLICIES {
        let mut group: Vec<&(String, BTreeMap<String, String>)> = with
            .iter()
            .copied()
            .filter(|(_, f)| f.get("policy").map(String::as_str) == Some(policy))
            .collect();
        group.sort_by(|a, b| {
            let title = |f: &BTreeMap<String, String>| f.get("title").cloned().unwrap_or_default();
            title(&a.1).cmp(&title(&b.1))
        });
        if group.is_empty() {
            continue;
        }
        out.push_str(&format!("\n## {policy} ({})\n\n", group.len()));
        for (file, fields) in group {
            let title = fields.get("title").map(String::as_str).unwrap_or(file);
            let mut line = format!("- [{title}]({file})");
            if let Some(applies) = fields.get("applies-to") {
                line.push_str(&format!(" — applies to {applies}"));
            }
            if let Some(owner) = fields.get("owner") {
                line.push_str(&format!(" · {owner}"));
            }
            if let Some(status) = fields.get("status") {
                if status != "current" && status != "active" {
                    line.push_str(&format!(" · {status}"));
                }
            }
            out.push_str(&line);
            out.push('\n');
        }
    }
    if !without.is_empty() {
        out.push_str(&format!("\n## Without front-matter ({})\n\n", without.len()));
        for (file, _) in without {
            out.push_str(&format!("- {file}\n"));
        }
    }

    let path = docs_dir().join("INDEX.md");
    std::fs::write(&path, out).map_err(|e| format!("{}: {e}", path.display()))?;
    zos_outln!("{}", path.display());
    Ok(())
}
/// One command, as the host hands it over: `{"command":"docs","args":[...]}`.
/// The parsing is the parsing the built-in had — same flags, same errors —
/// because a plugin that answers `zos docs new` differently from the
/// `zos docs new` people already type is a plugin nobody trusts.
fn command(input: &str) -> Result<(), String> {
    let parsed = zos_plugin_sdk::command_input(input)?;
    let rest = &parsed.args;
    let as_json = parsed.as_json;

    let value_flags = [
        "--title",
        "--policy",
        "--owner",
        "--applies-to",
        "--status",
        "--body",
        "--file",
        "--heading",
    ];
    let words = positional_args(rest, &value_flags);
    let sub = words.first().map(String::as_str).ok_or(
        "zos docs <new|append|list|show|index> [args]\n\n  zos docs new <slug> --applies-to T [--title T] [--policy P] [--owner O] [--status S] [--body TEXT|-]\n  zos docs append <slug> [--heading H] [--body TEXT|-] [--file F]  add a dated section, reindex\n  zos docs list [--json]\n  zos docs show <name>\n  zos docs index",
    )?;
    match sub {
        "new" => {
            let slug = words.get(1).ok_or("zos docs new <slug> --applies-to <target>")?;
            let body = match opt(rest, "--body") {
                Some(body) => Some(use_stdin_if_dash(body)?),
                None => None,
            };
            cmd_docs_new(
                slug,
                opt(rest, "--title"),
                opt(rest, "--policy").unwrap_or("recommended"),
                opt(rest, "--owner"),
                opt(rest, "--applies-to"),
                opt(rest, "--status").unwrap_or("draft"),
                body.as_deref(),
            )
        }
        "append" => {
            let slug = words
                .get(1)
                .ok_or("zos docs append <slug> [--heading H] [--body TEXT|-] [--file F]")?;
            let body = match opt(rest, "--body") {
                Some(body) => Some(use_stdin_if_dash(body)?),
                None => None,
            };
            cmd_docs_append(
                slug,
                opt(rest, "--heading"),
                body.as_deref(),
                opt(rest, "--file"),
            )
        }
        "list" => cmd_docs_list(as_json),
        "show" => {
            let name = words.get(1).ok_or("zos docs show <name>")?;
            cmd_docs_show(name)
        }
        "index" => cmd_docs_index(),
        other => Err(format!(
            "unknown 'zos docs {other}'\n\n  new, append, list, show, index"
        )),
    }
}

zos_plugin!(Handle, init, invoke);

#[cfg(test)]
mod docs_tests {
    use super::*;

    #[test]
    fn front_matter_is_read_from_between_the_rules() {
        let text = "---\ntitle: T\npolicy: required\n---\nbody\n";
        let (fields, body) = parse_front_matter(text);
        assert_eq!(fields.get("title").map(String::as_str), Some("T"));
        assert_eq!(fields.get("policy").map(String::as_str), Some("required"));
        assert_eq!(body.trim(), "body");
    }

    #[test]
    fn text_without_a_header_is_a_note_not_a_procedure() {
        let (fields, body) = parse_front_matter("just text");
        assert!(fields.is_empty());
        assert_eq!(body, "just text");
    }

    #[test]
    fn the_header_carries_every_field_a_reader_parses() {
        let header = doc_header("T", "slug", "2026-01-01", "o", "required", "x", "draft");
        assert!(header.starts_with("---\ntitle: T\n"), "{header}");
        assert!(header.contains("applies-to: x\n"), "{header}");
        assert!(header.ends_with("status: draft\n---\n"), "{header}");
    }
}
