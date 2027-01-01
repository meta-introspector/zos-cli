//! `zos terms` — the vocabulary of the code, extracted one wave at a time.
//!
//! This is a plugin, not a built-in: `zos terms ...` reaches it through the
//! registry (`commands: {"terms": ...}`), the host dlopens this crate and
//! asks for the `command` operation. The extraction is the same extraction
//! the binary used to carry, tests included.
//!
//! Every line it would have printed is written to the answer instead
//! (`zos_outln!`), so the host decides how the text reaches the terminal.

use std::path::{Path, PathBuf};

use serde_json::json;
use zos_plugin_sdk::{
    flag, home_dir, opt, positional_args, take_output, today, zos_outln, zos_plugin, SKIP_DIRS,
};

const ZOS_PLUGIN_NAME: &str = "terms";
const ZOS_PLUGIN_VERSION: &str = "0.1.0";
const DESCRIPTION: &str = "the vocabulary of the code, extracted one wave at a time";

/// The subcommands this plugin answers, as `zos help` lists them.
const SUBCOMMANDS: &[&str] = &["scan", "list", "show", "waves", "index", "load"];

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
                json!({ "stderr": format!("zos terms: {error}\n"), "code": 1 }).to_string()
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
// terms — the vocabulary of the code, extracted one wave at a time
// ---------------------------------------------------------------------------
//
// A wave is one directory scanned once. The read is kept small on purpose: a
// whole tree of code cannot be read in one pass, and the same tree is bigger
// next month, so the unit is a directory and the state is a numbered wave file
// that is never rewritten. `terms list` aggregates the waves, so the index is
// derived and cannot drift from what was actually read — the property the
// docs index also has.

/// Where waves live, unless `ZOS_TERMS_DIR` names another place.
fn terms_dir() -> PathBuf {
    match std::env::var("ZOS_TERMS_DIR") {
        Ok(path) if !path.is_empty() => PathBuf::from(path),
        _ => home_dir().join(".local/share/zos/terms"),
    }
}

/// Extensions read when no `--include` is given: code, not prose. Markdown and
/// JSON flood a vocabulary with English and with data keys, so they are opt-in.
const DEFAULT_TERM_EXTS: &[&str] = &["rs", "nix", "sh", "py", "toml", "lean", "c", "h", "js", "ts"];

/// Syntax words, not terms of the code: a keyword says how the language is
/// spelled, so counting it says nothing about this tree. Deliberately short —
/// `Some`/`Ok`/`Err` and the like are left in, because those are choices.
const KEYWORDS: &[&str] = &[
    "fn", "let", "mut", "pub", "use", "impl", "trait", "struct", "enum", "mod", "crate",
    "super", "self", "match", "if", "else", "loop", "while", "for", "in", "return",
    "break", "continue", "const", "static", "type", "where", "unsafe", "async", "await",
    "move", "ref", "dyn", "extern", "as", "box", "do", "yield", "true", "false",
    "def", "import", "from", "class", "pass", "then", "fi", "esac", "done", "export",
    "local", "function", "echo", "elif", "rec", "with", "inherit", "assert",
];

/// The shape of a term, kept because the three are read differently: a `path`
/// is an address the system serves, a `const` is a name the deployment agrees
/// on, and an `ident` is a name that lives only inside the code.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TermKind {
    Ident,
    Const,
    Path,
}

impl TermKind {
    fn as_str(self) -> &'static str {
        match self {
            TermKind::Ident => "ident",
            TermKind::Const => "const",
            TermKind::Path => "path",
        }
    }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn classify(tok: &str) -> Option<TermKind> {
    if tok.len() < 3 || tok.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if KEYWORDS.contains(&tok) {
        return None;
    }
    let upper = tok.bytes().any(|b| b.is_ascii_uppercase());
    let lower = tok.bytes().any(|b| b.is_ascii_lowercase());
    let has_underscore = tok.contains('_');
    if has_underscore && upper && !lower {
        return Some(TermKind::Const);
    }
    // `__pycache__` and `a__b` are separators, not names.
    if tok.trim_matches('_').is_empty() {
        return None;
    }
    Some(TermKind::Ident)
}

/// The code on a line, without its comment.
///
/// A comment is prose: it says "the tile that the plan names" and would make
/// `the` the most common term in the tree, which measures English, not this
/// code. A comment is dropped before tokenizing, per language family, and a
/// `//` or `#` inside a quote is left alone (`"#fff"`, `"//tile"`).
fn code_only<'a>(line: &'a str, ext: &str) -> &'a str {
    let hash = matches!(ext, "sh" | "py" | "nix" | "toml" | "yml" | "yaml" | "rb");
    let slash = matches!(ext, "rs" | "c" | "h" | "js" | "ts" | "lean" | "css" | "go");
    if hash && line.trim_start().starts_with('#') {
        return "";
    }
    let bytes = line.as_bytes();
    let mut quoted: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match quoted {
            Some(quote) => {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == quote {
                    quoted = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    quoted = Some(b);
                } else if slash && b == b'/' && bytes.get(i + 1) == Some(&b'/') {
                    return &line[..i];
                } else if hash && b == b'#' {
                    return &line[..i];
                }
            }
        }
        i += 1;
    }
    line
}

/// Identifiers in a piece of text. Used for a string literal's contents, so a
/// name written as a string is read: `env::var("KANT_TILE_MOUNTS")` and
/// `mount["plan"]` name the same things the constants do.
fn ident_terms(text: &str) -> Vec<(&str, TermKind)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            let tok = &text[start..i];
            if let Some(kind) = classify(tok) {
                out.push((tok, kind));
            }
            continue;
        }
        i += 1;
    }
    out
}

/// Every term on one line, with the kind it was written as.
///
/// Two shapes are read: identifiers and slashed literals (`"/tile/plan"`). The
/// second is what makes the surface visible — a route is a name this system
/// answers to, and it is written as a string far more often than as a constant.
fn line_terms(line: &str) -> Vec<(&str, TermKind)> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            let tok = &line[start..i];
            if let Some(kind) = classify(tok) {
                out.push((tok, kind));
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            let quote = b;
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && bytes[j] != quote {
                if bytes[j] == b'\\' {
                    j += 1;
                }
                j += 1;
            }
            if j <= bytes.len() {
                let inner = &line[start..j.min(bytes.len())];
                let is_path = inner.len() > 1
                    && inner.starts_with('/')
                    && !inner.contains(char::is_whitespace)
                    && inner.len() < 200;
                if is_path {
                    out.push((inner, TermKind::Path));
                } else {
                    out.extend(ident_terms(inner));
                }
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }
    out
}

/// One term inside one file: first line seen, and how often the file says it.
struct Site {
    line: usize,
    count: u64,
}

struct Term {
    kind: TermKind,
    count: u64,
    sites: std::collections::BTreeMap<String, Site>,
}

fn terms_json_path(wave: usize) -> PathBuf {
    terms_dir().join(format!("wave-{wave}.json"))
}

/// The waves already written, lowest first.
fn existing_waves() -> Result<Vec<(usize, serde_json::Value)>, String> {
    let dir = terms_dir();
    let mut waves = Vec::new();
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(_) => return Ok(waves),
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let number = name
            .strip_prefix("wave-")
            .and_then(|rest| rest.strip_suffix(".json"))
            .and_then(|n| n.parse::<usize>().ok());
        let Some(number) = number else { continue };
        let text = std::fs::read_to_string(entry.path())
            .map_err(|e| format!("{}: {e}", entry.path().display()))?;
        let value: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| format!("{name}: {e}"))?;
        waves.push((number, value));
    }
    waves.sort_by_key(|(number, _)| *number);
    Ok(waves)
}

fn normalize_exts(include: Option<&str>) -> Vec<String> {
    let list: Vec<String> = match include {
        Some(list) => list
            .split(',')
            .map(|ext| ext.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|ext| !ext.is_empty())
            .collect(),
        None => DEFAULT_TERM_EXTS.iter().map(|ext| ext.to_string()).collect(),
    };
    list
}

/// Files under `root` with one of `exts`, skipping build outputs, symlinked
/// directories (a symlink to a parent would never end) and files a wave has
/// already read.
fn walk_code(
    root: &Path,
    exts: &[String],
    skips: &[String],
    already: &std::collections::HashSet<String>,
    limit: usize,
) -> Result<(Vec<(String, PathBuf)>, bool), String> {
    fn visit(
        root: &Path,
        dir: &Path,
        exts: &[String],
        skips: &[String],
        already: &std::collections::HashSet<String>,
        out: &mut Vec<(String, PathBuf)>,
        limit: usize,
    ) -> Result<bool, String> {
        let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let mut children: Vec<std::fs::DirEntry> = entries.flatten().collect();
        children.sort_by_key(|entry| entry.file_name());
        for entry in children {
            if out.len() >= limit {
                return Ok(true);
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(_) => continue,
            };
            if file_type.is_dir() {
                if SKIP_DIRS.contains(&name.as_str())
                    || skips.iter().any(|skip| skip == &name)
                    || name.starts_with('.')
                {
                    continue;
                }
                if visit(root, &entry.path(), exts, skips, already, out, limit)? {
                    return Ok(true);
                }
                continue;
            }
            if !file_type.is_file() {
                continue;
            }
            let matches = name
                .rsplit_once('.')
                .map(|(_, ext)| exts.iter().any(|wanted| wanted == &ext.to_ascii_lowercase()))
                .unwrap_or(false);
            if !matches {
                continue;
            }
            let path = entry.path();
            let relative = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned();
            if already.contains(&relative) {
                continue;
            }
            out.push((relative, path));
        }
        Ok(false)
    }

    let mut out = Vec::new();
    let truncated = visit(root, root, exts, skips, already, &mut out, limit)?;
    Ok((out, truncated))
}

/// `zos terms scan <dir> [--wave N] [--include rs,nix] [--limit-files N]
/// [--out FILE]` — extract one directory into one numbered wave.
fn cmd_terms_scan(
    root_arg: &str,
    wave: Option<usize>,
    include: Option<&str>,
    skip: Option<&str>,
    limit_files: usize,
    out: Option<&str>,
    as_json: bool,
) -> Result<(), String> {
    let root = PathBuf::from(root_arg);
    if !root.is_dir() {
        return Err(format!("{root_arg}: not a directory"));
    }
    let waves = existing_waves()?;
    let wave = wave.unwrap_or_else(|| waves.last().map(|(n, _)| n + 1).unwrap_or(1));
    if wave == 0 {
        return Err("waves start at 1".to_string());
    }
    if waves.iter().any(|(n, _)| *n == wave) {
        return Err(format!(
            "wave {wave} exists; a wave is a record, not a draft — scan into wave {}",
            wave + 1
        ));
    }

    let mut already = std::collections::HashSet::new();
    let mut earlier_terms = std::collections::HashSet::new();
    for (_, previous) in &waves {
        if let Some(files) = previous["files"].as_array() {
            for file in files {
                if let Some(file) = file.as_str() {
                    already.insert(file.to_string());
                }
            }
        }
        if let Some(found) = previous["terms"].as_object() {
            for term in found.keys() {
                earlier_terms.insert(term.clone());
            }
        }
    }

    let exts = normalize_exts(include);
    let skips: Vec<String> = skip
        .map(|list| {
            list.split(',')
                .map(|name| name.trim().to_string())
                .filter(|name| !name.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let (files, truncated) = walk_code(&root, &exts, &skips, &already, limit_files)?;
    if files.is_empty() {
        return Err(format!(
            "{root_arg}: nothing to read ({} extension(s), every file already in an earlier wave)",
            exts.join(",")
        ));
    }

    let mut terms: std::collections::BTreeMap<String, Term> = std::collections::BTreeMap::new();
    let mut read = 0usize;
    let started = std::time::Instant::now();
    for (relative, path) in &files {
        let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        if size > 4 * 1024 * 1024 {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        read += 1;
        let ext = relative
            .rsplit_once('.')
            .map(|(_, ext)| ext.to_ascii_lowercase())
            .unwrap_or_default();
        for (number, line) in text.lines().enumerate() {
            for (term, kind) in line_terms(code_only(line, &ext)) {
                let entry = terms.entry(term.to_string()).or_insert_with(|| Term {
                    kind,
                    count: 0,
                    sites: std::collections::BTreeMap::new(),
                });
                entry.count += 1;
                let site = entry.sites.entry(relative.clone()).or_insert(Site {
                    line: number + 1,
                    count: 0,
                });
                site.count += 1;
            }
        }
    }
    if terms.is_empty() {
        return Err(format!("{root_arg}: {} file(s) read, no terms found", files.len()));
    }

    // The sites are the evidence for a term, and a term can appear in hundreds
    // of files; twelve per wave is enough to find it, and `terms show` prints
    // them all, so the cap only trims the file, not the answer.
    const SITES_PER_TERM: usize = 12;
    let mut found = serde_json::Map::new();
    for (term, entry) in &terms {
        let mut sites = serde_json::Map::new();
        for (file, site) in entry.sites.iter().take(SITES_PER_TERM) {
            sites.insert(
                file.clone(),
                serde_json::json!({ "line": site.line, "count": site.count }),
            );
        }
        found.insert(
            term.clone(),
            serde_json::json!({
                "kind": entry.kind.as_str(),
                "count": entry.count,
                "files": entry.sites.len(),
                "sites": sites,
                "sites_truncated": entry.sites.len() > SITES_PER_TERM,
            }),
        );
    }
    let new_terms = terms.keys().filter(|t| !earlier_terms.contains(*t)).count();
    let document = serde_json::json!({
        "protocol": "zos-terms/1",
        "wave": wave,
        "root": root.display().to_string(),
        "scanned": today()?,
        "extensions": exts,
        "skipped_dirs": skips,
        "files": files.iter().map(|(relative, _)| relative.clone()).collect::<Vec<_>>(),
        "files_read": read,
        "limit_files": limit_files,
        "truncated": truncated,
        "seconds": (started.elapsed().as_secs_f64() * 10.0).round() / 10.0,
        "distinct_terms": terms.len(),
        "occurrences": terms.values().map(|t| t.count).sum::<u64>(),
        "new_terms": new_terms,
        "terms": found,
    });

    let path = match out {
        Some(path) => PathBuf::from(path),
        None => terms_json_path(wave),
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    std::fs::write(
        &path,
        serde_json::to_string_pretty(&document).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("{}: {e}", path.display()))?;

    if as_json {
        zos_outln!(
            "{}",
            serde_json::to_string_pretty(&document).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    zos_outln!(
        "wave {wave}: {} files read under {} ({} term(s), {} new, {} occurrence(s)) in {}s",
        read,
        root_arg,
        terms.len(),
        new_terms,
        document["occurrences"],
        document["seconds"],
    );
    if truncated {
        zos_outln!("  stopped at --limit-files {limit_files}; the rest belongs to wave {}", wave + 1);
    }
    zos_outln!("  {}", path.display());
    Ok(())
}

/// `zos terms waves` — what has been read, and what the next wave is.
fn cmd_terms_waves(as_json: bool) -> Result<(), String> {
    let waves = existing_waves()?;
    if as_json {
        let list: Vec<serde_json::Value> = waves
            .iter()
            .map(|(number, value)| {
                serde_json::json!({
                    "wave": number,
                    "root": value["root"],
                    "scanned": value["scanned"],
                    "files_read": value["files_read"],
                    "distinct_terms": value["distinct_terms"],
                    "occurrences": value["occurrences"],
                    "new_terms": value["new_terms"],
                    "truncated": value["truncated"],
                })
            })
            .collect();
        zos_outln!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "dir": terms_dir().display().to_string(),
                "next_wave": waves.last().map(|(n, _)| n + 1).unwrap_or(1),
                "waves": list,
            }))
            .map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    if waves.is_empty() {
        zos_outln!("no waves yet under {}", terms_dir().display());
        zos_outln!("next: zos terms scan <dir> --wave 1");
        return Ok(());
    }
    let mut total_files = 0u64;
    for (number, value) in &waves {
        let files = value["files_read"].as_u64().unwrap_or(0);
        total_files += files;
        zos_outln!(
            "wave {number}: {files} file(s) · {} term(s) · {} new · {} — {}",
            value["distinct_terms"],
            value["new_terms"],
            value["root"].as_str().unwrap_or("?"),
            value["scanned"].as_str().unwrap_or("?"),
        );
    }
    let distinct = terms_list_aggregate(&waves).len();
    zos_outln!(
        "\n{} wave(s), {total_files} file(s), {distinct} distinct term(s); next wave {}",
        waves.len(),
        waves.last().map(|(n, _)| n + 1).unwrap_or(1)
    );
    Ok(())
}

/// A term with its counts summed over the waves.
struct Aggregate {
    term: String,
    kind: &'static str,
    count: u64,
    files: u64,
    waves: Vec<usize>,
}

fn terms_list_aggregate(waves: &[(usize, serde_json::Value)]) -> Vec<Aggregate> {
    let mut by_term: std::collections::BTreeMap<String, Aggregate> = std::collections::BTreeMap::new();
    for (number, value) in waves {
        let Some(found) = value["terms"].as_object() else {
            continue;
        };
        for (term, entry) in found {
            let kind = match entry["kind"].as_str().unwrap_or("ident") {
                "const" => "const",
                "path" => "path",
                _ => "ident",
            };
            let count = entry["count"].as_u64().unwrap_or(0);
            let files = entry["files"].as_u64().unwrap_or(0);
            let aggregate = by_term.entry(term.clone()).or_insert(Aggregate {
                term: term.clone(),
                kind,
                count: 0,
                files: 0,
                waves: Vec::new(),
            });
            aggregate.count += count;
            aggregate.files += files;
            aggregate.waves.push(*number);
        }
    }
    let mut list: Vec<Aggregate> = by_term.into_values().collect();
    list.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.term.cmp(&b.term)));
    list
}

/// `zos terms list [--wave N] [--limit N] [--min N]` — the terms, most used first.
fn cmd_terms_list(wave: Option<usize>, limit: usize, minimum: u64, as_json: bool) -> Result<(), String> {
    let waves = existing_waves()?;
    if waves.is_empty() {
        return Err("no waves yet: zos terms scan <dir> --wave 1".to_string());
    }
    let selected: Vec<(usize, serde_json::Value)> = match wave {
        Some(number) => {
            let found: Vec<(usize, serde_json::Value)> =
                waves.iter().filter(|(n, _)| *n == number).cloned().collect();
            if found.is_empty() {
                return Err(format!("no wave {number}"));
            }
            found
        }
        None => waves.clone(),
    };
    let mut list = terms_list_aggregate(&selected);
    let total = list.len();
    list.retain(|entry| entry.count >= minimum);
    let shown = list.len().min(limit);
    if as_json {
        let out: Vec<serde_json::Value> = list
            .iter()
            .take(limit)
            .map(|entry| {
                serde_json::json!({
                    "term": entry.term,
                    "kind": entry.kind,
                    "count": entry.count,
                    "files": entry.files,
                    "waves": entry.waves,
                })
            })
            .collect();
        zos_outln!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "protocol": "zos-terms/1",
                "waves": selected.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
                "distinct": total,
                "shown": shown,
                "terms": out,
            }))
            .map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    let width = list.iter().take(limit).map(|e| e.term.chars().count()).max().unwrap_or(0);
    zos_outln!("{:<width$}  {:<5}  {:>7}  {:>5}  waves", "term", "kind", "count", "files");
    for entry in list.iter().take(limit) {
        zos_outln!(
            "{:<width$}  {:<5}  {:>7}  {:>5}  {}",
            entry.term,
            entry.kind,
            entry.count,
            entry.files,
            entry
                .waves
                .iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
    }
    zos_outln!(
        "\n{shown} of {total} distinct term(s) shown{}",
        if total > shown { "; --limit N for more" } else { "" }
    );
    Ok(())
}

/// `zos terms show <term>` — every wave that saw the term, and where.
fn cmd_terms_show(term: &str, as_json: bool) -> Result<(), String> {
    let waves = existing_waves()?;
    let mut hits = Vec::new();
    let mut kind = None;
    let mut total = 0u64;
    for (number, value) in &waves {
        let Some(entry) = value["terms"].get(term) else {
            continue;
        };
        kind = entry["kind"].as_str().map(str::to_string).or(kind);
        let count = entry["count"].as_u64().unwrap_or(0);
        total += count;
        let mut sites: Vec<serde_json::Value> = Vec::new();
        if let Some(found) = entry["sites"].as_object() {
            for (file, site) in found {
                sites.push(serde_json::json!({
                    "file": file,
                    "line": site["line"],
                    "count": site["count"],
                }));
            }
        }
        hits.push(serde_json::json!({
            "wave": number,
            "root": value["root"],
            "count": count,
            "sites": sites,
        }));
    }
    if hits.is_empty() {
        return Err(format!("{term}: not in any wave ({} scanned)", waves.len()));
    }
    if as_json {
        zos_outln!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "term": term,
                "kind": kind,
                "count": total,
                "waves": hits,
            }))
            .map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    zos_outln!("{term}  ({}, {total} occurrence(s))", kind.unwrap_or_else(|| "?".into()));
    for hit in &hits {
        zos_outln!(
            "\nwave {} of {} — {} occurrence(s)",
            hit["wave"],
            hit["root"].as_str().unwrap_or("?"),
            hit["count"]
        );
        if let Some(sites) = hit["sites"].as_array() {
            for site in sites {
                zos_outln!(
                    "  {}:{}",
                    site["file"].as_str().unwrap_or("?"),
                    site["line"]
                );
            }
        }
    }
    Ok(())
}

/// `zos terms index [--out FILE]` — the readable report over every wave.
/// Generated like the docs index: the waves are the record, this is a view.
fn cmd_terms_index(out: Option<&str>) -> Result<(), String> {
    let waves = existing_waves()?;
    if waves.is_empty() {
        return Err("no waves yet: zos terms scan <dir> --wave 1".to_string());
    }
    let date = today()?;
    let aggregate = terms_list_aggregate(&waves);
    let mut text = format!(
        "# The vocabulary of our code\n\nGenerated by `zos terms index` on {date} from {} \
         wave(s): {} distinct terms, {} occurrences. Regenerate, do not edit.\n",
        waves.len(),
        aggregate.len(),
        aggregate.iter().map(|e| e.count).sum::<u64>()
    );
    for (number, value) in &waves {
        text.push_str(&format!(
            "\n## Wave {number}\n\n{} — {} file(s) read, {} term(s), {} new, scanned {}\n",
            value["root"].as_str().unwrap_or("?"),
            value["files_read"],
            value["distinct_terms"],
            value["new_terms"],
            value["scanned"].as_str().unwrap_or("?")
        ));
        if value["truncated"].as_bool() == Some(true) {
            text.push_str("\nStopped at `--limit-files`; the remainder is a later wave.\n");
        }
    }
    for kind in ["path", "const", "ident"] {
        let group: Vec<&Aggregate> = aggregate.iter().filter(|e| e.kind == kind).collect();
        if group.is_empty() {
            continue;
        }
        text.push_str(&format!("\n## {kind} terms ({})\n\n", group.len()));
        for entry in group.iter().take(200) {
            text.push_str(&format!(
                "- `{}` — {} occurrence(s) in {} file(s), wave {}\n",
                entry.term,
                entry.count,
                entry.files,
                entry
                    .waves
                    .iter()
                    .map(|n| n.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        if group.len() > 200 {
            text.push_str(&format!("\n… {} more; `zos terms list --limit N`\n", group.len() - 200));
        }
    }
    let path = match out {
        Some(path) => PathBuf::from(path),
        None => terms_dir().join("index.md"),
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    zos_outln!("{}", path.display());
    Ok(())
}

/// Percent-encode everything a URL path cannot carry literally, keeping `/`
/// because a block path is a path. The shmem server decodes the whole block
/// path, so a term that is itself a path (`src/tile.rs`) stays one.
fn percent_encode_block_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn percent_encode_query(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// One `POST /block/<path>` to the shmem HTTP face, over a plain socket.
///
/// A vocabulary is thousands of small blocks; a curl process per block would
/// dominate the run. The server speaks HTTP/1.0 one request per connection, so
/// this is the whole client: connect, write, read to close, parse the status.
fn shmem_put(base: &str, path: &str, description: &str, body: &str) -> Result<String, String> {
    use std::io::{Read, Write};
    let authority = base
        .strip_prefix("http://")
        .ok_or_else(|| format!("{base}: only http:// is supported"))?;
    let mut stream = std::net::TcpStream::connect(authority)
        .map_err(|e| format!("{base}: {e}"))?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(30)));
    let target = format!(
        "/block/{}?description={}",
        percent_encode_block_path(path),
        percent_encode_query(description)
    );
    let request = format!(
        "POST {target} HTTP/1.0\r\nHost: {authority}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .and_then(|_| stream.write_all(body.as_bytes()))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("{path}: {e}"))?;
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .map_err(|e| format!("{path}: {e}"))?;
    let status = response.lines().next().unwrap_or("");
    if !status.contains(" 200") {
        let detail = response.split("\r\n\r\n").nth(1).unwrap_or("").trim();
        return Err(format!("{path}: {status} {detail}"));
    }
    let payload = response.split("\r\n\r\n").nth(1).unwrap_or("").trim();
    let cid: serde_json::Value = serde_json::from_str(payload)
        .map_err(|e| format!("{path}: unreadable reply {payload:?}: {e}"))?;
    cid["cid"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| format!("{path}: reply has no cid: {payload}"))
}

fn shmem_url() -> String {
    match std::env::var("ZOS_SHMEM_URL") {
        Ok(url) if !url.trim().is_empty() => url.trim().trim_end_matches('/').to_string(),
        _ => "http://127.0.0.1:8155".to_string(),
    }
}

/// `zos terms load` — put the vocabulary into the IPLD CAR shmem store.
///
/// Each wave becomes a header block plus one block per term, so the flat list
/// of 35 000 names becomes a hierarchy the diagonalize tile can read:
/// `terms/wave-1/ident/plan`. A block's CID is derived from its path and
/// content, so loading the same wave twice rewrites nothing.
struct ShmemBlock {
    path: String,
    description: String,
    body: String,
}

fn cmd_terms_load(
    wave: Option<usize>,
    url: Option<&str>,
    prefix: &str,
    limit_terms: usize,
    threads: usize,
    dry_run: bool,
) -> Result<(), String> {
    let waves = existing_waves()?;
    if waves.is_empty() {
        return Err("no waves yet: zos terms scan <dir> --wave 1".to_string());
    }
    let selected: Vec<&(usize, serde_json::Value)> = waves
        .iter()
        .filter(|(number, _)| wave.map(|wanted| *number == wanted).unwrap_or(true))
        .collect();
    if selected.is_empty() {
        return Err(format!(
            "wave {} does not exist; zos terms waves lists {}",
            wave.unwrap_or(0),
            waves.iter().map(|(n, _)| n.to_string()).collect::<Vec<_>>().join(",")
        ));
    }
    let base = url.map(str::to_string).unwrap_or_else(shmem_url);
    let prefix = prefix.trim_matches('/');
    let mut pending: Vec<ShmemBlock> = Vec::new();

    for (number, value) in selected {
        let root = value["root"].as_str().unwrap_or("?");
        let Some(terms) = value["terms"].as_object() else {
            return Err(format!("wave {number}: no terms object"));
        };

        let mut header = value.clone();
        if let Some(object) = header.as_object_mut() {
            object.remove("terms");
            object.insert("term_count".to_string(), serde_json::json!(terms.len()));
        }
        pending.push(ShmemBlock {
            path: format!("{prefix}/wave-{number}"),
            description: format!(
                "terms wave {number}: {root}, {} file(s), {} term(s)",
                value["files_read"],
                terms.len()
            ),
            body: serde_json::to_string_pretty(&header).map_err(|e| e.to_string())?,
        });

        for (index, (term, entry)) in terms.iter().enumerate() {
            if index >= limit_terms {
                break;
            }
            let kind = entry["kind"].as_str().unwrap_or("ident");
            let leaf = term.trim_start_matches('/');
            if leaf.is_empty() {
                continue;
            }
            let body = serde_json::json!({
                "protocol": "zos-terms-term/1",
                "term": term,
                "kind": kind,
                "wave": number,
                "root": root,
                "count": entry["count"],
                "files": entry["files"],
                "sites": entry["sites"].clone(),
                "sites_truncated": entry["sites_truncated"].clone(),
            });
            pending.push(ShmemBlock {
                path: format!("{prefix}/wave-{number}/{kind}/{leaf}"),
                description: format!(
                    "{term} ({kind}) wave {number}: {} occurrence(s) in {} file(s)",
                    entry["count"], entry["files"]
                ),
                body: serde_json::to_string(&body).map_err(|e| e.to_string())?,
            });
        }
    }

    if dry_run {
        for block in pending.iter().take(20) {
            zos_outln!("{} ({} bytes)", block.path, block.body.len());
        }
        zos_outln!("would load {} block(s) into {base}, prefix {prefix}/", pending.len());
        return Ok(());
    }

    // The store loop answers a queued write promptly only while it is busy;
    // one sequential client spends its time in the loop's 50 ms poll. Several
    // writers in flight keep the queue fed without changing the wire protocol.
    let started = std::time::Instant::now();
    let pending = std::sync::Arc::new(pending);
    let next = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let errors = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let threads = threads.max(1).min(pending.len().max(1));
    let mut handles = Vec::new();
    for _ in 0..threads {
        let pending = std::sync::Arc::clone(&pending);
        let next = std::sync::Arc::clone(&next);
        let errors = std::sync::Arc::clone(&errors);
        let base = base.clone();
        handles.push(std::thread::spawn(move || loop {
            let index = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if index >= pending.len() {
                break;
            }
            let block = &pending[index];
            if let Err(error) = shmem_put(&base, &block.path, &block.description, &block.body) {
                errors.lock().unwrap().push(error);
            }
        }));
    }
    for handle in handles {
        handle.join().map_err(|_| "loader thread panicked".to_string())?;
    }
    let failures = errors.lock().unwrap();
    if !failures.is_empty() {
        for error in failures.iter().take(10) {
            eprintln!("FAILED {error}");
        }
        return Err(format!(
            "{} of {} block(s) failed",
            failures.len(),
            pending.len()
        ));
    }
    zos_outln!(
        "loaded {} block(s) into {base} in {}s with {threads} writer(s)",
        pending.len(),
        started.elapsed().as_secs_f64().round() as u64
    );
    zos_outln!("  prefix {prefix}/");
    Ok(())
}

/// One command, as the host hands it over: `{"command":"terms","args":[...]}`.
/// The parsing is the parsing the built-in had — same flags, same errors —
/// because a plugin that answers `zos terms scan` differently from the
/// `zos terms scan` people already type is a plugin nobody trusts.
fn command(input: &str) -> Result<(), String> {
    let parsed = zos_plugin_sdk::command_input(input)?;
    let rest = &parsed.args;
    let as_json = parsed.as_json;

    let value_flags = [
        "--wave",
        "--include",
        "--skip",
        "--limit-files",
        "--limit",
        "--limit-terms",
        "--min",
        "--out",
        "--url",
        "--prefix",
        "--threads",
    ];
    let words = positional_args(rest, &value_flags);
    let sub = words.first().map(String::as_str).ok_or(
        "zos terms <scan|list|show|waves|index|load> [args]\n\n  zos terms scan <dir> [--wave N] [--include rs,nix] [--limit-files N]\n  zos terms list [--wave N] [--limit N] [--min N] [--json]\n  zos terms show <term> [--json]\n  zos terms waves [--json]\n  zos terms index [--out FILE]\n  zos terms load [--wave N] [--url URL] [--prefix P] [--limit-terms N] [--threads N] [--dry-run]",
    )?;
    let number = |name: &str| zos_plugin_sdk::number::<usize>(rest, name);
    match sub {
        "scan" => {
            let root = words.get(1).ok_or("zos terms scan <dir> [--wave N]")?;
            let limit_files = number("--limit-files")?.unwrap_or(20_000);
            cmd_terms_scan(
                root,
                number("--wave")?,
                opt(rest, "--include"),
                opt(rest, "--skip"),
                limit_files,
                opt(rest, "--out"),
                as_json,
            )
        }
        "list" => {
            let limit = number("--limit")?.unwrap_or(40);
            let minimum = number("--min")?.unwrap_or(1) as u64;
            cmd_terms_list(number("--wave")?, limit, minimum, as_json)
        }
        "show" => {
            let term = words.get(1).ok_or("zos terms show <term>")?;
            cmd_terms_show(term, as_json)
        }
        "waves" => cmd_terms_waves(as_json),
        "index" => cmd_terms_index(opt(rest, "--out")),
        "load" => cmd_terms_load(
            number("--wave")?,
            opt(rest, "--url"),
            opt(rest, "--prefix").unwrap_or("terms"),
            number("--limit-terms")?.unwrap_or(usize::MAX),
            number("--threads")?.unwrap_or(8),
            flag(rest, "--dry-run"),
        ),
        other => Err(format!(
            "unknown 'zos terms {other}'\n\n  scan, list, show, waves, index, load"
        )),
    }
}

zos_plugin!(Handle, init, invoke);


#[cfg(test)]
mod terms_tests {
    use super::{classify, line_terms, walk_code, TermKind};

    /// A term is a name the code chose, and a route is one too: the surface is
    /// written as a string more often than as a constant, so both are read.
    #[test]
    fn reads_idents_consts_and_routes() {
        let line = r#"let provider_kind = mount["KANT_TILE_MOUNTS"]; get("/tile/plan/api/state")"#;
        let found: Vec<(&str, TermKind)> = line_terms(line);
        let terms: Vec<&str> = found.iter().map(|(term, _)| *term).collect();
        assert!(terms.contains(&"provider_kind"));
        assert!(terms.contains(&"KANT_TILE_MOUNTS"));
        assert!(terms.contains(&"/tile/plan/api/state"));
        assert_eq!(
            found.iter().find(|(t, _)| *t == "KANT_TILE_MOUNTS").map(|(_, k)| *k),
            Some(TermKind::Const)
        );
        assert_eq!(
            found.iter().find(|(t, _)| *t == "/tile/plan/api/state").map(|(_, k)| *k),
            Some(TermKind::Path)
        );
    }

    /// A keyword says how the language is spelled; counting it says nothing
    /// about this tree. Two-character fragments and bare numbers are noise.
    #[test]
    fn drops_keywords_and_noise() {
        assert_eq!(classify("fn"), None);
        assert_eq!(classify("self"), None);
        assert_eq!(classify("ab"), None);
        assert_eq!(classify("1234"), None);
        assert_eq!(classify("__"), None);
        assert_eq!(classify("tile"), Some(TermKind::Ident));
    }

    /// A comment is prose and a quote is not: `//` in a url and `#` in a colour
    /// survive, while a trailing comment does not.
    #[test]
    fn drops_comments_but_not_quotes() {
        use super::code_only;
        assert_eq!(code_only("let a = 1; // the tile", "rs"), "let a = 1; ");
        assert_eq!(code_only("# the tile", "sh"), "");
        assert_eq!(code_only("x=\"#fff\" # note", "sh"), "x=\"#fff\" ");
        assert_eq!(code_only("get(\"//tile\") // note", "rs"), "get(\"//tile\") ");
        assert_eq!(code_only("the plain line", "rs"), "the plain line");
    }

    /// A string with spaces in it is a sentence, not a route.
    #[test]
    fn a_route_has_no_whitespace() {
        let found = line_terms(r#"x("/not a route")"#);
        assert!(found.iter().all(|(_, kind)| *kind != TermKind::Path));
    }

    /// A wave does not read a file an earlier wave already read, and a build
    /// directory is not code.
    #[test]
    fn skips_build_output_and_earlier_files() {
        let root = std::env::temp_dir().join(format!("zos-terms-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("target/release")).unwrap();
        std::fs::write(root.join("src/a.rs"), "pub fn a() {}").unwrap();
        std::fs::write(root.join("target/release/b.rs"), "pub fn b() {}").unwrap();
        let exts = vec!["rs".to_string()];
        let (files, truncated) = walk_code(&root, &exts, &[], &Default::default(), 100).unwrap();
        let names: Vec<&str> = files.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, vec!["src/a.rs"]);
        assert!(!truncated);

        let mut already = std::collections::HashSet::new();
        already.insert("src/a.rs".to_string());
        let (files, _) = walk_code(&root, &exts, &[], &already, 100).unwrap();
        assert!(files.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }
}
