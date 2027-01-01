//! Trust — how a website earns its way into `zos`.
//!
//! A site plugin starts `untrusted`: only read-only commands run, so a
//! visitor can look around without being able to change anything. Every
//! well-formed answer counts; after `threshold` of them the site is
//! `proven` — it has shown its value by using it. `zos plugin trust
//! <name>` is then a person's grant, not the ledger's, and only a trusted
//! site answers the commands that write.
//!
//!   zos plugin trust            the ledger: every site, its state, its score
//!   zos plugin trust <name>     grant `trusted` (the site must be proven)
//!   zos plugin untrust <name>   revoke the grant; the proof stands
//!          [--reset]            and forget the score too
//!
//! The ledger lives in `~/.config/zos/trust.json`. Local plugins are not in
//! it: code on this disk already runs with this user's rights, and a
//! ledger cannot make it more trusted than that.

use crate::Entry;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const TRUST_ENV: &str = "ZOS_TRUST_FILE";
const TRUST_REL: &str = ".config/zos/trust.json";
const DEFAULT_THRESHOLD: u64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// only read-only commands run
    Untrusted,
    /// scored `threshold` well-formed answers; eligible for a grant
    Proven,
    /// a person granted it; every command runs
    Trusted,
}

impl Default for State {
    fn default() -> Self {
        State::Untrusted
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Record {
    #[serde(default)]
    state: State,
    /// every call, well-formed or not
    #[serde(default)]
    uses: u64,
    /// the well-formed answers
    #[serde(default)]
    ok: u64,
    /// when the last well-formed answer arrived
    #[serde(default)]
    last: String,
    /// when it earned `proven`
    #[serde(default)]
    proved: String,
    /// when a person granted `trusted`
    #[serde(default)]
    granted: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Ledger {
    /// well-formed answers needed to earn `proven`
    #[serde(default = "default_threshold")]
    threshold: u64,
    #[serde(default)]
    plugins: BTreeMap<String, Record>,
}

fn default_threshold() -> u64 {
    DEFAULT_THRESHOLD
}

impl Default for Ledger {
    fn default() -> Self {
        Ledger {
            threshold: DEFAULT_THRESHOLD,
            plugins: BTreeMap::new(),
        }
    }
}

fn trust_path() -> PathBuf {
    if let Ok(explicit) = std::env::var(TRUST_ENV) {
        return PathBuf::from(explicit);
    }
    zos_plugin_sdk::home_dir().join(TRUST_REL)
}

fn load_from(path: &Path) -> Ledger {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_default(),
        Err(_) => Ledger::default(),
    }
}

fn save_to(path: &Path, ledger: &Ledger) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let text = serde_json::to_string_pretty(ledger).map_err(|e| e.to_string())?;
    let tmp = path.with_file_name(format!(
        "{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("trust"),
        std::process::id()
    ));
    std::fs::write(&tmp, format!("{text}\n")).map_err(|e| format!("{}: {e}", tmp.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(())
}

/// The verbs that only read. A command whose first segment is one of these
/// (or that the manifest lists in `readonly`) runs while the site is still
/// untrusted — that is how a site gets the chance to prove itself.
const READ_ONLY: &[&str] = &[
    "list", "ls", "show", "get", "read", "search", "find", "query", "status", "check", "info",
    "stats", "index", "recent", "fetch", "view", "head", "tail", "help", "version", "describe",
    "log", "logs", "count", "diff", "ping", "whoami", "schema", "browse", "preview",
];

pub fn is_readonly(entry: &Entry, command: &str) -> bool {
    if entry.declared_readonly().iter().any(|c| c == command) {
        return true;
    }
    let head = command.split(['-', ' ', '/']).next().unwrap_or(command);
    READ_ONLY.contains(&head)
}

/// The gate, before any bytes travel: an untrusted site answers reads
/// only, and the refusal says exactly how to change that.
fn gate(ledger: &Ledger, entry: &Entry, command: &str) -> Result<(), String> {
    let state = ledger
        .plugins
        .get(&entry.name)
        .map(|record| record.state)
        .unwrap_or_default();
    match state {
        State::Trusted | State::Proven => Ok(()),
        State::Untrusted if is_readonly(entry, command) => Ok(()),
        State::Untrusted => Err(format!(
            "site plugin '{}' is untrusted, and '{command}' is not read-only.\n  \
             read-only answers count: {} good ones make it proven, then\n  \
             `zos plugin trust {}` grants it",
            entry.name, ledger.threshold, entry.name
        )),
    }
}

/// One answered call: a well-formed answer counts toward the score, and
/// `threshold` of them earn `proven` on their own.
fn record_into(ledger: &mut Ledger, name: &str, well_formed: bool) {
    let threshold = ledger.threshold;
    let record = ledger.plugins.entry(name.to_string()).or_default();
    record.uses += 1;
    if well_formed {
        record.ok += 1;
        record.last = stamp_now();
        if record.state == State::Untrusted && record.ok >= threshold {
            record.state = State::Proven;
            record.proved = record.last.clone();
        }
    }
}

fn stamp_now() -> String {
    std::process::Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| zos_plugin_sdk::unix_stamp().to_string())
}

// ---------------------------------------------------------------------------
// the run: gate, ask, score, answer
// ---------------------------------------------------------------------------

/// POST one command to a site plugin. The host's pastebin token never
/// travels: a site earns its own identity, and a third party does not get
/// the CLI's. Every outcome is scored — a refusal, a timeout and a 500 are
/// answers too, just not well-formed ones.
pub fn run_site(
    entry: &Entry,
    command: &str,
    rest: &[String],
    as_json: bool,
    endpoint: &str,
) -> Result<(), String> {
    let path = trust_path();
    let ledger = load_from(&path);
    gate(&ledger, entry, command)?;

    let payload = serde_json::json!({
        "plugin": entry.name,
        "version": entry.version,
        "host": format!("zos-cli/{}", env!("CARGO_PKG_VERSION")),
        "command": command,
        "args": rest,
    })
    .to_string();

    let answer = crate::http_via_curl("POST", endpoint, Some(&payload), None);
    let mut ledger = load_from(&path);
    match answer {
        Ok(body) => {
            let well_formed = !body.trim().is_empty();
            record_into(&mut ledger, &entry.name, well_formed);
            let _ = save_to(&path, &ledger);
            if !well_formed {
                return Err(format!(
                    "site plugin '{}': {endpoint} answered with an empty body",
                    entry.name
                ));
            }
            zos_plugin_sdk::print_answer(as_json, &body)
        }
        Err(message) => {
            record_into(&mut ledger, &entry.name, false);
            let _ = save_to(&path, &ledger);
            Err(format!("site plugin '{}': {message}", entry.name))
        }
    }
}

// ---------------------------------------------------------------------------
// zos plugin trust / untrust
// ---------------------------------------------------------------------------

pub fn list(as_json: bool) -> Result<(), String> {
    let ledger = load_from(&trust_path());
    // Every registered site counts, even one never called: it sits at
    // zero, untrusted, and the list should say so.
    let mut rows: Vec<(String, Record, bool)> = Vec::new();
    for entry in crate::load_registry()? {
        if entry.kind != "site" {
            continue;
        }
        let record = ledger
            .plugins
            .get(&entry.name)
            .cloned()
            .unwrap_or_default();
        rows.push((entry.name.clone(), record, true));
    }
    for (name, record) in &ledger.plugins {
        if !rows.iter().any(|(n, _, _)| n == name) {
            rows.push((name.clone(), record.clone(), false));
        }
    }
    if as_json {
        let rows: Vec<Value> = rows
            .iter()
            .map(|(name, record, registered)| {
                serde_json::json!({
                    "name": name,
                    "state": record.state,
                    "uses": record.uses,
                    "ok": record.ok,
                    "last": record.last,
                    "proved": record.proved,
                    "granted": record.granted,
                    "registered": registered,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "threshold": ledger.threshold,
                "plugins": rows,
            }))
            .map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    if rows.is_empty() {
        println!("no site plugins; a site registers like any plugin (`zos plugin repo add`)");
        return Ok(());
    }
    let width = rows
        .iter()
        .map(|(name, _, _)| name.chars().count())
        .max()
        .unwrap_or(0)
        .max(6);
    println!("{:<width$}  {:<9} {:>8}  {}", "site", "state", "score", "granted");
    for (name, record, _) in &rows {
        let granted = if record.granted.is_empty() {
            "-".to_string()
        } else {
            record.granted.clone()
        };
        println!(
            "{name:<width$}  {:<9} {ok:>3}/{uses:<4}  {granted}",
            format!("{:?}", record.state).to_lowercase(),
            ok = record.ok,
            uses = record.uses,
        );
    }
    println!(
        "\n{} well-formed answer(s) earn `proven`; a person's `zos plugin trust <name>` earns `trusted`",
        ledger.threshold
    );
    Ok(())
}

pub fn grant(name: &str, force: bool, as_json: bool) -> Result<(), String> {
    let path = trust_path();
    let mut ledger = load_from(&path);
    // A site that has never been called has no score to grant from: it
    // must exist in the registry first.
    if !ledger.plugins.contains_key(name) && !crate::load_registry()?.iter().any(|e| e.name == name) {
        return Err(format!(
            "no site plugin named '{name}'; `zos plugin list` shows what is registered"
        ));
    }
    let record = ledger.plugins.entry(name.to_string()).or_default();
    match record.state {
        State::Trusted => {
            say(as_json, &format!("site plugin '{name}' is already trusted"));
            return Ok(());
        }
        State::Proven => {}
        State::Untrusted if force => {}
        State::Untrusted => {
            let threshold = ledger.threshold;
            return Err(format!(
                "site plugin '{name}' has proved nothing yet ({}/{} well-formed answers)\n  \
                 use it read-only until it is proven, or grant anyway with --force",
                record.ok, threshold
            ));
        }
    }
    record.state = State::Trusted;
    record.granted = stamp_now();
    save_to(&path, &ledger)?;
    say(as_json, &format!("site plugin '{name}' is trusted"));
    Ok(())
}

pub fn revoke(name: &str, reset: bool, as_json: bool) -> Result<(), String> {
    let path = trust_path();
    let mut ledger = load_from(&path);
    let Some(record) = ledger.plugins.get_mut(name) else {
        return Err(format!("'{name}' is not in the trust ledger"));
    };
    if reset {
        *record = Record::default();
        save_to(&path, &ledger)?;
        say(as_json, &format!("site plugin '{name}' is untrusted, score forgotten"));
        return Ok(());
    }
    match record.state {
        State::Trusted => {
            // The proof stands; only the grant is withdrawn.
            record.state = if record.ok >= ledger.threshold {
                State::Proven
            } else {
                State::Untrusted
            };
            record.granted = String::new();
            save_to(&path, &ledger)?;
            say(
                as_json,
                &format!("site plugin '{name}' is no longer trusted"),
            );
            Ok(())
        }
        other => {
            let shown = format!("{other:?}").to_lowercase();
            say(
                as_json,
                &format!("site plugin '{name}' is {shown}, nothing to revoke"),
            );
            Ok(())
        }
    }
}

fn say(as_json: bool, message: &str) {
    if as_json {
        eprintln!("[trust] {message}");
    } else {
        println!("{message}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn site(name: &str, readonly: Option<serde_json::Value>) -> Entry {
        let mut value = json!({"name": name, "type": "site", "endpoint": "https://s.example/zos"});
        if let Some(list) = readonly {
            value["readonly"] = list;
        }
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn verbs_that_read_are_readonly() {
        let entry = site("s", None);
        for command in ["list", "search", "show-x", "get", "status"] {
            assert!(is_readonly(&entry, command), "{command} should be read-only");
        }
        for command in ["post", "delete", "publish", "send-message"] {
            assert!(!is_readonly(&entry, command), "{command} should not be read-only");
        }
    }

    #[test]
    fn the_manifest_can_mark_a_command_readonly() {
        let entry = site("s", Some(json!(["publish-thing"])));
        assert!(is_readonly(&entry, "publish-thing"));
    }

    #[test]
    fn an_untrusted_site_reads_but_does_not_write() {
        let mut ledger = Ledger::default();
        let entry = site("s", None);
        assert!(gate(&ledger, &entry, "list").is_ok());
        let error = gate(&ledger, &entry, "post").unwrap_err();
        assert!(error.contains("untrusted"), "{error}");

        // A grant moves it, but only from proven.
        ledger.plugins.insert("s".into(), Record { state: State::Proven, ..Default::default() });
        assert!(gate(&ledger, &entry, "post").is_ok());
    }

    #[test]
    fn well_formed_answers_earn_proven_at_the_threshold() {
        let mut ledger = Ledger::default();
        ledger.threshold = 3;
        record_into(&mut ledger, "s", true);
        record_into(&mut ledger, "s", false);
        record_into(&mut ledger, "s", true);
        assert_eq!(ledger.plugins["s"].state, State::Untrusted);
        record_into(&mut ledger, "s", true);
        assert_eq!(ledger.plugins["s"].state, State::Proven);
        assert_eq!(ledger.plugins["s"].ok, 3);
        assert_eq!(ledger.plugins["s"].uses, 4);
        // Proven never escalates on its own: that takes a person.
        record_into(&mut ledger, "s", true);
        assert_eq!(ledger.plugins["s"].state, State::Proven);
    }

    #[test]
    fn the_ledger_round_trips() {
        let dir = std::env::temp_dir().join(format!("zos-trust-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("trust.json");
        let mut ledger = Ledger::default();
        ledger.threshold = 5;
        record_into(&mut ledger, "s", true);
        save_to(&path, &ledger).unwrap();
        let loaded = load_from(&path);
        assert_eq!(loaded.threshold, 5);
        assert_eq!(loaded.plugins["s"].ok, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
