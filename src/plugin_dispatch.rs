//! Registry-driven command dispatch — how `zos <command>` reaches a plugin
//! the binary has never heard of.
//!
//! A plugin claims a command with a `commands` entry in its manifest (or in
//! the registry, when discovery copied it there). The route is then decided
//! by what the plugin *is*:
//!
//!   site — POST the command to the endpoint the manifest declares. Trust
//!          gates this: see `plugin_trust`.
//!   ffi  — dlopen the shared object and ask for the `command` operation.
//!   anything else — run the manifest's shell line with the user's
//!          arguments appended (`sh -c 'line "$@"'`), so arguments are
//!          never re-parsed by an intermediate shell.
//!
//! Built-in commands are decided first, in `main`: a command the binary
//! knows is never handed to a plugin, so a registry cannot shadow `zos
//! list`. A plugin gets what the binary does not have.

use crate::{invoke_binary, load_registry, usage, Entry};
use zos_plugin_sdk::print_answer;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::process::Command;

/// The commands the binary itself handles — the match arms in `main`.
/// A plugin claim with one of these keys can never run, because `main`
/// decides first, so the help does not offer it either. The list mirrors
/// the source on purpose: `builtin_commands_match_the_source` fails when
/// the match grows an arm this list does not know about.
const BUILTIN: &[&str] = &[
    "apropos", "archive", "attach", "bootstrap", "buffy", "cf", "chat", "chroot", "deploy", "df",
    "drivers", "enrich", "erdfa", "escalate", "eval", "export", "git", "help", "introspect",
    "invoke", "ipfs", "list", "microsite", "mounts", "nft", "onboard", "paste", "peer", "peers",
    "pipeline", "plugin", "plugins", "proof", "provision", "publish", "qos", "recent", "recover",
    "relay", "run", "search", "show", "signal", "signals", "storage", "task", "tile",
    "tool", "vendormod", "verify", "version", "vm", "zkperf",
];

/// What a plugin actually puts on the table: its claims whose line is
/// runnable — no `<placeholder>` or `[optional]` usage syntax, which is
/// how a manifest documents a subcommand it does not dispatch — and whose
/// name the binary does not already own.
pub fn dispatchable(entry: &Entry) -> BTreeMap<String, String> {
    entry
        .declared_commands()
        .into_iter()
        .filter(|(command, line)| {
            !BUILTIN.contains(&command.as_str()) && !line.contains('<') && !line.contains('[')
        })
        .collect()
}

/// How one command reaches one plugin.
#[derive(Debug)]
pub enum Route {
    /// a website: POST the command to this URL, trust-gated
    Site(String),
    /// a shared object: dlopen and invoke the `command` operation
    Ffi,
    /// a shell line: run it with the arguments appended
    Shell(String),
}

/// What the plugin is, as a way to run `command`. The kind decides before
/// the shell line does: an `ffi` plugin's line is a hint for humans, not
/// the dispatch path, and a `site` never runs anything locally.
pub fn route(entry: &Entry, command: &str) -> Result<Route, String> {
    if entry.kind == "site" {
        let endpoint = entry.declared_endpoint();
        if endpoint.is_empty() {
            return Err(format!(
                "plugin '{}' is a site but declares no endpoint",
                entry.name
            ));
        }
        return Ok(Route::Site(endpoint));
    }
    if entry.kind == "ffi" && !entry.binary.is_empty() {
        return Ok(Route::Ffi);
    }
    if let Some(line) = entry.declared_commands().get(command) {
        return Ok(Route::Shell(line.clone()));
    }
    if !entry.binary.is_empty() {
        return Ok(Route::Ffi);
    }
    Err(format!(
        "plugin '{}' claims '{command}' but declares no way to run it \
         (no shared object, no shell line)",
        entry.name
    ))
}

/// The fallback for a command no built-in arm claimed: find the plugin
/// that owns it and hand the run over.
pub fn dispatch(command: &str, rest: &[String], as_json: bool) -> Result<(), String> {
    let entries = load_registry()?;
    let mut claimed: Option<(&Entry, Route)> = None;
    for entry in &entries {
        if dispatchable(entry).contains_key(command) {
            let route = route(entry, command)?;
            claimed = Some((entry, route));
            break;
        }
    }
    let (entry, route) = claimed.ok_or_else(|| unknown(command))?;
    match route {
        Route::Shell(line) => run_shell(&line, rest),
        Route::Ffi => run_ffi(entry, command, rest, as_json),
        Route::Site(endpoint) => {
            crate::plugin_trust::run_site(entry, command, rest, as_json, &endpoint)
        }
    }
}

fn unknown(command: &str) -> String {
    format!("unknown command '{command}'\n\n{}", usage())
}

/// The manifest's line, with the user's arguments appended as positional
/// parameters — they reach the command verbatim, never through a second
/// round of shell parsing. A non-zero exit is the CLI's exit.
fn run_shell(line: &str, rest: &[String]) -> Result<(), String> {
    // A line that calls zos is not a way to run a command: it would fork
    // zos, which would dispatch to the same line, until the machine says
    // no. A plugin that wants the binary to reach it declares `type: ffi`.
    if line.split_whitespace().next() == Some("zos") {
        return Err(format!(
            "the shell line for this command is `{line}`, which calls zos again and \
             would recurse; a plugin the host runs declares type \"ffi\" with a shared object"
        ));
    }
    let script = format!("{line} \"$@\"");
    let status = Command::new("sh")
        .arg("-c")
        .arg(&script)
        .arg("zos")
        .args(rest)
        .status()
        .map_err(|e| format!("running '{line}': {e}"))?;
    if !status.success() {
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
}

/// The `command` operation of an ffi plugin. The answer is either the
/// structured `{"stdout","stderr","code"}` a plugin can use to fail with a
/// status, or the output itself.
fn run_ffi(entry: &Entry, command: &str, rest: &[String], as_json: bool) -> Result<(), String> {
    let input = json!({
        "command": command,
        "args": rest,
        "as_json": as_json,
    })
    .to_string();
    let answer = invoke_binary(entry, "command", &input)?;
    match serde_json::from_str::<Value>(&answer) {
        Ok(value)
            if value.get("stdout").is_some() || value.get("code").is_some() =>
        {
            if let Some(stderr) = value.get("stderr").and_then(Value::as_str) {
                if !stderr.is_empty() {
                    eprint!("{stderr}");
                }
            }
            if let Some(stdout) = value.get("stdout").and_then(Value::as_str) {
                print!("{stdout}");
            }
            let code = value.get("code").and_then(Value::as_i64).unwrap_or(0);
            if code != 0 {
                let _ = std::io::stdout().flush();
                std::process::exit(code as i32);
            }
            Ok(())
        }
        Ok(_) => print_answer(as_json, &answer),
        Err(_) => {
            print!("{answer}");
            if !answer.ends_with('\n') {
                println!();
            }
            Ok(())
        }
    }
}

/// The `from plugins` section of `zos help`: every command a plugin claims,
/// with the plugin it comes from. An unreadable registry is not a reason to
/// fail the help of a fresh machine — the section is simply absent.
pub fn help_section() -> String {
    let entries = match load_registry() {
        Ok(entries) => entries,
        Err(_) => return String::new(),
    };
    // One line per command, first claim wins — the same order dispatch
    // uses, so the help names the plugin that would actually run it.
    let mut claims: BTreeMap<String, (String, String)> = BTreeMap::new();
    for entry in &entries {
        let description = entry.description.lines().next().unwrap_or("").to_string();
        for command in dispatchable(entry).keys() {
            claims
                .entry(command.clone())
                .or_insert_with(|| (entry.name.clone(), description.clone()));
        }
    }
    if claims.is_empty() {
        return String::new();
    }
    const CAP: usize = 60;
    let mut out = String::from("\n\n  from plugins:\n");
    for (command, (plugin, description)) in claims.iter().take(CAP) {
        let mut note: String = description.chars().take(56).collect();
        if description.chars().count() > 56 {
            note.push('\u{2026}');
        }
        out.push_str(&format!(
            "  zos {command:<22} {note}  [{plugin}]\n"
        ));
    }
    if claims.len() > CAP {
        out.push_str(&format!(
            "  ... and {} more (zos plugin discover)\n",
            claims.len() - CAP
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;

    fn entry(kind: &str, binary: &str, commands: Option<serde_json::Value>) -> Entry {
        let commands = commands.map(|value| {
            serde_json::from_value::<BTreeMap<String, String>>(value).unwrap()
        });
        serde_json::from_value(json!({
            "name": "sample",
            "version": "0.1.0",
            "description": "a sample plugin",
            "type": kind,
            "path": "/nonexistent",
            "manifest": "/nonexistent/manifest.json",
            "binary": binary,
            "integration": {},
            "commands": commands,
            "endpoint": "",
            "readonly": [],
            "repo": "",
        }))
        .unwrap()
    }

    #[test]
    fn a_site_routes_to_its_endpoint() {
        let entry: Entry =
            serde_json::from_value(json!({"type": "site", "endpoint": "https://site.example/zos"}))
                .unwrap();
        match route(&entry, "search").unwrap() {
            Route::Site(url) => assert_eq!(url, "https://site.example/zos"),
            _ => panic!("expected a site route"),
        }
    }

    #[test]
    fn a_site_without_an_endpoint_is_an_error() {
        let entry: Entry = serde_json::from_value(json!({"type": "site"})).unwrap();
        let error = route(&entry, "search").unwrap_err();
        assert!(error.contains("no endpoint"), "{error}");
    }

    #[test]
    fn an_ffi_plugin_routes_to_dlopen_not_the_shell_line() {
        let entry = entry(
            "ffi",
            "/tmp/libsomething.so",
            Some(json!({"something": "echo should not run"})),
        );
        assert!(matches!(route(&entry, "something").unwrap(), Route::Ffi));
    }

    #[test]
    fn a_tool_with_a_command_line_routes_to_the_shell() {
        let entry = entry(
            "tool",
            "",
            Some(json!({"poll": "aristotle-manager poll"})),
        );
        match route(&entry, "poll").unwrap() {
            Route::Shell(line) => assert_eq!(line, "aristotle-manager poll"),
            _ => panic!("expected a shell route"),
        }
    }

    #[test]
    fn routing_a_command_the_plugin_does_not_claim_is_an_error() {
        let entry = entry("tool", "", Some(json!({"other": "x"})));
        let error = route(&entry, "ghost").unwrap_err();
        assert!(error.contains("no way to run"), "{error}");
    }

    #[test]
    fn usage_documentation_is_not_a_dispatchable_claim() {
        let entry = entry(
            "tool",
            "",
            Some(json!({
                "real": "shmem-dedup stats",
                "documented": "shmem-dedup list [--prefix <prefix>]",
                "placeholder": "chroot enter <name>",
            })),
        );
        let claims = dispatchable(&entry);
        assert!(claims.contains_key("real"));
        assert!(!claims.contains_key("documented"));
        assert!(!claims.contains_key("placeholder"));
    }

    #[test]
    fn builtin_names_are_not_offered_twice() {
        let entry = entry("tool", "", Some(json!({"list": "anything list"})));
        assert!(dispatchable(&entry).is_empty(), "a builtin claim can never run");
    }

    #[test]
    fn a_line_that_calls_zos_is_refused_before_it_forks() {
        let error = run_shell("zos hello", &[]).unwrap_err();
        assert!(error.contains("recurse"), "{error}");
    }

    /// The list above mirrors what `main` decides before the fallback:
    /// the `args[0] ==` checks (help, version) and the match arms. When
    /// the binary grows a command, this fails until the list learns it
    /// too — a shadowed claim is a lie in the help.
    #[test]
    fn builtin_commands_match_the_source() {
        let source = include_str!("main.rs");
        let mut found: Vec<String> = Vec::new();
        let mut in_main = false;
        let mut in_match = false;
        for line in source.lines() {
            if line == "fn main() {" {
                in_main = true;
                continue;
            }
            if !in_main {
                continue;
            }
            if line == "        match command {" {
                in_match = true;
                continue;
            }
            if in_match && line.starts_with("            other =>") {
                break;
            }
            // Before the match: `args[0] == "help"` and friends. Flag
            // spellings (`-h`, `--version`) are not commands.
            if !in_match && line.contains("args[0]") {
                for piece in line.split('"').skip(1).step_by(2) {
                    if !piece.is_empty() && !piece.starts_with('-') {
                        found.push(piece.to_string());
                    }
                }
                continue;
            }
            if !in_match || !line.starts_with("            \"") {
                continue;
            }
            let head = line.split("=>").next().unwrap_or("");
            // Alternation arms read `"peer" | "peers" => …`: the quoted
            // pieces are every other field of the split.
            for (index, piece) in head.split('"').enumerate() {
                if index % 2 == 1 && !piece.is_empty() {
                    found.push(piece.to_string());
                }
            }
        }
        found.sort();
        found.dedup();
        let mut expected: Vec<String> = BUILTIN.iter().map(|s| s.to_string()).collect();
        expected.sort();
        assert_eq!(
            found, expected,
            "BUILTIN in plugin_dispatch.rs does not match the match arms in main.rs"
        );
    }
}
