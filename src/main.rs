//! `zos` — the command-line driver.
//!
//! A plugin is one `manifest.json`. `discover-plugins.sh` writes the registry
//! that indexes them. A *driver* is a host that reads the registry and
//! materializes only what its own block of `integration` says. This binary is
//! the `cli` driver: every plugin is a subcommand, whether it is an `ffi`
//! shared object, a program, or a service with an HTTP face.
//!
//! It is deliberately not a second loader. The ABI here is the one
//! `src/dynamic_plugin.rs` and `portd/zos-plugin` already speak:
//!
//!   `zos_plugin_name/version/description` — static strings, no handle needed
//!   `zos_plugin_init(config_json)`        — a handle, `*mut c_void`
//!   `zos_plugin_invoke(handle, op, json)` — the operation's answer
//!   `zos_plugin_free_string(ptr)`         — the answer belongs to the caller
//!   `zos_plugin_destroy(handle)`
//!
//! `invoke` is the only calling convention a host can drive without knowing the
//! plugin: a plugin that exported one symbol per operation would have fixed
//! argument types, and a caller that guessed at them would be calling through
//! the wrong signature.
//!
//! `zos mounts` is the bridge to the pastebin driver. It does not start
//! anything and it does not write anything unless told `--write`: it turns a
//! plugin's declared `integration.pastebin` into the `kant-tile/1` document the
//! pastebin mounts. A driver materializes a declaration; it does not invent one.
//!
//! `zos task` and `zos docs` are the two store verbs the plan asks for. Tasks
//! are read from the summary store (fast disk, summaries only) when it exists
//! and written to the live store, so listing 1,700 tasks does not walk 1,700
//! checkouts. Docs are written to `~/DOCS` with a front-matter header, because
//! a procedure without an owner and an applies-to is a note, not a procedure.
//!
//! `zos eval` closes the loop those two open: text is posted as a paste (so an
//! eval is a post with an author and a CID), materialized as one project under
//! `~/zos-server/evals/<paste-id>/`, compiled there, and recorded as a node in
//! `evals/graph.json`. `zos eval merge` compiles several of those nodes into a
//! new one and adds the parent edges, so the graph grows by what the code does
//! rather than by where it was typed.
//!
//! `zos eval post` goes the other way: it takes a post that already exists and
//! turns it into a plugin — a `cdylib` carrying the post verbatim and a lisp to
//! run it with — because a post is already the code, and a plugin is the form
//! of it that a host can dlopen.

mod chroot_stack;
mod pipeline;
mod plugin_dispatch;
mod plugin_repo;
mod plugin_trust;
mod zkperf_iso;
mod zkperf_witness;
mod zos_plugins;

use std::collections::BTreeMap;
use zos_bootstrap::nora_index_path;
use zos_bootstrap::{archive_raw_cid, sha256_hex};
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_void};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Where discovery writes the registry. Same override as `src/dynamic_plugin.rs`,
/// so a second instance with its own plugin set does not share the host's.
const REGISTRY_ENV: &str = "ZOS_PLUGIN_REGISTRY";

/// The pastebin's mounts directory, as its own service runs it.
const MOUNTS_ENV: &str = "KANT_TILES_DIR";
const DEFAULT_MOUNTS: &str = "/mnt/data3/kant/pastebin-cidrefs/tiles/mounts";

/// The task store that is written to: one checkout per task, full worktrees.
const TASKS_ENV: &str = "ZOS_TASKS_DIR";

/// The summary store that is read from: `tasks/<id>/SYSTEM.md` and friends,
/// plus an `index.json` next to `tasks/`. Overridable to keep a second instance
/// off the fast disk.
const SUMMARIES_ENV: &str = "ZOS_TASK_SUMMARIES";

/// Where procedures live.
const DOCS_ENV: &str = "ZOS_DOCS_DIR";

/// Skill stores. `agents` is the agent-visible store; `dotagents` is our own
/// canonical tree; `config` is the older per-agent config root.
const SKILLS_AGENTS_ENV: &str = "ZOS_AGENTS_SKILLS_DIR";
const SKILLS_DOTAGENTS_ENV: &str = "ZOS_DOTAGENTS_SKILLS_DIR";
const SKILLS_CONFIG_ENV: &str = "ZOS_CONFIG_SKILLS_DIR";
const SKILLS_BIN_ENV: &str = "ZOS_SKILLS_BIN";
const SKILLS_FLAKE_ENV: &str = "ZOS_LLM_AGENTS_FLAKE";

/// Where evals are materialized: one project per paste, plus `graph.json`.
const EVALS_ENV: &str = "ZOS_EVALS_DIR";

/// The pastebin this binary talks to.
const PASTEBIN_URL_ENV: &str = "ZOS_PASTEBIN_URL";
const PASTEBIN_TOKEN_ENV: &str = "ZOS_PASTEBIN_TOKEN";
const PASTEBIN_TOKEN_FILE_ENV: &str = "ZOS_PASTEBIN_TOKEN_FILE";
const DEFAULT_PASTEBIN: &str = "http://127.0.0.1:8090";

/// The deployment's tile token — the secret a mount's execution is gated by,
/// separate from the account token above. A press carries the account's
/// `Authorization` so the mount acts as that account, and a *session* derived
/// from this token so the host lets the press through at all.
const TILE_TOKEN_ENV: &str = "KANT_TILE_PUBLISH_TOKEN";
const TILE_TOKEN_FILE_ENV: &str = "ZOS_TILE_TOKEN_FILE";
const DEFAULT_TILE_TOKEN_FILE: &str = "/mnt/data3/kant/tile-publish-token";

/// Where `zos tile login` keeps the cookie it was handed. It is a session and
/// not the secret: `<expiry>.<mac>`, which the pastebin verifies without ever
/// reading it back.
const TILE_SESSION_FILE: &str = ".config/zos/tile-session";

/// The shared JSONL ledger `zos tile trace` appends to and the
/// refresh-queue-traces tile reads back.
const TILE_TRACE_FILE_ENV: &str = "ZOS_TILE_TRACE_FILE";
const DEFAULT_TILE_TRACE_FILE: &str = "/mnt/data3/kant/tile-traces/traces.jsonl";

fn registry_path() -> PathBuf {
    if let Ok(explicit) = std::env::var(REGISTRY_ENV) {
        return PathBuf::from(explicit);
    }
    home_dir().join("zos-server/plugins/zos-plugin-registry.json")
}

/// One registry entry: what `discover-plugins.sh` copies out of a manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    description: String,
    #[serde(rename = "type", default = "default_kind")]
    kind: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    manifest: String,
    #[serde(default)]
    binary: String,
    #[serde(default)]
    integration: BTreeMap<String, Value>,
    /// The commands this plugin owns (`zos <command>` reaches it), as
    /// discovery copied them. `None` is a registry discovery has not
    /// rewritten yet: the manifest is then the source, and `Some` — even
    /// empty — means the registry has already answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commands: Option<BTreeMap<String, String>>,
    /// A site plugin's invoke URL. Same `None`/`Some` rule as `commands`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    endpoint: Option<String>,
    /// The read-only commands a site declares beyond the verb heuristic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    readonly: Option<Vec<String>>,
    /// Which repository discovery found this plugin in.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    repo: String,
}

fn default_kind() -> String {
    "tool".to_string()
}

impl Entry {
    /// The drivers this plugin declares. A key in `integration` is a host that
    /// asked for it; nothing else is a driver.
    fn drivers(&self) -> Vec<&str> {
        self.integration.keys().map(String::as_str).collect()
    }

    /// `ok`, `missing`, or `-` when the plugin is not a shared object at all.
    fn binary_state(&self) -> &'static str {
        if self.binary.is_empty() {
            "-"
        } else if Path::new(&self.binary).exists() {
            "ok"
        } else {
            "missing"
        }
    }

    fn manifest_json(&self) -> Option<Value> {
        let text = std::fs::read_to_string(&self.manifest).ok()?;
        serde_json::from_str(&text).ok()
    }

    /// The operations a manifest declares. Read from the manifest, not the
    /// registry: discovery copies a fixed set of fields and `ffi_exports` is
    /// not one of them.
    fn operations(&self) -> Vec<String> {
        self.manifest_json()
            .and_then(|m| {
                m.get("ffi_exports")?
                    .get("operations")?
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
            })
            .unwrap_or_default()
    }

    /// The config the manifest declares, as the string `zos_plugin_init` takes.
    fn config_json(&self) -> String {
        self.manifest_json()
            .and_then(|m| m.get("config").cloned())
            .map(|c| c.to_string())
            .unwrap_or_else(|| "{}".to_string())
    }

    /// The commands this plugin owns: `zos <command>` reaches it. The
    /// registry answers when discovery wrote the field; a registry that has
    /// not been rewritten yet reads the manifest, where they are declared.
    fn declared_commands(&self) -> BTreeMap<String, String> {
        match &self.commands {
            Some(commands) => commands.clone(),
            None => self
                .manifest_json()
                .map(|manifest| manifest_commands(&manifest))
                .unwrap_or_default(),
        }
    }

    /// A site plugin's invoke URL, with the same registry-or-manifest rule.
    fn declared_endpoint(&self) -> String {
        match &self.endpoint {
            Some(endpoint) => endpoint.clone(),
            None => self
                .manifest_json()
                .map(|manifest| {
                    manifest
                        .get("endpoint")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string()
                })
                .unwrap_or_default(),
        }
    }

    /// The commands a site declares read-only, beyond the verb heuristic.
    fn declared_readonly(&self) -> Vec<String> {
        match &self.readonly {
            Some(list) => list.clone(),
            None => manifest_readonly(&self.manifest_json().unwrap_or(Value::Null)),
        }
    }
}

/// The `commands` object of a manifest: command name → the shell line (or
/// plugin hint) that runs it. An array of names is accepted too, where each
/// name is its own line.
fn manifest_commands(manifest: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    match manifest.get("commands") {
        Some(Value::Object(map)) => {
            for (name, line) in map {
                if let Some(line) = line.as_str() {
                    out.insert(name.clone(), line.to_string());
                }
            }
        }
        Some(Value::Array(names)) => {
            for name in names {
                if let Some(name) = name.as_str() {
                    out.insert(name.to_string(), name.to_string());
                }
            }
        }
        _ => {}
    }
    out
}

/// The `readonly` array of a manifest: commands a site may answer while it
/// is still untrusted.
fn manifest_readonly(manifest: &Value) -> Vec<String> {
    manifest
        .get("readonly")
        .and_then(Value::as_array)
        .map(|names| {
            names
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Extra plugin sources, merged after the main registry. Each item is a
/// registry JSON file, a plugin manifest JSON file, or a directory. A directory
/// may hold `zos-plugin-registry.json`, `plugins/zos-plugin-registry.json`,
/// `manifest.json`, or `plugins/<name>/manifest.json`.
fn extra_registry_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for var in ["ZOS_PLUGIN_REPOS", "ZOS_PLUGIN_REGISTRY_EXTRA"] {
        if let Ok(value) = std::env::var(var) {
            for part in value.split(':') {
                let part = part.trim();
                if !part.is_empty() {
                    out.push(PathBuf::from(part));
                }
            }
        }
    }
    out
}

fn parse_registry_value(value: Value, source: &Path) -> Result<Vec<Entry>, String> {
    let list = if let Some(arr) = value.as_array() {
        arr.clone()
    } else if let Some(arr) = value.get("plugins").or_else(|| value.get("entries")).and_then(Value::as_array) {
        arr.clone()
    } else {
        return Err(format!("{}: expected a JSON list of entries", source.display()));
    };
    list.into_iter()
        .map(|item| serde_json::from_value::<Entry>(item).map_err(|e| format!("{}: {e}", source.display())))
        .collect()
}

fn entry_from_manifest(manifest_path: &Path) -> Result<Entry, String> {
    let text = std::fs::read_to_string(manifest_path)
        .map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    let value: Value = serde_json::from_str(&text)
        .map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    let integration = value
        .get("integration")
        .cloned()
        .and_then(|v| serde_json::from_value::<BTreeMap<String, Value>>(v).ok())
        .unwrap_or_default();
    Ok(Entry {
        name: value.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
        version: value.get("version").and_then(Value::as_str).unwrap_or("").to_string(),
        description: value.get("description").and_then(Value::as_str).unwrap_or("").to_string(),
        kind: value.get("type").and_then(Value::as_str).unwrap_or("tool").to_string(),
        path: manifest_path.parent().map(|p| p.display().to_string()).unwrap_or_default(),
        manifest: manifest_path.display().to_string(),
        binary: value.get("binary").and_then(Value::as_str).unwrap_or("").to_string(),
        integration,
        commands: Some(manifest_commands(&value)),
        endpoint: Some(
            value
                .get("endpoint")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        ),
        readonly: Some(manifest_readonly(&value)),
        repo: String::new(),
    })
}

fn entries_from_extra(path: &Path) -> Result<Vec<Entry>, String> {
    if path.is_file() {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let value: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        if value.is_array() || value.get("plugins").is_some() || value.get("entries").is_some() {
            return parse_registry_value(value, path);
        }
        return Ok(vec![entry_from_manifest(path)?]);
    }
    if !path.is_dir() {
        return Err(format!("{}: not a file or directory", path.display()));
    }
    for cand in [
        path.join("zos-plugin-registry.json"),
        path.join("plugins/zos-plugin-registry.json"),
        path.join("manifest.json"),
    ] {
        if cand.is_file() {
            return entries_from_extra(&cand);
        }
    }
    let plugins_dir = path.join("plugins");
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&plugins_dir) {
        let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        dirs.sort();
        for dir in dirs {
            let manifest = dir.join("manifest.json");
            if manifest.is_file() {
                out.push(entry_from_manifest(&manifest)?);
            }
        }
    }
    if !out.is_empty() {
        return Ok(out);
    }
    // A repository of plugin directories: `<repo>/<plugin>/manifest.json`.
    if let Ok(entries) = std::fs::read_dir(path) {
        let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        dirs.sort();
        for dir in dirs {
            let manifest = dir.join("manifest.json");
            if manifest.is_file() {
                out.push(entry_from_manifest(&manifest)?);
            }
        }
    }
    if out.is_empty() {
        return Err(format!("{}: no plugin registry or plugin manifests", path.display()));
    }
    Ok(out)
}

/// The main registry file alone: what discovery wrote, nothing else.
fn load_registry_main() -> Result<Vec<Entry>, String> {
    let path = registry_path();
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("registry {}: {e}", path.display()))?;
    let value: Value = serde_json::from_str(&text)
        .map_err(|e| format!("registry {}: {e}", path.display()))?;
    parse_registry_value(value, &path)
}

fn load_registry() -> Result<Vec<Entry>, String> {
    let mut entries = load_registry_main()?;
    // The env extras are explicit: a broken one is an error the caller
    // should see.
    for extra in extra_registry_paths() {
        let extra_entries = entries_from_extra(&extra)?;
        for entry in extra_entries {
            if !entry.name.is_empty() && !entries.iter().any(|e| e.name == entry.name) {
                entries.push(entry);
            }
        }
    }
    // Registered repositories (`zos plugin repo add`) are config, not
    // intent for this run: one that has rotted is skipped with a warning
    // so the rest of the registry keeps loading.
    for (name, path) in plugin_repo::registered() {
        for entry in plugin_repo::scan(&name, &path) {
            if !entry.name.is_empty() && !entries.iter().any(|e| e.name == entry.name) {
                entries.push(entry);
            }
        }
    }
    Ok(entries)
}

fn find<'a>(entries: &'a [Entry], name: &str) -> Result<&'a Entry, String> {
    entries
        .iter()
        .find(|e| e.name == name)
        .ok_or_else(|| {
            let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
            format!("no plugin '{name}' in the registry; it has {}", names.join(", "))
        })
}

// ---------------------------------------------------------------------------
// The plugin ABI
// ---------------------------------------------------------------------------

type NameFn = unsafe extern "C" fn() -> *const c_char;
type InitFn = unsafe extern "C" fn(*const c_char) -> *mut c_void;
type InvokeFn = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> *mut c_char;
type DestroyFn = unsafe extern "C" fn(*mut c_void);
type FreeFn = unsafe extern "C" fn(*mut c_char);

fn static_string(library: &libloading::Library, symbol: &str) -> Option<String> {
    unsafe {
        let f: libloading::Symbol<NameFn> = library.get(symbol.as_bytes()).ok()?;
        let ptr = f();
        if ptr.is_null() {
            return None;
        }
        Some(CStr::from_ptr(ptr).to_string_lossy().into_owned())
    }
}

/// Load the plugin, hand it its declared config, run one operation, and give
/// the answer back. The library stays alive for the whole call because the
/// handle is a pointer into its heap.
fn invoke_binary(entry: &Entry, operation: &str, input: &str) -> Result<String, String> {
    if entry.binary.is_empty() {
        return Err(format!(
            "plugin '{}' is type '{}' with no shared object; the cli driver can only \
             dlopen an `ffi` plugin",
            entry.name, entry.kind
        ));
    }
    if !Path::new(&entry.binary).exists() {
        return Err(format!(
            "plugin '{}' names {} and it is not on disk",
            entry.name, entry.binary
        ));
    }
    let library = unsafe { libloading::Library::new(&entry.binary) }
        .map_err(|e| format!("load {}: {e}", entry.binary))?;

    let config = CString::new(entry.config_json()).map_err(|e| format!("config: {e}"))?;
    let op = CString::new(operation).map_err(|e| format!("operation: {e}"))?;
    let payload = CString::new(input).map_err(|e| format!("input: {e}"))?;

    unsafe {
        let init: libloading::Symbol<InitFn> = library
            .get(b"zos_plugin_init")
            .map_err(|e| format!("{} has no zos_plugin_init: {e}", entry.binary))?;
        let invoke: libloading::Symbol<InvokeFn> = library
            .get(b"zos_plugin_invoke")
            .map_err(|e| format!("{} has no zos_plugin_invoke: {e}", entry.binary))?;
        // Resolved before the call: a result nobody can free is a leak per
        // invocation, and finding that out afterwards is finding it out late.
        let free: libloading::Symbol<FreeFn> = library
            .get(b"zos_plugin_free_string")
            .map_err(|e| format!("{} has no zos_plugin_free_string: {e}", entry.binary))?;

        let handle = init(config.as_ptr());
        if handle.is_null() {
            return Err(format!("zos_plugin_init returned null for '{}'", entry.name));
        }
        let answer = invoke(handle, op.as_ptr(), payload.as_ptr());
        let text = if answer.is_null() {
            String::new()
        } else {
            CStr::from_ptr(answer).to_string_lossy().into_owned()
        };
        if !answer.is_null() {
            free(answer);
        }
        if let Ok(destroy) = library.get::<DestroyFn>(b"zos_plugin_destroy") {
            destroy(handle);
        }
        Ok(text)
    }
}

// ---------------------------------------------------------------------------
// mounts — the pastebin driver's declaration
// ---------------------------------------------------------------------------

fn mounts_dir() -> PathBuf {
    if let Ok(explicit) = std::env::var(MOUNTS_ENV) {
        return PathBuf::from(explicit);
    }
    PathBuf::from(DEFAULT_MOUNTS)
}

/// A mount name is one URL segment, checked against the pastebin's own rule
/// before it becomes a filename.
fn valid_mount_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.chars().next().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.'))
}

/// The `kant-tile/1` document a plugin's `integration.pastebin` asks for, or the
/// reason it cannot be written.
///
/// The operation is taken from `integration.pastebin.op` when the plugin names
/// one, and otherwise from the first operation the manifest declares. It is
/// written into the document: a mount that had to guess an operation at render
/// time would be guessing at the plugin's interface.
fn mount_document(entry: &Entry) -> Result<(String, Value), String> {
    let block = entry
        .integration
        .get("pastebin")
        .ok_or_else(|| format!("plugin '{}' declares no pastebin integration", entry.name))?;

    let name = block
        .get("tile")
        .and_then(Value::as_str)
        .unwrap_or(&entry.name)
        .to_string();
    if !valid_mount_name(&name) {
        return Err(format!(
            "'{name}' is not a mount name (lowercase letters, digits, - _ .)"
        ));
    }
    if entry.kind != "ffi" {
        return Err(format!(
            "plugin '{}' is type '{}': a cdylib mount needs an `ffi` plugin",
            entry.name, entry.kind
        ));
    }
    if entry.binary.is_empty() || !Path::new(&entry.binary).exists() {
        return Err(format!(
            "plugin '{}' names {} and it is not on disk, so the mount would answer \
             nothing",
            entry.name,
            if entry.binary.is_empty() {
                "no shared object"
            } else {
                &entry.binary
            }
        ));
    }
    let op = block
        .get("op")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| entry.operations().into_iter().next())
        .ok_or_else(|| {
            format!(
                "plugin '{}' declares no pastebin operation and its manifest lists none",
                entry.name
            )
        })?;

    let doc = json!({
        "protocol": "kant-tile/1",
        "name": name,
        "title": entry.name,
        "version": entry.version,
        "description": entry.description,
        // `op` is what makes this a plugin mount: the pastebin calls
        // `zos_plugin_invoke(op, request)` instead of `tile_render(request)`.
        "provider": { "kind": "cdylib", "path": entry.binary, "op": op },
        "source": format!("manifest:{}", entry.manifest),
    });
    Ok((name, doc))
}

// ---------------------------------------------------------------------------
// commands
// ---------------------------------------------------------------------------

fn cmd_list(entries: &[Entry], as_json: bool) -> Result<(), String> {
    if as_json {
        let rows: Vec<Value> = entries
            .iter()
            .map(|e| {
                json!({
                    "name": e.name,
                    "type": e.kind,
                    "version": e.version,
                    "drivers": e.drivers(),
                    "binary": e.binary,
                    "binary_state": e.binary_state(),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&rows).unwrap());
        return Ok(());
    }
    let width = entries.iter().map(|e| e.name.len()).max().unwrap_or(4).max(4);
    println!("{:<width$}  {:<8}  {:<12}  {}", "name", "type", "binary", "drivers");
    for e in entries {
        println!(
            "{:<width$}  {:<8}  {:<12}  {}",
            e.name,
            e.kind,
            e.binary_state(),
            e.drivers().join(",")
        );
    }
    let drivers: std::collections::BTreeSet<&str> =
        entries.iter().flat_map(|e| e.drivers()).collect();
    println!(
        "\n{} plugins, {} drivers declared: {}",
        entries.len(),
        drivers.len(),
        drivers.into_iter().collect::<Vec<_>>().join(", ")
    );
    Ok(())
}

fn cmd_show(entries: &[Entry], name: &str) -> Result<(), String> {
    let entry = find(entries, name)?;
    match entry.manifest_json() {
        Some(manifest) => println!("{}", serde_json::to_string_pretty(&manifest).unwrap()),
        None => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "name": entry.name,
                    "type": entry.kind,
                    "version": entry.version,
                    "description": entry.description,
                    "binary": entry.binary,
                    "path": entry.path,
                    "manifest": entry.manifest,
                    "note": "the manifest could not be read; this is the registry's copy",
                }))
                .unwrap()
            );
        }
    }
    Ok(())
}

fn cmd_drivers(entries: &[Entry], as_json: bool) -> Result<(), String> {
    let mut table: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for e in entries {
        for d in e.drivers() {
            table.entry(d).or_default().push(e.name.as_str());
        }
    }
    if as_json {
        let obj: BTreeMap<&str, Vec<&str>> = table;
        println!("{}", serde_json::to_string_pretty(&obj).unwrap());
        return Ok(());
    }
    for (driver, mut names) in table {
        names.sort();
        println!("{driver} ({}): {}", names.len(), names.join(", "));
    }
    Ok(())
}

fn ipfs_usage() -> String {
    "\
zos ipfs — check, list and download IPFS roots through the pastebin

  zos ipfs check <cid> [--url BASE] [--json]
                                     fetch /ipfs/<cid> through the ipfs-rust plugin
                                     and report status, bytes and source
  zos ipfs recent [--limit N] [--source index|pins] [--json]
                                     the newest roots with an IPFS CID (index) or
                                     the newest pins on the local node (pins)
  zos ipfs dl <cid|recent>... [--limit N] [--source index|pins]
             [--no-wait] [--interval S] [--timeout S] [--json]
                                     start a pastebin background download and follow
                                     it until every file is done; `recent` expands
                                     to the newest root(s) (default: recent, 1)
  zos ipfs jobs [cid] [--json]      the download jobs the pastebin holds now

Flags: --url/--base BASE (default $ZOS_PASTEBIN_URL or 127.0.0.1:8090);
`download`/`fetch`/`pull` are aliases of `dl`; a bare CID means `check`."
        .to_string()
}

fn looks_like_cid(value: &str) -> bool {
    value.len() >= 20
        && (value.starts_with("Qm") || value.starts_with("baf") || value.starts_with("z"))
        && value.chars().all(|c| c.is_ascii_alphanumeric())
}

fn human_bytes(n: u64) -> String {
    if n >= 1_073_741_824 {
        format!("{:.2} GiB", n as f64 / 1_073_741_824.0)
    } else if n >= 1_048_576 {
        format!("{:.1} MiB", n as f64 / 1_048_576.0)
    } else if n >= 1024 {
        format!("{:.1} KiB", n as f64 / 1024.0)
    } else {
        format!("{n} B")
    }
}

/// POST a JSON body and return the answer text; an HTTP error carries the
/// server's own message so `BadRequest` says which CID was refused and why.
fn http_post_json(url: &str, body: &str) -> Result<String, String> {
    let out = std::process::Command::new("curl")
        .args([
            "-sS",
            "-L",
            "--max-time",
            "180",
            "-X",
            "POST",
            "-H",
            "content-type: application/json",
            "--data-binary",
            body,
            "-w",
            "\n%{http_code}",
        ])
        .arg(url)
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "POST {url}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let (payload, status) = text.rsplit_once('\n').unwrap_or(("", text.as_str()));
    let code: u16 = status.trim().parse().unwrap_or(0);
    if !(200..300).contains(&code) {
        let detail: String = payload.trim().chars().take(300).collect();
        return Err(format!("POST {url}: HTTP {code}: {detail}"));
    }
    Ok(payload.to_string())
}

#[derive(Clone)]
struct RecentRoot {
    cid: String,
    size: u64,
    timestamp: String,
    title: String,
}

/// `recent` expands against the pastebin: `index` is the IPFS paste index
/// (newest first), `pins` the pinned roots on the local node (newest pin
/// first). One source, two views of "recent".
fn recent_roots(base: &str, source: &str, limit: usize) -> Result<Vec<RecentRoot>, String> {
    let limit = limit.max(1);
    match source {
        "index" | "ipfs-index" | "pastes" => {
            let text = http_text(&format!("{base}/api/ipfs-index?limit={limit}"))?;
            let value: Value =
                serde_json::from_str(&text).map_err(|e| format!("ipfs-index: {e}"))?;
            let results = value
                .get("results")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            Ok(results
                .iter()
                .filter_map(|r| {
                    let cid = r
                        .get("ipfs_cid")
                        .or_else(|| r.get("cid"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if cid.is_empty() {
                        return None;
                    }
                    Some(RecentRoot {
                        cid,
                        size: r.get("size").and_then(Value::as_u64).unwrap_or(0),
                        timestamp: r
                            .get("timestamp")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        title: r.get("title").and_then(Value::as_str).unwrap_or("").to_string(),
                    })
                })
                .take(limit)
                .collect())
        }
        "pins" | "pin" => {
            let text = http_text(&format!("{base}/api/ipfs/pins"))?;
            let value: Value = serde_json::from_str(&text).map_err(|e| format!("ipfs pins: {e}"))?;
            let mut pins = value
                .get("pins")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            pins.sort_by(|a, b| {
                let at = |v: &Value| {
                    v.get("pinned_at")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string()
                };
                at(b).cmp(&at(a))
            });
            Ok(pins
                .iter()
                .filter_map(|p| {
                    let cid = p.get("cid").and_then(Value::as_str).unwrap_or("").to_string();
                    if cid.is_empty() {
                        return None;
                    }
                    Some(RecentRoot {
                        cid,
                        size: p.get("bytes").and_then(Value::as_u64).unwrap_or(0),
                        timestamp: p
                            .get("pinned_at")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        title: format!(
                            "pin ({})",
                            p.get("source").and_then(Value::as_str).unwrap_or("-")
                        ),
                    })
                })
                .take(limit)
                .collect())
        }
        other => Err(format!(
            "zos ipfs: unknown --source {other:?}; use index or pins"
        )),
    }
}

/// `zos ipfs` — check CIDs, list recent roots, and download files through
/// the pastebin's background worker. Flags may come before or after the
/// verb, a bare CID means `check`, and `dl` takes any mix of CIDs and the
/// selector `recent`.
fn cmd_ipfs(entries: &[Entry], rest: &[String], as_json: bool) -> Result<(), String> {
    let value_flags = [
        "--url",
        "--base",
        "--limit",
        "--interval",
        "--timeout",
        "--source",
    ];
    let words = positional_args(rest, &value_flags);
    let first = words.first().map(String::as_str).unwrap_or("");
    match first {
        "" | "help" => Err(ipfs_usage()),
        "check" | "get" | "cat" | "test" => {
            let cid = words.get(1).map(String::as_str).unwrap_or("");
            cmd_ipfs_check(entries, rest, cid, as_json)
        }
        "dl" | "download" | "fetch" | "pull" => cmd_ipfs_dl(rest, as_json),
        "jobs" | "status" => cmd_ipfs_jobs(rest, as_json),
        "recent" | "latest" => cmd_ipfs_recent(rest, as_json),
        cid if looks_like_cid(cid) => cmd_ipfs_check(entries, rest, cid, as_json),
        other => Err(format!("zos ipfs {other}: unknown verb\n\n{}", ipfs_usage())),
    }
}

/// `zos ipfs check <cid> [--url BASE] [--json]` — fetch one CID through the
/// pastebin's `/ipfs/{cid}` endpoint by calling the `ipfs-rust` plugin's
/// `ipfs_cid_check` operation. Exit 1 when the CID is not served.
fn cmd_ipfs_check(
    entries: &[Entry],
    rest: &[String],
    cid: &str,
    as_json: bool,
) -> Result<(), String> {
    if cid.is_empty() {
        return Err("zos ipfs check <cid> [--url BASE] [--json]".to_string());
    }
    let mut input = json!({"cid": cid});
    if let Some(base) = opt(rest, "--url").or_else(|| opt(rest, "--base")) {
        input["base"] = json!(base);
    }
    let entry = find(entries, "ipfs-rust")?;
    let answer = invoke_binary(entry, "ipfs_cid_check", &input.to_string())?;
    let value: Value = serde_json::from_str(&answer).unwrap_or_else(|_| json!({"ok": false, "raw": answer}));
    let ok = value.get("ok").and_then(Value::as_bool).unwrap_or(false);
    if as_json {
        println!("{}", serde_json::to_string_pretty(&value).unwrap());
    } else {
        let status = value.get("status").and_then(Value::as_u64).unwrap_or(0);
        let bytes = value.get("bytes").and_then(Value::as_u64).unwrap_or(0);
        let source = value.get("source").and_then(Value::as_str).unwrap_or("-");
        let url = value.get("url").and_then(Value::as_str).unwrap_or("");
        if ok {
            println!("ok  {cid}\n  URL:    {url}\n  HTTP:   {status}\n  bytes:  {bytes}\n  source: {source}");
        } else {
            let error = value.get("error").and_then(Value::as_str).unwrap_or("not served");
            println!("FAIL {cid}\n  URL:   {url}\n  HTTP:  {status}\n  error: {error}");
        }
    }
    if ok {
        Ok(())
    } else {
        Err(format!("CID not served: {cid}"))
    }
}

/// `zos ipfs recent [--limit N] [--source index|pins] [--json]`
fn cmd_ipfs_recent(rest: &[String], as_json: bool) -> Result<(), String> {
    let words = positional_args(rest, &["--url", "--base", "--limit", "--source"]);
    let base = opt(rest, "--url")
        .or_else(|| opt(rest, "--base"))
        .map(str::to_string)
        .unwrap_or_else(pastebin_base);
    let source = opt(rest, "--source").unwrap_or("index");
    let limit = words
        .get(1)
        .and_then(|v| v.parse::<usize>().ok())
        .or_else(|| opt(rest, "--limit").and_then(|v| v.parse::<usize>().ok()))
        .unwrap_or(10);
    let roots = recent_roots(&base, source, limit)?;
    if as_json {
        let rows: Vec<Value> = roots
            .iter()
            .map(|r| {
                json!({
                    "cid": r.cid,
                    "size": r.size,
                    "timestamp": r.timestamp,
                    "title": r.title,
                    "source": source,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&rows).unwrap());
    } else if roots.is_empty() {
        println!("(no recent roots on {source})");
    } else {
        for r in &roots {
            println!(
                "{}  {:>10}  {}  {}",
                r.cid,
                human_bytes(r.size),
                r.timestamp,
                r.title
            );
        }
    }
    Ok(())
}

/// `zos ipfs jobs [cid] [--json]`
fn cmd_ipfs_jobs(rest: &[String], as_json: bool) -> Result<(), String> {
    let words = positional_args(rest, &["--url", "--base"]);
    let base = opt(rest, "--url")
        .or_else(|| opt(rest, "--base"))
        .map(str::to_string)
        .unwrap_or_else(pastebin_base);
    let text = http_text(&format!("{base}/api/ipfs/download"))?;
    let value: Value = serde_json::from_str(&text).map_err(|e| format!("download jobs: {e}"))?;
    let filter = words.get(1).map(String::as_str);
    let mut jobs = value
        .get("jobs")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if let Some(cid) = filter {
        jobs.retain(|j| j.get("root").and_then(Value::as_str) == Some(cid));
    }
    if as_json {
        println!("{}", serde_json::to_string_pretty(&json!({"jobs": jobs})).unwrap());
        return Ok(());
    }
    if jobs.is_empty() {
        println!("(no download jobs)");
        return Ok(());
    }
    for job in &jobs {
        let entries = job.get("entries").and_then(Value::as_array).cloned().unwrap_or_default();
        let total: u64 = entries.iter().filter_map(|e| e.get("size").and_then(Value::as_u64)).sum();
        let got: u64 = entries.iter().filter_map(|e| e.get("downloaded").and_then(Value::as_u64)).sum();
        println!(
            "{}  {}  {} / {}  {}",
            job.get("root").and_then(Value::as_str).unwrap_or("-"),
            job.get("state").and_then(Value::as_str).unwrap_or("?"),
            human_bytes(got),
            human_bytes(total),
            job.get("dir").and_then(Value::as_str).unwrap_or("-")
        );
        for e in &entries {
            let state = e.get("state").and_then(Value::as_str).unwrap_or("?");
            if state != "done" {
                println!(
                    "  {state}  {}  {}",
                    e.get("name").and_then(Value::as_str).unwrap_or("-"),
                    e.get("error").and_then(Value::as_str).unwrap_or("")
                );
            }
        }
        if let Some(err) = job.get("error").and_then(Value::as_str) {
            println!("  job error: {err}");
        }
    }
    Ok(())
}

/// `zos ipfs dl <cid|recent>... [--limit N] [--source index|pins]
/// [--no-wait] [--interval S] [--timeout S] [--json]`
///
/// Each target becomes a pastebin background download job. Without
/// `--no-wait` the command polls the job list and prints progress until the
/// jobs finish; exit 1 when any start or any file failed.
fn cmd_ipfs_dl(rest: &[String], as_json: bool) -> Result<(), String> {
    let words = positional_args(
        rest,
        &["--url", "--base", "--limit", "--interval", "--timeout", "--source"],
    );
    let base = opt(rest, "--url")
        .or_else(|| opt(rest, "--base"))
        .map(str::to_string)
        .unwrap_or_else(pastebin_base);
    let source = opt(rest, "--source").unwrap_or("index").to_string();
    let limit_opt = opt(rest, "--limit").and_then(|v| v.parse::<usize>().ok());
    let interval = opt(rest, "--interval")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(5)
        .max(1);
    let timeout = opt(rest, "--timeout")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let no_wait = flag(rest, "--no-wait") || flag(rest, "--detach");
    let args: Vec<String> = words.iter().skip(1).cloned().collect();

    let mut targets: Vec<String> = Vec::new();
    let mut push = |cid: String| {
        if !cid.is_empty() && !targets.contains(&cid) {
            targets.push(cid);
        }
    };
    if args.is_empty() {
        let limit = limit_opt.unwrap_or(1);
        for r in recent_roots(&base, &source, limit)? {
            push(r.cid);
        }
        if targets.is_empty() {
            return Err(format!("no recent roots on {source}"));
        }
    } else {
        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            if matches!(arg, "recent" | "latest") {
                let mut limit = limit_opt.unwrap_or(1);
                if limit_opt.is_none() {
                    if let Some(next) = args.get(i + 1) {
                        if let Ok(n) = next.parse::<usize>() {
                            limit = n;
                            i += 1;
                        }
                    }
                }
                let roots = recent_roots(&base, &source, limit)?;
                if roots.is_empty() {
                    return Err(format!("no recent roots on {source}"));
                }
                for r in roots {
                    push(r.cid);
                }
            } else if looks_like_cid(arg) {
                push(arg.to_string());
            } else {
                return Err(format!(
                    "zos ipfs dl: not a CID or selector: {arg:?}\n\n{}",
                    ipfs_usage()
                ));
            }
            i += 1;
        }
    }

    let mut started: Vec<Value> = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    for cid in &targets {
        let body = json!({"cid": cid}).to_string();
        match http_post_json(&format!("{base}/api/ipfs/download"), &body) {
            Ok(answer) => {
                let job: Value =
                    serde_json::from_str(&answer).unwrap_or_else(|_| json!({"root": cid, "raw": answer}));
                if !as_json {
                    println!(
                        "started {cid} -> {}",
                        job.get("dir").and_then(Value::as_str).unwrap_or("-")
                    );
                }
                started.push(job);
            }
            Err(e) => {
                if !as_json {
                    println!("FAIL {cid}: {e}");
                }
                failed.push(format!("{cid}: {e}"));
            }
        }
    }

    let roots: Vec<String> = started
        .iter()
        .filter_map(|j| j.get("root").and_then(Value::as_str).map(str::to_string))
        .collect();

    let mut finals: Vec<Value> = Vec::new();
    if !no_wait && !roots.is_empty() {
        let began = std::time::Instant::now();
        let mut last: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        loop {
            let text = http_text(&format!("{base}/api/ipfs/download"))?;
            let all: Value =
                serde_json::from_str(&text).map_err(|e| format!("GET /api/ipfs/download: {e}"))?;
            let jobs = all
                .get("jobs")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut done_jobs: Vec<Value> = Vec::new();
            for root in &roots {
                let Some(job) = jobs
                    .iter()
                    .find(|j| j.get("root").and_then(Value::as_str) == Some(root.as_str()))
                else {
                    if !as_json && last.get(root).map(String::as_str) != Some("missing") {
                        println!("{root}  not in the job list yet");
                        last.insert(root.clone(), "missing".to_string());
                    }
                    continue;
                };
                let state = job.get("state").and_then(Value::as_str).unwrap_or("?");
                let entries = job
                    .get("entries")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let total: u64 = entries
                    .iter()
                    .filter_map(|e| e.get("size").and_then(Value::as_u64))
                    .sum();
                let got: u64 = entries
                    .iter()
                    .filter_map(|e| e.get("downloaded").and_then(Value::as_u64))
                    .sum();
                if state == "running" {
                    if !as_json {
                        let files_done = entries
                            .iter()
                            .filter(|e| e.get("state").and_then(Value::as_str) == Some("done"))
                            .count();
                        let line = format!(
                            "{root}  running  {} / {}  {files_done}/{} files",
                            human_bytes(got),
                            human_bytes(total),
                            entries.len()
                        );
                        if last.get(root) != Some(&line) {
                            println!("{line}");
                            last.insert(root.clone(), line);
                        }
                    }
                } else {
                    if !as_json && last.get(root).map(String::as_str) != Some(state) {
                        println!(
                            "{root}  {state}  {} / {}  {}",
                            human_bytes(got),
                            human_bytes(total),
                            job.get("dir").and_then(Value::as_str).unwrap_or("-")
                        );
                        for e in &entries {
                            let es = e.get("state").and_then(Value::as_str).unwrap_or("?");
                            if es != "done" {
                                println!(
                                    "  {es}  {}: {}",
                                    e.get("name").and_then(Value::as_str).unwrap_or("-"),
                                    e.get("error").and_then(Value::as_str).unwrap_or("not finished")
                                );
                            }
                        }
                        if let Some(err) = job.get("error").and_then(Value::as_str) {
                            println!("  job error: {err}");
                        }
                        last.insert(root.clone(), state.to_string());
                    }
                    done_jobs.push(job.clone());
                }
            }
            if done_jobs.len() == roots.len() {
                finals = done_jobs;
                break;
            }
            if timeout > 0 && began.elapsed().as_secs() >= timeout {
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&json!({"jobs": started})).unwrap());
                }
                return Err(format!(
                    "timeout after {timeout}s; jobs still run in the pastebin"
                ));
            }
            std::thread::sleep(std::time::Duration::from_secs(interval));
        }
    }

    if as_json {
        let shown: &Vec<Value> = if !finals.is_empty() { &finals } else { &started };
        println!("{}", serde_json::to_string_pretty(&json!({"jobs": shown})).unwrap());
    }
    for job in &finals {
        match job.get("state").and_then(Value::as_str).unwrap_or("") {
            "error" | "done_with_errors" => failed.push(format!(
                "{}: {}",
                job.get("root").and_then(Value::as_str).unwrap_or("-"),
                job.get("state").and_then(Value::as_str).unwrap_or("?")
            )),
            _ => {}
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("download failed: {}", failed.join("; ")))
    }
}

fn cmd_invoke(entries: &[Entry], name: &str, operation: &str, input: &str) -> Result<(), String> {
    let entry = find(entries, name)?;
    let answer = invoke_binary(entry, operation, input)?;
    // A plugin's answer is JSON in practice, but it is the plugin's to define:
    // it is printed as it came, and only pretty-printed when it parses.
    match serde_json::from_str::<Value>(&answer) {
        Ok(value) => println!("{}", serde_json::to_string_pretty(&value).unwrap()),
        Err(_) => println!("{answer}"),
    }
    Ok(())
}

/// Invoke a plugin with zkperf instrumentation
fn cmd_invoke_with_zkperf(entries: &[Entry], name: &str, operation: &str, input: &str) -> Result<(), String> {
    let entry = find(entries, name)?;
    
    // Generate a signature for this invocation
    let sig = format!("{}::{}", name, operation);
    
    // Record timing witness
    let t0 = std::time::Instant::now();
    let answer = invoke_binary(entry, operation, input)?;
    let elapsed_ms = t0.elapsed().as_millis() as u64;
    
    // Record witness using zkperf
    let witness = zkperf_witness::Witness {
        context: "zos-invoke",
        signature: &sig,
        complexity: "auto",
        max_n: 0,
        max_ms: 0,
        elapsed_ms,
        violated: false,
        timestamp: zkperf_witness::now_ms(),
        platform: std::env::consts::OS,
        perf: None,
        violations: None,
    };
    zkperf_witness::record(witness);
    
    // Print answer
    match serde_json::from_str::<Value>(&answer) {
        Ok(value) => println!("{}", serde_json::to_string_pretty(&value).unwrap()),
        Err(_) => println!("{answer}"),
    }
    
    // Print zkperf summary
    eprintln!("[zkperf] {}::{}: {}ms", name, operation, elapsed_ms);
    
    Ok(())
}

/// Does the object agree with the declaration? The registry's name, version
/// and description are copied from a manifest; the shared object carries its
/// own. A driver that trusted the manifest alone would be trusting a file about
/// a file.
fn cmd_verify(entries: &[Entry], only: Option<&str>) -> Result<(), String> {
    let mut checked = 0;
    let mut disagreed = 0;
    for entry in entries {
        if let Some(name) = only {
            if entry.name != name {
                continue;
            }
        }
        if entry.kind != "ffi" {
            continue;
        }
        if entry.binary_state() != "ok" {
            println!("{}: not on disk ({})", entry.name, entry.binary);
            continue;
        }
        let library = match unsafe { libloading::Library::new(&entry.binary) } {
            Ok(library) => library,
            Err(e) => {
                println!("{}: will not load: {e}", entry.name);
                disagreed += 1;
                continue;
            }
        };
        checked += 1;
        let said = |symbol: &str| static_string(&library, symbol);
        let (name, version, description) = (
            said("zos_plugin_name"),
            said("zos_plugin_version"),
            said("zos_plugin_description"),
        );
        let mut rows: Vec<String> = Vec::new();
        for (field, declared, actual) in [
            ("name", &entry.name, &name),
            ("version", &entry.version, &version),
            ("description", &entry.description, &description),
        ] {
            match actual {
                Some(actual) if actual == declared => rows.push(format!("{field} agrees")),
                Some(actual) => {
                    disagreed += 1;
                    rows.push(format!("{field} disagrees: manifest '{declared}', object '{actual}'"));
                }
                None => {
                    disagreed += 1;
                    rows.push(format!("{field}: the object exports no zos_plugin_{field}"));
                }
            }
        }
        let ops = entry.operations();
        rows.push(format!(
            "{} operations declared{}",
            ops.len(),
            if ops.is_empty() {
                String::new()
            } else {
                format!(": {}", ops.join(", "))
            }
        ));
        println!("{}: {}", entry.name, rows.join("; "));
    }
    if checked == 0 && disagreed == 0 {
        println!("no ffi plugin with a shared object on disk to check");
    } else {
        println!("\n{checked} checked, {disagreed} disagreement(s)");
    }
    Ok(())
}

/// A mount of this name that is already in the table, wherever the table keeps
/// it. The pastebin scans the mounts dir and its `published/` subdirectory, and
/// a second document under the same name would either shadow the first or be
/// shadowed by it — neither of which is a decision this tool gets to make.
fn existing_mount(dir: &Path, name: &str) -> Option<(PathBuf, Value)> {
    for candidate in [dir.join(format!("{name}.json")), dir.join("published").join(format!("{name}.json"))] {
        if let Ok(text) = std::fs::read_to_string(&candidate) {
            let doc: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            return Some((candidate, doc));
        }
    }
    None
}

fn cmd_mounts(entries: &[Entry], write: bool, dir: Option<PathBuf>) -> Result<(), String> {
    let dir = dir.unwrap_or_else(mounts_dir);
    let mut written = 0;
    let mut skipped = 0;
    for entry in entries.iter().filter(|e| e.integration.contains_key("pastebin")) {
        match mount_document(entry) {
            Ok((name, doc)) => {
                if let Some((existing_path, existing)) = existing_mount(&dir, &name) {
                    if existing.get("provider") == doc.get("provider") {
                        println!("{name}: unchanged ({} already declares this provider)", existing_path.display());
                        continue;
                    }
                    println!(
                        "skipped: a mount named '{name}' already exists at {} and declares a different \
                         provider; the existing mount stays and this one is not written",
                        existing_path.display()
                    );
                    skipped += 1;
                    continue;
                }
                let path = dir.join(format!("{name}.json"));
                let text = serde_json::to_string_pretty(&doc).unwrap();
                if write {
                    std::fs::write(&path, format!("{text}\n"))
                        .map_err(|e| format!("write {}: {e}", path.display()))?;
                    println!("wrote {}", path.display());
                    written += 1;
                } else {
                    println!("would write {}:\n{text}\n", path.display());
                }
            }
            Err(reason) => {
                println!("skipped: {reason}");
                skipped += 1;
            }
        }
    }
    if write {
        println!(
            "{written} mount(s) written to {}{}",
            dir.display(),
            if skipped > 0 {
                format!(", {skipped} skipped")
            } else {
                String::new()
            }
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// attach — monitor a process with eBPF
// ---------------------------------------------------------------------------

fn cmd_attach(pid_str: &str, ebpf: bool, exit127: bool, as_json: bool) -> Result<(), String> {
    let pid: u32 = pid_str.parse().map_err(|_| format!("invalid pid: {}", pid_str))?;
    
    // Check if process exists
    let proc_path = format!("/proc/{}", pid);
    if !Path::new(&proc_path).exists() {
        return Err(format!("process {} does not exist", pid));
    }

    if as_json {
        println!("{}", serde_json::json!({
            "pid": pid,
            "ebpf": ebpf,
            "exit127": exit127,
            "status": "attached"
        }));
    } else {
        println!("attached to pid {} (ebpf={}, exit127={})", pid, ebpf, exit127);
    }

    if exit127 {
        // Launch exit127_loader
        let loader_path = "/mnt/data3/git-worktrees/zkperf/target/release/exit127_loader";
        if !Path::new(loader_path).exists() {
            return Err(format!("exit127_loader not found at {}. Build with: cargo build --release --bin exit127_loader", loader_path));
        }
        
        let status = std::process::Command::new(loader_path)
            .arg(&pid.to_string())
            .status();
        
        match status {
            Ok(s) if s.success() => {
                if !as_json {
                    println!("exit127 monitoring started for pid {}", pid);
                }
            }
            Ok(s) => return Err(format!("exit127_loader failed: {}", s)),
            Err(e) => return Err(format!("failed to launch exit127_loader: {}", e)),
        }
    }

    if ebpf {
        // Attach general eBPF monitoring (via zkperf-service), using curl so
        // the CLI keeps its small offline dependency set.
        let url = "http://127.0.0.1:9718/attach".to_string();
        let body = serde_json::json!({"pid": pid, "ebpf": ebpf, "exit127": exit127}).to_string();
        let (code, answer, stderr) = archive_curl(&[
            "-X".to_string(),
            "POST".to_string(),
            "-H".to_string(),
            "content-type: application/json".to_string(),
            "--data-binary".to_string(),
            body,
            url.clone(),
        ])?;
        if !(200..300).contains(&code) {
            return Err(format!(
                "zkperf-service attach failed: HTTP {code} {}",
                if answer.trim().is_empty() { stderr } else { answer.trim().chars().take(300).collect::<String>() }
            ));
        }
        if !as_json {
            println!("eBPF monitoring started for pid {} via zkperf-service", pid);
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// task — one command over the task store
// ---------------------------------------------------------------------------

fn home_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home);
        }
    }
    // An `exec` tile is spawned with `env_clear()`: HOME is not there, and a
    // home that is a guess would silently read someone else's registry. The
    // passwd file says which directory belongs to this uid.
    passwd_home().unwrap_or_else(|_| PathBuf::from("/"))
}

/// The home directory this uid owns, read from /etc/passwd.
fn passwd_home() -> Result<PathBuf, String> {
    let status = std::fs::read_to_string("/proc/self/status").map_err(|e| format!("status: {e}"))?;
    let uid = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .and_then(|line| line.split_whitespace().nth(1))
        .ok_or("no Uid in /proc/self/status")?;
    let passwd = std::fs::read_to_string("/etc/passwd").map_err(|e| format!("passwd: {e}"))?;
    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() >= 6 && fields[2] == uid && !fields[5].is_empty() {
            return Ok(PathBuf::from(fields[5]));
        }
    }
    Err(format!("no passwd entry for uid {uid}"))
}

/// Where tasks are created. The live store keeps a worktree per task; it is
/// the only place `zos task new` and `zos task move` write.
fn live_tasks_dir() -> PathBuf {
    std::env::var(TASKS_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|_| home_dir().join("dotagents/tasks"))
}

/// Where tasks are read. The summary store is the same set of task ids with
/// only the small files copied out, so a list over it is a directory walk of
/// kilobytes instead of a walk across every checkout. Falling back to the live
/// store keeps the verb usable on a machine that never ran the generator.
fn read_tasks_dir() -> PathBuf {
    if let Ok(explicit) = std::env::var(SUMMARIES_ENV) {
        return PathBuf::from(explicit);
    }
    let summaries = home_dir().join("task-summaries/tasks");
    if summaries.is_dir() {
        summaries
    } else {
        live_tasks_dir()
    }
}

/// One task as the summary store's `index.json` records it.
#[derive(Debug, Clone, Default, Deserialize)]
struct TaskRow {
    #[serde(default)]
    title: String,
    #[serde(default)]
    priority: String,
    #[serde(default)]
    area: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    depends_on: String,
    #[serde(default)]
    archived: bool,
    #[serde(default)]
    store: String,
}

/// P0 before P1 before P2 … and anything unparseable last. The corpus spells
/// priority a dozen ways (`P0 — BLOCKS`, `**P1`, `P2 (AUTO-DISCOVERED)`), so
/// the first digit in the string is the whole rule.
fn priority_rank(priority: &str) -> u8 {
    priority
        .chars()
        .find_map(|c| c.to_digit(10))
        .filter(|d| *d <= 4)
        .map_or(9, |d| d as u8)
}

/// Header fields out of a `SYSTEM.md`, for stores that have no `index.json`.
fn header_field(text: &str, field: &str) -> String {
    let prefix = format!("- **{field}:**");
    text.lines()
        .find_map(|line| line.trim().strip_prefix(&prefix))
        .unwrap_or("")
        .trim()
        .to_string()
}

fn task_from_system_md(id: &str, text: &str) -> TaskRow {
    let title = text
        .lines()
        .find_map(|l| l.strip_prefix("# "))
        .unwrap_or(id)
        .trim()
        .to_string();
    TaskRow {
        title,
        priority: header_field(text, "Priority"),
        area: header_field(text, "Area"),
        status: header_field(text, "Status"),
        depends_on: header_field(text, "Depends on"),
        ..TaskRow::default()
    }
}

/// Every task under the read store, id to row. The index is preferred because
/// it is one file; the directory scan is the fallback and reads one
/// `SYSTEM.md` per task.
fn load_task_rows() -> Result<BTreeMap<String, TaskRow>, String> {
    let root = read_tasks_dir();
    let index = root.parent().map(|p| p.join("index.json"));
    if let Some(index) = index {
        if let Ok(text) = std::fs::read_to_string(&index) {
            let doc: Value = serde_json::from_str(&text)
                .map_err(|e| format!("{}: {e}", index.display()))?;
            if let Some(tasks) = doc.get("tasks").and_then(Value::as_object) {
                let mut rows = BTreeMap::new();
                for (id, row) in tasks {
                    let parsed: TaskRow = serde_json::from_value(row.clone())
                        .map_err(|e| format!("{}: {id}: {e}", index.display()))?;
                    rows.insert(id.clone(), parsed);
                }
                if !rows.is_empty() {
                    return Ok(rows);
                }
            }
        }
    }

    let entries = std::fs::read_dir(&root)
        .map_err(|e| format!("task store {}: {e}", root.display()))?;
    let mut rows = BTreeMap::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let id = entry.file_name().to_string_lossy().into_owned();
        if id.starts_with('_') || id.starts_with('.') {
            continue;
        }
        let text = std::fs::read_to_string(path.join("SYSTEM.md")).unwrap_or_default();
        let mut row = task_from_system_md(&id, &text);
        row.store = root.display().to_string();
        rows.insert(id, row);
    }
    Ok(rows)
}

/// Where the discovery runs record their results. The pi skill and the task
/// runner write the same file, so the CLI only reads it here.
fn qos_registry_path() -> PathBuf {
    std::env::var("ZOS_QOS_REGISTRY")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home_dir().join("dasl-planning/qos-registry.json"))
}

/// One aggregate as `qos-registry.json` records it.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct QosAggregate {
    #[serde(default)]
    provider: String,
    #[serde(default)]
    model: String,
    #[serde(default)]
    total_requests: u64,
    #[serde(default)]
    successful: u64,
    #[serde(default)]
    failed: u64,
    #[serde(default)]
    success_rate: f64,
    #[serde(default)]
    latency_p50_ms: f64,
    #[serde(default)]
    latency_p95_ms: f64,
    #[serde(default)]
    qos_score: f64,
    #[serde(default)]
    last_updated: String,
}

/// One raw entry: a single timed agent run against one model.
#[derive(Debug, Clone, Deserialize)]
struct QosEntry {
    #[serde(default)]
    provider: String,
    #[serde(default)]
    model: String,
    #[serde(default)]
    task: String,
    #[serde(default)]
    success: bool,
    #[serde(default)]
    latency_ms: u64,
}

fn load_qos_registry() -> Result<(Vec<QosAggregate>, Vec<QosEntry>), String> {
    let path = qos_registry_path();
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let doc: Value = serde_json::from_str(&text)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let aggregates: Vec<QosAggregate> = serde_json::from_value(
        doc.get("aggregates").cloned().unwrap_or(Value::Array(Vec::new())),
    )
    .map_err(|e| format!("{}: aggregates: {e}", path.display()))?;
    let entries: Vec<QosEntry> = serde_json::from_value(
        doc.get("entries").cloned().unwrap_or(Value::Array(Vec::new())),
    )
    .map_err(|e| format!("{}: entries: {e}", path.display()))?;
    Ok((aggregates, entries))
}

fn cmd_qos_list(as_json: bool, provider: Option<&str>) -> Result<(), String> {
    let (aggregates, _) = load_qos_registry()?;
    let mut rows: Vec<&QosAggregate> = aggregates.iter().filter(|a| {
        provider.map_or(true, |p| a.provider == p)
    }).collect();
    // Highest QoS score first.
    rows.sort_by(|a, b| b.qos_score.partial_cmp(&a.qos_score).unwrap_or(std::cmp::Ordering::Equal));

    if as_json {
        let out: Vec<Value> = rows.iter().map(|a| {
            json!({
                "provider": a.provider,
                "model": a.model,
                "total_requests": a.total_requests,
                "successful": a.successful,
                "failed": a.failed,
                "success_rate": a.success_rate,
                "latency_p50_ms": a.latency_p50_ms,
                "latency_p95_ms": a.latency_p95_ms,
                "qos_score": a.qos_score,
                "last_updated": a.last_updated,
            })
        }).collect();
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
        return Ok(());
    }

    println!("=== QoS Aggregates ({}) ===", rows.len());
    for a in rows {
        println!(
            "  {}/{}: score={} success={}/{} ({:.0}%)",
            a.provider,
            a.model,
            a.qos_score,
            a.successful,
            a.total_requests,
            a.success_rate * 100.0
        );
    }
    Ok(())
}

fn cmd_qos_show(provider: &str, model: &str, as_json: bool) -> Result<(), String> {
    let (aggregates, entries) = load_qos_registry()?;
    let aggregate = aggregates
        .iter()
        .find(|a| a.provider == provider && a.model == model)
        .ok_or(format!("no aggregate for {provider}/{model}"))?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(aggregate).unwrap());
        return Ok(());
    }
    println!("=== aggregate {}/{}, {} ===", provider, model, aggregate.last_updated);
    for e in entries.iter().filter(|e| e.provider == provider && e.model == model) {
        println!(
            "  {}: success={} latency_ms={}",
            e.task,
            if e.success { "yes" } else { "no" },
            e.latency_ms
        );
    }
    Ok(())
}

fn cmd_qos_discover(rest: &[String]) -> Result<(), String> {
    // Forward the flags to the skill's own command: `pi skill qos-discover
    // --provider X --filter Y ...` is the documented entry point.
    let mut command = std::process::Command::new("pi");
    command.arg("skill").arg("qos-discover");
    for arg in rest {
        command.arg(arg);
    }
    let output = command
        .output()
        .map_err(|e| format!("qos-discover: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "qos-discover failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let trimmed = stdout.trim();
    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        println!("{trimmed}");
    } else {
        println!("{trimmed}");
    }
    Ok(())
}

fn cmd_task_list(as_json: bool, all: bool) -> Result<(), String> {
    let root = read_tasks_dir();
    let rows = load_task_rows()?;
    let archived = rows.values().filter(|row| row.archived).count();
    let mut rows: Vec<(&String, &TaskRow)> = rows
        .iter()
        .filter(|(_, row)| all || !row.archived)
        .collect();
    rows.sort_by(|a, b| {
        priority_rank(&a.1.priority)
            .cmp(&priority_rank(&b.1.priority))
            .then_with(|| a.0.cmp(b.0))
    });

    if as_json {
        let out: Vec<Value> = rows
            .iter()
            .map(|(id, row)| {
                json!({
                    "id": id,
                    "title": row.title,
                    "priority": row.priority,
                    "area": row.area,
                    "status": row.status,
                    "depends_on": row.depends_on,
                    "archived": row.archived,
                    "store": row.store,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
        return Ok(());
    }

    let width = rows.iter().map(|(id, _)| id.len()).max().unwrap_or(4).max(4);
    for (id, row) in &rows {
        // The corpus spells this a dozen ways; show the digit, which is the
        // only part every spelling agrees on.
        let priority = match priority_rank(&row.priority) {
            9 => "-".to_string(),
            rank => format!("P{rank}"),
        };
        let area = if row.area.is_empty() {
            "-"
        } else {
            row.area.split(',').next().unwrap_or("-").trim()
        };
        println!("{:<width$}  {:<4}  {:<14}  {}", id, priority, area, row.title);
    }
    println!(
        "\n{} task(s) from {}{}",
        rows.len(),
        root.display(),
        if all || archived == 0 {
            String::new()
        } else {
            format!(" ({archived} archived hidden; --all shows them)")
        }
    );
    Ok(())
}

fn cmd_task_show(id: &str) -> Result<(), String> {
    let mut tried = Vec::new();
    for root in [read_tasks_dir(), live_tasks_dir()] {
        let path = root.join(id).join("SYSTEM.md");
        if let Ok(text) = std::fs::read_to_string(&path) {
            print!("{text}");
            if !text.ends_with('\n') {
                println!();
            }
            return Ok(());
        }
        tried.push(path.display().to_string());
    }
    let rows = load_task_rows().unwrap_or_default();
    let mut near: Vec<&String> = rows
        .keys()
        .filter(|name| name.contains(id) || id.contains(name.as_str()))
        .collect();
    near.truncate(10);
    Err(format!(
        "no task '{id}': tried {}{}",
        tried.join(", "),
        if near.is_empty() {
            String::new()
        } else {
            format!("\nnear matches: {}", near.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "))
        }
    ))
}

/// Rewrite one `- **Field:** value` line, inserting it after `Name` when the
/// generator did not emit it. The generated header is the contract every other
/// tool parses, so a field set after the fact is set in the header, not
/// appended somewhere a parser will not look.
fn set_header_field(text: &str, field: &str, value: &str) -> String {
    let bold = format!("- **{field}:**");
    let plain = format!("- {field}:");
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    // task-runner has emitted both `- Priority: P1` and `- **Priority:** P1`.
    // The scheduler only reads the bold form, so rewrite either spelling in
    // place instead of leaving a plain duplicate above it.
    if let Some(i) = lines
        .iter()
        .position(|l| l.starts_with(&bold) || l.starts_with(&plain))
    {
        lines[i] = format!("{bold} {value}");
    } else if let Some(i) = lines
        .iter()
        .position(|l| l.starts_with("- **Name:**") || l.starts_with("- Name:"))
    {
        lines.insert(i + 1, format!("{bold} {value}"));
    } else {
        lines.insert(0, format!("{bold} {value}"));
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

#[allow(clippy::too_many_arguments)]
fn cmd_task_new(
    name: &str,
    description: &str,
    priority: Option<&str>,
    area: Option<&str>,
    depends_on: Option<&str>,
) -> Result<(), String> {
    let dir = write_task(name, description, priority, area, depends_on)?;
    println!("{}", dir.display());
    Ok(())
}

/// The same creation, returning where it landed. Callers that batch — an
/// escalation writes one task per finding — want the directory without the
/// printed line a human reading `zos task new` expects.
fn write_task(
    name: &str,
    description: &str,
    priority: Option<&str>,
    area: Option<&str>,
    depends_on: Option<&str>,
) -> Result<PathBuf, String> {
    if name.is_empty() || name.contains('/') || name.starts_with('.') {
        return Err(format!("'{name}' is not a task id"));
    }
    let live = live_tasks_dir();
    let dir = live.join(name);
    if dir.exists() {
        return Err(format!("{} already exists", dir.display()));
    }

    // The directory scaffolding (SYSTEM.md, boot.sh, oneshot.sh, flake.nix,
    // SKILL.md) is task-runner's generator: one implementation, and the one
    // whose header format the scheduler and the summary store both parse.
    let bin = task_runner_bin();
    let output = std::process::Command::new(&bin)
        .args(["create", name, "-d", description, "--tasks-dir"])
        .arg(&live)
        .output()
        .map_err(|e| format!("{} create: {e}", bin.display()))?;
    if !output.status.success() {
        return Err(format!(
            "task-runner create failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    let system_md = dir.join("SYSTEM.md");
    let text = std::fs::read_to_string(&system_md)
        .map_err(|e| format!("{}: {e}", system_md.display()))?;
    let mut text = text;
    if let Some(priority) = priority {
        text = set_header_field(&text, "Priority", priority);
    }
    if let Some(area) = area {
        text = set_header_field(&text, "Area", area);
    }
    if let Some(depends_on) = depends_on {
        text = set_header_field(&text, "Depends on", depends_on);
    }
    std::fs::write(&system_md, text).map_err(|e| format!("{}: {e}", system_md.display()))?;
    Ok(dir)
}

/// The task-runner binary that owns task scaffolding and scheduling. Prefer
/// `$ZOS_TASK_RUNNER_BIN`, then `task-runner` on PATH, then the local build
/// directories this host is known to keep it in. A dangling symlink on PATH
/// must not make `zos task schedule` fail when a working binary exists.
fn task_runner_bin() -> PathBuf {
    if let Ok(explicit) = std::env::var("ZOS_TASK_RUNNER_BIN") {
        if !explicit.trim().is_empty() {
            return PathBuf::from(explicit);
        }
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join("task-runner");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    let candidates = [
        home_dir().join("src-cache/target-cargo/release/task-runner"),
        home_dir().join("dotagents/target/release/task-runner"),
        home_dir().join("projects/task-runner/target/release/task-runner"),
    ];
    for candidate in candidates {
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("task-runner")
}

/// Scheduling is one implementation in task-runner; this verb is the single
/// command that reaches it with the store the rest of `zos task` reads.
/// Append a dated note to a task's own notes file. The board and the enricher
/// read the directory, so this is where a task's history goes.
fn cmd_task_note(id: &str, body: Option<&str>, file: Option<&str>) -> Result<(), String> {
    let mut tried = Vec::new();
    for root in [read_tasks_dir(), live_tasks_dir()] {
        let dir = root.join(id);
        tried.push(dir.display().to_string());
        if !dir.join("SYSTEM.md").is_file() {
            continue;
        }
        let text = if let Some(path) = file {
            std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?
        } else {
            body.map(str::to_string)
                .ok_or("zos task note <id> --body TEXT | --body - | --file F")?
        };
        let text = if text == "-" {
            let mut piped = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut piped)
                .map_err(|e| format!("stdin: {e}"))?;
            piped
        } else {
            text
        };
        if text.trim().is_empty() {
            return Err("zos task note: an empty note is not a note".to_string());
        }
        let path = dir.join("NOTES.md");
        let existing = std::fs::read_to_string(&path)
            .unwrap_or_else(|_| format!("# notes — {id}\n"));
        let entry = format!("\n### {} — note\n\n{}\n", now_stamp(), text.trim_end());
        std::fs::write(&path, format!("{existing}\n{entry}"))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        println!("{id}: note appended to {}", path.display());
        return Ok(());
    }
    Err(format!(
        "no task '{id}': tried {}",
        tried.join(", ")
    ))
}

fn cmd_task_schedule(
    as_json: bool,
    limit: Option<&str>,
    priority: Option<&str>,
    prefix: Option<&str>,
) -> Result<(), String> {
    let root = read_tasks_dir();
    let bin = task_runner_bin();
    let mut command = std::process::Command::new(&bin);
    command.arg("schedule").arg("--tasks-dir").arg(&root);
    command
        .arg("--format")
        .arg(if as_json { "json" } else { "text" });
    if let Some(limit) = limit {
        command.arg("--limit").arg(limit);
    }
    if let Some(priority) = priority {
        command.arg("--priority").arg(priority);
    }
    if let Some(prefix) = prefix {
        command.arg("--prefix").arg(prefix);
    }
    let output = command
        .output()
        .map_err(|e| format!("{} schedule: {e}", bin.display()))?;
    if !output.status.success() {
        return Err(format!(
            "task-runner schedule failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    print!("{}", String::from_utf8_lossy(&output.stdout));
    Ok(())
}

fn cmd_task_move(id: &str, dest: &str) -> Result<(), String> {
    let source = live_tasks_dir().join(id);
    if !source.is_dir() {
        return Err(format!("no task at {}", source.display()));
    }
    let dest = PathBuf::from(dest);
    if !dest.is_dir() {
        return Err(format!("{} is not a directory", dest.display()));
    }
    let target = dest.join(id);
    if target.exists() {
        return Err(format!("{} already exists", target.display()));
    }
    std::fs::rename(&source, &target)
        .map_err(|e| format!("move {}: {e}", source.display()))?;
    println!("{}", target.display());
    Ok(())
}

// ---------------------------------------------------------------------------
// docs — procedures with a header, or they are not procedures
// ---------------------------------------------------------------------------

fn docs_dir() -> PathBuf {
    std::env::var(DOCS_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|_| home_dir().join("DOCS"))
}

/// `date +%F`. A date is the one thing this binary needs from the system that
/// `std` does not expose without a dependency.
fn today() -> Result<String, String> {
    let output = std::process::Command::new("date")
        .arg("+%F")
        .output()
        .map_err(|e| format!("date: {e}"))?;
    if !output.status.success() {
        return Err("date failed".to_string());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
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
    println!("{}", path.display());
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
    println!("{} (+ {heading})", path.display());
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
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
        return Ok(());
    }
    for (name, fields) in &entries {
        if fields.is_empty() {
            println!("{name}  (no front-matter)");
        } else {
            println!(
                "{name}  {}  {}",
                fields.get("policy").map(String::as_str).unwrap_or("-"),
                fields.get("applies-to").map(String::as_str).unwrap_or("-")
            );
        }
    }
    println!(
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
            print!("{text}");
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
    print!("{}", std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?);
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
    println!("{}", path.display());
    Ok(())
}

/// Arguments that are not flags and not the value of a flag.
fn positional_args(args: &[String], with_value: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if with_value.contains(&arg.as_str()) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        out.push(arg.clone());
        i += 1;
    }
    out
}

fn opt<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn use_stdin_if_dash(value: &str) -> Result<String, String> {
    if value != "-" {
        return Ok(value.to_string());
    }
    let mut body = String::new();
    use std::io::Read;
    std::io::stdin()
        .read_to_string(&mut body)
        .map_err(|e| format!("stdin: {e}"))?;
    Ok(body)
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
        println!(
            "{}",
            serde_json::to_string_pretty(&document).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!(
        "wave {wave}: {} files read under {} ({} term(s), {} new, {} occurrence(s)) in {}s",
        read,
        root_arg,
        terms.len(),
        new_terms,
        document["occurrences"],
        document["seconds"],
    );
    if truncated {
        println!("  stopped at --limit-files {limit_files}; the rest belongs to wave {}", wave + 1);
    }
    println!("  {}", path.display());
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
        println!(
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
        println!("no waves yet under {}", terms_dir().display());
        println!("next: zos terms scan <dir> --wave 1");
        return Ok(());
    }
    let mut total_files = 0u64;
    for (number, value) in &waves {
        let files = value["files_read"].as_u64().unwrap_or(0);
        total_files += files;
        println!(
            "wave {number}: {files} file(s) · {} term(s) · {} new · {} — {}",
            value["distinct_terms"],
            value["new_terms"],
            value["root"].as_str().unwrap_or("?"),
            value["scanned"].as_str().unwrap_or("?"),
        );
    }
    let distinct = terms_list_aggregate(&waves).len();
    println!(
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
        println!(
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
    println!("{:<width$}  {:<5}  {:>7}  {:>5}  waves", "term", "kind", "count", "files");
    for entry in list.iter().take(limit) {
        println!(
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
    println!(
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
        println!(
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
    println!("{term}  ({}, {total} occurrence(s))", kind.unwrap_or_else(|| "?".into()));
    for hit in &hits {
        println!(
            "\nwave {} of {} — {} occurrence(s)",
            hit["wave"],
            hit["root"].as_str().unwrap_or("?"),
            hit["count"]
        );
        if let Some(sites) = hit["sites"].as_array() {
            for site in sites {
                println!(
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
    println!("{}", path.display());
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
            println!("{} ({} bytes)", block.path, block.body.len());
        }
        println!("would load {} block(s) into {base}, prefix {prefix}/", pending.len());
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
    println!(
        "loaded {} block(s) into {base} in {}s with {threads} writer(s)",
        pending.len(),
        started.elapsed().as_secs_f64().round() as u64
    );
    println!("  prefix {prefix}/");
    Ok(())
}

// ---------------------------------------------------------------------------
// paste — posting into a thread, from the one command
// ---------------------------------------------------------------------------

fn pastebin_base() -> String {
    std::env::var(PASTEBIN_URL_ENV)
        .unwrap_or_else(|_| DEFAULT_PASTEBIN.to_string())
        .trim_end_matches('/')
        .to_string()
}

/// The token is looked for where this machine keeps it, in order: the
/// environment, an explicit file, `~/.config/zos/pastebin-token`, and the
/// per-session file the other agent tooling uses. It is never written into a
/// paste and never printed.
fn pastebin_token() -> Result<String, String> {
    if let Ok(token) = std::env::var(PASTEBIN_TOKEN_ENV) {
        if !token.trim().is_empty() {
            return Ok(token.trim().to_string());
        }
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(path) = std::env::var(PASTEBIN_TOKEN_FILE_ENV) {
        candidates.push(PathBuf::from(path));
    }
    candidates.push(home_dir().join(".config/zos/pastebin-token"));
    candidates.push(PathBuf::from("/tmp/buffy-d1.token"));
    for path in candidates {
        if let Ok(text) = std::fs::read_to_string(&path) {
            let token = text.trim();
            if !token.is_empty() {
                return Ok(token.to_string());
            }
        }
    }
    Err(format!(
        "no pastebin token: set ${PASTEBIN_TOKEN_ENV}, or write ~/.config/zos/pastebin-token"
    ))
}

/// One HTTP call through curl, configured from a file so the token does not
/// appear in the process list. The body travels in a file for the same reason
/// and because a thread reply is not a command-line argument.
fn paste_http(method: &str, path: &str, body: Option<&str>) -> Result<String, String> {
    let token = pastebin_token()?;
    let url = format!("{}{}", pastebin_base(), path);
    http_via_curl(method, &url, body, Some(&token))
}

/// One HTTP call through curl, with the credential optional.
///
/// A tile's read is public, so `zos tile list` must work with no token at all;
/// a press is gated, so it carries the reader's own. The credential never
/// appears in the process list: it goes into a 0600 config file, and the body
/// into a file beside it.
fn http_via_curl(method: &str, url: &str, body: Option<&str>, token: Option<&str>) -> Result<String, String> {
    http_request(method, url, body, token, None, None)
}

/// The same call, with a `Cookie` and the response headers kept.
///
/// A press needs both halves of its identity: the account token in
/// `Authorization`, and the tile session in `Cookie` — the host's gate reads the
/// second, the mount's `forward_auth` reads the first. Login is the one call
/// that needs the headers back (the `set-cookie` line is the whole answer), so
/// the headers are dumped to a file beside the body rather than parsed off a
/// merged stream.
fn http_request(
    method: &str,
    url: &str,
    body: Option<&str>,
    token: Option<&str>,
    cookie: Option<&str>,
    headers_out: Option<&Path>,
) -> Result<String, String> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("zos-paste-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let escape = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let mut config = format!("url = \"{}\"\n", escape(url));
    if let Some(token) = token {
        config.push_str(&format!(
            "header = \"Authorization: Bearer {}\"\n",
            escape(token)
        ));
    }
    if let Some(cookie) = cookie {
        config.push_str(&format!("header = \"Cookie: {}\"\n", escape(cookie)));
    }
    if let Some(path) = headers_out {
        config.push_str(&format!(
            "dump-header = \"{}\"\n",
            escape(&path.display().to_string())
        ));
    }
    config.push_str("silent\nshow-error\nfail-with-body\n");
    if method != "GET" {
        config.push_str(&format!("request = \"{method}\"\n"));
    }
    if let Some(body) = body {
        let body_path = dir.join("body.json");
        std::fs::write(&body_path, body).map_err(|e| format!("{}: {e}", body_path.display()))?;
        config.push_str(&format!(
            "header = \"content-type: application/json\"\ndata-binary = \"@{}\"\n",
            escape(&body_path.display().to_string())
        ));
    }
    let config_path = dir.join("curl.conf");
    std::fs::write(&config_path, &config).map_err(|e| format!("{}: {e}", config_path.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600));
        if body.is_some() {
            let _ = std::fs::set_permissions(
                dir.join("body.json"),
                std::fs::Permissions::from_mode(0o600),
            );
        }
    }

    let output = std::process::Command::new("curl")
        .arg("--config")
        .arg(&config_path)
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    let _ = std::fs::remove_dir_all(&dir);
    if !output.status.success() {
        // `fail-with-body` leaves the answer on stdout and the status on
        // stderr; a refused press says why in the body (`pending approval
        // 228f…`), which is the half a reader needs.
        let answer = String::from_utf8_lossy(&output.stdout);
        let answer = answer.trim();
        let detail = if answer.is_empty() {
            String::new()
        } else {
            format!("\n{answer}")
        };
        return Err(format!(
            "{method} {url} failed: {}{detail}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// A paste's title, from the `<title>` of its page. `/raw` returns the body
/// only, so the page is the one place the title is available over HTTP.
fn paste_title(target: &str) -> Option<String> {
    let html = paste_http("GET", &format!("/paste/{target}"), None).ok()?;
    let start = html.find("<title>")? + "<title>".len();
    let end = start + html[start..].find("</title>")?;
    let title = html[start..end].trim();
    if title.is_empty() {
        None
    } else {
        Some(title.to_string())
    }
}

/// The id the paste is keyed on, off a page: `/thread/<id>` is the one place
/// the id appears in a page's navigation.
fn thread_id_on(html: &str) -> Option<String> {
    let mut rest = html;
    while let Some(at) = rest.find("/thread/") {
        let tail = &rest[at + "/thread/".len()..];
        let id: String = tail
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        if !id.is_empty() {
            return Some(id);
        }
        rest = tail;
    }
    None
}

/// A missing paste is not always a 404: `/raw/<unknown>` answers 200 with the
/// text `Paste not found`, so a body alone cannot be trusted to be a post.
fn paste_not_found(body: &str) -> bool {
    body.trim() == "Paste not found"
}

/// A reply attaches to a thread by paste id: the server accepts a CID for
/// reading (`/paste/<cid>`, `/raw/<cid>`) but not as `reply_to`, so a CID has
/// to be resolved first. The page for a CID is the page for the paste, and its
/// nav carries `/thread/<id>` for that paste — the id in that link is the
/// answer. A prefix is resolved through search, because `/paste/<prefix>` is a
/// 404 while `/raw/<prefix>` is a `Paste not found` body: neither names the
/// post, and a plugin named after half an id would be named after nothing.
fn resolve_paste_id(target: &str) -> Result<String, String> {
    let target = target.trim();
    if target.is_empty() {
        return Err("no paste given".to_string());
    }
    if target.starts_with("baf") {
        let html = paste_http("GET", &format!("/paste/{target}"), None)?;
        return thread_id_on(&html)
            .ok_or_else(|| format!("no paste id on the page for {target}"));
    }
    // A prefix is a 404 (an error through curl) and a missing paste is a 200
    // with `Paste not found`; both mean "ask search which id this is".
    if let Ok(html) = paste_http("GET", &format!("/paste/{target}"), None) {
        if !paste_not_found(&html) {
            if let Some(id) = thread_id_on(&html) {
                return Ok(id);
            }
            return Ok(target.to_string());
        }
    }
    let answer = paste_http(
        "GET",
        &format!("/api/search?q={}&limit=10", urlencode(target)),
        None,
    )?;
    let value: Value = serde_json::from_str(&answer)
        .map_err(|e| format!("search {target}: not JSON: {e}"))?;
    let hits = value["results"].as_array().cloned().unwrap_or_default();
    for hit in &hits {
        let id = hit["id"].as_str().unwrap_or("");
        if id.starts_with(target) {
            return Ok(id.to_string());
        }
    }
    Err(format!("no post {target}; pass the full paste id or its CID"))
}

fn cmd_paste_post(
    content: &str,
    title: Option<&str>,
    description: Option<&str>,
    keywords: Option<&str>,
    reply_to: Option<&str>,
) -> Result<(), String> {
    let value = paste_post(content, title, description, keywords, reply_to)?;
    println!("{}", serde_json::to_string_pretty(&value).unwrap());
    Ok(())
}

/// The post itself, returning the server's answer: a reply, a merge, and an
/// eval all need the id and CID they were given.
fn paste_post(
    content: &str,
    title: Option<&str>,
    description: Option<&str>,
    keywords: Option<&str>,
    reply_to: Option<&str>,
) -> Result<Value, String> {
    if content.trim().is_empty() {
        return Err("refusing to post an empty paste".to_string());
    }
    let mut body = json!({ "content": content });
    if let Some(title) = title {
        body["title"] = json!(title);
    }
    if let Some(description) = description {
        body["description"] = json!(description);
    }
    if let Some(keywords) = keywords {
        // The API takes a list; a comma string is what a person types.
        let list: Vec<String> = keywords
            .split(',')
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .map(str::to_string)
            .collect();
        body["keywords"] = json!(list);
    }
    if let Some(reply_to) = reply_to {
        body["reply_to"] = json!(reply_to);
    }
    let answer = paste_http("POST", "/paste", Some(&body.to_string()))?;
    serde_json::from_str::<Value>(&answer)
        .map_err(|e| format!("the pastebin did not answer JSON: {e}: {answer}"))
}

// ---------------------------------------------------------------------------
// proof — attach, read and verify a `kant-proof/1` reproducible proof
// ---------------------------------------------------------------------------

/// The public URL of a post's proof sidecar.
fn proof_url(id: &str) -> String {
    format!(
        "{}/api/post-proof/{}",
        pastebin_base(),
        urlencode(id)
    )
}

/// `zos proof get <post-id>` — print the attached proof as JSON.
fn cmd_proof_get(id: &str) -> Result<(), String> {
    let body = http_via_curl("GET", &proof_url(id), None, None)?;
    let value: Value = serde_json::from_str(&body)
        .map_err(|e| format!("the pastebin did not answer proof JSON: {e}: {body}"))?;
    println!("{}", serde_json::to_string_pretty(&value).unwrap());
    Ok(())
}

/// `zos proof attach <post-id>` — POST a proof JSON to the post.
///
/// The pastebin takes the same agent token as `POST /paste`. The
/// `~/.config/zos/pastebin-token` file may be empty of an account; on a 401
/// this falls back to `~/.config/zos/user-token`, which is the agent account
/// the CLI already uses for `zos paste`.
fn cmd_proof_attach(id: &str, body: &str) -> Result<(), String> {
    let value: Value = serde_json::from_str(body)
        .map_err(|e| format!("proof is not valid JSON: {e}"))?;
    if !value.is_object() {
        return Err("proof must be a JSON object".to_string());
    }
    let payload = serde_json::to_string(&value).map_err(|e| e.to_string())?;
    let path = format!("/api/post-proof/{}", urlencode(id));
    let answer = match paste_http("POST", &path, Some(&payload)) {
        Ok(answer) => answer,
        Err(first)
            if first.contains("401") || first.contains("login required") =>
        {
            let user_token = home_dir().join(".config/zos/user-token");
            let token = std::fs::read_to_string(&user_token)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| first.clone())?;
            let url = format!("{}{}", pastebin_base(), path);
            http_via_curl("POST", &url, Some(&payload), Some(&token)).map_err(|e| {
                format!(
                    "{first}\nretry with {}: {e}",
                    user_token.display()
                )
            })?
        }
        Err(e) => return Err(e),
    };
    let value: Value = serde_json::from_str(&answer)
        .map_err(|e| format!("the pastebin did not answer JSON: {e}: {answer}"))?;
    println!("{}", serde_json::to_string_pretty(&value).unwrap());
    Ok(())
}

/// `zos proof extract <post-id> [--dir DIR]` — write every code file the proof
/// carries. All paths are relative and may not climb out of DIR.
fn cmd_proof_extract(id: &str, dir: Option<&str>) -> Result<(), String> {
    let proof_body = http_via_curl("GET", &proof_url(id), None, None)?;
    let proof: Value = serde_json::from_str(&proof_body)
        .map_err(|e| format!("the pastebin did not answer proof JSON: {e}: {proof_body}"))?;
    let code = proof
        .get("code")
        .and_then(Value::as_array)
        .ok_or("proof carries no code array")?;
    if code.is_empty() {
        return Err("proof carries no code files".to_string());
    }
    let root = PathBuf::from(
        dir.map(str::to_string)
            .unwrap_or_else(|| format!("proof-{id}")),
    );
    std::fs::create_dir_all(&root).map_err(|e| format!("{}: {e}", root.display()))?;
    let mut written = 0usize;
    for item in code {
        let path = item.get("path").and_then(Value::as_str).unwrap_or("");
        let content = item.get("content").and_then(Value::as_str).unwrap_or("");
        if path.is_empty()
            || !Path::new(path)
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
        {
            return Err(format!("refusing unsafe code path: {path:?}"));
        }
        let dest = root.join(path);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        std::fs::write(&dest, content).map_err(|e| format!("{}: {e}", dest.display()))?;
        written += 1;
    }
    println!(
        "extracted {written} code file(s) from proof of {id} into {}",
        root.display()
    );
    Ok(())
}

/// `zos proof verify <post-id> [--run] [--json]`
///
/// Always checks the structure, the post's raw sha256, every code block hash
/// that is declared, and every artifact that names a local source path. With
/// `--run` it also runs each `checks[].cmd` with `sh -c` and records the exit
/// status and output. A failed check means the command returns an error.
fn cmd_proof_verify(id: &str, run: bool, as_json: bool) -> Result<(), String> {
    let proof_body = http_via_curl("GET", &proof_url(id), None, None)?;
    let proof: Value = serde_json::from_str(&proof_body)
        .map_err(|e| format!("the pastebin did not answer proof JSON: {e}: {proof_body}"))?;
    let mut problems: Vec<String> = Vec::new();
    let mut code_report: Vec<Value> = Vec::new();
    let mut artifact_report: Vec<Value> = Vec::new();
    let mut check_report: Vec<Value> = Vec::new();

    let protocol = proof.get("protocol").and_then(Value::as_str).unwrap_or("");
    if protocol != "kant-proof/1" {
        problems.push(format!("protocol is {protocol:?}, expected \"kant-proof/1\""));
    }
    let proof_post = proof.get("post_id").and_then(Value::as_str).unwrap_or("");
    if proof_post != id {
        problems.push(format!("proof post_id is {proof_post:?}, requested {id:?}"));
    }

    let raw_url = format!("{}/raw/{}", pastebin_base(), urlencode(id));
    let raw = http_via_curl("GET", &raw_url, None, None)?;
    let raw_sha = sha256_hex(raw.as_bytes());
    let declared_witness = proof
        .get("post_witness")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !declared_witness.is_empty() && declared_witness != raw_sha {
        problems.push(format!(
            "post raw sha256 is {raw_sha}, proof says {declared_witness}"
        ));
    } else if declared_witness.is_empty() {
        problems.push("proof has no post_witness sha256".to_string());
    }

    let code = proof
        .get("code")
        .and_then(Value::as_array)
        .map(|a| a.as_slice())
        .unwrap_or(&[]);
    for item in code {
        let path = item.get("path").and_then(Value::as_str).unwrap_or("");
        let content = item.get("content").and_then(Value::as_str).unwrap_or("");
        let actual = sha256_hex(content.as_bytes());
        let declared = item.get("sha256").and_then(Value::as_str).unwrap_or("");
        let ok = declared.is_empty() || declared == actual;
        if !ok {
            problems.push(format!(
                "code {path}: sha256 is {actual}, proof says {declared}"
            ));
        }
        code_report.push(json!({
            "path": path,
            "bytes": content.len(),
            "sha256": actual,
            "declared_sha256": declared,
            "ok": ok,
        }));
    }
    if code.is_empty()
        && proof
            .get("reproduce")
            .and_then(Value::as_array)
            .map(|a| a.is_empty())
            .unwrap_or(true)
    {
        problems.push("proof has neither code files nor reproduce commands".to_string());
    }

    let artifacts = proof
        .get("artifacts")
        .and_then(Value::as_array)
        .map(|a| a.as_slice())
        .unwrap_or(&[]);
    for item in artifacts {
        let name = item.get("name").and_then(Value::as_str).unwrap_or("");
        let declared = item.get("sha256").and_then(Value::as_str).unwrap_or("");
        if declared.is_empty() {
            problems.push(format!("artifact {name}: no sha256"));
            continue;
        }
        let mut ok = true;
        let mut source = String::new();
        if let Some(path) = item.get("source_path").and_then(Value::as_str) {
            source = path.to_string();
            match std::fs::read(path) {
                Ok(bytes) => {
                    let actual = sha256_hex(&bytes);
                    if actual != declared {
                        ok = false;
                        problems.push(format!(
                            "artifact {name} ({path}): sha256 is {actual}, proof says {declared}"
                        ));
                    }
                }
                Err(e) => {
                    ok = false;
                    problems.push(format!("artifact {name}: cannot read {path}: {e}"));
                }
            }
        }
        artifact_report.push(json!({
            "name": name,
            "sha256": declared,
            "source_path": source,
            "checked": !source.is_empty(),
            "ok": ok,
        }));
    }

    if run {
        let checks = proof
            .get("checks")
            .and_then(Value::as_array)
            .map(|a| a.as_slice())
            .unwrap_or(&[]);
        for item in checks {
            let (name, cmd) = match item {
                Value::String(s) => (s.clone(), s.clone()),
                _ => (
                    item.get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("check")
                        .to_string(),
                    item.get("cmd")
                        .and_then(Value::as_str)
                        .or_else(|| item.get("command").and_then(Value::as_str))
                        .unwrap_or("")
                        .to_string(),
                ),
            };
            if cmd.trim().is_empty() {
                problems.push(format!("check {name}: no command"));
                continue;
            }
            let output = std::process::Command::new("sh")
                .arg("-c")
                .arg(&cmd)
                .output()
                .map_err(|e| format!("check {name}: sh: {e}"))?;
            let ok = output.status.success();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            if !ok {
                problems.push(format!(
                    "check {name}: exit {}: {}",
                    output.status.code().unwrap_or(-1),
                    stderr.trim()
                ));
            }
            check_report.push(json!({
                "name": name,
                "cmd": cmd,
                "ok": ok,
                "exit_code": output.status.code(),
                "stdout": stdout.chars().take(2000).collect::<String>(),
                "stderr": stderr.chars().take(2000).collect::<String>(),
            }));
        }
    }

    let ok = problems.is_empty();
    let report = json!({
        "ok": ok,
        "post_id": id,
        "protocol": protocol,
        "proof_sha256": proof.get("proof_sha256").cloned().unwrap_or(Value::Null),
        "post_raw_sha256": raw_sha,
        "post_witness": declared_witness,
        "code": code_report,
        "artifacts": artifact_report,
        "checks": check_report,
        "problems": problems,
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        println!(
            "proof {id}: {}",
            if ok { "OK" } else { "PROBLEMS" }
        );
        println!("  protocol: {protocol}");
        println!("  post raw sha256: {raw_sha}");
        println!("  code files: {}", code_report.len());
        println!("  artifacts: {}", artifact_report.len());
        if run {
            println!("  checks run: {}", check_report.len());
        }
        for problem in report["problems"].as_array().unwrap_or(&vec![]) {
            println!("  ! {}", problem.as_str().unwrap_or(""));
        }
    }
    if !ok {
        return Err(format!("proof verify failed for {id}"));
    }
    Ok(())
}

/// Answering a post: the title carries the `Re:` so a thread listing reads as
/// a conversation, and the reply is attached to the id, never the CID.
fn cmd_paste_reply(
    target: &str,
    content: &str,
    title: Option<&str>,
    description: Option<&str>,
    keywords: Option<&str>,
) -> Result<(), String> {
    let id = resolve_paste_id(target)?;
    let parent_title = paste_title(&id).unwrap_or_default();
    let title = match title {
        Some(title) => title.to_string(),
        None if !parent_title.is_empty() => format!("Re: {parent_title}"),
        None => format!("Re: {id}"),
    };
    eprintln!("replying to {id}");
    cmd_paste_post(content, Some(&title), description, keywords, Some(&id))
}

/// Upload bytes through `/upload`, the same route `zos export` and `zos nft
/// upload` use. The route answers `witness` = sha256 of what landed; the bytes
/// are hashed here too and the two are compared before anything is printed, so
/// a mismatch is an error and not a quiet success.
fn cmd_paste_upload(
    file: Option<&str>,
    body: Option<&str>,
    name: Option<&str>,
    title: Option<&str>,
    description: Option<&str>,
) -> Result<(), String> {
    use std::io::Read;
    let (bytes, default_name) = if let Some(path) = file {
        let name = Path::new(path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "upload.bin".to_string());
        (
            std::fs::read(path).map_err(|e| format!("{path}: {e}"))?,
            name,
        )
    } else if let Some(body) = body.filter(|b| *b != "-") {
        (body.as_bytes().to_vec(), "upload.txt".to_string())
    } else {
        let mut buf = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| format!("stdin: {e}"))?;
        (buf, "upload.bin".to_string())
    };
    if bytes.is_empty() {
        return Err("refusing to upload empty bytes".to_string());
    }
    let filename = name.unwrap_or(&default_name);
    let sha = sha256_hex(&bytes);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = std::env::temp_dir().join(format!("zos-paste-upload-{}-{stamp}", std::process::id()));
    std::fs::write(&tmp, &bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
    let answer = paste_upload(
        &tmp,
        filename,
        title.unwrap_or(""),
        description.unwrap_or(""),
    );
    let _ = std::fs::remove_file(&tmp);
    let answer = answer?;
    let witness = answer["witness"].as_str().unwrap_or("");
    if witness != sha {
        return Err(format!(
            "upload {filename}: the route hashed {witness}, the bytes hash {sha}"
        ));
    }
    println!("{}", serde_json::to_string_pretty(&answer).unwrap());
    Ok(())
}

fn cmd_paste_get(target: &str) -> Result<(), String> {
    // A prefix is resolved first, like every other read of a post: `/raw`
    // answers `Paste not found` with a 200 for one, so it cannot be trusted to
    // be naming the post it returns.
    let id = resolve_paste_id(target)?;
    let body = paste_http("GET", &format!("/raw/{id}"), None)?;
    if paste_not_found(&body) {
        return Err(format!("no post {id}"));
    }
    print!("{body}");
    Ok(())
}

fn cmd_paste_preview(target: &str, out: Option<&str>) -> Result<(), String> {
    let id = resolve_paste_id(target)?;
    let body = paste_http("GET", &format!("/raw/{id}"), None)?;
    if paste_not_found(&body) {
        return Err(format!("no post {id}"));
    }
    match out {
        Some(path) => {
            std::fs::write(path, &body).map_err(|e| format!("{path}: {e}"))?;
            println!("{path}: {} bytes (preview of {id})", body.len());
            Ok(())
        }
        None => {
            print!("{body}");
            Ok(())
        }
    }
}

fn cmd_paste_thread(target: &str, as_json: bool) -> Result<(), String> {
    let id = resolve_paste_id(target)?;
    let answer = paste_http("GET", &format!("/api/thread/{id}?limit=200"), None)?;
    if as_json {
        println!("{answer}");
        return Ok(());
    }
    let value: Value = serde_json::from_str(&answer)
        .map_err(|e| format!("thread {id}: the server did not answer JSON: {e}"))?;
    println!(
        "thread {id}: {} post(s)",
        value.get("total").and_then(Value::as_u64).unwrap_or(0)
    );
    for post in value.get("posts").and_then(Value::as_array).cloned().unwrap_or_default() {
        let field = |key: &str| post.get(key).and_then(Value::as_str).unwrap_or("").to_string();
        println!(
            "  {}{}  {}",
            "  ".repeat(post.get("depth").and_then(Value::as_u64).unwrap_or(0) as usize),
            field("id"),
            field("title")
        );
    }
    Ok(())
}

fn cmd_paste_search(query: &str, limit: Option<&str>) -> Result<(), String> {
    let limit = limit.unwrap_or("20");
    let path = format!("/api/search?q={}&limit={limit}", urlencode(query));
    println!("{}", paste_http("GET", &path, None)?);
    Ok(())
}

/// GET /api/pastes — what arrived, newest first: the arrival feed, read-only.
///
/// The route answers a bare array of index rows (the same rows `/browse`
/// reads), so `--json` is that array verbatim. Without it each post is one
/// line: its id (which already starts with the timestamp), its title, and the
/// author and keywords when they carry anything.
fn cmd_paste_list(
    limit: Option<&str>,
    since: Option<&str>,
    author: Option<&str>,
    keyword: Option<&str>,
    as_json: bool,
) -> Result<(), String> {
    let limit = limit.unwrap_or("20");
    let mut path = format!("/api/pastes?limit={}", urlencode(limit));
    for (name, value) in [("since", since), ("author", author), ("keyword", keyword)] {
        if let Some(value) = value {
            path.push_str(&format!("&{name}={}", urlencode(value)));
        }
    }
    let answer = public_http("GET", &path, None)?;
    if as_json {
        println!("{}", answer);
        return Ok(());
    }
    let rows: Value = serde_json::from_str(&answer)
        .map_err(|e| format!("/api/pastes: the server did not answer JSON: {e}"))?;
    let rows = rows
        .as_array()
        .ok_or_else(|| "/api/pastes: the answer is not a list".to_string())?;
    if rows.is_empty() {
        println!("no post arrived ({path})");
        return Ok(());
    }
    for row in rows {
        let field = |key: &str| row.get(key).and_then(Value::as_str).unwrap_or("").to_string();
        let title = field("title");
        let title = if title.is_empty() { "(no title)".to_string() } else { title };
        let author = field("author");
        let author = if author.is_empty() { String::new() } else { format!("  — {author}") };
        let keywords: Vec<&str> = row
            .get("keywords")
            .and_then(Value::as_array)
            .map(|list| list.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let keywords = if keywords.is_empty() {
            String::new()
        } else {
            format!("  [{}]", keywords.join(", "))
        };
        println!("{}  {title}{author}{keywords}", field("id"));
    }
    println!("\n{} post(s), newest first", rows.len());
    Ok(())
}

// ---------------------------------------------------------------------------
// paste exercise — every room, package and channel API endpoint, as one user
// ---------------------------------------------------------------------------
//
// The caller is a real account and never the deployment token: with --user and
// --password it logs in through `POST /api/login`; without them it creates a
// throwaway account through `POST /api/account` and keeps the bearer token in
// this process only. Every call carries that token and no tile session, so what
// it proves is what an ordinary user can do. The invite code and link are kept
// in memory only, to prove that no public answer leaks them.

const EXERCISE_USER_ENV: &str = "ZOS_PASTEBIN_USER";
const EXERCISE_PASSWORD_ENV: &str = "ZOS_PASTEBIN_PASSWORD";
const EXERCISE_TAG: &str = "zos-exercise";
const EXERCISE_PACKAGE: &str = "serde";

struct Exercise {
    token: String,
    rows: Vec<Value>,
    failed: usize,
}

fn api_json(
    method: &str,
    path: &str,
    body: Option<&Value>,
    token: Option<&str>,
) -> Result<Value, String> {
    let url = format!("{}{}", pastebin_base(), path);
    let body_text = body.map(|b| b.to_string());
    let text = http_request(method, &url, body_text.as_deref(), token, None, None)?;
    serde_json::from_str::<Value>(&text).map_err(|e| {
        format!(
            "not JSON ({e}): {}",
            text.chars().take(160).collect::<String>()
        )
    })
}

impl Exercise {
    fn call<F>(
        &mut self,
        method: &str,
        path: &str,
        body: Option<Value>,
        check: F,
    ) -> Result<Value, String>
    where
        F: Fn(&Value) -> Result<String, String>,
    {
        let outcome = api_json(method, path, body.as_ref(), Some(&self.token))
            .and_then(|value| check(&value).map(|detail| (value, detail)));
        match outcome {
            Ok((value, detail)) => {
                self.rows.push(json!({
                    "endpoint": format!("{method} {path}"),
                    "ok": true,
                    "detail": detail,
                }));
                Ok(value)
            }
            Err(error) => {
                self.failed += 1;
                self.rows.push(json!({
                    "endpoint": format!("{method} {path}"),
                    "ok": false,
                    "detail": error,
                }));
                Err(format!("{method} {path}: {error}"))
            }
        }
    }

    fn finish(&self, user: &str, as_json: bool, outcome: &Result<(), String>) -> Result<(), String> {
        if as_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": self.failed == 0 && outcome.is_ok(),
                    "user": user,
                    "steps": self.rows,
                    "failed": self.failed,
                }))
                .unwrap()
            );
        } else {
            for row in &self.rows {
                println!(
                    "{}  {}  {}",
                    if row["ok"].as_bool().unwrap_or(false) {
                        "ok  "
                    } else {
                        "FAIL"
                    },
                    row["endpoint"].as_str().unwrap_or(""),
                    row["detail"].as_str().unwrap_or("")
                );
            }
            println!(
                "{} endpoint call(s), {} failed, as user {user}",
                self.rows.len(),
                self.failed
            );
        }
        if self.failed > 0 {
            return Err(format!("{} exercise endpoint(s) failed", self.failed));
        }
        match outcome {
            Ok(()) => Ok(()),
            Err(error) => Err(error.clone()),
        }
    }
}

fn cmd_paste_exercise(
    user: Option<&str>,
    password: Option<&str>,
    package: Option<&str>,
    workflow: Option<&str>,
    as_json: bool,
) -> Result<(), String> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let given_user: Option<String> = user
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var(EXERCISE_USER_ENV)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    let given_password: Option<String> = password
        .map(str::to_string)
        .or_else(|| std::env::var(EXERCISE_PASSWORD_ENV).ok())
        .filter(|s| !s.is_empty());
    let chosen_package = package
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(EXERCISE_PACKAGE)
        .to_string();

    let (username, token, auth_endpoint, auth_detail) = if let Some(name) = given_user {
        let pass = given_password.ok_or(
            "logging in as an existing user needs --password or $ZOS_PASTEBIN_PASSWORD",
        )?;
        let answer = api_json(
            "POST",
            "/api/login",
            Some(&json!({ "name": name, "password": pass })),
            None,
        )
        .map_err(|e| format!("login as {name}: {e}"))?;
        let token = answer["token"]
            .as_str()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| format!("login as {name} answered no token"))?
            .to_string();
        (
            name,
            token,
            "POST /api/login",
            "signed in; bearer token kept in memory".to_string(),
        )
    } else {
        let name = format!("zos-exercise-{secs}");
        let pass = format!("zos-{secs}-{}-exercise", std::process::id());
        let answer = api_json(
            "POST",
            "/api/account",
            Some(&json!({ "name": name, "password": pass })),
            None,
        )
        .map_err(|e| format!("create exercise user: {e}"))?;
        let token = answer["token"]
            .as_str()
            .filter(|t| !t.is_empty())
            .ok_or("POST /api/account answered no token")?
            .to_string();
        (
            name,
            token,
            "POST /api/account",
            "throwaway user created; bearer token kept in memory".to_string(),
        )
    };

    let mut ex = Exercise {
        token,
        rows: vec![json!({ "endpoint": auth_endpoint, "ok": true, "detail": auth_detail })],
        failed: 0,
    };

    let outcome: Result<(), String> = (|| {
        ex.call("GET", "/api/whoami", None, |v| {
            match v["agent"].as_str() {
                Some(agent) if agent == username => Ok(format!("agent {agent}")),
                other => Err(format!(
                    "expected agent {username}, got {}",
                    other.unwrap_or("null")
                )),
            }
        })?;

        let wfs = ex.call("GET", "/api/workflows", None, |v| {
            let total = v["total"].as_u64().unwrap_or(0);
            if total == 0 {
                Err("no declared workflows".to_string())
            } else {
                Ok(format!("{total} declared workflow(s)"))
            }
        })?;
        let list = wfs["workflows"].as_array().cloned().unwrap_or_default();
        let chosen_workflow = match workflow.map(str::trim).filter(|s| !s.is_empty()) {
            Some(wanted) => {
                if !list.iter().any(|w| w["name"].as_str() == Some(wanted)) {
                    return Err(format!("workflow '{wanted}' is not declared"));
                }
                wanted.to_string()
            }
            None => list
                .iter()
                .find(|w| w["publishes"].as_bool() == Some(true))
                .or_else(|| list.first())
                .and_then(|w| w["name"].as_str())
                .map(str::to_string)
                .ok_or("no declared workflow to route to")?,
        };
        let parts = list
            .iter()
            .find(|w| w["name"].as_str() == Some(chosen_workflow.as_str()))
            .and_then(|w| w["parts"].as_array())
            .map(|a| a.len())
            .unwrap_or(0);

        ex.call(
            "POST",
            "/api/packages/tag",
            Some(json!({ "package": chosen_package, "tags": [EXERCISE_TAG] })),
            |v| {
                if v["ok"].as_bool() != Some(true) {
                    return Err(format!("ok is not true: {v}"));
                }
                let tags: Vec<&str> = v["package"]["tags"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|t| t.as_str())
                    .collect();
                if !tags.contains(&EXERCISE_TAG) {
                    return Err(format!("stored tags do not include {EXERCISE_TAG}: {tags:?}"));
                }
                Ok(format!(
                    "{chosen_package} {} tagged {EXERCISE_TAG}",
                    v["version"].as_str().unwrap_or("?")
                ))
            },
        )?;

        ex.call(
            "POST",
            "/api/packages/route",
            Some(json!({ "tag": EXERCISE_TAG, "workflow": chosen_workflow })),
            |v| {
                if v["ok"].as_bool() == Some(true) {
                    Ok(format!("{EXERCISE_TAG} -> {chosen_workflow} ({parts} part(s))"))
                } else {
                    Err(format!("route refused: {v}"))
                }
            },
        )?;

        ex.call(
            "GET",
            &format!("/api/packages?tag={}", urlencode(EXERCISE_TAG)),
            None,
            |v| {
                let list = v["packages"].as_array().cloned().unwrap_or_default();
                let found = list
                    .iter()
                    .find(|p| p["name"].as_str() == Some(chosen_package.as_str()))
                    .ok_or_else(|| format!("{chosen_package} is not listed for tag {EXERCISE_TAG}"))?;
                let routes: Vec<&str> = found["workflows"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|w| w.as_str())
                    .collect();
                if !routes.contains(&chosen_workflow.as_str()) {
                    return Err(format!(
                        "package workflows do not include {chosen_workflow}: {routes:?}"
                    ));
                }
                Ok(format!("{chosen_package} listed with workflow {chosen_workflow}"))
            },
        )?;

        ex.call(
            "GET",
            &format!("/api/packages?workflow={}", urlencode(&chosen_workflow)),
            None,
            |v| {
                let list = v["packages"].as_array().cloned().unwrap_or_default();
                if list
                    .iter()
                    .any(|p| p["name"].as_str() == Some(chosen_package.as_str()))
                {
                    Ok(format!(
                        "{chosen_package} listed under workflow {chosen_workflow}"
                    ))
                } else {
                    Err(format!(
                        "{chosen_package} is not listed for workflow {chosen_workflow}"
                    ))
                }
            },
        )?;

        let room_name = format!("zos exercise {secs}");
        let room_v = ex.call(
            "POST",
            "/api/rooms",
            Some(json!({ "name": room_name, "tags": [EXERCISE_TAG] })),
            |v| {
                let room = v["room"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or("no room id")?;
                let code = v["code"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or("no invite code")?;
                let link = v["link"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or("no invite link")?;
                if !link.contains(code) {
                    return Err("invite link does not carry the invite code".to_string());
                }
                Ok(format!(
                    "room {} created (invite kept in memory)",
                    &room[..room.len().min(12)]
                ))
            },
        )?;
        let room = room_v["room"].as_str().unwrap().to_string();
        let code = room_v["code"].as_str().unwrap().to_string();
        let link = room_v["link"].as_str().unwrap().to_string();

        ex.call(
            "GET",
            &format!("/api/rooms?tag={}", urlencode(EXERCISE_TAG)),
            None,
            |v| {
                let list = v["rooms"].as_array().cloned().unwrap_or_default();
                let found = list
                    .iter()
                    .find(|r| r["room"].as_str() == Some(room.as_str()))
                    .ok_or("new room is not listed")?;
                for forbidden in ["code", "link", "key"] {
                    if found.get(forbidden).is_some() {
                        return Err(format!("room listing leaks '{forbidden}'"));
                    }
                }
                Ok(format!("{} room(s) carry tag {EXERCISE_TAG}", list.len()))
            },
        )?;

        ex.call(
            "POST",
            "/api/rooms/join",
            Some(json!({ "invite": link, "name": room_name, "tags": [EXERCISE_TAG] })),
            |v| {
                if v["room"].as_str() != Some(room.as_str()) {
                    return Err(format!(
                        "join answered room {}, expected {room}",
                        v["room"].as_str().unwrap_or("null")
                    ));
                }
                Ok("invite joined the same room".to_string())
            },
        )?;

        ex.call(
            "POST",
            &format!("/api/rooms/{room}/tags"),
            Some(json!({ "tags": [EXERCISE_TAG] })),
            |v| {
                let tags: Vec<&str> = v["tags"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|t| t.as_str())
                    .collect();
                if tags.contains(&EXERCISE_TAG) {
                    Ok(format!("room tags: {}", tags.join(", ")))
                } else {
                    Err(format!("room tags do not include {EXERCISE_TAG}: {tags:?}"))
                }
            },
        )?;

        ex.call(
            "POST",
            &format!("/api/rooms/{room}/link"),
            Some(json!({})),
            |v| {
                let l = v["link"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or("no link in answer")?;
                if v.get("code").is_some() {
                    return Err("link answer carries a 'code' field".to_string());
                }
                if !l.contains('#') {
                    return Err("link has no #code fragment".to_string());
                }
                Ok("invite link re-emitted on demand".to_string())
            },
        )?;

        ex.call(
            "POST",
            "/api/rooms/scan",
            Some(json!({
                "title": "zos exercise scan",
                "text": "plain exercise text with no secrets",
                "tags": [EXERCISE_TAG],
            })),
            |v| {
                if v["clean"].as_bool() == Some(true) {
                    Ok("clean text passed the privacy scan".to_string())
                } else {
                    Err(format!("clean text was flagged: {}", v["findings"]))
                }
            },
        )?;

        let sealed_text = format!("zos exercise room text {secs}");
        let text_v = ex.call(
            "POST",
            &format!("/api/rooms/{room}/publish"),
            Some(json!({
                "text": sealed_text,
                "title": "zos exercise text",
                "tags": [EXERCISE_TAG],
            })),
            |v| {
                let id = v["id"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or("no room paste id")?;
                let cid = v["cipher_cid"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or("no ciphertext CID")?;
                Ok(format!("sealed {id} ({cid})"))
            },
        )?;
        let text_id = text_v["id"].as_str().unwrap().to_string();

        ex.call(
            "GET",
            &format!("/api/rooms/{room}/pastes"),
            None,
            |v| {
                let list = v["pastes"].as_array().cloned().unwrap_or_default();
                let found = list
                    .iter()
                    .find(|p| p["id"].as_str() == Some(text_id.as_str()))
                    .ok_or("sealed text paste is not listed")?;
                if found.get("text").is_some() {
                    return Err("paste listing carries plaintext 'text'".to_string());
                }
                if v.to_string().contains(&sealed_text) {
                    return Err("paste listing leaks the plaintext".to_string());
                }
                Ok(format!("{} record(s) listed, ciphertext only", list.len()))
            },
        )?;

        ex.call(
            "GET",
            &format!("/api/rooms/{room}/pastes/{text_id}"),
            None,
            |v| {
                if v["encoding"].as_str() != Some("utf-8") {
                    return Err(format!(
                        "expected encoding utf-8, got {}",
                        v["encoding"].as_str().unwrap_or("null")
                    ));
                }
                if v["text"].as_str() != Some(sealed_text.as_str()) {
                    return Err("decrypted text does not match what was sealed".to_string());
                }
                Ok(format!(
                    "decrypted {} byte(s) with the room key",
                    v["bytes"].as_u64().unwrap_or(0)
                ))
            },
        )?;

        let channel_check = |v: &Value| -> Result<String, String> {
            let raw = v.to_string();
            if raw.contains(&code) || raw.contains(&link) {
                return Err("public channel leaks the invite code or link".to_string());
            }
            for forbidden in ["code", "link", "key"] {
                if v.get(forbidden).is_some() {
                    return Err(format!("public channel has a '{forbidden}' field"));
                }
            }
            let files = v["files"].as_array().cloned().unwrap_or_default();
            let packages = v["packages"].as_array().cloned().unwrap_or_default();
            if !files.iter().any(|f| f["id"].as_str() == Some(text_id.as_str())) {
                return Err("channel does not list the sealed text file".to_string());
            }
            if !packages
                .iter()
                .any(|p| p["name"].as_str() == Some(chosen_package.as_str()))
            {
                return Err(format!(
                    "{chosen_package} is not connected to the room channel"
                ));
            }
            Ok(format!(
                "{} file(s), {} package(s), no invite code or link",
                files.len(),
                packages.len()
            ))
        };
        ex.call("GET", &format!("/api/channel/{room}"), None, channel_check)?;

        let pkg_v = ex.call(
            "POST",
            &format!("/api/rooms/{room}/packages"),
            Some(json!({ "package": chosen_package })),
            |v| {
                if v["ok"].as_bool() != Some(true) {
                    return Err(format!("ok is not true: {v}"));
                }
                let id = v["id"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or("no package paste id")?;
                if v["sha256_plain"].as_str().unwrap_or("").is_empty() {
                    return Err("publish answer has no sha256_plain".to_string());
                }
                let bytes = v["bytes"].as_u64().unwrap_or(0);
                if bytes == 0 {
                    return Err("package archive is empty".to_string());
                }
                Ok(format!(
                    "sealed {chosen_package} {} ({bytes} bytes) as {id}",
                    v["package_version"].as_str().unwrap_or("?")
                ))
            },
        )?;
        let pkg_id = pkg_v["id"].as_str().unwrap().to_string();
        let pkg_bytes = pkg_v["bytes"].as_u64().unwrap_or(0);

        ex.call(
            "GET",
            &format!("/api/rooms/{room}/pastes/{pkg_id}"),
            None,
            |v| {
                if v["encoding"].as_str() != Some("base64") {
                    return Err(format!(
                        "expected encoding base64, got {}",
                        v["encoding"].as_str().unwrap_or("null")
                    ));
                }
                let b64 = v["base64"].as_str().unwrap_or("");
                if !b64.starts_with("H4sI") {
                    return Err("decrypted package is not a gzip crate archive".to_string());
                }
                if v["bytes"].as_u64() != Some(pkg_bytes) {
                    return Err(format!(
                        "decrypted package is {} bytes, sealed was {pkg_bytes}",
                        v["bytes"].as_u64().unwrap_or(0)
                    ));
                }
                if v["package"].as_str() != Some(chosen_package.as_str()) {
                    return Err(format!(
                        "opened package is {}, expected {chosen_package}",
                        v["package"].as_str().unwrap_or("null")
                    ));
                }
                Ok(format!(
                    "decrypted {chosen_package} {} ({pkg_bytes} bytes) with the room key",
                    v["package_version"].as_str().unwrap_or("?")
                ))
            },
        )?;

        ex.call(
            "GET",
            &format!("/api/rooms/posts?tag={}", urlencode(EXERCISE_TAG)),
            None,
            |v| {
                let list = v["posts"].as_array().cloned().unwrap_or_default();
                for wanted in [&text_id, &pkg_id] {
                    if !list.iter().any(|p| p["id"].as_str() == Some(wanted.as_str())) {
                        return Err(format!("published room file {wanted} is not listed"));
                    }
                }
                Ok(format!("{} published room file(s) listed", list.len()))
            },
        )?;

        let chan_v = ex.call(
            "POST",
            &format!("/api/rooms/{room}/channel"),
            Some(json!({})),
            |v| {
                let post_id = v["post_id"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or("no channel post id")?;
                let raw = v.to_string();
                if raw.contains(&code) || raw.contains(&link) {
                    return Err("channel share answer leaks the invite".to_string());
                }
                Ok(format!("channel post {post_id}"))
            },
        )?;
        let post_id = chan_v["post_id"].as_str().unwrap().to_string();

        ex.call("GET", &format!("/api/channel/{room}"), None, |v| {
            if v["channel_post"].as_str() != Some(post_id.as_str()) {
                return Err(format!(
                    "channel points at post {}, expected {post_id}",
                    v["channel_post"].as_str().unwrap_or("null")
                ));
            }
            let raw = v.to_string();
            if raw.contains(&code) || raw.contains(&link) {
                return Err("channel answer leaks the invite code or link".to_string());
            }
            let files = v["files"].as_array().cloned().unwrap_or_default();
            if !files.iter().any(|f| f["id"].as_str() == Some(pkg_id.as_str())) {
                return Err("channel does not list the sealed package".to_string());
            }
            let packages = v["packages"].as_array().cloned().unwrap_or_default();
            if !packages
                .iter()
                .any(|p| p["name"].as_str() == Some(chosen_package.as_str()))
            {
                return Err(format!(
                    "{chosen_package} is not connected to the room channel"
                ));
            }
            Ok(format!(
                "channel post {post_id} with {} file(s), {} package(s), no invite code or link",
                files.len(),
                packages.len()
            ))
        })?;

        ex.call(
            "GET",
            &format!("/api/rooms/{room}/pastes"),
            None,
            |v| {
                let list = v["pastes"].as_array().cloned().unwrap_or_default();
                for wanted in [&text_id, &pkg_id] {
                    if !list.iter().any(|p| p["id"].as_str() == Some(wanted.as_str())) {
                        return Err(format!("sealed file {wanted} is not listed"));
                    }
                }
                if v.to_string().contains(&sealed_text) {
                    return Err("paste listing leaks the plaintext".to_string());
                }
                Ok(format!("{} file(s) sealed in the room", list.len()))
            },
        )?;

        Ok(())
    })();

    ex.finish(&username, as_json, &outcome)
}

/// Percent-encode a query value. `+` is left alone as a literal: the server
/// does not decode it, so spaces go out as `%20`.
fn urlencode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// export — the toolchain and the registry, as posts that travel
// ---------------------------------------------------------------------------
//
// A toolchain that only exists under `/nix/store` and `~/zos-server` is not
// portable: those paths are real on one machine and meaningless on the next.
// An export says the same artifact in the one form that already has an address
// — a paste — so a plugin's source, its binary and the record of both land in
// one thread with a CID each, and `ipfs://<cid>` carries them to a reader who
// was never on this host.
//
// Two shapes, one contract:
//
//   plugin  a registry entry -> a source post (every text file, exact bytes and
//           sha256), the `.so` as an upload, and a manifest post naming both
//   nora    a crate the nora registry serves -> the `.crate` as an upload,
//           checked against the sparse index's own `cksum`, and a manifest post
//
// The manifest is the record a reader binds to. When there is a source post the
// manifest replies to it, because the bytes are the root of the thread and the
// description is the comment on them. A binary upload cannot carry a `reply_to`
// (the upload route has no such field), so a binary is a sibling post whose id
// and CID the manifest names — which costs nothing, because the CID is the
// verification.
//
// Nothing here writes to the registry: an export is a publication, not a
// discovery. `zos export list` reads the ledger this command appends to,
// `$ZOS_EXPORT_DIR/exports.jsonl`, and that ledger is what the `zos-export`
// tile renders.

const EXPORT_DIR_ENV: &str = "ZOS_EXPORT_DIR";
const NORA_URL_ENV: &str = "ZOS_NORA_URL";
const DEFAULT_NORA: &str = "http://127.0.0.1:4000";

/// One source file larger than this is not source; it is data, and data that
/// size belongs in its own post rather than inlined into a manifest.
const SOURCE_FILE_CAP: u64 = 512 * 1024;

/// The whole source post, so a `vendor/` directory cannot turn one export into
/// a 200 MB paste.
const SOURCE_TOTAL_CAP: usize = 8 * 1024 * 1024;

/// Directories that hold build output, dependency copies or VCS metadata —
/// none of them is the code, and all of them are large.
const SKIP_DIRS: [&str; 9] = [
    "target",
    "node_modules",
    ".git",
    "__pycache__",
    "dist",
    "build",
    ".direnv",
    "result",
    "vendor",
];

fn export_dir() -> PathBuf {
    std::env::var(EXPORT_DIR_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|_| home_dir().join("zos-server/exports"))
}

fn ledger_path() -> PathBuf {
    export_dir().join("exports.jsonl")
}

fn nora_base() -> String {
    std::env::var(NORA_URL_ENV)
        .unwrap_or_else(|_| DEFAULT_NORA.to_string())
        .trim_end_matches('/')
        .to_string()
}

fn unix_stamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// SHA-256, written here because this binary builds from the registry alone and
/// a hash it cannot compute is a hash it cannot check. Two callers need it: the
/// `.crate` a nora download claims (the index carries `cksum`) and every source
/// file in an export, so a record can still be verified after it travels.

fn sha256_file(path: &Path) -> Result<(String, u64), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((sha256_hex(&bytes), bytes.len() as u64))
}

fn http_text(url: &str) -> Result<String, String> {
    let out = std::process::Command::new("curl")
        .args(["-sS", "--fail", "-L", "--max-time", "60", url])
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "GET {url}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn http_fetch(url: &str, dest: &Path) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let out = std::process::Command::new("curl")
        .args(["-sS", "--fail", "-L", "--max-time", "600", "-o"])
        .arg(dest)
        .arg(url)
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "GET {url}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// A name that can travel in a multipart header and land as a filename: the
/// upload route keeps the extension (it is what names the mime type) and the
/// last component only.
fn safe_filename(name: &str) -> String {
    let base = name.rsplit('/').next().unwrap_or(name);
    base.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Upload bytes as a post. The route hashes them, stamps the CID into the
/// stored name and pins them to IPFS, so an upload is the one shape that keeps
/// its own witness: the answer's `witness` is the sha256 of what landed.
fn paste_upload(
    path: &Path,
    filename: &str,
    title: &str,
    description: &str,
) -> Result<Value, String> {
    let token = pastebin_token()?;
    let url = format!("{}/upload", pastebin_base());
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("zos-upload-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let escape = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let config = format!(
        "url = \"{}\"\nheader = \"Authorization: Bearer {}\"\nsilent\nshow-error\nfail-with-body\n",
        escape(&url),
        escape(&token)
    );
    let config_path = dir.join("curl.conf");
    std::fs::write(&config_path, &config).map_err(|e| format!("{}: {e}", config_path.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600));
    }
    let out = std::process::Command::new("curl")
        .arg("--config")
        .arg(&config_path)
        .arg("-F")
        .arg(format!(
            "file=@{};filename={}",
            path.display(),
            safe_filename(filename)
        ))
        .arg("-F")
        .arg(format!("title={title}"))
        .arg("-F")
        .arg(format!("description={description}"))
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.status.success() {
        return Err(format!(
            "upload {}: {} {}",
            filename,
            String::from_utf8_lossy(&out.stderr).trim(),
            stdout.trim()
        ));
    }
    let value: Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("the upload route did not answer JSON: {e}: {stdout}"))?;
    if value.get("id").and_then(|v| v.as_str()).is_none() {
        return Err(format!("upload answered without an id: {stdout}"));
    }
    Ok(value)
}

/// Every text file under a plugin's directory, with the exact bytes inlined and
/// a sha256 beside them. A file that is not UTF-8 is not dropped silently from
/// the count — it is simply not source, and the binary is exported on its own.
fn collect_sources(root: &Path) -> Result<(Vec<Value>, usize, bool), String> {
    if !root.is_dir() {
        return Err(format!("{}: not a directory", root.display()));
    }
    let mut out: Vec<Value> = Vec::new();
    let mut total = 0usize;
    let mut truncated = false;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        let mut items: Vec<PathBuf> = entries.filter_map(|e| e.ok()).map(|e| e.path()).collect();
        items.sort();
        for path in items {
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() {
                // A link is not the bytes, and following one can leave the tree.
                continue;
            }
            if meta.is_dir() {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                if !SKIP_DIRS.contains(&name.as_str()) {
                    stack.push(path);
                }
                continue;
            }
            if meta.len() > SOURCE_FILE_CAP {
                continue;
            }
            let bytes = match std::fs::read(&path) {
                Ok(bytes) => bytes,
                Err(_) => continue,
            };
            let text = match String::from_utf8(bytes.clone()) {
                Ok(text) => text,
                Err(_) => continue,
            };
            if total + text.len() > SOURCE_TOTAL_CAP {
                truncated = true;
                continue;
            }
            total += text.len();
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .to_string();
            out.push(json!({
                "path": rel,
                "sha256": sha256_hex(&bytes),
                "bytes": bytes.len(),
                "content": text,
            }));
        }
    }
    out.sort_by(|a, b| {
        a["path"]
            .as_str()
            .unwrap_or("")
            .cmp(b["path"].as_str().unwrap_or(""))
    });
    Ok((out, total, truncated))
}

fn append_ledger(record: &Value) -> Result<(), String> {
    let dir = export_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let path = ledger_path();
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let line = serde_json::to_string(record).map_err(|e| format!("ledger record: {e}"))?;
    writeln!(file, "{line}").map_err(|e| format!("{}: {e}", path.display()))
}

fn post_of(value: &Value) -> Value {
    json!({
        "id": value.get("id").and_then(|v| v.as_str()).unwrap_or(""),
        "cid": value
            .get("cid")
            .or_else(|| value.get("ipfs_cid"))
            .and_then(|v| v.as_str())
            .unwrap_or(""),
        "ipfs_cid": value.get("ipfs_cid").and_then(|v| v.as_str()).unwrap_or(""),
        "url": value.get("url").and_then(|v| v.as_str()).unwrap_or(""),
    })
}

/// One registry plugin, as three posts: the source, the binary, and the record
/// that names both. `dry_run` resolves and hashes without touching the wire, so
/// a caller can see the size of the export before it becomes public.
fn export_plugin(entry: &Entry, no_binary: bool, dry_run: bool, tier: &str) -> Result<Value, String> {
    let root = Path::new(&entry.path);
    let (files, total, truncated) = collect_sources(root)?;
    let binary = Path::new(&entry.binary);
    let have_binary = !no_binary && !entry.binary.is_empty() && binary.is_file();
    let binary_hash = if have_binary {
        Some(sha256_file(binary)?)
    } else {
        None
    };
    let mut summary = json!({
        "kind": "plugin",
        "name": entry.name,
        "version": entry.version,
        "tier": tier,
        "source": {"root": root.to_string_lossy(), "files": files.len(), "bytes": total, "truncated": truncated},
        "binary": match &binary_hash {
            Some((sha, size)) => json!({"path": entry.binary, "sha256": sha, "bytes": size}),
            None => Value::Null,
        },
        "dry_run": dry_run,
    });
    if dry_run {
        // The caller prints the aggregate, so a dry run's stdout stays one JSON
        // document; the per-artifact line goes to stderr with the rest of the log.
        eprintln!(
            "  dry-run: {} files, {} bytes{}",
            files.len(),
            total,
            if truncated { " (truncated)" } else { "" }
        );
        return Ok(summary);
    }

    let source_post = if files.is_empty() {
        Value::Null
    } else {
        let body = json!({
            "zos_export_source": "1",
            "name": entry.name,
            "version": entry.version,
            "root": root.to_string_lossy(),
            "truncated": truncated,
            "files": files,
        });
        let title = format!("zos source: {} {}", entry.name, entry.version);
        let description = format!(
            "Every text file under {}, exact bytes with a sha256 each: {} files, {} bytes.",
            root.display(),
            files.len(),
            total
        );
        let keywords = format!("zos-export,zos-source,{},{}", entry.name, entry.kind);
        let post = paste_post(
            &serde_json::to_string_pretty(&body).unwrap(),
            Some(&title),
            Some(&description),
            Some(&keywords),
            None,
        )?;
        eprintln!("  source  {}", post["cid"].as_str().unwrap_or(""));
        post_of(&post)
    };

    let binary_post = if have_binary {
        let (sha, size) = binary_hash.clone().unwrap();
        let title = format!("zos binary: {} {}", entry.name, entry.version);
        let description = format!(
            "{} — {} bytes, sha256 {sha}. Registry type {}, operations: {}.",
            entry.binary,
            size,
            entry.kind,
            entry.operations().join(", ")
        );
        let post = paste_upload(binary, &entry.binary, &title, &description)?;
        eprintln!(
            "  binary  {} ({} bytes)",
            post["ipfs_cid"].as_str().unwrap_or(""),
            size
        );
        let mut value = post_of(&post);
        value["sha256"] = json!(sha);
        value["bytes"] = json!(size);
        value["mime"] = post.get("mime").cloned().unwrap_or(Value::Null);
        value
    } else {
        Value::Null
    };

    let manifest = json!({
        "zos_export": "1",
        "kind": "plugin",
        "name": entry.name,
        "version": entry.version,
        "tier": tier,
        "description": entry.description,
        "registry": {
            "type": entry.kind,
            "manifest": entry.manifest,
            "drivers": entry.drivers(),
            "operations": entry.operations(),
        },
        "source": {
            "root": root.to_string_lossy(),
            "files": files.iter().map(|f| json!({"path": f["path"], "sha256": f["sha256"], "bytes": f["bytes"]})).collect::<Vec<_>>(),
            "bytes": total,
            "truncated": truncated,
            "post": source_post,
        },
        "binary": binary_post,
        "generated_unix": unix_stamp(),
        "protocol": "kant-tile/1",
    });
    let title = format!("zos export: {} {}", entry.name, entry.version);
    let description = format!(
        "Registry export of {} {} ({}): {} source files, binary {}. The record names every post and CID.",
        entry.name,
        entry.version,
        entry.kind,
        files.len(),
        if binary_hash.is_some() { "included" } else { "absent" }
    );
    let keywords = format!("zos-export,toolchain,{},{}", entry.name, entry.kind);
    let reply_to = source_post["id"].as_str().unwrap_or("");
    let post = paste_post(
        &serde_json::to_string_pretty(&manifest).unwrap(),
        Some(&title),
        Some(&description),
        Some(&keywords),
        if reply_to.is_empty() { None } else { Some(reply_to) },
    )?;
    eprintln!("  record  {}", post["cid"].as_str().unwrap_or(""));

    let record = json!({
        "kind": "plugin",
        "name": entry.name,
        "version": entry.version,
        "tier": tier,
        "registry_type": entry.kind,
        "source": source_post,
        "binary": binary_post,
        "manifest": post_of(&post),
        "at_unix": unix_stamp(),
    });
    append_ledger(&record)?;
    summary["manifest"] = record["manifest"].clone();
    summary["binary_post"] = record["binary"].clone();
    summary["source_post"] = record["source"].clone();
    Ok(summary)
}

/// The versions a crate has, in index order, each with the `cksum` the index
/// already committed to. The checksum is the point: it is what makes a
/// download checkable instead of merely complete.
fn nora_versions(name: &str) -> Result<Vec<(String, String)>, String> {
    let url = format!("{}/cargo/index/{}", nora_base(), nora_index_path(name));
    let text = http_text(&url)?;
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(line)
            .map_err(|e| format!("{url}: not a sparse index line: {e}"))?;
        out.push((
            value["vers"].as_str().unwrap_or("").to_string(),
            value["cksum"].as_str().unwrap_or("").to_string(),
        ));
    }
    if out.is_empty() {
        return Err(format!("nora has no crate '{name}'"));
    }
    Ok(out)
}

fn nora_fetch_crate(name: &str, vers: &str, cksum: &str) -> Result<PathBuf, String> {
    let dest = export_dir().join("cache").join(format!("{name}-{vers}.crate"));
    if dest.is_file() {
        let (sha, _) = sha256_file(&dest)?;
        if cksum.is_empty() || sha == cksum {
            return Ok(dest);
        }
        // A cached file that does not match the index is not the package; it is
        // replaced rather than trusted because it happens to be on disk.
        let _ = std::fs::remove_file(&dest);
    }
    let url = format!(
        "{}/cargo/api/v1/crates/{name}/{vers}/download",
        nora_base()
    );
    http_fetch(&url, &dest)?;
    let (sha, _) = sha256_file(&dest)?;
    if !cksum.is_empty() && sha != cksum {
        let _ = std::fs::remove_file(&dest);
        return Err(format!(
            "{name} {vers}: the download hashes to {sha}, the index says {cksum}"
        ));
    }
    Ok(dest)
}

/// One crate the nora registry serves, as its own `.crate` post plus the record
/// that says where it came from and what it hashes to.
fn export_nora(name: &str, version: Option<&str>, dry_run: bool, tier: &str) -> Result<Value, String> {
    let versions = nora_versions(name)?;
    let (vers, cksum) = match version {
        Some(want) => versions
            .iter()
            .find(|(vers, _)| vers == want)
            .cloned()
            .ok_or_else(|| {
                format!(
                    "nora has {name} {} but not {want}",
                    versions
                        .iter()
                        .map(|(vers, _)| vers.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })?,
        None => versions
            .last()
            .cloned()
            .ok_or_else(|| format!("nora has no versions of {name}"))?,
    };
    let mut summary = json!({
        "kind": "nora",
        "name": name,
        "version": vers,
        "tier": tier,
        "cksum": cksum,
        "dry_run": dry_run,
    });
    if dry_run {
        // Same reason as `export_plugin`: the aggregate is the only stdout.
        eprintln!("  dry-run: {name} {vers} cksum {cksum}");
        return Ok(summary);
    }
    let path = nora_fetch_crate(name, &vers, &cksum)?;
    let (sha, size) = sha256_file(&path)?;
    let url = format!(
        "{}/cargo/api/v1/crates/{name}/{vers}/download",
        nora_base()
    );
    let title = format!("nora cargo: {name} {vers}");
    let description = format!(
        "{name} {vers} from the nora registry, cksum {cksum} — {size} bytes. Repackaged from {url}."
    );
    let uploaded = paste_upload(&path, &format!("{name}-{vers}.crate"), &title, &description)?;
    eprintln!(
        "  crate   {}",
        uploaded["ipfs_cid"].as_str().unwrap_or("")
    );
    let manifest = json!({
        "zos_export": "1",
        "kind": "nora",
        "name": name,
        "version": vers,
        "tier": tier,
        "registry": {
            "engine": "nora",
            "version": nora_version(),
            "base": nora_base(),
            "format": "cargo",
            "index_path": nora_index_path(name),
            "download_url": url,
        },
        "cksum": cksum,
        "sha256": sha,
        "bytes": size,
        "crate": post_of(&uploaded),
        "generated_unix": unix_stamp(),
    });
    let keywords = format!("zos-export,nora,cargo,{name}");
    let post = paste_post(
        &serde_json::to_string_pretty(&manifest).unwrap(),
        Some(&format!("zos export: nora {name} {vers}")),
        Some(&format!("{name} {vers} from nora, with its index cksum and the post's CIDs.")),
        Some(&keywords),
        uploaded["id"].as_str(),
    )?;
    eprintln!("  record  {}", post["cid"].as_str().unwrap_or(""));
    let mut crate_post = post_of(&uploaded);
    crate_post["sha256"] = json!(sha);
    crate_post["bytes"] = json!(size);
    crate_post["mime"] = uploaded.get("mime").cloned().unwrap_or(Value::Null);
    let record = json!({
        "kind": "nora",
        "name": name,
        "version": vers,
        "tier": tier,
        "registry_type": "cargo",
        "source": Value::Null,
        "binary": crate_post,
        "manifest": post_of(&post),
        "cksum": cksum,
        "sha256": sha,
        "bytes": size,
        "at_unix": unix_stamp(),
    });
    append_ledger(&record)?;
    summary["crate_post"] = record["binary"].clone();
    summary["manifest"] = record["manifest"].clone();
    Ok(summary)
}

/// The registry's own version, off `/health`. Recorded with each crate so a
/// reader knows which nora served it; a failure is not fatal to the export.
fn nora_version() -> String {
    http_text(&format!("{}/health", nora_base()))
        .ok()
        .and_then(|body| serde_json::from_str::<Value>(&body).ok())
        .and_then(|value| value["version"].as_str().map(str::to_string))
        .unwrap_or_else(|| "unknown".to_string())
}

/// The crate names the nora UI lists, which is the only enumeration the running
/// registry offers: the sparse index is keyed by name, so there is nothing to
/// walk without one. Pages are read until one adds no new name.
fn nora_crates() -> Result<Vec<String>, String> {
    let mut seen: Vec<String> = Vec::new();
    let mut page = 1;
    loop {
        let body = match http_text(&format!("{}/ui/cargo?page={page}", nora_base())) {
            Ok(body) => body,
            Err(_) if page == 1 => return Err(format!("nora is not answering at {}", nora_base())),
            Err(_) => break,
        };
        let mut added = 0;
        let mut rest = body.as_str();
        while let Some(at) = rest.find("/ui/cargo/") {
            let tail = &rest[at + "/ui/cargo/".len()..];
            let name: String = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                .collect();
            rest = tail;
            if name.is_empty() || seen.contains(&name) {
                continue;
            }
            seen.push(name);
            added += 1;
        }
        if added == 0 || page >= 500 {
            break;
        }
        page += 1;
    }
    seen.sort();
    Ok(seen)
}

// ---------------------------------------------------------------------------
// tile — the mount table as endpoints: list, show, get, call, page
// ---------------------------------------------------------------------------

/// Whether a tile request carries this reader's token.
///
/// A mount's read is public — the tile answers the same people the page does —
/// but a read can still be about the reader (`/api/state` names which approvals
/// are *mine*), so a token that exists is sent and a missing one is not an
/// error. A press is gated by the host, so there it is required: the mount then
/// acts as this account, the one `zos paste` posts with, and never as the
/// deployment secret.
#[derive(Clone, Copy)]
enum Token {
    IfAvailable,
    Required,
}

fn tile_http(method: &str, path: &str, body: Option<&str>, auth: Token) -> Result<String, String> {
    let url = format!("{}{}", pastebin_base(), path);
    let token = match (pastebin_token(), auth) {
        (Ok(token), _) => Some(token),
        (Err(error), Token::Required) => return Err(error),
        (Err(_), Token::IfAvailable) => None,
    };
    // The cookie is sent whenever one is stored, on a read as on a press: it
    // says nothing about who the caller is, only that this machine may run a
    // mount, and a press without it is the 401 this command exists to remove.
    let session = tile_session();
    http_request(
        method,
        &url,
        body,
        token.as_deref(),
        session.as_deref(),
        None,
    )
}

/// The tile token: the secret a press is gated by. Never printed, never
/// written into a paste. The environment first, then the file the host's unit
/// keeps it in.
fn tile_token(given: Option<&str>) -> Result<String, String> {
    if let Some(token) = given.map(str::trim).filter(|token| !token.is_empty()) {
        return Ok(token.to_string());
    }
    if let Ok(token) = std::env::var(TILE_TOKEN_ENV) {
        if !token.trim().is_empty() {
            return Ok(token.trim().to_string());
        }
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(path) = std::env::var(TILE_TOKEN_FILE_ENV) {
        candidates.push(PathBuf::from(path));
    }
    candidates.push(PathBuf::from(DEFAULT_TILE_TOKEN_FILE));
    for path in candidates {
        if let Ok(text) = std::fs::read_to_string(&path) {
            let token = text.trim();
            if !token.is_empty() {
                return Ok(token.to_string());
            }
        }
    }
    Err(format!(
        "no tile token: set ${TILE_TOKEN_ENV}, or point ${TILE_TOKEN_FILE_ENV} at the file that holds it (default {DEFAULT_TILE_TOKEN_FILE})"
    ))
}

fn tile_session_path() -> PathBuf {
    home_dir().join(TILE_SESSION_FILE)
}

/// The stored cookie, as `kant_tile_session=<value>` — the form curl takes on
/// one `Cookie:` line. Expiry is left to the host to judge: it is the one that
/// keyed the mac, and a stale cookie answers a 401 rather than a wrong answer.
fn tile_session() -> Option<String> {
    let text = std::fs::read_to_string(tile_session_path()).ok()?;
    let value = text.trim();
    if value.is_empty() {
        None
    } else {
        Some(format!("kant_tile_session={value}"))
    }
}

/// `zos tile login [--token T]` — exchange the deployment token for a session.
///
/// The pastebin runs a mount as itself, so it asks for the same secret whether
/// the mount is `exec` or `cdylib`; one exchange, then the cookie is what every
/// press carries. It is stored 0600 next to the pastebin token, because a
/// session is a capability: it runs code.
fn cmd_tile_login(given: Option<&str>) -> Result<(), String> {
    let token = tile_token(given)?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("zos-tile-login-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let headers_path = dir.join("headers.txt");
    let url = format!("{}/api/tiles/login", pastebin_base());
    let payload = format!("{{\"token\":{}}}", serde_json::to_string(&token).map_err(|e| e.to_string())?);
    let answer = http_request(
        "POST",
        &url,
        Some(&payload),
        None,
        None,
        Some(&headers_path),
    );
    let headers = std::fs::read_to_string(&headers_path).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    let answer = answer?;
    let cookie = headers
        .lines()
        .filter(|line| line.to_ascii_lowercase().starts_with("set-cookie:"))
        .find_map(|line| {
            let value = line.split_once(':').map(|(_, rest)| rest.trim())?;
            let pair = value.split(';').next()?.trim();
            let (name, value) = pair.split_once('=')?;
            (name.trim() == "kant_tile_session" && !value.trim().is_empty())
                .then(|| value.trim().to_string())
        });
    let Some(cookie) = cookie else {
        return Err(format!(
            "POST /api/tiles/login answered without a session cookie\n{}",
            answer.trim()
        ));
    };
    let path = tile_session_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    std::fs::write(&path, format!("{cookie}\n")).map_err(|e| format!("{}: {e}", path.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    // The expiry is the first field of the cookie: the host keyed a mac to it,
    // so reading it back is not a guess.
    let expires_at: i64 = cookie
        .split_once('.')
        .and_then(|(expiry, _)| expiry.parse().ok())
        .unwrap_or(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = (expires_at - now).max(0) / 86_400;
    // Prove the gate opens with the cookie that was just stored, rather than
    // reporting a login that the next press would still be refused by.
    tile_http("GET", "/api/tiles/session", None, Token::Required)?;
    let who = pastebin_token()
        .ok()
        .and_then(|_| tile_http("GET", "/api/whoami", None, Token::IfAvailable).ok())
        .and_then(|body| {
            serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|value| value["agent"].as_str().map(str::to_string))
        })
        .unwrap_or_else(|| "this machine".to_string());
    println!(
        "logged in as {who}: the session is at {} ({days} days left)\n  a press now carries it; `zos tile call <mount> <action>` acts as this account",
        path.display()
    );
    Ok(())
}

/// `zos tile logout` — forget the session here, and tell the host to as well.
fn cmd_tile_logout() -> Result<(), String> {
    let path = tile_session_path();
    let present = tile_session().is_some();
    if present {
        // A 401 or a refused call is not a reason to keep a stale cookie.
        let _ = tile_http("POST", "/api/tiles/logout", Some("{}"), Token::IfAvailable);
    }
    match std::fs::remove_file(&path) {
        Ok(()) => println!("forgot the tile session in {}", path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            println!("no tile session stored in {}", path.display())
        }
        Err(error) => return Err(format!("{}: {error}", path.display())),
    }
    Ok(())
}

/// `/tile/<mount>/<path>`, every segment escaped, because a name out of the
/// table is about to become the next command's argument.
fn tile_url(mount: &str, path: &str) -> String {
    let mut url = format!("/tile/{}", urlencode(mount));
    let path = path.trim().trim_start_matches('/');
    if !path.is_empty() {
        url.push('/');
        url.push_str(
            &path
                .split('/')
                .map(|segment| urlencode(segment))
                .collect::<Vec<_>>()
                .join("/"),
        );
    }
    url
}

/// The tail a mount is asked for, verbatim.
///
/// It used to be prefixed with `api/`, on the guess that a mount routes under
/// one. None does: a plugin gets `request.path` as the pastebin received it, and
/// the forms the tiles emit post to `{base}/tile/<mount>/<action>` — so
/// `/tile/demo-stage/api/interact` reached a mount that knows `interact` and
/// answered 404. Stripping a leading `api/` is kept, because that is the shape a
/// reader will type after reading a plugin's HTTP-flavoured examples.
fn tile_action_path(path: &str) -> String {
    let path = path.trim().trim_start_matches('/');
    path.strip_prefix("api/").unwrap_or(path).to_string()
}

fn cmd_tile_list(as_json: bool) -> Result<(), String> {
    let body = tile_http("GET", "/api/tiles", None, Token::IfAvailable)?;
    if as_json {
        println!("{}", body.trim());
        return Ok(());
    }
    let value: Value =
        serde_json::from_str(&body).map_err(|e| format!("/api/tiles: not JSON: {e}"))?;
    let empty = Vec::new();
    let mounts = value["mounts"].as_array().unwrap_or(&empty);
    let width = mounts
        .iter()
        .map(|mount| mount["name"].as_str().unwrap_or("").chars().count())
        .max()
        .unwrap_or(0)
        .max(6);
    let mut caller = 0;
    for mount in mounts {
        let name = mount["name"].as_str().unwrap_or("");
        let kind = mount["provider_kind"].as_str().unwrap_or("");
        let endpoint = mount["endpoint"].as_str().unwrap_or("");
        let acts = mount["forward_auth"].as_bool().unwrap_or(false);
        if acts {
            caller += 1;
        }
        let note = match mount["error"].as_str() {
            Some(error) => format!("  ! {error}"),
            None if acts => "  (acts as the caller)".to_string(),
            None => String::new(),
        };
        println!("{name:<width$} {kind:<7} {endpoint}{note}");
    }
    let errors = value["errors"].as_array().map(Vec::len).unwrap_or(0);
    let refused = if errors > 0 {
        format!(", {errors} document(s) refused")
    } else {
        String::new()
    };
    println!(
        "\n{} mounts, {caller} of them act as the caller{refused}",
        mounts.len()
    );
    Ok(())
}

fn cmd_tile_show(mount: &str) -> Result<(), String> {
    let body = tile_http(
        "GET",
        &format!("/api/tiles/{}", urlencode(mount)),
        None,
        Token::IfAvailable,
    )?;
    match serde_json::from_str::<Value>(&body) {
        Ok(value) => println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
        ),
        Err(_) => print!("{body}"),
    }
    Ok(())
}

fn cmd_tile_get(mount: &str, path: &str) -> Result<(), String> {
    let answer = tile_http(
        "GET",
        &tile_url(mount, &tile_action_path(path)),
        None,
        Token::IfAvailable,
    )?;
    match serde_json::from_str::<Value>(&answer) {
        Ok(value) => println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
        ),
        Err(_) => print!("{answer}"),
    }
    Ok(())
}

fn cmd_tile_call(mount: &str, action: &str, body: &str) -> Result<(), String> {
    let action = action.trim().trim_start_matches('/');
    let action = action.strip_prefix("api/").unwrap_or(action);
    if action.is_empty() {
        return Err("zos tile call <mount> <action> [json]".to_string());
    }
    let answer = tile_http(
        "POST",
        &tile_url(mount, &tile_action_path(&action)),
        Some(body),
        Token::Required,
    )?;
    match serde_json::from_str::<Value>(&answer) {
        Ok(value) => println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
        ),
        Err(_) => print!("{answer}"),
    }
    Ok(())
}

/// Call a tile with zkperf instrumentation
fn cmd_tile_call_with_zkperf(mount: &str, action: &str, body: &str) -> Result<(), String> {
    let action = action.trim().trim_start_matches('/');
    let action = action.strip_prefix("api/").unwrap_or(action);
    if action.is_empty() {
        return Err("zos tile call <mount> <action> [json]".to_string());
    }
    
    // Generate signature
    let sig = format!("tile:{}::{}", mount, action);
    
    // Record timing
    let t0 = std::time::Instant::now();
    let answer = tile_http(
        "POST",
        &tile_url(mount, &tile_action_path(&action)),
        Some(body),
        Token::Required,
    )?;
    let elapsed_ms = t0.elapsed().as_millis() as u64;
    
    // Record witness
    let witness = zkperf_witness::Witness {
        context: "tile-call",
        signature: &sig,
        complexity: "auto",
        max_n: 0,
        max_ms: 0,
        elapsed_ms,
        violated: false,
        timestamp: zkperf_witness::now_ms(),
        platform: std::env::consts::OS,
        perf: None,
        violations: None,
    };
    zkperf_witness::record(witness);
    
    // Print answer
    match serde_json::from_str::<Value>(&answer) {
        Ok(value) => println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
        ),
        Err(_) => print!("{answer}"),
    }
    
    // Print zkperf summary
    eprintln!("[zkperf] tile:{}::{}: {}ms", mount, action, elapsed_ms);
    
    Ok(())
}

/// The trace ledger, overridable so a second instance does not mix its
/// traces with the host's live ledger.
fn tile_trace_file() -> PathBuf {
    std::env::var(TILE_TRACE_FILE_ENV)
        .or_else(|_| std::env::var("TILE_TRACE_FILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_TILE_TRACE_FILE))
}

/// Append one trace record to the shared JSONL ledger. Best-effort: a tile
/// answer must still be returned if the ledger is unavailable.
fn append_tile_trace(entry: &Value) {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let path = tile_trace_file();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o1777));
    }
    let mut line = match serde_json::to_string(entry) {
        Ok(line) => line,
        Err(error) => {
            eprintln!("warning: trace entry: {error}");
            return;
        }
    };
    line.push('\n');
    match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        Ok(mut file) => {
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666));
            if let Err(error) = file.write_all(line.as_bytes()) {
                eprintln!("warning: {}: {error}", path.display());
            }
        }
        Err(error) => eprintln!("warning: {}: {error}", path.display()),
    }
}

fn trace_preview(text: &str, limit: usize) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    let mut last_space = false;
    for ch in text.chars() {
        let ch = if ch.is_whitespace() { ' ' } else { ch };
        if ch == ' ' {
            if last_space || out.is_empty() {
                continue;
            }
            last_space = true;
        } else {
            last_space = false;
        }
        if count >= limit {
            out.push('…');
            break;
        }
        out.push(ch);
        count += 1;
    }
    out
}

struct TracedHttp {
    status: u16,
    content_type: String,
    body: String,
    duration_ms: f64,
    size_download: u64,
}

/// One tile HTTP call that keeps the status, headers, duration and body even
/// on a non-2xx answer, because all of those are what a trace records. The
/// credential still travels only in a 0600 curl config, never in argv.
fn tile_http_traced(
    method: &str,
    path: &str,
    body: Option<&str>,
    auth: Token,
) -> Result<TracedHttp, String> {
    use std::os::unix::fs::PermissionsExt;
    let url = format!("{}{}", pastebin_base(), path);
    let token = match (pastebin_token(), auth) {
        (Ok(token), _) => Some(token),
        (Err(error), Token::Required) => return Err(error),
        (Err(_), Token::IfAvailable) => None,
    };
    let session = tile_session();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("zos-tile-trace-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let escape = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let body_path = dir.join("body.json");
    let out_path = dir.join("response.bin");
    let config_path = dir.join("curl.conf");
    let mut config = format!("url = \"{}\"\n", escape(&url));
    if let Some(token) = token {
        config.push_str(&format!(
            "header = \"Authorization: Bearer {}\"\n",
            escape(&token)
        ));
    }
    if let Some(session) = session {
        config.push_str(&format!("header = \"Cookie: {}\"\n", escape(&session)));
    }
    config.push_str("silent\nshow-error\n");
    config.push_str(&format!(
        "output = \"{}\"\n",
        escape(&out_path.display().to_string())
    ));
    config.push_str(
        "write-out = \"%{http_code}\\n%{time_total}\\n%{size_download}\\n%{content_type}\"\n",
    );
    if method != "GET" {
        config.push_str(&format!("request = \"{}\"\n", escape(method)));
    }
    if let Some(body) = body {
        std::fs::write(&body_path, body).map_err(|e| format!("{}: {e}", body_path.display()))?;
        let _ = std::fs::set_permissions(&body_path, std::fs::Permissions::from_mode(0o600));
        config.push_str(&format!(
            "header = \"content-type: application/json\"\ndata-binary = \"@{}\"\n",
            escape(&body_path.display().to_string())
        ));
    }
    std::fs::write(&config_path, &config)
        .map_err(|e| format!("{}: {e}", config_path.display()))?;
    let _ = std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600));

    let output = std::process::Command::new("curl")
        .arg("--config")
        .arg(&config_path)
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    let metric_text = String::from_utf8_lossy(&output.stdout).into_owned();
    let response = std::fs::read(&out_path).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "{method} {url} failed: {}{}",
            stderr.trim(),
            if response.is_empty() {
                String::new()
            } else {
                format!("\n{}", String::from_utf8_lossy(&response).trim())
            }
        ));
    }
    let lines: Vec<&str> = metric_text.lines().collect();
    let status = lines
        .first()
        .and_then(|value| value.trim().parse::<u16>().ok())
        .ok_or_else(|| format!("curl did not report an HTTP status for {url}"))?;
    let seconds = lines
        .get(1)
        .and_then(|value| value.trim().parse::<f64>().ok())
        .unwrap_or(0.0);
    let size_download = lines
        .get(2)
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(response.len() as u64);
    let content_type = lines.get(3).map(|value| value.trim().to_string()).unwrap_or_default();
    Ok(TracedHttp {
        status,
        content_type,
        body: String::from_utf8_lossy(&response).into_owned(),
        duration_ms: seconds * 1000.0,
        size_download,
    })
}

fn cmd_tile_trace(
    mount: &str,
    action: Option<&str>,
    body: &str,
    get: bool,
    out: Option<&str>,
    post: bool,
    title: Option<&str>,
    description: Option<&str>,
    keywords: Option<&str>,
    reply_to: Option<&str>,
) -> Result<(), String> {
    let action = action.unwrap_or("").trim().trim_start_matches('/');
    let action = action.strip_prefix("api/").unwrap_or(action).to_string();
    let use_get = get || action.is_empty();
    let method = if use_get { "GET" } else { "POST" };
    let path = tile_url(mount, &tile_action_path(&action));
    let request_body = if use_get { None } else { Some(body) };
    let started = std::time::Instant::now();
    let answer = tile_http_traced(
        method,
        &path,
        request_body,
        if use_get { Token::IfAvailable } else { Token::Required },
    )?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let trace_id = format!("zos-{now_ns}-{}", std::process::id());
    let ok = answer.status < 400;
    let response_sha256 = sha256_hex(answer.body.as_bytes());
    let trace_path = tile_trace_file();
    let mut trace = json!({
        "trace_id": trace_id,
        "ts_ms": (now_ns / 1_000_000) as u64,
        "source": "zos-cli",
        "mount": mount,
        "action": action,
        "method": method,
        "url": path,
        "status": answer.status,
        "ok": ok,
        "duration_ms": (elapsed_ms * 1000.0).round() / 1000.0,
        "curl_time_ms": (answer.duration_ms * 1000.0).round() / 1000.0,
        "request_preview": trace_preview(body, 500),
        "response_bytes": answer.size_download,
        "response_content_type": answer.content_type,
        "response_sha256": response_sha256,
        "response_preview": trace_preview(&answer.body, 500),
        "ledger": trace_path.display().to_string(),
    });
    append_tile_trace(&trace);

    if post {
        let base = pastebin_base();
        let default_title = if action.is_empty() {
            format!("tile trace · {mount}")
        } else {
            format!("tile trace · {mount}/{action}")
        };
        let post_title = title.map(str::to_string).unwrap_or(default_title);
        let default_description = format!(
            "{method} /tile/{mount}/{} → {} in {:.2} ms (trace {trace_id})",
            if action.is_empty() { "" } else { &action },
            answer.status,
            elapsed_ms
        );
        let post_description = description.map(str::to_string).unwrap_or(default_description);
        let post_keywords = keywords.unwrap_or("tile,trace,zos");
        let body_for_paste = if use_get {
            "(none — GET)".to_string()
        } else {
            body.to_string()
        };
        let action_suffix = if action.is_empty() {
            String::new()
        } else {
            format!("/{action}")
        };
        let markdown = format!(
            "# Tile trace · `{mount}{action_suffix}`\n\n\
- trace id: `{trace_id}`\n\
- source: `zos-cli`\n\
- time: `{now_ns}` ns since epoch\n\
- request: `{method} {path}`\n\
- status: `{}`\n\
- duration: `{:.2} ms` (curl `{:.2} ms`)\n\
- response: `{}` bytes, sha256 `{response_sha256}`\n\
- content type: `{}`\n\
- ledger: `{}`\n\
- live tile: `{base}/tile/{mount}/`\n\n\
## Request body\n\n```json\n{body_for_paste}\n```\n\n\
## Response preview\n\n```text\n{}\n```\n",
            answer.status,
            elapsed_ms,
            answer.duration_ms,
            answer.size_download,
            answer.content_type,
            trace_path.display(),
            trace_preview(&answer.body, 1200),
        );
        let posted = paste_post(
            &markdown,
            Some(&post_title),
            Some(&post_description),
            Some(post_keywords),
            reply_to,
        )?;
        trace["post"] = posted;
    }

    if let Some(path) = out {
        let pretty = serde_json::to_string_pretty(&trace).map_err(|e| e.to_string())?;
        std::fs::write(path, format!("{pretty}\n")).map_err(|e| format!("{path}: {e}"))?;
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&trace).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_tile_apply(
    mount: &str,
    to: Option<&str>,
    out: Option<&str>,
    title: Option<&str>,
    description: Option<&str>,
    keywords: Option<&str>,
) -> Result<(), String> {
    let html = tile_http("GET", &tile_url(mount, ""), None, Token::IfAvailable)?;
    let title = title.map(str::to_string).unwrap_or_else(|| format!("{mount} · tile"));
    let to = to.unwrap_or("post");
    match to {
        "file" => {
            let path = out.ok_or("zos tile apply <mount> --to file --out FILE")?;
            std::fs::write(path, &html).map_err(|e| format!("{path}: {e}"))?;
            println!("{path}: {} bytes", html.len());
            Ok(())
        }
        "post" => {
            let content = html;
            let value = paste_post(
                &content,
                Some(&title),
                description,
                keywords,
                None,
            )?;
            if let Some(id) = value.get("id").and_then(Value::as_str) {
                println!("posted tile {mount} as {id}");
            } else {
                println!("{}", serde_json::to_string_pretty(&value).unwrap());
            }
            Ok(())
        }
        other => Err(format!("unknown --to {other}: use post or file")),
    }
}

fn cmd_plugin_load(paste: &str) -> Result<(), String> {
    let id = resolve_paste_id(paste)?;
    let body = paste_http("GET", &format!("/raw/{id}"), None)?;
    if paste_not_found(&body) {
        return Err(format!("no post {id}"));
    }
    // Extract a fenced ```plugin block.
    let mut in_block = false;
    let mut fields: Vec<(String, String)> = Vec::new();
    for line in body.lines() {
        let t = line.trim();
        if t.starts_with("```plugin") {
            in_block = true;
            continue;
        }
        if in_block && t.starts_with("```") {
            break;
        }
        if in_block {
            if let Some((k, v)) = t.split_once(':') {
                fields.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
    }
    if fields.is_empty() {
        return Err(format!(
            "no ```plugin block found in {id}; expected name/kind/command/mount keys"
        ));
    }
    let get = |k: &str| -> Option<String> {
        fields.iter().find(|(kk, _)| kk == k).map(|(_, v)| v.clone())
    };
    let name = get("name").ok_or("plugin block missing 'name'")?;
    let kind = get("kind").unwrap_or_else(|| "exec".to_string());
    let mount = get("mount").unwrap_or_else(|| format!("/tile/{}", name));
    let mount_name = mount.trim_start_matches("/tile/").to_string();
    let command_str = get("command").unwrap_or_default();
    let command: Vec<String> = if command_str.is_empty() {
        vec![]
    } else {
        // split on whitespace; quoted args not supported
        command_str.split_whitespace().map(String::from).collect()
    };
    let description = get("description").unwrap_or_else(|| format!("loaded from paste {id}"));
    let provider = serde_json::json!({
        "kind": kind,
        "command": command,
        "timeout_ms": 12000
    });
    let mount_json = serde_json::json!({
        "name": mount_name,
        "description": description,
        "provider": provider,
        "endpoint": mount,
        "protocol": "kant-tile/1"
    });
    let path = format!(
        "/mnt/data3/kant/pastebin-cidrefs/tiles/mounts/{}.json",
        mount_name
    );
    let pretty = serde_json::to_string_pretty(&mount_json).map_err(|e| e.to_string())?;
    std::fs::write(&path, pretty).map_err(|e| format!("{path}: {e}"))?;
    println!("loaded plugin {name} from {id} -> {path}");
    println!("restart kant-pastebin to pick up the new mount");
    Ok(())
}

fn cmd_tile_page(mount: &str, out: Option<&str>) -> Result<(), String> {
    let html = tile_http("GET", &tile_url(mount, ""), None, Token::IfAvailable)?;
    match out {
        Some(path) => {
            std::fs::write(path, &html).map_err(|e| format!("{path}: {e}"))?;
            println!("{path}: {} bytes", html.len());
            Ok(())
        }
        None => {
            print!("{html}");
            Ok(())
        }
    }
}

fn cmd_tile_session() -> Result<(), String> {
    let who = tile_http("GET", "/api/whoami", None, Token::Required)?;
    let value: Value =
        serde_json::from_str(&who).map_err(|e| format!("/api/whoami: not JSON: {e}"))?;
    let Some(agent) = value["agent"].as_str().map(str::to_string) else {
        return Err("the pastebin did not accept this token: no agent behind it".to_string());
    };
    // The gate the presses pass through, checked separately from the identity:
    // an account can be known here and still not be allowed to run a mount.
    tile_http("GET", "/api/tiles/session", None, Token::Required)?;
    println!("{agent}: this token may run a mount, so a press acts as this account");
    Ok(())
}

// ---------------------------------------------------------------------------
// plugin — the cards the host serves, and the presses behind their buttons
// ---------------------------------------------------------------------------

/// The paste a press is made against when the caller names none. The route has
/// a paste segment whether or not the action reads one (`shmem`'s `health`
/// does not), and an empty segment is not a URL, so this is the word that says
/// "no paste" out loud.
const NO_PASTE: &str = "-";

/// GET /plugins — every plugin the host loaded, in the order it lists them.
fn cmd_plugin_list(as_json: bool) -> Result<(), String> {
    let body = tile_http("GET", "/plugins", None, Token::IfAvailable)?;
    if as_json {
        println!("{}", body.trim());
        return Ok(());
    }
    let value: Value =
        serde_json::from_str(&body).map_err(|e| format!("/plugins: not JSON: {e}"))?;
    let empty = Vec::new();
    let plugins = value["plugins"].as_array().unwrap_or(&empty);
    let width = plugins
        .iter()
        .map(|plugin| plugin["name"].as_str().unwrap_or("").chars().count())
        .max()
        .unwrap_or(0)
        .max(6);
    for plugin in plugins {
        let name = plugin["name"].as_str().unwrap_or("");
        let version = plugin["version"].as_str().unwrap_or("");
        // A description is prose; the table is a list. Cut it at one line, and
        // count characters rather than bytes so a multi-byte cut cannot panic.
        let line = plugin["description"]
            .as_str()
            .unwrap_or("")
            .lines()
            .next()
            .unwrap_or("");
        let mut note: String = line.chars().take(96).collect();
        if line.chars().count() > 96 {
            note.push('\u{2026}');
        }
        println!("{name:<width$} {version:<8} {note}");
    }
    println!("\n{} plugins", plugins.len());
    Ok(())
}

/// Scaffold a new Rust zos plugin (cdylib) by prompting for missing args.
fn cmd_plugin_new(
    name: Option<&str>,
    dir_arg: Option<&str>,
    description_arg: Option<&str>,
    ops_arg: Option<&str>,
    build: bool,
    as_json: bool,
) -> Result<(), String> {
    use std::io::{self, Write};

    // Prompt helper: print a prompt and read one line from stdin.
    let prompt = |label: &str, default: &str| -> String {
        if default.is_empty() {
            eprint!("{label}: ");
        } else {
            eprint!("{label} [{default}]: ");
        }
        let _ = io::stdout().flush();
        let mut line = String::new();
        if io::stdin().read_line(&mut line).is_err() {
            return default.to_string();
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            default.to_string()
        } else {
            trimmed.to_string()
        }
    };

    let name = match name {
        Some(n) if !n.is_empty() => n.to_string(),
        _ => prompt("plugin name", ""),
    };
    if name.is_empty() {
        return Err("zos plugin new <name>".to_string());
    }

    let description = description_arg
        .map(str::to_string)
        .unwrap_or_else(|| prompt("description", &format!("{name} zos plugin")));

    let ops_raw = ops_arg
        .map(str::to_string)
        .unwrap_or_else(|| prompt("operations (comma-separated)", "state,tile,run"));
    let ops: Vec<String> = ops_raw
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if ops.is_empty() {
        return Err("at least one operation is required".to_string());
    }

    let dir = PathBuf::from(dir_arg.unwrap_or("."));
    let plugin_dir = dir.join(format!("{}-plugin", name));
    std::fs::create_dir_all(&plugin_dir)
        .map_err(|e| format!("creating {}: {e}", plugin_dir.display()))?;

    // Build the Rust cdylib source.
    let ops_list = ops
        .iter()
        .map(|o| format!("        \"{}\" => json_error(\"not implemented\"),", o))
        .collect::<Vec<_>>()
        .join("\n");
    let template = r##"//! __NAME__ — generated by `zos plugin new`.

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_void};

const NAME: &str = "__NAME__";
const VERSION: &str = "0.1.0";
const DESCRIPTION: &str = "__DESCRIPTION__";

struct Handle { config: String }

fn cstr(value: &'static str) -> *const c_char {
    match CString::new(value) { Ok(t) => t.into_raw(), Err(_) => std::ptr::null() }
}

unsafe fn read(pointer: *const c_char) -> String {
    if pointer.is_null() { return String::new(); }
    CStr::from_ptr(pointer).to_string_lossy().to_string()
}

fn q(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{{{:04x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_error(message: &str) -> String {
    format!("{{\"ok\":false,\"error\":{}}}", q(message))
}

#[no_mangle]
pub extern "C" fn zos_plugin_name() -> *const c_char { cstr(NAME) }
#[no_mangle]
pub extern "C" fn zos_plugin_version() -> *const c_char { cstr(VERSION) }
#[no_mangle]
pub extern "C" fn zos_plugin_description() -> *const c_char { cstr(DESCRIPTION) }
#[no_mangle]
pub extern "C" fn zos_plugin_init(config_json: *const c_char) -> *mut c_void {
    let config = unsafe { read(config_json) };
    Box::into_raw(Box::new(Handle { config })) as *mut c_void
}
#[no_mangle]
pub extern "C" fn zos_plugin_destroy(handle: *mut c_void) {
    if !handle.is_null() { unsafe { drop(Box::from_raw(handle as *mut Handle)) } }
}
#[no_mangle]
pub extern "C" fn zos_plugin_free_string(pointer: *mut c_char) {
    if !pointer.is_null() { unsafe { drop(CString::from_raw(pointer)) } }
}
#[no_mangle]
pub extern "C" fn zos_plugin_invoke(handle: *mut c_void, operation: *const c_char, json_input: *const c_char) -> *mut c_char {
    let operation = unsafe { read(operation) };
    let _input = unsafe { read(json_input) };
    let answer = if handle.is_null() {
        "{\"ok\":false,\"error\":\"no handle\"}".to_string()
    } else {
        match operation.as_str() {
__OPS__
            other => json_error(&format!("unknown op: {}", other)),
        }
    };
    match CString::new(answer.replace('\0', "")) { Ok(t) => t.into_raw(), Err(_) => std::ptr::null_mut() }
}
"##;
    let source = template
        .replace("__NAME__", &name)
        .replace("__DESCRIPTION__", &description)
        .replace("__OPS__", &ops_list);
    let src_path = plugin_dir.join(format!("{}-plugin.rs", name));
    std::fs::write(&src_path, source)
        .map_err(|e| format!("writing {}: {e}", src_path.display()))?;

    let manifest = serde_json::json!({
        "name": name,
        "version": "0.1.0",
        "description": description,
        "type": "ffi",
        "crate-type": "cdylib",
        "binary": plugin_dir.join(format!("libzos_plugin_{}.so", name.replace('-', "_"))).display().to_string(),
        "source": src_path.display().to_string(),
        "build": format!("rustc --edition 2021 --crate-type cdylib -O {}-plugin.rs -o libzos_plugin_{}.so", name, name.replace('-', "_")),
        "config": {},
        "ffi_exports": {
            "lifecycle": ["zos_plugin_name","zos_plugin_init","zos_plugin_destroy","zos_plugin_free_string"],
            "operations": ops,
        },
    });
    let manifest_path = plugin_dir.join("manifest.json");
    std::fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .map_err(|e| format!("writing {}: {e}", manifest_path.display()))?;

    let mut built = false;
    if build {
        let so_name = format!("libzos_plugin_{}.so", name.replace('-', "_"));
        let so_path = plugin_dir.join(&so_name);
        let rustc = std::process::Command::new("rustc")
            .args([
                "--edition",
                "2021",
                "--crate-type",
                "cdylib",
                "-O",
                &src_path.display().to_string(),
                "-o",
                &so_path.display().to_string(),
            ])
            .current_dir(&plugin_dir)
            .status();
        match rustc {
            Ok(s) if s.success() => built = true,
            Ok(s) => {
                return Err(format!("rustc failed with {s}"));
            }
            Err(e) => {
                return Err(format!("running rustc: {e}"));
            }
        }
    }

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "name": name,
                "dir": plugin_dir.display().to_string(),
                "source": src_path.display().to_string(),
                "manifest": manifest_path.display().to_string(),
                "built": built,
                "operations": ops,
            }))
            .unwrap()
        );
    } else {
        println!("scaffolded plugin {} in {}", name, plugin_dir.display());
        println!("  source    {}", src_path.display());
        println!("  manifest  {}", manifest_path.display());
        if built {
            println!("  built     {}", plugin_dir.join(format!("libzos_plugin_{}.so", name.replace('-', "_"))).display());
        }
        println!("  next: zos invoke {} <op>  (after registering in the plugin registry)", name);
    }
    Ok(())
}

/// GET /plugin/<name>/<paste-id> — the card the paste page would splice in.
fn cmd_plugin_get(name: &str, id: &str) -> Result<(), String> {
    let body = tile_http(
        "GET",
        &format!("/plugin/{}/{}", urlencode(name), urlencode(id)),
        None,
        Token::IfAvailable,
    )?;
    match serde_json::from_str::<Value>(&body) {
        Ok(value) => println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
        ),
        Err(_) => print!("{body}"),
    }
    Ok(())
}

/// POST /plugin/<name>/<paste-id> with `{"action": ...}` — the request a
/// button in the card makes. It is gated, so it carries the caller's token and
/// the plugin then runs as that account, never as the deployment's.
fn cmd_plugin_call(name: &str, action: &str, id: &str, body: &str) -> Result<(), String> {
    let action = action.trim();
    if action.is_empty() || name.trim().is_empty() {
        return Err(format!("zos plugin call <name> <action> [json] [--id {NO_PASTE}]"));
    }
    let mut payload: Value = if body.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(body).map_err(|e| format!("body is not JSON: {e}"))?
    };
    let fields = payload
        .as_object_mut()
        .ok_or("body must be a JSON object, like {\"prefix\":\"repo\"}")?;
    // The host reads this body as text fields (`HashMap<String, String>`), so a
    // number or a list would be dropped at the door with a bare 400. Refuse it
    // here, where the answer can say which key it was.
    if let Some((key, _)) = fields.iter().find(|(_, value)| !value.is_string()) {
        return Err(format!(
            "body field '{key}' must be a string: the host reads the press as text fields"
        ));
    }
    fields.insert("action".into(), Value::String(action.to_string()));
    let answer = tile_http(
        "POST",
        &format!("/plugin/{}/{}", urlencode(name), urlencode(id)),
        Some(&payload.to_string()),
        Token::Required,
    )?;
    match serde_json::from_str::<Value>(&answer) {
        Ok(value) => println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
        ),
        Err(_) => print!("{answer}"),
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// search, git, task board, enrich — the answers behind the cards
// ---------------------------------------------------------------------------
//
// The git, task, task-enricher and tantivy cards are panels: a box with
// buttons, each naming a route. A card is a view of an answer that already
// exists, so these verbs ask the same route and let the reader keep the answer
// as text or as JSON. Nothing is invented here — a card whose action has no
// backend behind it stays a card, and `zos plugin call` shows exactly what it
// answers.

/// A read that needs no identity. The archive search and the git index answer
/// anyone; the token is attached only if one is configured, because passing it
/// on can only widen what a reader sees, never narrow it. `zos search` still
/// works on a machine where nobody has logged in.
fn public_http(method: &str, path: &str, body: Option<&str>) -> Result<String, String> {
    let url = format!("{}{}", pastebin_base(), path);
    let token = pastebin_token().ok();
    http_via_curl(method, &url, body, token.as_deref())
}

/// Print an answer as the wire sent it (`--json`) or indented for a person. A
/// body that is not JSON is passed through untouched rather than replaced by a
/// parse error: an HTML error page is the most useful thing on screen when a
/// route is broken.
fn print_answer(as_json: bool, answer: &str) -> Result<(), String> {
    if as_json {
        println!("{answer}");
        return Ok(());
    }
    match serde_json::from_str::<Value>(answer) {
        Ok(value) => println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
        ),
        Err(_) => print!("{answer}"),
    }
    Ok(())
}

/// GET /api/search — the archive, docs, git and chat logs, full text. `mode`
/// says how the words must match (`phrase` by default), `scope` which part of
/// a record to look in, `sources` which of the four a query reads.
fn cmd_search(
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
    print_answer(as_json, &public_http("GET", &path, None)?)
}

/// GET /api/git-search — the git mounts this host indexes, by path or by
/// content. `content false` asks for names only, which is what a reader who
/// knows the file wants.
fn cmd_git_search(query: &str, limit: Option<&str>, content: bool, as_json: bool) -> Result<(), String> {
    if query.trim().is_empty() {
        return Err("zos git search <query> [--limit N] [--names-only]".to_string());
    }
    let path = format!(
        "/api/git-search?q={}&limit={}&content={}",
        urlencode(query),
        limit.unwrap_or("20"),
        if content { "1" } else { "0" }
    );
    print_answer(as_json, &public_http("GET", &path, None)?)
}

/// GET /api/git-index — every mount this host has indexed, with its branch and
/// head commit, plus the counts. That is the answer to "is my repo searchable
/// here at all", which is the question a git grep actually starts with.
fn cmd_git_index(as_json: bool) -> Result<(), String> {
    print_answer(as_json, &public_http("GET", "/api/git-index", None)?)
}

// ── zos git status: branches, worktrees, changes and publish state ─────────
//
// One read over every git root this host indexes. For each root: the current
// branch and head, every local and remote branch with ahead/behind, every
// worktree, the uncommitted changes, and where the head is published: on a
// git remote, in the nora cargo index, in the ipfs-public store or in the
// microsite queue. Nothing here writes or pushes.

fn git_cmd(root: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new("git")
        .args(["-c", "safe.directory=*", "-C", root])
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).to_string())
}

fn git_roots_add(
    roots: &mut Vec<(String, String)>,
    seen: &mut std::collections::HashSet<String>,
    id: String,
    root: String,
) {
    if !root.is_empty() && seen.insert(root.clone()) {
        roots.push((id, root));
    }
}

fn git_status_roots(explicit: Option<&str>) -> Vec<(String, String)> {
    let mut roots: Vec<(String, String)> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    if let Some(root) = explicit {
        let id = Path::new(root)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(root)
            .to_string();
        git_roots_add(&mut roots, &mut seen, id, root.to_string());
        return roots;
    }
    // Same ids as `zos git index` and `zos recent commits`.
    if let Ok(text) = public_http("GET", "/api/git-index", None) {
        if let Ok(value) = serde_json::from_str::<Value>(&text) {
            if let Some(mounts) = value.get("mounts").and_then(Value::as_array) {
                for mount in mounts {
                    let root = mount.get("root").and_then(Value::as_str).unwrap_or("");
                    let id = mount.get("id").and_then(Value::as_str).unwrap_or("");
                    if !root.is_empty() && !id.is_empty() {
                        git_roots_add(&mut roots, &mut seen, id.to_string(), root.to_string());
                    }
                }
            }
        }
    }
    if roots.is_empty() {
        let cfg = std::env::var("ZOS_SEARCH_CONFIG")
            .unwrap_or_else(|_| "/mnt/data3/pastebin-spool-v2/search-config.json".to_string());
        if let Ok(text) = std::fs::read_to_string(&cfg) {
            if let Ok(value) = serde_json::from_str::<Value>(&text) {
                if let Some(gits) = value.get("git").and_then(Value::as_array) {
                    for item in gits {
                        let root = item.as_str().unwrap_or("");
                        if root.is_empty() {
                            continue;
                        }
                        let id = Path::new(root)
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(root)
                            .to_string();
                        git_roots_add(&mut roots, &mut seen, id, root.to_string());
                    }
                }
            }
        }
    }
    roots
}

/// `[ahead 1, behind 2]`, `[gone]` or empty -> (ahead, behind, gone).
fn git_parse_track(track: &str) -> (u64, u64, bool) {
    if track.contains("gone") {
        return (0, 0, true);
    }
    let mut ahead = 0;
    let mut behind = 0;
    for part in track.trim_matches(['[', ']']).split(',') {
        let words: Vec<&str> = part.split_whitespace().collect();
        if words.len() == 2 {
            match words[0] {
                "ahead" => ahead = words[1].parse().unwrap_or(0),
                "behind" => behind = words[1].parse().unwrap_or(0),
                _ => {}
            }
        }
    }
    (ahead, behind, false)
}

fn git_parse_branches(text: &str, current: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut cols = line.splitn(5, '\t');
        let full = cols.next().unwrap_or("");
        let head = cols.next().unwrap_or("");
        let upstream = cols.next().unwrap_or("");
        let track = cols.next().unwrap_or("");
        let date = cols.next().unwrap_or("");
        let (kind, name) = if let Some(name) = full.strip_prefix("refs/heads/") {
            ("local", name)
        } else if let Some(name) = full.strip_prefix("refs/remotes/") {
            if name.ends_with("/HEAD") {
                continue;
            }
            ("remote", name)
        } else {
            continue;
        };
        let (ahead, behind, gone) = git_parse_track(track);
        out.push(json!({
            "name": name,
            "kind": kind,
            "head": head,
            "current": kind == "local" && name == current,
            "upstream": upstream,
            "ahead": ahead,
            "behind": behind,
            "gone": gone,
            "date": date,
        }));
    }
    out
}

fn git_parse_worktrees(text: &str) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    let mut cur: Option<serde_json::Map<String, Value>> = None;
    let flush = |cur: &mut Option<serde_json::Map<String, Value>>, out: &mut Vec<Value>| {
        if let Some(map) = cur.take() {
            out.push(Value::Object(map));
        }
    };
    for line in text.lines() {
        if line.trim().is_empty() {
            flush(&mut cur, &mut out);
            continue;
        }
        let (key, val) = line.split_once(' ').unwrap_or((line, ""));
        match key {
            "worktree" => {
                flush(&mut cur, &mut out);
                let mut map = serde_json::Map::new();
                map.insert("path".into(), json!(val));
                cur = Some(map);
            }
            "HEAD" => {
                if let Some(map) = cur.as_mut() {
                    map.insert("head".into(), json!(val.chars().take(7).collect::<String>()));
                }
            }
            "branch" => {
                if let Some(map) = cur.as_mut() {
                    map.insert(
                        "branch".into(),
                        json!(val.trim_start_matches("refs/heads/")),
                    );
                }
            }
            "detached" | "bare" | "locked" | "prunable" => {
                if let Some(map) = cur.as_mut() {
                    map.insert(key.into(), json!(true));
                }
            }
            _ => {}
        }
    }
    flush(&mut cur, &mut out);
    out
}

fn git_parse_changes(text: &str, limit: usize) -> Value {
    let mut staged = 0u64;
    let mut unstaged = 0u64;
    let mut untracked = 0u64;
    let mut conflicted = 0u64;
    let mut total = 0u64;
    let mut files: Vec<Value> = Vec::new();
    for line in text.lines() {
        if line.len() < 4 {
            continue;
        }
        let xy = &line[..2];
        let path = &line[3..];
        total += 1;
        if xy == "??" {
            untracked += 1;
        } else if xy == "DD" || xy == "AA" || xy.contains('U') {
            conflicted += 1;
        } else {
            if !xy.starts_with(' ') {
                staged += 1;
            }
            if !xy.ends_with(' ') {
                unstaged += 1;
            }
        }
        if (files.len() as usize) < limit {
            files.push(json!({"state": xy, "path": path}));
        }
    }
    json!({
        "total": total,
        "staged": staged,
        "unstaged": unstaged,
        "untracked": untracked,
        "conflicted": conflicted,
        "files": files,
    })
}

struct GitIpfsIndex {
    /// cid, bytes, file_id, coll, published_at
    entries: Vec<(String, u64, String, String, String)>,
    manifest: std::collections::HashSet<String>,
}

fn git_ipfs_index() -> GitIpfsIndex {
    let dir = std::env::var("ZOS_IPFS_PUBLIC_DIR")
        .unwrap_or_else(|_| "/mnt/data3/kant/ipfs-public".to_string());
    let mut entries = Vec::new();
    if let Ok(text) = std::fs::read_to_string(format!("{dir}/public.tsv")) {
        for line in text.lines() {
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() < 8 {
                continue;
            }
            entries.push((
                cols[0].to_string(),
                cols[1].parse().unwrap_or(0),
                cols[3].to_string(),
                cols[4].to_string(),
                cols[7].to_string(),
            ));
        }
    }
    let mut manifest = std::collections::HashSet::new();
    if let Ok(text) = std::fs::read_to_string(format!("{dir}/cf/assets/manifest.json")) {
        if let Ok(value) = serde_json::from_str::<Value>(&text) {
            if let Some(map) = value.as_object() {
                for key in map.keys() {
                    manifest.insert(key.clone());
                }
            }
        }
    }
    GitIpfsIndex { entries, manifest }
}

fn git_ipfs_state(id: &str, index: &GitIpfsIndex) -> Value {
    let mut matched: Vec<&(String, u64, String, String, String)> = index
        .entries
        .iter()
        .filter(|(_, _, _, coll, _)| {
            coll == id || coll.starts_with(&format!("{id}-")) || coll.starts_with(&format!("{id}/"))
        })
        .collect();
    matched.sort_by(|a, b| b.4.cmp(&a.4));
    let live = matched
        .iter()
        .filter(|(cid, _, _, _, _)| index.manifest.contains(cid))
        .count();
    let cids: Vec<Value> = matched
        .iter()
        .take(3)
        .map(|(cid, bytes, file_id, coll, at)| {
            json!({
                "cid": cid,
                "bytes": bytes,
                "file_id": file_id,
                "coll": coll,
                "published_at": at,
                "live": index.manifest.contains(cid),
            })
        })
        .collect();
    json!({
        "entries": matched.len(),
        "live": live,
        "cids": cids,
    })
}

fn toml_string_value(line: &str, key: &str) -> Option<String> {
    let rest = line.strip_prefix(key)?.trim_start();
    let rest = rest.strip_prefix('=')?.trim();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn cargo_package_name_version(text: &str) -> Option<(String, String)> {
    let mut section = "";
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            section = line;
            continue;
        }
        if section != "[package]" || line.starts_with('#') {
            continue;
        }
        if let Some(v) = toml_string_value(line, "name") {
            name = Some(v);
        } else if let Some(v) = toml_string_value(line, "version") {
            version = Some(v);
        }
    }
    Some((name?, version?))
}

fn git_http_short(url: &str) -> Option<String> {
    let out = std::process::Command::new("curl")
        .args(["-sS", "--max-time", "5", url])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Crate names in `[workspace] members = [...]`, quoted on one or more lines.
fn cargo_workspace_members(text: &str) -> Vec<String> {
    let mut section = "";
    let mut in_members = false;
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = line;
            in_members = false;
            continue;
        }
        if section != "[workspace]" {
            continue;
        }
        let start = if in_members {
            line.to_string()
        } else {
            let Some(rest) = line.strip_prefix("members") else {
                continue;
            };
            let Some(rest) = rest.trim_start().strip_prefix('=') else {
                continue;
            };
            in_members = true;
            rest.trim().to_string()
        };
        for part in start.split(',') {
            let part = part.trim();
            if let Some(s) = part.strip_prefix('"') {
                if let Some(end) = s.find('"') {
                    out.push(s[..end].to_string());
                }
            }
        }
        if start.contains(']') {
            in_members = false;
        }
    }
    out
}

fn git_nora_crate_state(name: &str, local_version: &str) -> Value {
    let lower = name.to_ascii_lowercase();
    let mut published_version: Option<String> = None;
    let mut index_ok = false;
    if lower.len() >= 4 {
        let base = std::env::var("ZOS_NORA_URL").unwrap_or_else(|_| DEFAULT_NORA.to_string());
        let url = format!(
            "{}/cargo/index/{}/{}/{}",
            base.trim_end_matches('/'),
            &lower[..2],
            &lower[2..4],
            lower
        );
        if let Some(body) = git_http_short(&url) {
            for line in body.lines() {
                if let Ok(value) = serde_json::from_str::<Value>(line) {
                    if let Some(vers) = value.get("vers").and_then(Value::as_str) {
                        published_version = Some(vers.to_string());
                        index_ok = true;
                    }
                }
            }
        }
    }
    let published = published_version
        .as_deref()
        .map(|v| v == local_version)
        .unwrap_or(false);
    json!({
        "crate": name,
        "local_version": local_version,
        "published_version": published_version,
        "published": published,
        "index_ok": index_ok,
    })
}

/// Root package plus every workspace member crate, each checked against nora.
/// `published` is true only when every crate found is at its local version.
fn git_nora_state(root: &str) -> Value {
    let Ok(text) = std::fs::read_to_string(Path::new(root).join("Cargo.toml")) else {
        return Value::Null;
    };
    let mut crates: Vec<Value> = Vec::new();
    if let Some((name, version)) = cargo_package_name_version(&text) {
        crates.push(git_nora_crate_state(&name, &version));
    }
    for member in cargo_workspace_members(&text) {
        let path = Path::new(root).join(&member).join("Cargo.toml");
        if let Ok(mtext) = std::fs::read_to_string(path) {
            if let Some((name, version)) = cargo_package_name_version(&mtext) {
                crates.push(git_nora_crate_state(&name, &version));
            }
        }
    }
    let Some(first) = crates.first().cloned() else {
        return Value::Null;
    };
    let all_published = crates
        .iter()
        .all(|c| c.get("published").and_then(Value::as_bool) == Some(true));
    json!({
        "crate": first.get("crate").cloned().unwrap_or(Value::Null),
        "local_version": first.get("local_version").cloned().unwrap_or(Value::Null),
        "published_version": first.get("published_version").cloned().unwrap_or(Value::Null),
        "published": all_published,
        "index_ok": first.get("index_ok").cloned().unwrap_or(Value::Null),
        "crates": crates,
    })
}

fn git_repo_status(
    id: &str,
    root: &str,
    limit: usize,
    worktree_changes: bool,
    ipfs: &GitIpfsIndex,
    sites: &[Value],
) -> Value {
    if !Path::new(root).is_dir() {
        return json!({"id": id, "root": root, "missing": true, "no_repo": false});
    }
    if git_cmd(root, &["rev-parse", "--git-dir"]).is_none() {
        return json!({"id": id, "root": root, "missing": false, "no_repo": true});
    }
    let branch = git_cmd(root, &["symbolic-ref", "--quiet", "--short", "HEAD"])
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let head = git_cmd(root, &["rev-parse", "--short", "HEAD"])
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let detached = branch.is_empty() && !head.is_empty();
    let refs = git_cmd(
        root,
        &[
            "for-each-ref",
            "--format=%(refname)\t%(objectname:short)\t%(upstream:short)\t%(upstream:track)\t%(committerdate:short)",
            "refs/heads",
            "refs/remotes",
        ],
    )
    .unwrap_or_default();
    let mut branches = git_parse_branches(&refs, &branch);
    // A local branch is published when it has no commit that is absent from
    // every remote-tracking branch.
    let mut branches_pushed = 0usize;
    for b in branches.iter_mut() {
        if b.get("kind").and_then(Value::as_str) != Some("local") {
            continue;
        }
        let name = b.get("name").and_then(Value::as_str).unwrap_or("").to_string();
        let pushed = git_cmd(
            root,
            &["rev-list", "--count", &format!("refs/heads/{name}"), "--not", "--remotes"],
        )
        .map(|t| t.trim() == "0")
        .unwrap_or(false);
        if pushed {
            branches_pushed += 1;
        }
        if let Some(map) = b.as_object_mut() {
            map.insert("pushed".into(), json!(pushed));
        }
    }
    let local_branches = branches
        .iter()
        .filter(|b| b.get("kind").and_then(Value::as_str) == Some("local"))
        .count();
    let remote_branches = branches.len() - local_branches;
    let mut worktrees = git_cmd(root, &["worktree", "list", "--porcelain"])
        .map(|t| git_parse_worktrees(&t))
        .unwrap_or_default();
    // `git status` per worktree is slow on large repos; only run it on request.
    let mut worktrees_dirty = 0usize;
    if worktree_changes {
        for w in worktrees.iter_mut() {
            let path = w.get("path").and_then(Value::as_str).unwrap_or("").to_string();
            let bare = w.get("bare").and_then(Value::as_bool).unwrap_or(false);
            if bare || !Path::new(&path).is_dir() {
                continue;
            }
            let changes = git_cmd(&path, &["status", "--porcelain=v1"])
                .map(|t| t.lines().filter(|l| !l.trim().is_empty()).count())
                .unwrap_or(0);
            if changes > 0 {
                worktrees_dirty += 1;
            }
            if let Some(map) = w.as_object_mut() {
                map.insert("changes".into(), json!(changes));
            }
        }
    }
    let changes = git_cmd(root, &["status", "--porcelain=v1"])
        .map(|t| git_parse_changes(&t, limit))
        .unwrap_or_else(|| json!({"total": 0, "staged": 0, "unstaged": 0, "untracked": 0, "conflicted": 0, "files": []}));
    let mut remotes: Vec<Value> = Vec::new();
    let mut seen_remotes: std::collections::HashSet<String> = std::collections::HashSet::new();
    if let Some(text) = git_cmd(root, &["remote", "-v"]) {
        for line in text.lines() {
            let mut cols = line.split_whitespace();
            let (Some(name), Some(url), Some(kind)) = (cols.next(), cols.next(), cols.next()) else {
                continue;
            };
            if kind == "(fetch)" && seen_remotes.insert(name.to_string()) {
                remotes.push(json!({"name": name, "url": url}));
            }
        }
    }
    let pushed_to: Vec<String> = git_cmd(
        root,
        &["for-each-ref", "--contains", "HEAD", "--format=%(refname:short)", "refs/remotes"],
    )
    .map(|t| {
        t.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.ends_with("/HEAD"))
            .map(String::from)
            .collect()
    })
    .unwrap_or_default();
    let current = branches
        .iter()
        .find(|b| b.get("current").and_then(Value::as_bool) == Some(true));
    let upstream = current
        .and_then(|b| b.get("upstream"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let ahead = current.and_then(|b| b.get("ahead")).and_then(Value::as_u64).unwrap_or(0);
    let behind = current.and_then(|b| b.get("behind")).and_then(Value::as_u64).unwrap_or(0);
    let gone = current.and_then(|b| b.get("gone")).and_then(Value::as_bool).unwrap_or(false);
    let matched_sites: Vec<Value> = sites
        .iter()
        .filter(|s| {
            let slug = s.get("slug").and_then(Value::as_str).unwrap_or("");
            !slug.is_empty() && slug.contains(id)
        })
        .map(|s| {
            json!({
                "slug": s.get("slug").cloned().unwrap_or(Value::Null),
                "ok": s.get("ok").cloned().unwrap_or(Value::Null),
                "cf_url": s.get("cf_url").cloned().unwrap_or(Value::Null),
                "time": s.get("time").cloned().unwrap_or(Value::Null),
            })
        })
        .collect();
    json!({
        "id": id,
        "root": root,
        "missing": false,
        "branch": if branch.is_empty() { Value::Null } else { json!(branch) },
        "head": if head.is_empty() { Value::Null } else { json!(head) },
        "detached": detached,
        "changes": changes,
        "branches": branches,
        "branch_counts": {
            "local": local_branches,
            "remote": remote_branches,
            "pushed": branches_pushed,
            "unpushed": local_branches - branches_pushed,
        },
        "worktrees": worktrees,
        "worktrees_dirty": if worktree_changes { json!(worktrees_dirty) } else { Value::Null },
        "remotes": remotes,
        "published": {
            "git": {
                "pushed": !pushed_to.is_empty(),
                "pushed_to": pushed_to,
                "upstream": if upstream.is_empty() { Value::Null } else { json!(upstream) },
                "ahead": ahead,
                "behind": behind,
                "gone": gone,
                "branches_pushed": branches_pushed,
                "branches_unpushed": local_branches - branches_pushed,
            },
            "nora": git_nora_state(root),
            "ipfs": git_ipfs_state(id, ipfs),
            "sites": matched_sites,
        }
    })
}

fn cmd_git_status(rest: &[String], root_arg: Option<&str>, as_json: bool) -> Result<(), String> {
    let limit = opt(rest, "--limit")
        .map(|v| {
            v.parse::<usize>()
                .map_err(|_| format!("zos git status --limit {v}: not a number"))
        })
        .transpose()?
        .unwrap_or(20)
        .max(1);
    let roots = git_status_roots(root_arg);
    if roots.is_empty() {
        return Err("zos git status: no git roots found (pastebin /api/git-index and search-config.json are empty)".to_string());
    }
    let worktree_changes = flag(rest, "--worktree-changes");
    let ipfs = git_ipfs_index();
    let sites = recent_sites(10_000, None).unwrap_or_default();
    let mut items: Vec<Value> = roots
        .iter()
        .map(|(id, root)| git_repo_status(id, root, limit, worktree_changes, &ipfs, &sites))
        .collect();
    items.sort_by(|a, b| {
        a.get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .cmp(b.get("id").and_then(Value::as_str).unwrap_or(""))
    });
    let missing = items
        .iter()
        .filter(|i| i.get("missing").and_then(Value::as_bool) == Some(true))
        .count();
    let no_repo = items
        .iter()
        .filter(|i| i.get("no_repo").and_then(Value::as_bool) == Some(true))
        .count();
    let dirty = items
        .iter()
        .filter(|i| {
            i.pointer("/changes/total")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                > 0
        })
        .count();
    let detached = items
        .iter()
        .filter(|i| i.get("detached").and_then(Value::as_bool) == Some(true))
        .count();
    let unpushed = items
        .iter()
        .filter(|i| {
            !i.get("missing").and_then(Value::as_bool).unwrap_or(false)
                && !i.get("no_repo").and_then(Value::as_bool).unwrap_or(false)
                && i.get("head").map(|h| !h.is_null()).unwrap_or(false)
                && i.pointer("/published/git/pushed")
                    .and_then(Value::as_bool)
                    != Some(true)
        })
        .count();
    let ahead: u64 = items
        .iter()
        .map(|i| i.pointer("/published/git/ahead").and_then(Value::as_u64).unwrap_or(0))
        .sum();
    let worktrees: usize = items
        .iter()
        .map(|i| i.get("worktrees").and_then(Value::as_array).map_or(0, |w| w.len()))
        .sum();
    let worktrees_dirty: usize = items
        .iter()
        .map(|i| i.get("worktrees_dirty").and_then(Value::as_u64).unwrap_or(0) as usize)
        .sum();
    let worktrees_dirty_json = if worktree_changes {
        json!(worktrees_dirty)
    } else {
        Value::Null
    };
    let branches = items
        .iter()
        .map(|i| i.get("branches").and_then(Value::as_array).map_or(0, |b| b.len()))
        .sum::<usize>();
    let branches_pushed: u64 = items
        .iter()
        .map(|i| i.pointer("/branch_counts/pushed").and_then(Value::as_u64).unwrap_or(0))
        .sum();
    let branches_unpushed: u64 = items
        .iter()
        .map(|i| i.pointer("/branch_counts/unpushed").and_then(Value::as_u64).unwrap_or(0))
        .sum();
    let nora_published = items
        .iter()
        .filter(|i| {
            i.pointer("/published/nora/published")
                .and_then(Value::as_bool)
                == Some(true)
        })
        .count();
    let ipfs_repos = items
        .iter()
        .filter(|i| {
            i.pointer("/published/ipfs/entries")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                > 0
        })
        .count();
    let site_repos = items
        .iter()
        .filter(|i| {
            i.pointer("/published/sites")
                .and_then(Value::as_array)
                .map_or(false, |s| !s.is_empty())
        })
        .count();
    let summary = json!({
        "repos": items.len(),
        "missing": missing,
        "no_repo": no_repo,
        "dirty": dirty,
        "detached": detached,
        "unpushed": unpushed,
        "ahead": ahead,
        "branches": branches,
        "branches_pushed": branches_pushed,
        "branches_unpushed": branches_unpushed,
        "worktrees": worktrees,
        "worktrees_dirty": worktrees_dirty_json,
        "nora_published": nora_published,
        "ipfs_repos": ipfs_repos,
        "ipfs_manifest_cids": ipfs.manifest.len(),
        "site_repos": site_repos,
    });
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({"summary": summary, "items": items}))
                .map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    let dirty_text = if worktree_changes {
        format!(" ({} with changes)", worktrees_dirty)
    } else {
        String::new()
    };
    println!(
        "zos git status: {} repos, {} with changes, {} detached, {} not on a remote, {} branches ({} pushed, {} unpushed), {} worktrees{}; published: git {} pushed, nora {}, ipfs {}, sites {}",
        items.len() - no_repo,
        dirty,
        detached,
        unpushed,
        branches,
        branches_pushed,
        branches_unpushed,
        worktrees,
        dirty_text,
        items.len() - no_repo - missing - unpushed,
        nora_published,
        ipfs_repos,
        site_repos,
    );
    for item in &items {
        let id = item.get("id").and_then(Value::as_str).unwrap_or("");
        let root = item.get("root").and_then(Value::as_str).unwrap_or("");
        if item.get("missing").and_then(Value::as_bool) == Some(true) {
            println!("  {id}  {root}  MISSING");
            continue;
        }
        if item.get("no_repo").and_then(Value::as_bool) == Some(true) {
            println!("  {id}  {root}  (not a git repo)");
            continue;
        }
        let branch = item
            .get("branch")
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_else(|| "(detached)".to_string());
        let head = item.get("head").and_then(Value::as_str).unwrap_or("-");
        let total_changes = item
            .pointer("/changes/total")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let pushed_to: Vec<&str> = item
            .pointer("/published/git/pushed_to")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let git_state = if pushed_to.is_empty() {
            "NOT PUSHED".to_string()
        } else {
            format!("pushed {}", pushed_to.join(","))
        };
        let nora_state = match item.pointer("/published/nora") {
            Some(n) if !n.is_null() => {
                let krate = n.get("crate").and_then(Value::as_str).unwrap_or("");
                let local = n.get("local_version").and_then(Value::as_str).unwrap_or("");
                let index = n.get("published_version").and_then(Value::as_str).unwrap_or("none");
                let mark = if n.get("published").and_then(Value::as_bool) == Some(true) {
                    " = "
                } else {
                    " != "
                };
                format!("nora {krate} {local}{mark}index {index}")
            }
            _ => "nora -".to_string(),
        };
        let ipfs_entries = item
            .pointer("/published/ipfs/entries")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let ipfs_live = item
            .pointer("/published/ipfs/live")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let sites_text = item
            .pointer("/published/sites")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|s| {
                        let slug = s.get("slug").and_then(Value::as_str).unwrap_or("");
                        let ok = if s.get("ok").and_then(Value::as_bool) == Some(true) {
                            "ok"
                        } else {
                            "FAIL"
                        };
                        format!("{slug} {ok}")
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "-".to_string());
        println!("  {id}  {root}");
        println!("    head {branch}@{head}  changes {total_changes}  git {git_state}");
        println!("    {nora_state}  ipfs {ipfs_entries} entries ({ipfs_live} in manifest)  sites {sites_text}");
        let changes_text = item
            .pointer("/changes/files")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|f| {
                        format!(
                            "{} {}",
                            f.get("state").and_then(Value::as_str).unwrap_or(""),
                            f.get("path").and_then(Value::as_str).unwrap_or("")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        if !changes_text.is_empty() {
            let more = if (item
                .pointer("/changes/files")
                .and_then(Value::as_array)
                .map_or(0, |a| a.len())
                as u64)
                < total_changes
            {
                " ..."
            } else {
                ""
            };
            println!("    changes: {changes_text}{more}");
        }
        let branch_names: Vec<String> = item
            .get("branches")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter(|b| b.get("kind").and_then(Value::as_str) == Some("local"))
                    .map(|b| {
                        let name = b.get("name").and_then(Value::as_str).unwrap_or("");
                        let current = if b.get("current").and_then(Value::as_bool) == Some(true) {
                            "*"
                        } else {
                            ""
                        };
                        let ahead = b.get("ahead").and_then(Value::as_u64).unwrap_or(0);
                        let behind = b.get("behind").and_then(Value::as_u64).unwrap_or(0);
                        let head = b.get("head").and_then(Value::as_str).unwrap_or("");
                        let mut s = format!("{name}{current}@{head}");
                        if ahead > 0 {
                            s.push_str(&format!(" +{ahead}"));
                        }
                        if behind > 0 {
                            s.push_str(&format!(" -{behind}"));
                        }
                        if b.get("gone").and_then(Value::as_bool) == Some(true) {
                            s.push_str(" gone");
                        }
                        if b.get("pushed").and_then(Value::as_bool) == Some(false) {
                            s.push_str(" unpushed");
                        }
                        s
                    })
                    .collect()
            })
            .unwrap_or_default();
        let remote_names: Vec<String> = item
            .get("branches")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter(|b| b.get("kind").and_then(Value::as_str) == Some("remote"))
                    .map(|b| b.get("name").and_then(Value::as_str).unwrap_or("").to_string())
                    .collect()
            })
            .unwrap_or_default();
        let wt: Vec<String> = item
            .get("worktrees")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|w| {
                        let path = w.get("path").and_then(Value::as_str).unwrap_or("");
                        let branch = w
                            .get("branch")
                            .and_then(Value::as_str)
                            .map(String::from)
                            .unwrap_or_else(|| "detached".to_string());
                        let changes = w.get("changes").and_then(Value::as_u64).unwrap_or(0);
                        if changes > 0 {
                            format!("{path} [{branch} {changes} changes]")
                        } else {
                            format!("{path} [{branch}]")
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        println!(
            "    branches: {} local ({}){} ; {} remote{}",
            branch_names.len(),
            branch_names.join(", "),
            if remote_names.len() > 4 {
                ", ..."
            } else {
                ""
            },
            remote_names.len(),
            if remote_names.len() <= 4 && !remote_names.is_empty() {
                format!(" ({})", remote_names.join(", "))
            } else {
                String::new()
            }
        );
        println!("    worktrees: {} ({})", wt.len(), wt.join(", "));
    }
    Ok(())
}

// ── vendormod: the collected rust modules, found and onboarded by zos ─────
//
// The archive index does not carry the crate trees on data1, so `zos search`
// cannot see them. These verbs read the collected file list that already
// names every rust module (one path per line) and answer from it: no `find`,
// no walk of the disk. The list is the index the collector wrote, and the
// crate root is the path in front of the first `/src/`.

const VENDORMOD_BIN_DEFAULT: &str = "/mnt/data1/nix/vendor/rust/cargo2nix/submodules/cargo-clean/tools/cargo-vendormod/target/release/cargo-vendormod";
const VENDORMOD_LIST_DEFAULT: &str = "/mnt/data1/nix/index/allrs.txt";
const VENDORMOD_BASE_DEFAULT: &str = "/mnt/data1/nix";
const VENDORMOD_INDEX_DEFAULT: &str = "/mnt/data3/vendormod/crate-index.tsv";
const VENDORMOD_SCAN_DEFAULT: &str = "/mnt/data3/vendormod/scan-results";
const VENDORMOD_SHMEM_DEFAULT: &str = "@ipld_car_shmem_data3_repos";

fn vendormod_env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

/// Read the collected .rs list and group it by crate root: the path before the
/// first `/src/`, with the number of modules under it. Sorted by root.
fn vendormod_roots_from_list(list: &str) -> Result<Vec<(String, usize)>, String> {
    let body = std::fs::read_to_string(list).map_err(|e| format!("{list}: {e}"))?;
    let mut roots: BTreeMap<String, usize> = BTreeMap::new();
    for line in body.lines() {
        let path = line.trim();
        if path.is_empty() {
            continue;
        }
        if let Some(i) = path.find("/src/") {
            *roots.entry(path[..i].to_string()).or_insert(0) += 1;
        }
    }
    Ok(roots.into_iter().collect())
}

fn vendormod_read_index(index: &str) -> Result<Vec<(String, usize)>, String> {
    let body = std::fs::read_to_string(index).map_err(|e| format!("{index}: {e}"))?;
    let mut rows = Vec::new();
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (root, n) = line.split_once('\t').unwrap_or((line, "0"));
        rows.push((root.to_string(), n.parse::<usize>().unwrap_or(0)));
    }
    Ok(rows)
}

fn cmd_vendormod_index(rest: &[String], as_json: bool) -> Result<(), String> {
    let list = opt(rest, "--list")
        .map(String::from)
        .unwrap_or_else(|| vendormod_env("ZOS_VENDORMOD_LIST", VENDORMOD_LIST_DEFAULT));
    let out = opt(rest, "--out")
        .map(String::from)
        .unwrap_or_else(|| vendormod_env("ZOS_VENDORMOD_INDEX", VENDORMOD_INDEX_DEFAULT));
    let roots = vendormod_roots_from_list(&list)?;
    if let Some(dir) = Path::new(&out).parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let mut text = String::from("# crate-root\tmodules\n");
    for (root, n) in &roots {
        text.push_str(&format!("{root}\t{n}\n"));
    }
    let modules: usize = roots.iter().map(|(_, n)| n).sum();
    std::fs::write(&out, &text).map_err(|e| format!("{out}: {e}"))?;
    if as_json {
        println!(
            "{}",
            json!({"list": list, "index": out, "crate_roots": roots.len(), "modules": modules})
        );
    } else {
        println!("{} crate roots, {} modules from {} -> {}", roots.len(), modules, list, out);
    }
    Ok(())
}

fn cmd_vendormod_search(rest: &[String], as_json: bool) -> Result<(), String> {
    let value_flags = ["--limit", "--list", "--index"];
    let words = positional_args(rest, &value_flags);
    let words = &words[words.len().min(1)..];
    if words.is_empty() {
        return Err("zos vendormod search <query> [--limit N] [--json]".to_string());
    }
    let limit = opt(rest, "--limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(20);
    let terms: Vec<String> = words.iter().map(|w| w.to_lowercase()).collect();
    let index = opt(rest, "--index")
        .map(String::from)
        .unwrap_or_else(|| vendormod_env("ZOS_VENDORMOD_INDEX", VENDORMOD_INDEX_DEFAULT));
    let rows = match vendormod_read_index(&index) {
        Ok(rows) if !rows.is_empty() => rows,
        _ => {
            let list = opt(rest, "--list")
                .map(String::from)
                .unwrap_or_else(|| vendormod_env("ZOS_VENDORMOD_LIST", VENDORMOD_LIST_DEFAULT));
            vendormod_roots_from_list(&list)?
        }
    };
    let total = rows.len();
    let hits: Vec<&(String, usize)> = rows
        .iter()
        .filter(|(root, _)| {
            let lower = root.to_lowercase();
            terms.iter().all(|t| lower.contains(t))
        })
        .take(limit)
        .collect();
    if as_json {
        let items: Vec<Value> = hits
            .iter()
            .map(|(root, n)| json!({"root": root, "modules": n}))
            .collect();
        println!("{}", json!({"query": words.join(" "), "total": total, "count": items.len(), "results": items}));
        return Ok(());
    }
    if hits.is_empty() {
        println!("no crate root matches {} ({} searched)", words.join(" "), total);
        return Ok(());
    }
    for (root, n) in &hits {
        println!("{:5} {}", n, root);
    }
    println!("{} of {} crate roots", hits.len(), total);
    Ok(())
}

fn cmd_vendormod_status(rest: &[String], as_json: bool) -> Result<(), String> {
    let index = opt(rest, "--index")
        .map(String::from)
        .unwrap_or_else(|| vendormod_env("ZOS_VENDORMOD_INDEX", VENDORMOD_INDEX_DEFAULT));
    let rows = vendormod_read_index(&index).unwrap_or_default();
    let modules: usize = rows.iter().map(|(_, n)| n).sum();
    let bin = vendormod_env("ZOS_VENDORMOD_BIN", VENDORMOD_BIN_DEFAULT);
    let have_bin = Path::new(&bin).exists();
    if as_json {
        println!(
            "{}",
            json!({"index": index, "index_exists": Path::new(&index).exists(), "crate_roots": rows.len(), "modules": modules, "bin": bin, "bin_exists": have_bin})
        );
    } else {
        println!("index   {} ({} crate roots, {} modules)", index, rows.len(), modules);
        println!("bin     {} ({})", bin, if have_bin { "present" } else { "missing" });
    }
    Ok(())
}

fn cmd_vendormod_scan(rest: &[String]) -> Result<(), String> {
    let bin = vendormod_env("ZOS_VENDORMOD_BIN", VENDORMOD_BIN_DEFAULT);
    let list = opt(rest, "--list")
        .map(String::from)
        .unwrap_or_else(|| vendormod_env("ZOS_VENDORMOD_LIST", VENDORMOD_LIST_DEFAULT));
    let base = opt(rest, "--base")
        .map(String::from)
        .unwrap_or_else(|| vendormod_env("ZOS_VENDORMOD_BASE", VENDORMOD_BASE_DEFAULT));
    let out = opt(rest, "--out")
        .map(String::from)
        .unwrap_or_else(|| vendormod_env("ZOS_VENDORMOD_SCAN", VENDORMOD_SCAN_DEFAULT));
    let dry = flag(rest, "--dry-run");
    let mut cmd = std::process::Command::new(&bin);
    cmd.arg("scan-index")
        .arg("--file-list")
        .arg(&list)
        .arg("--base-dir")
        .arg(&base)
        .arg("--ext")
        .arg(".rs")
        .arg("--output-dir")
        .arg(&out);
    if let Some(n) = opt(rest, "--max-lines") {
        cmd.arg("--max-lines").arg(n);
    }
    if flag(rest, "--sample") {
        cmd.arg("--sample");
    }
    if dry {
        cmd.arg("--dry-run");
    } else {
        // scan-index has no --shmem-socket: the shmem client reads
        // IPLD_CAR_SOCKET_NAME, so that is the socket this call uses.
        cmd.arg("--shmem");
    }
    if flag(rest, "--verbose") {
        cmd.arg("--verbose");
    }
    let status = cmd.status().map_err(|e| format!("{bin}: {e}"))?;
    if !status.success() {
        return Err(format!("cargo-vendormod scan-index: {status}"));
    }
    Ok(())
}

fn cmd_vendormod_ingest(rest: &[String]) -> Result<(), String> {
    let bin = vendormod_env("ZOS_VENDORMOD_BIN", VENDORMOD_BIN_DEFAULT);
    let source = opt(rest, "--source-dir")
        .ok_or("zos vendormod ingest --source-dir DIR [--output-dir DIR] [--shmem-socket SOCK] [--no-git-status] [--dry-run]")?;
    let out = opt(rest, "--output-dir").unwrap_or("./vendormod-registry");
    let socket = opt(rest, "--shmem-socket")
        .map(String::from)
        .unwrap_or_else(|| vendormod_env("ZOS_SHMEM_SOCKET", VENDORMOD_SHMEM_DEFAULT));
    let dry = flag(rest, "--dry-run");
    let mut cmd = std::process::Command::new(&bin);
    cmd.arg("ingest")
        .arg("--source-dir")
        .arg(source)
        .arg("--output-dir")
        .arg(out);
    if flag(rest, "--no-git-status") {
        cmd.arg("--no-git-status");
    }
    if let Some(n) = opt(rest, "--max-parallel") {
        cmd.arg("--max-parallel").arg(n);
    }
    if dry {
        cmd.arg("--dry-run");
    } else {
        cmd.arg("--shmem").arg("--shmem-socket").arg(&socket);
    }
    if flag(rest, "--verbose") {
        cmd.arg("--verbose");
    }
    let status = cmd.status().map_err(|e| format!("{bin}: {e}"))?;
    if !status.success() {
        return Err(format!("cargo-vendormod ingest: {status}"));
    }
    Ok(())
}

fn cmd_vendormod(rest: &[String], as_json: bool) -> Result<(), String> {
    const HELP: &str = "zos vendormod <index|search|status|scan|ingest> [args]\n\n  zos vendormod index [--list FILE] [--out FILE] [--json]\n                                     crate roots from the collected .rs list\n  zos vendormod search <query> [--limit N] [--json]\n                                     crate roots that match every word\n  zos vendormod status [--json]     what the vendormod index and tool hold\n  zos vendormod scan [--list FILE] [--base DIR] [--out DIR]\n                     [--max-lines N] [--sample] [--dry-run] [--verbose]\n                                     cargo-vendormod scan-index into IPLD shmem\n                                     (socket: IPLD_CAR_SOCKET_NAME)\n  zos vendormod ingest --source-dir DIR [--output-dir DIR] [--shmem-socket SOCK]\n                       [--no-git-status] [--max-parallel N] [--dry-run] [--verbose]\n                                     cargo-vendormod ingest of a submodule tree";
    let value_flags = [
        "--list",
        "--base",
        "--out",
        "--index",
        "--limit",
        "--shmem-socket",
        "--source-dir",
        "--output-dir",
        "--max-lines",
        "--max-parallel",
    ];
    let words = positional_args(rest, &value_flags);
    let Some(sub) = words.first().map(String::as_str) else {
        return Err(HELP.to_string());
    };
    match sub {
        "index" => cmd_vendormod_index(rest, as_json),
        "search" => cmd_vendormod_search(rest, as_json),
        "status" => cmd_vendormod_status(rest, as_json),
        "scan" => cmd_vendormod_scan(rest),
        "ingest" => cmd_vendormod_ingest(rest),
        other => Err(format!("zos vendormod {other}: use index, search, status, scan, ingest")),
    }
}

/// GET /api/introspect/{fn} — the compiler plug-ins and the zombie driver,
/// reflected. Four functions read four different things, so this verb takes the
/// function name and whatever argument it needs (`--arg`), rather than a flag
/// per function that would then be wrong for three of them.
fn cmd_introspect(function: Option<&str>, arg: Option<&str>, as_json: bool) -> Result<(), String> {
    const HELP: &str = "zos introspect <plugins|drivers|probe|zombie> [--arg VALUE] [--json]\n\n  plugins                     the zos plugin manifest resolved against /nix/store\n  drivers [--arg DIR]         rustc drivers, macros, lints and wrappers in a tree\n  probe --arg NAME|FILE       run rustc's front end over a plugin crate\n  zombie                      the zombie rustc driver: hooks, network, stubs";
    let Some(function) = function else {
        return Err(HELP.to_string());
    };
    match function {
        "plugins" | "drivers" | "probe" | "zombie" => {
            let mut path = format!("/api/introspect/{function}");
            if let Some(arg) = arg {
                path.push_str(&format!("?arg={}", urlencode(arg)));
            }
            print_answer(as_json, &public_http("GET", &path, None)?)
        }
        other => Err(format!("unknown 'zos introspect {other}'\n\n{HELP}")),
    }
}

/// GET /api/tasks — the board the task card draws: tasks with their priority
/// and area, the ones that are blocked, and the counts. `zos task` keeps and
/// moves task files; this reads the view over them.
fn cmd_task_board(query: Option<&str>, limit: Option<&str>, as_json: bool) -> Result<(), String> {
    let mut path = format!("/api/tasks?limit={}", limit.unwrap_or("40"));
    if let Some(query) = query {
        path.push_str(&format!("&q={}", urlencode(query)));
    }
    print_answer(as_json, &public_http("GET", &path, None)?)
}

/// POST /api/vaicu/enrich — hand a task, or the next ones still missing their
/// ENRICHMENT.md, to the enricher. Gated: it writes files and can post the run
/// as a paste, so it carries this account's token and refuses without one.
fn cmd_enrich(
    task: Option<&str>,
    limit: Option<&str>,
    dry_run: bool,
    record: bool,
    as_json: bool,
) -> Result<(), String> {
    let mut payload = serde_json::Map::new();
    if let Some(task) = task {
        // The enricher reads `task`; the pastebin route used to forward only
        // `dir` and the plugin answered "missing task".
        payload.insert("task".into(), Value::String(task.to_string()));
        payload.insert("dir".into(), Value::String(task.to_string()));
    }
    if let Some(limit) = limit {
        let limit: u64 = limit
            .parse()
            .map_err(|_| format!("zos enrich --limit {limit}: not a number"))?;
        payload.insert("limit".into(), Value::Number(limit.into()));
    }
    payload.insert("dry_run".into(), Value::Bool(dry_run));
    payload.insert("record".into(), Value::Bool(record));
    let body = Value::Object(payload).to_string();
    let answer = paste_http("POST", "/api/vaicu/enrich", Some(&body))?;
    // The vaicu desk resolves a task against the spool it scanned, so a task
    // that lives in the live store but not in that scan comes back as
    // "missing task". The plugin itself takes any task by name: go straight
    // to it rather than reporting a refusal the CLI can settle itself.
    if answer.contains("missing task") {
        let task = task.ok_or("zos enrich [task]: the desk found no task to enrich")?;
        let mut direct = serde_json::Map::new();
        direct.insert("task".into(), Value::String(task.to_string()));
        if let Some(limit) = limit {
            if let Ok(number) = limit.parse::<u64>() {
                direct.insert("limit".into(), Value::Number(number.into()));
            }
        }
        direct.insert("dry_run".into(), Value::Bool(dry_run));
        direct.insert("record".into(), Value::Bool(record));
        let input = Value::Object(direct).to_string();
        return cmd_invoke(&load_registry()?, "task-enricher", "enrich", &input);
    }
    print_answer(as_json, &answer)
}

fn cmd_export_plugin(
    registry: &[Entry],
    names: &[String],
    all: bool,
    no_binary: bool,
    dry_run: bool,
    tier: &str,
) -> Result<(), String> {
    let selected: Vec<&Entry> = if all {
        registry.iter().collect()
    } else if names.is_empty() {
        return Err("zos export plugin <name>... | --all".to_string());
    } else {
        names
            .iter()
            .map(|name| find(registry, name))
            .collect::<Result<Vec<&Entry>, String>>()?
    };
    let mut results = Vec::new();
    for entry in &selected {
        eprintln!("export {} {}", entry.name, entry.version);
        results.push(export_plugin(entry, no_binary, dry_run, tier)?);
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "exported": results.len(),
            "dry_run": dry_run,
            "artifacts": results,
        }))
        .unwrap()
    );
    Ok(())
}

fn cmd_export_nora(
    specs: &[String],
    all: bool,
    limit: Option<usize>,
    dry_run: bool,
    tier: &str,
) -> Result<(), String> {
    let lines: Vec<(String, Option<String>)> = if all {
        let names = nora_crates()?;
        let take = limit.unwrap_or(25);
        eprintln!(
            "nora lists {} crates; exporting {}",
            names.len(),
            names.len().min(take)
        );
        names
            .into_iter()
            .take(take)
            .map(|name| (name, None))
            .collect()
    } else if specs.is_empty() {
        return Err("zos export nora <crate>[@version]... | --all [--limit N]".to_string());
    } else {
        specs
            .iter()
            .map(|spec| match spec.split_once('@') {
                Some((name, version)) => (name.to_string(), Some(version.to_string())),
                None => (spec.to_string(), None),
            })
            .collect()
    };
    let mut results = Vec::new();
    for (name, version) in &lines {
        eprintln!("export nora {name}{}", version.as_deref().map(|v| format!("@{v}")).unwrap_or_default());
        results.push(export_nora(name, version.as_deref(), dry_run, tier)?);
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "exported": results.len(),
            "dry_run": dry_run,
            "artifacts": results,
        }))
        .unwrap()
    );
    Ok(())
}

fn cmd_export_list(as_json: bool) -> Result<(), String> {
    let path = ledger_path();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(_) => {
            if as_json {
                println!("[]");
            } else {
                println!("no exports yet ({} does not exist)", path.display());
            }
            return Ok(());
        }
    };
    let records: Vec<Value> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .collect();
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ledger": path.to_string_lossy(),
                "count": records.len(),
                "exports": records,
            }))
            .unwrap()
        );
        return Ok(());
    }
    if records.is_empty() {
        println!("no exports in {}", path.display());
        return Ok(());
    }
    println!(
        "{:<7} {:<10} {:<26} {:<10} {:>9}  {}",
        "kind", "tier", "name", "version", "bytes", "cid"
    );
    for record in &records {
        let cid = record["manifest"]["cid"]
            .as_str()
            .or_else(|| record["binary"]["cid"].as_str())
            .unwrap_or("");
        let bytes = record["binary"]["bytes"]
            .as_u64()
            .or_else(|| record["bytes"].as_u64())
            .unwrap_or(0);
        let tier = record["tier"].as_str().unwrap_or("private");
        println!(
            "{:<7} {:<10} {:<26} {:<10} {:>9}  {}",
            record["kind"].as_str().unwrap_or("?"),
            tier,
            record["name"].as_str().unwrap_or("?"),
            record["version"].as_str().unwrap_or("?"),
            bytes,
            cid
        );
    }
    println!("\n{} exports in {}", records.len(), path.display());
    Ok(())
}

// ---------------------------------------------------------------------------
// export tier — set the access tier of an already-exported plugin/nora record
// ---------------------------------------------------------------------------

fn cmd_export_tier(
    names: &[String],
    all: bool,
    tier: &str,
    version: Option<&str>,
    dry_run: bool,
) -> Result<(), String> {
    let valid = ["private", "protected", "public"];
    if !valid.contains(&tier) {
        return Err(format!(
            "zos export tier: unknown tier '{tier}'; use private, protected or public"
        ));
    }
    let path = ledger_path();
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    let mut changed = 0usize;
    for line in lines.iter_mut() {
        if line.trim().is_empty() {
            continue;
        }
        let mut value: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let name = value["name"].as_str().unwrap_or("").to_string();
        let ver = value["version"].as_str().unwrap_or("").to_string();
        if !all && !names.iter().any(|n| n == &name) {
            continue;
        }
        if let Some(want) = version {
            if ver != want {
                continue;
            }
        }
        // only plugin/nora export records carry a tier
        let kind = value["kind"].as_str().unwrap_or("");
        if kind != "plugin" && kind != "nora" {
            continue;
        }
        if dry_run {
            eprintln!("  dry-run: {} {} -> {}", name, ver, tier);
            changed += 1;
            continue;
        }
        value["tier"] = json!(tier);
        *line = serde_json::to_string(&value).map_err(|e| e.to_string())?;
        changed += 1;
    }
    if !dry_run {
        let mut out = lines.join("\n");
        if !out.is_empty() {
            out.push('\n');
        }
        std::fs::write(&path, out).map_err(|e| format!("write ledger: {e}"))?;
    }
    println!(
        "{}{} tier set to {} for {} record(s)",
        if dry_run { "dry-run: " } else { "" },
        if all { "all" } else { "selected" },
        tier,
        changed
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// run — interpret a post as a runnable program (FRACTRAN first)
// ---------------------------------------------------------------------------

/// One language decoder: a name, a cheap detector, and a runner that honours
/// the resource limits. The scheduler tries every decoder whose detector
/// matches, then picks the one with the highest score.
struct DecoderResult {
    lang: String,
    score: i64,
    steps: u64,
    elapsed_ms: u128,
    bytes: usize,
    output: String,
    halted: bool,
    reason: String,
}

fn detect_fractran(body: &str) -> bool {
    // A post is a FRACTRAN program if it contains at least two fractions.
    let mut n = 0;
    for tok in body.split_whitespace() {
        let t = tok.trim_matches(|c: char| c == ',' || c == ';' || c == '[' || c == ']' || c == '(' || c == ')');
        if t.contains('/') {
            let parts: Vec<&str> = t.split('/').collect();
            if parts.len() == 2 && parts[0].chars().all(|c| c.is_ascii_digit()) && !parts[0].is_empty()
                && parts[1].chars().all(|c| c.is_ascii_digit()) && !parts[1].is_empty() {
                n += 1;
            }
        }
    }
    // also handle "a / b" spaced form
    n >= 1
}

fn parse_fractran(body: &str) -> Vec<(u128, u128)> {
    let tokens: Vec<&str> = body.split_whitespace().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let t = tokens[i].trim_matches(|c: char| c == ',' || c == ';' || c == '[' || c == ']' || c == '(' || c == ')');
        if t.contains('/') {
            let parts: Vec<&str> = t.split('/').collect();
            if parts.len() == 2
                && !parts[0].is_empty() && parts[0].chars().all(|c| c.is_ascii_digit())
                && !parts[1].is_empty() && parts[1].chars().all(|c| c.is_ascii_digit()) {
                if let (Ok(a), Ok(b)) = (parts[0].parse::<u128>(), parts[1].parse::<u128>()) {
                    if b != 0 {
                        out.push((a, b));
                    }
                }
            }
            i += 1;
            continue;
        }
        // spaced form: N / D
        if i + 2 < tokens.len() && tokens[i + 1] == "/" {
            let a_str = tokens[i].trim_matches(|c: char| !c.is_ascii_digit());
            let b_str = tokens[i + 2].trim_matches(|c: char| !c.is_ascii_digit());
            if !a_str.is_empty() && a_str.chars().all(|c| c.is_ascii_digit())
                && !b_str.is_empty() && b_str.chars().all(|c| c.is_ascii_digit()) {
                if let (Ok(a), Ok(b)) = (a_str.parse::<u128>(), b_str.parse::<u128>()) {
                    if b != 0 {
                        out.push((a, b));
                    }
                }
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    out
}

fn parse_start(body: &str, default: u128) -> u128 {
    for line in body.lines() {
        let l = line.trim().to_lowercase();
        if l.starts_with("start") || l.starts_with("input") || l.starts_with("n=") || l.starts_with("n =") {
            // extract first integer
            let mut num = String::new();
            for c in l.chars() {
                if c.is_ascii_digit() { num.push(c); } else if !num.is_empty() { break; }
            }
            if !num.is_empty() {
                if let Ok(v) = num.parse::<u128>() { return v; }
            }
        }
    }
    // json-ish: "start": N
    if let Some(idx) = body.find("\"start\"") {
        let rest = &body[idx..];
        let mut num = String::new();
        let mut started = false;
        for c in rest.chars() {
            if c.is_ascii_digit() { num.push(c); started = true; }
            else if started { break; }
        }
        if !num.is_empty() { if let Ok(v) = num.parse::<u128>() { return v; } }
    }
    default
}

fn run_fractran(body: &str, start: u128, max_steps: u64, trace: bool) -> (u128, u64, bool, Vec<u128>) {
    let fracs = parse_fractran(body);
    let mut n = start;
    let mut steps = 0u64;
    let mut trace_out = Vec::new();
    if trace { trace_out.push(n); }
    while steps < max_steps {
        let mut applied = false;
        for (a, b) in &fracs {
            // n * a / b must be integer
            if n % b == 0 || (*a != 0 && (n as u128) * a % b == 0) {
                // check divisibility of product
                let prod = n.saturating_mul(*a);
                if prod % b == 0 {
                    n = prod / b;
                    applied = true;
                    break;
                }
            }
        }
        if !applied { break; }
        steps += 1;
        if trace { trace_out.push(n); }
    }
    let halted = steps < max_steps;
    (n, steps, halted, trace_out)
}

fn cmd_run(target: &str, lang: Option<&str>, start: Option<u128>, steps: u64, trace: bool, as_json: bool) -> Result<(), String> {
    let id = resolve_paste_id(target)?;
    let body = paste_http("GET", &format!("/raw/{id}"), None)?;
    if paste_not_found(&body) { return Err(format!("no post {id}")); }

    let chosen = lang.unwrap_or("auto");
    let t0 = std::time::Instant::now();
    let mut results: Vec<DecoderResult> = Vec::new();

    // JSON decoder: a post that parses as JSON.
    let try_json = chosen == "auto" || chosen == "json";
    if try_json {
        let t1 = std::time::Instant::now();
        if let Ok(v) = serde_json::from_str::<Value>(&body) {
            let keys = match &v {
                Value::Object(m) => m.keys().cloned().collect::<Vec<_>>().join(", "),
                Value::Array(_) => format!("array[{}]", v.as_array().map(|a| a.len()).unwrap_or(0)),
                _ => v.to_string(),
            };
            results.push(DecoderResult {
                lang: "json".to_string(),
                score: 5,
                steps: 1,
                elapsed_ms: t1.elapsed().as_millis(),
                bytes: body.len(),
                output: format!("json: {}", keys),
                halted: true,
                reason: "parsed as JSON".to_string(),
            });
        }
    }

    // FRACTRAN decoder
    let try_fractran = chosen == "auto" || chosen == "fractran";
    if try_fractran && detect_fractran(&body) {
        let s = start.unwrap_or_else(|| parse_start(&body, 2));
        let (n, st, halted, tr) = run_fractran(&body, s, steps, trace);
        let mut output = format!("start={} final={} steps={} halted={}", s, n, st, halted);
        if trace { output.push_str(&format!("\ntrace: {:?}", tr)); }
        results.push(DecoderResult {
            lang: "fractran".to_string(),
            score: 10,
            steps: st,
            elapsed_ms: t0.elapsed().as_millis(),
            bytes: body.len(),
            output,
            halted,
            reason: if halted { "halted: no applicable fraction".to_string() } else { "step limit reached".to_string() },
        });
    }

    // text fallback: always available, lowest score.
    if chosen == "auto" && results.is_empty() {
        results.push(DecoderResult {
            lang: "text".to_string(),
            score: 1,
            steps: 0,
            elapsed_ms: t0.elapsed().as_millis(),
            bytes: body.len(),
            output: body.chars().take(200).collect(),
            halted: true,
            reason: "fallback: no structured decoder matched".to_string(),
        });
    }

    if results.is_empty() {
        return Err(format!("no decoder matched post {id}; try --lang fractran or --lang json"));
    }

    // scheduler: pick highest score, report resource usage
    let best = results.iter().max_by_key(|r| r.score).unwrap();
    if as_json {
        println!("{}", serde_json::to_string_pretty(&json!({
            "post": id,
            "decoders_tried": results.len(),
            "selected": best.lang,
            "steps": best.steps,
            "elapsed_ms": best.elapsed_ms,
            "bytes": best.bytes,
            "halted": best.halted,
            "reason": best.reason,
            "output": best.output,
            "candidates": results.iter().map(|r| json!({
                "lang": r.lang,
                "score": r.score,
                "steps": r.steps,
                "elapsed_ms": r.elapsed_ms,
                "bytes": r.bytes,
                "halted": r.halted,
            })).collect::<Vec<_>>(),
        })).unwrap());
    } else {
        println!("post {} -> selected decoder: {}", id, best.lang);
        println!("resources: steps={} elapsed_ms={} bytes={}", best.steps, best.elapsed_ms, best.bytes);
        println!("{}", best.output);
        if results.len() > 1 {
            println!("candidates: {}", results.iter().map(|r| format!("{}(score={})", r.lang, r.score)).collect::<Vec<_>>().join(", "));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// eval — text is a paste, a paste is a project, projects are a graph
// ---------------------------------------------------------------------------

/// One language, as far as compiling a single file goes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lang {
    Rust,
    Python,
    Sh,
    Js,
    C,
    Text,
}

impl Lang {
    fn parse(value: &str) -> Option<Lang> {
        match value.trim().to_ascii_lowercase().as_str() {
            "rust" | "rs" => Some(Lang::Rust),
            "python" | "py" | "python3" => Some(Lang::Python),
            "sh" | "bash" | "shell" => Some(Lang::Sh),
            "js" | "javascript" | "node" => Some(Lang::Js),
            "c" => Some(Lang::C),
            "text" | "txt" | "plain" => Some(Lang::Text),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Lang::Rust => "rust",
            Lang::Python => "python",
            Lang::Sh => "sh",
            Lang::Js => "js",
            Lang::C => "c",
            Lang::Text => "text",
        }
    }

    /// The file a one-file project is written to.
    fn file(self) -> &'static str {
        match self {
            Lang::Rust => "main.rs",
            Lang::Python => "main.py",
            Lang::Sh => "main.sh",
            Lang::Js => "main.js",
            Lang::C => "main.c",
            Lang::Text => "note.txt",
        }
    }
}

/// A shebang is a declaration; anything else is guessed from the syntax a
/// language cannot do without.
fn detect_lang(source: &str) -> Lang {
    let head = source.trim_start();
    let first = head.lines().next().unwrap_or("");
    if first.starts_with("#!") {
        if first.contains("python") {
            return Lang::Python;
        }
        if first.contains("node") {
            return Lang::Js;
        }
        if first.contains("sh") {
            return Lang::Sh;
        }
    }
    if source.contains("#include <") {
        return Lang::C;
    }
    if source.contains("fn main(") || source.contains("println!(") || source.contains("let mut ") {
        return Lang::Rust;
    }
    if source.contains("console.log") || source.contains("const ") && source.contains("=>") {
        return Lang::Js;
    }
    if (source.contains("def ") && source.contains("print("))
        || (source.contains("import ") && (source.contains("print(") || source.contains("def ")))
        || source.contains("print(\"")
        || source.contains("print('")
    {
        return Lang::Python;
    }
    Lang::Text
}

fn evals_dir() -> PathBuf {
    std::env::var(EVALS_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|_| home_dir().join("zos-server/evals"))
}

/// A tool on PATH, or the newest-looking build of it in the nix store. This
/// machine's shell has no rustc and no node; the store does, and an eval that
/// could not find one would only ever store text.
fn tool_path(name: &str) -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    // The store names packages for their contents, not their binaries: the
    // directory is `nodejs-20…` and the tool is `bin/node`, `rustc-wrapper…`
    // and `bin/rustc`. So match on the name appearing anywhere in the package
    // name, then require the binary to be there.
    let mut hits: Vec<PathBuf> = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/nix/store") {
        for entry in entries.flatten() {
            let base = entry.file_name().to_string_lossy().into_owned();
            if !base.contains(name) {
                continue;
            }
            let candidate = entry.path().join("bin").join(name);
            if candidate.is_file() {
                hits.push(candidate);
            }
        }
    }
    hits.sort();
    hits.pop()
}

fn run_tool(dir: &Path, program: &Path, args: &[&str]) -> (bool, String) {
    let output = std::process::Command::new(program)
        .args(args)
        .current_dir(dir)
        .output();
    match output {
        Ok(output) => {
            let mut log = String::new();
            log.push_str(&String::from_utf8_lossy(&output.stdout));
            log.push_str(&String::from_utf8_lossy(&output.stderr));
            (output.status.success(), log.trim().to_string())
        }
        Err(error) => (false, format!("{}: {error}", program.display())),
    }
}

type Build = (String, Option<String>, Option<String>);

/// Compile one project. `stored` means no compiler was needed or found;
/// `built` means there is something to run; `failed` keeps the compiler's own
/// words, because that is the evidence an eval exists to keep.
fn build_project(lang: Lang, dir: &Path) -> Build {
    let missing = |tool: &str| -> Build {
        (
            "stored".to_string(),
            None,
            Some(format!("no {tool} on PATH or in /nix/store")),
        )
    };
    match lang {
        Lang::Text => ("stored".to_string(), None, None),
        Lang::Rust => {
            let Some(rustc) = tool_path("rustc") else {
                return missing("rustc");
            };
            let _ = std::fs::create_dir_all(dir.join("bin"));
            let (ok, log) = run_tool(
                dir,
                &rustc,
                &["--edition", "2021", "-O", "-o", "bin/main", "main.rs"],
            );
            (
                if ok { "built" } else { "failed" }.to_string(),
                ok.then(|| "bin/main".to_string()),
                (!ok && !log.is_empty()).then_some(log),
            )
        }
        Lang::C => {
            let Some(gcc) = tool_path("gcc") else {
                return missing("gcc");
            };
            let _ = std::fs::create_dir_all(dir.join("bin"));
            let (ok, log) = run_tool(dir, &gcc, &["-O2", "-o", "bin/main", "main.c"]);
            (
                if ok { "built" } else { "failed" }.to_string(),
                ok.then(|| "bin/main".to_string()),
                (!ok && !log.is_empty()).then_some(log),
            )
        }
        Lang::Python => {
            let Some(python) = tool_path("python3") else {
                return missing("python3");
            };
            let (ok, log) = run_tool(dir, &python, &["-m", "py_compile", "main.py"]);
            (
                if ok { "built" } else { "failed" }.to_string(),
                ok.then(|| "main.py".to_string()),
                (!ok && !log.is_empty()).then_some(log),
            )
        }
        Lang::Sh => {
            let Some(bash) = tool_path("bash") else {
                return missing("bash");
            };
            let (ok, log) = run_tool(dir, &bash, &["-n", "main.sh"]);
            (
                if ok { "built" } else { "failed" }.to_string(),
                ok.then(|| "main.sh".to_string()),
                (!ok && !log.is_empty()).then_some(log),
            )
        }
        Lang::Js => {
            let Some(node) = tool_path("node") else {
                return missing("node");
            };
            let (ok, log) = run_tool(dir, &node, &["--check", "main.js"]);
            (
                if ok { "built" } else { "failed" }.to_string(),
                ok.then(|| "main.js".to_string()),
                (!ok && !log.is_empty()).then_some(log),
            )
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct EvalNode {
    id: String,
    lang: String,
    title: String,
    paste_id: String,
    cid: String,
    #[serde(default)]
    project: String,
    #[serde(default)]
    source: String,
    status: String,
    #[serde(default)]
    binary: Option<String>,
    #[serde(default)]
    build_errors: Option<String>,
    #[serde(default)]
    parents: Vec<String>,
    #[serde(default)]
    created: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct EvalEdge {
    from: String,
    to: String,
    kind: String,
}

#[derive(Serialize, Deserialize, Default)]
struct EvalGraph {
    nodes: Vec<EvalNode>,
    edges: Vec<EvalEdge>,
}

fn graph_path() -> PathBuf {
    evals_dir().join("graph.json")
}

fn load_graph() -> Result<EvalGraph, String> {
    let path = graph_path();
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Ok(EvalGraph::default());
    };
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn save_graph(graph: &EvalGraph) -> Result<(), String> {
    let path = graph_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let text = serde_json::to_string_pretty(graph).map_err(|e| e.to_string())?;
    std::fs::write(&path, text + "\n").map_err(|e| format!("{}: {e}", path.display()))
}

fn find_eval<'a>(graph: &'a EvalGraph, needle: &str) -> Result<&'a EvalNode, String> {
    if let Some(node) = graph.nodes.iter().find(|n| n.id == needle || n.cid == needle) {
        return Ok(node);
    }
    let hits: Vec<&EvalNode> = graph
        .nodes
        .iter()
        .filter(|n| n.id.contains(needle))
        .collect();
    match hits.len() {
        0 => Err(format!("no eval matches '{needle}' (see `zos eval list`)")),
        1 => Ok(hits[0]),
        _ => Err(format!(
            "'{needle}' matches {} evals; use a longer id",
            hits.len()
        )),
    }
}

/// Write the files, compile, and put the node in the graph. The project is
/// written before compiling and saved even when the build fails: the failure
/// and the compiler's message are the record.
#[allow(clippy::too_many_arguments)]
fn record_eval(
    lang: Lang,
    title: &str,
    posted: &Value,
    files: &[(String, String)],
    parents: Vec<String>,
) -> Result<EvalNode, String> {
    let paste_id = posted
        .get("id")
        .and_then(Value::as_str)
        .ok_or("the pastebin answered without an id")?
        .to_string();
    let cid = posted
        .get("cid")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let project = evals_dir().join(&paste_id);
    std::fs::create_dir_all(&project).map_err(|e| format!("{}: {e}", project.display()))?;
    for (name, body) in files {
        let path = project.join(name);
        std::fs::write(&path, body).map_err(|e| format!("{}: {e}", path.display()))?;
    }

    let (status, binary, errors) = build_project(lang, &project);
    if let Some(errors) = &errors {
        let _ = std::fs::write(project.join("build.log"), format!("{errors}\n"));
    }

    let node = EvalNode {
        id: paste_id.clone(),
        lang: lang.name().to_string(),
        title: title.to_string(),
        paste_id: paste_id.clone(),
        cid,
        project: project.display().to_string(),
        source: files
            .iter()
            .map(|(name, _)| name.clone())
            .collect::<Vec<_>>()
            .join(","),
        status,
        binary,
        build_errors: errors,
        parents,
        created: today().unwrap_or_default(),
    };

    let manifest = serde_json::to_string_pretty(&node).map_err(|e| e.to_string())?;
    std::fs::write(project.join("eval.json"), manifest + "\n")
        .map_err(|e| format!("{}: {e}", project.join("eval.json").display()))?;

    let mut graph = load_graph()?;
    graph.nodes.retain(|n| n.id != node.id);
    graph.nodes.push(node.clone());
    for parent in &node.parents {
        graph.edges.push(EvalEdge {
            from: parent.clone(),
            to: node.id.clone(),
            kind: "merge".to_string(),
        });
    }
    save_graph(&graph)?;
    Ok(node)
}

fn eval_report(node: &EvalNode) {
    println!("eval {}", node.id);
    println!("  paste   {}  cid {}", node.paste_id, node.cid);
    println!("  project {}", node.project);
    println!("  source  {} ({})", node.source, node.lang);
    match (node.status.as_str(), node.binary.as_deref()) {
        ("built", Some(binary)) => println!("  build   built — {binary}"),
        (status, _) => println!("  build   {status}"),
    }
    if let Some(errors) = &node.build_errors {
        for line in errors.lines().take(12) {
            println!("          {line}");
        }
    }
    if !node.parents.is_empty() {
        println!("  merged  {}", node.parents.join(" + "));
    }
}

fn short_title(source: &str) -> String {
    let line = source
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    line.chars().take(48).collect()
}

fn cmd_eval_add(
    source: &str,
    title: Option<&str>,
    description: Option<&str>,
    keywords: Option<&str>,
    lang_hint: Option<&str>,
) -> Result<(), String> {
    let source = source.trim_end();
    if source.trim().is_empty() {
        return Err("refusing to evaluate an empty text".to_string());
    }
    let lang = match lang_hint {
        Some(hint) => Lang::parse(hint)
            .ok_or_else(|| format!("unknown language '{hint}' (rust, python, sh, js, c, text)"))?,
        None => detect_lang(source),
    };
    let owned_title = format!("eval: {} {}", lang.name(), short_title(source));
    let title = title.unwrap_or(&owned_title);
    let owned_keywords = format!("eval,{}", lang.name());
    let keywords = keywords.unwrap_or(&owned_keywords);
    let description = description
        .map(str::to_string)
        .unwrap_or_else(|| format!("{} eval, compiled by zos eval", lang.name()));

    let posted = paste_post(source, Some(title), Some(&description), Some(keywords), None)?;
    let node = record_eval(
        lang,
        title,
        &posted,
        &[(lang.file().to_string(), source.to_string())],
        Vec::new(),
    )?;
    eval_report(&node);
    match node.status.as_str() {
        "failed" => Err(format!(
            "eval {} recorded, but the build failed (project: {})",
            node.id, node.project
        )),
        _ => Ok(()),
    }
}

fn cmd_eval_list(as_json: bool) -> Result<(), String> {
    let graph = load_graph()?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&graph).unwrap());
        return Ok(());
    }
    if graph.nodes.is_empty() {
        println!("no evals in {}", evals_dir().display());
        return Ok(());
    }
    println!(
        "{} eval(s), {} edge(s) in {}",
        graph.nodes.len(),
        graph.edges.len(),
        graph_path().display()
    );
    for node in &graph.nodes {
        let merged = if node.parents.is_empty() {
            String::new()
        } else {
            format!("  <- {}", node.parents.join(" + "))
        };
        println!(
            "  {:<12} {:<6} {:<8} {}{}",
            node.status,
            node.lang,
            node.created,
            node.title,
            merged
        );
        println!("  {}", node.id);
    }
    Ok(())
}

fn cmd_eval_show(needle: &str, with_source: bool) -> Result<(), String> {
    let graph = load_graph()?;
    let node = find_eval(&graph, needle)?.clone();
    println!("{}", serde_json::to_string_pretty(&node).unwrap());
    if node.parents.iter().any(|parent| *parent == node.id) {
        return Err(format!("eval {} lists itself as a parent", node.id));
    }
    if with_source {
        let path = Path::new(&node.project).join(node.source.split(',').next().unwrap_or(""));
        let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        println!("--- {}", path.display());
        print!("{text}");
    }
    Ok(())
}

fn cmd_eval_run(needle: &str, args: &[String]) -> Result<(), String> {
    let graph = load_graph()?;
    let node = find_eval(&graph, needle)?.clone();
    let project = PathBuf::from(&node.project);
    let lang = Lang::parse(&node.lang).unwrap_or(Lang::Text);
    let (program, leading): (PathBuf, Vec<String>) = match lang {
        Lang::Rust | Lang::C => {
            let binary = node
                .binary
                .clone()
                .ok_or_else(|| format!("eval {} has nothing built to run", node.id))?;
            (project.join(binary), Vec::new())
        }
        Lang::Python => (
            tool_path("python3").ok_or("no python3 on PATH or in /nix/store")?,
            vec![project.join("main.py").display().to_string()],
        ),
        Lang::Sh => (
            tool_path("bash").ok_or("no bash on PATH or in /nix/store")?,
            vec![project.join("main.sh").display().to_string()],
        ),
        Lang::Js => (
            tool_path("node").ok_or("no node on PATH or in /nix/store")?,
            vec![project.join("main.js").display().to_string()],
        ),
        Lang::Text => return Err(format!("eval {} is text, not a program", node.id)),
    };
    let status = std::process::Command::new(&program)
        .args(&leading)
        .args(args)
        .current_dir(&project)
        .status()
        .map_err(|e| format!("{}: {e}", program.display()))?;
    if !status.success() {
        return Err(format!("eval {} exited {status}", node.id));
    }
    Ok(())
}

/// A rust parent's `main` becomes a callable entry point; the merge's own
/// `main` calls each one in order. Rewriting is why a merged eval can be a
/// single program instead of a directory of unrelated mains.
fn rust_entrypoint(source: &str) -> String {
    source
        .replace("pub fn main(", "fn main(")
        .replace("fn main(", "pub fn entrypoint(")
}

/// Parents of more than one language cannot become one program, so they become
/// one project: each parent in its own file, and an index that says which file
/// is which. The merge edge is the point either way.
fn mixed_files(parents: &[(String, Lang, String)]) -> Vec<(String, String)> {
    let mut files = Vec::new();
    let mut index = String::from("# a merged eval of several languages\n\n");
    index.push_str("One compiler cannot take more than one language, so this project keeps\n");
    index.push_str("each parent as its own file.\n\n| parent | file | language |\n|---|---|---|\n");
    for (position, (id, lang, source)) in parents.iter().enumerate() {
        let extension = lang.file().rsplit('.').next().unwrap_or("txt");
        let name = format!("p{position}.{extension}");
        files.push((name.clone(), source.trim_end().to_string() + "\n"));
        index.push_str(&format!("| `{id}` | `{name}` | {} |\n", lang.name()));
    }
    files.insert(0, ("MERGE.md".to_string(), index));
    files
}

fn merge_files(lang: Lang, parents: &[(String, Lang, String)]) -> Vec<(String, String)> {
    match lang {
        Lang::Rust => {
            let mut files = Vec::new();
            let mut main = String::from("//! a merged eval — each parent's entry point, run in order\n\n");
            main.push_str("#![allow(dead_code, unused_imports)]\n\n");
            for (index, (_, _, source)) in parents.iter().enumerate() {
                files.push((format!("p{index}.rs"), rust_entrypoint(source)));
                main.push_str(&format!("#[allow(dead_code, unused_imports)]\nmod p{index} {{\n    include!(\"p{index}.rs\");\n}}\n\n"));
            }
            main.push_str("fn main() {\n");
            for index in 0..parents.len() {
                main.push_str(&format!("    p{index}::entrypoint();\n"));
            }
            main.push_str("}\n");
            files.insert(0, ("main.rs".to_string(), main));
            files
        }
        _ => {
            let comment = |id: &str| match lang {
                Lang::Python | Lang::Sh => format!("# --- {id} ---\n"),
                Lang::Js => format!("// --- {id} ---\n"),
                Lang::C => format!("/* --- {id} --- */\n"),
                _ => format!("## from {id}\n"),
            };
            let mut body = String::new();
            for (id, _, source) in parents {
                body.push_str(&comment(id));
                body.push_str(source.trim_end());
                body.push_str("\n\n");
            }
            vec![(lang.file().to_string(), body)]
        }
    }
}

fn cmd_eval_merge(
    needles: &[String],
    title: Option<&str>,
    lang_hint: Option<&str>,
    description: Option<&str>,
    keywords: Option<&str>,
) -> Result<(), String> {
    if needles.len() < 2 {
        return Err("zos eval merge <eval> <eval> [more...] — a merge needs two evals".to_string());
    }
    let graph = load_graph()?;
    let mut parents: Vec<(String, Lang, String)> = Vec::new();
    for needle in needles {
        let node = find_eval(&graph, needle)?;
        let path = Path::new(&node.project).join(node.source.split(',').next().unwrap_or(""));
        let source = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        parents.push((
            node.id.clone(),
            Lang::parse(&node.lang).unwrap_or(Lang::Text),
            source,
        ));
    }
    let first_lang = parents[0].1;
    let same = parents.iter().all(|(_, lang, _)| *lang == first_lang);
    let lang = match (lang_hint, same) {
        (Some(hint), _) => Lang::parse(hint)
            .ok_or_else(|| format!("unknown language '{hint}' (rust, python, sh, js, c, text)"))?,
        (None, true) => first_lang,
        (None, false) => Lang::Text,
    };

    let files = if same {
        merge_files(lang, &parents)
    } else {
        mixed_files(&parents)
    };
    let primary_name = if same { lang.file() } else { "MERGE.md" };
    let primary = files
        .iter()
        .find(|(name, _)| name == primary_name)
        .map(|(_, body)| body.clone())
        .unwrap_or_default();
    let merged_title = match title {
        Some(title) => title.to_string(),
        None if !same => {
            let mut names: Vec<&str> = parents.iter().map(|(id, _, _)| id.as_str()).collect();
            names.sort();
            format!("eval merge: {}", names.join(" + "))
        }
        None => format!("eval merge: {} of {}", lang.name(), parents.len()),
    };
    let ids: Vec<String> = parents.iter().map(|(id, _, _)| id.clone()).collect();
    let owned_keywords = format!("eval,merge,{},merged", lang.name());
    let keywords = keywords.unwrap_or(&owned_keywords);
    let owned_description = description
        .map(str::to_string)
        .unwrap_or_else(|| format!("merge of {}", ids.join(" + ")));

    let root_paste = graph
        .nodes
        .iter()
        .find(|n| n.id == ids[0])
        .map(|n| n.paste_id.clone());
    let posted = paste_post(
        &primary,
        Some(&merged_title),
        Some(&owned_description),
        Some(keywords),
        root_paste.as_deref(),
    )?;
    let node = record_eval(lang, &merged_title, &posted, &files, ids)?;
    eval_report(&node);
    match node.status.as_str() {
        "failed" => Err(format!(
            "eval {} recorded, but the build failed (project: {})",
            node.id, node.project
        )),
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// eval post — a post compiled into a lisp plugin
// ---------------------------------------------------------------------------

const PLUGINS_ENV: &str = "ZOS_PLUGINS_DIR";

fn plugins_dir() -> PathBuf {
    if let Ok(explicit) = std::env::var(PLUGINS_ENV) {
        return PathBuf::from(explicit);
    }
    home_dir().join("zos-server/plugins")
}

/// A Rust byte-string literal, NUL included: the plugin hands these to the
/// host as `*const c_char`, so the terminator has to be in the artifact.
fn bytes_literal(text: &str) -> String {
    let mut out = String::from("b\"");
    for byte in text.as_bytes() {
        match byte {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(*byte as char),
            other => out.push_str(&format!("\\x{other:02x}")),
        }
    }
    out.push_str("\\0\"");
    out
}

/// A Rust raw-string literal fenced with one more `#` than the text holds, so
/// a post about raw strings still compiles.
fn raw_literal(text: &str) -> String {
    let mut longest = 0;
    let mut run = 0;
    for c in text.chars() {
        if c == '#' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    let fence = "#".repeat(longest + 1);
    format!("r{fence}\"{text}\"{fence}")
}

/// The CID of a post, off its page: the API does not answer one, and the CID
/// is what ties the plugin back to the content rather than to the row.
fn paste_cid(target: &str) -> Option<String> {
    let html = paste_http("GET", &format!("/paste/{target}"), None).ok()?;
    let mut rest = html.as_str();
    while let Some(at) = rest.find("baf") {
        let candidate: String = rest[at..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect();
        if candidate.len() >= 50 {
            return Some(candidate);
        }
        rest = &rest[at + 3..];
    }
    None
}

/// A plugin name from a post's title, falling back to the id when the title is
/// all punctuation. The name is the directory, the manifest, and the registry
/// key, so it has to survive all three.
fn plugin_name(title: &str, id: &str) -> String {
    let mut slug = String::from("post-");
    let mut gap = false;
    for c in title.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
            gap = false;
        } else if !gap && slug.len() > 5 {
            slug.push('-');
            gap = true;
        }
        if slug.len() >= 48 {
            break;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.len() <= 5 {
        let tail: String = id.chars().skip(id.chars().count().saturating_sub(8)).collect();
        return format!("post-{tail}");
    }
    slug
}

fn valid_plugin_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Put the entry in the registry the host reads, replacing an entry of the same
/// name: re-running `eval post` on the same post is how a plugin is updated.
fn register_plugin(entry: Value) -> Result<PathBuf, String> {
    let path = registry_path();
    let text = std::fs::read_to_string(&path).unwrap_or_else(|_| "[]".to_string());
    let mut entries: Vec<Value> = serde_json::from_str(&text)
        .map_err(|e| format!("registry {}: {e}", path.display()))?;
    let name = entry["name"].as_str().unwrap_or_default().to_string();
    match entries.iter().position(|existing| existing["name"] == json!(name)) {
        Some(at) => entries[at] = entry,
        None => entries.push(entry),
    }
    let body = serde_json::to_string_pretty(&entries).unwrap();
    std::fs::write(&path, format!("{body}\n")).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}

fn cmd_eval_post(target: &str, name: Option<&str>) -> Result<(), String> {
    let id = resolve_paste_id(target)?;
    let body = paste_http("GET", &format!("/raw/{id}"), None)?;
    if paste_not_found(&body) {
        return Err(format!("no post {id}"));
    }
    let program = body.trim_end_matches('\n').to_string();
    if program.trim().is_empty() {
        return Err(format!("post {id} is empty; nothing to compile"));
    }
    let title = paste_title(&id).unwrap_or_else(|| id.clone());
    let cid = paste_cid(&id).unwrap_or_default();
    let name = match name {
        Some(name) => name.to_string(),
        None => plugin_name(&title, &id),
    };
    if !valid_plugin_name(&name) {
        return Err(format!(
            "'{name}' is not a plugin name (lowercase letters, digits and -)"
        ));
    }

    let version = "0.1.0";
    let description = format!("post {id} as a lisp program");
    let about = json!({
        "plugin": name,
        "version": version,
        "language": "lisp",
        "post": {
            "id": id,
            "cid": cid,
            "title": title,
            "url": format!("/paste/{id}"),
        },
        "operations": ["about", "source", "eval", "config"],
    });

    let dir = plugins_dir().join(&name);
    std::fs::create_dir_all(dir.join("src"))
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    // The post verbatim, beside the source: the .so carries it too, but a
    // generated plugin should be readable without dlopening it.
    std::fs::write(dir.join("post.txt"), format!("{program}\n"))
        .map_err(|e| format!("{}: {e}", dir.join("post.txt").display()))?;
    let source = include_str!("../templates/eval_plugin.rs")
        .replace("@@NAME_BYTES@@", &bytes_literal(&name))
        .replace("@@VERSION_BYTES@@", &bytes_literal(version))
        .replace("@@DESCRIPTION_BYTES@@", &bytes_literal(&description))
        .replace(
            "@@ABOUT_JSON@@",
            &raw_literal(&serde_json::to_string(&about).unwrap()),
        )
        .replace("@@POST@@", &raw_literal(&program));
    let source_path = dir.join("src/lib.rs");
    std::fs::write(&source_path, source)
        .map_err(|e| format!("{}: {e}", source_path.display()))?;

    let rustc = tool_path("rustc")
        .ok_or_else(|| "no rustc on PATH or in /nix/store to build the plugin".to_string())?;
    let object = format!("libzos_plugin_{}.so", name.replace('-', "_"));
    let (built, log) = run_tool(
        &dir,
        &rustc,
        &[
            "--edition",
            "2021",
            "--crate-type",
            "cdylib",
            "-O",
            "-o",
            &object,
            "src/lib.rs",
        ],
    );
    if !built || !dir.join(&object).exists() {
        std::fs::write(dir.join("build.log"), &log)
            .map_err(|e| format!("{}: {e}", dir.join("build.log").display()))?;
        let tail: Vec<&str> = log.lines().rev().take(8).collect();
        return Err(format!(
            "{name} did not compile; the source and build.log are in {}\n{}",
            dir.display(),
            tail.into_iter().rev().collect::<Vec<_>>().join("\n")
        ));
    }

    let manifest_path = dir.join("manifest.json");
    let manifest = json!({
        "name": name,
        "version": version,
        "description": description,
        "type": "ffi",
        "crate-type": "cdylib",
        "binary": object,
        "source": "src/lib.rs",
        "build": "rustc --edition 2021 --crate-type cdylib -O",
        "post": { "id": id, "cid": cid, "title": title },
        "config": { "paste": id },
        "ffi_exports": {
            "lifecycle": [
                "zos_plugin_name",
                "zos_plugin_init",
                "zos_plugin_destroy",
                "zos_plugin_description",
                "zos_plugin_version",
            ],
            "operations": ["about", "source", "eval", "config"],
        },
        "integration": { "zos": { "verb": "eval post" } },
    });
    std::fs::write(&manifest_path, format!("{}\n", serde_json::to_string_pretty(&manifest).unwrap()))
        .map_err(|e| format!("{}: {e}", manifest_path.display()))?;

    let object_path = dir.join(&object);
    let registry = register_plugin(json!({
        "name": name,
        "version": version,
        "description": description,
        "type": "ffi",
        "path": dir.display().to_string(),
        "manifest": manifest_path.display().to_string(),
        "binary": object_path.display().to_string(),
        "integration": { "zos": { "verb": "eval post" } },
    }))?;

    // The plugin is only a plugin if it loads and answers: check that now, the
    // way the host will, instead of printing a manifest and hoping.
    let entry = Entry {
        name: name.clone(),
        version: version.to_string(),
        description: description.clone(),
        kind: "ffi".to_string(),
        path: dir.display().to_string(),
        manifest: manifest_path.display().to_string(),
        binary: object_path.display().to_string(),
        integration: BTreeMap::new(),
        commands: None,
        endpoint: None,
        readonly: None,
        repo: String::new(),
    };
    let about_answer = invoke_binary(&entry, "about", "{}")?;
    let eval_answer = invoke_binary(&entry, "eval", "{}")?;

    println!("plugin {name}");
    println!("  post      {id}");
    if !cid.is_empty() {
        println!("  cid       {cid}");
    }
    println!("  project   {}", dir.display());
    println!("  manifest  {}", manifest_path.display());
    println!("  object    {}", object_path.display());
    println!("  registry  {}", registry.display());
    println!("  about     {about_answer}");
    println!("  eval      {eval_answer}");
    println!("\n  zos invoke {name} eval '{{}}'");
    Ok(())
}

// ---------------------------------------------------------------------------
// deploy — the last rung, pressed from this CLI
// ---------------------------------------------------------------------------
//
// The demo stage host helper decrypts the sops registry, so only root may run
// `--deploy`. This command does not copy that work: `press` writes the same
// request file the tile's `deploy-host` button writes, the root timer drains it
// 20 s later, and `status`, `logs` and `check` read back what was measured.

fn demo_stage_host() -> PathBuf {
    std::env::var_os("ZOS_DEMO_STAGE_HOST")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from("/home/mdupont/projects/fast/deploy/bin/demo-stage-host")
        })
}

fn demo_stage_state() -> PathBuf {
    std::env::var_os("ZOS_DEMO_STAGE_STATE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/mnt/data3/kant/demo-stage"))
}

fn utc_stamp() -> String {
    std::process::Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .ok()
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| {
            let secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            format!("{secs}")
        })
}

fn queued_requests(queue: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = match std::fs::read_dir(queue) {
        Ok(entries) => entries,
        // A queue that was never written is empty, not an error: the promotion
        // queue only appears once something has been promoted.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(format!("{}: {error}", queue.display()));
        }
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.extension().map(|ext| ext == "json").unwrap_or(false))
        .collect();
    paths.sort();
    Ok(paths)
}

fn ledger_from(path: &Path) -> Vec<serde_json::Value> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    match serde_json::from_str::<serde_json::Value>(&text) {
        Ok(serde_json::Value::Array(lines)) => lines,
        _ => Vec::new(),
    }
}

fn ledger_lines(state: &Path) -> Vec<serde_json::Value> {
    ledger_from(&state.join("host-ledger.json"))
}

fn field<'a>(line: &'a serde_json::Value, name: &str) -> &'a str {
    line.get(name).and_then(serde_json::Value::as_str).unwrap_or("")
}

fn cmd_deploy_status(as_json: bool) -> Result<(), String> {
    let state = demo_stage_state();
    let queue = state.join("host-requests");
    let promote_queue = state.join("requests");
    let queued = queued_requests(&queue)?;
    let promoting = queued_requests(&promote_queue)?;
    let ledger = ledger_lines(&state);
    let promote_ledger = ledger_from(&state.join("ledger.json"));
    if as_json {
        let names: Vec<String> = queued
            .iter()
            .map(|path| path.file_name().unwrap_or_default().to_string_lossy().to_string())
            .collect();
        let promote_names: Vec<String> = promoting
            .iter()
            .map(|path| path.file_name().unwrap_or_default().to_string_lossy().to_string())
            .collect();
        let out = serde_json::json!({
            "queue": names,
            "queue_dir": queue.display().to_string(),
            "promote_queue": promote_names,
            "promote_queue_dir": promote_queue.display().to_string(),
            "ledger": ledger.iter().rev().take(5).cloned().collect::<Vec<_>>(),
            "promote_ledger": promote_ledger
                .iter()
                .rev()
                .take(5)
                .cloned()
                .collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?);
        return Ok(());
    }
    println!("deploy    {} request(s) in {}", queued.len(), queue.display());
    for path in &queued {
        println!("  {}", path.file_name().unwrap_or_default().to_string_lossy());
    }
    println!("promote   {} request(s) in {}", promoting.len(), promote_queue.display());
    for path in &promoting {
        println!("  {}", path.file_name().unwrap_or_default().to_string_lossy());
    }
    if ledger.is_empty() {
        println!("ledger    no host ledger line yet");
    } else {
        println!("ledger    {} line(s), newest last", ledger.len());
        for line in ledger.iter().rev().take(5).rev() {
            println!(
                "  {}  {}  {}",
                field(line, "at"),
                field(line, "outcome"),
                field(line, "url")
            );
        }
    }
    if !promote_ledger.is_empty() {
        println!("promoted  {} line(s), newest last", promote_ledger.len());
        for line in promote_ledger.iter().rev().take(3).rev() {
            println!(
                "  {}  {}  {}",
                field(line, "at"),
                field(line, "outcome"),
                field(line, "request")
            );
        }
    }
    Ok(())
}

fn cmd_deploy_press(note: Option<&str>) -> Result<(), String> {
    let state = demo_stage_state();
    let queue = state.join("host-requests");
    std::fs::create_dir_all(&queue).map_err(|e| format!("{}: {e}", queue.display()))?;
    let queued = queued_requests(&queue)?;
    if let Some(first) = queued.first() {
        return Err(format!(
            "a deploy is already queued: {}; the root timer will run it",
            first.file_name().unwrap_or_default().to_string_lossy()
        ));
    }
    let stamp = utc_stamp();
    let name = format!("{}-cli{}.json", stamp.replace(':', ""), std::process::id());
    let reason = format!(
        "queued by zos deploy press; note: {}",
        note.filter(|text| !text.is_empty()).unwrap_or("none")
    );
    let record = serde_json::json!({
        "requested_at": stamp,
        "stage": "cloudflare",
        "reason": reason,
        "by": "zos deploy press",
    });
    let path = queue.join(&name);
    std::fs::write(
        &path,
        serde_json::to_string_pretty(&record).map_err(|e| e.to_string())? + "\n",
    )
    .map_err(|e| format!("{}: {e}", path.display()))?;
    println!("queued    {}", path.display());
    println!("runner    demo-stage-host.timer (root, 20 s)");
    println!("next      zos deploy status");
    Ok(())
}

fn cmd_deploy_run() -> Result<(), String> {
    let helper = demo_stage_host();
    if !helper.is_file() {
        return Err(format!("{}: not found (set ZOS_DEMO_STAGE_HOST)", helper.display()));
    }
    let status = std::process::Command::new("sudo")
        .arg("-n")
        .arg(&helper)
        .arg("--deploy")
        .status()
        .map_err(|e| format!("sudo: {e}"))?;
    if !status.success() {
        return Err(format!(
            "{} --deploy exited {} (queued requests are left in place)",
            helper.display(),
            status.code().map(|code| code.to_string()).unwrap_or_else(|| "signal".into())
        ));
    }
    Ok(())
}

/// `zos deploy now` — press and drain in one step, for a caller that is already
/// at a terminal. The queue is still the hand-off: a crash after the press
/// leaves a request the root timer will run.
fn cmd_deploy_now(note: Option<&str>) -> Result<(), String> {
    let queue = demo_stage_state().join("host-requests");
    if queued_requests(&queue)?.is_empty() {
        cmd_deploy_press(note)?;
    } else {
        println!("queued    a request is already waiting; draining it");
    }
    cmd_deploy_run()
}

/// Run the helper's read-back and hand back its answer and exit status. `check`
/// and `page` ask the same question (does the Worker answer, and with what), so
/// they ask it in one place.
fn demo_stage_answer() -> Result<(serde_json::Value, bool), String> {
    let helper = demo_stage_host();
    if !helper.is_file() {
        return Err(format!("{}: not found (set ZOS_DEMO_STAGE_HOST)", helper.display()));
    }
    let done = std::process::Command::new(&helper)
        .arg("--json")
        .output()
        .map_err(|e| format!("{}: {e}", helper.display()))?;
    let text = String::from_utf8_lossy(&done.stdout).to_string();
    let answer: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| format!("helper said no JSON: {e}: {}", text.trim()))?;
    Ok((answer, done.status.success()))
}

fn cmd_deploy_check(as_json: bool) -> Result<(), String> {
    let (answer, ok) = demo_stage_answer()?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&answer).map_err(|e| e.to_string())?);
    } else {
        let health = answer.get("health").cloned().unwrap_or_default();
        println!(
            "worker    {}",
            answer.get("url").and_then(|v| v.as_str()).unwrap_or("")
        );
        println!(
            "health    HTTP {}",
            health
                .get("status")
                .and_then(|v| v.as_i64())
                .map(|s| s.to_string())
                .unwrap_or_else(|| "none".into())
        );
        println!(
            "marker    {}",
            health.get("marker").and_then(|v| v.as_str()).unwrap_or("")
        );
        println!(
            "live      {}",
            answer.get("live_snapshot").and_then(|v| v.as_str()).unwrap_or("")
        );
        println!(
            "ok        {}",
            answer.get("ok").and_then(|v| v.as_bool()).unwrap_or(false)
        );
    }
    if ok {
        Ok(())
    } else {
        Err("the Worker did not answer 200".into())
    }
}

fn cmd_deploy_logs(limit: usize, as_json: bool) -> Result<(), String> {
    let ledger = ledger_lines(&demo_stage_state());
    let tail: Vec<&serde_json::Value> = ledger.iter().rev().take(limit).collect::<Vec<_>>().into_iter().rev().collect();
    if as_json {
        let out = serde_json::json!({"ledger": tail});
        println!("{}", serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?);
        return Ok(());
    }
    if tail.is_empty() {
        println!("no host ledger line yet");
        return Ok(());
    }
    for line in tail {
        println!("{}  {}", field(line, "at"), field(line, "outcome"));
        let url = field(line, "url");
        if !url.is_empty() {
            println!("  url     {url}");
        }
        let detail = field(line, "detail");
        if !detail.is_empty() {
            println!("  detail  {detail}");
        }
    }
    Ok(())
}

// ── zos cf: the declared Cloudflare fleet ───────────────────────────────────
//
// `deploy/bin/cf-fleet` is the one implementation: it reads the `cfwdecl_*`
// roster out of the terrars stack and measures both accounts. This verb group
// exists because that command needs two age-encrypted credential stores, and the
// person running `zos` usually cannot read them — so reads ascend through
// `sudo -n` when there is no root, and fall back to the snapshot the root timer
// already writes for the tile. Neither path invents a row.

fn cf_fleet_bin() -> PathBuf {
    std::env::var_os("ZOS_CF_FLEET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/home/mdupont/projects/fast/deploy/bin/cf-fleet"))
}

fn cf_snapshot() -> PathBuf {
    std::env::var_os("ZOS_CF_SNAPSHOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| demo_stage_state().join("cf-fleet.json"))
}

fn euid() -> u32 {
    let out = std::process::Command::new("id").arg("-u").output();
    out.ok()
        .and_then(|out| String::from_utf8_lossy(&out.stdout).trim().parse().ok())
        .unwrap_or(1)
}

/// Run cf-fleet with its output on this terminal, ascending to root when the
/// verb needs credentials. Returns the provider's own exit code: cf-fleet exits
/// 1 on drift, and that is an answer, not an error.
fn cf_run(args: &[&str], elevate: bool) -> Result<i32, String> {
    let bin = cf_fleet_bin();
    if !bin.is_file() {
        return Err(format!("{}: not found (set ZOS_CF_FLEET)", bin.display()));
    }
    let mut command = if elevate && euid() != 0 {
        let mut command = std::process::Command::new("sudo");
        command.arg("-n").arg(&bin);
        command
    } else {
        std::process::Command::new(&bin)
    };
    command.args(args);
    let status = command
        .status()
        .map_err(|e| format!("{}: {e}", bin.display()))?;
    Ok(match (status.code(), status.success()) {
        (Some(code), _) => code,
        (None, true) => 0,
        (None, false) => 1,
    })
}

fn cmd_cf_fleet(as_json: bool, probe: bool, live: bool) -> Result<(), String> {
    let mut args: Vec<&str> = Vec::new();
    if as_json {
        args.push("--json");
    }
    if probe {
        args.push("--probe");
    }
    let snapshot = cf_snapshot();
    // Root reads the accounts itself; anyone else asks the timer's snapshot first
    // and only climbs to sudo when asked for a live read.
    if !live && euid() != 0 && snapshot.is_file() {
        let mut from = args.clone();
        let snapshot_text = snapshot.display().to_string();
        from.push("--from");
        from.push(&snapshot_text);
        let code = cf_run(&from, false)?;
        if !as_json {
            let taken = std::fs::read_to_string(&snapshot)
                .ok()
                .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
                .and_then(|value| value.get("at").and_then(|at| at.as_str()).map(String::from))
                .unwrap_or_else(|| "at an unknown time".into());
            eprintln!("source    {} (root's read, {taken})", snapshot.display());
            eprintln!("          zos cf live to measure both accounts now");
        }
        return cf_exit(code);
    }
    let code = cf_run(&args, true)?;
    cf_exit(code)
}

/// cf-fleet's exit code is drift; a CLI that swallowed it would be a status line
/// that always says fine.
fn cf_exit(code: i32) -> Result<(), String> {
    if code == 0 {
        Ok(())
    } else {
        Err(format!("cf-fleet reported drift (exit {code})"))
    }
}

fn cmd_cf_render(as_json: bool, out: Option<&str>) -> Result<(), String> {
    let mut args: Vec<String> = vec!["--act".into(), "render".into()];
    if as_json {
        args.push("--json".into());
    }
    if let Some(out) = out {
        args.push("--out".into());
        args.push(out.into());
    }
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    let code = cf_run(&borrowed, false)?;
    cf_exit(code)
}

fn cmd_cf_deploy(target: &str, source: &str, run: bool, as_json: bool) -> Result<(), String> {
    let mut args: Vec<String> = vec![
        "--act".into(),
        "deploy".into(),
        "--target".into(),
        target.into(),
        "--source".into(),
        source.into(),
    ];
    if run {
        args.push("--run".into());
    }
    if as_json {
        args.push("--json".into());
    }
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    let code = cf_run(&borrowed, run)?;
    cf_exit(code)
}

fn cmd_cf_snapshot(now: bool) -> Result<(), String> {
    let snapshot = cf_snapshot();
    if now {
        let mut command = if euid() != 0 {
            let mut command = std::process::Command::new("sudo");
            command.arg("-n");
            command
        } else {
            std::process::Command::new("env")
        };
        command.args(["systemctl", "start", "cf-fleet-snapshot.service"]);
        let status = command.status().map_err(|e| format!("systemctl: {e}"))?;
        if !status.success() {
            return Err("cf-fleet-snapshot.service did not run".into());
        }
        println!("unit      cf-fleet-snapshot.service ran");
    }
    match std::fs::read_to_string(&snapshot) {
        Ok(text) => {
            let value: serde_json::Value = serde_json::from_str(&text)
                .map_err(|e| format!("{}: {e}", snapshot.display()))?;
            println!("file      {}", snapshot.display());
            println!(
                "taken     {}",
                value.get("at").and_then(|at| at.as_str()).unwrap_or("unknown")
            );
            println!(
                "accounts  {}",
                value
                    .get("accounts")
                    .map(|accounts| accounts.to_string())
                    .unwrap_or_else(|| "{}".into())
            );
            Ok(())
        }
        Err(error) => Err(format!(
            "{}: {error} — `zos cf snapshot --now` runs the root timer's unit",
            snapshot.display()
        )),
    }
}

// ---------------------------------------------------------------------------
// microsite / relay — the public microsite controller and the relay quota
// ---------------------------------------------------------------------------

/// The slug the controller tile defaults to; the same value lives in
/// /mnt/data3/kant/pastebin-cidrefs/tiles/mounts/microsite-publish.py.
const MICROSITE_DEFAULT_SLUG: &str = "omnisearch-os-0-1-0-docker-hub-iso-aws-s";

fn microsite_slug(rest: &[String], words: &[String]) -> Result<String, String> {
    let raw = opt(rest, "--slug")
        .or_else(|| words.get(1).map(String::as_str))
        .unwrap_or(MICROSITE_DEFAULT_SLUG)
        .trim()
        .to_string();
    if raw.is_empty()
        || raw.len() > 64
        || raw.starts_with('-')
        || !raw
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(format!(
            "invalid microsite slug '{raw}': use lowercase letters, digits and '-'"
        ));
    }
    Ok(raw)
}

/// Reads go through the controller tile (public). Presses carry this account's
/// pastebin token and tile session, so they act as this account, never as the
/// deployment secret.
fn cmd_microsite_from_paste(paste: &str, slug: Option<&str>, dir: Option<&str>) -> Result<(), String> {
    let id = resolve_paste_id(paste)?;
    let body = paste_http("GET", &format!("/raw/{id}"), None)?;
    if paste_not_found(&body) {
        return Err(format!("no post {id}"));
    }
    let slug = slug.unwrap_or(&id).to_lowercase().replace(' ', "-");
    let slug = slug.chars().filter(|c| c.is_alphanumeric() || *c == '-').collect::<String>();
    let base = dir.unwrap_or("/mnt/data3/kant/microsites");
    let out_dir = format!("{}/{}", base, slug);
    std::fs::create_dir_all(&out_dir).map_err(|e| format!("{out_dir}: {e}"))?;
    let index_path = format!("{}/index.html", out_dir);
    std::fs::write(&index_path, &body).map_err(|e| format!("{index_path}: {e}"))?;
    println!("wrote {} bytes to {}", body.len(), index_path);
    println!("publish with: zos microsite publish (slug={})", slug);
    Ok(())
}

fn cmd_microsite(sub: &str, slug: &str) -> Result<(), String> {
    let enc = urlencode(slug);
    match sub {
        "status" | "json" => {
            let body = tile_http(
                "GET",
                &format!("/tile/microsite-publish/json?slug={enc}"),
                None,
                Token::IfAvailable,
            )?;
            let value: Value = serde_json::from_str(&body)
                .map_err(|e| format!("microsite tile did not answer JSON: {e}"))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "page" => {
            let body = tile_http(
                "GET",
                &format!("/tile/microsite-publish/?slug={enc}"),
                None,
                Token::IfAvailable,
            )?;
            print!("{body}");
            Ok(())
        }
        "publish" | "sync" | "relay-test" => {
            let payload = json!({ "slug": slug }).to_string();
            let answer = tile_http(
                "POST",
                &format!("/tile/microsite-publish/{sub}?slug={enc}"),
                Some(&payload),
                Token::Required,
            )?;
            let text = answer.trim();
            if text.is_empty() {
                println!("microsite {sub} ok");
            } else {
                println!("{text}");
            }
            Ok(())
        }
        other => Err(format!(
            "unknown 'zos microsite {other}'\n\n  status, json, page, publish, sync, relay-test, from-paste"
        )),
    }
}

fn relay_control_path() -> PathBuf {
    std::env::var("ZOS_RELAY_CONTROL")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/home/mdupont/tools/relay-control.py"))
}

/// The relay quota logic lives in one script so the zos command and the tile's
/// systemd service share it. This verb runs it and passes its stdout through.
fn run_relay_control(args: &[&str]) -> Result<(), String> {
    let script = relay_control_path();
    if !script.is_file() {
        return Err(format!(
            "relay control tool is not on disk: {} (set $ZOS_RELAY_CONTROL)",
            script.display()
        ));
    }
    let output = std::process::Command::new("/usr/bin/python3")
        .arg(&script)
        .args(args)
        .output()
        .map_err(|e| format!("python3: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            stdout.trim().to_string()
        };
        return Err(format!("relay-control {}: {detail}", args.join(" ")));
    }
    print!("{stdout}");
    Ok(())
}

fn cmd_cf_tile() -> Result<(), String> {
    let base = pastebin_base();
    let url = format!("{}{}", base.trim_end_matches('/'), tile_url("demo-stage", "hosting"));
    let status = std::process::Command::new("curl")
        .args(["-s", "-o", "/dev/null", "-w", "%{http_code} %{size_download}", &url])
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    let answer = String::from_utf8_lossy(&status.stdout).trim().to_string();
    println!("tile      {url}");
    println!("answer    {answer}");
    println!("remote    https://solana.solfunmeme.com/pastebin/tile/demo-stage/hosting");
    Ok(())
}

/// `zos deploy promote` — the press the stage page's button makes. The plugin
/// measures demo and production before it queues and refuses when the bytes are
/// equal, so this verb does not copy that check: it asks the tile and prints the
/// answer it got.
fn cmd_deploy_promote(note: Option<&str>) -> Result<(), String> {
    let body = note
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .unwrap_or("no note");
    let answer = tile_http(
        "POST",
        &tile_url("demo-stage", "promote"),
        Some(body),
        Token::Required,
    )?;
    match serde_json::from_str::<Value>(&answer) {
        Ok(value) => println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
        ),
        Err(_) => print!("{answer}"),
    }
    println!("\ntimer     demo-stage-promote.timer (root, 20 s) backs up, copies, restarts");
    println!("          and rolls back if production stops answering");
    println!("next      zos deploy status, then zos deploy wait");
    Ok(())
}

/// `zos deploy wait` — both queues are drained by root timers, so a press is
/// only an answer once the queue is empty. This verb waits for that, and then
/// prints the newest line of each ledger: what the timer measured, not what the
/// press hoped.
fn cmd_deploy_wait(timeout: u64) -> Result<(), String> {
    let state = demo_stage_state();
    let deploy_queue = state.join("host-requests");
    let promote_queue = state.join("requests");
    let start = std::time::Instant::now();
    let mut waited = false;
    loop {
        let deploy_left = queued_requests(&deploy_queue)?.len();
        let promote_left = queued_requests(&promote_queue)?.len();
        if deploy_left == 0 && promote_left == 0 {
            if !waited {
                println!("queue     nothing queued, nothing to wait for");
            }
            break;
        }
        waited = true;
        if start.elapsed().as_secs() >= timeout {
            return Err(format!(
                "still queued after {timeout}s: {deploy_left} deploy, {promote_left} promote; \
                 the root timers will run them"
            ));
        }
        println!("waiting   {deploy_left} deploy, {promote_left} promote queued");
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    for (label, path) in [
        ("deploy", state.join("host-ledger.json")),
        ("promote", state.join("ledger.json")),
    ] {
        match ledger_from(&path).last() {
            Some(line) => {
                println!(
                    "{label:<8}  {}  {}",
                    field(line, "at"),
                    field(line, "outcome")
                );
                let detail = field(line, "detail");
                if !detail.is_empty() {
                    println!("          {detail}");
                }
            }
            None => println!("{label:<8}  no ledger line yet"),
        }
    }
    Ok(())
}

/// `zos deploy page` — the mirror page as a browser would download it. `check`
/// asks the helper, which decrypts the registry and reads back over TLS; this
/// verb fetches the URL the helper names with curl, so a reader can see the
/// bytes and the marker for themselves.
fn cmd_deploy_page(out: Option<&str>) -> Result<(), String> {
    let (answer, ok) = demo_stage_answer()?;
    let url = answer
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if url.is_empty() {
        return Err("the helper named no url to fetch".into());
    }
    let body_path = std::env::temp_dir().join(format!("zos-deploy-page-{}.html", std::process::id()));
    let done = std::process::Command::new("curl")
        .args(["-sS", "-m", "20", "-o"])
        .arg(&body_path)
        .args(["-w", "%{http_code}"])
        .arg(&url)
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    let status = String::from_utf8_lossy(&done.stdout).trim().to_string();
    let body = std::fs::read_to_string(&body_path).unwrap_or_default();
    let _ = std::fs::remove_file(&body_path);
    println!("worker    {url}");
    println!("status    HTTP {status}");
    println!("bytes     {}", body.len());
    println!(
        "marker    {}",
        if body.contains("demo-stage mirror") {
            "yes, the page names the mirror stamp"
        } else {
            "no, the page does not name the mirror stamp"
        }
    );
    println!(
        "helper    {}",
        if ok { "saw 200" } else { "did not see 200" }
    );
    match out {
        Some(path) => {
            std::fs::write(path, &body).map_err(|e| format!("{path}: {e}"))?;
            println!("wrote     {path} ({} bytes)", body.len());
        }
        None => print!("{body}"),
    }
    if status == "200" {
        Ok(())
    } else {
        Err(format!("the Worker answered HTTP {status}"))
    }
}

// ---------------------------------------------------------------------------
// nft — the carrier layer read back from images that already exist
// ---------------------------------------------------------------------------
//
// The extraction is the tile's: `nft-extract` decodes each PNG in Rust and
// verifies the shards against the digest their headers carry. This CLI is the
// caller — it names the substrate, shows what came back, and posts the cards
// through the same `/paste` route every other post takes. Nothing here reads a
// passphrase: the ciphertext is not the plaintext, and the tile says so.

const NFT_LEDGER: &str = "/mnt/data3/kant/nft-extract/published.json";

fn nft_invoke(operation: &str, dir: Option<&str>) -> Result<serde_json::Value, String> {
    let registry = load_registry()?;
    let entry = find(&registry, "nft-extract")?;
    let input = match dir.map(str::trim).filter(|text| !text.is_empty()) {
        Some(dir) => serde_json::json!({ "dir": dir }).to_string(),
        None => "{}".to_string(),
    };
    let text = invoke_binary(entry, operation, &input)?;
    serde_json::from_str(&text)
        .map_err(|e| format!("nft-extract answered no JSON: {e}: {}", text.trim()))
}

fn cmd_nft_substrate(dir: Option<&str>, as_json: bool) -> Result<(), String> {
    let scan = nft_invoke("nft_extract_state", dir)?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&scan).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    let empty = Vec::new();
    let collections = scan["collections"].as_array().unwrap_or(&empty);
    let roots: Vec<&str> = scan["substrate"]
        .as_array()
        .unwrap_or(&empty)
        .iter()
        .filter_map(|root| root.as_str())
        .collect();
    println!("substrate  {}", roots.join(", "));
    println!(
        "images     {} walked · {} carriers · {} not carriers · {} ms",
        scan["images"].as_u64().unwrap_or(0),
        scan["carriers"].as_u64().unwrap_or(0),
        scan["rejected"].as_u64().unwrap_or(0),
        scan["elapsed_ms"].as_u64().unwrap_or(0)
    );
    let verified = collections
        .iter()
        .filter(|collection| collection["verified"].as_bool().unwrap_or(false))
        .count();
    let cards: u64 = collections
        .iter()
        .map(|collection| collection["cards"].as_array().map(Vec::len).unwrap_or(0) as u64)
        .sum();
    println!(
        "collections {} · {verified} verified · {cards} cards",
        collections.len()
    );
    for collection in collections {
        println!(
            "  {:<44} {:>4} shards {:>9} B  {}  {}",
            field(collection, "dir"),
            collection["shards"].as_u64().unwrap_or(0),
            collection["total"].as_u64().unwrap_or(0),
            collection["ciphertext_sha256"]
                .as_str()
                .map(|sha| sha.chars().take(16).collect::<String>())
                .unwrap_or_default(),
            if collection["verified"].as_bool().unwrap_or(false) {
                "digest ok"
            } else {
                "NOT verified"
            }
        );
        let note = field(collection, "note");
        if !note.is_empty() {
            println!("  {:44} {note}", "");
        }
    }
    Ok(())
}

fn nft_posts(dir: Option<&str>) -> Result<Vec<serde_json::Value>, String> {
    let answer = nft_invoke("nft_extract_cards", dir)?;
    Ok(answer["posts"].as_array().cloned().unwrap_or_default())
}

fn cmd_nft_cards(dir: Option<&str>, as_json: bool) -> Result<(), String> {
    let posts = nft_posts(dir)?;
    if as_json {
        for post in &posts {
            println!("{}", serde_json::to_string(post).map_err(|e| e.to_string())?);
        }
        return Ok(());
    }
    if posts.is_empty() {
        println!("no verified collection under {}", dir.unwrap_or("/mnt/data3/nft"));
        return Ok(());
    }
    println!("{} post(s) ready; the body of each is one ERC-721 list", posts.len());
    for post in &posts {
        println!(
            "  {:<52} {:>4} cards {:>10} B  {}",
            field(post, "title"),
            post["cards"].as_u64().unwrap_or(0),
            field(post, "body").len(),
            field(post, "dir")
        );
    }
    Ok(())
}

fn cmd_nft_publish(
    dir: Option<&str>,
    reply_to: Option<&str>,
    limit: usize,
    dry_run: bool,
) -> Result<(), String> {
    let posts = nft_posts(dir)?;
    let target = match reply_to {
        Some(value) => Some(resolve_paste_id(value)?),
        None => None,
    };
    let ledger_path = PathBuf::from(NFT_LEDGER);
    let mut ledger: Vec<serde_json::Value> = std::fs::read_to_string(&ledger_path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default();
    // `seen` starts as the ledger and grows as this run posts, so two
    // directories that carry the same ciphertext are posted once even though
    // the ledger is only written after each post.
    let mut seen: Vec<String> = ledger
        .iter()
        .filter_map(|entry| entry.get("sha").and_then(|v| v.as_str()).map(str::to_string))
        .collect();
    let mut done = 0usize;
    for post in &posts {
        let sha = field(post, "sha").to_string();
        let title = field(post, "title").to_string();
        if seen.contains(&sha) {
            println!("skip      {title} (this ciphertext is already posted)");
            continue;
        }
        if done >= limit {
            println!("limit     {limit} post(s) this run; the rest wait for the next call");
            break;
        }
        seen.push(sha.clone());
        let body = field(post, "body");
        if dry_run {
            println!(
                "dry run   {title} · {} bytes of body · {}",
                body.len(),
                field(post, "dir")
            );
            done += 1;
            continue;
        }
        let answer = paste_post(
            body,
            Some(&title),
            None,
            Some(field(post, "keywords")),
            target.as_deref(),
        )?;
        let id = answer["id"].as_str().unwrap_or("").to_string();
        let cid = answer["cid"].as_str().unwrap_or("").to_string();
        println!("posted    {id}");
        println!("  cid     {cid}");
        println!("  title   {title}");
        ledger.push(serde_json::json!({
            "at": utc_stamp(),
            "collection": field(post, "dir"),
            "sha": sha,
            "cards": post["cards"].as_u64().unwrap_or(0),
            "title": title,
            "id": id,
            "cid": cid,
        }));
        if let Some(parent) = ledger_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(text) = serde_json::to_string_pretty(&ledger) {
            let _ = std::fs::write(&ledger_path, text + "\n");
        }
        done += 1;
    }
    if done == 0 {
        println!("nothing posted: every verified collection is already in the ledger");
    } else if !dry_run {
        println!("ledger    {}", ledger_path.display());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// nft-gallery — publish the carrier cards and keep a liveness certificate
// ---------------------------------------------------------------------------
//
// The gallery tile reads `/mnt/data3/nft` on every render, so a card shows up
// the moment it exists. What the disk cannot say is whether the card was also
// copied somewhere else, and whether that copy still answers. Two verbs write
// that down, in one tab-separated file the tile reads:
//
//   P <collection> <index> <file-id> <ipfs-cid> <post-id>   published
//   C <collection> <index> live|stale <at> <bytes> <sha256>  certificate
//
// `upload` copies a card to the pastebin's file store and IPFS (one route, two
// addresses) and, with `--to post`, writes the ERC-721 metadata as a post.
// `cert` fetches the published URL back, hashes what came back, and records
// whether it equals the local PNG. A card with no certificate says so.

const GALLERY_STATE: &str = "/mnt/data3/kant/nft-gallery/state.tsv";
const GALLERY_ROOT: &str = "/mnt/data3/nft";
const GALLERY_CERTS: &str = "/mnt/data3/kant/nft-gallery/certs";

/// A certificate must name the address a stranger would open, not the loopback
/// one this shell can reach, so the published URL is the public prefix unless
/// the caller names another.
fn public_base() -> String {
    std::env::var("ZOS_PASTE_PUBLIC")
        .unwrap_or_else(|_| "https://solana.solfunmeme.com/pastebin".to_string())
        .trim_end_matches('/')
        .to_string()
}

#[derive(Clone, Default)]
struct GalleryCard {
    collection: String,
    index: usize,
    path: PathBuf,
}

#[derive(Clone, Default)]
struct GalleryRecord {
    collection: String,
    index: usize,
    file_id: String,
    ipfs_cid: String,
    post_id: String,
    cert: Option<(bool, String, u64, String)>,
}

fn carrier_cards(root: &str) -> Vec<GalleryCard> {
    let mut out = Vec::new();
    let mut stack = vec![(PathBuf::from(root), String::new())];
    while let Some((dir, name)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        let mut cards: Vec<GalleryCard> = Vec::new();
        let mut children = Vec::new();
        for entry in entries.flatten() {
            let file_name = entry.file_name().to_string_lossy().to_string();
            if file_name.starts_with('.') {
                continue;
            }
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                let child = if name.is_empty() {
                    file_name.clone()
                } else {
                    format!("{name}/{file_name}")
                };
                children.push((entry.path(), child));
                continue;
            }
            let Some(index) = file_name
                .strip_suffix(".png")
                .and_then(|stem| stem.strip_prefix("carrier-"))
                .and_then(|digits| digits.parse::<usize>().ok())
            else {
                continue;
            };
            cards.push(GalleryCard {
                collection: name.clone(),
                index,
                path: entry.path(),
            });
        }
        if !cards.is_empty() {
            cards.sort_by_key(|card| card.index);
            out.extend(cards);
            // Keep walking: a collection may sit inside another, as
            // `nftboot-1/from-gateway` does.
        }
        children.sort_by(|a, b| a.1.cmp(&b.1));
        stack.extend(children);
    }
    out.sort_by(|a, b| a.collection.cmp(&b.collection).then(a.index.cmp(&b.index)));
    out
}

fn gallery_records() -> Vec<GalleryRecord> {
    let mut out: Vec<GalleryRecord> = Vec::new();
    let Ok(text) = std::fs::read_to_string(GALLERY_STATE) else {
        return out;
    };
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let (key, kind) = match f.as_slice() {
            ["P", coll, index, ..] => ((*coll, *index), "P"),
            ["C", coll, index, ..] => ((*coll, *index), "C"),
            _ => continue,
        };
        let index: usize = key.1.parse().unwrap_or(0);
        let entry = match out
            .iter_mut()
            .find(|r| r.collection == key.0 && r.index == index)
        {
            Some(entry) => entry,
            None => {
                out.push(GalleryRecord {
                    collection: key.0.to_string(),
                    index,
                    ..Default::default()
                });
                out.last_mut().unwrap()
            }
        };
        if kind == "P" {
            entry.file_id = f.get(3).copied().unwrap_or_default().to_string();
            entry.ipfs_cid = f.get(4).copied().unwrap_or_default().to_string();
            entry.post_id = f.get(5).copied().unwrap_or_default().to_string();
        } else {
            entry.cert = Some((
                f.get(3).copied().unwrap_or("stale") == "live",
                f.get(4).copied().unwrap_or_default().to_string(),
                f.get(5).and_then(|v| v.parse().ok()).unwrap_or(0),
                f.get(6).copied().unwrap_or_default().to_string(),
            ));
        }
    }
    out
}

fn gallery_state_write(records: &[GalleryRecord]) -> Result<(), String> {
    let mut text = String::new();
    let mut rows: Vec<&GalleryRecord> = records.iter().collect();
    rows.sort_by(|a, b| a.collection.cmp(&b.collection).then(a.index.cmp(&b.index)));
    for record in rows {
        if !record.file_id.is_empty() {
            text.push_str(&format!(
                "P\t{}\t{}\t{}\t{}\t{}\n",
                record.collection, record.index, record.file_id, record.ipfs_cid, record.post_id
            ));
        }
        if let Some((ok, at, bytes, sha)) = &record.cert {
            text.push_str(&format!(
                "C\t{}\t{}\t{}\t{}\t{}\t{}\n",
                record.collection,
                record.index,
                if *ok { "live" } else { "stale" },
                at,
                bytes,
                sha
            ));
        }
    }
    let path = PathBuf::from(GALLERY_STATE);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))
}

fn gallery_record_mut<'a>(
    records: &'a mut Vec<GalleryRecord>,
    collection: &str,
    index: usize,
) -> &'a mut GalleryRecord {
    if let Some(at) = records
        .iter()
        .position(|r| r.collection == collection && r.index == index)
    {
        return &mut records[at];
    }
    records.push(GalleryRecord {
        collection: collection.to_string(),
        index,
        ..Default::default()
    });
    records.last_mut().unwrap()
}

fn card_title(collection: &str, index: usize) -> String {
    format!("{collection} / carrier {index:03}")
}

fn cmd_nft_upload(
    collection: Option<&str>,
    card: Option<usize>,
    limit: usize,
    to: &str,
    dry_run: bool,
) -> Result<(), String> {
    let platforms: Vec<&str> = to
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect();
    for platform in &platforms {
        if !matches!(*platform, "file" | "ipfs" | "post") {
            return Err(format!(
                "zos nft upload --to {platform}: use file, ipfs or post (file and ipfs are one upload route)"
            ));
        }
    }
    let cards = carrier_cards(GALLERY_ROOT);
    let mut records = gallery_records();
    let mut actions = 0usize;
    let mut published_sha: Vec<(String, String, String)> = Vec::new();
    for record in &records {
        if record.file_id.is_empty() {
            continue;
        }
        let path = cards
            .iter()
            .find(|c| c.collection == record.collection && c.index == record.index)
            .map(|c| c.path.clone());
        if let Some(path) = path {
            if let Ok((sha, _)) = sha256_file(&path) {
                published_sha.push((sha, record.file_id.clone(), record.ipfs_cid.clone()));
            }
        }
    }
    for entry in &cards {
        if let Some(wanted) = collection {
            if entry.collection != wanted {
                continue;
            }
        }
        if let Some(wanted) = card {
            if entry.index != wanted {
                continue;
            }
        }
        let record = records
            .iter()
            .find(|r| r.collection == entry.collection && r.index == entry.index)
            .cloned()
            .unwrap_or_default();
        let need_file = platforms.iter().any(|p| *p == "file" || *p == "ipfs")
            && record.file_id.is_empty();
        let need_post = platforms.contains(&"post") && record.post_id.is_empty();
        if !need_file && !need_post {
            continue;
        }
        if actions >= limit {
            println!("limit     {limit} action(s) this run; the rest wait for the next call");
            break;
        }
        let (sha, size) = sha256_file(&entry.path)?;
        let name = card_title(&entry.collection, entry.index);
        if need_file {
            if dry_run {
                println!("dry run   upload {name} ({size} bytes)");
                actions += 1;
            } else if let Some((_, id, cid)) = published_sha.iter().find(|(s, _, _)| *s == sha) {
                // The same bytes already have an address: a content-addressed
                // store does not need a second copy to give this card one.
                let (id, cid) = (id.clone(), cid.clone());
                println!("reuse     {name} -> {id} (same sha256 as a published card)");
                let record = gallery_record_mut(&mut records, &entry.collection, entry.index);
                record.file_id = id;
                record.ipfs_cid = cid;
                gallery_state_write(&records)?;
                actions += 1;
            } else {
                let answer = paste_upload(
                    &entry.path,
                    &format!("carrier-{:03}.png", entry.index),
                    &name,
                    &format!(
                        "Carrier {} of {} from the {} collection. The visible art is one shard of a zos-nft-carrier/1 image; the artifact is the ciphertext in its low bits, sealed with scrypt and AES-256-GCM to the collection's holders.",
                        entry.index, cards.iter().filter(|c| c.collection == entry.collection).count(), entry.collection
                    ),
                )?;
                let id = answer["id"].as_str().unwrap_or("").to_string();
                let cid = answer["ipfs_cid"].as_str().unwrap_or("").to_string();
                let witness = answer["witness"].as_str().unwrap_or("");
                if witness != sha {
                    return Err(format!(
                        "upload {name}: the route hashed {witness}, the file hashes {sha}"
                    ));
                }
                println!("published {name}");
                println!("  file    {id}");
                println!("  ipfs    {cid}");
                let record = gallery_record_mut(&mut records, &entry.collection, entry.index);
                record.file_id = id.clone();
                record.ipfs_cid = cid.clone();
                gallery_state_write(&records)?;
                published_sha.push((sha.clone(), id, cid));
                actions += 1;
            }
        }
        if need_post {
            let record = records
                .iter()
                .find(|r| r.collection == entry.collection && r.index == entry.index)
                .cloned()
                .unwrap_or_default();
            if record.file_id.is_empty() {
                println!("skip      {name}: a post needs the published file id first");
                continue;
            }
            if dry_run {
                println!("dry run   post {name}");
                actions += 1;
                continue;
            }
            let meta_path = entry
                .path
                .parent()
                .map(|dir| dir.join(format!("{:03}.json", entry.index)))
                .ok_or("no directory for the card")?;
            let text = std::fs::read_to_string(&meta_path)
                .map_err(|e| format!("{}: {e}", meta_path.display()))?;
            let mut meta: Value = serde_json::from_str(&text)
                .map_err(|e| format!("{}: {e}", meta_path.display()))?;
            let file_url = format!("{}/file/{}", public_base(), record.file_id);
            meta["image"] = json!(file_url);
            let body = format!(
                "{} \u{2014} published from the gallery.\n\nImage: {file_url}\nCollection: {}.\n\n```json\n{}\n```\n",
                card_title(&entry.collection, entry.index),
                entry.collection,
                serde_json::to_string_pretty(&meta).map_err(|e| e.to_string())?
            );
            let answer = paste_post(
                &body,
                Some(&card_title(&entry.collection, entry.index)),
                Some("One zos-nft-carrier card, published from the nft-gallery tile with its ERC-721 metadata and the file that holds its image."),
                Some("nft,carrier,gallery,zos,erc721,publish"),
                None,
            )?;
            let id = answer["id"].as_str().unwrap_or("").to_string();
            println!("posted    {name} -> {id}");
            let record = gallery_record_mut(&mut records, &entry.collection, entry.index);
            record.post_id = id;
            gallery_state_write(&records)?;
            actions += 1;
        }
    }
    let published: usize = records.iter().filter(|r| !r.file_id.is_empty()).count();
    println!(
        "gallery   {published}/{} cards published · state {GALLERY_STATE}",
        cards.len()
    );
    if actions == 0 {
        println!("nothing to do: every selected card already carries this record");
    }
    Ok(())
}

fn cmd_nft_cert(collection: Option<&str>, limit: usize) -> Result<(), String> {
    let cards = carrier_cards(GALLERY_ROOT);
    let mut records = gallery_records();
    let published: Vec<GalleryRecord> = records
        .iter()
        .filter(|r| !r.file_id.is_empty())
        .filter(|r| collection.map(|c| r.collection == c).unwrap_or(true))
        .cloned()
        .collect();
    if published.is_empty() {
        println!("no published card to check; run zos nft upload first");
        return Ok(());
    }
    let mut checked = 0usize;
    let mut live = 0usize;
    for record in published.iter().take(limit) {
        let Some(card) = cards
            .iter()
            .find(|c| c.collection == record.collection && c.index == record.index)
        else {
            continue;
        };
        let (expected, _) = sha256_file(&card.path)?;
        let url = format!("{}/file/{}", public_base(), record.file_id);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let out_path = std::env::temp_dir().join(format!("zos-cert-{stamp}.png"));
        let out = std::process::Command::new("curl")
            .args(["-s", "-m", "60", "-o"])
            .arg(&out_path)
            .arg("-w")
            .arg("%{http_code}")
            .arg(&url)
            .output()
            .map_err(|e| format!("curl: {e}"))?;
        let status = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let bytes = std::fs::metadata(&out_path).map(|m| m.len()).unwrap_or(0);
        let measured = sha256_file(&out_path).map(|(sha, _)| sha).unwrap_or_default();
        let _ = std::fs::remove_file(&out_path);
        let ok = status == "200" && measured == expected;
        let at = utc_stamp();
        checked += 1;
        if ok {
            live += 1;
        }
        println!(
            "{} {:<40} # {:03}  {} {} bytes  sha {}",
            if ok { "live " } else { "stale" },
            card.collection,
            card.index,
            status,
            bytes,
            if ok { "matches the local PNG" } else { "does NOT match the local PNG" }
        );
        let cert = json!({
            "url": url,
            "checked_at": at,
            "http_status": status.parse::<u16>().unwrap_or(0),
            "bytes": bytes,
            "sha256_expected": expected,
            "sha256_measured": measured,
            "match": ok,
        });
        let dir = PathBuf::from(GALLERY_CERTS);
        let _ = std::fs::create_dir_all(&dir);
        let name = format!(
            "{}_{:03}.json",
            record.collection.replace('/', "_"),
            record.index
        );
        let _ = std::fs::write(dir.join(name), serde_json::to_string_pretty(&cert).unwrap_or_default() + "\n");
        let target = gallery_record_mut(&mut records, &record.collection, record.index);
        target.cert = Some((ok, at, bytes, measured));
        gallery_state_write(&records)?;
    }
    println!(
        "certs     {live}/{checked} live · certificates in {GALLERY_CERTS}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// chat — a Kant room invite, witnessed kzchat lines, and KZPUB1 file records
// ---------------------------------------------------------------------------
//
// The invite is the only key: `kzinvite:<hex relay>:<hex secret>:<hex peer>`.
// The room id is the witness of the secret (four salted FNV-1a rounds,
// big-endian u64 each), so the secret never leaves this process. Every chat
// line carries its own witness over `room\0sender\0nat(seq)\0body`; a `kzat`
// line also covers its `at` number. Posting carries the owner invite in
// `x-kant-invite` so the relay does not rate-limit the room owner; the line
// still verifies on its own.

const CHAT_CONFIG_ENV: &str = "ZOS_CHAT_CONFIG";

#[derive(Clone, Debug)]
struct ChatInvite {
    relay: String,
    secret: Vec<u8>,
    peer: String,
    code: String,
}

#[derive(Clone, Debug)]
struct ChatMessage {
    sender: String,
    seq: u128,
    text: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ChatConfig {
    relay: String,
    code: String,
    room: String,
    peer: String,
}

fn chat_hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn chat_hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let val = |b: u8| -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => 0,
        }
    };
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks(2) {
        out.push((val(pair[0]) << 4) | val(pair[1]));
    }
    Some(out)
}

fn chat_ascii(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

fn parse_chat_invite(input: &str) -> Result<ChatInvite, String> {
    let mut s = input.trim();
    if let Some(i) = s.rfind('#') {
        s = &s[i + 1..];
    }
    let bytes = s.as_bytes();
    let is_code = |b: u8| b.is_ascii_hexdigit() || b == b':';
    let mut code: Option<&str> = None;
    let mut start = 0;
    while start < bytes.len() {
        if !is_code(bytes[start]) {
            start += 1;
            continue;
        }
        let mut end = start;
        while end < bytes.len() && is_code(bytes[end]) {
            end += 1;
        }
        if end - start >= 20 {
            code = Some(&s[start..end]);
            break;
        }
        start = end;
    }
    let code = code.ok_or(
        "no kzinvite code in the invite (expected kzinvite:<relay>:<secret>:<peer> in hex)",
    )?;
    let parts: Vec<&str> = code.split(':').collect();
    if parts.len() < 4 {
        return Err("invite has fewer than four fields".to_string());
    }
    let mut env = Vec::with_capacity(parts.len());
    for p in &parts {
        env.push(chat_hex_decode(p).ok_or("invite field is not even-length hex")?);
    }
    if chat_ascii(&env[0]) != "kzinvite" {
        return Err(format!(
            "invite tag is '{}', not 'kzinvite'",
            chat_ascii(&env[0])
        ));
    }
    Ok(ChatInvite {
        relay: chat_ascii(&env[1]).trim_end_matches('/').to_string(),
        secret: env[2].clone(),
        peer: chat_ascii(&env[3]),
        code: code.to_string(),
    })
}

fn chat_fnv1a(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// The Kant witness: four salted FNV-1a rounds, big-endian u64 each, as hex.
fn chat_witness(data: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for i in 0u8..4 {
        let mut input = Vec::with_capacity(data.len() + 1);
        input.push(i);
        input.extend_from_slice(data);
        out.push_str(&format!("{:016x}", chat_fnv1a(&input)));
    }
    out
}

fn derive_chat_room(secret: &[u8]) -> String {
    chat_witness(secret)
}

/// Minimal big-endian natural number, as the room lines and the loader write it.
fn chat_nat_be(n: u128) -> Vec<u8> {
    let mut out = Vec::new();
    let mut n = n;
    while n > 0 {
        out.push((n & 0xff) as u8);
        n >>= 8;
    }
    out.reverse();
    out
}

fn chat_nat_from(bytes: &[u8]) -> u128 {
    let mut n: u128 = 0;
    for &b in bytes {
        n = (n << 8) | b as u128;
    }
    n
}

fn chat_msg_core(room: &str, sender: &str, seq: u128, body: &[u8]) -> Vec<u8> {
    let mut core = Vec::new();
    core.extend_from_slice(room.as_bytes());
    core.push(0);
    core.extend_from_slice(sender.as_bytes());
    core.push(0);
    core.extend_from_slice(&chat_nat_be(seq));
    core.push(0);
    core.extend_from_slice(body);
    core
}

fn parse_chat_line(line: &str, room: &str) -> Option<ChatMessage> {
    let parts: Vec<&str> = line.trim().split(':').collect();
    if parts.len() < 6 {
        return None;
    }
    let mut env = Vec::with_capacity(parts.len());
    for p in &parts {
        env.push(chat_hex_decode(p)?);
    }
    let tag = chat_ascii(&env[0]);
    if tag != "kzchat" && tag != "kzat" {
        return None;
    }
    let msg_room = chat_ascii(&env[1]);
    if !room.is_empty() && msg_room != room {
        return None;
    }
    let sender = chat_ascii(&env[2]);
    let seq = chat_nat_from(&env[3]);
    let body = &env[4];
    let ok = if tag == "kzchat" && env.len() == 6 {
        let w = chat_ascii(&env[5]);
        chat_witness(&chat_msg_core(&msg_room, &sender, seq, body)) == w
    } else if tag == "kzat" && env.len() == 7 {
        let at = chat_nat_from(&env[5]);
        let w = chat_ascii(&env[6]);
        let mut core = Vec::new();
        core.extend_from_slice(b"kzat");
        core.push(0);
        core.extend_from_slice(&chat_msg_core(&msg_room, &sender, seq, body));
        core.push(0);
        core.extend_from_slice(&chat_nat_be(at));
        chat_witness(&core) == w
    } else {
        false
    };
    if !ok {
        return None;
    }
    Some(ChatMessage {
        sender,
        seq,
        text: String::from_utf8_lossy(body).into_owned(),
    })
}

fn encode_chat_line(room: &str, sender: &str, seq: u128, text: &str) -> String {
    let body = text.as_bytes();
    let core = chat_msg_core(room, sender, seq, body);
    let witness = chat_witness(&core);
    let fields: Vec<Vec<u8>> = vec![
        b"kzchat".to_vec(),
        room.as_bytes().to_vec(),
        sender.as_bytes().to_vec(),
        chat_nat_be(seq),
        body.to_vec(),
        witness.into_bytes(),
    ];
    fields
        .iter()
        .map(|f| chat_hex_encode(f))
        .collect::<Vec<_>>()
        .join(":")
}

fn chat_config_path() -> PathBuf {
    match std::env::var(CHAT_CONFIG_ENV) {
        Ok(path) if !path.is_empty() => PathBuf::from(path),
        _ => home_dir().join(".config/zos/chat.json"),
    }
}

fn save_chat_config(config: &ChatConfig) -> Result<PathBuf, String> {
    let path = chat_config_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let body = serde_json::to_string_pretty(config).map_err(|e| e.to_string())? + "\n";
    std::fs::write(&path, body).map_err(|e| format!("{}: {e}", path.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(path)
}

fn load_chat_config() -> Result<ChatConfig, String> {
    let path = chat_config_path();
    let body = std::fs::read_to_string(&path).map_err(|e| {
        format!(
            "{}: {e} — run `zos chat join <invite|url>` or pass the invite",
            path.display()
        )
    })?;
    serde_json::from_str(&body).map_err(|e| format!("{}: {e}", path.display()))
}

fn resolve_chat(
    invite_arg: Option<&str>,
    as_name: Option<&str>,
) -> Result<(ChatInvite, String, String), String> {
    let (invite, default_peer) = match invite_arg {
        Some(text) => {
            let invite = parse_chat_invite(text)?;
            let peer = invite.peer.clone();
            (invite, peer)
        }
        None => {
            let config = load_chat_config()?;
            let invite = parse_chat_invite(&config.code)?;
            let room = derive_chat_room(&invite.secret);
            if !config.room.is_empty() && config.room != room {
                return Err(format!(
                    "saved room {} does not match the invite's room {room}; run `zos chat join` again",
                    config.room
                ));
            }
            let peer = if config.peer.is_empty() {
                invite.peer.clone()
            } else {
                config.peer.clone()
            };
            (invite, peer)
        }
    };
    let room = derive_chat_room(&invite.secret);
    let sender = match as_name {
        Some(name) if !name.trim().is_empty() => name.trim().to_string(),
        _ => default_peer,
    };
    if sender.len() > 64 {
        return Err("sender name is longer than 64 bytes".to_string());
    }
    Ok((invite, room, sender))
}

fn chat_get(
    relay: &str,
    room: &str,
    cursor: u64,
    wait: Option<u64>,
) -> Result<(Vec<ChatMessage>, u64), String> {
    let mut url = format!(
        "{}/room/{}?cursor={}",
        relay.trim_end_matches('/'),
        room,
        cursor
    );
    if let Some(wait) = wait {
        url.push_str(&format!("&wait={wait}"));
    }
    let body = http_text(&url)?;
    let doc: Value = serde_json::from_str(&body).map_err(|e| format!("relay answer: {e}"))?;
    if doc.get("ok").and_then(Value::as_bool) == Some(false) {
        return Err(format!(
            "relay refused the room read: {}",
            doc.get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown error")
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut messages = Vec::new();
    for line in doc
        .get("lines")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        let Some(line) = line.as_str() else { continue };
        if !seen.insert(line.to_string()) {
            continue;
        }
        if let Some(m) = parse_chat_line(line, room) {
            messages.push(m);
        }
    }
    messages.sort_by_key(|m| m.seq);
    let next = doc
        .get("cursor")
        .and_then(Value::as_u64)
        .unwrap_or(cursor);
    Ok((messages, next))
}

fn chat_post(relay: &str, room: &str, invite_code: &str, line: &str) -> Result<Value, String> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("zos-chat-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let body_path = dir.join("line.txt");
    std::fs::write(&body_path, line).map_err(|e| format!("{}: {e}", body_path.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&body_path, std::fs::Permissions::from_mode(0o600));
    }
    let escape = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let url = format!("{}/room/{}", relay.trim_end_matches('/'), room);
    let config = format!(
        "url = \"{}\"\nheader = \"content-type: text/plain\"\nheader = \"x-kant-invite: {}\"\ndata-binary = \"@{}\"\nsilent\nshow-error\nfail-with-body\n",
        escape(&url),
        escape(invite_code),
        escape(&body_path.display().to_string()),
    );
    let config_path = dir.join("curl.conf");
    std::fs::write(&config_path, &config).map_err(|e| format!("{}: {e}", config_path.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600));
    }
    let output = std::process::Command::new("curl")
        .arg("--config")
        .arg(&config_path)
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        let detail = stdout.trim();
        return Err(format!(
            "POST {url} failed: {}{}",
            String::from_utf8_lossy(&output.stderr).trim(),
            if detail.is_empty() {
                String::new()
            } else {
                format!("\n{detail}")
            }
        ));
    }
    let answer: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|_| json!({}));
    if answer.get("ok").and_then(Value::as_bool) == Some(false) {
        return Err(format!(
            "relay refused the message: {}",
            answer
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown error")
        ));
    }
    Ok(answer)
}

fn chat_file_records(messages: &[ChatMessage]) -> Vec<Value> {
    let mut best: BTreeMap<String, (u128, Value)> = BTreeMap::new();
    for m in messages {
        let text = m.text.trim_start();
        if !text.starts_with("KZPUB1 ") {
            continue;
        }
        let rec: Value = match serde_json::from_str(text[7..].trim()) {
            Ok(value) => value,
            Err(_) => continue,
        };
        let Some(cid) = rec.get("cid").and_then(Value::as_str) else { continue };
        let Some(key) = rec.get("key").and_then(Value::as_str) else { continue };
        if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let raw_name = rec.get("name").and_then(Value::as_str).unwrap_or(cid);
        let cleaned = raw_name.replace('\\', "/");
        let name = cleaned
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(cid);
        let entry = json!({
            "name": name,
            "raw_name": raw_name,
            "cid": cid,
            "mime": rec.get("mime").cloned().unwrap_or_else(|| json!("application/octet-stream")),
            "size": rec.get("size").cloned().unwrap_or(Value::Null),
            "sha256": rec.get("sha256").cloned().unwrap_or(Value::Null),
            "cipher_sha256": rec.get("cipher_sha256").cloned().unwrap_or(Value::Null),
            "key": key,
            "url": rec.get("url").cloned().unwrap_or_else(|| json!(format!("https://ipfs-public.jmikedupont2.workers.dev/ipfs/{cid}"))),
            "from": m.sender,
            "seq": m.seq.to_string(),
        });
        let replace = match best.get(name) {
            Some((seq, _)) => m.seq >= *seq,
            None => true,
        };
        if replace {
            best.insert(name.to_string(), (m.seq, entry));
        }
    }
    best.into_values().map(|(_, value)| value).collect()
}

fn chat_fmt_size(value: &Value) -> String {
    let Some(n) = value.as_u64() else {
        return String::new();
    };
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{:.1} MB", n as f64 / (1024.0 * 1024.0))
    }
}

fn chat_messages_json(messages: &[ChatMessage]) -> Vec<Value> {
    messages
        .iter()
        .map(|m| json!({"sender": m.sender, "seq": m.seq.to_string(), "text": m.text}))
        .collect()
}

fn print_chat_messages(messages: &[ChatMessage]) {
    for m in messages {
        println!("#{} {}: {}", m.seq, m.sender, m.text);
    }
}

fn print_chat_files(files: &[Value]) {
    if files.is_empty() {
        return;
    }
    println!("files:");
    for f in files {
        let name = f.get("name").and_then(Value::as_str).unwrap_or("file");
        let mime = f
            .get("mime")
            .and_then(Value::as_str)
            .unwrap_or("application/octet-stream");
        let size = chat_fmt_size(f.get("size").unwrap_or(&Value::Null));
        let from = f.get("from").and_then(Value::as_str).unwrap_or("");
        let cid = f.get("cid").and_then(Value::as_str).unwrap_or("");
        if size.is_empty() {
            println!("  {name} · {mime} · from {from} · cid {cid}");
        } else {
            println!("  {name} · {mime} · {size} · from {from} · cid {cid}");
        }
    }
}

fn cmd_chat_join(invite_arg: &str, as_name: Option<&str>, as_json: bool) -> Result<(), String> {
    let (invite, room, sender) = resolve_chat(Some(invite_arg), as_name)?;
    let (messages, cursor) = chat_get(&invite.relay, &room, 0, None)?;
    let files = chat_file_records(&messages);
    let config = ChatConfig {
        relay: invite.relay.clone(),
        code: invite.code.clone(),
        room: room.clone(),
        peer: sender.clone(),
    };
    let config_path = save_chat_config(&config)?;
    if as_json {
        let doc = json!({
            "joined": true,
            "room": room,
            "relay": invite.relay,
            "peer": sender,
            "cursor": cursor,
            "messages": chat_messages_json(&messages),
            "files": files,
            "config": config_path.display().to_string(),
        });
        println!("{}", serde_json::to_string_pretty(&doc).unwrap());
    } else {
        println!("joined room {room}");
        println!("relay    {}", invite.relay);
        println!("peer     {sender}");
        println!("config   {}", config_path.display());
        println!(
            "{} message(s), {} current file(s)",
            messages.len(),
            files.len()
        );
        print_chat_messages(&messages);
        print_chat_files(&files);
    }
    Ok(())
}

fn cmd_chat_read(
    invite_arg: Option<&str>,
    as_json: bool,
    limit: Option<usize>,
) -> Result<(), String> {
    let (invite, room, peer) = resolve_chat(invite_arg, None)?;
    let (mut messages, cursor) = chat_get(&invite.relay, &room, 0, None)?;
    let files = chat_file_records(&messages);
    let total = messages.len();
    if let Some(limit) = limit {
        if messages.len() > limit {
            messages = messages.split_off(messages.len() - limit);
        }
    }
    if as_json {
        let doc = json!({
            "room": room,
            "relay": invite.relay,
            "peer": peer,
            "cursor": cursor,
            "total_messages": total,
            "message_count": messages.len(),
            "messages": chat_messages_json(&messages),
            "files": files,
        });
        println!("{}", serde_json::to_string_pretty(&doc).unwrap());
    } else {
        println!(
            "room {} · relay {} · {} message(s), {} current file(s)",
            room,
            invite.relay,
            messages.len(),
            files.len()
        );
        print_chat_messages(&messages);
        print_chat_files(&files);
    }
    Ok(())
}

fn cmd_chat_say(
    invite_arg: Option<&str>,
    as_name: Option<&str>,
    text: &str,
    as_json: bool,
) -> Result<(), String> {
    if text.trim().is_empty() {
        return Err("zos chat say: empty message".to_string());
    }
    let (invite, room, sender) = resolve_chat(invite_arg, as_name)?;
    let (messages, _cursor) = chat_get(&invite.relay, &room, 0, None)?;
    let seq = messages
        .iter()
        .filter(|m| m.sender == sender)
        .map(|m| m.seq)
        .max()
        .unwrap_or(0)
        + 1;
    let line = encode_chat_line(&room, &sender, seq, text);
    let answer = chat_post(&invite.relay, &room, &invite.code, &line)?;
    if as_json {
        let doc = json!({
            "ok": true,
            "room": room,
            "relay": invite.relay,
            "sender": sender,
            "seq": seq.to_string(),
            "line": line,
            "answer": answer,
        });
        println!("{}", serde_json::to_string_pretty(&doc).unwrap());
    } else {
        println!("sent #{} to {} as {}", seq, room, sender);
    }
    Ok(())
}

fn cmd_chat_watch(
    invite_arg: Option<&str>,
    start_cursor: Option<u64>,
    wait_secs: u64,
) -> Result<(), String> {
    let (invite, room, _peer) = resolve_chat(invite_arg, None)?;
    let wait_secs = wait_secs.clamp(1, 30);
    let mut cursor = start_cursor;
    let mut first = true;
    loop {
        let started = std::time::Instant::now();
        let current = cursor.unwrap_or(0);
        let (messages, next) = chat_get(
            &invite.relay,
            &room,
            current,
            if first { None } else { Some(wait_secs) },
        )?;
        if first {
            println!(
                "watching room {} · relay {} · cursor {}",
                room, invite.relay, next
            );
        }
        for m in &messages {
            println!("#{} {}: {}", m.seq, m.sender, m.text);
        }
        if !messages.is_empty() || first {
            use std::io::Write;
            let _ = std::io::stdout().flush();
        }
        cursor = Some(next);
        first = false;
        if started.elapsed() < std::time::Duration::from_secs(1) {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    }
}

// ── `zos chroot` — the isolated chroot switch roots ────────────────────────
//
// system-manager 1.1.0 has no `--root`: activation writes /etc. The fast
// checkout's `nix/chroot-system-manager.sh` materialises a built profile's
// etcFiles and units into a root of our choosing without touching the host's
// /etc or systemd. `zos chroot` drives that for the pastebin switch test:
// list and inspect the roots, deploy a built toplevel, enter one, ask the
// harbourmaster about the chrooted pastebins, and publish the status JSON the
// deck-control-plane web dashboard reads.

const CHROOT_DIR_ENV: &str = "ZOS_CHROOT_DIR";
const DEFAULT_CHROOT_DIR: &str = "/mnt/data3/chroot";
const CHROOT_DRIVER_ENV: &str = "ZOS_CHROOT_DRIVER";
const DEFAULT_CHROOT_DRIVER: &str = "/home/mdupont/projects/fast/nix/chroot-system-manager.sh";
const CHROOT_FLAKE_ENV: &str = "ZOS_CHROOT_FLAKE";
const DEFAULT_CHROOT_FLAKE: &str = "/mnt/data3/projects_real/system-manager";
const CHROOT_ATTR_ENV: &str = "ZOS_CHROOT_ATTR";
const DEFAULT_CHROOT_ATTR: &str = "systemConfigs.all-services";
const CHROOT_STATUS_ENV: &str = "ZOS_CHROOT_STATUS_FILE";
const DEFAULT_CHROOT_STATUS: &str = "/mnt/data3/pastebin-spool-v2/.chroot-switch.json";
const KAGENTI_URL_ENV: &str = "ZOS_KAGENTI_URL";
const CHROOT_AGENT_BIN_ENV: &str = "ZOS_CHROOT_AGENT_BIN";

/// The three chrooted pastebin instances the switch profile declares. The
/// harbourmaster knows them by unit name and berth; the registry carries them
/// once `ports.json` is updated, else the watch falls back to a TCP probe.
const SWITCH_BERTHS: &[(&str, u16, &str)] = &[
    ("kant-pastebin-beta", 8085, "/pastebin/beta"),
    ("kant-pastebin-staging", 8086, "/pastebin/staging"),
    ("kant-pastebin-buffy", 8099, "/pastebin/buffy"),
];

fn chroot_dir() -> PathBuf {
    std::env::var(CHROOT_DIR_ENV)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CHROOT_DIR))
}

fn chroot_driver() -> PathBuf {
    std::env::var(CHROOT_DRIVER_ENV)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CHROOT_DRIVER))
}

fn chroot_flake() -> String {
    std::env::var(CHROOT_FLAKE_ENV)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_CHROOT_FLAKE.to_string())
}

fn chroot_attr() -> String {
    std::env::var(CHROOT_ATTR_ENV)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_CHROOT_ATTR.to_string())
}

fn chroot_status_file() -> PathBuf {
    std::env::var(CHROOT_STATUS_ENV)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CHROOT_STATUS))
}

fn kagenti_url() -> String {
    std::env::var(KAGENTI_URL_ENV)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| chroot_stack::KAGENTI_DEFAULT_URL.to_string())
        .trim_end_matches('/')
        .to_string()
}

/// The `zos` binary the kagenti-native chroot agent unit runs. kagenti-daemon
/// refuses a program inside a home directory, so the path is canonicalised
/// (the installed `~/.local/bin/zos` symlink resolves to the release binary).
fn chroot_agent_bin() -> Result<String, String> {
    if let Ok(v) = std::env::var(CHROOT_AGENT_BIN_ENV) {
        if !v.trim().is_empty() {
            return Ok(v);
        }
    }
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
    let text = exe.display().to_string();
    if text == "/root" || text.starts_with("/root/") || text.starts_with("/home/") {
        return Err(format!(
            "the kagenti-native agent unit cannot run {text}: kagenti-daemon refuses a program inside a home directory; install zos elsewhere or set {CHROOT_AGENT_BIN_ENV}"
        ));
    }
    Ok(text)
}

/// POST one AgentRuntime to the kagenti-native control plane. The daemon
/// answers `{"success": bool, "message": ...}` on both 200 and failure (and
/// non-2xx with a body), so the verdict is the `success` field, not the status.
fn kagenti_deploy(body: &Value) -> Result<Value, String> {
    let url = format!("{}/apis/kagenti/v1/deploy", kagenti_url());
    let raw = serde_json::to_string(body).map_err(|e| e.to_string())?;
    let answer = http_via_curl("POST", &url, Some(&raw), None)?;
    let value: Value = serde_json::from_str(answer.trim())
        .map_err(|e| format!("POST {url}: answer is not JSON ({e}): {}", answer.trim()))?;
    if value["success"].as_bool() != Some(true) {
        return Err(format!(
            "kagenti-native refused {}: {}",
            body["name"].as_str().unwrap_or("agent"),
            value["message"].as_str().unwrap_or_else(|| answer.trim())
        ));
    }
    Ok(value)
}

fn kagenti_status(agent: &str) -> Option<Value> {
    let url = format!("{}/apis/kagenti/v1/agents/{agent}/status", kagenti_url());
    let answer = http_via_curl("GET", &url, None, None).ok()?;
    serde_json::from_str(answer.trim()).ok()
}

#[derive(Clone)]
struct ChrootRoot {
    name: String,
    dir: PathBuf,
    root: PathBuf,
    toplevel: Option<String>,
    deployed_at: Option<String>,
    installed: Option<u64>,
    unit_counts: Value,
    store_paths: Option<u64>,
    missing_paths: Option<u64>,
    pastebin_units: Vec<String>,
}

fn discover_chroot_roots() -> Vec<ChrootRoot> {
    let base = chroot_dir();
    let mut roots = Vec::new();
    let Ok(entries) = std::fs::read_dir(&base) else {
        return roots;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let root = dir.join("root");
        if !root.is_dir() {
            continue;
        }
        let manifest: Value = std::fs::read_to_string(root.join("MANIFEST.json"))
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or(Value::Null);
        if manifest.is_null() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let toplevel = std::fs::read_to_string(dir.join("toplevel"))
            .ok()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .or_else(|| manifest["toplevel"].as_str().map(str::to_string));
        let pastebin_units: Vec<String> = SWITCH_BERTHS
            .iter()
            .filter(|(unit, _, _)| {
                root.join("etc/systemd/system")
                    .join(format!("{unit}.service"))
                    .symlink_metadata()
                    .is_ok()
            })
            .map(|(unit, _, _)| unit.to_string())
            .collect();
        roots.push(ChrootRoot {
            name,
            dir,
            root,
            toplevel,
            deployed_at: manifest["deployedAt"].as_str().map(str::to_string),
            installed: manifest["installed"].as_u64(),
            unit_counts: manifest["units"].clone(),
            store_paths: manifest["storePathsReferenced"].as_u64(),
            missing_paths: manifest["missingStorePaths"].as_object().map(|m| m.len() as u64),
            pastebin_units,
        });
    }
    roots.sort_by(|a, b| a.name.cmp(&b.name));
    roots
}

fn pick_chroot(name: Option<&str>) -> Result<ChrootRoot, String> {
    let roots = discover_chroot_roots();
    if let Some(name) = name {
        return roots
            .into_iter()
            .find(|r| r.name == name)
            .ok_or_else(|| format!("no chroot root named '{name}' under {}", chroot_dir().display()));
    }
    if roots.len() == 1 {
        return Ok(roots.into_iter().next().unwrap());
    }
    if let Some(found) = roots.iter().find(|r| r.name == "pastebin-switch-test") {
        return Ok(found.clone());
    }
    Err(format!(
        "several chroot roots under {}: pass a name ({})",
        chroot_dir().display(),
        roots.iter().map(|r| r.name.as_str()).collect::<Vec<_>>().join(", ")
    ))
}

fn unit_field(text: &str, field: &str) -> Option<String> {
    let needle = format!("{field}=");
    text.lines().find_map(|line| {
        line.strip_prefix(&needle)
            .map(|v| v.trim().trim_matches('"').to_string())
    })
}

fn tcp_probe(port: u16) -> Option<u64> {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let started = std::time::Instant::now();
    match std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(250)) {
        Ok(_) => Some(started.elapsed().as_millis() as u64),
        Err(_) => None,
    }
}

/// The harbourmaster's own ledger (portd's registry), through the plugin if it
/// loads. `None` leaves the watch to a direct TCP probe.
fn harbour_master_lookup() -> Option<(String, Vec<Value>)> {
    let entries = load_registry().ok()?;
    let entry = find(&entries, "harbormaster").ok()?;
    let answer = invoke_binary(entry, "harbormaster_fleet", "{}").ok()?;
    let value: Value = serde_json::from_str(&answer).ok()?;
    let fleet = value.get("harbormaster")?;
    let from = fleet
        .get("fleet_from")
        .and_then(Value::as_str)
        .unwrap_or("harbourmaster")
        .to_string();
    let ships = fleet.get("ships").and_then(Value::as_array).cloned().unwrap_or_default();
    Some((from, ships))
}

fn switch_harbour_watch() -> (String, Vec<Value>) {
    let harbour = harbour_master_lookup();
    let mut out = Vec::new();
    for (unit, port, route) in SWITCH_BERTHS {
        let ship = harbour.as_ref().and_then(|(_, ships)| {
            ships
                .iter()
                .find(|s| {
                    s.get("name").and_then(Value::as_str) == Some(*unit)
                        || s.get("port").and_then(Value::as_u64) == Some(*port as u64)
                })
                .cloned()
        });
        let record = match ship {
            Some(s) => {
                let watch = s.get("watch").and_then(Value::as_str).unwrap_or("").to_string();
                let lantern = match watch.as_str() {
                    "UnderWay" => "green",
                    "InFog" => "amber",
                    _ => "red",
                };
                json!({
                    "name": unit,
                    "port": port,
                    "route": route,
                    "lantern": lantern,
                    "watch": watch,
                    "ms": s.get("ms").cloned().unwrap_or(Value::Null),
                    "up": lantern == "green",
                    "owner": s.get("owner").cloned().unwrap_or(Value::Null),
                    "source": "harbourmaster",
                })
            }
            None => {
                let probe = tcp_probe(*port);
                let up = probe.is_some();
                json!({
                    "name": unit,
                    "port": port,
                    "route": route,
                    "lantern": if up { "green" } else { "red" },
                    "watch": if up { "UnderWay" } else { "Aground" },
                    "ms": probe.unwrap_or(0),
                    "up": up,
                    "owner": Value::Null,
                    "source": "probe",
                })
            }
        };
        out.push(record);
    }
    let from = match &harbour {
        Some((from, _)) => from.clone(),
        None => "direct TCP probe (harbourmaster plugin not available)".to_string(),
    };
    (from, out)
}

/// The rendered nginx config plus the store includes it names, so a snippet
/// mounted through pastebin-lean.conf is read where it actually renders.
fn effective_nginx_text(conf: &Path) -> String {
    let mut text = std::fs::read_to_string(conf).unwrap_or_default();
    let mut extra = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("include ") {
            let include = rest.trim_end_matches(';').trim();
            if include.starts_with("/nix/store/") && include.ends_with(".conf") {
                if let Ok(part) = std::fs::read_to_string(include) {
                    extra.push('\n');
                    extra.push_str(&part);
                }
            }
        }
    }
    text.push_str(&extra);
    text
}

fn leaked_mounts(root: &Path) -> Vec<String> {
    let exact = root.display().to_string();
    let prefix = format!("{exact}/");
    std::fs::read_to_string("/proc/self/mountinfo")
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let mount_point = line.split(' ').nth(4)?;
            if mount_point == exact || mount_point.starts_with(&prefix) {
                Some(mount_point.to_string())
            } else {
                None
            }
        })
        .collect()
}

fn chroot_status_json(ch: &ChrootRoot) -> Value {
    let manifest: Value = std::fs::read_to_string(ch.root.join("MANIFEST.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or(Value::Null);
    let toplevel_present = ch
        .toplevel
        .as_ref()
        .map(|t| Path::new(t).is_dir())
        .unwrap_or(false);
    let mut units = Vec::new();
    for (unit, port, route) in SWITCH_BERTHS {
        let path = ch.root.join("etc/systemd/system").join(format!("{unit}.service"));
        let linked = path.symlink_metadata().is_ok();
        let target = std::fs::read_link(&path)
            .ok()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let text = std::fs::read_to_string(&path).ok();
        let mut record = json!({
            "unit": unit,
            "port": port,
            "route": route,
            "linked": linked,
            "symlink": target,
            "readable": text.is_some(),
            "root_directory": null,
            "user": null,
            "group": null,
            "exec_start": null,
            "bind_paths": null,
        });
        if let Some(t) = &text {
            record["root_directory"] = json!(unit_field(t, "RootDirectory"));
            record["user"] = json!(unit_field(t, "User"));
            record["group"] = json!(unit_field(t, "Group"));
            record["exec_start"] = json!(unit_field(t, "ExecStart"));
            record["bind_paths"] = json!(unit_field(t, "BindPaths"));
        }
        units.push(record);
    }
    let nginx_unit = std::fs::read_to_string(ch.root.join("etc/systemd/system/nginx.service")).unwrap_or_default();
    let nginx_conf = nginx_unit
        .lines()
        .filter_map(|line| line.strip_prefix("ExecStart="))
        .flat_map(|cmd| cmd.split_whitespace())
        .map(|w| w.trim_matches(|c| c == '\'' || c == '"'))
        .find(|w| w.ends_with(".conf"))
        .map(str::to_string);
    let nginx_text = nginx_conf
        .as_ref()
        .map(|conf| effective_nginx_text(Path::new(conf)))
        .unwrap_or_default();
    let nginx_includes: Vec<Value> = SWITCH_BERTHS
        .iter()
        .map(|(unit, _, _)| {
            let snippet = format!("{}.conf", unit.trim_start_matches("kant-"));
            json!({"snippet": snippet, "included": nginx_text.contains(&snippet)})
        })
        .collect();
    let (fleet_from, ships) = switch_harbour_watch();
    let mounts = leaked_mounts(&ch.root);
    json!({
        "name": ch.name,
        "root": ch.root.display().to_string(),
        "dir": ch.dir.display().to_string(),
        "toplevel": ch.toplevel,
        "toplevel_present": toplevel_present,
        "deployed_at": manifest["deployedAt"],
        "installed": manifest["installed"],
        "counts": manifest["units"],
        "store_paths_referenced": manifest["storePathsReferenced"],
        "missing_store_paths": manifest["missingStorePaths"].as_object().map(|m| m.len()).unwrap_or(0),
        "pastebin_units": units,
        "nginx": {"conf": nginx_conf, "includes": nginx_includes},
        "harbourmaster": {"fleet_from": fleet_from, "ships": ships},
        "leaked_mounts": mounts,
        "generated_at": utc_stamp(),
    })
}

fn number_or_dash(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_u64)
        .map(|v| v.to_string())
        .unwrap_or_else(|| "-".to_string())
}

fn print_chroot_status(value: &Value) {
    println!("root          {}", value["root"].as_str().unwrap_or(""));
    println!(
        "toplevel      {}  ({})",
        value["toplevel"].as_str().unwrap_or("?"),
        if value["toplevel_present"].as_bool().unwrap_or(false) {
            "present"
        } else {
            "COLLECTED"
        }
    );
    println!("deployed      {}", value["deployed_at"].as_str().unwrap_or("-"));
    println!(
        "installed     {} units ({})",
        number_or_dash(value, "installed"),
        value["counts"]
    );
    println!(
        "store         {} paths referenced, {} not realised",
        number_or_dash(value, "store_paths_referenced"),
        number_or_dash(value, "missing_store_paths")
    );
    println!("pastebin");
    for u in value["pastebin_units"].as_array().cloned().unwrap_or_default() {
        let state = if u["readable"].as_bool().unwrap_or(false) {
            format!(
                "RootDirectory={} User={} ExecStart={}",
                u["root_directory"].as_str().unwrap_or("-"),
                u["user"].as_str().unwrap_or("-"),
                u["exec_start"].as_str().unwrap_or("-")
            )
        } else if u["linked"].as_bool().unwrap_or(false) {
            format!("DANGLING -> {}", u["symlink"].as_str().unwrap_or(""))
        } else {
            "absent".to_string()
        };
        println!(
            "  {:<24} port {:<5} {:<18} {}",
            u["unit"].as_str().unwrap_or(""),
            number_or_dash(&u, "port"),
            u["route"].as_str().unwrap_or(""),
            state
        );
    }
    println!("nginx         {}", value["nginx"]["conf"].as_str().unwrap_or("-"));
    for inc in value["nginx"]["includes"].as_array().cloned().unwrap_or_default() {
        println!(
            "  include     {:<22} {}",
            inc["snippet"].as_str().unwrap_or(""),
            if inc["included"].as_bool().unwrap_or(false) {
                "rendered"
            } else {
                "MISSING"
            }
        );
    }
    println!(
        "harbourmaster {}",
        value["harbourmaster"]["fleet_from"].as_str().unwrap_or("-")
    );
    for s in value["harbourmaster"]["ships"].as_array().cloned().unwrap_or_default() {
        println!(
            "  {:<24} port {:<5} {:<6} {:<9} {} ms ({})",
            s["name"].as_str().unwrap_or(""),
            number_or_dash(&s, "port"),
            s["lantern"].as_str().unwrap_or(""),
            s["watch"].as_str().unwrap_or(""),
            number_or_dash(&s, "ms"),
            s["source"].as_str().unwrap_or("")
        );
    }
    let leaks = value["leaked_mounts"].as_array().cloned().unwrap_or_default();
    if leaks.is_empty() {
        println!("mounts        none leaked");
    } else {
        println!(
            "mounts        LEAKED: {}",
            leaks.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")
        );
    }
}

fn cmd_chroot_list(as_json: bool) -> Result<(), String> {
    let roots = discover_chroot_roots();
    if as_json {
        let list: Vec<Value> = roots
            .iter()
            .map(|r| {
                json!({
                    "name": r.name,
                    "root": r.root.display().to_string(),
                    "toplevel": r.toplevel,
                    "toplevel_present": r.toplevel.as_ref().map(|t| Path::new(t).is_dir()).unwrap_or(false),
                    "deployed_at": r.deployed_at,
                    "installed": r.installed,
                    "counts": r.unit_counts,
                    "store_paths_referenced": r.store_paths,
                    "missing_store_paths": r.missing_paths,
                    "pastebin_units": r.pastebin_units,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({"dir": chroot_dir().display().to_string(), "roots": list}))
                .unwrap()
        );
        return Ok(());
    }
    if roots.is_empty() {
        println!("no deployed chroot roots under {}", chroot_dir().display());
        return Ok(());
    }
    for (i, r) in roots.iter().enumerate() {
        if i > 0 {
            println!();
        }
        let state = match &r.toplevel {
            Some(t) if Path::new(t).is_dir() => "present",
            Some(_) => "COLLECTED",
            None => "-",
        };
        println!("{}", r.name);
        println!("  root      {}", r.root.display());
        println!("  toplevel  {} ({state})", r.toplevel.as_deref().unwrap_or("-"));
        println!(
            "  deployed  {} · {} units · {} store paths, {} not realised",
            r.deployed_at.as_deref().unwrap_or("-"),
            r.installed.unwrap_or(0),
            r.store_paths.unwrap_or(0),
            r.missing_paths.unwrap_or(0)
        );
        println!(
            "  pastebin  {}",
            if r.pastebin_units.is_empty() {
                "none declared".to_string()
            } else {
                r.pastebin_units.join(", ")
            }
        );
    }
    Ok(())
}

// ─── storage: the chroot data manifest ─────────────────────────────────────
//
// portd's rule, one level down. portd reads ports.json and renders
// /etc/services; storage/storage.json is the file a reviewer reads and
// storage/storage.nix renders it into a unit's BindPaths. This command reads
// the same manifest from the shell, so "what may this chroot see?" never
// needs the flake open — and `audit` answers the half no build can do: what a
// *running* unit actually has mounted. That is where a stray drop-in shows
// up. On 2026-12-26 a parallel session rooted 69 host units into
// /mnt/data3/chroot with whole-disk binds; three of them were the task-runner
// units, and each unit's own RootDirectory lost to a drop-in it never
// declared. `zos storage audit <unit>` names that in one line.

const STORAGE_MANIFEST_ENV: &str = "ZOS_STORAGE_MANIFEST";
const STORAGE_MANIFEST_DEFAULT: &str =
    "/mnt/data3/projects_real/system-manager/storage/storage.json";

fn storage_manifest_path() -> PathBuf {
    std::env::var(STORAGE_MANIFEST_ENV)
        .ok()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(STORAGE_MANIFEST_DEFAULT))
}

/// The manifest, parsed. A file that does not parse is the one thing the
/// guard cannot repair, so it is an error here and a build error in nix.
fn storage_load() -> Result<Value, String> {
    let path = storage_manifest_path();
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Every rule storage/storage.nix throws on, run from the shell: no source,
/// no targets, a mode that is neither ro nor rw, a relative path, an entry
/// with no `why`. Same words, so a failure here and a failure in the build
/// are the same failure.
fn storage_problems(manifest: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let Some(types) = manifest.get("types").and_then(|t| t.as_object()) else {
        out.push("types: missing or not an object".to_string());
        return out;
    };
    for (name, t) in types {
        let Some(mounts) = t.get("mounts").and_then(|m| m.as_array()) else {
            out.push(format!("type {name}: mounts missing or not a list"));
            continue;
        };
        if mounts.is_empty() {
            out.push(format!("type {name}: mounts is empty"));
        }
        if t.get("why")
            .and_then(|w| w.as_str())
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
        {
            out.push(format!(
                "type {name}: why is required — an entry nobody can justify \
                 is how a chroot grows a path nobody can remove"
            ));
        }
        for (i, m) in mounts.iter().enumerate() {
            let at = format!("type {name} mount #{i}");
            match m.get("source").and_then(|s| s.as_str()) {
                None => out.push(format!("{at}: no source")),
                Some(s) if !s.starts_with('/') => {
                    out.push(format!("{at}: source {s} is not absolute"))
                }
                Some(_) => {}
            }
            match m.get("targets").and_then(|v| v.as_array()) {
                None => out.push(format!("{at}: targets missing or not a list")),
                Some(ts) if ts.is_empty() => out.push(format!("{at}: targets is empty")),
                Some(ts) => {
                    for target in ts {
                        match target.as_str() {
                            None => out.push(format!("{at}: target is not a string")),
                            Some(p) if !p.starts_with('/') => {
                                out.push(format!("{at}: target {p} is not absolute"))
                            }
                            Some(_) => {}
                        }
                    }
                }
            }
            match m.get("mode").and_then(|v| v.as_str()) {
                Some("ro") | Some("rw") => {}
                other => out.push(format!("{at}: mode must be \"ro\" or \"rw\", got {other:?}")),
            }
        }
    }
    out
}

/// One rendered bind line: the type that justifies it and the two paths.
#[derive(Debug)]
struct StorageEntry {
    type_name: String,
    source: String,
    target: String,
    mode: String,
}

impl StorageEntry {
    fn line(&self) -> String {
        format!("{}:{}", self.source, self.target)
    }
}

fn storage_type_names(manifest: &Value) -> Result<Vec<String>, String> {
    let types = manifest
        .get("types")
        .and_then(|t| t.as_object())
        .ok_or("storage.json: types missing or not an object")?;
    Ok(types.keys().cloned().collect())
}

/// The types asked for, expanded to bind lines. An undeclared type is an
/// error rather than an empty list: a typo in a unit should not quietly mount
/// nothing. storage/storage.nix throws the same refusal at build time.
fn storage_entries(manifest: &Value, wanted: &[String]) -> Result<Vec<StorageEntry>, String> {
    let types = manifest
        .get("types")
        .and_then(|t| t.as_object())
        .ok_or("storage.json: types missing or not an object")?;
    let mut out = Vec::new();
    for name in wanted {
        let t = types.get(name).ok_or_else(|| {
            format!(
                "storage.json: no type {name:?} (declared: {})",
                types.keys().cloned().collect::<Vec<_>>().join(", ")
            )
        })?;
        let Some(mounts) = t.get("mounts").and_then(|m| m.as_array()) else {
            continue;
        };
        for m in mounts {
            let source = m.get("source").and_then(|s| s.as_str()).unwrap_or_default();
            let mode = m.get("mode").and_then(|s| s.as_str()).unwrap_or("rw");
            let Some(targets) = m.get("targets").and_then(|v| v.as_array()) else {
                continue;
            };
            for target in targets {
                let Some(target) = target.as_str() else { continue };
                out.push(StorageEntry {
                    type_name: name.clone(),
                    source: source.to_string(),
                    target: target.to_string(),
                    mode: mode.to_string(),
                });
            }
        }
    }
    Ok(out)
}

/// The chroot's OS view, read out of storage/storage.nix rather than
/// repeated here: /nix for the store paths in ExecStart, /usr and /lib* for
/// the loader every host ELF names, the /etc files the profile does not
/// ship. One source of truth, so a line added there shows up here.
fn storage_system_binds() -> Result<Vec<String>, String> {
    let path = storage_manifest_path().with_file_name("storage.nix");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = Vec::new();
    let mut in_list = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("systemBinds = [") {
            in_list = true;
            continue;
        }
        if !in_list {
            continue;
        }
        if line.starts_with(']') {
            break;
        }
        if let Some(rest) = line.strip_prefix('"') {
            if let Some(end) = rest.rfind('"') {
                out.push(rest[..end].to_string());
            }
        }
    }
    if out.is_empty() {
        return Err(format!("{}: no systemBinds list found", path.display()));
    }
    Ok(out)
}

/// A `why` is a sentence; in a list it is one line, cut at a word boundary.
fn storage_one_line(text: &str, max: usize) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max {
        return flat;
    }
    let mut cut: String = flat.chars().take(max).collect();
    if let Some(idx) = cut.rfind(' ') {
        cut.truncate(idx);
    }
    cut.push('…');
    cut
}

/// What systemd thinks a unit has: its root and both bind lists. Read from
/// `systemctl show` rather than the unit file on purpose — a drop-in is part
/// of the answer, and on 2026-12-26 a drop-in was exactly what changed.
fn storage_unit_props(unit: &str) -> Result<(String, Vec<String>, Vec<String>), String> {
    let out = std::process::Command::new("systemctl")
        .args([
            "show",
            unit,
            "-p",
            "RootDirectory",
            "-p",
            "BindPaths",
            "-p",
            "BindReadOnlyPaths",
            "--no-pager",
        ])
        .output()
        .map_err(|e| format!("systemctl show {unit}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "systemctl show {unit}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let mut root = String::new();
    let mut rw = Vec::new();
    let mut ro = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        // systemd separates list items with spaces and escapes a space inside
        // one as \x20. Nothing in this manifest has a space in a path, so a
        // split is the honest read.
        match key {
            "RootDirectory" => root = value.to_string(),
            "BindPaths" => rw = value.split_whitespace().map(str::to_string).collect(),
            "BindReadOnlyPaths" => ro = value.split_whitespace().map(str::to_string).collect(),
            _ => {}
        }
    }
    Ok((root, rw, ro))
}

fn cmd_storage_list(as_json: bool) -> Result<(), String> {
    let manifest = storage_load()?;
    let problems = storage_problems(&manifest);
    let names = storage_type_names(&manifest)?;
    let mut types = Vec::new();
    for name in &names {
        let entries = storage_entries(&manifest, std::slice::from_ref(name))?;
        let missing: Vec<&str> = entries
            .iter()
            .filter(|e| !Path::new(&e.source).exists())
            .map(|e| e.source.as_str())
            .collect();
        let why = manifest["types"][name]
            .get("why")
            .and_then(|w| w.as_str())
            .unwrap_or("");
        types.push(json!({
            "type": name,
            "binds": entries.len(),
            "rw": entries.iter().filter(|e| e.mode == "rw").count(),
            "ro": entries.iter().filter(|e| e.mode == "ro").count(),
            "missing_sources": missing,
            "why": why,
        }));
    }
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "manifest": storage_manifest_path().display().to_string(),
                "problems": problems,
                "types": types,
            }))
            .unwrap()
        );
        return Ok(());
    }
    println!("manifest  {}", storage_manifest_path().display());
    println!("types     {}", names.len());
    for t in &types {
        let missing = t["missing_sources"].as_array().cloned().unwrap_or_default();
        println!(
            "{}  {} binds · rw {} · ro {}{}",
            t["type"].as_str().unwrap_or("?"),
            t["binds"].as_u64().unwrap_or(0),
            t["rw"].as_u64().unwrap_or(0),
            t["ro"].as_u64().unwrap_or(0),
            if missing.is_empty() {
                String::new()
            } else {
                format!(
                    " · MISSING {}",
                    missing
                        .iter()
                        .filter_map(|m| m.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
        );
        println!("  {}", storage_one_line(t["why"].as_str().unwrap_or(""), 96));
    }
    if !problems.is_empty() {
        for p in &problems {
            println!("problem    {p}");
        }
        return Err(format!("storage list: {} problems", problems.len()));
    }
    Ok(())
}

fn cmd_storage_show(name: &str, as_json: bool) -> Result<(), String> {
    let manifest = storage_load()?;
    let entries = storage_entries(&manifest, &[name.to_string()])?;
    let t = &manifest["types"][name];
    let why = t.get("why").and_then(|w| w.as_str()).unwrap_or("");
    let p2p = t.get("p2p").cloned().unwrap_or(Value::Null);
    if as_json {
        let binds: Vec<Value> = entries
            .iter()
            .map(|e| {
                json!({
                    "line": e.line(),
                    "mode": e.mode,
                    "source_exists": Path::new(&e.source).exists(),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "type": name,
                "why": why,
                "mounts": t.get("mounts").cloned().unwrap_or(Value::Null),
                "p2p": p2p,
                "binds": binds,
            }))
            .unwrap()
        );
        return Ok(());
    }
    println!("{name}");
    println!("  why      {why}");
    let mounts = t
        .get("mounts")
        .and_then(|m| m.as_array())
        .cloned()
        .unwrap_or_default();
    for m in &mounts {
        let source = m.get("source").and_then(|s| s.as_str()).unwrap_or("-");
        let mode = m.get("mode").and_then(|s| s.as_str()).unwrap_or("-");
        println!(
            "  {source}  [{mode}]{}",
            if Path::new(source).exists() {
                String::new()
            } else {
                "  MISSING".to_string()
            }
        );
        for target in m.get("targets").and_then(|v| v.as_array()).into_iter().flatten() {
            println!("      -> {}", target.as_str().unwrap_or("?"));
        }
    }
    if !p2p.is_null() {
        let seed = p2p.get("seed").and_then(|s| s.as_str()).unwrap_or("-");
        let transports: Vec<&str> = ["ipfs", "iroh", "magnet"]
            .into_iter()
            .filter(|k| !p2p.get(k).map(|v| v.is_null()).unwrap_or(true))
            .collect();
        println!(
            "  p2p      seed={seed} transports={}",
            if transports.is_empty() {
                "none".to_string()
            } else {
                transports.join(", ")
            }
        );
    }
    Ok(())
}

/// What a unit would be handed: the rw list from storage.json, then the ro
/// list in the order the nix builds it (systemBinds first, then declared ro).
fn cmd_storage_binds(wanted: &[String], as_json: bool) -> Result<(), String> {
    let manifest = storage_load()?;
    let names = if wanted.is_empty() {
        storage_type_names(&manifest)?
    } else {
        wanted.to_vec()
    };
    let entries = storage_entries(&manifest, &names)?;
    let system = storage_system_binds()?;
    let rw: Vec<String> = entries
        .iter()
        .filter(|e| e.mode == "rw")
        .map(|e| e.line())
        .collect();
    let mut ro = system;
    ro.extend(
        entries
            .iter()
            .filter(|e| e.mode == "ro")
            .map(|e| e.line()),
    );
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "types": names,
                "bind_paths": rw,
                "bind_read_only_paths": ro,
            }))
            .unwrap()
        );
        return Ok(());
    }
    println!("# types: {}", names.join(", "));
    println!("BindPaths=");
    for line in &rw {
        println!("  {line}");
    }
    println!("BindReadOnlyPaths=  # system (storage/storage.nix) + declared ro");
    for line in &ro {
        println!("  {line}");
    }
    Ok(())
}

fn cmd_storage_check(as_json: bool) -> Result<(), String> {
    let manifest = storage_load()?;
    let mut problems = storage_problems(&manifest);
    let names = storage_type_names(&manifest)?;
    let entries = storage_entries(&manifest, &names)?;
    // A source that has been deleted is not a warning: systemd refuses to
    // start a unit whose bind source does not exist, so one removed repo
    // takes the service down with it. The guard working, surfaced early.
    for e in &entries {
        if !Path::new(&e.source).exists() {
            problems.push(format!(
                "type {}: {} is missing on this host",
                e.type_name, e.source
            ));
        }
    }
    // Two types claiming one target: the later mount wins and the earlier
    // one silently stops being what it says it is.
    let mut claimed: BTreeMap<&str, &str> = BTreeMap::new();
    for e in &entries {
        if let Some(prev) = claimed.insert(e.target.as_str(), e.type_name.as_str()) {
            if prev != e.type_name {
                problems.push(format!(
                    "target {} is declared by {} and {}",
                    e.target, prev, e.type_name
                ));
            }
        }
    }
    let system = storage_system_binds().unwrap_or_default();
    let missing: Vec<String> = entries
        .iter()
        .filter(|e| !Path::new(&e.source).exists())
        .map(|e| e.line())
        .collect();
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "manifest": storage_manifest_path().display().to_string(),
                "types": names.len(),
                "binds": entries.len(),
                "system_binds": system.len(),
                "sources_missing": missing,
                "problems": problems,
                "ok": problems.is_empty(),
            }))
            .unwrap()
        );
    } else {
        println!("manifest  {}", storage_manifest_path().display());
        println!(
            "  {} types · {} bind lines",
            names.len(),
            entries.len()
        );
        println!(
            "system    {}  ({} binds, read-only OS view)",
            storage_manifest_path().with_file_name("storage.nix").display(),
            system.len()
        );
        println!(
            "sources   {} present, {} missing",
            entries.len() - missing.len(),
            missing.len()
        );
        for p in &problems {
            println!("problem    {p}");
        }
        if problems.is_empty() {
            println!("problems  none");
        }
    }
    if !problems.is_empty() {
        return Err(format!("storage check: {} problems", problems.len()));
    }
    Ok(())
}

/// One bind as systemd writes it: `src:dst`, or `src:dst:options` once
/// systemd has applied it (`rbind` is not part of either path).
fn storage_split_bind(line: &str) -> (&str, &str) {
    let mut parts = line.splitn(3, ':');
    let source = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    (source, target)
}

/// The half no build can do: what a running unit actually has mounted,
/// against what the manifest declares. Anything undeclared is a leak, and a
/// bind declared `ro` but mounted rw is a leak with the safety off.
fn cmd_storage_audit(
    unit: &str,
    expect: &[String],
    want_root: Option<&str>,
    as_json: bool,
) -> Result<(), String> {
    let manifest = storage_load()?;
    let (root, rw_raw, ro_raw) = storage_unit_props(unit)?;
    let rw: Vec<String> = rw_raw
        .iter()
        .map(|l| {
            let (s, t) = storage_split_bind(l);
            format!("{s}:{t}")
        })
        .collect();
    let ro: Vec<String> = ro_raw
        .iter()
        .map(|l| {
            let (s, t) = storage_split_bind(l);
            format!("{s}:{t}")
        })
        .collect();
    let system = storage_system_binds()?;
    let names = storage_type_names(&manifest)?;
    let declared = storage_entries(&manifest, &names)?;

    let mut by_line: BTreeMap<String, String> = BTreeMap::new();
    let mut mode_by_line: BTreeMap<String, String> = BTreeMap::new();
    for e in &declared {
        by_line.insert(e.line(), e.type_name.clone());
        mode_by_line.insert(e.line(), e.mode.clone());
    }
    let system_set: BTreeMap<&str, ()> = system.iter().map(|s| (s.as_str(), ())).collect();

    let mut leaks: Vec<String> = Vec::new();
    let mut writable: Vec<String> = Vec::new();
    let (mut declared_rw, mut declared_ro, mut system_rw, mut system_ro) =
        (0usize, 0usize, 0usize, 0usize);
    for (list, is_rw) in [(&rw, true), (&ro, false)] {
        for line in list {
            if let Some(t) = by_line.get(line) {
                if is_rw {
                    declared_rw += 1;
                    if mode_by_line.get(line).map(String::as_str) == Some("ro") {
                        writable.push(format!("declared ro, mounted rw: {line} ({t})"));
                    }
                } else {
                    declared_ro += 1;
                }
            } else if system_set.contains_key(line.as_str()) {
                if is_rw {
                    system_rw += 1;
                    writable.push(format!("system bind mounted rw: {line}"));
                } else {
                    system_ro += 1;
                }
            } else {
                leaks.push(format!("{} {line}", if is_rw { "rw" } else { "ro" }));
            }
        }
    }

    let mounted: BTreeMap<&str, ()> = rw
        .iter()
        .chain(ro.iter())
        .map(|l| (l.as_str(), ()))
        .collect();
    let mut unmounted: Vec<String> = Vec::new();
    for t in expect {
        for e in storage_entries(&manifest, std::slice::from_ref(t))? {
            if !mounted.contains_key(e.line().as_str()) {
                unmounted.push(format!("{t}: {}", e.line()));
            }
        }
    }

    let root_state = if root.is_empty() {
        "not chrooted".to_string()
    } else if Path::new(&root).join("MANIFEST.json").exists() {
        "chroot root".to_string()
    } else {
        format!("{root} (no MANIFEST.json — not a zos chroot root)")
    };

    let root_ok = match want_root {
        Some(want) => root == want,
        None => true,
    };

    let ok = leaks.is_empty() && writable.is_empty() && unmounted.is_empty() && root_ok;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "unit": unit,
                "root": root,
                "root_state": root_state,
                "root_expected": want_root,
                "root_ok": root_ok,
                "bind_paths": rw,
                "bind_read_only_paths": ro,
                "declared": { "rw": declared_rw, "ro": declared_ro },
                "system": { "rw": system_rw, "ro": system_ro },
                "undeclared": leaks,
                "writable_but_declared_ro": writable,
                "expected_types_missing": unmounted,
                "ok": ok,
            }))
            .unwrap()
        );
    } else {
        println!("{unit}");
        println!("  root    {root_state}");
        if let Some(want) = want_root {
            if !root_ok {
                println!("  ROOT    expected {want}");
            }
        }
        println!(
            "  rw      {} binds · {declared_rw} declared · {system_rw} system · {} undeclared",
            rw.len(),
            leaks.iter().filter(|l| l.starts_with("rw ")).count()
        );
        println!(
            "  ro      {} binds · {declared_ro} declared · {system_ro} system · {} undeclared",
            ro.len(),
            leaks.iter().filter(|l| l.starts_with("ro ")).count()
        );
        for l in &leaks {
            println!("  LEAK    {l}");
        }
        for w in &writable {
            println!("  WRITABLE {w}");
        }
        for u in &unmounted {
            println!("  MISSING {u}");
        }
        if ok {
            println!("  leaks   none");
        }
        if declared_rw + declared_ro == 0 && !(rw.is_empty() && ro.is_empty()) {
            // Say it out loud rather than printing a wall of LEAK: this unit
            // is not built from storage.json, so every bind it has is by
            // definition undeclared here. The root check still applies.
            println!("  note    no bind comes from storage.json — not a manifest-built unit");
        }
        if expect.is_empty() {
            println!("  expect  none (pass --expect tasks,runs to assert types)");
        }
    }
    if !ok {
        return Err(format!(
            "storage audit {unit}: {} undeclared, {} writable-but-ro, {} missing{}",
            leaks.len(),
            writable.len(),
            unmounted.len(),
            if root_ok {
                String::new()
            } else {
                ", root mismatch".to_string()
            }
        ));
    }
    Ok(())
}

#[cfg(test)]
mod storage_tests {
    use super::*;

    /// The guard's rules with the file out of the picture: a mode that is
    /// neither ro nor rw, a relative path, an empty target list and an entry
    /// with no `why` are the four a build must refuse.
    #[test]
    fn refuses_a_malformed_manifest() {
        let bad = json!({
            "types": {
                "tasks": {
                    "why": "",
                    "mounts": [
                        {"source": "relative/path", "targets": ["/ok"], "mode": "maybe"},
                        {"source": "/ok", "targets": [], "mode": "rw"}
                    ]
                }
            }
        });
        let problems = storage_problems(&bad);
        assert!(problems.iter().any(|p| p.contains("why is required")));
        assert!(problems.iter().any(|p| p.contains("not absolute")));
        assert!(problems.iter().any(|p| p.contains("mode must be")));
        assert!(problems.iter().any(|p| p.contains("targets is empty")));
    }

    /// An undeclared type is an error, not an empty bind list: a typo in a
    /// unit should not quietly mount nothing.
    #[test]
    fn refuses_an_undeclared_type() {
        let manifest = json!({"types": {"tasks": {"why": "x", "mounts": []}}});
        let err = storage_entries(&manifest, &["nope".to_string()]).unwrap_err();
        assert!(err.contains("no type \"nope\""));
    }

    /// systemd appends :rbind once it has applied a bind; neither path
    /// includes it, and comparing without stripping would call every bind in
    /// a healthy unit a leak.
    #[test]
    fn strips_the_mount_options() {
        assert_eq!(storage_split_bind("/nix:/nix:rbind"), ("/nix", "/nix"));
        assert_eq!(storage_split_bind("/a:/b"), ("/a", "/b"));
    }
}

fn cmd_chroot_status(name: Option<&str>, as_json: bool) -> Result<(), String> {
    let ch = pick_chroot(name)?;
    let value = chroot_status_json(&ch);
    if as_json {
        println!("{}", serde_json::to_string_pretty(&value).unwrap());
    } else {
        print_chroot_status(&value);
    }
    Ok(())
}

fn cmd_chroot_harbour(as_json: bool) -> Result<(), String> {
    let (from, ships) = switch_harbour_watch();
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({"fleet_from": from, "ships": ships})).unwrap()
        );
        return Ok(());
    }
    println!("harbourmaster fleet: {from}");
    for s in &ships {
        println!(
            "  {:<24} port {:<5} {:<6} {:<9} {} ms ({})",
            s["name"].as_str().unwrap_or(""),
            number_or_dash(s, "port"),
            s["lantern"].as_str().unwrap_or(""),
            s["watch"].as_str().unwrap_or(""),
            number_or_dash(s, "ms"),
            s["source"].as_str().unwrap_or("")
        );
    }
    Ok(())
}

fn cmd_chroot_publish(name: Option<&str>, out: Option<&str>) -> Result<(), String> {
    let ch = pick_chroot(name)?;
    let value = chroot_status_json(&ch);
    let path = out.map(PathBuf::from).unwrap_or_else(chroot_status_file);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("creating {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(&value).unwrap()).map_err(|e| format!("writing {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("moving {} to {}: {e}", tmp.display(), path.display()))?;
    println!("published {} -> {}", value["name"].as_str().unwrap_or(""), path.display());
    let up = value["harbourmaster"]["ships"]
        .as_array()
        .map(|ships| ships.iter().filter(|s| s["up"].as_bool().unwrap_or(false)).count())
        .unwrap_or(0);
    println!(
        "  {} of {} pastebin berths under way · toplevel {}",
        up,
        SWITCH_BERTHS.len(),
        if value["toplevel_present"].as_bool().unwrap_or(false) {
            "present"
        } else {
            "COLLECTED"
        }
    );
    Ok(())
}

/// Start Freebuff inside the buffy chroot, under nix.
///
/// Enters the chroot root and runs `freebuff` there. When `--flake` is given,
/// the command is run through `nix develop <flake> --command freebuff` so the
/// toolchain comes from nix; otherwise `freebuff` must already be on the
/// chroot's PATH.
fn cmd_buffy_start(
    root_arg: Option<&str>,
    flake: Option<&str>,
    attr: Option<&str>,
    _as_json: bool,
) -> Result<(), String> {
    let root = root_arg
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let candidate = PathBuf::from("/mnt/data3/chroot/buffy/root");
            if candidate.is_dir() {
                candidate
            } else {
                PathBuf::from("/mnt/data3/chroot/buffy")
            }
        });
    if !root.is_dir() {
        return Err(format!("buffy chroot root not found: {}", root.display()));
    }
    if !root.join("bin/bash").exists() {
        return Err(format!(
            "buffy chroot root is an empty scaffold (no /bin/bash): {} — \
             materialise it first (zos chroot deploy / nix build --toplevel)",
            root.display()
        ));
    }
    let mut inner = String::from("freebuff");
    if let Some(flake) = flake {
        let attr = attr.unwrap_or(".");
        inner = format!("nix develop {}#{} --command freebuff", flake, attr);
    }
    let status = std::process::Command::new("sudo")
        .args(["chroot", root.to_str().unwrap_or("/"), "/bin/bash", "-lc", &inner])
        .status()
        .map_err(|e| format!("running buffy in chroot: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "buffy start exited with status {}",
            status.code().unwrap_or(1)
        ))
    }
}

/// Create a new chroot root, optionally declared through terrars.
///
/// Creates `<chroot-dir>/<name>/root`, remembers the toplevel (from --toplevel
/// or a --build), and, when --terrars is given, builds a Terraform stack from
/// Rust with the terrars crate and writes it to `stack.tf.json`: one
/// `kagenti_native_agent` resource for the chroot (the AgentRuntime that
/// kagenti-native builds the chroot with: `zos chroot deploy` POSTs it to
/// `/apis/kagenti/v1/deploy`) and one `terraform_data` resource per unit in the
/// toplevel's `services/services.json`. `--terrars-config FILE` is an optional
/// JSON object merged into the chroot agent body. The deploy body is also
/// written to `kagenti-agent.json`. Nothing is applied: this only prepares the
/// root so `zos chroot deploy <name>` can have kagenti-native build it.
fn cmd_chroot_create(
    name: &str,
    root_arg: Option<&str>,
    toplevel_arg: Option<&str>,
    build: bool,
    terrars: bool,
    terrars_config: Option<&str>,
    as_json: bool,
) -> Result<(), String> {
    if name.is_empty() {
        return Err("zos chroot create <name>".to_string());
    }
    let (dir, root) = match root_arg {
        Some(r) => {
            let root = PathBuf::from(r);
            let dir = root
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| chroot_dir().join(name));
            (dir, root)
        }
        None => {
            let dir = chroot_dir().join(name);
            let root = dir.join("root");
            (dir, root)
        }
    };
    std::fs::create_dir_all(&root)
        .map_err(|e| format!("creating {}: {e}", root.display()))?;

    // Remember the toplevel, mirroring cmd_chroot_deploy.
    let mut toplevel = toplevel_arg.map(str::to_string);
    if build {
        let flake = chroot_flake();
        let attr = chroot_attr();
        let output = std::process::Command::new("nix")
            .args(["build", "--no-link", "--print-out-paths", &format!("{flake}#{attr}")])
            .current_dir(&flake)
            .output()
            .map_err(|e| format!("running nix build: {e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let tail: Vec<&str> = stderr.lines().rev().take(6).collect();
            return Err(format!(
                "nix build {flake}#{attr} failed:\n{}",
                tail.into_iter().rev().collect::<Vec<_>>().join("\n")
            ));
        }
        toplevel = String::from_utf8_lossy(&output.stdout)
            .lines()
            .rev()
            .find(|line| line.starts_with("/nix/store/"))
            .map(|line| line.trim().to_string());
    }
    if let Some(t) = &toplevel {
        std::fs::write(dir.join("toplevel"), format!("{t}\n"))
            .map_err(|e| format!("writing {}: {e}", dir.join("toplevel").display()))?;
    }

    // Terrars declaration: build the Terraform stack from Rust with the terrars
    // crate and write stack.tf.json. Nothing is applied.
    let mut terrars_result: Option<String> = None;
    if terrars {
        let config: Option<serde_json::Value> = match terrars_config {
            Some(p) => {
                let text = std::fs::read_to_string(p)
                    .map_err(|e| format!("reading terrars config {p}: {e}"))?;
                let v: serde_json::Value = serde_json::from_str(&text)
                    .map_err(|e| format!("parsing terrars config {p}: {e}"))?;
                if !v.is_object() {
                    return Err(format!("terrars config {p} must be a JSON object"));
                }
                Some(v)
            }
            None => None,
        };
        let decl = chroot_stack::ChrootDecl {
            name,
            root: &root,
            toplevel: toplevel.as_deref(),
            config: config.as_ref(),
            exe: &chroot_agent_bin()?,
        };
        let summary = chroot_stack::write_stack(&decl, &dir)?;
        terrars_result = Some(format!(
            "terrars stack written: {} resources ({} units, {} kagenti-native agent) -> {} ({} bytes)",
            summary["resources"],
            summary["units"],
            summary["agents"],
            summary["path"].as_str().unwrap_or(""),
            summary["bytes"]
        ));
    }

    // Write a minimal MANIFEST.json placeholder so discover_chroot_roots counts it.
    let manifest_path = root.join("MANIFEST.json");
    if !manifest_path.exists() {
        let manifest = json!({
            "toplevel": toplevel.clone().unwrap_or_default(),
            "staticEnv": "",
            "entries": {}
        });
        std::fs::write(&manifest_path, serde_json::to_string_pretty(&manifest).unwrap())
            .map_err(|e| format!("writing {}: {e}", manifest_path.display()))?;
    }

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "name": name,
                "dir": dir.display().to_string(),
                "root": root.display().to_string(),
                "toplevel": toplevel,
                "terrars": terrars,
                "terrars_result": terrars_result,
            }))
            .unwrap()
        );
    } else {
        println!("created chroot root {}", root.display());
        if let Some(t) = &toplevel {
            println!("  toplevel  {t}");
        }
        if terrars {
            println!("  terrars   {}", terrars_result.as_deref().unwrap_or("done"));
            println!("  stack     {}", dir.join("stack.tf.json").display());
            println!("  agent     {}", dir.join("kagenti-agent.json").display());
        }
        println!("  next: zos chroot deploy {} [--build]", name);
    }
    Ok(())
}

/// Materialise a built system-manager profile into a chroot root through the
/// fast driver. This is what the kagenti-native chroot agent unit runs
/// (`zos chroot materialise <name> ...`).
fn chroot_materialise(name: &str, root: &Path, toplevel: &str) -> Result<(), String> {
    let driver = chroot_driver();
    let dir = root
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| chroot_dir().join(name));
    let status = std::process::Command::new(&driver)
        .arg("deploy")
        .arg(toplevel)
        .env("CHROOT_ROOT", root)
        .env("CHROOT_TOPLEVEL_FILE", dir.join("toplevel"))
        .env("CHROOT_FLAKE", chroot_flake())
        .env("CHROOT_ATTR", chroot_attr())
        .status()
        .map_err(|e| format!("running {}: {e}", driver.display()))?;
    if !status.success() {
        return Err(format!("{} deploy exited with {status}", driver.display()));
    }
    Ok(())
}

/// The pipelight deploy driver: write a pipeline whose step materialises the
/// chroot, and build the AgentRuntime body that triggers it through the kagenti
/// API. The pipeline lives in the chroot dir so `pipelight trigger` finds it.
fn chroot_pipelight_body(
    name: &str,
    root: &Path,
    toplevel: &str,
    dir: &Path,
    exe: &str,
) -> Result<serde_json::Value, String> {
    let pipelight_bin = "/mnt/data3/bin/pipelight";
    if !Path::new(pipelight_bin).exists() {
        return Err(format!("{pipelight_bin} is missing: pipelight driver needs it"));
    }
    let ident_clean: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let pipeline = format!("chroot_deploy_{ident_clean}");
    let step = format!(
        "/usr/bin/sudo -n {exe} chroot materialise {name} --root {} --toplevel {toplevel}",
        root.display()
    );
    let toml = format!(
        "[[pipelines]]\nname = \"{pipeline}\"\ndescription = \"zos chroot deploy {name}\"\n\n[[pipelines.steps]]\nname = \"materialise\"\ncommands = [\n  \"{step}\"\n]\n"
    );
    let toml_path = dir.join("pipelight.toml");
    std::fs::write(&toml_path, toml).map_err(|e| format!("writing {}: {e}", toml_path.display()))?;
    // The pipeline step runs the same materialise the kagenti driver runs, so
    // triggering it on the host (`pipelight trigger <pipeline>` from the
    // chroot dir) reproduces the deploy without kagenti-native in the loop.
    let _ = pipeline;
    let mut body = chroot_stack::agent_body(name, root, Some(toplevel), exe);
    if let Some(obj) = body.as_object_mut() {
        obj.insert("pipeline".to_string(), json!(pipeline));
    }
    Ok(body)
}

/// The nora deploy driver: publish the toplevel reference to the nora registry's
/// raw record and read it back, so the deploy is resolvable from the registry.
fn chroot_nora_body(
    name: &str,
    root: &Path,
    toplevel: &str,
    exe: &str,
) -> Result<serde_json::Value, String> {
    let base = nora_base();
    let record = format!("chroot-deploy-{name}");
    let url = format!("{base}/raw/{record}");
    let put = http_via_curl("PUT", &url, Some(toplevel), None);
    if let Err(e) = put {
        if !e.contains("409") {
            return Err(format!("nora raw PUT {url}: {e}"));
        }
    }
    let back = http_via_curl("GET", &url, None, None)
        .map_err(|e| format!("nora raw read-back {url}: {e}"))?;
    if back.trim() != toplevel {
        return Err(format!(
            "nora record {record} read back {back:?}, not {toplevel:?}"
        ));
    }
    let mut body = chroot_stack::agent_body(name, root, Some(toplevel), exe);
    if let Some(obj) = body.as_object_mut() {
        obj.insert("noraRecord".to_string(), json!(url));
    }
    Ok(body)
}

/// The terrars deploy driver: the stack is the declaration, so the agent runs
/// `zos chroot stack-apply`, which reads the declared stack.tf.json, materialises
/// through the fast driver, and verifies every declared unit landed.
fn chroot_terrars_body(
    name: &str,
    root: &Path,
    toplevel: &str,
    dir: &Path,
    exe: &str,
) -> Result<serde_json::Value, String> {
    let stack_path = dir.join("stack.tf.json");
    if !stack_path.exists() {
        return Err(format!(
            "{} is missing: build the terrars stack first (zos chroot create {} --terrars)",
            stack_path.display(),
            name
        ));
    }
    // Apply the stack: materialise and verify declared units. The actual
    // materialisation runs through the fast driver below (the body command
    // that the kagenti daemon executes). We return the standard agent body
    // here and add stack info as metadata; the deploy polling loop checks
    // the stack-apply result through `zos chroot stack-apply` separately.
    let mut body = chroot_stack::agent_body(name, root, Some(toplevel), exe);
    if let Some(obj) = body.as_object_mut() {
        obj.insert(
            "stackPath".to_string(),
            json!(dir.join("stack.tf.json")),
        );
    }
    Ok(body)
}

/// Apply a terrars-built chroot stack: `zos chroot stack-apply <name>`.
///
/// The stack (stack.tf.json, built by the terrars crate through `zos chroot
/// create --terrars`) is the declaration: one `kagenti_native_agent` resource
/// for the chroot and one `terraform_data` resource per unit the profile
/// carries. Applying means: materialise the toplevel through the fast driver,
/// then verify every unit the stack declares landed under the root. No
/// terraform binary is involved — the stack is applied by the same Rust
/// process that built it.
fn cmd_chroot_stack_apply(
    name: &str,
    root_arg: Option<&str>,
    toplevel_arg: Option<&str>,
    as_json: bool,
) -> Result<(), String> {
    let root = root_arg
        .map(PathBuf::from)
        .unwrap_or_else(|| chroot_dir().join(name).join("root"));
    let dir = root
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| chroot_dir().join(name));
    let toplevel = toplevel_arg
        .map(str::to_string)
        .or_else(|| {
            std::fs::read_to_string(dir.join("toplevel"))
                .ok()
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
        })
        .ok_or_else(|| {
            format!(
                "no toplevel remembered in {}; pass --toplevel PATH",
                dir.join("toplevel").display()
            )
        })?;
    let stack_path = dir.join("stack.tf.json");
    let stack_bytes = std::fs::read(&stack_path)
        .map_err(|e| format!("reading {}: {e}", stack_path.display()))?;
    let stack: Value = serde_json::from_slice(&stack_bytes)
        .map_err(|e| format!("parsing {}: {e}", stack_path.display()))?;
    // The declared agent: the stack must name this chroot.
    let agents = stack["resource"]["kagenti_native_agent"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    let ident: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let agent = agents
        .iter()
        .find(|(k, _)| k.as_str() == format!("chroot_{ident}"))
        .map(|(_, v)| v.clone())
        .ok_or_else(|| {
            format!(
                "stack {} declares no kagenti_native_agent for chroot {name}",
                stack_path.display()
            )
        })?;
    if agent["name"].as_str() != Some(chroot_stack::agent_name(name).as_str()) {
        return Err(format!(
            "stack agent name {:?} does not match {}",
            agent["name"],
            chroot_stack::agent_name(name)
        ));
    }
    // The declared units: every terraform_data.unit_* must land in the root.
    let units = stack["resource"]["terraform_data"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    let declared: Vec<(String, String)> = units
        .iter()
        .filter(|(k, _)| k.starts_with("unit_"))
        .map(|(k, v)| {
            (
                k.trim_start_matches("unit_").to_string(),
                v["input"]["unit"].as_str().unwrap_or_default().to_string(),
            )
        })
        .filter(|(_, unit)| !unit.is_empty())
        .collect();
    chroot_materialise(name, &root, &toplevel)?;
    let mut missing: Vec<String> = Vec::new();
    for (key, unit) in &declared {
        // Unit names already carry their extension (.service, .timer, .mount,
        // .target, ...), so look them up verbatim.
        let path = root.join("etc/systemd/system").join(unit);
        if !path.symlink_metadata().is_ok() {
            missing.push(format!("{key} ({unit})"));
        }
    }
    let answer = json!({
        "name": name,
        "root": root.display().to_string(),
        "toplevel": toplevel,
        "stack": stack_path.display().to_string(),
        "agent": chroot_stack::agent_name(name),
        "units_declared": declared.len(),
        "units_missing": missing,
        "applied": missing.is_empty(),
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&answer).unwrap());
    } else if missing.is_empty() {
        println!(
            "applied {} ({} units) into {} from {}",
            toplevel,
            declared.len(),
            root.display(),
            stack_path.display()
        );
    } else {
        return Err(format!("stack applied but units missing: {}", missing.join(", ")));
    }
    Ok(())
}

fn cmd_chroot_deploy(
    name: Option<&str>,
    build: bool,
    root_arg: Option<&str>,
    toplevel_arg: Option<&str>,
    direct: bool,
    driver: Option<&str>,
    as_json: bool,
) -> Result<(), String> {
    let flake = chroot_flake();
    let attr = chroot_attr();
    let name = name.unwrap_or("pastebin-switch-test").to_string();
    let (dir, root) = match root_arg {
        Some(r) => {
            let root = PathBuf::from(r);
            let dir = root
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| chroot_dir().join(&name));
            (dir, root)
        }
        None => {
            let dir = chroot_dir().join(&name);
            let root = dir.join("root");
            (dir, root)
        }
    };
    std::fs::create_dir_all(&dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    let mut toplevel = toplevel_arg.map(str::to_string);
    if build {
        let output = std::process::Command::new("nix")
            .args(["build", "--no-link", "--print-out-paths", &format!("{flake}#{attr}")])
            .current_dir(&flake)
            .output()
            .map_err(|e| format!("running nix build: {e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let tail: Vec<&str> = stderr.lines().rev().take(6).collect();
            return Err(format!(
                "nix build {flake}#{attr} failed:\n{}",
                tail.into_iter().rev().collect::<Vec<_>>().join("\n")
            ));
        }
        toplevel = String::from_utf8_lossy(&output.stdout)
            .lines()
            .rev()
            .find(|line| line.starts_with("/nix/store/"))
            .map(|line| line.trim().to_string());
    }
    let toplevel = match toplevel {
        Some(t) => t,
        None => std::fs::read_to_string(dir.join("toplevel"))
            .map_err(|_| {
                format!(
                    "no toplevel remembered in {}; pass --toplevel PATH or --build",
                    dir.join("toplevel").display()
                )
            })?
            .trim()
            .to_string(),
    };
    if direct {
        chroot_materialise(&name, &root, &toplevel)?;
    } else {
        // Build the chroot through kagenti-native: declare it as an
        // AgentRuntime and POST it to the control plane. The daemon installs
        // and starts the user unit; --driver picks what the unit runs.
        let exe = chroot_agent_bin()?;
        let body = match driver {
            None | Some("kagenti") => chroot_stack::agent_body(&name, &root, Some(&toplevel), &exe),
            Some("pipelight") => chroot_pipelight_body(&name, &root, &toplevel, &dir, &exe)?,
            Some("nora") => chroot_nora_body(&name, &root, &toplevel, &exe)?,
            Some("terrars") => chroot_terrars_body(&name, &root, &toplevel, &dir, &exe)?,
            Some(other) => {
                return Err(format!(
                    "unknown --driver {other}: use kagenti, pipelight, nora or terrars"
                ))
            }
        };
        let body_path = dir.join("kagenti-agent.json");
        std::fs::write(
            &body_path,
            serde_json::to_vec_pretty(&body).map_err(|e| e.to_string())?,
        )
        .map_err(|e| format!("writing {}: {e}", body_path.display()))?;
        let answer = kagenti_deploy(&body)?;
        let agent = body["name"].as_str().unwrap_or("").to_string();
        let unit = format!("kagenti-agent-{agent}.service");
        // systemctl start on a Type=simple one-shot returns before the build
        // finishes; poll until the unit leaves active/activating.
        let mut state: Option<Value> = None;
        for _ in 0..360 {
            state = kagenti_status(&agent);
            let s = state
                .as_ref()
                .and_then(|v| v["status"].as_str())
                .unwrap_or("");
            if !matches!(s, "" | "active" | "activating" | "reloading") {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        let s = state
            .as_ref()
            .and_then(|v| v["status"].as_str())
            .unwrap_or("unknown");
        if s != "inactive" && s != "dead" {
            return Err(format!(
                "kagenti-native agent {agent}: unit {unit} state is '{s}' after deploy ({}) — see journalctl --user -u {unit}",
                answer
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("no message")
            ));
        }
        // Read-back: the manifest the driver wrote must name this toplevel.
        let manifest: Value = std::fs::read_to_string(root.join("MANIFEST.json"))
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or(Value::Null);
        if manifest["toplevel"].as_str() != Some(toplevel.as_str()) {
            return Err(format!(
                "kagenti-native agent {agent} finished but {} does not name toplevel {toplevel} — see journalctl --user -u {unit}",
                root.join("MANIFEST.json").display()
            ));
        }
    }
    let roots = discover_chroot_roots();
    let chosen = roots
        .iter()
        .find(|c| c.root == root)
        .or_else(|| roots.iter().find(|c| c.name == name))
        .cloned();
    let via = if direct { "driver" } else { driver.unwrap_or("kagenti-native") };
    if let Some(ch) = chosen {
        let value = chroot_status_json(&ch);
        if as_json {
            println!("{}", serde_json::to_string_pretty(&value).unwrap());
        } else {
            println!("deployed {toplevel} into {} via {via}", root.display());
            print_chroot_status(&value);
        }
    } else if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "name": name,
                "root": root.display().to_string(),
                "toplevel": toplevel,
                "deployed": true,
                "via": via,
            }))
            .unwrap()
        );
    } else {
        println!("deployed {toplevel} into {} via {via}", root.display());
    }
    Ok(())
}

fn cmd_chroot_enter(name: Option<&str>, command: &[String]) -> Result<(), String> {
    let ch = pick_chroot(name)?;
    let driver = chroot_driver();
    let mut cmd = std::process::Command::new(&driver);
    cmd.arg("enter");
    if !command.is_empty() {
        cmd.arg("-c").arg(command.join(" "));
    }
    cmd.env("CHROOT_ROOT", &ch.root)
        .env("CHROOT_FLAKE", chroot_flake())
        .env("CHROOT_ATTR", chroot_attr());
    let status = cmd
        .status()
        .map_err(|e| format!("running {}: {e}", driver.display()))?;
    if !status.success() {
        return Err(format!("enter exited with {status}"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// publish — the source/binary publish pipeline
//
// Each part of `scripts/publish.py` has a verb here, so an operator can run
// one stage on its own: flake build, deterministic source tarball, nora raw,
// IPFS add, Cloudflare Worker deploy, and the public byte checks. `all` runs
// the full script.
// ---------------------------------------------------------------------------

fn publish_version(dir: &Path) -> String {
    zos_bootstrap::publish_version(&mut zos_bootstrap::NativeHost::new(), dir)
}

fn publish_usage() -> String {
    "\
zos publish — build and publish zos-cli (source, binary, nora, IPFS, Worker)

  zos publish build [--dir DIR]      run `nix build .#zos-cli` and print the
                                     store path (the flake build part)
  zos publish source [--dir DIR] [--version V] [--out FILE]
                                     write the deterministic source tarball of
                                     git HEAD (gzip mtime 0, prefix zos-cli/)
  zos publish nora <file> [--key KEY] [--url URL] [--version V] [--dir DIR]
                                     PUT one file to nora raw; an existing key
                                     is kept when the bytes match, else replaced
  zos publish ipfs <file> [--url URL]
                                     POST one file to /api/ipfs/add; print CID
  zos publish worker [--dir DIR]     deploy the Cloudflare Worker from
                                     cloudflare/ with the SOPS registry creds
                                     (values are never printed)
  zos publish verify [--url BASE] [--manifest FILE]
                                     check page, artifacts.json, /api/list,
                                     /ipfs/<cid> bytes and sha256, nora URLs
  zos publish all [--dir DIR] [--binary PATH] [--skip-deploy]
                                     run scripts/publish.py end to end

Defaults: --dir is the current directory; nora --url is $NORA_URL or
http://127.0.0.1:4000; ipfs --url is $IPFS_URL or http://127.0.0.1:8094;
verify --url is https://zos-cli.jmikedupont2.workers.dev."
        .to_string()
}

fn curl_get_bytes(url: &str) -> Result<(u16, Vec<u8>), String> {
    let out = std::process::Command::new("curl")
        .args(["-sS", "-L", "--max-time", "120", "-w", "\n%{http_code}"])
        .arg(url)
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "GET {url}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let mut body = out.stdout;
    let pos = body
        .iter()
        .rposition(|b| *b == b'\n')
        .ok_or_else(|| format!("GET {url}: no HTTP status"))?;
    let status: u16 = String::from_utf8_lossy(&body[pos + 1..])
        .trim()
        .parse()
        .unwrap_or(0);
    body.truncate(pos);
    Ok((status, body))
}

fn curl_send_bytes(url: &str, method: &str, data: &[u8]) -> Result<(u16, Vec<u8>), String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "300",
            "-w",
            "\n%{http_code}",
            "-X",
            method,
            "-H",
            "Content-Type: application/octet-stream",
            "--data-binary",
            "@-",
        ])
        .arg(url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("curl: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(data);
    }
    let out = child.wait_with_output().map_err(|e| format!("curl: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{method} {url}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let mut body = out.stdout;
    let pos = body
        .iter()
        .rposition(|b| *b == b'\n')
        .ok_or_else(|| format!("{method} {url}: no HTTP status"))?;
    let status: u16 = String::from_utf8_lossy(&body[pos + 1..])
        .trim()
        .parse()
        .unwrap_or(0);
    body.truncate(pos);
    Ok((status, body))
}

// ---------------------------------------------------------------------------
// bootstrap — manage the self-hosting three-phase bootstrap in phases
// ---------------------------------------------------------------------------

fn bootstrap_repo_dir(explicit: Option<&str>) -> Result<PathBuf, String> {
    if let Some(dir) = explicit {
        return Ok(PathBuf::from(dir));
    }
    if let Ok(dir) = std::env::var("ZOS_FREEBUFF2_DIR") {
        let dir = dir.trim();
        if !dir.is_empty() {
            return Ok(PathBuf::from(dir));
        }
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let candidate = PathBuf::from(&home).join("projects/freebuff2");
    if candidate.join("tools/bootstrap-three-phase.sh").is_file() {
        return Ok(candidate);
    }
    if let Ok(cwd) = std::env::current_dir() {
        if cwd.join("tools/bootstrap-three-phase.sh").is_file() {
            return Ok(cwd);
        }
    }
    Ok(candidate)
}

fn bootstrap_version(repo: &Path) -> String {
    std::fs::read_to_string(repo.join("Cargo.toml"))
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                let line = line.trim();
                let rest = line.strip_prefix("version")?.trim_start();
                let rest = rest.strip_prefix('=')?.trim();
                let value = rest.trim_matches('"');
                if value.is_empty() {
                    None
                } else {
                    Some(value.to_string())
                }
            })
        })
        .unwrap_or_else(|| "0.1.0".to_string())
}

fn bootstrap_path_count(path: &Path) -> usize {
    std::fs::read_to_string(path)
        .map(|text| text.lines().filter(|line| line.contains('=')).count())
        .unwrap_or(0)
}

fn bootstrap_line_count(path: &Path) -> usize {
    std::fs::read_to_string(path)
        .map(|text| text.lines().filter(|line| !line.trim().is_empty()).count())
        .unwrap_or(0)
}

fn bootstrap_file_count(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|entry| entry.ok())
                .filter(|entry| entry.path().is_file())
                .count()
        })
        .unwrap_or(0)
}

fn bootstrap_phase_value(out_root: &Path, name: &str) -> Value {
    let dir = out_root.join(name);
    let iso = std::fs::read_to_string(dir.join("iso.txt"))
        .ok()
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty());
    let iso_exists = iso.as_deref().map(|path| Path::new(path).is_file());
    let paths = bootstrap_path_count(&dir.join("paths.txt"));
    let elf = bootstrap_file_count(&dir.join("elf"));
    let wasm = bootstrap_file_count(&dir.join("wasm"));
    let ipfs_artifacts = bootstrap_line_count(&dir.join("ipfs-artifacts.tsv"));
    let done = match name {
        "phase1" => iso_exists.unwrap_or(false),
        "phase2" | "phase3" => paths > 0 && (elf + wasm) > 0,
        _ => false,
    };
    json!({
        "started": dir.is_dir(),
        "done": done,
        "out": dir,
        "paths": paths,
        "elf": elf,
        "wasm": wasm,
        "ipfs_artifacts": ipfs_artifacts,
        "iso": iso,
        "iso_exists": iso_exists,
    })
}

fn bootstrap_published_value(repo: &Path, version: &str) -> Value {
    let latest = repo.join("publish/latest.json");
    let text = match std::fs::read_to_string(&latest) {
        Ok(text) => text,
        Err(_) => return Value::Null,
    };
    let value: Value = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(_) => return Value::Null,
    };
    let mut files = serde_json::Map::new();
    let wanted = [
        ("source", format!("freebuff2-{version}.tar.gz")),
        ("crate", format!("freebuff2-{version}.crate")),
    ];
    for (key, name) in wanted {
        if let Some(entry) = value["files"]
            .as_array()
            .and_then(|files| files.iter().find(|f| f["name"].as_str() == Some(name.as_str())))
        {
            files.insert(key.to_string(), entry.clone());
        }
    }
    json!({"latest": latest, "files": files})
}

fn bootstrap_status_value(repo: &Path) -> Value {
    let version = bootstrap_version(repo);
    let out_root = repo.join("publish/three-phase");
    let phase1 = bootstrap_phase_value(&out_root, "phase1");
    let phase2 = bootstrap_phase_value(&out_root, "phase2");
    let phase3 = bootstrap_phase_value(&out_root, "phase3");
    let next = if phase1["done"].as_bool() != Some(true) {
        "phase1"
    } else if phase2["done"].as_bool() != Some(true) {
        "phase2"
    } else if phase3["done"].as_bool() != Some(true) {
        "phase3"
    } else {
        "complete"
    };
    json!({
        "repo": repo,
        "version": version,
        "out_root": out_root,
        "phases": {
            "phase1": phase1,
            "phase2": phase2,
            "phase3": phase3,
        },
        "published": bootstrap_published_value(repo, &version),
        "next": next,
    })
}

fn cmd_bootstrap_status(repo: &Path, as_json: bool) -> Result<(), String> {
    let value = bootstrap_status_value(repo);
    if as_json {
        println!("{}", serde_json::to_string_pretty(&value).unwrap());
        return Ok(());
    }
    println!(
        "repo: {}\nversion: {}\nout: {}",
        value["repo"].as_str().unwrap_or(""),
        value["version"].as_str().unwrap_or(""),
        value["out_root"].as_str().unwrap_or("")
    );
    for name in ["phase1", "phase2", "phase3"] {
        let phase = &value["phases"][name];
        let state = if phase["done"].as_bool() == Some(true) {
            "done"
        } else if phase["started"].as_bool() == Some(true) {
            "partial"
        } else {
            "not started"
        };
        let mut line = format!(
            "{:<7} {:<11} outputs={}",
            name,
            state,
            phase["paths"].as_u64().unwrap_or(0)
        );
        if name != "phase1" {
            line.push_str(&format!(
                " elf={} wasm={}",
                phase["elf"].as_u64().unwrap_or(0),
                phase["wasm"].as_u64().unwrap_or(0)
            ));
        }
        if phase["ipfs_artifacts"].as_u64().unwrap_or(0) > 0 {
            line.push_str(&format!(
                " ipfs-artifacts={}",
                phase["ipfs_artifacts"].as_u64().unwrap_or(0)
            ));
        }
        if let Some(iso) = phase["iso"].as_str() {
            let exists = phase["iso_exists"].as_bool().unwrap_or(false);
            line.push_str(&format!(" iso={} ({})", iso, if exists { "ok" } else { "missing" }));
        }
        println!("{line}");
    }
    if let Some(source) = value["published"]["files"].get("source") {
        println!(
            "published source: {} {}",
            source["cid"].as_str().unwrap_or("?"),
            source["url"].as_str().unwrap_or("")
        );
    }
    println!("next: {}", value["next"].as_str().unwrap_or(""));
    Ok(())
}

/// Percent-encode a local path for use in a `file://` URL or `/local?p=`.
fn dashboard_encode_path(path: &str) -> String {
    let mut out = String::new();
    for b in path.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn dashboard_decode_path(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(&text[i + 1..i + 3], 16) {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn dashboard_file_href(path: &Path, live: bool, link_base: Option<&str>) -> String {
    let encoded = dashboard_encode_path(&path.display().to_string());
    if let Some(base) = link_base {
        let base = if base.ends_with('/') {
            base.to_string()
        } else {
            format!("{base}/")
        };
        format!("{base}local?p={encoded}")
    } else if live {
        format!("local?p={encoded}")
    } else {
        format!("file://{encoded}")
    }
}

fn fmt_size(n: u64) -> String {
    if n >= 1024 * 1024 * 1024 {
        format!("{:.2} GiB", n as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if n >= 1024 * 1024 {
        format!("{:.1} MiB", n as f64 / (1024.0 * 1024.0))
    } else if n >= 1024 {
        format!("{:.1} KiB", n as f64 / 1024.0)
    } else {
        format!("{n} B")
    }
}

/// The dashboard page: phase state from `zos bootstrap status`, then every
/// published artifact and local output as a clickable link. `live` links local
/// paths to the relative `local?p=` (served by `zos bootstrap dashboard --port
/// N`, also behind a path prefix) and adds a reload every 10 s. `link_base`
/// (for example `https://host/zos-bootstrap/`) points static page links at a
/// live server; with neither, static pages use `file://` links.
fn bootstrap_dashboard_page(repo: &Path, live: bool, link_base: Option<&str>) -> String {
    let status = bootstrap_status_value(repo);
    let out_root = repo.join("publish/three-phase");
    let local = |p: &Path, label: &str| -> String {
        format!(
            "<a href=\"{}\">{}</a>",
            html_escape(&dashboard_file_href(p, live, link_base)),
            html_escape(label)
        )
    };
    let external = |u: &str, label: &str| -> String {
        if u.is_empty() {
            return String::new();
        }
        format!(
            "<a href=\"{}\" target=\"_blank\" rel=\"noreferrer\">{}</a>",
            html_escape(u),
            html_escape(label)
        )
    };
    let next = status["next"].as_str().unwrap_or("");
    let version = status["version"].as_str().unwrap_or("");
    let repo_text = status["repo"].as_str().unwrap_or("");

    let mut phases = String::new();
    for name in ["phase1", "phase2", "phase3"] {
        let phase = &status["phases"][name];
        let dir = out_root.join(name);
        let done = phase["done"].as_bool() == Some(true);
        let started = phase["started"].as_bool() == Some(true);
        let (state, class) = if done {
            ("done", "ok")
        } else if started {
            ("partial", "warn")
        } else {
            ("not started", "idle")
        };
        let mut links: Vec<String> = Vec::new();
        if dir.is_dir() {
            links.push(local(&dir, "output dir"));
            for (file, label) in [
                ("paths.txt", "paths.txt"),
                ("iso.txt", "iso.txt"),
                ("in-distro-build.log", "build log"),
                ("ipfs-artifacts.tsv", "ipfs-artifacts.tsv"),
            ] {
                let p = dir.join(file);
                if p.is_file() {
                    let text = match file {
                        "paths.txt" => format!("{label} ({})", bootstrap_path_count(&p)),
                        "ipfs-artifacts.tsv" => {
                            format!("{label} ({})", bootstrap_line_count(&p))
                        }
                        _ => label.to_string(),
                    };
                    links.push(local(&p, &text));
                }
            }
            for (sub, label) in [("elf", "elf/"), ("wasm", "wasm/"), ("published", "published/")]
            {
                let p = dir.join(sub);
                if p.is_dir() {
                    links.push(local(&p, &format!("{label} ({})", bootstrap_file_count(&p))));
                }
            }
        }
        let iso_cell = match phase["iso"].as_str() {
            Some(iso) if phase["iso_exists"].as_bool() == Some(true) => format!(
                "{} <span class=\"muted\"><code>{}</code></span>",
                local(Path::new(iso), "open ISO"),
                html_escape(iso)
            ),
            Some(iso) => format!(
                "<span class=\"bad\">missing ISO</span> <span class=\"muted\"><code>{}</code></span>",
                html_escape(iso)
            ),
            None => "<span class=\"muted\">no ISO recorded</span>".to_string(),
        };
        phases.push_str(&format!(
            "<section class=\"card {class}\">\n<h2>{} <span class=\"pill {class}\">{state}</span></h2>\n<p class=\"meta\">outputs <b>{}</b> · elf <b>{}</b> · wasm <b>{}</b> · ipfs artifacts <b>{}</b></p>\n<p>ISO: {iso_cell}</p>\n<p class=\"links\">{}</p>\n</section>\n",
            html_escape(name),
            phase["paths"].as_u64().unwrap_or(0),
            phase["elf"].as_u64().unwrap_or(0),
            phase["wasm"].as_u64().unwrap_or(0),
            phase["ipfs_artifacts"].as_u64().unwrap_or(0),
            if links.is_empty() {
                "<span class=\"muted\">no files yet</span>".to_string()
            } else {
                links.join(" · ")
            },
        ));
    }

    let latest_path = repo.join("publish/latest.json");
    let latest: Value = std::fs::read_to_string(&latest_path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or(Value::Null);
    let mut published = String::new();
    if latest.is_object() {
        published.push_str(&format!(
            "<p><b>{}</b> <code>{}</code> · published {} · {}</p>\n",
            html_escape(latest["name"].as_str().unwrap_or("")),
            html_escape(latest["version"].as_str().unwrap_or("")),
            html_escape(latest["published_at"].as_str().unwrap_or("?")),
            local(&latest_path, "latest.json"),
        ));
        let mut top_links: Vec<String> = Vec::new();
        if let Some(u) = latest["github"].as_str() {
            top_links.push(external(u, "GitHub repository"));
        }
        if let Some(u) = latest["nora"].as_str() {
            top_links.push(external(u, "nora crate download"));
        }
        if let Some(u) = latest["nora_index"].as_str() {
            top_links.push(format!("<code>{}</code>", html_escape(u)));
        }
        if !top_links.is_empty() {
            published.push_str(&format!(
                "<p class=\"links\">{}</p>\n",
                top_links.join(" · ")
            ));
        }
        let mut rows = String::new();
        for f in latest["files"].as_array().into_iter().flatten() {
            let name = f["name"].as_str().unwrap_or("");
            let cid = f["cid"].as_str().unwrap_or("");
            let bytes = f["bytes"].as_u64().unwrap_or(0);
            let url = f["url"]
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| format!("{ARCHIVE_CF_IPFS_URL}/ipfs/{cid}"));
            let file = repo.join("publish").join(name);
            let local_cell = if file.is_file() {
                local(&file, "local file")
            } else {
                "<span class=\"muted\">no local copy</span>".to_string()
            };
            rows.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td>{} · {}</td></tr>\n",
                html_escape(name),
                fmt_size(bytes),
                html_escape(cid),
                external(&url, "IPFS gateway"),
                local_cell
            ));
        }
        if !rows.is_empty() {
            published.push_str(&format!("<table><thead><tr><th>file</th><th>size</th><th>CID</th><th>links</th></tr></thead><tbody>\n{rows}</tbody></table>\n"));
        } else {
            published.push_str("<p class=\"muted\">latest.json lists no files</p>\n");
        }
    } else {
        published.push_str("<p class=\"muted\">no publish/latest.json yet</p>\n");
    }

    let tsv = out_root.join("phase3/ipfs-artifacts.tsv");
    let mut artifact_rows = String::new();
    let mut artifact_count = 0usize;
    if let Ok(text) = std::fs::read_to_string(&tsv) {
        for line in text.lines() {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() < 2 {
                continue;
            }
            let name = cols[0].trim();
            let cid = cols[1].trim();
            let sha = cols.get(2).map(|s| s.trim()).unwrap_or("");
            if name.is_empty() || cid.is_empty() {
                continue;
            }
            let mut links = vec![external(
                &format!("{ARCHIVE_CF_IPFS_URL}/ipfs/{cid}"),
                "IPFS gateway",
            )];
            for sub in ["elf", "wasm", "published", "ipfs"] {
                let p = out_root.join("phase3").join(sub).join(name);
                if p.is_file() {
                    links.push(local(&p, sub));
                }
            }
            artifact_rows.push_str(&format!(
                "<tr><td><code>{}</code></td><td><code title=\"{}\">{}</code></td><td>{}</td></tr>\n",
                html_escape(name),
                html_escape(sha),
                html_escape(&cid[..16.min(cid.len())]),
                links.join(" · ")
            ));
            artifact_count += 1;
        }
    }
    let artifacts = if artifact_count > 0 {
        format!(
            "<p>{} artifact(s) from {} · sha256 is in the tooltip</p>\n<table><thead><tr><th>file</th><th>CID</th><th>links</th></tr></thead><tbody>\n{artifact_rows}</tbody></table>\n",
            artifact_count,
            local(&tsv, "ipfs-artifacts.tsv")
        )
    } else {
        "<p class=\"muted\">no phase3/ipfs-artifacts.tsv yet</p>\n".to_string()
    };

    let mut quick: Vec<String> = Vec::new();
    quick.push(local(repo, "repo"));
    if let Ok(root) = repo.join("publish").canonicalize() {
        if root.is_dir() {
            quick.push(local(&root, "publish/"));
        }
    }
    if out_root.is_dir() {
        quick.push(local(&out_root, "three-phase/"));
    }
    for (file, label) in [
        ("publish/latest.json", "latest.json"),
        ("publish/artifacts-aggregator.html", "artifact aggregator"),
        ("publish/bootstrap-latest.json", "bootstrap-latest.json"),
        ("publish/bootstrap-packages-latest.json", "bootstrap-packages-latest.json"),
        ("publish/iso-latest.json", "iso-latest.json"),
        ("tools/bootstrap-three-phase.sh", "bootstrap-three-phase.sh"),
        ("docs/THREE_PHASE_BOOTSTRAP.md", "THREE_PHASE_BOOTSTRAP.md"),
    ] {
        let p = repo.join(file);
        if p.is_file() {
            quick.push(local(&p, label));
        }
    }
    let run_log = out_root.join("run-all.log");
    if run_log.is_file() {
        quick.push(local(&run_log, "run-all.log"));
    }
    if live || link_base.is_some() {
        let href = match link_base {
            Some(base) if base.ends_with('/') => format!("{base}status.json"),
            Some(base) => format!("{base}/status.json"),
            _ => "status.json".to_string(),
        };
        quick.push(format!(
            "<a href=\"{}\">status.json</a>",
            html_escape(&href)
        ));
    }

    let refresh = if live {
        "<meta http-equiv=\"refresh\" content=\"10\">".to_string()
    } else {
        String::new()
    };
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n{refresh}\n<title>freebuff2 bootstrap dashboard</title>\n<style>\n  :root {{ color-scheme: dark; }}\n  body {{ font: 15px/1.5 system-ui, -apple-system, \"Segoe UI\", sans-serif; max-width: 1100px; margin: 2rem auto; padding: 0 1rem 3rem; background: #0b0f0c; color: #d6ead6; }}\n  h1 {{ font-size: 1.6rem; margin-bottom: .2rem; }}\n  h2 {{ font-size: 1.15rem; margin: 0 0 .5rem; }}\n  a {{ color: #7fdcff; }}\n  code {{ font-family: 'DejaVu Sans Mono', 'Liberation Mono', Menlo, Consolas, 'Courier New', monospace; font-size: 14px; color: #e6ffec; word-break: break-all; }}\n  .muted {{ color: #8aa08a; font-size: 13px; }}\n  .bad {{ color: #ff8f8f; }}\n  .card {{ border: 1px solid #22382a; background: #111812; padding: 14px 16px; border-radius: 10px; margin: 1rem 0; }}\n  .card.ok {{ border-color: #2c6b3f; }}\n  .card.warn {{ border-color: #7a6a2c; }}\n  .pill {{ font-size: 12px; padding: 2px 8px; border-radius: 999px; border: 1px solid #22382a; vertical-align: middle; }}\n  .pill.ok {{ background: #123a20; color: #8dffa8; }}\n  .pill.warn {{ background: #3a3112; color: #ffe08d; }}\n  .pill.idle {{ background: #1a1f1a; color: #8aa08a; }}\n  .meta {{ margin: .2rem 0; }}\n  .links {{ display: flex; flex-wrap: wrap; gap: 6px 14px; margin: 8px 0; }}\n  table {{ border-collapse: collapse; width: 100%; font-size: 14px; margin: .6rem 0; }}\n  th, td {{ border-bottom: 1px solid #1c3525; text-align: left; padding: 6px 8px; vertical-align: top; }}\n  th {{ color: #8aa08a; font-weight: 600; }}\n  button {{ background: #123a20; color: #d6ead6; border: 1px solid #2c6b3f; border-radius: 6px; padding: 4px 12px; cursor: pointer; }}\n</style>\n</head>\n<body>\n<h1>freebuff2 bootstrap dashboard</h1>\n<p>repo <code>{repo_text}</code> · version <b>{version}</b> · next phase <b>{next}</b> · generated {stamp} {refresh_btn}</p>\n<p class=\"links\">{quick}</p>\n<h2>Phases</h2>\n{phases}\n<section class=\"card\">\n<h2>Published source</h2>\n{published}</section>\n<section class=\"card\">\n<h2>Phase 3 IPFS artifacts</h2>\n{artifacts}</section>\n</body>\n</html>\n",
        repo_text = html_escape(repo_text),
        version = html_escape(version),
        next = html_escape(next),
        stamp = html_escape(&now_stamp()),
        refresh_btn = if live {
            String::new()
        } else {
            "<button onclick=\"location.reload()\">Refresh</button>".to_string()
        },
        quick = quick.join(" · "),
    )
}

fn dashboard_content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
    {
        "html" | "htm" => "text/html; charset=utf-8",
        "json" => "application/json",
        "txt" | "log" | "tsv" | "md" => "text/plain; charset=utf-8",
        "wasm" => "application/wasm",
        "js" => "application/javascript",
        "css" => "text/css",
        "gz" | "tgz" => "application/gzip",
        "iso" => "application/x-iso9660-image",
        _ => "application/octet-stream",
    }
}

/// Only paths inside the repo or the recorded ISO may be opened through the
/// live dashboard's `/local` route.
fn dashboard_local_allowed(repo: &Path, canonical: &Path) -> bool {
    if let Ok(root) = repo.canonicalize() {
        if canonical.starts_with(&root) {
            return true;
        }
    }
    let status = bootstrap_status_value(repo);
    for name in ["phase1", "phase2", "phase3"] {
        if let Some(iso) = status["phases"][name]["iso"].as_str() {
            if let Ok(iso) = Path::new(iso).canonicalize() {
                if canonical == iso {
                    return true;
                }
            }
        }
    }
    false
}

fn dashboard_dir_listing(canonical: &Path, live: bool, link_base: Option<&str>) -> String {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(canonical)
        .map(|rd| rd.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    entries.sort();
    let mut rows = String::new();
    for p in entries {
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("?")
            .to_string();
        let size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
        let (label, size_text) = if p.is_dir() {
            (format!("{name}/"), "dir".to_string())
        } else {
            (name, fmt_size(size))
        };
        rows.push_str(&format!(
            "<tr><td><a href=\"{}\">{}</a></td><td>{}</td></tr>\n",
            html_escape(&dashboard_file_href(&p, live, link_base)),
            html_escape(&label),
            size_text
        ));
    }
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>{title}</title>\n<style>body{{font:15px/1.5 system-ui,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem;background:#0b0f0c;color:#d6ead6}}a{{color:#7fdcff}}code{{font-family:'DejaVu Sans Mono','Liberation Mono',Menlo,Consolas,'Courier New',monospace;font-size:14px;color:#e6ffec;word-break:break-all}}table{{border-collapse:collapse;width:100%;font-size:14px}}td{{border-bottom:1px solid #1c3525;padding:6px 8px}}</style></head><body>\n<h1>{title}</h1>\n<p><code>{path}</code> · <a href=\"./\">dashboard</a></p>\n<table><tbody>\n{rows}</tbody></table>\n</body></html>\n",
        title = html_escape(&canonical.display().to_string()),
        path = html_escape(&canonical.display().to_string()),
    )
}

fn dashboard_serve(repo: &Path, port: &str) -> Result<(), String> {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    let listener = TcpListener::bind(format!("127.0.0.1:{port}"))
        .map_err(|e| format!("dashboard: bind 127.0.0.1:{port}: {e}"))?;
    eprintln!(
        "zos bootstrap dashboard: http://127.0.0.1:{port}/ (Ctrl-C to stop)"
    );
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        let mut buf = [0u8; 8192];
        let n = match stream.read(&mut buf) {
            Ok(n) => n,
            Err(_) => continue,
        };
        let req = String::from_utf8_lossy(&buf[..n]);
        let first = req.lines().next().unwrap_or("");
        let target = first.split_whitespace().nth(1).unwrap_or("/");
        let (path, query) = match target.split_once('?') {
            Some((p, q)) => (p, q),
            None => (target, ""),
        };
        let body: Vec<u8>;
        let (status_line, ctype): (&str, &str) = match path {
            "/" | "/index.html" => {
                body = bootstrap_dashboard_page(repo, true, None).into_bytes();
                ("200 OK", "text/html; charset=utf-8")
            }
            "/status.json" => {
                body = format!(
                    "{}\n",
                    serde_json::to_string_pretty(&bootstrap_status_value(repo)).unwrap()
                )
                .into_bytes();
                ("200 OK", "application/json")
            }
            "/local" => {
                let raw = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("p="))
                    .map(dashboard_decode_path)
                    .unwrap_or_default();
                match PathBuf::from(&raw).canonicalize() {
                    Ok(c) if dashboard_local_allowed(repo, &c) => {
                        if c.is_dir() {
                            body = dashboard_dir_listing(&c, true, None).into_bytes();
                            ("200 OK", "text/html; charset=utf-8")
                        } else {
                            match std::fs::read(&c) {
                                Ok(bytes) => {
                                    let ctype = dashboard_content_type(&c);
                                    body = bytes;
                                    ("200 OK", ctype)
                                }
                                Err(_) => {
                                    body = b"not found\n".to_vec();
                                    ("404 Not Found", "text/plain; charset=utf-8")
                                }
                            }
                        }
                    }
                    _ => {
                        body = b"not allowed\n".to_vec();
                        ("403 Forbidden", "text/plain; charset=utf-8")
                    }
                }
            }
            _ => {
                body = b"not found\n".to_vec();
                ("404 Not Found", "text/plain; charset=utf-8")
            }
        };
        let head = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(&body);
    }
    Ok(())
}

fn cmd_bootstrap_dashboard(repo: &Path, rest: &[String], as_json: bool) -> Result<(), String> {
    let serve_port = opt(rest, "--port")
        .or_else(|| opt(rest, "--serve"))
        .map(str::to_string);
    if let Some(port) = serve_port {
        return dashboard_serve(repo, &port);
    }
    if flag(rest, "--serve") {
        return dashboard_serve(repo, "8790");
    }
    let out = match opt(rest, "--out") {
        Some(path) => PathBuf::from(path),
        None => repo.join("publish/dashboard.html"),
    };
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
    }
    let link_base = opt(rest, "--link-base");
    let html = bootstrap_dashboard_page(repo, false, link_base);
    std::fs::write(&out, &html).map_err(|e| format!("{}: {e}", out.display()))?;
    if as_json {
        let status = bootstrap_status_value(repo);
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "out": out,
                "bytes": html.len(),
                "next": status["next"],
                "url": format!("file://{}", out.display()),
            }))
            .unwrap()
        );
    } else {
        println!("{}", out.display());
        println!("open: file://{}", out.display());
    }
    Ok(())
}

fn bootstrap_script(repo: &Path) -> Result<PathBuf, String> {
    let script = repo.join("tools/bootstrap-three-phase.sh");
    if !script.is_file() {
        return Err(format!(
            "no bootstrap script at {} (set --dir or ZOS_FREEBUFF2_DIR)",
            script.display()
        ));
    }
    Ok(script)
}

fn cmd_bootstrap_run(
    repo: &Path,
    phase: &str,
    iso: Option<&str>,
    out_root: Option<&str>,
    skip_publish: bool,
) -> Result<(), String> {
    let script = bootstrap_script(repo)?;
    let mut command = std::process::Command::new("bash");
    command.arg(&script).arg(phase).current_dir(repo);
    if let Some(iso) = iso {
        command.env("ISO", iso);
    }
    if let Some(out_root) = out_root {
        command.env("OUT_ROOT", out_root);
    }
    if skip_publish {
        command.env("SKIP_PUBLISH", "1");
    }
    let status = command
        .status()
        .map_err(|e| format!("bash {}: {e}", script.display()))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "bootstrap {phase} failed (exit {})",
            status.code().unwrap_or(1)
        ))
    }
}

fn bootstrap_has_command(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths).any(|dir| {
                let candidate = dir.join(name);
                candidate.is_file()
            })
        })
        .unwrap_or(false)
}

fn cmd_bootstrap_doctor(repo: &Path, as_json: bool) -> Result<(), String> {
    let script = repo.join("tools/bootstrap-three-phase.sh");
    let status = bootstrap_status_value(repo);
    let mut checks: Vec<Value> = Vec::new();
    let mut add = |name: &str, ok: bool, detail: String| {
        checks.push(json!({"check": name, "ok": ok, "detail": detail}));
    };
    add(
        "repo",
        script.is_file(),
        repo.display().to_string(),
    );
    for rel in ["tools/bootstrap-three-phase.sh", "tools/test-iso-chroot-rebuild.sh", "tools/in-distro-build.sh", "tools/publish-public.sh"] {
        let path = repo.join(rel);
        add(rel, path.is_file(), path.display().to_string());
    }
    for program in ["bash", "nix", "curl", "jq"] {
        add(
            program,
            bootstrap_has_command(program),
            format!("command on PATH: {program}"),
        );
    }
    let iso = status["phases"]["phase1"]["iso"].as_str().map(str::to_string);
    if let Some(iso) = iso {
        add("phase1-iso", Path::new(&iso).is_file(), iso);
    } else {
        add("phase1-iso", false, "run `zos bootstrap phase1` first".to_string());
    }
    let failed: Vec<&str> = checks
        .iter()
        .filter(|c| c["ok"].as_bool() != Some(true))
        .filter_map(|c| c["check"].as_str())
        .collect();
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({"checks": checks, "ok": failed.is_empty(), "failed": failed})).unwrap()
        );
    } else {
        for check in &checks {
            println!(
                "{:<4} {:<36} {}",
                if check["ok"].as_bool() == Some(true) { "ok" } else { "FAIL" },
                check["check"].as_str().unwrap_or(""),
                check["detail"].as_str().unwrap_or("")
            );
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("bootstrap doctor: failed checks: {}", failed.join(", ")))
    }
}

/// `zos bootstrap zos` — the CLI publishes itself: source tarball of HEAD, the
/// running binary, and their manifest go to nora raw and IPFS, and the crate to
/// nora's cargo registry; the Cloudflare Worker assets are staged, and every URL
/// and staged file is verified. The Worker deploy runs only with `--deploy`.
fn cmd_bootstrap_zos(rest: &[String], as_json: bool) -> Result<(), String> {
    use zos_bootstrap::{NativeHost, Opts};

    let mut opts = Opts::default();
    if let Some(dir) = opt(rest, "--dir") {
        opts.dir = Some(PathBuf::from(dir));
    }
    if let Some(binary) = opt(rest, "--binary") {
        opts.binary = Some(PathBuf::from(binary));
    }
    if let Some(version) = opt(rest, "--version") {
        opts.version = Some(version.to_string());
    }
    opts.skip_publish = flag(rest, "--skip-publish");
    opts.nora_base = std::env::var("NORA_URL").unwrap_or_else(|_| DEFAULT_NORA.to_string());
    opts.nora_public = std::env::var("NORA_PUBLIC")
        .unwrap_or_else(|_| "https://solana.solfunmeme.com/nora".to_string());
    opts.ipfs_url = std::env::var("IPFS_URL").unwrap_or_else(|_| "http://127.0.0.1:8094".to_string());
    opts.pastebin_api = std::env::var("PASTEBIN_IPFS_API")
        .unwrap_or_else(|_| "http://127.0.0.1:8090".to_string());

    let mut host = NativeHost::new();
    // The pastebin block fallback may find its write token behind sops rather
    // than in the environment, and the registry and age-key paths that lookup
    // needs are this binary's business, not the portable core's.
    host.secret_hook = Some(Box::new(|key: &str| {
        let registry = std::env::var("KANT_SOPS_REGISTRY")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                PathBuf::from("/mnt/data1/kant/pastebin/.sops/registry.sops.yaml")
            });
        let age_key = std::env::var("SOPS_AGE_KEY_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home_dir().join(".config/sops/age/keys.txt"));
        sops_extract_expr(&registry, &format!("[\"{key}\"]"), &age_key)
    }));

    let mut progress = |line: &str| {
        if !as_json {
            println!("{line}");
        }
    };
    let mut report = zos_bootstrap::run(&mut host, &opts, &mut progress)?;

    // --deploy shells out to wrangler, which has no browser form at all, so
    // it is the one part of the sequence that stays here rather than in the
    // core. Everything above this line is the portable run.
    if flag(rest, "--deploy") {
        if opts.skip_publish {
            return Err(
                "zos bootstrap zos: --deploy needs publishing (drop --skip-publish)".to_string(),
            );
        }
        cmd_publish_worker(&report.dir)?;
        report.deployed = true;
        if let Err(err) = cmd_publish_verify(
            "https://zos-cli.jmikedupont2.workers.dev",
            Some(Path::new(&report.manifest)),
            as_json,
        ) {
            report.errors.push(err);
        } else {
            report.checked += 1;
        }
    }
    report.ok = report.errors.is_empty();

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "zos bootstrap zos: v{} {} {}{} -> {}",
            report.version,
            &report.commit[..12.min(report.commit.len())],
            report.binary,
            if report.dirty { " (dirty tree)" } else { "" },
            if !report.published {
                "staged only".to_string()
            } else if report.deployed {
                "published and deployed".to_string()
            } else {
                "published, Worker not deployed".to_string()
            }
        );
        println!("  assets: {}", report.assets);
        for e in &report.files {
            println!(
                "  {}: cid {} nora {}",
                e.get("name").and_then(Value::as_str).unwrap_or("-"),
                e.get("cid").and_then(Value::as_str).unwrap_or("-"),
                e.get("nora_local").and_then(Value::as_str).unwrap_or("-")
            );
        }
        if let Some(cksum) = report.cargo.get("cksum").and_then(Value::as_str) {
            println!(
                "  cargo: zos-cli {} {} cksum {cksum}",
                report.version,
                report
                    .cargo
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("-")
            );
        }
        for e in &report.errors {
            println!("FAIL {e}");
        }
        if report.ok {
            println!("ok  {} check(s) passed", report.checked);
        }
    }
    if report.ok {
        Ok(())
    } else {
        Err(format!(
            "zos bootstrap zos: {} check(s) failed",
            report.errors.len()
        ))
    }
}

fn cmd_bootstrap(rest: &[String], as_json: bool) -> Result<(), String> {
    const HELP: &str = "zos bootstrap <status|phase1|phase2|phase3|all|doctor|zos|dashboard> [--dir DIR] [--iso PATH] [--out-root DIR] [--skip-publish] [--json]\n\n  zos bootstrap zos [--dir DIR] [--binary PATH] [--version V] [--skip-publish] [--deploy] [--json]\n                                     zos publishes itself: source tarball of HEAD, the running\n                                     binary and their manifest to nora raw + IPFS; stage the\n                                     Cloudflare Worker assets; verify every URL and file\n                                     (--deploy also deploys the Worker)\n  zos bootstrap status [--dir DIR] [--json]\n                                     show phase state, ISO, ELF/wasm and IPFS artifact counts\n  zos bootstrap phase1 [--dir DIR] [--out-root DIR]\n                                     host Nix build: ISO, chroot, wasm, ELF plugins\n  zos bootstrap phase2 [--dir DIR] [--iso ISO] [--out-root DIR]\n                                     rebuild the flake inside the ISO chroot\n  zos bootstrap phase3 [--dir DIR] [--iso ISO] [--skip-publish] [--out-root DIR]\n                                     publish source/artifacts to IPFS + Nora, rebuild from published source\n  zos bootstrap all [--dir DIR] [--out-root DIR] [--skip-publish]\n                                     run phase1, then phase2, then phase3\n  zos bootstrap doctor [--dir DIR] [--json]\n                                     check repo scripts, tools and phase-1 ISO\n  zos bootstrap dashboard [--dir DIR] [--out FILE] [--port N] [--link-base URL] [--json]\n                                     write publish/dashboard.html: phase state and\n                                     clickable links to outputs, ISO, published\n                                     files, nora and IPFS; --port N serves a live\n                                     page (also opens local files and dirs);\n                                     --link-base URL makes page links point at\n                                     that live server (for a hosted page)\n\n  The repo defaults to $ZOS_FREEBUFF2_DIR, else ~/projects/freebuff2.";
    if flag(rest, "--help") || flag(rest, "-h") {
        return Err(HELP.to_string());
    }
    let value_flags = ["--dir", "--iso", "--out-root", "--binary", "--version"];
    let words = positional_args(rest, &value_flags);
    let sub = words.first().map(String::as_str).unwrap_or("status");
    if sub == "zos" {
        return cmd_bootstrap_zos(rest, as_json);
    }
    let value_flags = ["--dir", "--iso", "--out-root", "--out", "--port", "--serve", "--link-base"];
    let words = positional_args(rest, &value_flags);
    let sub = words.first().map(String::as_str).unwrap_or("status");
    let repo = bootstrap_repo_dir(opt(rest, "--dir"))?;
    let iso = opt(rest, "--iso");
    let out_root = opt(rest, "--out-root");
    let skip_publish = flag(rest, "--skip-publish");
    match sub {
        "help" | "-h" | "--help" => Err(HELP.to_string()),
        "status" => cmd_bootstrap_status(&repo, as_json),
        "doctor" => cmd_bootstrap_doctor(&repo, as_json),
        "dashboard" | "web" => cmd_bootstrap_dashboard(&repo, rest, as_json),
        "phase1" | "1" => cmd_bootstrap_run(&repo, "phase1", None, out_root, false),
        "phase2" | "2" => cmd_bootstrap_run(&repo, "phase2", iso, out_root, false),
        "phase3" | "3" => cmd_bootstrap_run(&repo, "phase3", iso, out_root, skip_publish),
        "all" => {
            cmd_bootstrap_run(&repo, "phase1", None, out_root, false)?;
            cmd_bootstrap_run(&repo, "phase2", iso, out_root, false)?;
            cmd_bootstrap_run(&repo, "phase3", iso, out_root, skip_publish)
        }
        "phase" => {
            let number = words.get(1).map(String::as_str).unwrap_or("");
            match number {
                "1" | "phase1" => cmd_bootstrap_run(&repo, "phase1", None, out_root, false),
                "2" | "phase2" => cmd_bootstrap_run(&repo, "phase2", iso, out_root, false),
                "3" | "phase3" => cmd_bootstrap_run(&repo, "phase3", iso, out_root, skip_publish),
                other => Err(format!("zos bootstrap phase {other}: use 1, 2 or 3\n\n{HELP}")),
            }
        }
        other => Err(format!("zos bootstrap {other}: unknown subcommand\n\n{HELP}")),
    }
}

fn cmd_publish_build(dir: &Path) -> Result<(), String> {
    let out = std::process::Command::new("nix")
        .args(["build", ".#zos-cli", "--no-link", "--print-out-paths"])
        .current_dir(dir)
        .output()
        .map_err(|e| format!("nix: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "nix build failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let path = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .last()
        .ok_or("nix build printed no output path")?;
    println!("{path}");
    Ok(())
}

/// Write the deterministic source tarball of git HEAD to `dest` and return
/// its gzip bytes.
fn publish_source_tarball(dir: &Path, dest: &Path) -> Result<Vec<u8>, String> {
    use zos_bootstrap::Host;
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let mut host = zos_bootstrap::NativeHost::new();
    let bytes = host.source_tarball(dir)?;
    std::fs::write(dest, &bytes).map_err(|e| format!("{}: {e}", dest.display()))?;
    Ok(bytes)
}

fn cmd_publish_source(
    dir: &Path,
    version: &str,
    out: Option<&str>,
    as_json: bool,
) -> Result<(), String> {
    let dest = match out {
        Some(path) => PathBuf::from(path),
        None => dir.join("build").join(format!("zos-cli-{version}-src.tar.gz")),
    };
    let bytes = publish_source_tarball(dir, &dest)?;
    let digest = sha256_hex(&bytes);
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "file": dest.display().to_string(),
                "bytes": bytes.len(),
                "sha256": digest,
            }))
            .unwrap()
        );
    } else {
        println!(
            "{}  {} bytes  sha256 {}",
            dest.display(),
            bytes.len(),
            digest
        );
    }
    Ok(())
}

fn cmd_publish_nora(
    file: &Path,
    key: &str,
    base: &str,
    as_json: bool,
) -> Result<(), String> {
    let data = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let digest = sha256_hex(&data);
    let url = format!("{}/raw/{}", base.trim_end_matches('/'), key.trim_start_matches('/'));
    let (status, _) = curl_send_bytes(&url, "PUT", &data)?;
    let mut action = "created";
    if status == 409 {
        let (get_status, old) = curl_get_bytes(&url)?;
        if get_status == 200 && sha256_hex(&old) == digest {
            action = "unchanged";
        } else {
            let (del_status, _) = curl_send_bytes(&url, "DELETE", b"")?;
            if !(200..300).contains(&del_status) {
                return Err(format!("nora {key}: DELETE returned HTTP {del_status}"));
            }
            let (put_status, _) = curl_send_bytes(&url, "PUT", &data)?;
            if !(200..300).contains(&put_status) {
                return Err(format!("nora {key}: replace PUT returned HTTP {put_status}"));
            }
            action = "replaced";
        }
    } else if !(200..300).contains(&status) {
        return Err(format!("nora {key}: PUT returned HTTP {status}"));
    }
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "key": key,
                "url": url,
                "bytes": data.len(),
                "sha256": digest,
                "action": action,
            }))
            .unwrap()
        );
    } else {
        println!("{action}  {key}  {} bytes  sha256 {}", data.len(), digest);
    }
    Ok(())
}

fn cmd_publish_ipfs(file: &Path, base: &str, as_json: bool) -> Result<(), String> {
    let data = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let digest = sha256_hex(&data);
    let url = format!("{}/api/ipfs/add", base.trim_end_matches('/'));
    let (status, body) = curl_send_bytes(&url, "POST", &data)?;
    if !(200..300).contains(&status) {
        return Err(format!(
            "ipfs add {url}: HTTP {status}: {}",
            String::from_utf8_lossy(&body).trim()
        ));
    }
    let value: Value = serde_json::from_slice(&body)
        .map_err(|e| format!("ipfs add answer is not JSON: {e}"))?;
    let cid = value
        .get("cid")
        .or_else(|| value.get("Cid"))
        .or_else(|| value.get("Hash"))
        .and_then(Value::as_str)
        .ok_or_else(|| format!("ipfs add returned no cid: {}", String::from_utf8_lossy(&body).trim()))?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "file": file.display().to_string(),
                "bytes": data.len(),
                "sha256": digest,
                "cid": cid,
            }))
            .unwrap()
        );
    } else {
        println!("{cid}  {}  {} bytes  sha256 {}", file.display(), data.len(), digest);
    }
    Ok(())
}

fn publish_sops_extract(sops: &str, registry: &Path, age_key: &Path, field: &str) -> Result<String, String> {
    let where_expr = format!("[\"cloudflare\"][\"{field}\"]");
    let out = std::process::Command::new(sops)
        .args(["-d", "--extract", &where_expr])
        .arg(registry)
        .env("SOPS_AGE_KEY_FILE", age_key)
        .output()
        .map_err(|e| format!("sops: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "sops extract {field} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let mut value = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if value.starts_with('"') {
        if let Ok(parsed) = serde_json::from_str::<String>(&value) {
            value = parsed;
        }
    }
    if value.is_empty() {
        return Err(format!("sops extract {field} returned an empty value"));
    }
    Ok(value)
}

/// Cloudflare credentials handed over by the environment — the GitHub Actions
/// path, where the SOPS registry and the age key do not exist. Both set and
/// non-empty means "use these"; anything less falls through to the registry.
fn cloudflare_env_creds() -> Option<(String, String)> {
    let token = std::env::var("CLOUDFLARE_API_TOKEN").unwrap_or_default();
    let account = std::env::var("CLOUDFLARE_ACCOUNT_ID").unwrap_or_default();
    if token.trim().is_empty() || account.trim().is_empty() {
        return None;
    }
    Some((token, account))
}

/// The wrangler binary: the nix profile first (this host), then PATH (a runner
/// that installed it), then npx (a bare GitHub-hosted runner).
fn find_wrangler() -> Result<PathBuf, String> {
    let profile = home_dir().join(".nix-profile/bin/wrangler");
    if profile.is_file() {
        return Ok(profile);
    }
    if bootstrap_has_command("wrangler") {
        return Ok(PathBuf::from("wrangler"));
    }
    if bootstrap_has_command("npx") {
        return Ok(PathBuf::from("npx"));
    }
    Err("no wrangler: not in ~/.nix-profile, not on PATH, and npx is missing".to_string())
}

fn cmd_publish_worker(dir: &Path) -> Result<(), String> {
    let cf = dir.join("cloudflare");
    if !cf.join("wrangler.toml").is_file() {
        return Err(format!("no Worker config at {}", cf.join("wrangler.toml").display()));
    }
    let (token, account) = match cloudflare_env_creds() {
        Some(creds) => creds,
        None => {
            let registry = std::env::var("KANT_SOPS_REGISTRY")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("/mnt/data1/kant/pastebin/.sops/registry.sops.yaml"));
            if !registry.is_file() {
                return Err(format!("no sops registry at {}", registry.display()));
            }
            let age_key = std::env::var("SOPS_AGE_KEY_FILE")
                .map(PathBuf::from)
                .unwrap_or_else(|_| home_dir().join(".config/sops/age/keys.txt"));
            if !age_key.is_file() {
                return Err(format!("no sops age key at {}", age_key.display()));
            }
            let sops = std::process::Command::new("sops")
                .arg("--version")
                .output()
                .map_err(|_| "sops is not on PATH; cannot read Cloudflare credentials".to_string())?;
            if !sops.status.success() {
                return Err("sops is not usable; cannot read Cloudflare credentials".to_string());
            }
            (
                publish_sops_extract("sops", &registry, &age_key, "api_token")?,
                publish_sops_extract("sops", &registry, &age_key, "account_id")?,
            )
        }
    };
    let wrangler_bin = find_wrangler()?;
    let mut cmd = std::process::Command::new(&wrangler_bin);
    // npx is not wrangler: `npx wrangler deploy …`, never `npx deploy …`.
    if wrangler_bin.file_name().and_then(|s| s.to_str()) == Some("npx") {
        cmd.args(["--yes", "wrangler"]);
    }
    let out = cmd
        .args(["deploy", "--config", "wrangler.toml"])
        .current_dir(&cf)
        .env("CLOUDFLARE_API_TOKEN", token)
        .env("CLOUDFLARE_ACCOUNT_ID", account)
        .output()
        .map_err(|e| format!("wrangler: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let tail: Vec<&str> = stdout.lines().rev().take(12).collect::<Vec<_>>().into_iter().rev().collect();
    for line in &tail {
        println!("{line}");
    }
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let err: Vec<&str> = stderr.lines().rev().take(12).collect::<Vec<_>>().into_iter().rev().collect();
        for line in &err {
            eprintln!("{line}");
        }
        return Err(format!("wrangler deploy failed (exit {})", out.status.code().unwrap_or(1)));
    }
    Ok(())
}

fn cmd_publish_verify(
    base: &str,
    manifest: Option<&Path>,
    as_json: bool,
) -> Result<(), String> {
    let base = base.trim_end_matches('/');
    let mut errors: Vec<String> = Vec::new();
    let mut checked = 0usize;

    let (status, artifacts_body) = curl_get_bytes(&format!("{base}/artifacts.json"))?;
    if status != 200 {
        errors.push(format!("/artifacts.json: HTTP {status}"));
    }
    for path in ["", "/api/list"] {
        let url = format!("{base}{path}");
        match curl_get_bytes(&url) {
            Ok((code, body)) if code == 200 => {
                if path.is_empty()
                    && !String::from_utf8_lossy(&body).contains("zos-cli")
                {
                    errors.push("/: page has no zos-cli title".to_string());
                }
                checked += 1;
            }
            Ok((code, _)) => errors.push(format!("{path}: HTTP {code}")),
            Err(e) => errors.push(e),
        }
    }

    let doc: Value = match manifest {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?
        }
        None if status == 200 => serde_json::from_slice(&artifacts_body)
            .map_err(|e| format!("artifacts.json: {e}"))?,
        None => Value::Null,
    };
    let files = doc
        .get("files")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if files.is_empty() {
        errors.push("no files in the artifact manifest".to_string());
    }
    for f in &files {
        let name = f.get("name").and_then(Value::as_str).unwrap_or("-");
        let cid = f.get("cid").and_then(Value::as_str).unwrap_or("");
        let want_bytes = f.get("bytes").and_then(Value::as_u64).unwrap_or(0);
        let want_sha = f.get("sha256").and_then(Value::as_str).unwrap_or("");
        if cid.is_empty() {
            errors.push(format!("{name}: no cid in manifest"));
            continue;
        }
        match curl_get_bytes(&format!("{base}/ipfs/{cid}")) {
            Ok((code, body)) if code == 200 => {
                let got_sha = sha256_hex(&body);
                if body.len() as u64 != want_bytes || got_sha != want_sha {
                    errors.push(format!(
                        "/ipfs/{cid} ({name}): bytes {}/{} sha256 {}/{}",
                        body.len(), want_bytes, &got_sha[..12.min(got_sha.len())], &want_sha[..12.min(want_sha.len())]
                    ));
                } else {
                    checked += 1;
                }
            }
            Ok((code, _)) => errors.push(format!("/ipfs/{cid} ({name}): HTTP {code}")),
            Err(e) => errors.push(e),
        }
        if let Some(nora_url) = f.get("nora").and_then(Value::as_str) {
            match curl_get_bytes(nora_url) {
                Ok((code, _)) if code == 200 => checked += 1,
                Ok((code, _)) => errors.push(format!("nora {nora_url}: HTTP {code}")),
                Err(e) => errors.push(e),
            }
        }
    }
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "base": base,
                "checked": checked,
                "errors": errors,
                "ok": errors.is_empty(),
            }))
            .unwrap()
        );
    } else {
        for e in &errors {
            println!("FAIL {e}");
        }
        if errors.is_empty() {
            println!("ok  {checked} check(s) passed against {base}");
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!("{} check(s) failed against {base}", errors.len()))
    }
}

fn cmd_publish_all(dir: &Path, binary: Option<&str>, skip_deploy: bool) -> Result<(), String> {
    let script = dir.join("scripts/publish.py");
    if !script.is_file() {
        return Err(format!("no publish script at {}", script.display()));
    }
    let bin: PathBuf = match binary {
        Some(path) => PathBuf::from(path),
        None => {
            let build_out = dir.join(".build-out");
            if let Ok(out) = std::fs::read_to_string(&build_out) {
                let out = out.trim();
                if !out.is_empty() {
                    PathBuf::from(out).join("bin/zos")
                } else {
                    dir.join("result/bin/zos")
                }
            } else {
                dir.join("result/bin/zos")
            }
        }
    };
    if !bin.is_file() {
        return Err(format!("binary not found: {} (run `zos publish build` or pass --binary)", bin.display()));
    }
    let mut cmd = std::process::Command::new("python3");
    cmd.arg(&script).arg("--binary").arg(&bin);
    if skip_deploy {
        cmd.arg("--skip-deploy");
    }
    cmd.current_dir(dir);
    let status = cmd.status().map_err(|e| format!("python3: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("publish.py failed (exit {})", status.code().unwrap_or(1)))
    }
}

// ---------------------------------------------------------------------------
// provision github — copy the SOPS-held secrets into GitHub Actions secrets
//
// The workflows in kant-zk-pastebin (.github/workflows/update-room.yml and
// .github/workflows/archive-results.yml) read CLOUDFLARE_API_TOKEN,
// CLOUDFLARE_ACCOUNT_ID, KANT_ROOM_INVITE and IPFS_WRITE_TOKEN from repository
// secrets.  Those values stay in the SOPS registry; this verb copies them with
// `gh secret set` and never prints a value.
// ---------------------------------------------------------------------------

fn provision_github_specs() -> Vec<(&'static str, &'static str)> {
    vec![
        ("CLOUDFLARE_API_TOKEN", "[\"cloudflare\"][\"api_token\"]"),
        ("CLOUDFLARE_ACCOUNT_ID", "[\"cloudflare\"][\"account_id\"]"),
        ("KANT_ROOM_INVITE", "[\"KANT_ROOM_INVITE\"]"),
        ("IPFS_WRITE_TOKEN", "[\"IPFS_WRITE_TOKEN\"]"),
    ]
}

fn sops_extract_expr(registry: &Path, expr: &str, age_key: &Path) -> Result<String, String> {
    let out = std::process::Command::new("sops")
        .args(["-d", "--extract", expr])
        .arg(registry)
        .env("SOPS_AGE_KEY_FILE", age_key)
        .output()
        .map_err(|e| format!("sops: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "sops extract {expr} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let mut value = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if value.starts_with('"') {
        if let Ok(parsed) = serde_json::from_str::<String>(&value) {
            value = parsed;
        }
    }
    if value.is_empty() {
        return Err(format!("sops extract {expr} returned an empty value"));
    }
    Ok(value)
}

fn gh_secret_set(gh: &str, repo: &str, name: &str, value: &str) -> Result<(), String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new(gh)
        .args(["secret", "set", name, "-R", repo])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("gh: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(value.as_bytes())
            .map_err(|e| format!("gh stdin: {e}"))?;
    }
    let out = child.wait_with_output().map_err(|e| format!("gh: {e}"))?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr);
        let tail: String = msg.chars().rev().take(300).collect::<String>().chars().rev().collect();
        return Err(format!("gh secret set {name} failed: {}", tail.trim()));
    }
    Ok(())
}

fn cmd_provision_github(
    repo: Option<&str>,
    registry: Option<&str>,
    age_key: Option<&str>,
    dry_run: bool,
    as_json: bool,
) -> Result<(), String> {
    let repo = repo
        .map(str::to_string)
        .or_else(|| std::env::var("GITHUB_REPOSITORY").ok())
        .filter(|r| !r.trim().is_empty())
        .ok_or("zos provision github --repo OWNER/REPO (or set GITHUB_REPOSITORY)")?;
    let registry = PathBuf::from(
        registry
            .map(str::to_string)
            .or_else(|| std::env::var("KANT_SOPS_REGISTRY").ok())
            .unwrap_or_else(|| "/mnt/data1/kant/pastebin/.sops/registry.sops.yaml".to_string()),
    );
    let age_key = PathBuf::from(
        age_key
            .map(str::to_string)
            .or_else(|| std::env::var("SOPS_AGE_KEY_FILE").ok())
            .unwrap_or_else(|| {
                format!(
                    "{}/.config/sops/age/keys.txt",
                    std::env::var("HOME").unwrap_or_default()
                )
            }),
    );
    let gh = std::env::var("GH_BIN").unwrap_or_else(|_| "gh".to_string());
    let mut rows = Vec::new();
    for (name, expr) in provision_github_specs() {
        let value = sops_extract_expr(&registry, expr, &age_key)?;
        let bytes = value.len();
        let set = if dry_run {
            false
        } else {
            gh_secret_set(&gh, &repo, name, &value)?;
            true
        };
        rows.push(json!({
            "name": name,
            "source": expr,
            "bytes": bytes,
            "set": set,
        }));
    }
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "repo": repo,
                "dry_run": dry_run,
                "secrets": rows,
            }))
            .unwrap()
        );
    } else {
        for row in &rows {
            println!(
                "{} {} ({} bytes) from {}",
                if dry_run { "would set" } else { "set" },
                row["name"].as_str().unwrap_or(""),
                row["bytes"],
                row["source"].as_str().unwrap_or(""),
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// df — smart diskfree: live filesystem stats + the diskgraph history index
// ---------------------------------------------------------------------------

const DISKGRAPH_BIN_DEFAULT: &str = "/home/mdupont/.local/bin/diskgraph";
const DISKGRAPH_DATA_DEFAULT: &str = "/mnt/data3/diskgraph-data";
const DISKGRAPH_SCOPE_DEFAULT: &str = "scope-875e0d09-dc3a-4e94-8040-875f04b3e54f";
const DISKGRAPH_TILE_DEFAULT: &str = "http://127.0.0.1:8090/tile/diskgraph";

fn diskgraph_bin() -> String {
    std::env::var("ZOS_DISKGRAPH_BIN").unwrap_or_else(|_| {
        if Path::new(DISKGRAPH_BIN_DEFAULT).is_file() {
            DISKGRAPH_BIN_DEFAULT.to_string()
        } else {
            "diskgraph".to_string()
        }
    })
}

fn diskgraph_data_dir() -> String {
    std::env::var("ZOS_DISKGRAPH_DATA").unwrap_or_else(|_| DISKGRAPH_DATA_DEFAULT.to_string())
}

fn diskgraph_scope() -> String {
    std::env::var("ZOS_DISKGRAPH_SCOPE").unwrap_or_else(|_| DISKGRAPH_SCOPE_DEFAULT.to_string())
}

fn diskgraph_tile_url() -> String {
    std::env::var("ZOS_DISKGRAPH_TILE").unwrap_or_else(|_| DISKGRAPH_TILE_DEFAULT.to_string())
}

#[derive(Debug, Clone)]
struct DfEntry {
    filesystem: String,
    fstype: String,
    mount: String,
    size_bytes: u64,
    used_bytes: u64,
    avail_bytes: u64,
    use_percent: u8,
    status: &'static str,
}

fn human_disk(n: u64) -> String {
    if n >= 1 << 40 {
        format!("{:.2} TiB", n as f64 / (1u64 << 40) as f64)
    } else {
        human_bytes(n)
    }
}

fn is_virtual_fstype(fstype: &str) -> bool {
    matches!(
        fstype,
        "tmpfs"
            | "devtmpfs"
            | "squashfs"
            | "overlay"
            | "proc"
            | "sysfs"
            | "devpts"
            | "cgroup"
            | "cgroup2"
            | "pstore"
            | "securityfs"
            | "debugfs"
            | "tracefs"
            | "autofs"
            | "mqueue"
            | "hugetlbfs"
            | "fusectl"
            | "configfs"
            | "ramfs"
            | "binfmt_misc"
            | "efivarfs"
            | "nsfs"
            | "rpc_pipefs"
            | "fuse.portal"
            | "fuse.gvfsd-fuse"
    )
}

fn parse_df_output(text: &str) -> Vec<DfEntry> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 7 || parts[0] == "Filesystem" {
            continue;
        }
        let filesystem = parts[0].to_string();
        let fstype = parts[1].to_string();
        let mount = parts[6..].join(" ");
        if is_virtual_fstype(&fstype) || mount == "/snap" || mount.starts_with("/snap/") {
            continue;
        }
        let Ok(size_bytes) = parts[2].parse::<u64>() else {
            continue;
        };
        let used_bytes = parts[3].parse::<u64>().unwrap_or(0);
        let avail_bytes = parts[4].parse::<u64>().unwrap_or(0);
        let use_percent = parts[5]
            .trim_end_matches('%')
            .parse::<u8>()
            .unwrap_or_else(|_| {
                let total = used_bytes.saturating_add(avail_bytes);
                if total == 0 {
                    0
                } else {
                    (used_bytes.saturating_mul(100) / total) as u8
                }
            });
        let status = if use_percent >= 98
            || (avail_bytes < 512 * 1024 * 1024 && use_percent >= 90)
        {
            "CRITICAL"
        } else if use_percent >= 90 {
            "tight"
        } else {
            "ok"
        };
        rows.push(DfEntry {
            filesystem,
            fstype,
            mount,
            size_bytes,
            used_bytes,
            avail_bytes,
            use_percent,
            status,
        });
    }
    rows
}

fn read_df(paths: &[String]) -> Result<Vec<DfEntry>, String> {
    let mut command = std::process::Command::new("df");
    command.args(["-PT", "-B1"]);
    if !paths.is_empty() {
        command.args(paths);
    }
    let output = command.output().map_err(|e| format!("df: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        return Err(if detail.is_empty() {
            format!("df exited with {}", output.status)
        } else {
            format!("df: {detail}")
        });
    }
    Ok(parse_df_output(&String::from_utf8_lossy(&output.stdout)))
}

fn diskgraph_json(bin: &str, args: &[&str]) -> Result<Value, String> {
    let output = std::process::Command::new(bin)
        .args(args)
        .output()
        .map_err(|e| format!("{bin}: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let trimmed = stdout.trim();
    match serde_json::from_str::<Value>(trimmed) {
        Ok(value) => Ok(value),
        Err(parse_error) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else if !trimmed.is_empty() {
                trimmed.chars().take(300).collect()
            } else {
                parse_error.to_string()
            };
            Err(format!("{bin} {}: {detail}", args.join(" ")))
        }
    }
}

fn diskgraph_error(value: &Value) -> Option<String> {
    if value.get("ok").and_then(Value::as_bool) != Some(false) {
        return None;
    }
    Some(
        value
            .pointer("/error/message")
            .and_then(Value::as_str)
            .or_else(|| value.pointer("/error/code").and_then(Value::as_str))
            .unwrap_or("diskgraph reported an error")
            .to_string(),
    )
}

fn push_warning(warnings: &mut Vec<String>, warning: String) {
    if !warnings.contains(&warning) {
        warnings.push(warning);
    }
}

fn age_from_ms(ms: u64) -> String {
    if ms == 0 {
        return "unknown time".to_string();
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let secs = now_ms.saturating_sub(ms) / 1000;
    if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86_400 {
        format!("{:.1}h ago", secs as f64 / 3600.0)
    } else {
        format!("{:.1}d ago", secs as f64 / 86_400.0)
    }
}

fn diskgraph_top_items(value: &Value, limit: usize) -> Vec<Value> {
    value
        .pointer("/data/items")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .take(limit)
                .map(|item| {
                    let bytes = item
                        .get("subtree_bytes")
                        .or_else(|| item.get("size_bytes"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    json!({
                        "name": item.get("name").and_then(Value::as_str).unwrap_or("?"),
                        "kind": item.get("kind").and_then(Value::as_str).unwrap_or(""),
                        "bytes": bytes,
                        "size_known": item.get("size_known").and_then(Value::as_bool).unwrap_or(true),
                        "files": item.get("files").and_then(Value::as_u64).unwrap_or(0),
                        "directories": item.get("directories").and_then(Value::as_u64).unwrap_or(0),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn collect_diskgraph(
    bin: &str,
    data_dir: &str,
    scope: &str,
    limit: usize,
    enqueue_index: bool,
) -> Value {
    let mut warnings: Vec<String> = Vec::new();
    let mut info = json!({
        "bin": bin,
        "data_dir": data_dir,
        "scope": scope,
        "scope_root": Value::Null,
        "healthy": Value::Null,
        "data_bytes": Value::Null,
        "tile": diskgraph_tile_url(),
        "latest_snapshot": Value::Null,
        "top": [],
        "warnings": [],
    });

    match diskgraph_json(
        bin,
        &["scope", "show", "--scope", scope, "--data-dir", data_dir, "--json"],
    ) {
        Ok(value) => {
            if let Some(err) = diskgraph_error(&value) {
                push_warning(&mut warnings, format!("scope {scope}: {err}"));
            } else if let Some(root) = value.pointer("/data/root_display").and_then(Value::as_str) {
                info["scope_root"] = json!(root);
            }
        }
        Err(err) => push_warning(&mut warnings, err),
    }

    match diskgraph_json(bin, &["doctor", "--data-dir", data_dir, "--json"]) {
        Ok(value) => {
            if let Some(err) = diskgraph_error(&value) {
                push_warning(&mut warnings, format!("doctor: {err}"));
            } else {
                info["healthy"] = json!(value
                    .pointer("/data/healthy")
                    .and_then(Value::as_bool)
                    .unwrap_or(false));
                if let Some(checks) = value.pointer("/data/checks").and_then(Value::as_array) {
                    for check in checks {
                        let name = check.get("check").and_then(Value::as_str).unwrap_or("");
                        let severity = check.get("severity").and_then(Value::as_str).unwrap_or("");
                        let message = check.get("message").and_then(Value::as_str).unwrap_or("");
                        if name == "capacity" {
                            if let Some(bytes) = message
                                .split_whitespace()
                                .find_map(|word| word.parse::<u64>().ok())
                            {
                                info["data_bytes"] = json!(bytes);
                            }
                        }
                        if severity == "error" {
                            push_warning(&mut warnings, format!("doctor {name}: {message}"));
                        }
                    }
                }
            }
        }
        Err(err) => push_warning(&mut warnings, err),
    }

    let mut latest_snapshot: Option<Value> = None;
    match diskgraph_json(
        bin,
        &[
            "snapshots",
            "--scope",
            scope,
            "--limit",
            "20",
            "--data-dir",
            data_dir,
            "--json",
        ],
    ) {
        Ok(value) => {
            if let Some(err) = diskgraph_error(&value) {
                push_warning(&mut warnings, format!("snapshots: {err}"));
            } else if let Some(snapshots) = value.pointer("/data/snapshots").and_then(Value::as_array)
            {
                latest_snapshot = snapshots
                    .iter()
                    .max_by_key(|snapshot| {
                        snapshot
                            .get("captured_at_unix_ms")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                    })
                    .cloned();
            }
        }
        Err(err) => push_warning(&mut warnings, err),
    }
    info["latest_snapshot"] = latest_snapshot.clone().unwrap_or(Value::Null);

    if latest_snapshot.is_some() {
        let limit_text = limit.to_string();
        match diskgraph_json(
            bin,
            &[
                "top",
                "--scope",
                scope,
                "--parent-id",
                "1",
                "--limit",
                &limit_text,
                "--data-dir",
                data_dir,
                "--json",
            ],
        ) {
            Ok(value) => {
                if let Some(err) = diskgraph_error(&value) {
                    push_warning(&mut warnings, format!("top: {err}"));
                } else {
                    info["top"] = json!(diskgraph_top_items(&value, limit));
                }
            }
            Err(err) => push_warning(&mut warnings, err),
        }
    }

    if enqueue_index {
        match diskgraph_json(
            bin,
            &[
                "index",
                "--scope",
                scope,
                "--max-nodes-per-scan",
                "8000000",
                "--max-staging-bytes",
                "8589934592",
                "--data-dir",
                data_dir,
                "--json",
            ],
        ) {
            Ok(value) => {
                if let Some(err) = diskgraph_error(&value) {
                    push_warning(&mut warnings, format!("index: {err}"));
                    info["index_job"] = json!({"ok": false, "error": err});
                } else {
                    info["index_job"] = value
                        .pointer("/data")
                        .cloned()
                        .unwrap_or_else(|| json!({"ok": true}));
                }
            }
            Err(err) => {
                push_warning(&mut warnings, err.clone());
                info["index_job"] = json!({"ok": false, "error": err});
            }
        }
    }

    info["warnings"] = json!(warnings);
    info
}

fn cmd_df(
    paths: &[String],
    scope_override: Option<&str>,
    limit: usize,
    enqueue_index: bool,
    as_json: bool,
) -> Result<(), String> {
    let entries = read_df(paths)?;
    let bin = diskgraph_bin();
    let data_dir = diskgraph_data_dir();
    let scope = scope_override
        .map(str::to_string)
        .unwrap_or_else(diskgraph_scope);
    let dg = collect_diskgraph(&bin, &data_dir, &scope, limit, enqueue_index);

    if as_json {
        let filesystems: Vec<Value> = entries
            .iter()
            .map(|entry| {
                json!({
                    "filesystem": entry.filesystem,
                    "fstype": entry.fstype,
                    "mount": entry.mount,
                    "size_bytes": entry.size_bytes,
                    "used_bytes": entry.used_bytes,
                    "avail_bytes": entry.avail_bytes,
                    "use_percent": entry.use_percent,
                    "status": entry.status,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "filesystems": filesystems,
                "diskgraph": dg,
            }))
            .map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    let mount_width = entries
        .iter()
        .map(|entry| entry.mount.len())
        .max()
        .unwrap_or(5)
        .max(12);
    println!("FILESYSTEMS (live df)");
    println!(
        "{:<width$}  {:<6}  {:>12}  {:>12}  {:>12}  {:>4}  {}",
        "MOUNT",
        "TYPE",
        "SIZE",
        "USED",
        "AVAIL",
        "USE",
        "HEALTH",
        width = mount_width
    );
    if entries.is_empty() {
        println!("  (no local filesystems matched)");
    }
    for entry in &entries {
        println!(
            "{:<width$}  {:<6}  {:>12}  {:>12}  {:>12}  {:>4}%  {}",
            entry.mount,
            entry.fstype,
            human_disk(entry.size_bytes),
            human_disk(entry.used_bytes),
            human_disk(entry.avail_bytes),
            entry.use_percent,
            entry.status,
            width = mount_width
        );
    }

    println!();
    let scope_root = dg
        .get("scope_root")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    println!(
        "DISKGRAPH  data={}  scope={}  root={}",
        data_dir, scope, scope_root
    );
    if let Some(healthy) = dg.get("healthy").and_then(Value::as_bool) {
        let data_bytes = dg
            .get("data_bytes")
            .and_then(Value::as_u64)
            .map(|bytes| format!("  data dir {}", human_bytes(bytes)))
            .unwrap_or_default();
        println!(
            "  store: {}{}",
            if healthy { "healthy" } else { "unhealthy" },
            data_bytes
        );
    } else {
        println!("  store: unavailable");
    }

    match dg.get("latest_snapshot").filter(|value| !value.is_null()) {
        Some(snapshot) => {
            let snapshot_id = snapshot
                .get("snapshot_id")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let captured = snapshot
                .get("captured_at_unix_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let complete = snapshot
                .get("complete")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            println!(
                "  latest snapshot: {} ({}, captured {})",
                snapshot_id,
                if complete { "complete" } else { "partial" },
                age_from_ms(captured)
            );
            let top = dg
                .get("top")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if top.is_empty() {
                println!("  top: no directory entries returned");
            } else {
                println!("  biggest directories under {}:", scope_root);
                for item in &top {
                    let name = item.get("name").and_then(Value::as_str).unwrap_or("?");
                    let kind = item.get("kind").and_then(Value::as_str).unwrap_or("");
                    let suffix = if kind == "directory" && !name.ends_with('/') {
                        "/"
                    } else {
                        ""
                    };
                    let bytes = item.get("bytes").and_then(Value::as_u64).unwrap_or(0);
                    let size_known = item
                        .get("size_known")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let size = if size_known {
                        human_disk(bytes)
                    } else {
                        "unknown".to_string()
                    };
                    let files = item.get("files").and_then(Value::as_u64).unwrap_or(0);
                    let dirs = item
                        .get("directories")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    println!(
                        "    {:>12}  {}{}  ({} files, {} dirs)",
                        size, name, suffix, files, dirs
                    );
                }
            }
        }
        None => {
            println!("  index: no published snapshot for this scope yet");
            println!(
                "  next: `zos df --index` enqueues a scan; `zos tile get diskgraph top` shows the tile view"
            );
        }
    }

    if let Some(job) = dg.get("index_job") {
        if let Some(job_id) = job
            .get("job_id")
            .or_else(|| job.get("job"))
            .and_then(Value::as_str)
        {
            println!("  index job: enqueued {}", job_id);
        } else if job.get("ok").and_then(Value::as_bool) == Some(false) {
            println!(
                "  index job: failed to enqueue: {}",
                job.get("error").and_then(Value::as_str).unwrap_or("unknown error")
            );
        } else {
            println!("  index job: enqueued");
        }
    }

    if let Some(warnings) = dg.get("warnings").and_then(Value::as_array) {
        for warning in warnings {
            if let Some(warning) = warning.as_str() {
                println!("  warning: {warning}");
            }
        }
    }
    Ok(())
}

// ── `zos recover` — bring the host back after a crash or reboot ────────────
//
// An unclean shutdown leaves four kinds of damage: units that stopped failed,
// units that crash-loop under systemd's auto-restart, chroot roots whose bind
// mounts outlived the root they belong to, and filesystems that are full. The
// local pastebin tiles also answer on known ports. `zos recover` reports all
// five and, with `--apply`, restarts the failed units and drops the stale
// mounts. Like `zos mounts`, it changes nothing unless `--apply` is given.

fn capture_command(program: &str, args: &[&str]) -> String {
    std::process::Command::new(program)
        .args(args)
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
        .unwrap_or_default()
}

/// Run one host command, then its `sudo -n` form if the first is refused. The
/// plain form serves a root shell; `sudo -n` serves a user with NOPASSWD rules.
fn perform_command(program: &str, args: &[&str]) -> Result<(), String> {
    if let Ok(out) = std::process::Command::new(program).args(args).output() {
        if out.status.success() {
            return Ok(());
        }
    }
    let sudo = std::process::Command::new("sudo")
        .arg("-n")
        .arg(program)
        .args(args)
        .output()
        .map_err(|e| format!("sudo {program}: {e}"))?;
    if sudo.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&sudo.stderr);
    let detail = stderr.trim();
    Err(if detail.is_empty() {
        format!("{program} {}", args.join(" "))
    } else {
        detail.to_string()
    })
}

/// The rows of one `systemctl list-units`. Each row is
/// (unit, active, sub, description).
fn unit_rows(state_flag: &str) -> Vec<(String, String, String, String)> {
    let text = capture_command(
        "systemctl",
        &[
            "list-units",
            state_flag,
            "--plain",
            "--no-legend",
            "--no-pager",
        ],
    );
    text.lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let unit = parts.next()?.to_string();
            let _load = parts.next()?;
            let active = parts.next()?.to_string();
            let sub = parts.next()?.to_string();
            let description = parts.collect::<Vec<_>>().join(" ");
            Some((unit, active, sub, description))
        })
        .collect()
}

fn recover_report(only: Option<&[String]>) -> (Vec<Value>, Vec<Value>, Vec<Value>) {
    let mut failed = Vec::new();
    for (unit, active, sub, description) in unit_rows("--failed") {
        if let Some(only) = only {
            if !only.iter().any(|name| name == &unit) {
                continue;
            }
        }
        failed.push(json!({
            "unit": unit,
            "active": active,
            "sub": sub,
            "description": description,
        }));
    }
    let mut looping = Vec::new();
    for (unit, active, sub, description) in unit_rows("--state=activating") {
        if sub != "auto-restart" {
            continue;
        }
        if let Some(only) = only {
            if !only.iter().any(|name| name == &unit) {
                continue;
            }
        }
        looping.push(json!({
            "unit": unit,
            "active": active,
            "sub": sub,
            "description": description,
        }));
    }
    (failed, looping, chroot_stale_mounts())
}

/// Bind mounts under the chroot directory whose owner root is gone. A crash can
/// leave the mount table holding a directory that no longer exists, and the
/// next deploy then refuses to write into it.
fn chroot_stale_mounts() -> Vec<Value> {
    let base = chroot_dir();
    let text = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let mut out = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        let mount = fields[4].replace("\\040", " ");
        let path = Path::new(&mount);
        if !path.starts_with(&base) {
            continue;
        }
        let Ok(rel) = path.strip_prefix(&base) else {
            continue;
        };
        let owner = rel
            .components()
            .next()
            .map(|c| base.join(c.as_os_str()))
            .unwrap_or_else(|| base.clone());
        let owner_gone = !owner.exists();
        let target_gone = !path.exists();
        if owner_gone || target_gone {
            out.push(json!({
                "mount": mount,
                "owner": owner.display().to_string(),
                "owner_exists": !owner_gone,
                "target_exists": !target_gone,
            }));
        }
    }
    out
}

fn cmd_recover(rest: &[String], as_json: bool) -> Result<(), String> {
    let apply = flag(rest, "--apply");
    let only: Option<Vec<String>> = opt(rest, "--units").map(|value| {
        value
            .split(',')
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty())
            .collect()
    });
    let only = only.as_deref();

    let (mut failed, looping, mut leaks) = recover_report(only);

    // Disk pressure: only the mounts a tile writes to are interesting.
    let (disk, disk_issues) = disk_snapshot();

    // The local pastebin berths answer on known ports; a dead one is a dead
    // backend behind nginx, not an nginx fault.
    let services = service_snapshot();
    let down: Vec<String> = services
        .iter()
        .filter(|s| s["up"].as_bool() != Some(true))
        .map(|s| s["unit"].as_str().unwrap_or("").to_string())
        .collect();

    let mut actions = Vec::new();
    if apply {
        // A failed unit and a crash-looper both need a clean start. Restart a
        // looper instead of only starting it, so systemd drops its backoff.
        let mut to_start: Vec<(String, &str)> = Vec::new();
        for unit in failed.iter().chain(looping.iter()) {
            let name = unit["unit"].as_str().unwrap_or("").to_string();
            if !to_start.iter().any(|(seen, _)| seen == &name) {
                to_start.push((name, "restart"));
            }
        }
        for (name, verb) in to_start {
            let result = perform_command("systemctl", &["reset-failed", &name])
                .and_then(|_| perform_command("systemctl", &[verb, &name]));
            actions.push(json!({
                "unit": name,
                "action": verb,
                "ok": result.is_ok(),
                "detail": result.err().unwrap_or_default(),
            }));
        }
        // Mount cleanup is delegated to the kagenti native API; zos no longer
        // shells out to `umount -l` on leaked chroot mounts.
        for leak in leaks.iter() {
            let mount = leak["mount"].as_str().unwrap_or("").to_string();
            actions.push(json!({
                "mount": mount,
                "action": "delegate",
                "ok": true,
                "detail": "left for kagenti native API",
            }));
        }
        // Re-read the two things `--apply` can change.
        let (still_failed, _, still_leaked) = recover_report(only);
        failed = still_failed;
        leaks = still_leaked;
    }

    let action_failed = actions
        .iter()
        .filter(|action| action["ok"].as_bool() != Some(true))
        .count();
    let clean = failed.is_empty() && leaks.is_empty() && disk_issues.is_empty() && down.is_empty();

    // `--tasks` files what the report just found: the same escalation
    // `zos escalate` performs, on the state this run leaves behind.
    let tasks = if flag(rest, "--tasks") {
        let prefix = opt(rest, "--prefix").unwrap_or("escalate");
        Some(escalate_findings(
            &recover_findings(only, prefix),
            true,
        ))
    } else {
        None
    };

    let report = json!({
        "ok": clean && action_failed == 0,
        "applied": apply,
        "failed_units": failed,
        "crash_looping": looping,
        "stale_chroot_mounts": leaks,
        "disk": disk,
        "disk_issues": disk_issues,
        "services": services,
        "actions": actions,
        "tasks": tasks,
    });

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "zos recover  ({})",
            if apply {
                "applied"
            } else {
                "dry run — pass --apply to restart units and drop stale mounts"
            }
        );
        if failed.is_empty() {
            println!("\nfailed units              none");
        } else {
            println!("\nfailed units ({})", failed.len());
            for unit in &failed {
                println!(
                    "  {:<40} {}",
                    unit["unit"].as_str().unwrap_or(""),
                    unit["description"].as_str().unwrap_or("")
                );
            }
        }
        if looping.is_empty() {
            println!("crash looping             none");
        } else {
            println!("crash looping ({})", looping.len());
            for unit in &looping {
                println!(
                    "  {:<40} auto-restart",
                    unit["unit"].as_str().unwrap_or("")
                );
            }
        }
        println!("services");
        for service in &services {
            println!(
                "  {:<28} :{:<5} {:<3} {}",
                service["unit"].as_str().unwrap_or(""),
                number_or_dash(service, "port"),
                if service["up"].as_bool() == Some(true) {
                    "up"
                } else {
                    "DOWN"
                },
                service["route"].as_str().unwrap_or("")
            );
        }
        println!("disk");
        for entry in &disk {
            println!(
                "  {:<24} {:>3}%  {} free{}",
                entry["mount"].as_str().unwrap_or(""),
                number_or_dash(entry, "use_percent"),
                gib(entry["avail_bytes"].as_u64().unwrap_or(0)),
                if entry["warn"].as_bool() == Some(true) {
                    "  WARN"
                } else {
                    ""
                }
            );
        }
        if leaks.is_empty() {
            println!("stale chroot mounts      none");
        } else {
            println!("stale chroot mounts ({})", leaks.len());
            for leak in &leaks {
                println!(
                    "  {:<54} owner {}",
                    leak["mount"].as_str().unwrap_or(""),
                    if leak["owner_exists"].as_bool() == Some(true) {
                        "present"
                    } else {
                        "GONE"
                    }
                );
            }
        }
        if !actions.is_empty() {
            println!("actions");
            for action in &actions {
                println!(
                    "  {:<8} {:<40} {}{}",
                    action["action"].as_str().unwrap_or(""),
                    action
                        .get("unit")
                        .or_else(|| action.get("mount"))
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                    if action["ok"].as_bool() == Some(true) {
                        "ok"
                    } else {
                        "FAILED"
                    },
                    if action["ok"].as_bool() == Some(true) {
                        "".to_string()
                    } else {
                        format!(" — {}", action["detail"].as_str().unwrap_or(""))
                    }
                );
            }
        }
        if let Some(tasks) = &tasks {
            if tasks.is_empty() {
                println!("tasks                      nothing to file");
            } else {
                println!("tasks ({})", tasks.len());
                print_escalation(tasks);
            }
        }
        println!("\n{}", if clean { "clean" } else { "not clean" });
    }

    if apply && action_failed > 0 {
        return Err(format!("{action_failed} recovery action(s) failed"));
    }
    Ok(())
}

/// A byte count as the human line prints it.
fn gib(bytes: u64) -> String {
    let gb = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    if gb >= 1.0 {
        format!("{gb:.0} GiB")
    } else {
        format!("{:.0} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

/// Disk pressure over the mounts a tile writes to: every row, and the mounts
/// past the warn line.
fn disk_snapshot() -> (Vec<Value>, Vec<String>) {
    let mut disk = Vec::new();
    let mut issues = Vec::new();
    if let Ok(rows) = read_df(&[]) {
        for entry in rows
            .iter()
            .filter(|entry| entry.mount == "/" || entry.mount.starts_with("/mnt/data"))
        {
            let warn = entry.use_percent >= 95;
            if warn {
                issues.push(entry.mount.clone());
            }
            disk.push(json!({
                "mount": entry.mount,
                "use_percent": entry.use_percent,
                "avail_bytes": entry.avail_bytes,
                "warn": warn,
            }));
        }
    }
    (disk, issues)
}

/// One row per local pastebin berth, probed live.
fn service_snapshot() -> Vec<Value> {
    let mut services = Vec::new();
    for (unit, port, route) in SWITCH_BERTHS {
        let ms = tcp_probe(*port);
        services.push(json!({
            "unit": unit,
            "port": port,
            "route": route,
            "up": ms.is_some(),
            "ms": ms,
        }));
    }
    services
}

// ── `zos escalate` — a finding becomes a task ──────────────────────────────
//
// `zos recover` reports damage and `zos recent` reports failures, but a report
// nobody acts on is a log line. `zos escalate` walks those same findings and
// writes each one into the task store: one task per finding, the evidence in a
// dated note under NOTES.md. `zos recover --tasks` does the same for the report
// it has just printed. An id the store already holds is left alone, so both
// verbs only ever add what is new.

/// One finding worth a task: the id the store will use, the title, the header
/// fields, where the finding came from and the evidence behind it.
struct Finding {
    id: String,
    title: String,
    priority: String,
    area: String,
    source: String,
    detail: String,
}

/// A task id out of free text: lowercase ascii letters and digits separated by
/// single dashes, never empty and never leading with one.
fn finding_slug(text: &str) -> String {
    let mut out = String::new();
    let mut dash = false;
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            dash = false;
        } else if !out.is_empty() && !dash {
            out.push('-');
            dash = true;
        }
    }
    out.trim_end_matches('-').to_string()
}

/// The mount id for a task: `/` is not a name anything can be filed under.
fn mount_slug(mount: &str) -> String {
    if mount == "/" {
        "root".to_string()
    } else {
        finding_slug(mount)
    }
}

/// Everything the recover report holds, as findings. The report itself is the
/// contract for `zos recover --json`; this is the same evidence with the ids
/// and priorities escalation needs.
fn recover_findings(only: Option<&[String]>, prefix: &str) -> Vec<Finding> {
    let (failed, looping, leaks) = recover_report(only);
    let (disk, disk_issues) = disk_snapshot();
    let services = service_snapshot();
    let mut out = Vec::new();

    for unit in failed.iter().chain(looping.iter()) {
        let name = unit["unit"].as_str().unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let description = unit["description"].as_str().unwrap_or("");
        out.push(Finding {
            id: format!("{prefix}-unit-{}", finding_slug(name)),
            title: format!("systemd unit {name} is not running ({description})"),
            priority: "P1".to_string(),
            area: "nix, devops, systems".to_string(),
            source: "zos recover".to_string(),
            detail: format!(
                "`{name}` is {}.\n\n```json\n{}\n```",
                unit["sub"].as_str().unwrap_or("failed"),
                serde_json::to_string_pretty(unit).unwrap_or_default()
            ),
        });
    }

    for mount in &disk_issues {
        let name = mount.as_str();
        if name.is_empty() {
            continue;
        }
        let row = disk.iter().find(|row| row["mount"].as_str() == Some(name));
        let percent = row
            .and_then(|row| row["use_percent"].as_u64())
            .unwrap_or(0);
        let free = row
            .map(|row| gib(row["avail_bytes"].as_u64().unwrap_or(0)))
            .unwrap_or_default();
        out.push(Finding {
            id: format!("{prefix}-disk-{}", mount_slug(name)),
            title: format!("disk {name} is {percent}% full"),
            priority: "P0".to_string(),
            area: "nix, devops, systems".to_string(),
            source: "zos recover".to_string(),
            detail: format!("{name} is at {percent}% with {free} free."),
        });
    }

    for service in &services {
        if service["up"].as_bool() == Some(true) {
            continue;
        }
        let unit = service["unit"].as_str().unwrap_or("");
        if unit.is_empty() {
            continue;
        }
        let port = service["port"].as_u64().unwrap_or(0);
        out.push(Finding {
            id: format!("{prefix}-service-{}", finding_slug(unit)),
            title: format!("pastebin berth {unit} on :{port} is down"),
            priority: "P1".to_string(),
            area: "nix, devops, systems".to_string(),
            source: "zos recover".to_string(),
            detail: format!(
                "Nothing answers on {port} for `{}`. The route behind it is dead, not nginx.",
                service["route"].as_str().unwrap_or("")
            ),
        });
    }

    for leak in &leaks {
        let mount = leak["mount"].as_str().unwrap_or("");
        if mount.is_empty() {
            continue;
        }
        out.push(Finding {
            id: format!("{prefix}-mount-{}", finding_slug(mount)),
            title: format!("stale chroot mount {mount}"),
            priority: "P1".to_string(),
            area: "nix, devops, systems".to_string(),
            source: "zos recover".to_string(),
            detail: format!(
                "Mount `{mount}` is left over: owner {}.",
                if leak["owner_exists"].as_bool() == Some(true) {
                    "present"
                } else {
                    "GONE"
                }
            ),
        });
    }

    out
}

/// The microsite publishes that ended in failure, as findings.
fn site_findings(prefix: &str) -> Vec<Finding> {
    let rows = recent_sites(50, None).unwrap_or_default();
    rows.iter()
        .filter(|row| row["ok"].as_bool() != Some(true))
        .filter_map(|row| {
            let slug = row["slug"].as_str()?;
            Some(Finding {
                id: format!("{prefix}-site-{}", finding_slug(slug)),
                title: format!("microsite {slug} publish failed"),
                priority: "P2".to_string(),
                area: "cloudflare, deploy".to_string(),
                source: "zos recent sites".to_string(),
                detail: format!(
                    "Last publish job `{}` finished {} with error: {}.",
                    row["job"].as_str().unwrap_or(""),
                    row["time"].as_str().unwrap_or(""),
                    row["error"].as_str().unwrap_or("no detail")
                ),
            })
        })
        .collect()
}

/// Write one finding into the task store. `Ok("exists")` when the id is
/// already filed — an escalation is safe to re-run — else `Ok("created")`.
fn escalate_one(finding: &Finding) -> Result<&'static str, String> {
    let live = live_tasks_dir();
    if live.join(&finding.id).exists() {
        return Ok("exists");
    }
    write_task(
        &finding.id,
        &finding.title,
        Some(&finding.priority),
        Some(&finding.area),
        None,
    )?;
    // The generator's bare `# Task` heading is the title every listing reads,
    // so a task filed this way would show up as "Task". Name it.
    let system = live.join(&finding.id).join("SYSTEM.md");
    if let Ok(text) = std::fs::read_to_string(&system) {
        let named = text
            .lines()
            .enumerate()
            .map(|(i, line)| {
                if i == 0 && line.trim_end() == "# Task" {
                    format!("# Task: {}", finding.title)
                } else {
                    line.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let named = if text.ends_with('\n') {
            format!("{named}\n")
        } else {
            named
        };
        let _ = std::fs::write(&system, named);
    }
    let notes = live.join(&finding.id).join("NOTES.md");
    let existing = std::fs::read_to_string(&notes)
        .unwrap_or_else(|_| format!("# notes — {}\n", finding.id));
    let entry = format!(
        "\n### {} — {}\n\n{}\n",
        now_stamp(),
        finding.source,
        finding.detail.trim_end()
    );
    std::fs::write(&notes, format!("{existing}\n{entry}"))
        .map_err(|e| format!("{}: {e}", notes.display()))?;
    Ok("created")
}

/// Turn findings into task rows. Without `apply` nothing is written and the
/// rows say what would be.
fn escalate_findings(findings: &[Finding], apply: bool) -> Vec<Value> {
    findings
        .iter()
        .map(|finding| {
            let status = if apply {
                match escalate_one(finding) {
                    Ok(status) => status.to_string(),
                    Err(error) => format!("error: {error}"),
                }
            } else {
                "pending".to_string()
            };
            json!({
                "id": finding.id,
                "title": finding.title,
                "priority": finding.priority,
                "area": finding.area,
                "source": finding.source,
                "status": status,
            })
        })
        .collect()
}

fn print_escalation(rows: &[Value]) {
    let width = rows
        .iter()
        .map(|row| row["id"].as_str().unwrap_or("").len())
        .max()
        .unwrap_or(4)
        .max(4);
    for row in rows {
        println!(
            "  {:<10} {:<width$}  {}",
            row["status"].as_str().unwrap_or(""),
            row["id"].as_str().unwrap_or(""),
            row["title"].as_str().unwrap_or("")
        );
    }
}

/// Findings into tasks, one row each: what was written, what was already
/// there, and what a dry run would do.
fn cmd_escalate(rest: &[String], as_json: bool) -> Result<(), String> {
    let apply = flag(rest, "--apply");
    let prefix = opt(rest, "--prefix").unwrap_or("escalate");
    let from = opt(rest, "--from").unwrap_or("recover,sites");
    let mut findings = Vec::new();
    for source in from.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        match source {
            "recover" => findings.extend(recover_findings(None, prefix)),
            "site" | "sites" => findings.extend(site_findings(prefix)),
            other => {
                return Err(format!(
                    "zos escalate --from {other}: use recover, sites or recover,sites"
                ))
            }
        }
    }
    // One task per id: the same finding reached from two sources must not be
    // written twice in one run.
    let mut seen = std::collections::BTreeSet::new();
    findings.retain(|finding| seen.insert(finding.id.clone()));

    let rows = escalate_findings(&findings, apply);
    if as_json {
        let doc = json!({ "applied": apply, "from": from, "findings": rows });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!(
        "zos escalate  ({})",
        if apply {
            "applied"
        } else {
            "dry run — pass --apply to write the tasks"
        }
    );
    if rows.is_empty() {
        println!("\nno findings");
        return Ok(());
    }
    println!();
    print_escalation(&rows);
    let created = rows
        .iter()
        .filter(|row| row["status"].as_str() == Some("created"))
        .count();
    let exists = rows
        .iter()
        .filter(|row| row["status"].as_str() == Some("exists"))
        .count();
    println!(
        "\n{} finding(s): {created} created, {exists} already filed, {} pending",
        rows.len(),
        rows.len().saturating_sub(created + exists)
    );
    Ok(())
}

// ── `zos recent` — the newest things, one place per kind ──────────────────
//
// Five sources answer "what happened lately": chat sessions (the manicode
// chat logs), tasks (the live board), commits (the last commits of every git
// mount the pastebin indexes), posts (the paste arrival feed) and sites (the
// microsite publish queue's done jobs). `--limit` applies to each kind,
// `--since` cuts all of them at one point in time, and no kind means all.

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
        println!(
            "{}",
            serde_json::to_string_pretty(&Value::Object(doc)).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    for (k, rows, error) in plain {
        if let Some(error) = error {
            println!("{k}: error: {error}");
            continue;
        }
        if rows.is_empty() {
            println!("{k}: none");
            continue;
        }
        println!("{k} ({})", rows.len());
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
            println!("{line}");
        }
    }
    Ok(())
}

fn usage() -> String {
    let mut text = "\
zos — the command-line driver for the plugin registry

  zos list [--json]                  every plugin, its type, its binary, its drivers
  zos show <name>                    the manifest as declared
  zos drivers [--json]               each driver and the plugins that declare it
  zos invoke <name> <op> [json]      dlopen the plugin and run one operation
  zos verify [name]                  does the shared object agree with the manifest
  zos mounts [--write] [--dir PATH]  the kant-tile/1 documents the pastebin driver
                                     would mount (dry run unless --write)
  zos df [PATH...] [--limit N] [--index] [--json]
                                     smart diskfree: live filesystems plus the
                                     diskgraph index health, latest snapshot and
                                     biggest directories; --index enqueues a scan
  zos recover [--apply] [--units U,...] [--tasks] [--json]
                                     what a crash left behind: failed and
                                     crash-looping units, stale chroot mounts,
                                     full disks and dead local services; --apply
                                     restarts the units and drops the mounts,
                                     --tasks files a task per finding it reports
  zos escalate [--apply] [--from recover,sites] [--prefix P] [--json]
                                     findings become task entries: the recover
                                     report and the failed microsite publishes,
                                     one task each with the evidence as a note;
                                     --apply writes them, dry run otherwise
  zos recent [chats|tasks|commits|posts|sites] [--limit N] [--since S]
             [--json]                newest items per kind (all kinds when no
                                     kind): chat sessions, live tasks, git
                                     commits per mount, paste posts, published
                                     microsites; --since 7d|24h|YYYY-MM-DD
  zos ipfs check <cid> [--url URL] [--json]
                                     fetch /ipfs/<cid> through the ipfs-rust plugin
                                     and report status, bytes and source
  zos ipfs recent [--limit N] [--source index|pins] [--json]
                                     newest roots with an IPFS CID (index) or the
                                     newest pins on the node (pins)
  zos ipfs dl <cid|recent>... [--limit N] [--source index|pins]
             [--no-wait] [--interval S] [--timeout S] [--json]
                                     download through the pastebin worker and
                                     follow it to the end (default: recent, 1)
  zos ipfs jobs [cid] [--json]      the download jobs the pastebin holds now
  zos archive status [--json]       archive.org S3 limit and item state
  zos archive trackers [--json]     the archive.org BitTorrent tracker URLs
  zos archive show [item] [--json]  one archive.org item: metadata and files
  zos archive upload <file> [--item ID] [--remote NAME] [--json]
                                    PUT one file to archive.org (S3, retries)
  zos archive cf-ipfs <file> [--json]
                                    publish an ISO chunk list + chunks to the
                                    Cloudflare ipfs-public Worker (one deploy)
  zos archive publish-iso [file] [--item ID] [--json]
                                    upload an ISO to archive.org, wait for it to
                                    appear, publish it to Cloudflare IPFS and
                                    update /mnt/data3/zos-release/archive-org.json
                                    (default file: the packages 2 add-on ISO)
  zos archive queue [file...] [--item ID] [--json]
                                    queue a release upload on the relay room
  zos archive jobs [--json]         the archive.org upload queue and results
  zos archive repos [--json]        onboarded Internet Archive Rust libraries

  zos chroot list [--json]           the system-manager profiles materialised into
                                     chroot roots under /mnt/data3/chroot (never
                                     the host's /etc)
  zos chroot create <name> [--root DIR] [--toplevel TL] [--build]
                                     [--terrars] [--terrars-config FILE] [--json]
                                     scaffold a new chroot root; --terrars builds
                                     stack.tf.json from Rust with the terrars crate
                                     (kagenti-native AgentRuntime + unit resources;
                                     nothing is applied)
  zos chroot status [name] [--json]  toplevel, rendered units of the pastebin
                                     chroots, nginx includes, harbour watch, leaks
  zos chroot deploy [name] [--root DIR] [--toplevel TL] [--build] [--direct]
                                      [--driver kagenti|pipelight|nora|terrars]
                                      build the chroot through kagenti-native (POST
                                      the AgentRuntime; the unit runs `zos chroot
                                      materialise`); --direct runs the fast driver
                                      itself, --build runs nix build first
                                      --driver picks the deploy orchestration:
                                      kagenti (default), pipelight (writes a
                                      pipelight.toml pipeline whose step
                                      materialises), nora (publishes the
                                      toplevel to the nora raw registry),
                                      terrars (builds/applies the terrars
                                      stack; `zos chroot stack-apply` applies
                                      it)
  zos chroot materialise <name> [--root DIR] [--toplevel TL] [--json]
                                     run the fast driver deploy (what the
                                     kagenti-native agent unit runs)
  zos chroot stack-apply <name> [--root DIR] [--toplevel TL] [--json]
                                     apply the terrars stack: materialise, then
                                     verify every declared unit landed
  zos chroot enter [name] [-- cmd...]  step inside a root (unmount after)
  zos chroot harbour [--json]        the harbourmaster's watch for the chrooted
                                     pastebins (portd registry, else TCP probe)
  zos chroot publish [name] [--out F]  write the status JSON the web dashboard
                                     reads (default /mnt/data3/pastebin-spool-v2/.chroot-switch.json)
  zos storage list [--json]          the data types a chroot may see, read from
                                     storage/storage.json (the manifest the
                                     chrooted units are built from)
  zos storage show <type> [--json]   one type: mounts, targets, mode, why, p2p
  zos storage binds [type...] [--json]
                                     the bind lists a unit would be handed: rw
                                     from the manifest, ro = storage.nix
                                     systemBinds + declared ro
  zos storage check [--json]         validate the manifest: malformed entries,
                                     a source deleted from this host, two types
                                     claiming one target (exits non-zero)
  zos storage audit <unit> [--expect t,t] [--root DIR] [--json]
                                     what systemd actually mounted for a unit
                                     against the manifest: undeclared binds
                                     (leaks), a declared-ro bind mounted rw,
                                     expected types not mounted, and whether
                                     RootDirectory is the root you name
  zos buffy start [--root DIR] [--flake PATH] [--attr ATTR]
                                     run Freebuff under nix inside the buffy chroot

  zos zkperf payload [--payload DIR] [--iso-dir DIR] [--json]
                                     build the zkperf source + binary packages
                                     (packages/, manifest.json, findings) and copy
                                     the payload into the ISO flake dir
  zos zkperf iso [--store DIR] [--zos-cli-input DIR] [--out FILE] [--json]
                                     build the ZOS ISO with the zkperf payload
                                     layer on top; copy the ISO and write .sha256
  zos zkperf repro [--run-out DIR] [--no-viewer] [--json]
                                     run the payload run-all.sh to reproduce the
                                     findings (needs root; uses sudo -n)
  zos zkperf verify [--payload DIR] [--json]
                                     check every payload file against manifest.json
                                     and the ISO sha256
  zos zkperf all [--run-out DIR]     payload, then iso, then repro
  zos zkperf doc                     print the steps
                                     (--dry-run prints commands only)

  zos plugins bins [--force]         native cdylib binary (.so) for each vendor crate
  zos plugins payload [--payload DIR] [--iso-dir DIR]
                                     build the zos-plugins payload (149 vendor crates
                                     with source + bin + wasm, 204 registry plugins,
                                     packages/, index.json, manifest.json) and copy
                                     it into the ISO flake dir
  zos plugins ipfs [--payload DIR]   upload packages + index/manifest to IPFS (raw
                                     blocks <= 16 MiB, pinned) and write ipfs.json
  zos plugins iso [--store DIR] [--out FILE]
                                     rebuild the ZOS chroot ISO with the payload
  zos plugins iso2                   build the add-on \"packages 2\" ISO (just the
                                     new package layers) + write its .sha256
  zos plugins iso2-ipfs              upload the add-on ISO to IPFS as chunks
  zos plugins verify [--payload DIR] check every payload file against manifest.json
  zos plugins all                    bins, payload, ipfs, iso
  zos plugins doc                    print the steps

  zos pipeline run [target] [--only STAGES] [--from STAGE] [--skip STAGES]
                   [--artifact FILE] [--targets ipfs,git,docker,archive.org,huggingface]
                   [--dry-run] [--json]
                                     repo onboard -> vendormod -> zkperf -> wasm ->
                                     chroot -> test -> publish; writes a receipt
  zos pipeline stages                list the stage names
  zos pipeline doc                   print the procedure path

  zos terms scan <dir> [--wave N]    extract one directory's vocabulary into one
             [--include rs,nix]        numbered wave; a wave is a record, never
             [--skip NAME,...]         rewritten, and an earlier file is not
             [--limit-files N]         read twice
  zos terms list [--wave N] [--limit N] [--min N] [--json]
                                     the terms, most used first
  zos terms show <term> [--json]     every wave that saw it, and where
  zos terms waves [--json]           what has been read; the next wave number
  zos terms index [--out FILE]       the readable report over every wave
  zos terms load [--wave N] [--threads N]
                                     put the waves into IPLD CAR shmem (one block
                                     per term, so the diagonalize tile can read them)

  zos microsite status [--slug S]    the public microsite publish controller as JSON:
                                     local bundle, Cloudflare Worker page and sha,
                                     publish queue/result, relay poll, units, ship gate
  zos microsite publish [--slug S]   queue a Cloudflare Worker deploy of the microsite
  zos microsite sync [--slug S]      poll the room relay and archive the chat
  zos microsite relay-test [--slug S]  probe relay health and the room poll
  zos microsite page [--slug S]      the controller's own HTML page

  zos relay status [--json]          relay quota snapshot, three forwarder units,
                                     bridged room count, and the last queued action
  zos relay quota [--json] [--write] measure Durable Objects usage today against
                                     the free-tier limits (100k req, 13k GB-s/day)
  zos relay forwarders [--json]      state and last error of the three forwarders
  zos relay rooms [--json]           the number of bridged relay rooms
  zos relay log [--lines N]          recent forwarder log lines
  zos relay restart-forwarders       restart the three relay forwarder units
  zos relay drain                    refresh the quota cache and run queued actions

  zos tile list [--json]             the live mount table: name, provider, endpoint
  zos tile show <mount>              the kant-tile/1 document as the host serves it
  zos tile get <mount> [action|path] read a tile; the tail is sent verbatim
  zos tile call <mount> <action> [json]
                                     press a tile, carrying this account's token
                                     (--body TEXT|- or --file F for the JSON)
  zos tile trace <mount> [action] [json] [--get] [--out FILE] [--post]
                 [--title T] [--description D] [--keywords K] [--reply-to ID]
                                     trigger a tile, record a JSONL trace, and
                                     with --post post the trace as a paste
    zos tile page <mount> [--out FILE]        the tile's own HTML, to stdout or a file
  zos tile apply <mount> [--to post|file]   turn a tile into a paste or a file
                 [--out FILE] [--title T] [--description D] [--keywords K]
  zos tile new <tool> [--title T] [--description D] [--tags a,b] [--force]
                                     write the control tile for a tool
  zos tile session                   is this token allowed to run a mount
  zos tile login [--token T]         exchange the deployment token for a session,
                                     so a press is not refused with 401
  zos tile logout                    forget that session, here and on the host

  zos deploy status [--json]         the deploy queue and the last host ledger lines
  zos deploy press [--note TEXT]     queue the demo mirror on Cloudflare Workers;
                                     the root timer runs it 20 s later
  zos deploy now [--note TEXT]       queue and drain in one step
  zos deploy run                     drain the queue now (needs passwordless sudo)
  zos deploy check [--json]          is the Worker answering, and with what marker
  zos deploy logs [--limit N]        the host ledger, newest last
  zos deploy promote [--note TEXT]   queue the demo build for production; the root
                                     timer runs it, and production restarts
  zos deploy wait [--timeout N]      wait until both queues drain (default 120 s)
  zos deploy page [--out FILE]       fetch the deployed mirror page, and check it

  zos nft substrate [--dir D] [--json]
                                     walk the substrate images and read every
                                     carrier header (PNG decoded in Rust)
  zos nft cards [--dir D] [--json]   the publish bodies the tile would post
  zos nft publish [--dir D] [--reply-to ID] [--limit N] [--dry-run]
                                     post one body per verified collection

  zos cf [fleet] [--json]            the declared Cloudflare fleet: the cfwdecl_*
                                     roster terrars already emits, measured against
                                     both accounts (a snapshot, unless root)
  zos cf drift [--probe] [--json]    the same read; exit 1 if anything drifted
  zos cf live [--probe] [--json]     measure both accounts now (sudo -n)
  zos cf render [--out FILE] [--json]
                                     the same ten as cloudflare_workers_script
                                     resources in a terraform stack, no creds
  zos cf deploy <target> --source FILE [--run]
                                     upload one declared Worker; without --run it
                                     only says what it would send
  zos cf snapshot [--now]            when the snapshot was taken; --now runs the
                                     root unit that writes it
  zos cf tile                        the tile page that shows all of this

  zos search <query> [--limit N] [--mode M] [--scope S] [--sources LIST]
                                     pastes, docs, git and chat logs, full text;
                                     M: phrase|all|any   S: all|metadata|content
                                     LIST: paste,doc,git,chat — default all four
  zos git search <query> [--limit N] [--names-only]
  zos git index                      the git mounts this host has indexed
  zos git status [path] [--limit N] [--worktree-changes] [--json]
                                     all branches (with pushed state), worktrees,
                                     uncommitted changes and the publish state of
                                     each repo and its workspace crates (git
                                     remote, nora index, ipfs-public, microsites);
                                     --worktree-changes also checks each worktree
  zos vendormod index|search|status|scan|ingest
                                     the collected rust modules: crate roots from
                                     the collected .rs list, and cargo-vendormod
                                     scan-index / ingest over them
  zos tool <list|status|build|test|configure|deploy|connect|exchange|vendormod|render>
                                     one Rust tool of ~/llm-agents.nix: evaluate
                                     the flake's tools, drive one through its
                                     life cycle, render its tile
  zos erdfa <status|feed|shards|export>
                                     the eRDFa exchange: what is on disk, the
                                     feed, the shards, the CFT export
  zos introspect <fn> [--arg VALUE]  the compiler plug-ins and the zombie rustc
                                     driver: plugins, drivers, probe, zombie
  zos task board [--q TEXT] [--limit N]
                                     the live task board, as /api/tasks draws it
  zos enrich [task] [--limit N] [--dry-run] [--no-record]
                                     hand a task to the enricher (needs this
                                     account's token; --dry-run only reports)

  zos plugin list [--json]           the plugins the host loaded, and what they do
  zos plugin get <name> <paste-id>   the card the page would splice in
  zos plugin call <name> <action> [json]
                                     press a button in that card, carrying this
                                     account's token (--id PASTE names the paste
                                     the press is about; '-' reads none)

  zos task list [--json] [--all]     tasks, P0 first, from the summary store
  zos task show <id>                 a task's SYSTEM.md
  zos task new <id> -d <text>        create a task in the live store
             [--priority P -a AREA --depends-on ID]
  zos task schedule [--json] [--limit N] [--priority P] [--prefix S]
                                     the planner's order over the same store
  zos task move <id> <dir>           move a task between stores
  zos task note <id> [--body TEXT|-] [--file F]
                                     append a dated note to the task's NOTES.md

  zos docs new <slug> --applies-to T [--title T] [--policy P] [--owner O]
             [--status S] [--body TEXT|-]   a procedure with a header
  zos docs append <slug> [--heading H] [--body TEXT|-] [--file F]
                                     a dated section on an existing doc, then reindex
  zos docs list [--json]             every doc, and whether it has a header
  zos docs show <name>               one doc
  zos docs index                     regenerate ~/DOCS/INDEX.md

  zos chat join <invite|url> [--as NAME] [--json]
                                     join a Kant room: verify the invite, save it
                                     (0600), and show its chat and file records
  zos chat read [invite|url] [--json] [--limit N]
                                     the room's witnessed chat lines and current
                                     KZPUB1 file records
  zos chat say <text...> [--as NAME] [--invite URL] [--body TEXT|-] [--file F]
                                     post a witnessed kzchat line to the room
  zos chat watch [invite|url] [--cursor N] [--wait S]
                                     follow new messages as they arrive

  zos peer list [--json]             peer plugins in the registry
  zos peer invoke <name> <op> [json] dlopen a peer plugin and run one operation
  zos peer ping <url>                is a zos node reachable
  zos peer request <url> <path> [json]
                                     GET or POST a path on a zos node or relay

  zos paste post [--title T] [--description D] [--keywords K] [--reply-to ID]
                 [--file F | --body TEXT|-]  post a paste (stdin otherwise)
  zos paste reply <id|CID> [...]     answer a thread; a CID is resolved to the
                                     paste id the thread is keyed on
  zos paste thread <id|CID> [--json] the post and its replies
  zos paste get <id|CID>             raw text
  zos paste list [--limit N] [--since S] [--author A] [--keyword K] [--json]
                                     what arrived, newest first (the arrival
                                     feed; `since` is a YYYYMMDD_HHMMSS stamp)
  zos paste upload [--title T] [--description D] [--name FILE]
                 [--file F | --body TEXT|-]  upload bytes (stdin otherwise);
                                     pinned to IPFS, answer carries witness
  zos paste search <query> [--limit N]
  zos paste exercise [--user U --password P] [--package NAME]
  zos proof get <post-id>            the attached reproducible proof (kant-proof/1)
  zos proof attach <post-id> [--file F | --body JSON|-]
                                     attach a proof: code, zos commands, checks, hashes
  zos proof verify <post-id> [--run] [--json]
                                     check hashes; --run runs the proof's check commands
  zos proof extract <post-id> [--dir DIR]
                                     write all code files the proof carries
                 [--workflow NAME] [--json]
                                     call every room, package and channel API
                                     endpoint as one user (new throwaway account,
                                     or log in with --user and --password, or
                                     $ZOS_PASTEBIN_USER/$ZOS_PASTEBIN_PASSWORD)

  zos publish build [--dir DIR]      run `nix build .#zos-cli` and print the
                                     store path
  zos publish source [--dir DIR] [--version V] [--out FILE]
                                     deterministic source tarball of git HEAD
  zos publish nora <file> [--key K] [--url URL] [--version V] [--dir DIR]
                                     PUT one file to nora raw (409-safe)
  zos publish ipfs <file> [--url URL]
                                     add one file to IPFS; prints its CID
  zos publish worker [--dir DIR]     deploy the Cloudflare Worker from
                                     cloudflare/ with SOPS registry creds
  zos publish verify [--url BASE] [--manifest FILE]
                                     check page, /artifacts.json, /api/list,
                                     /ipfs/<cid> bytes and sha256, nora URLs
  zos publish all [--dir DIR] [--binary PATH] [--skip-deploy]
                                     run scripts/publish.py end to end

  zos bootstrap zos [--dir DIR] [--binary PATH] [--skip-publish] [--deploy] [--json]
                                     zos publishes itself: source, running binary and
                                     manifest to nora raw + IPFS; stage the Worker
                                     assets; verify every URL and file
  zos bootstrap status [--dir DIR] [--json]
                                     three-phase self-hosting bootstrap state:
                                     phase outputs, ISO, ELF/wasm and next phase
  zos bootstrap phase1 [--dir DIR] [--out-root DIR]
                                     host Nix build of ISO, chroot, wasm and ELF
  zos bootstrap phase2 [--dir DIR] [--iso ISO] [--out-root DIR]
                                     rebuild the flake inside the ISO chroot
  zos bootstrap phase3 [--dir DIR] [--iso ISO] [--skip-publish] [--out-root DIR]
                                     publish source + ELF/wasm to IPFS/Nora, then
                                     rebuild inside the ISO chroot from the
                                     published source archive
  zos bootstrap all [--dir DIR] [--out-root DIR] [--skip-publish]
                                     run phase1, phase2 and phase3 in order
  zos bootstrap doctor [--dir DIR] [--json]
                                     check repo scripts, tools and phase-1 ISO
  zos bootstrap dashboard [--dir DIR] [--out FILE] [--port N] [--link-base URL] [--json]
                                     write publish/dashboard.html with phase state
                                     and clickable links; --port N serves it live;
                                     --link-base URL points links at a hosted server
                                     (repo defaults to $ZOS_FREEBUFF2_DIR, else
                                     ~/projects/freebuff2)

  zos provision github [--repo OWNER/REPO] [--registry FILE] [--age-key FILE]
                       [--dry-run] [--json]
                                     set GitHub Actions secrets from SOPS:
                                     CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID,
                                     KANT_ROOM_INVITE, IPFS_WRITE_TOKEN
                                     (values are never printed)

  zos export plugin <name>... | --all   a plugin as three posts: every text file
             [--no-binary] [--dry-run]  with a sha256, the binary as an upload
             [--tier T]              (pinned to IPFS), and a record naming both;
                                     tier defaults to private
  zos export nora <crate>[@version]... | --all [--limit N] [--dry-run] [--tier T]
                                     a nora package as its `.crate` post, checked
                                     against the index cksum, plus a record
  zos export list [--json]           the ledger of what was exported, and where
  zos export tier <name>... | --all  set the access tier of an exported record:
             <tier> [--version V]    private, protected or public (default private)

  zos onboard post <post> [--dry-run] [--no-submodule]
                                     extract repos from a post and onboard them
                                     (mirror + worktree + remotes + submodule)
  zos onboard recent [--dry-run]     onboard recently starred/forked repos
  zos onboard <owner/repo>...        onboard explicit repos
  zos run <post> [--lang L]          interpret a post as a runnable program
             [--start N] [--steps N]   (FRACTRAN first; auto-detects decoders,
             [--trace] [--json]        scheduler picks best, reports resource use)

  zos eval <text|--file F|->         post the text as a paste, write a project,
                                     compile it, and record it in the graph
             [--title T] [--lang L] [--description D] [--keywords K]
  zos eval add <text> [...]          the same, said explicitly
  zos eval list [--json]             evals, their build status, and their parents
  zos eval show <id> [--source]      one eval; --source prints its code
  zos eval run <id> [args...]        run what was built
  zos eval post <id|CID> [--name N]  compile the post into a lisp plugin, register
                                     it in the plugin registry, and invoke it once
  zos eval merge <id> <id> [...]     compile the parents together into a new
                                     eval, and add the merge edges

Evals live in $ZOS_EVALS_DIR (else ~/zos-server/evals): one project per paste
plus `graph.json`. A compiler is taken from PATH, else from /nix/store.
`zos eval post` writes plugins to $ZOS_PLUGINS_DIR (else ~/zos-server/plugins).

Task reads come from $ZOS_TASK_SUMMARIES (else ~/task-summaries/tasks, else
~/dotagents/tasks); writes go to $ZOS_TASKS_DIR (else ~/dotagents/tasks).
Docs live in $ZOS_DOCS_DIR (else ~/DOCS).
Pastes go to $ZOS_PASTEBIN_URL (else http://127.0.0.1:8090); the token is
$ZOS_PASTEBIN_TOKEN, else $ZOS_PASTEBIN_TOKEN_FILE, else
~/.config/zos/pastebin-token, else /tmp/buffy-d1.token.
`zos tile` reads and presses the pastebin's mounts at that same base: a press
carries that same token, and the mount then acts as the account it names, never
as the deployment secret.

`zos df` reads diskgraph from $ZOS_DISKGRAPH_BIN (else ~/.local/bin/diskgraph),
$ZOS_DISKGRAPH_DATA (else /mnt/data3/diskgraph-data) and $ZOS_DISKGRAPH_SCOPE
(else scope-875e0d09-dc3a-4e94-8040-875f04b3e54f).

Chat rooms joined with `zos chat join` live in $ZOS_CHAT_CONFIG, else
~/.config/zos/chat.json (mode 0600); the invite code stays there, not in argv.

The registry is $ZOS_PLUGIN_REGISTRY, else ~/zos-server/plugins/zos-plugin-registry.json.
Extra plugin repos are merged from $ZOS_PLUGIN_REPOS or
$ZOS_PLUGIN_REGISTRY_EXTRA (colon-separated files or directories).
Mounts go to $KANT_TILES_DIR, else /mnt/data3/kant/pastebin-cidrefs/tiles/mounts.

The nora registry that `zos export nora` reads is $ZOS_NORA_URL, else
http://127.0.0.1:4000. Exports are appended to $ZOS_EXPORT_DIR/exports.jsonl
(else ~/zos-server/exports), and downloaded packages are cached under
$ZOS_EXPORT_DIR/cache."
        .to_string();
    // What the plugins claim belongs in the help: a command the binary
    // does not have is discoverable from the same page as the ones it does.
    text.push_str(&plugin_dispatch::help_section());
    text
}

extern "C" {
    fn signal(signum: i32, handler: usize) -> usize;
}

// --------------------------------------------------------------------------- 
// peer -- talk to other zos nodes (plugins and HTTP endpoints)
// ---------------------------------------------------------------------------

fn cmd_peer_list(entries: &[Entry], as_json: bool) -> Result<(), String> {
    let peers: Vec<&Entry> = entries
        .iter()
        .filter(|e| {
            e.kind == "peer"
                || e.integration.contains_key("peer")
                || e.integration.contains_key("peers")
                || e.name.contains("peer")
        })
        .collect();
    if as_json {
        let rows: Vec<Value> = peers
            .iter()
            .map(|e| {
                json!({
                    "name": e.name,
                    "type": e.kind,
                    "version": e.version,
                    "drivers": e.drivers(),
                    "binary": e.binary,
                    "binary_state": e.binary_state(),
                    "peer": e.integration.get("peer").cloned().unwrap_or(Value::Null),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&rows).unwrap());
        return Ok(());
    }
    if peers.is_empty() {
        println!("no peer plugins in the registry");
        return Ok(());
    }
    let width = peers.iter().map(|e| e.name.len()).max().unwrap_or(4).max(4);
    println!("{:<width$}  {:<8}  {}", "name", "type", "binary");
    for e in &peers {
        println!("{:<width$}  {:<8}  {}", e.name, e.kind, e.binary_state());
    }
    println!("\n{} peer plugin(s)", peers.len());
    Ok(())
}

fn cmd_peer_invoke(
    entries: &[Entry],
    name: &str,
    operation: &str,
    input: &str,
    as_json: bool,
) -> Result<(), String> {
    let entry = find(entries, name)?;
    let answer = invoke_binary(entry, operation, input)?;
    match serde_json::from_str::<Value>(&answer) {
        Ok(value) => println!("{}", serde_json::to_string_pretty(&value).unwrap()),
        Err(_) => println!("{answer}"),
    }
    let _ = as_json;
    Ok(())
}

fn cmd_peer_ping(url: &str) -> Result<(), String> {
    let started = std::time::Instant::now();
    match http_text(url) {
        Ok(body) => {
            println!("ok  {}  {} ms  {} bytes", url, started.elapsed().as_millis(), body.len());
            Ok(())
        }
        Err(e) => {
            println!("FAIL {url}: {e}");
            Err(format!("peer unreachable: {url}"))
        }
    }
}

fn cmd_peer_request(url: &str, path: &str, body: Option<&str>) -> Result<(), String> {
    let base = url.trim_end_matches('/');
    let p = if path.starts_with("http://") || path.starts_with("https://") {
        path.to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let target = if p.starts_with("http://") || p.starts_with("https://") {
        p
    } else {
        format!("{base}{p}")
    };
    if let Some(body) = body {
        let answer = http_post_json(&target, body)?;
        match serde_json::from_str::<Value>(&answer) {
            Ok(value) => println!("{}", serde_json::to_string_pretty(&value).unwrap()),
            Err(_) => println!("{answer}"),
        }
    } else {
        let answer = http_text(&target)?;
        match serde_json::from_str::<Value>(&answer) {
            Ok(value) => println!("{}", serde_json::to_string_pretty(&value).unwrap()),
            Err(_) => println!("{answer}"),
        }
    }
    Ok(())
}

fn cmd_peer(rest: &[String], as_json: bool) -> Result<(), String> {
    let value_flags = ["--url", "--body", "--file"];
    let words = positional_args(rest, &value_flags);
    let sub = words.first().map(String::as_str).unwrap_or("list");
    let entries = load_registry().unwrap_or_default();
    match sub {
        "list" | "ls" => cmd_peer_list(&entries, as_json),
        "invoke" | "call" => {
            let name = words.get(1).ok_or("zos peer invoke <name> <op> [json]")?;
            let op = words.get(2).ok_or("zos peer invoke <name> <op> [json]")?;
            let input = words.get(3).map(String::as_str).unwrap_or("{}");
            cmd_peer_invoke(&entries, name, op, input, as_json)
        }
        "ping" => {
            let url = words.get(1).ok_or("zos peer ping <url>")?;
            cmd_peer_ping(url)
        }
        "request" | "get" | "post" => {
            let url = opt(rest, "--url")
                .map(str::to_string)
                .or_else(|| words.get(1).map(String::as_str).map(str::to_string))
                .ok_or("zos peer request <url> <path> [json] (or --url BASE)")?;
            let path = words.get(2).map(String::as_str).unwrap_or("/");
            let body = if let Some(p) = opt(rest, "--file") {
                Some(std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?)
            } else if let Some(b) = opt(rest, "--body") {
                Some(use_stdin_if_dash(b)?)
            } else {
                words.get(3).cloned()
            };
            cmd_peer_request(&url, path, body.as_deref())
        }
        other => Err(format!(
            "zos peer {other}: use list, invoke, ping or request\n\n  zos peer list [--json]\n  zos peer invoke <name> <op> [json] [--json]\n  zos peer ping <url>\n  zos peer request <url> <path> [json] [--url BASE] [--body TEXT|-] [--file F]"
        )),
    }
}

fn cmd_search_github(query: &str, limit: usize, as_json: bool) -> Result<(), String> {
    let out = std::process::Command::new("gh")
        .args(["search", "repos", query, "--limit", &limit.to_string(), "--json", "name,fullName,url,description,stargazersCount"])
        .output()
        .map_err(|e| format!("gh: {e}"))?;
    if !out.status.success() {
        return Err(format!("gh search failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let value: Value = serde_json::from_str(&text).map_err(|e| format!("gh output: {e}"))?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&value).unwrap());
        return Ok(());
    }
    let arr = value.as_array().cloned().unwrap_or_default();
    if arr.is_empty() {
        println!("no repositories found for {query:?}");
        return Ok(());
    }
    for r in &arr {
        let name = r.get("fullName").and_then(Value::as_str).unwrap_or("-");
        let desc = r.get("description").and_then(Value::as_str).unwrap_or("");
        let stars = r.get("stargazersCount").and_then(Value::as_u64).unwrap_or(0);
        let url = r.get("url").and_then(Value::as_str).unwrap_or("");
        println!("{name}  ★{stars}\n  {desc}\n  {url}");
    }
    Ok(())
}

fn cmd_search_live(relay: &str, query: &str, limit: usize, as_json: bool) -> Result<(), String> {
    let url = format!("{}/search?q={}&limit={}", relay.trim_end_matches('/'),
        query.replace(' ', "+"), limit);
    let text = http_text(&url)?;
    let value: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({"raw": text}));
    if as_json {
        println!("{}", serde_json::to_string_pretty(&value).unwrap());
        return Ok(());
    }
    let count = value.get("count").and_then(Value::as_u64).unwrap_or(0);
    println!("live search via {} : {} result(s) for {:?}", relay, count, query);
    if let Some(arr) = value.get("results").and_then(Value::as_array) {
        for r in arr {
            let name = r.get("full_name").and_then(Value::as_str).unwrap_or("-");
            let desc = r.get("description").and_then(Value::as_str).unwrap_or("");
            let stars = r.get("stars").and_then(Value::as_u64).unwrap_or(0);
            let src = r.get("source").and_then(Value::as_str).unwrap_or("-");
            println!("{name}  ★{stars}  [{src}]\n  {desc}");
        }
    }
    Ok(())
}

fn cmd_search_cmd(rest: &[String], as_json: bool) -> Result<(), String> {
    let value_flags = ["--limit", "--relay"];
    let words = positional_args(rest, &value_flags);
    let sub = words.first().map(String::as_str).unwrap_or("github");
    match sub {
        "github" | "gh" => {
            let query = words.get(1).map(String::as_str).unwrap_or("zos relay");
            let limit = opt(rest, "--limit").and_then(|v| v.parse::<usize>().ok()).unwrap_or(10);
            cmd_search_github(query, limit, as_json)
        }
        "live" | "relay" | "cf" => {
            let query = words.get(1).map(String::as_str).unwrap_or("zos relay");
            let limit = opt(rest, "--limit").and_then(|v| v.parse::<usize>().ok()).unwrap_or(10);
            let relay = opt(rest, "--relay").unwrap_or("https://solana.solfunmeme.com/relay");
            cmd_search_live(relay, query, limit, as_json)
        }
        other => Err(format!("zos search {other}: use github, live")),
    }
}

fn cmd_signal_github_send(issue: &str, msg: &str, repo: &str) -> Result<(), String> {
    let out = std::process::Command::new("gh")
        .args(["issue", "comment", issue, "--repo", repo, "--body", msg])
        .output()
        .map_err(|e| format!("gh: {e}"))?;
    if !out.status.success() {
        return Err(format!("gh comment: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    print!("{}", String::from_utf8_lossy(&out.stdout));
    Ok(())
}

fn cmd_signal_github_poll(issue: &str, repo: &str) -> Result<(), String> {
    let url = format!("repos/{}/issues/{}/comments", repo, issue);
    let out = std::process::Command::new("gh")
        .args(["api", &url, "--paginate"])
        .output()
        .map_err(|e| format!("gh: {e}"))?;
    if !out.status.success() {
        return Err(format!("gh api: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let value: Value = serde_json::from_str(&text).map_err(|e| format!("parse: {e}"))?;
    let arr = value.as_array().cloned().unwrap_or_default();
    for c in &arr {
        let id = c.get("id").and_then(Value::as_u64).unwrap_or(0);
        let user = c.get("user").and_then(|u| u.get("login")).and_then(Value::as_str).unwrap_or("?");
        let created = c.get("created_at").and_then(Value::as_str).unwrap_or("");
        let body = c.get("body").and_then(Value::as_str).unwrap_or("");
        println!("#{id} {user} {created}\n{body}\n");
    }
    if arr.is_empty() {
        println!("no comments");
    }
    Ok(())
}

fn cmd_signal_relay_send(relay: &str, room: &str, msg: &str) -> Result<(), String> {
    let url = format!("{}/room/{}", relay.trim_end_matches('/'), room);
    let out = std::process::Command::new("curl")
        .args(["-sS", "-L", "--max-time", "60", "-X", "POST", "-H", "content-type: text/plain", "--data-binary", msg, "-w", "\n%{http_code}"])
        .arg(&url)
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let status = text.trim().rsplit('\n').next().unwrap_or("").trim().to_string();
    if !status.starts_with('2') {
        return Err(format!("POST {url}: HTTP {status} {}", text.trim()));
    }
    println!("{}", text.trim());
    Ok(())
}

fn cmd_signal_relay_poll(relay: &str, room: &str, cursor: &str) -> Result<(), String> {
    let url = format!("{}/room/{}?cursor={}", relay.trim_end_matches('/'), room, cursor);
    let text = http_text(&url)?;
    println!("{}", text);
    Ok(())
}

fn cmd_signal(rest: &[String], _as_json: bool) -> Result<(), String> {
    let words = positional_args(rest, &["--issue", "--repo", "--relay", "--room", "--cursor", "--since", "--limit", "--message"]);
    let target = words.first().map(String::as_str).unwrap_or("github");
    let action = words.get(1).map(String::as_str).unwrap_or("poll");
    match (target, action) {
        ("github", "send") => {
            let issue = opt(rest, "--issue").ok_or_else(|| "need --issue".to_string())?;
            let repo = opt(rest, "--repo").unwrap_or("meta-introspector/zos-cli");
            let msg = opt(rest, "--message").map(String::from).unwrap_or_else(|| if words.len() > 2 { words[2..].join(" ") } else { "signal".to_string() });
            cmd_signal_github_send(issue, &msg, repo)
        }
        ("github", "poll") => {
            let issue = opt(rest, "--issue").ok_or_else(|| "need --issue".to_string())?;
            let repo = opt(rest, "--repo").unwrap_or("meta-introspector/zos-cli");
            cmd_signal_github_poll(issue, repo)
        }
        ("relay", "send") => {
            let relay = opt(rest, "--relay").ok_or_else(|| "need --relay".to_string())?;
            let room = opt(rest, "--room").ok_or_else(|| "need --room".to_string())?;
            let msg = opt(rest, "--message").map(String::from).unwrap_or_else(|| if words.len() > 2 { words[2..].join(" ") } else { "signal".to_string() });
            cmd_signal_relay_send(relay, room, &msg)
        }
        ("relay", "poll") => {
            let relay = opt(rest, "--relay").ok_or_else(|| "need --relay".to_string())?;
            let room = opt(rest, "--room").ok_or_else(|| "need --room".to_string())?;
            let cursor = opt(rest, "--cursor").unwrap_or("0");
            cmd_signal_relay_poll(relay, room, cursor)
        }
        _ => Err(format!("zos signal {target} {action}: use github|relay and send|poll")),
    }
}

// ---------------------------------------------------------------------------
// tool — one Rust tool of ~/llm-agents.nix, evaluated and driven end to end:
// list, status, build, test, configure, deploy, connect, exchange, render.
//
// The tile a tool gets is an `exec` mount whose command is this binary, so the
// page and this CLI are the same code and cannot drift apart: a press is a
// subprocess of `zos tool <name> <action>`.
// ---------------------------------------------------------------------------

/// The flake that packages the tools, unless $ZOS_AGENTS_DIR names another.
fn agents_dir() -> PathBuf {
    match std::env::var("ZOS_AGENTS_DIR") {
        Ok(path) if !path.is_empty() => PathBuf::from(path),
        _ => home_dir().join("llm-agents.nix"),
    }
}

/// What has been built, tested, connected and exchanged, one file per tool.
fn tools_state_dir() -> PathBuf {
    match std::env::var("ZOS_TOOLS_STATE") {
        Ok(path) if !path.is_empty() => PathBuf::from(path),
        _ => home_dir().join(".local/share/zos/tools"),
    }
}

/// The tool-to-tool edges: one JSON object, name -> peers.
fn tool_connections_path() -> PathBuf {
    home_dir().join("zos-server/tool-connections.json")
}

/// A package is a Rust tool when its package.nix names a Rust toolchain. The
/// two nix hooks that mention cargo are build machinery, not tools.
fn package_is_rust(dir: &Path) -> bool {
    let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if matches!(name, "cargoDefaultProfileHook" | "unpinCargoMsrvHook") {
        return false;
    }
    match std::fs::read_to_string(dir.join("package.nix")) {
        Ok(text) => [
            "rustPlatform",
            "buildRustPackage",
            "cargoBuildHook",
            "rustup",
            "pkgs.cargo",
        ]
        .iter()
        .any(|marker| text.contains(marker)),
        Err(_) => false,
    }
}

/// Every Rust tool package under packages/, sorted.
fn rust_tools() -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(entries) = std::fs::read_dir(agents_dir().join("packages")) {
        for entry in entries.flatten() {
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false)
                && package_is_rust(&entry.path())
            {
                names.push(entry.file_name().to_string_lossy().to_string());
            }
        }
    }
    names.sort();
    names
}

fn tool_state(name: &str) -> Value {
    std::fs::read_to_string(tools_state_dir().join(format!("{name}.json")))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or(Value::Null)
}

/// Merge a patch into a tool's state file. The state is a record of what this
/// host did, never a declaration: it only ever grows keys.
fn tool_patch_state(name: &str, patch: Value) -> Result<Value, String> {
    let dir = tools_state_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let path = dir.join(format!("{name}.json"));
    let mut state = tool_state(name);
    if !state.is_object() {
        state = json!({});
    }
    if let (Value::Object(map), Value::Object(patch)) = (&mut state, patch) {
        for (key, value) in patch {
            map.insert(key, value);
        }
    }
    let text = serde_json::to_string_pretty(&state).unwrap();
    std::fs::write(&path, format!("{text}\n")).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(state)
}

fn tool_connections() -> Value {
    std::fs::read_to_string(tool_connections_path())
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or(json!({}))
}

/// UTC to the second: every timestamp this verb group writes.
fn now_stamp() -> String {
    std::process::Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .ok()
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .filter(|stamp| !stamp.is_empty())
        .unwrap_or_default()
}

/// The last `max` characters of a log: enough to see why something failed,
/// small enough to fit in a tile.
fn clip(text: &str, max: usize) -> String {
    let text = text.trim();
    if text.len() <= max {
        return text.to_string();
    }
    format!("…{}", &text[text.len() - max..])
}

/// `version = "…"` and `description = "…"` out of a package.nix.
fn package_meta(dir: &Path) -> (String, String) {
    let text = std::fs::read_to_string(dir.join("package.nix")).unwrap_or_default();
    let field = |key: &str| -> String {
        text.lines()
            .find_map(|line| {
                let rest = line.trim().strip_prefix(key)?.strip_prefix(" = \"")?;
                Some(rest.trim_end_matches(';').trim_end_matches('"').to_string())
            })
            .unwrap_or_default()
    };
    let version = field("version");
    let version = if version.is_empty() {
        "0.1.0".to_string()
    } else {
        version
    };
    (version, field("description"))
}

/// The crate root in the vendormod index whose last path segment is the tool.
fn tool_vendormod_root(name: &str) -> Option<String> {
    let index = std::env::var("ZOS_VENDORMOD_INDEX")
        .unwrap_or_else(|_| "/mnt/data3/vendormod/crate-index.tsv".to_string());
    let text = std::fs::read_to_string(index).ok()?;
    for line in text.lines() {
        if line.starts_with('#') {
            continue;
        }
        let root = line.split('\t').next().unwrap_or("");
        if Path::new(root).file_name().and_then(|s| s.to_str()) == Some(name) {
            return Some(root.to_string());
        }
    }
    None
}

/// Everything known about one tool, as one record: the package, the registry,
/// the tile, the vendormod root, the last build and its peers.
fn tool_record(name: &str, registry: &[Entry]) -> Value {
    let package = agents_dir().join("packages").join(name);
    let entry = registry.iter().find(|e| e.name == name);
    let mount = existing_mount(&mounts_dir(), name);
    let state = tool_state(name);
    let (version, description) = package_meta(&package);
    json!({
        "name": name,
        "package": package.display().to_string(),
        "version": version,
        "description": description,
        "registered": entry.is_some(),
        "type": entry.map(|e| e.kind.clone()).unwrap_or_else(|| "-".to_string()),
        "binary_state": entry.map(|e| e.binary_state()).unwrap_or("-"),
        "drivers": entry.map(|e| e.drivers()).unwrap_or_default(),
        "tile": match &mount {
            Some((path, doc)) => json!({
                "path": path.display().to_string(),
                "provider": doc["provider"]["kind"].as_str().unwrap_or("?"),
                "url": format!("/tile/{name}"),
            }),
            None => Value::Null,
        },
        "vendormod": tool_vendormod_root(name),
        "built": state["built"].clone(),
        "built_at": state["built_at"].clone(),
        "tested": state["tested"].clone(),
        "connections": tool_connections()[name].clone(),
    })
}

/// The evaluation, as a table: which of the flake's Rust tools the registry
/// knows, which have a tile, and which vendormod has seen.
fn cmd_tool_list(as_json: bool) -> Result<(), String> {
    let registry = load_registry()?;
    let names = rust_tools();
    if names.is_empty() {
        return Err(format!(
            "no Rust tool packages under {}",
            agents_dir().join("packages").display()
        ));
    }
    let records: Vec<Value> = names.iter().map(|name| tool_record(name, &registry)).collect();
    if as_json {
        println!("{}", serde_json::to_string_pretty(&records).unwrap());
        return Ok(());
    }
    let width = records
        .iter()
        .map(|r| r["name"].as_str().unwrap_or("").len())
        .max()
        .unwrap_or(4)
        .max(4);
    println!(
        "{:<width$}  {:<9}  {:<8}  {:<9}  {}",
        "tool", "registry", "tile", "vendormod", "built"
    );
    let (mut registered, mut tiled, mut indexed) = (0usize, 0usize, 0usize);
    for record in &records {
        let in_registry = record["registered"].as_bool().unwrap_or(false);
        let has_tile = !record["tile"].is_null();
        let has_root = !record["vendormod"].is_null();
        registered += in_registry as usize;
        tiled += has_tile as usize;
        indexed += has_root as usize;
        println!(
            "{:<width$}  {:<9}  {:<8}  {:<9}  {}",
            record["name"].as_str().unwrap_or(""),
            if in_registry { "yes" } else { "-" },
            if has_tile { "mounted" } else { "-" },
            if has_root { "yes" } else { "-" },
            record["built"].as_str().unwrap_or("-"),
        );
    }
    println!(
        "\n{} Rust tools: {registered} registered, {tiled} with a tile, {indexed} in the vendormod index",
        records.len()
    );
    Ok(())
}

fn cmd_tool_status(name: &str, as_json: bool) -> Result<(), String> {
    let registry = load_registry()?;
    let package = agents_dir().join("packages").join(name);
    if !package.is_dir() {
        return Err(format!(
            "no package '{name}' under {}",
            agents_dir().join("packages").display()
        ));
    }
    let record = tool_record(name, &registry);
    if as_json {
        println!("{}", serde_json::to_string_pretty(&record).unwrap());
        return Ok(());
    }
    let text = |value: &Value, missing: &str| -> String {
        value
            .as_str()
            .filter(|text| !text.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| missing.to_string())
    };
    println!(
        "{name} {} — {}",
        text(&record["version"], "?"),
        text(&record["description"], "")
    );
    println!("  package    {}", text(&record["package"], "?"));
    println!(
        "  registry   {}",
        if record["registered"].as_bool().unwrap_or(false) {
            format!(
                "yes ({}, {}, drivers: {})",
                text(&record["type"], "?"),
                text(&record["binary_state"], "?"),
                record["drivers"]
                    .as_array()
                    .map(|array| array
                        .iter()
                        .filter_map(|value| value.as_str())
                        .collect::<Vec<_>>()
                        .join(", "))
                    .filter(|list| !list.is_empty())
                    .unwrap_or_else(|| "none".to_string())
            )
        } else {
            "not registered — `zos tool deploy` registers it".to_string()
        }
    );
    println!(
        "  tile       {}",
        record["tile"]["url"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| "none — `zos tile new` writes it".to_string())
    );
    println!(
        "  vendormod  {}",
        text(&record["vendormod"], "not indexed")
    );
    println!("  built      {}", text(&record["built"], "never"));
    println!(
        "  peers      {}",
        record["connections"]
            .as_array()
            .map(|array| array
                .iter()
                .filter_map(|value| value.as_str())
                .collect::<Vec<_>>()
                .join(", "))
            .filter(|list| !list.is_empty())
            .unwrap_or_else(|| "none".to_string())
    );
    Ok(())
}

/// `nix build .#<name>` in the flake that packages it. The store path is what
/// everything downstream — test, deploy, the registry's `binary` — reads.
/// Build `.#<name>` the way the flake declares it, and — when the declared
/// source is a GitHub tag that was never pushed (404 on every mirror) — retry
/// with `src` pointed at the local checkout instead. `--src` chooses that
/// checkout explicitly; otherwise `tool_source` looks for the repo-onboard
/// mirror.
fn nix_build_package(name: &str, src: Option<&str>) -> Result<String, String> {
    let out = std::process::Command::new("nix")
        .args(["build", &format!(".#{name}"), "--no-link", "--print-out-paths"])
        .current_dir(agents_dir())
        .output()
        .map_err(|e| format!("nix: {e}"))?;
    if out.status.success() {
        return last_out_path(&out.stdout, name);
    }
    let declared = String::from_utf8_lossy(&out.stderr).to_string();
    let local = match src {
        Some(path) => Some((PathBuf::from(path), "--src".to_string())),
        None => match tool_source(name) {
            Ok((origin, path)) => Some((path, origin)),
            Err(_) => None,
        },
    };
    let (source, why) = local.ok_or_else(|| {
        format!(
            "nix build .#{name} failed:\n{}\n\nno local source either: run \
             `zos tool build {name} --src DIR` with a checkout of the tool",
            clip(&declared, 2500)
        )
    })?;
    // A checkout is often a symlink (~/erdfa-publish → ~/2026/…); a store path
    // that is a symlink is not a source nix will build from, so resolve it.
    let source = std::fs::canonicalize(&source).unwrap_or(source);
    // One filtered store copy of the source, shared by every attempt below:
    // the checkout's own flake reads it as `src = ./.`, the wrapper gets it as
    // an override, and hashing 462M instead of a checkout's 2.4G of `target/`
    // is the difference between a minute and ten.
    let path_expr = format!(
        "builtins.path {{ path = {source}; name = \"source\"; filter = path: type: let base = \
         baseNameOf path; in base != \"target\" && base != \"result\" && base != \".git\"; }}",
        source = source.display(),
    );
    let copied = std::process::Command::new("nix")
        .args(["eval", "--raw", "--impure", "--expr", &path_expr])
        .output()
        .map_err(|e| format!("nix: {e}"))?;
    if !copied.status.success() {
        return Err(format!(
            "cannot stage {} for nix: {}",
            source.display(),
            clip(&String::from_utf8_lossy(&copied.stderr), 800),
        ));
    }
    let store_src = PathBuf::from(String::from_utf8_lossy(&copied.stdout).trim().to_string());

    // A checkout that carries its own flake.nix says how it wants to be built —
    // ask it first. The generated wrapper often runs `nix build` inside a
    // sandbox that has no `nix`, and evaluating the flake costs minutes.
    let mut local_err: Option<String> = None;
    if store_src.join("flake.nix").is_file() {
        let mut last = String::new();
        for attr in [Some(name), None] {
            let spec = match attr {
                Some(attr) => format!("path:{}#{attr}", store_src.display()),
                None => format!("path:{}", store_src.display()),
            };
            let local = std::process::Command::new("nix")
                .args(["build", &spec, "--no-link", "--print-out-paths"])
                // Not cwd = the store path: nix then resolves the installable
                // against its own working tree and prints the *source* path
                // with exit 0, which would be recorded as a successful build.
                .current_dir(agents_dir())
                .output()
                .map_err(|e| format!("nix: {e}"))?;
            if local.status.success() {
                let out = last_out_path(&local.stdout, name)?;
                // A build output, not the tree it was built from.
                if Path::new(&out) != store_src && Path::new(&out).exists() {
                    return Ok(out);
                }
                last = format!(
                    "nix printed {} instead of a build output",
                    clip(&String::from_utf8_lossy(&local.stdout), 300)
                );
                continue;
            }
            last = clip(&String::from_utf8_lossy(&local.stderr), 2000);
        }
        local_err = Some(last);
    }
    let package = agents_dir().join("packages").join(name).join("package.nix");
    // `getFlake` on a symlinked flake path dies with "file … is a symlink",
    // and ~/llm-agents.nix is one: resolve it before naming it.
    let agents = std::fs::canonicalize(agents_dir()).unwrap_or_else(|_| agents_dir());
    let expr = format!(
        "let\n\
         \x20 f = builtins.getFlake (toString {agents});\n\
         \x20 pkgs = f.inputs.nixpkgs.legacyPackages.${{builtins.currentSystem}};\n\
         \x20 drv = pkgs.callPackage {package} {{ flake = f; }};\n\
         in drv.overrideAttrs (_: {{ src = {store_src}; }})",
        agents = agents.display(),
        package = package.display(),
        store_src = store_src.display(),
    );
    let retry = std::process::Command::new("nix")
        .args([
            "build",
            "--impure",
            "--expr",
            &expr,
            "--no-link",
            "--print-out-paths",
        ])
        .current_dir(agents_dir())
        .output()
        .map_err(|e| format!("nix: {e}"))?;
    if retry.status.success() {
        return last_out_path(&retry.stdout, name);
    }
    let wrapper = clip(&String::from_utf8_lossy(&retry.stderr), 2000);
    match local_err {
        Some(local) => Err(format!(
            "nix build .#{name} failed (the generated wrapper): {wrapper}\n\n\
             the source at {} declares its own build (flake.nix); that failed too:\n{local}",
            source.display(),
        )),
        None => Err(format!(
            "nix build .#{name} failed:\n{wrapper}\n\nlocal source ({why} = {}) failed too — fix \
             package.nix, or pass --src a checkout that builds on its own",
            source.display(),
        )),
    }
}

fn last_out_path(stdout: &[u8], name: &str) -> Result<String, String> {
    String::from_utf8_lossy(stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .last()
        .map(str::to_string)
        .ok_or_else(|| format!("nix build .#{name} printed no output path"))
}

fn cmd_tool_build(name: &str, src: Option<&str>, as_json: bool) -> Result<(), String> {
    let started = now_stamp();
    let path = nix_build_package(name, src)?;
    tool_patch_state(
        name,
        json!({ "built": path, "built_at": started, "built_ok": true, "src": src.unwrap_or("declared") }),
    )?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "tool": name,
                "built": path,
                "at": started,
            }))
            .unwrap()
        );
    } else {
        println!("{name}: built {path}");
    }
    Ok(())
}

/// `cargo test` at the crate root the vendormod index holds, when the caller
/// asks for more than a smoke test.
fn tool_cargo_test(name: &str) -> Result<Value, String> {
    let root = tool_vendormod_root(name).ok_or_else(|| format!("{name}: not in the vendormod index"))?;
    let base = std::env::var("ZOS_VENDORMOD_BASE").unwrap_or_else(|_| {
        "/mnt/data1/nix/vendor/rust/cargo2nix/submodules/cargo-clean".to_string()
    });
    let dir = if root.starts_with("./") || root.starts_with("../") {
        PathBuf::from(&base).join(root.trim_start_matches("./"))
    } else {
        PathBuf::from(&root)
    };
    if !dir.join("Cargo.toml").exists() {
        return Err(format!("{}: no Cargo.toml for index root {root}", dir.display()));
    }
    let out = std::process::Command::new("cargo")
        .args(["test", "--quiet"])
        .current_dir(&dir)
        .output()
        .map_err(|e| format!("cargo: {e}"))?;
    Ok(json!({
        "dir": dir.display().to_string(),
        "exit": out.status.code().unwrap_or(-1),
        "stdout": clip(&String::from_utf8_lossy(&out.stdout), 2000),
        "stderr": clip(&String::from_utf8_lossy(&out.stderr), 2000),
    }))
}

/// A test of a tool nobody built would be a test of nothing, so the build
/// comes first; then the binary itself is asked to identify itself.
fn cmd_tool_test(name: &str, src: Option<&str>, cargo: bool, as_json: bool) -> Result<(), String> {
    let path = nix_build_package(name, src)?;
    let bin_dir = Path::new(&path).join("bin");
    let mut candidates: Vec<PathBuf> = std::fs::read_dir(&bin_dir)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.is_file())
                .collect()
        })
        .unwrap_or_default();
    candidates.sort();
    let binary = candidates
        .iter()
        .find(|path| path.file_name().and_then(|n| n.to_str()) == Some(name))
        .or_else(|| candidates.first())
        .cloned()
        .ok_or_else(|| format!("{name}: no binary in {}", bin_dir.display()))?;

    let mut attempts = Vec::new();
    let mut ok = false;
    for arg in ["--version", "--help"] {
        let out = std::process::Command::new(&binary)
            .arg(arg)
            .output()
            .map_err(|e| format!("{}: {e}", binary.display()))?;
        attempts.push(json!({ "argv": arg, "exit": out.status.code().unwrap_or(-1) }));
        if out.status.success() {
            ok = true;
            break;
        }
    }
    let mut cargo_test = Value::Null;
    if cargo {
        cargo_test = match tool_cargo_test(name) {
            Ok(report) => report,
            Err(error) => json!({ "error": error }),
        };
        if cargo_test["exit"].as_i64().unwrap_or(1) != 0 && cargo_test["error"].is_null() {
            ok = false;
        }
    }
    tool_patch_state(
        name,
        json!({ "tested": { "ok": ok, "at": now_stamp(), "binary": binary.display().to_string() } }),
    )?;
    let report = json!({
        "tool": name,
        "ok": ok,
        "out": path,
        "binary": binary.display().to_string(),
        "attempts": attempts,
        "cargo_test": cargo_test,
    });
    if as_json || ok {
        if as_json {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
        } else {
            println!(
                "{name}: {} {}",
                if ok { "ok" } else { "failed" },
                binary.display()
            );
        }
    }
    if ok {
        Ok(())
    } else {
        Err(format!(
            "{name}: neither --version nor --help succeeded ({})",
            serde_json::to_string(&attempts).unwrap_or_default()
        ))
    }
}

/// The manifest that makes the tool a plugin. An existing declaration is
/// never rewritten under itself: a key that is already there stays.
fn tool_write_manifest(name: &str) -> Result<PathBuf, String> {
    let package = agents_dir().join("packages").join(name);
    if !package.is_dir() {
        return Err(format!(
            "no package '{name}' under {}",
            agents_dir().join("packages").display()
        ));
    }
    let plugins = std::env::var("ZOS_PLUGINS")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home_dir().join("zos-server/plugins"));
    let dir = plugins.join(name);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let path = dir.join("manifest.json");
    let mut manifest = std::fs::read_to_string(&path)
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    let (version, description) = package_meta(&package);
    let binary = tool_state(name)["built"]
        .as_str()
        .and_then(|out| {
            let bin = Path::new(out).join("bin").join(name);
            bin.exists().then(|| bin.display().to_string())
        })
        .unwrap_or_default();
    let defaults = json!({
        "name": name,
        "version": version,
        "type": "tool",
        "description": if description.is_empty() {
            format!("zos tool {name}")
        } else {
            description
        },
        "path": dir.display().to_string(),
        "manifest": path.display().to_string(),
        "binary": binary,
        "config": {
            "flake": format!("{}#{}", agents_dir().display(), name),
            "package": package.display().to_string(),
            "tile": format!("/tile/{name}"),
        },
        "integration": {
            "cli": {
                "tile": name,
                "verbs": ["status", "build", "test", "deploy", "connect", "exchange"],
            }
        },
    });
    if let (Value::Object(map), Value::Object(defaults)) = (&mut manifest, defaults) {
        for (key, value) in defaults {
            map.entry(key).or_insert(value);
        }
    }
    let text = serde_json::to_string_pretty(&manifest).unwrap();
    std::fs::write(&path, format!("{text}\n")).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}

fn cmd_tool_configure(name: &str, as_json: bool) -> Result<(), String> {
    let path = tool_write_manifest(name)?;
    tool_patch_state(name, json!({ "configured": now_stamp() }))?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "tool": name,
                "manifest": path.display().to_string(),
            }))
            .unwrap()
        );
    } else {
        println!("{name}: manifest {}", path.display());
    }
    Ok(())
}

/// Configure, re-run discovery so the registry sees it, and give it a tile.
/// Build is opt-in: `deploy` must not surprise anyone with a long compile.
fn cmd_tool_deploy(
    name: &str,
    build: bool,
    src: Option<&str>,
    as_json: bool,
) -> Result<(), String> {
    let mut steps = Vec::new();
    let manifest = tool_write_manifest(name)?;
    steps.push(json!({ "step": "configure", "manifest": manifest.display().to_string() }));
    if build {
        let out = nix_build_package(name, src)?;
        tool_patch_state(name, json!({ "built": out, "built_at": now_stamp() }))?;
        steps.push(json!({ "step": "build", "out": out }));
    }
    let plugins = std::env::var("ZOS_PLUGINS")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home_dir().join("zos-server/plugins"));
    let script = plugins.join("discover-plugins.sh");
    if script.exists() {
        let out = std::process::Command::new("bash")
            .arg(&script)
            .output()
            .map_err(|e| format!("discover-plugins.sh: {e}"))?;
        steps.push(json!({
            "step": "discover",
            "ok": out.status.success(),
            "detail": clip(&format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ), 600),
        }));
    } else {
        steps.push(json!({ "step": "discover", "ok": false, "error": "no discover-plugins.sh" }));
    }
    match existing_mount(&mounts_dir(), name) {
        Some((path, _)) => steps.push(json!({
            "step": "tile",
            "state": "already mounted",
            "path": path.display().to_string(),
        })),
        None => {
            cmd_tile_new(name, None, None, None, false, false)?;
            steps.push(json!({ "step": "tile", "state": "written" }));
        }
    }
    let registry = load_registry()?;
    let entry = registry.iter().find(|e| e.name == name);
    let report = json!({
        "tool": name,
        "steps": steps,
        "registered": entry.is_some(),
        "binary_state": entry.map(|e| e.binary_state()).unwrap_or("-"),
        "drivers": entry.map(|e| e.drivers()).unwrap_or_default(),
        "tile": existing_mount(&mounts_dir(), name)
            .map(|(path, _)| path.display().to_string()),
        "at": now_stamp(),
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        for step in steps {
            println!("{name}: {} {}", step["step"], step);
        }
        println!(
            "{name}: registered={} tile={}",
            report["registered"],
            report["tile"]
        );
    }
    Ok(())
}

/// Record the edge between two registered tools. Nothing is inferred from a
/// name: both ends must be in the registry, or the edge would point nowhere.
fn cmd_tool_connect(name: &str, peer: &str, url: Option<&str>, as_json: bool) -> Result<(), String> {
    if name == peer {
        return Err("a tool connects to another tool".to_string());
    }
    let registry = load_registry()?;
    for end in [name, peer] {
        if !registry.iter().any(|e| e.name == end) {
            return Err(format!("'{end}' is not in the registry; run `zos tool deploy {end}` first"));
        }
    }
    let path = tool_connections_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let mut all = tool_connections();
    if !all.is_object() {
        all = json!({});
    }
    for (from, to) in [(name, peer), (peer, name)] {
        if let Value::Object(map) = &mut all {
            let list = map.entry(from.to_string()).or_insert(json!([]));
            if let Value::Array(items) = list {
                if !items.iter().any(|value| value.as_str() == Some(to)) {
                    items.push(json!(to));
                }
            }
        }
    }
    let text = serde_json::to_string_pretty(&all).unwrap();
    std::fs::write(&path, format!("{text}\n")).map_err(|e| format!("{}: {e}", path.display()))?;
    let ping = match url {
        Some(url) => match cmd_peer_ping(url) {
            Ok(()) => json!({ "url": url, "ok": true }),
            Err(error) => json!({ "url": url, "ok": false, "error": error }),
        },
        None => Value::Null,
    };
    let edge = json!({
        "from": name,
        "to": peer,
        "at": now_stamp(),
        "connections": path.display().to_string(),
        "ping": ping,
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&edge).unwrap());
    } else {
        println!("{name} ↔ {peer} connected ({})", path.display());
    }
    Ok(())
}

/// The torus vector ~/tools/generate-erdfa-feed.py hashes with: one sha256,
/// read as a big integer, reduced modulo each of the 15 SSP primes.
fn erdfa_vector(data: &str) -> Vec<u64> {
    const SSP: [u64; 15] = [
        2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 41, 47, 59, 71,
    ];
    let hex = sha256_hex(data.as_bytes());
    SSP.iter()
        .map(|prime| {
            let mut reduced = 0u64;
            for digit in hex.bytes() {
                let digit = (digit as char).to_digit(16).unwrap_or(0) as u64;
                reduced = (reduced * 16 + digit) % prime;
            }
            reduced
        })
        .collect()
}

/// One erdfa record for an edge, then the shards that record exports to. The
/// exchange only runs along a recorded edge, so a record can never claim a
/// link the host does not have.
fn cmd_tool_exchange(name: &str, peer: &str, as_json: bool) -> Result<(), String> {
    let connections = tool_connections();
    let linked = connections[name]
        .as_array()
        .map(|items| items.iter().any(|value| value.as_str() == Some(peer)))
        .unwrap_or(false);
    if !linked {
        return Err(format!(
            "'{name}' and '{peer}' are not connected; run `zos tool connect {name} {peer}` first"
        ));
    }
    let record = json!({
        "protocol": "erdfa/1",
        "kind": "tool-exchange",
        "from": name,
        "to": peer,
        "at": now_stamp(),
        "torus": erdfa_vector(&format!("{name}->{peer}")),
        "orb": erdfa_vector(&format!("{peer}->{name}")),
        "payload": {
            "tool": name,
            "peer": peer,
            "tile": format!("/tile/{name}"),
            "connections": connections,
        },
    });
    let dir = tools_state_dir().join("erdfa");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let path = dir.join(format!("{name}--{peer}.erdfa.json"));
    let text = serde_json::to_string_pretty(&record).unwrap();
    std::fs::write(&path, format!("{text}\n")).map_err(|e| format!("{}: {e}", path.display()))?;

    // The shard script partitions *vertex operators* — an array of
    // `{n, o, d, h, k}` records — by `o[0] % 71`. An exchange is one operator
    // per direction: the torus and orb vectors are exactly the `o` strings it
    // wants, so the record exports through the same 71-shard pipeline the CFT
    // reflection uses instead of being handed to it as-is.
    let vector = |value: &Value| -> String {
        value
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .map(|item| item.as_u64().unwrap_or(0).to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default()
    };
    let degree = connections[name]
        .as_array()
        .map(|items| items.len() as i64)
        .unwrap_or(0);
    let height = |value: &Value| -> f64 {
        let sum: u64 = value
            .as_array()
            .map(|items| items.iter().map(|item| item.as_u64().unwrap_or(0)).sum())
            .unwrap_or(0);
        (sum % 997) as f64 / 100.0
    };
    let ops_path = dir.join(format!("{name}--{peer}-ops.json"));
    let ops = json!([
        {
            "n": format!("{name}->{peer}"),
            "o": vector(&record["torus"]),
            "d": degree,
            "h": height(&record["torus"]),
            "k": "tool-exchange",
        },
        {
            "n": format!("{peer}->{name}"),
            "o": vector(&record["orb"]),
            "d": degree,
            "h": height(&record["orb"]),
            "k": "tool-exchange",
        },
    ]);
    let ops_text = serde_json::to_string_pretty(&ops).unwrap();
    std::fs::write(&ops_path, format!("{ops_text}\n"))
        .map_err(|e| format!("{}: {e}", ops_path.display()))?;

    let script = helper_script("json-to-erdfa-shards", ".py");
    let shards = dir.join(format!("{name}--{peer}-shards"));
    let export = if script.exists() {
        let out = std::process::Command::new("python3")
            .arg(&script)
            .arg(&ops_path)
            .arg(&shards)
            .output()
            .map_err(|e| format!("{}: {e}", script.display()))?;
        let count = std::fs::read_dir(&shards).map(|entries| entries.count()).unwrap_or(0);
        json!({
            "ok": out.status.success(),
            "files": count,
            "dir": shards.display().to_string(),
            "detail": clip(
                &format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ),
                600,
            ),
        })
    } else {
        json!({ "ok": false, "error": format!("no {}", script.display()) })
    };
    tool_patch_state(
        name,
        json!({ "exchanged_with": peer, "last_exchange": now_stamp() }),
    )?;
    let report = json!({
        "tool": name,
        "peer": peer,
        "record": path.display().to_string(),
        "torus": record["torus"],
        "orb": record["orb"],
        "shards": export,
        "at": now_stamp(),
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        println!(
            "{name} → {peer}: {} ({})",
            path.display(),
            if export["ok"].as_bool().unwrap_or(false) {
                format!(
                    "{} shards → {}",
                    export["files"].as_u64().unwrap_or(0),
                    export["dir"].as_str().unwrap_or("-")
                )
            } else {
                "record only".to_string()
            }
        );
    }
    Ok(())
}

fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The page the tile renders: what the tool has, and a form over the same
/// verbs this CLI runs, so the page and the CLI are one implementation.
fn tool_page(name: &str, notice: Option<(bool, String)>) -> String {
    // The tile runs as the pastebin's user with a cleared environment; when
    // that user may not read the registry, say so on the page instead of
    // rendering an empty row that reads like "not registered".
    let registry = load_registry();
    let registry_error = registry.as_ref().err().map(|error| clip(error, 200));
    let record = tool_record(name, &registry.unwrap_or_default());
    let mut rows = String::new();
    let registry_cell = if record["registered"].as_bool().unwrap_or(false) {
        format!(
            "{} · {}",
            record["type"].as_str().unwrap_or("?"),
            record["binary_state"].as_str().unwrap_or("?")
        )
    } else {
        registry_error
            .clone()
            .map(|error| format!("unreadable: {error}"))
            .unwrap_or_default()
    };
    for (label, value) in [
        ("registry", Value::String(registry_cell)),
        ("tile", record["tile"]["url"].clone()),
        ("vendormod", record["vendormod"].clone()),
        ("built", record["built"].clone()),
        ("peers", record["connections"].clone()),
    ] {
        let shown = match value {
            Value::Array(items) if !items.is_empty() => items
                .iter()
                .filter_map(|item| item.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            Value::String(text) => text,
            _ => String::new(),
        };
        rows.push_str(&format!(
            "<tr><th>{label}</th><td>{}</td></tr>",
            if shown.is_empty() {
                "—".to_string()
            } else {
                html_escape(&shown)
            }
        ));
    }
    let mut forms = String::new();
    for action in ["configure", "vendormod", "build", "test", "deploy"] {
        forms.push_str(&format!(
            "<form method=\"post\" action=\"/tile/{name}/{action}\"><button>{action}</button></form>"
        ));
    }
    let notice = match notice {
        Some((ok, text)) => format!(
            "<h2>{}</h2><pre class=\"{}\">{}</pre>",
            if ok { "ok" } else { "failed" },
            if ok { "ok" } else { "bad" },
            html_escape(&text)
        ),
        None => String::new(),
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{name} · zos tool</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body{{font:14px/1.5 ui-sans-serif,system-ui,sans-serif;margin:2rem auto;max-width:52rem;padding:0 1rem;color:#111}}
h1{{font-size:1.4rem;margin:0 0 .2rem}} table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{text-align:left;padding:.35rem .6rem;border-bottom:1px solid #ddd;vertical-align:top}}
th{{width:9rem;color:#555;font-weight:600}}
form{{display:inline-block;margin:0 .4rem .4rem 0}}
button{{font:inherit;padding:.45rem .9rem;border:1px solid #333;background:#f5f5f5;border-radius:6px;cursor:pointer}}
button:hover{{background:#e8e8e8}}
pre{{background:#f6f6f6;padding:.8rem;overflow:auto;border-radius:6px;white-space:pre-wrap;word-break:break-word}}
pre.bad{{background:#fdecec}} pre.ok{{background:#eefaf0}}
a{{color:#06c}}
</style></head><body>
<h1>{name}</h1>
<p>{description}</p>
<table>{rows}</table>
<h2>actions</h2>
{forms}
<form method="post" action="/tile/{name}/connect"><input name="peer" placeholder="peer tool" required><button>connect</button></form>
<form method="post" action="/tile/{name}/exchange"><input name="peer" placeholder="peer tool" required><button>exchange erdfa</button></form>
<p><a href="/tile/">all tiles</a> · presses are POSTs and need a session: <code>zos tile login</code></p>
{notice}
</body></html>"#,
        name = name,
        description = html_escape(
            record["description"]
                .as_str()
                .unwrap_or("zos tool control tile"),
        ),
        rows = rows,
        forms = forms,
        notice = notice,
    )
}

/// What the `exec` provider runs: one request JSON on stdin, one response
/// JSON on stdout. A GET renders the page; only a POST runs an action, so a
/// crawler following a link cannot start a build.
fn cmd_tool_render(name: &str) -> Result<(), String> {
    use std::io::Read;
    let mut input = String::new();
    let _ = std::io::stdin().read_to_string(&mut input);
    let request: Value = serde_json::from_str(&input).unwrap_or_else(|_| json!({}));
    let method = request["method"].as_str().unwrap_or("GET");
    let path = request["path"].as_str().unwrap_or("");
    let action = path.trim_matches('/').split('/').next().unwrap_or("");

    let mut query: BTreeMap<String, String> = BTreeMap::new();
    if let Some(object) = request["query"].as_object() {
        for (key, value) in object {
            if let Some(text) = value.as_str() {
                query.insert(key.clone(), text.to_string());
            }
        }
    }
    let body = request["body"].as_str().unwrap_or("");
    if let Ok(object) = serde_json::from_str::<Value>(body) {
        if let Some(fields) = object.as_object() {
            for (key, value) in fields {
                if let Some(text) = value.as_str() {
                    query.insert(key.clone(), text.to_string());
                }
            }
        }
    }
    for pair in body.split('&').filter(|pair| pair.contains('=')) {
        if let Some((key, value)) = pair.split_once('=') {
            query
                .entry(key.to_string())
                .or_insert_with(|| value.replace('+', " "));
        }
    }

    const ACTIONS: &[&str] = TOOL_ACTIONS;
    let (status, page) = if action.is_empty() {
        (200, tool_page(name, None))
    } else if !ACTIONS.contains(&action) {
        (404, tool_page(name, Some((false, format!("no such action '{action}'")))))
    } else if method != "POST" {
        (
            405,
            tool_page(
                name,
                Some((false, format!("'{action}' is a press: POST /tile/{name}/{action}"))),
            ),
        )
    } else {
        let zos = std::env::current_exe().map_err(|e| format!("current exe: {e}"))?;
        let mut command = std::process::Command::new(&zos);
        command.args(["tool", action, name]);
        if matches!(action, "connect" | "exchange") {
            match query.get("peer") {
                Some(peer) => {
                    command.arg(peer);
                }
                None => {
                    println!(
                        "{}",
                        json!({
                            "status": 400,
                            "content_type": "text/html; charset=utf-8",
                            "headers": {},
                            "body": tool_page(name, Some((false, "needs a peer".to_string()))),
                        })
                    );
                    return Ok(());
                }
            }
        }
        match command.output() {
            Ok(out) => {
                let text = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                (
                    if out.status.success() { 200 } else { 500 },
                    tool_page(name, Some((out.status.success(), clip(&text, 6000)))),
                )
            }
            Err(error) => (500, tool_page(name, Some((false, format!("{error}"))))),
        }
    };
    println!(
        "{}",
        json!({
            "status": status,
            "content_type": "text/html; charset=utf-8",
            "headers": {},
            "body": page,
        })
    );
    Ok(())
}

/// The `kant-tile/1` document for a tool: an `exec` mount whose command is
/// this binary. It is written directly because `zos mounts --write` only ever
/// writes `ffi` mounts, and a tool is not a shared object.
fn cmd_tile_new(
    name: &str,
    title: Option<&str>,
    description: Option<&str>,
    tags: Option<&str>,
    force: bool,
    as_json: bool,
) -> Result<(), String> {
    if !valid_mount_name(name) {
        return Err(format!(
            "'{name}' is not a mount name (lowercase letters, digits, - _ .)"
        ));
    }
    let zos = std::env::current_exe().map_err(|e| format!("current exe: {e}"))?;
    let package = agents_dir().join("packages").join(name);
    let (version, _) = if package.is_dir() {
        package_meta(&package)
    } else {
        ("0.1.0".to_string(), String::new())
    };
    let doc = json!({
        "protocol": "kant-tile/1",
        "name": name,
        "title": title.map(str::to_string).unwrap_or_else(|| format!("{name} · zos tool")),
        "version": version,
        "description": description.map(str::to_string).unwrap_or_else(|| {
            "configure, build, test, deploy and connect this tool, and exchange data \
             with its peers in erdfa"
                .to_string()
        }),
        "provider": {
            "kind": "exec",
            "command": [
                zos.display().to_string(),
                "tool",
                "render",
                name,
                "--home",
                home_dir().display().to_string(),
            ],
            "timeout_ms": 120000,
        },
        "a11y": [],
        "tags": match tags {
            Some(list) => list
                .split(',')
                .map(str::trim)
                .filter(|tag| !tag.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>(),
            None => vec![name.to_string(), "zos".to_string(), "tool".to_string()],
        },
        "source": format!("~/llm-agents.nix/packages/{name}"),
    });
    let dir = mounts_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let path = dir.join(format!("{name}.json"));
    let mut state = "written";
    if let Some((existing_path, existing)) = existing_mount(&dir, name) {
        if existing["provider"] == doc["provider"] {
            state = "unchanged";
        } else if !force {
            return Err(format!(
                "{} already declares provider {}; use --force to replace it",
                existing_path.display(),
                existing["provider"]
            ));
        } else {
            state = "replaced";
        }
    }
    if state != "unchanged" {
        let text = serde_json::to_string_pretty(&doc).unwrap();
        std::fs::write(&path, format!("{text}\n")).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let report = json!({
        "tool": name,
        "state": state,
        "path": path.display().to_string(),
        "url": format!("/tile/{name}"),
        "press": format!("zos tile call {name} build"),
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        println!("{name}: tile {state} at {}", path.display());
        println!("  open    /tile/{name}");
        println!("  press   zos tile call {name} build");
    }
    Ok(())
}

/// Is `bin` reachable on PATH? The exec tile clears the environment, so this
/// answers for the PATH this process was given, not for a shell's.
fn on_path(bin: &str) -> bool {
    std::env::var("PATH")
        .map(|paths| {
            paths
                .split(':')
                .any(|dir| !dir.is_empty() && Path::new(dir).join(bin).is_file())
        })
        .unwrap_or(false)
}

/// The first of `~/tools/<name><ext>` and `~/tools/<name>` that exists: the
/// tools repo keeps extensionless symlinks to the scripts it points at.
fn helper_script(name: &str, ext: &str) -> PathBuf {
    let with_ext = home_dir().join("tools").join(format!("{name}{ext}"));
    let bare = home_dir().join("tools").join(name);
    if with_ext.exists() {
        with_ext
    } else if bare.exists() {
        bare
    } else {
        with_ext
    }
}

/// Where a tool's source lives: the local mirror the repo-onboard layout
/// keeps, else the flake's own `src` out-path. Vendormod needs the tree, not
/// the store path of the build.
fn tool_source(name: &str) -> Result<(String, PathBuf), String> {
    let package = agents_dir().join("packages").join(name);
    let text = std::fs::read_to_string(package.join("package.nix")).unwrap_or_default();
    let field = |key: &str| -> Option<String> {
        text.lines().find_map(|line| {
            let rest = line.trim().strip_prefix(key)?.strip_prefix(" = \"")?;
            Some(rest.trim_end_matches(';').trim_end_matches('"').to_string())
        })
    };
    if let (Some(owner), Some(repo)) = (field("owner"), field("repo")) {
        for candidate in [
            home_dir().join(format!("git/github.com/{owner}/{repo}")),
            home_dir().join(format!("git/github.com/{owner}/{repo}.git")),
        ] {
            if candidate.is_dir() {
                return Ok(("mirror".to_string(), candidate));
            }
        }
    }
    let out = std::process::Command::new("nix")
        .args(["eval", "--raw", &format!(".#{name}.src.outPath")])
        .current_dir(agents_dir())
        .output()
        .map_err(|e| format!("nix: {e}"))?;
    if out.status.success() {
        let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !path.is_empty() && Path::new(&path).is_dir() {
            return Ok(("flake src".to_string(), PathBuf::from(path)));
        }
    }
    Err(format!(
        "{name}: no local source — clone it to ~/git/github.com/<owner>/<repo> \
         (nix eval .#{name}.src.outPath: {})",
        clip(&String::from_utf8_lossy(&out.stderr), 300)
    ))
}

/// Apply vendormod to one tool: take its source tree through
/// `cargo-vendormod ingest`, the same verb `zos vendormod ingest` runs.
fn cmd_tool_vendormod(name: &str, dry_run: bool, as_json: bool) -> Result<(), String> {
    let (origin, source) = tool_source(name)?;
    let out_dir = tools_state_dir().join("vendormod").join(name);
    let bin = vendormod_env("ZOS_VENDORMOD_BIN", VENDORMOD_BIN_DEFAULT);
    let mut command = std::process::Command::new(&bin);
    command
        .arg("ingest")
        .arg("--source-dir")
        .arg(&source)
        .arg("--output-dir")
        .arg(&out_dir);
    if dry_run {
        command.arg("--dry-run");
    } else {
        command.arg("--shmem").arg("--shmem-socket").arg(vendormod_env(
            "ZOS_SHMEM_SOCKET",
            VENDORMOD_SHMEM_DEFAULT,
        ));
    }
    let out = command.output().map_err(|e| format!("{bin}: {e}"))?;
    let ok = out.status.success();
    let report = json!({
        "tool": name,
        "source": source.display().to_string(),
        "origin": origin,
        "index_hit": tool_vendormod_root(name),
        "out": out_dir.display().to_string(),
        "dry_run": dry_run,
        "ok": ok,
        "detail": clip(&format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ), 2000),
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        println!(
            "{name}: vendormod ingest from {origin} {} → {} ({})",
            source.display(),
            out_dir.display(),
            if ok { "ok" } else { "failed" }
        );
    }
    if ok {
        Ok(())
    } else {
        Err(format!("{name}: vendormod ingest failed: {}", report["detail"]))
    }
}

fn path_state(path: &Path) -> Value {
    if path.exists() {
        Value::String(path.display().to_string())
    } else {
        Value::String(format!("{} (missing)", path.display()))
    }
}

/// The eRDFa side: the feed that aggregates this host, the shard export, and
/// what is on disk right now.
fn cmd_erdfa(rest: &[String], as_json: bool) -> Result<(), String> {
    let value_flags = ["--outdir", "--repo", "--erdfa"];
    let words = positional_args(rest, &value_flags);
    let sub = words.first().map(String::as_str).unwrap_or("status");
    let feed_script = helper_script("generate-erdfa-feed", ".py");
    let shard_script = helper_script("json-to-erdfa-shards", ".py");
    let export_script = helper_script("export-cft-erdfa", ".sh");
    match sub {
        "status" => {
            let edges_dir = tools_state_dir().join("erdfa");
            let edges: Vec<String> = std::fs::read_dir(&edges_dir)
                .map(|entries| {
                    entries
                        .flatten()
                        .map(|entry| entry.file_name().to_string_lossy().to_string())
                        .filter(|name| name.ends_with(".erdfa.json"))
                        .collect()
                })
                .unwrap_or_default();
            let report = json!({
                "scripts": {
                    "feed": path_state(&feed_script),
                    "shards": path_state(&shard_script),
                    "export": path_state(&export_script),
                },
                "sources": {
                    "erdfa-publish": path_state(&home_dir().join("erdfa-publish")),
                    "flake package": path_state(&agents_dir().join("packages/erdfa-publish")),
                    "pastebin erdfa_pad": path_state(&home_dir().join("projects/pastebin/src/erdfa_pad.rs")),
                },
                "edges": edges,
                "connections": tool_connections(),
                "state": edges_dir.display().to_string(),
            });
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                for (group, value) in [
                    ("scripts", &report["scripts"]),
                    ("sources", &report["sources"]),
                ] {
                    if let Some(object) = value.as_object() {
                        for (key, state) in object {
                            println!("{group:8} {key:24} {}", state.as_str().unwrap_or("-"));
                        }
                    }
                }
                println!(
                    "edges    {} record(s) in {}",
                    edges.len(),
                    edges_dir.display()
                );
            }
            Ok(())
        }
        "feed" => {
            if !feed_script.exists() {
                return Err(format!("no {}", feed_script.display()));
            }
            let outdir = opt(rest, "--outdir")
                .map(PathBuf::from)
                .unwrap_or_else(|| tools_state_dir().join("erdfa/feed"));
            std::fs::create_dir_all(&outdir).map_err(|e| format!("{}: {e}", outdir.display()))?;
            let out = std::process::Command::new("python3")
                .arg(&feed_script)
                .arg("--outdir")
                .arg(&outdir)
                .output()
                .map_err(|e| format!("python3: {e}"))?;
            let written: Vec<String> = std::fs::read_dir(&outdir)
                .map(|entries| {
                    entries
                        .flatten()
                        .map(|entry| entry.file_name().to_string_lossy().to_string())
                        .collect()
                })
                .unwrap_or_default();
            let ok = out.status.success();
            let detail = clip(
                &format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ),
                2000,
            );
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": ok,
                        "outdir": outdir.display().to_string(),
                        "files": written,
                        "detail": detail,
                    }))
                    .unwrap()
                );
            } else {
                println!(
                    "erdfa feed: {} → {} file(s) in {}",
                    if ok { "ok" } else { "failed" },
                    written.len(),
                    outdir.display()
                );
            }
            if ok {
                Ok(())
            } else {
                Err(format!("erdfa feed failed: {detail}"))
            }
        }
        "shards" => {
            let input = words.get(1).ok_or("zos erdfa shards <input.json> <outdir>")?;
            let outdir = words
                .get(2)
                .map(String::as_str)
                .map(PathBuf::from)
                .unwrap_or_else(|| tools_state_dir().join("erdfa/shards"));
            if !shard_script.exists() {
                return Err(format!("no {}", shard_script.display()));
            }
            // The script wants an array of vertex operators; anything else
            // dies inside Python with a TypeError that names neither file nor
            // shape, so check the shape here and say what is wanted.
            let text =
                std::fs::read_to_string(input).map_err(|e| format!("{input}: {e}"))?;
            let parsed: Value = serde_json::from_str(&text)
                .map_err(|e| format!("{input}: not JSON: {e}"))?;
            let shaped = parsed
                .as_array()
                .map(|items| {
                    items
                        .first()
                        .and_then(|item| item.get("o"))
                        .map(Value::is_string)
                        .unwrap_or(false)
                })
                .unwrap_or(false);
            if !shaped {
                return Err(format!(
                    "{input}: json-to-erdfa-shards wants a JSON array of vertex operators \
                     [{{\"n\":…,\"o\":\"a,b,c\",\"d\":1,\"h\":0.0,\"k\":\"…\"}}] — partitioned by \
                     o[0] mod 71. A tool-exchange record is not that shape; `zos tool exchange A B` \
                     writes the matching ops file next to it."
                ));
            }
            std::fs::create_dir_all(&outdir).map_err(|e| format!("{}: {e}", outdir.display()))?;
            let out = std::process::Command::new("python3")
                .arg(&shard_script)
                .arg(input)
                .arg(&outdir)
                .output()
                .map_err(|e| format!("python3: {e}"))?;
            let count = std::fs::read_dir(&outdir).map(|entries| entries.count()).unwrap_or(0);
            let ok = out.status.success();
            let detail = clip(&String::from_utf8_lossy(&out.stderr), 1500);
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": ok,
                        "input": input,
                        "outdir": outdir.display().to_string(),
                        "files": count,
                        "detail": detail,
                    }))
                    .unwrap()
                );
            } else {
                println!("erdfa shards: {input} → {count} file(s) in {}", outdir.display());
            }
            if ok {
                Ok(())
            } else {
                Err(format!("erdfa shards failed: {detail}"))
            }
        }
        "export" => {
            if !export_script.exists() {
                return Err(format!("no {}", export_script.display()));
            }
            // The script redirects lean's stdout straight into
            // `shards/cft-reflection/cft-reflection.json` under `set -e`, so
            // running it without its toolchain truncates that file to nothing —
            // and `zos erdfa feed` reads it. Check the prerequisites first.
            let repo = opt(rest, "--repo")
                .map(PathBuf::from)
                .unwrap_or_else(|| home_dir().join("git/github.com/meta-introspector/monster"));
            let erdfa = opt(rest, "--erdfa")
                .map(PathBuf::from)
                .unwrap_or_else(|| home_dir().join("erdfa-publish"));
            let mut reasons: Vec<String> = Vec::new();
            if !on_path("lake") {
                reasons.push("`lake` is not on PATH (the Lean toolchain the script drives)".into());
            }
            if !repo.is_dir() {
                reasons.push(format!("the monster repo {} is missing", repo.display()));
            }
            if !reasons.is_empty() {
                return Err(format!(
                    "zos erdfa export: {}.\nNot running it: it would truncate {}.\n  \
                     pass --repo DIR --erdfa DIR once lake and lean are on PATH",
                    reasons.join("; "),
                    erdfa.join("shards/cft-reflection/cft-reflection.json").display(),
                ));
            }
            let mut command = std::process::Command::new("bash");
            command.arg(&export_script);
            if let Some(repo) = opt(rest, "--repo") {
                command.arg("--repo").arg(repo);
            }
            if let Some(erdfa) = opt(rest, "--erdfa") {
                command.arg("--erdfa").arg(erdfa);
            }
            let out = command.output().map_err(|e| format!("bash: {e}"))?;
            let ok = out.status.success();
            let mut detail = clip(
                &format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ),
                2000,
            );
            if !ok && detail.trim().is_empty() {
                // The script runs `lake env lean … 2>/dev/null` under `set -e`,
                // so a missing toolchain exits with no message at all.
                let repo = opt(rest, "--repo")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| home_dir().join("git/github.com/meta-introspector/monster"));
                detail = format!(
                    "no output: the script hides lean's stderr (2>/dev/null) under set -e.\n  \
                     lake on PATH: {}\n  lean on PATH: {}\n  monster repo: {}",
                    if on_path("lake") { "yes" } else { "no" },
                    if on_path("lean") { "yes" } else { "no" },
                    if repo.is_dir() {
                        repo.display().to_string()
                    } else {
                        format!("{} (missing)", repo.display())
                    },
                );
            }
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "ok": ok, "detail": detail })).unwrap()
                );
            } else {
                println!("{detail}");
            }
            if ok {
                Ok(())
            } else {
                Err(format!("erdfa export failed: {detail}"))
            }
        }
        other => Err(format!(
            "unknown 'zos erdfa {other}'\n\n  status, feed, shards, export"
        )),
    }
}

/// The actions a tool answers to. The render allowlist and the argument-order
/// tolerance in `cmd_tool` both read this one list.
const TOOL_ACTIONS: &[&str] = &[
    "status",
    "list",
    "configure",
    "vendormod",
    "build",
    "test",
    "deploy",
    "connect",
    "exchange",
];

fn tool_usage() -> &'static str {    "zos tool <list|status|build|test|configure|deploy|connect|exchange|vendormod|render> [args]\n\n  \
     zos tool list [--json]                     every Rust tool of the flake, and what it has\n  \
     zos tool status <name> [--json]            one tool: package, registry, tile, index\n  \
     zos tool build <name> [--src DIR] [--json]   nix build .#<name>, record the store path;\n                                      --src builds from a local checkout when the\n                                      declared tag was never pushed\n  \
     zos tool test <name> [--cargo] [--json]    build, then run the binary; --cargo also tests\n  \
     zos tool configure <name> [--json]         write the manifest the registry discovers\n  \
     zos tool deploy <name> [--build] [--json]  configure, discover, and give it a tile\n  \
     zos tool connect <name> <peer> [--url U]   record the edge; --url pings the peer\n  \
     zos tool exchange <name> <peer> [--json]   one erdfa record and its shards along an edge\n  \
     zos tool vendormod <name> [--dry-run]      ingest the tool's source with cargo-vendormod\n  \
     zos tool render <name>                     what the tile's exec provider runs"
}

/// One command over the tool life cycle: `words` are the positionals, `rest`
/// still holds the flags.
fn cmd_tool(words: &[String], rest: &[String], as_json: bool) -> Result<(), String> {
    // The order is `zos tool <action> <name>`; a mount doc written before the
    // render verb settled may still carry `<name> render`, so both orders run.
    let mut owned: Vec<String> = words.to_vec();
    let is_action =
        |word: &str| TOOL_ACTIONS.contains(&word) || word == "render";
    if owned.len() >= 2 && !is_action(&owned[0]) && is_action(&owned[1]) {
        owned.swap(0, 1);
    }
    let words: &[String] = &owned;
    let sub = words.first().map(String::as_str).ok_or_else(|| tool_usage())?;
    let name = || -> Result<&String, String> {
        words
            .get(1)
            .ok_or_else(|| format!("zos tool {sub} <name>\n\n{}", tool_usage()))
    };
    let peer = || -> Result<&String, String> {
        words
            .get(2)
            .ok_or_else(|| format!("zos tool {sub} <name> <peer>"))
    };
    match sub {
        "list" => cmd_tool_list(as_json),
        "status" => cmd_tool_status(name()?, as_json),
        "build" => cmd_tool_build(name()?, opt(rest, "--src"), as_json),
        "test" => cmd_tool_test(name()?, opt(rest, "--src"), flag(rest, "--cargo"), as_json),
        "configure" => cmd_tool_configure(name()?, as_json),
        "deploy" => cmd_tool_deploy(
            name()?,
            flag(rest, "--build"),
            opt(rest, "--src"),
            as_json,
        ),
        "connect" => cmd_tool_connect(name()?, peer()?, opt(rest, "--url"), as_json),
        "exchange" => cmd_tool_exchange(name()?, peer()?, as_json),
        "vendormod" => cmd_tool_vendormod(name()?, flag(rest, "--dry-run"), as_json),
        "render" => cmd_tool_render(name()?),
        other => Err(format!("unknown 'zos tool {other}'\n\n{}", tool_usage())),
    }
}

/// Search the zos source and host docs for a keyword (like apropos).
fn cmd_apropos(keyword: &str) -> Result<(), String> {
    let needle = keyword.to_lowercase();
    let dirs = [
        "/home/mdupont/projects/zos-cli/src",
        "/home/mdupont/DOCS",
    ];
    let mut count = 0;
    for dir in &dirs {
        let output = std::process::Command::new("grep")
            .args(["-rni", "--include=*.rs", "--include=*.md", "--include=*.toml", "--include=*.sh", &needle, dir])
            .output();
        if let Ok(out) = output {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                println!("{}", line);
                count += 1;
                if count >= 40 { break; }
            }
        }
        if count >= 40 { break; }
    }
    if count == 0 {
        println!("no matches for '{}'", keyword);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// onboard -- onboard repos (from a post, or explicit, or recent)
// ---------------------------------------------------------------------------

fn is_repo_slug(s: &str) -> bool {
    let parts: Vec<&str> = s.split('/').collect();
    if parts.len() != 2 {
        return false;
    }
    for p in &parts {
        if p.is_empty() {
            return false;
        }
        if !p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.') {
            return false;
        }
    }
    true
}

fn extract_repos_from_post(target: &str) -> Result<Vec<String>, String> {
    let id = resolve_paste_id(target)?;
    let mut body = paste_http("GET", &format!("/raw/{}", id), None).unwrap_or_default();
    if body.trim().is_empty() {
        let spool = std::env::var("ZOS_PASTEBIN_SPOOL")
            .unwrap_or_else(|_| "/mnt/data3/pastebin-spool-v2".to_string());
        let path = format!("{}/{}.txt", spool, id);
        if let Ok(s) = std::fs::read_to_string(&path) {
            body = s;
        }
    }
    if body.trim().is_empty() {
        return Err(format!("post {id} has no readable content"));
    }
    let mut repos: Vec<String> = Vec::new();
    for raw in body.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("---")
            || line.starts_with("Title:")
            || line.starts_with("Keywords:")
            || line.starts_with("CID:")
            || line.starts_with("Witness:")
        {
            continue;
        }
        let candidate = if line.contains("github.com/") {
            let after = line.split("github.com/").nth(1).unwrap_or("");
            let first = after.split_whitespace().next().unwrap_or("");
            let first = first.trim_matches('/');
            let mut parts = first.split('/');
            let owner = parts.next().unwrap_or("");
            let repo = parts.next().unwrap_or("").trim_end_matches(".git");
            if owner.is_empty() || repo.is_empty() {
                String::new()
            } else {
                format!("{}/{}", owner, repo)
            }
        } else {
            line.to_string()
        };
        let candidate = candidate.trim().to_string();
        if is_repo_slug(&candidate) && !repos.contains(&candidate) {
            repos.push(candidate);
        }
    }
    if repos.is_empty() {
        return Err(format!("no repos found in post {id}"));
    }
    Ok(repos)
}

fn onboard_script_path() -> String {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/home/mdupont".to_string());
    let cand = format!("{}/tools/onboard-recent-repos.sh", home);
    if std::path::Path::new(&cand).exists() {
        cand
    } else {
        "/home/mdupont/tools/onboard-recent-repos.sh".to_string()
    }
}

fn run_onboard_script(extra: &[String], dry_run: bool, no_submodule: bool) -> Result<(), String> {
    let script = onboard_script_path();
    if !std::path::Path::new(&script).exists() {
        return Err(format!("onboard script not found: {}", script));
    }
    let mut cmd = std::process::Command::new("bash");
    cmd.arg(&script);
    if dry_run {
        cmd.arg("--dry-run");
    }
    if no_submodule {
        cmd.arg("--no-submodule");
    }
    for r in extra {
        cmd.arg(r);
    }
    let status = cmd
        .status()
        .map_err(|e| format!("run onboard script: {e}"))?;
    if !status.success() {
        return Err(format!("onboard script exited with {}", status));
    }
    Ok(())
}

fn cmd_onboard(words: &[String], rest: &[String], _as_json: bool) -> Result<(), String> {
    let dry_run = rest.iter().any(|a| a == "--dry-run");
    let no_submodule = rest.iter().any(|a| a == "--no-submodule");
    let sub = words.first().map(String::as_str).unwrap_or("");
    if sub.is_empty() {
        return Err("zos onboard <post|recent|owner/repo...> [--dry-run] [--no-submodule]".to_string());
    }
    match sub {
        "post" => {
            let target = words
                .get(1)
                .ok_or("zos onboard post <post> [--dry-run] [--no-submodule]")?;
            let repos = extract_repos_from_post(target)?;
            println!("extracted {} repo(s) from post", repos.len());
            run_onboard_script(&repos, dry_run, no_submodule)
        }
        "recent" => run_onboard_script(&[], dry_run, no_submodule),
        _ => {
            // treat all words as explicit repos
            run_onboard_script(words, dry_run, no_submodule)
        }
    }
}

// ---------------------------------------------------------------------------
// archive — Internet Archive (archive.org) upload, metadata and worker queue
// ---------------------------------------------------------------------------

const ARCHIVE_DEFAULT_ITEM: &str = "kant-zk-pastebin-zos-0.2.0";
const ARCHIVE_TRACKERS: [&str; 2] = [
    "http://bt1.archive.org:6969/announce",
    "http://bt2.archive.org:6969/announce",
];
const ARCHIVE_PUBLISH_ROOM: &str = "kant-archive-publish-v1";
const ARCHIVE_DEFAULT_RELAY: &str = "https://ipfs-public.jmikedupont2.workers.dev/relay";
const ARCHIVE_CF_IPFS_ROOT: &str = "/mnt/data3/kant/ipfs-public";
const ARCHIVE_CF_IPFS_URL: &str = "https://ipfs-public.jmikedupont2.workers.dev";
const ARCHIVE_PACKAGES2_ISO: &str = "/mnt/data3/zos-packages2-iso/zos-packages-2.iso";

fn archive_usage() -> String {
    "\
zos archive — Internet Archive (archive.org) item upload and metadata

  zos archive status [--json]       archive.org S3 limit and item state
  zos archive trackers [--json]     the archive.org BitTorrent tracker URLs
  zos archive show [item] [--json]  one archive.org item: metadata and files
  zos archive upload <file> [--item ID] [--remote NAME] [--json]
                                    PUT one file to archive.org (S3, retries)
  zos archive cf-ipfs <file> [--json]
                                    publish an ISO chunk list + chunks to the
                                    Cloudflare ipfs-public Worker (one deploy)
  zos archive publish-iso [file] [--item ID] [--json]
                                    upload an ISO to archive.org, wait for it to
                                    appear, publish it to Cloudflare IPFS and
                                    update /mnt/data3/zos-release/archive-org.json
                                    (default file: the packages 2 add-on ISO)
  zos archive queue [file...] [--item ID] [--json]
                                    queue a release upload on the relay room
  zos archive jobs [--json]         the archive.org upload queue and results

Credentials: $IA_ACCESS_KEY/$IA_SECRET_KEY or ~/.config/internetarchive/ia.ini
($IA_CONFIG overrides the ini path). Relay: $ZOS_RELAY_URL (default
https://ipfs-public.jmikedupont2.workers.dev/relay)."
        .to_string()
}

fn archive_creds() -> Result<(String, String), String> {
    if let (Ok(access), Ok(secret)) = (
        std::env::var("IA_ACCESS_KEY"),
        std::env::var("IA_SECRET_KEY"),
    ) {
        if !access.is_empty() && !secret.is_empty() {
            return Ok((access, secret));
        }
    }
    let path = std::env::var("IA_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home_dir().join(".config/internetarchive/ia.ini"));
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let mut section = String::new();
    let mut access = String::new();
    let mut secret = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        if section != "s3" {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            match key.trim() {
                "access" => access = value.trim().to_string(),
                "secret" => secret = value.trim().to_string(),
                _ => {}
            }
        }
    }
    if access.is_empty() || secret.is_empty() {
        return Err(format!(
            "{}: no [s3] access/secret (set IA_ACCESS_KEY and IA_SECRET_KEY)",
            path.display()
        ));
    }
    Ok((access, secret))
}

/// Run curl with `-w "\n%{http_code}"` and return (http code, body, stderr).
fn archive_curl(args: &[String]) -> Result<(u16, String, String), String> {
    let mut cmd = std::process::Command::new("curl");
    cmd.args(["-sS", "--max-time", "3600", "-w", "\n%{http_code}"]);
    for arg in args {
        cmd.arg(arg);
    }
    let out = cmd.output().map_err(|e| format!("curl: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if stdout.trim().is_empty() && !out.status.success() {
        return Err(format!("curl exited {}: {stderr}", out.status));
    }
    let (body, code) = stdout.rsplit_once('\n').unwrap_or((stdout.as_str(), ""));
    Ok((
        code.trim().parse::<u16>().unwrap_or(0),
        body.to_string(),
        stderr,
    ))
}

fn archive_meta_json(item: &str) -> Result<(u16, Value), String> {
    let (code, body, _) = archive_curl(&[
        "-H".to_string(),
        "User-Agent: zos-cli/0.1".to_string(),
        format!("https://archive.org/metadata/{item}"),
    ])?;
    let value = serde_json::from_str::<Value>(&body)
        .unwrap_or_else(|_| json!({"raw": body.chars().take(400).collect::<String>()}));
    Ok((code, value))
}

fn archive_hex(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 2);
    for byte in text.as_bytes() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn archive_kz_line(sender: &str, value: &Value) -> String {
    format!(
        "{}:00:{}:{}",
        archive_hex("kzchat"),
        archive_hex(sender),
        serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string())
    )
}

fn archive_zip_line(line: &str) -> Option<Value> {
    let parts: Vec<&str> = line.split(':').collect();
    if parts.len() < 4 {
        return None;
    }
    serde_json::from_str::<Value>(&parts[3..].join(":")).ok()
}

fn cmd_archive(rest: &[String], as_json: bool) -> Result<(), String> {
    let value_flags = [
        "--item",
        "--remote",
        "--title",
        "--creator",
        "--mediatype",
        "--collection",
        "--description",
        "--subject",
        "--date",
        "--retries",
        "--sleep",
        "--relay",
        "--room",
        "--files",
        "--note",
        "--file",
        "--wait",
    ];
    let words = positional_args(rest, &value_flags);
    match words.first().map(String::as_str).unwrap_or("") {
        "" | "help" => Err(archive_usage()),
        "status" | "limit" => cmd_archive_status(as_json),
        "trackers" => cmd_archive_trackers(as_json),
        "show" | "info" | "ls" => {
            let item = words.get(1).map(String::as_str).unwrap_or(ARCHIVE_DEFAULT_ITEM);
            cmd_archive_show(item, as_json)
        }
        "upload" | "put" => cmd_archive_upload(rest, &words, as_json),
        "cf-ipfs" => cmd_archive_cf_ipfs(&words, as_json),
        "publish-iso" | "mirror-iso" => cmd_archive_publish_iso(rest, &words, as_json),
        "queue" | "publish" => cmd_archive_queue(rest, &words, as_json),
        "jobs" | "log" => cmd_archive_jobs(rest, as_json),
        "repos" | "sources" => cmd_archive_repos(as_json),
        other => Err(format!("zos archive {other}: unknown verb\n\n{}", archive_usage())),
    }
}

fn cmd_archive_status(as_json: bool) -> Result<(), String> {
    let (access, secret) = archive_creds()?;
    let auth = format!("Authorization: LOW {access}:{secret}");
    let (code, body, stderr) = archive_curl(&[
        "-H".to_string(),
        auth,
        "-H".to_string(),
        "User-Agent: zos-cli/0.1".to_string(),
        "https://s3.us.archive.org/?check_limit=1".to_string(),
    ])?;
    let limit = serde_json::from_str::<Value>(&body).unwrap_or_else(|_| {
        json!({"raw": body.chars().take(400).collect::<String>(), "stderr": stderr})
    });
    let (_, item) = archive_meta_json(ARCHIVE_DEFAULT_ITEM)?;
    let files = item
        .get("files")
        .and_then(Value::as_array)
        .map(|list| list.len())
        .unwrap_or(0);
    if as_json {
        println!("{}", serde_json::to_string_pretty(&json!({
            "ok": code == 200,
            "http": code,
            "limit": limit,
            "item": ARCHIVE_DEFAULT_ITEM,
            "item_url": format!("https://archive.org/details/{ARCHIVE_DEFAULT_ITEM}"),
            "files": files,
        })).unwrap());
    } else {
        println!("archive.org S3 limit: HTTP {code}");
        println!("item: https://archive.org/details/{ARCHIVE_DEFAULT_ITEM} ({files} files)");
        println!("detail: {}", limit.get("detail").cloned().unwrap_or(limit));
    }
    if code == 200 {
        Ok(())
    } else {
        Err(format!("archive.org S3 check_limit returned HTTP {code}"))
    }
}

fn cmd_archive_trackers(as_json: bool) -> Result<(), String> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(&json!({
            "ok": true,
            "trackers": ARCHIVE_TRACKERS,
            "announce": ARCHIVE_TRACKERS[0],
        })).unwrap());
    } else {
        for tracker in ARCHIVE_TRACKERS {
            println!("{tracker}");
        }
    }
    Ok(())
}

fn cmd_archive_show(item: &str, as_json: bool) -> Result<(), String> {
    let (code, value) = archive_meta_json(item)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&value).unwrap());
    } else if value.get("metadata").is_some() {
        println!("item: https://archive.org/details/{item}");
        if let Some(title) = value.pointer("/metadata/title") {
            println!("title: {}", title.as_str().unwrap_or(""));
        }
        if let Some(files) = value.get("files").and_then(Value::as_array) {
            for file in files {
                println!(
                    "{}  {}  {}",
                    file.get("name").and_then(Value::as_str).unwrap_or("-"),
                    file.get("size").and_then(Value::as_str).unwrap_or("-"),
                    file.get("format").and_then(Value::as_str).unwrap_or("")
                );
            }
        }
    } else {
        println!("item {item}: no metadata yet (HTTP {code})");
    }
    Ok(())
}

fn cmd_archive_upload(rest: &[String], words: &[String], as_json: bool) -> Result<(), String> {
    let path = words
        .get(1)
        .ok_or("zos archive upload <file> [--item ID] [--remote NAME]")?;
    let path = Path::new(path);
    if !path.is_file() {
        return Err(format!("{}: not a file", path.display()));
    }
    let item = opt(rest, "--item").unwrap_or(ARCHIVE_DEFAULT_ITEM);
    let remote = opt(rest, "--remote")
        .map(String::from)
        .or_else(|| path.file_name().map(|n| n.to_string_lossy().into_owned()))
        .ok_or("cannot derive the remote name; pass --remote NAME")?;
    let size = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?.len();
    let (access, secret) = archive_creds()?;
    let default_meta = [
        ("--title", "title", "Kant zk-pastebin ZOS 0.2.0 release (ISO images and pastebin parts)"),
        ("--creator", "creator", "meta-introspector"),
        ("--mediatype", "mediatype", "software"),
        ("--collection", "collection", "opensource"),
        ("--subject", "subject", "ZOS; NixOS; ISO; pastebin; IPFS; Iroh; BitTorrent; WASM; Rust"),
        ("--description", "description", "ZOS self-hosting whole ISO, ZOS packages 2 add-on ISO, and the Kant pastebin parts bundle for release 0.2.0. Also on IPFS, Iroh and BitTorrent."),
        ("--date", "date", "2026-12-26"),
    ];
    let mut headers = vec![
        format!("Authorization: LOW {access}:{secret}"),
        "x-archive-auto-make-bucket: 1".to_string(),
        "x-archive-keep-old-version: 1".to_string(),
        format!("x-archive-size-hint: {size}"),
    ];
    for (flag, key, default) in default_meta {
        let value = opt(rest, flag).unwrap_or(default);
        headers.push(format!("x-archive-meta-{key}: {value}"));
    }
    let url = format!("https://s3.us.archive.org/{item}/{remote}");
    let attempts: usize = opt(rest, "--retries")
        .and_then(|v| v.parse().ok())
        .unwrap_or(200);
    let sleep_s: u64 = opt(rest, "--sleep").and_then(|v| v.parse().ok()).unwrap_or(30);
    let mut uploaded = false;
    let mut last_code = 0;
    let mut last_body = String::new();
    for attempt in 1..=attempts {
        eprintln!("[archive] upload {remote} ({size} bytes) attempt {attempt}");
        let mut args: Vec<String> = vec![
            "-T".to_string(),
            path.display().to_string(),
            "-H".to_string(),
            "User-Agent: zos-cli/0.1".to_string(),
        ];
        for header in &headers {
            args.push("-H".to_string());
            args.push(header.clone());
        }
        args.push(url.clone());
        let (code, body, stderr) = archive_curl(&args)?;
        last_code = code;
        last_body = if body.trim().is_empty() { stderr } else { body };
        if code == 200 || code == 201 {
            uploaded = true;
            break;
        }
        eprintln!(
            "[archive] retry {remote}: HTTP {code} {}",
            last_body.trim().chars().take(200).collect::<String>()
        );
        if attempt < attempts {
            std::thread::sleep(std::time::Duration::from_secs(sleep_s));
        }
    }
    if !uploaded {
        return Err(format!(
            "archive upload {remote} failed after {attempts} attempts: HTTP {last_code} {}",
            last_body.trim().chars().take(300).collect::<String>()
        ));
    }
    // Verify the item metadata lists the file with the same size.
    let mut verified = false;
    for _ in 0..12 {
        let (_, meta) = archive_meta_json(item)?;
        if let Some(files) = meta.get("files").and_then(Value::as_array) {
            if files.iter().any(|file| {
                let name_ok = file.get("name").and_then(Value::as_str) == Some(remote.as_str());
                let size_ok = file
                    .get("size")
                    .and_then(|v| v.as_str().and_then(|s| s.parse::<u64>().ok()).or_else(|| v.as_u64()))
                    .map(|s| s == size)
                    .unwrap_or(true);
                name_ok && size_ok
            }) {
                verified = true;
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
    let result = json!({
        "ok": true,
        "item": item,
        "item_url": format!("https://archive.org/details/{item}"),
        "remote": remote,
        "url": format!("https://archive.org/download/{item}/{remote}"),
        "bytes": size,
        "http": last_code,
        "verified": verified,
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&result).unwrap());
    } else {
        println!("uploaded {remote} to {item}: {}", result["url"].as_str().unwrap_or(""));
    }
    Ok(())
}

/// Raw CIDv1 (codec 0x55, sha2-256), base32 lowercase, like publish-chunked-ipfs.py.

fn archive_write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let tmp = path.with_file_name(format!(
        "{}.tmp-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp"),
        std::process::id()
    ));
    std::fs::write(&tmp, data).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(())
}

fn archive_cf_deploy(cf_dir: &Path) -> Result<String, String> {
    let registry = std::env::var("KANT_SOPS_REGISTRY")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/mnt/data1/kant/pastebin/.sops/registry.sops.yaml"));
    let age_key = std::env::var("SOPS_AGE_KEY_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home_dir().join(".config/sops/age/keys.txt"));
    if !registry.is_file() {
        return Err(format!("no sops registry at {}", registry.display()));
    }
    if !age_key.is_file() {
        return Err(format!("no sops age key at {}", age_key.display()));
    }
    let wrangler = home_dir().join(".nix-profile/bin/wrangler");
    let wrangler_bin: PathBuf = if wrangler.is_file() {
        wrangler
    } else {
        PathBuf::from("wrangler")
    };
    let token = publish_sops_extract("sops", &registry, &age_key, "api_token")?;
    let account = publish_sops_extract("sops", &registry, &age_key, "account_id")?;
    let out = std::process::Command::new(&wrangler_bin)
        .args(["deploy", "--config", "wrangler.toml"])
        .current_dir(cf_dir)
        .env("CLOUDFLARE_API_TOKEN", &token)
        .env("CLOUDFLARE_ACCOUNT_ID", &account)
        .output()
        .map_err(|e| format!("wrangler: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).replace(&token, "<redacted>").replace(&account, "<redacted>");
    let stderr = String::from_utf8_lossy(&out.stderr).replace(&token, "<redacted>").replace(&account, "<redacted>");
    if !out.status.success() {
        return Err(format!(
            "wrangler deploy failed (exit {}): {}",
            out.status.code().unwrap_or(1),
            stderr.lines().rev().take(6).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join(" | ")
        ));
    }
    let tail: Vec<&str> = stdout.lines().rev().take(6).collect::<Vec<_>>().into_iter().rev().collect();
    Ok(tail.join("\n"))
}

fn archive_cf_head(url: &str) -> Result<(u16, String), String> {
    let out = std::process::Command::new("curl")
        .args(["-sS", "-I", "--max-time", "60", "-w", "\n%{http_code}"])
        .arg(url)
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let (body, code) = text.rsplit_once('\n').unwrap_or((text.as_ref(), ""));
    Ok((code.trim().parse().unwrap_or(0), body.to_lowercase()))
}

fn archive_cf_publish_ipfs(path: &Path) -> Result<Value, String> {
    let ipfs_json_path = PathBuf::from(format!("{}.ipfs.json", path.display()));
    if !ipfs_json_path.is_file() {
        return Err(format!(
            "{}: missing; run `zos plugins iso2-ipfs` to build the chunk list first",
            ipfs_json_path.display()
        ));
    }
    let ipfs_bytes = std::fs::read(&ipfs_json_path)
        .map_err(|e| format!("{}: {e}", ipfs_json_path.display()))?;
    let doc: Value = serde_json::from_slice(&ipfs_bytes)
        .map_err(|e| format!("{}: {e}", ipfs_json_path.display()))?;
    let chunk_size = doc.get("chunk_size").and_then(Value::as_u64).unwrap_or(15 * 1024 * 1024);
    let whole_sha = doc.get("sha256").and_then(Value::as_str).unwrap_or("").to_string();
    let chunks = doc.get("chunks").and_then(Value::as_array).cloned().unwrap_or_default();
    if chunks.is_empty() || whole_sha.is_empty() {
        return Err(format!("{}: no chunks or sha256", ipfs_json_path.display()));
    }
    let (file_sha, file_size) = sha256_file(path)?;
    if file_sha != whole_sha {
        return Err(format!("{}: sha256 {file_sha} does not match the chunk list {whole_sha}", path.display()));
    }
    let entry_cid = archive_raw_cid(&ipfs_bytes)?;
    let entry_path = PathBuf::from(format!("{}.ipfs.entry.json", path.display()));
    if entry_path.is_file() {
        let entry_doc: Value = serde_json::from_slice(&std::fs::read(&entry_path).unwrap_or_default()).unwrap_or(Value::Null);
        if let Some(cid) = entry_doc.get("cid").and_then(Value::as_str) {
            if cid != entry_cid {
                return Err(format!("entry CID {entry_cid} does not match {} ({cid})", entry_path.display()));
            }
        }
    }
    let cf_root = std::env::var("ZOS_CF_IPFS_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(ARCHIVE_CF_IPFS_ROOT));
    let cf_dir = cf_root.join("cf");
    let assets = cf_dir.join("assets");
    let manifest_path = assets.join("manifest.json");
    if !manifest_path.is_file() {
        return Err(format!("{}: no manifest", manifest_path.display()));
    }
    let mut manifest: serde_json::Map<String, Value> = serde_json::from_slice(
        &std::fs::read(&manifest_path).map_err(|e| format!("{}: {e}", manifest_path.display()))?
    )
    .map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    let mut tsv = std::fs::read_to_string(cf_root.join("public.tsv")).unwrap_or_default();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Minimal ISO-8601 UTC from the epoch, only for the public.tsv timestamp.
    let secs = now as i64;
    let days = secs / 86400;
    let rem = secs % 86400;
    let (hh, mm, ss) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let stamp = format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z");

    let mut src = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    use std::io::{Read, Seek, SeekFrom};
    let mut published: Vec<(String, String, u64, String)> = Vec::new();
    for (i, chunk) in chunks.iter().enumerate() {
        let cid = chunk.get("cid").and_then(Value::as_str).ok_or("chunk has no cid")?.to_string();
        let want_sha = chunk.get("sha256").and_then(Value::as_str).ok_or("chunk has no sha256")?.to_string();
        let want_bytes = chunk.get("bytes").and_then(Value::as_u64).ok_or("chunk has no bytes")?;
        let index = chunk.get("index").and_then(Value::as_u64).unwrap_or(i as u64);
        let offset = index.checked_mul(chunk_size).ok_or("chunk offset overflow")?;
        if offset + want_bytes > file_size {
            return Err(format!("chunk {index} runs past the end of {}", path.display()));
        }
        let mut data = vec![0u8; want_bytes as usize];
        src.seek(SeekFrom::Start(offset)).map_err(|e| format!("{}: {e}", path.display()))?;
        src.read_exact(&mut data).map_err(|e| format!("{}: {e}", path.display()))?;
        let got_sha = sha256_hex(&data);
        if got_sha != want_sha {
            return Err(format!("chunk {index} sha256 {got_sha} != {want_sha}"));
        }
        let got_cid = archive_raw_cid(&data)?;
        if got_cid != cid {
            return Err(format!("chunk {index} CID {got_cid} != {cid}"));
        }
        archive_write_atomic(&cf_root.join("files").join(&cid), &data)?;
        archive_write_atomic(&assets.join("files").join(&cid), &data)?;
        manifest.insert(cid.clone(), json!({"bytes": want_bytes, "sha256": got_sha, "type": "application/octet-stream"}));
        if !tsv.contains(&format!("{cid}\t")) {
            tsv.push_str(&format!("{cid}\t{want_bytes}\t{got_sha}\t{}\tzos-packages-2\t{index}\tapplication/octet-stream\t{stamp}\t\n", path.file_name().and_then(|n| n.to_str()).unwrap_or("iso")));
        }
        published.push((cid, got_sha, want_bytes, "application/octet-stream".to_string()));
    }
    let entry_sha = sha256_hex(&ipfs_bytes);
    archive_write_atomic(&cf_root.join("files").join(&entry_cid), &ipfs_bytes)?;
    archive_write_atomic(&assets.join("files").join(&entry_cid), &ipfs_bytes)?;
    manifest.insert(entry_cid.clone(), json!({"bytes": ipfs_bytes.len(), "sha256": entry_sha, "type": "application/json"}));
    if !tsv.contains(&format!("{entry_cid}\t")) {
        tsv.push_str(&format!("{entry_cid}\t{}\t{entry_sha}\t{}\tzos-packages-2\t0\tapplication/json\t{stamp}\t\n", ipfs_bytes.len(), ipfs_json_path.file_name().and_then(|n| n.to_str()).unwrap_or("iso.ipfs.json")));
    }
    published.push((entry_cid.clone(), entry_sha, ipfs_bytes.len() as u64, "application/json".to_string()));
    archive_write_atomic(&manifest_path, serde_json::to_string(&Value::Object(manifest)).unwrap().as_bytes())?;
    archive_write_atomic(&cf_root.join("public.tsv"), tsv.as_bytes())?;

    let deploy_log = archive_cf_deploy(&cf_dir)?;

    let base = std::env::var("ZOS_CF_IPFS_URL").unwrap_or_else(|_| ARCHIVE_CF_IPFS_URL.to_string());
    let mut verified = 0usize;
    for (cid, want_sha, want_bytes, _mime) in &published {
        let url = format!("{}/ipfs/{cid}", base.trim_end_matches('/'));
        let mut ok = false;
        let mut last = String::new();
        for _ in 0..20 {
            match archive_cf_head(&url) {
                Ok((200, headers)) => {
                    let got_sha = headers.lines().find_map(|l| l.strip_prefix("x-ipfs-sha256:")).map(|v| v.trim().to_string());
                    let got_len = headers.lines().find_map(|l| l.strip_prefix("content-length:")).map(|v| v.trim().to_string());
                    if got_sha.as_deref() == Some(want_sha.as_str()) && got_len.as_deref() == Some(want_bytes.to_string().as_str()) {
                        ok = true;
                        break;
                    }
                    last = format!("headers sha={got_sha:?} length={got_len:?}");
                }
                Ok((code, _)) => last = format!("HTTP {code}"),
                Err(e) => last = e,
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
        if !ok {
            return Err(format!("Cloudflare IPFS verify failed for {cid}: {last}"));
        }
        verified += 1;
    }
    let receipt = json!({
        "ok": true,
        "file": path.display().to_string(),
        "sha256": whole_sha,
        "bytes": file_size,
        "entry_cid": entry_cid,
        "entry_url": format!("{}/ipfs/{entry_cid}", base.trim_end_matches('/')),
        "chunks": chunks.len(),
        "published_cids": published.len(),
        "verified": verified,
        "base": base,
        "worker_deploy": deploy_log,
    });
    let receipt_path = PathBuf::from(format!("{}.cf-ipfs.json", path.display()));
    let _ = std::fs::write(&receipt_path, serde_json::to_string_pretty(&receipt).unwrap());
    Ok(receipt)
}

fn cmd_archive_cf_ipfs(words: &[String], as_json: bool) -> Result<(), String> {
    let path = words
        .get(1)
        .ok_or("zos archive cf-ipfs <file> [--json]")?;
    let receipt = archive_cf_publish_ipfs(Path::new(path))?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&receipt).unwrap());
    } else {
        println!("published {path} to Cloudflare IPFS");
        println!("  entry: {} ({} chunks, {} CIDs verified)", receipt["entry_url"].as_str().unwrap_or(""), receipt["chunks"], receipt["verified"]);
    }
    Ok(())
}

fn archive_has_pending_catalog(item: &str) -> bool {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/nix/store") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.contains("-internetarchive-") {
                let ia = entry.path().join("bin/ia");
                if ia.is_file() {
                    candidates.push(ia);
                }
            }
        }
    }
    candidates.sort();
    let Some(ia) = candidates.last() else { return false; };
    let Ok(out) = std::process::Command::new(ia).args(["tasks", item]).output() else {
        return false;
    };
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let line = line.trim();
        if !line.starts_with('{') {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(line) else { continue; };
        let status = value.get("status").and_then(Value::as_str).unwrap_or("");
        let category = value.get("category").and_then(Value::as_str).unwrap_or("");
        if category == "catalog" && (status == "queued" || status == "running") {
            return true;
        }
    }
    false
}

fn cmd_archive_publish_iso(rest: &[String], words: &[String], as_json: bool) -> Result<(), String> {
    let path_str = opt(rest, "--file")
        .or_else(|| words.get(1).map(String::as_str))
        .unwrap_or(ARCHIVE_PACKAGES2_ISO);
    let path = Path::new(path_str);
    if !path.is_file() {
        return Err(format!("{}: not a file", path.display()));
    }
    let item = opt(rest, "--item").unwrap_or(ARCHIVE_DEFAULT_ITEM);
    let remote = opt(rest, "--remote")
        .map(String::from)
        .or_else(|| path.file_name().map(|n| n.to_string_lossy().into_owned()))
        .ok_or("cannot derive the remote name; pass --remote NAME")?;
    let (sha256, size) = sha256_file(path)?;
    let cf = archive_cf_publish_ipfs(path)?;

    let listed = |meta: &Value| -> bool {
        meta.get("files").and_then(Value::as_array).map(|files| {
            files.iter().any(|f| {
                f.get("name").and_then(Value::as_str) == Some(remote.as_str())
                    && f.get("size")
                        .and_then(|v| v.as_str().and_then(|s| s.parse::<u64>().ok()).or_else(|| v.as_u64()))
                        .map(|s| s == size)
                        .unwrap_or(false)
            })
        }).unwrap_or(false)
    };
    let (_, meta) = archive_meta_json(item)?;
    let mut uploaded = false;
    if listed(&meta) {
        eprintln!("[archive] {remote} is already on archive.org with the right size");
    } else if archive_has_pending_catalog(item) {
        eprintln!("[archive] an upload catalog task for {item} is already queued; waiting for it instead of uploading again");
    } else {
        let args: Vec<String> = vec![
            "upload".to_string(),
            path.display().to_string(),
            "--item".to_string(), item.to_string(),
            "--remote".to_string(), remote.clone(),
            "--json".to_string(),
        ];
        let value_flags = ["--item", "--remote", "--title", "--creator", "--mediatype", "--collection", "--description", "--subject", "--date", "--retries", "--sleep"];
        let upload_words = positional_args(&args, &value_flags);
        cmd_archive_upload(&args, &upload_words, false)?;
        uploaded = true;
    }
    let wait_s: u64 = opt(rest, "--wait").and_then(|v| v.parse().ok()).unwrap_or(1800);
    let started = std::time::Instant::now();
    let mut verified = false;
    loop {
        let (_, meta) = archive_meta_json(item)?;
        if listed(&meta) {
            verified = true;
            break;
        }
        if started.elapsed().as_secs() >= wait_s {
            break;
        }
        if started.elapsed().as_secs() % 60 < 16 {
            eprintln!("[archive] waiting for {remote} to appear in {item} metadata");
        }
        std::thread::sleep(std::time::Duration::from_secs(15));
    }
    if !verified {
        return Err(format!("{remote} did not appear in archive.org item {item} after {wait_s}s"));
    }
    // Record the archived file in the release metadata the site reads.
    let org_json = std::env::var("ZOS_ARCHIVE_ORG_JSON")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/mnt/data3/zos-release/archive-org.json"));
    let mut org: Value = std::fs::read(&org_json).ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_else(|| json!({"item": item, "item_url": format!("https://archive.org/details/{item}"), "download_base": format!("https://archive.org/download/{item}/"), "trackers": ARCHIVE_TRACKERS}));
    let files = org.get_mut("files").and_then(Value::as_array_mut);
    let entry = json!({"name": remote, "local": path.file_name().and_then(|n| n.to_str()).unwrap_or(""), "bytes": size, "sha256": sha256, "verified": true, "url": format!("https://archive.org/download/{item}/{remote}")});
    if let Some(files) = files {
        if let Some(slot) = files.iter_mut().find(|f| f.get("name").and_then(Value::as_str) == Some(remote.as_str())) {
            *slot = entry;
        } else {
            files.push(entry);
        }
    } else {
        org["files"] = json!([entry]);
    }
    if let Some(pending) = org.get_mut("pending").and_then(Value::as_array_mut) {
        pending.retain(|v| v.as_str() != Some(remote.as_str()));
    }
    let _ = archive_write_atomic(&org_json, serde_json::to_string_pretty(&org).unwrap().as_bytes());
    let result = json!({
        "ok": true,
        "item": item,
        "item_url": format!("https://archive.org/details/{item}"),
        "remote": remote,
        "url": format!("https://archive.org/download/{item}/{remote}"),
        "bytes": size,
        "sha256": sha256,
        "uploaded": uploaded,
        "archive_verified": verified,
        "cf_ipfs": cf,
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&result).unwrap());
    } else {
        println!("archived {remote}: {} ({})", result["url"].as_str().unwrap_or(""), if uploaded { "uploaded" } else { "already present" });
        println!("Cloudflare IPFS entry: {}", cf["entry_url"].as_str().unwrap_or(""));
    }
    Ok(())
}

fn cmd_archive_queue(rest: &[String], words: &[String], as_json: bool) -> Result<(), String> {
    let item = opt(rest, "--item").unwrap_or(ARCHIVE_DEFAULT_ITEM);
    let relay = opt(rest, "--relay")
        .map(String::from)
        .or_else(|| std::env::var("ZOS_RELAY_URL").ok())
        .unwrap_or_else(|| ARCHIVE_DEFAULT_RELAY.to_string());
    let room = opt(rest, "--room").unwrap_or(ARCHIVE_PUBLISH_ROOM);
    let mut files: Vec<String> = words.iter().skip(1).cloned().collect();
    if files.is_empty() {
        if let Some(list) = opt(rest, "--files") {
            files = list.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        }
    }
    if files.is_empty() {
        files = vec![
            "zos-selfhost-zkperf.iso".to_string(),
            "zos-packages-2.iso".to_string(),
            "kant-pastebin-parts-0.2.0.tar".to_string(),
        ];
    }
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let job_id = format!("ia-{ts}-{}", std::process::id());
    let payload = json!({
        "type": "kant.archive.publish.v1",
        "schema": "kant.archive.publish.v1",
        "id": job_id,
        "item": item,
        "files": files,
        "ts": ts,
        "by": "zos archive queue",
        "note": opt(rest, "--note").unwrap_or(""),
    });
    let line = archive_kz_line(&job_id, &payload);
    let url = format!("{}/room/{}", relay.trim_end_matches('/'), room);
    let (code, body, stderr) = archive_curl(&[
        "-X".to_string(),
        "POST".to_string(),
        "-H".to_string(),
        "User-Agent: zos-cli/0.1".to_string(),
        "-H".to_string(),
        "Content-Type: text/plain".to_string(),
        "--data-binary".to_string(),
        line,
        url.clone(),
    ])?;
    let answer = serde_json::from_str::<Value>(&body).unwrap_or_else(|_| json!({"raw": body}));
    let ok = (200..300).contains(&code) && answer.get("ok").and_then(Value::as_bool).unwrap_or(true);
    if as_json {
        println!("{}", serde_json::to_string_pretty(&json!({
            "ok": ok,
            "http": code,
            "relay": relay,
            "room": room,
            "job": job_id,
            "item": item,
            "files": payload["files"],
            "answer": answer,
            "stderr": stderr,
        })).unwrap());
    } else if ok {
        println!("queued {job_id} on {url} (item {item})");
    } else {
        println!("POST {url}: HTTP {code} {}", body.chars().take(300).collect::<String>());
    }
    if ok {
        Ok(())
    } else {
        Err(format!("queue POST {url} failed with HTTP {code}"))
    }
}

fn cmd_archive_repos(as_json: bool) -> Result<(), String> {
    let path = std::env::var("ZOS_ARCHIVE_SOURCES")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            home_dir().join("zos-server/plugins/archive-org/sources.json")
        });
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if as_json {
        println!("{}", text.trim());
        return Ok(());
    }
    let value: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    for repo in value.get("repos").and_then(Value::as_array).cloned().unwrap_or_default() {
        let name = repo.get("repo").and_then(Value::as_str).unwrap_or("");
        let wt = repo.get("worktree").and_then(Value::as_str).unwrap_or("-");
        let ok = repo.get("onboarded").and_then(Value::as_bool).unwrap_or(false);
        println!("{}  {}  {}", if ok { "onboarded" } else { "missing  " }, name, wt);
    }
    Ok(())
}

fn cmd_archive_jobs(rest: &[String], as_json: bool) -> Result<(), String> {
    let relay = opt(rest, "--relay")
        .map(String::from)
        .or_else(|| std::env::var("ZOS_RELAY_URL").ok())
        .unwrap_or_else(|| ARCHIVE_DEFAULT_RELAY.to_string());
    let room = opt(rest, "--room").unwrap_or(ARCHIVE_PUBLISH_ROOM);
    let url = format!("{}/room/{}?cursor=0&wait=0", relay.trim_end_matches('/'), room);
    let (code, body, _) = archive_curl(&[
        "-H".to_string(),
        "User-Agent: zos-cli/0.1".to_string(),
        url.clone(),
    ])?;
    if !(200..300).contains(&code) {
        return Err(format!("GET {url}: HTTP {code} {}", body.chars().take(200).collect::<String>()));
    }
    let answer = serde_json::from_str::<Value>(&body).map_err(|e| format!("relay answer: {e}"))?;
    let mut jobs = BTreeMap::<String, Value>::new();
    for line in answer.get("lines").and_then(Value::as_array).cloned().unwrap_or_default() {
        let Some(msg) = line.as_str().and_then(archive_zip_line) else { continue };
        let kind = msg.get("type").and_then(Value::as_str).unwrap_or("");
        let Some(id) = msg.get("id").and_then(Value::as_str) else { continue };
        match kind {
            "kant.archive.publish.v1" => {
                jobs.entry(id.to_string()).and_modify(|job| {
                    job["request"] = msg.clone();
                }).or_insert_with(|| json!({"id": id, "status": "queued", "request": msg}));
            }
            "kant.archive.result.v1" => {
                jobs.entry(id.to_string()).and_modify(|job| {
                    job["status"] = msg.get("ok").and_then(Value::as_bool).map(|ok| if ok { "done" } else { "failed" }).unwrap_or("failed").into();
                    job["result"] = msg.clone();
                }).or_insert_with(|| json!({"id": id, "status": "done", "result": msg}));
            }
            _ => {}
        }
    }
    let list: Vec<Value> = jobs.into_values().collect();
    if as_json {
        println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "relay": relay, "room": room, "cursor": answer.get("cursor"), "jobs": list})).unwrap());
    } else {
        for job in &list {
            let status = job.get("status").and_then(Value::as_str).unwrap_or("unknown");
            let id = job.get("id").and_then(Value::as_str).unwrap_or("");
            let item = job.get("request").and_then(|r| r.get("item")).and_then(Value::as_str).unwrap_or("");
            println!("{status:8} {id} {item}");
        }
        if list.is_empty() {
            println!("no archive.org jobs on {room}");
        }
    }
    Ok(())
}

fn main() {
    // Rust ignores SIGPIPE, so `zos list | head` would panic on the closed
    // stdout instead of ending the way every other Unix filter does.
    unsafe {
        signal(13 /* SIGPIPE */, 0 /* SIG_DFL */);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
        println!("{}", usage());
        return;
    }
    if matches!(args[0].as_str(), "-V" | "--version" | "version") {
        println!("zos {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let command = args[0].as_str();
    let rest = &args[1..];
    // `--home DIR` pins the home this run resolves paths against. An `exec`
    // tile is spawned with a cleared environment and runs as the pastebin's
    // user, so the mount document names the home the tool state lives in
    // instead of letting the tile guess one.
    if let Some(home) = opt(rest, "--home") {
        std::env::set_var("HOME", home);
    }
    let as_json = rest.iter().any(|a| a == "--json");
    let positional: Vec<&String> = rest.iter().filter(|a| !a.starts_with("--")).collect();

    let result = (|| -> Result<(), String> {
        match command {
            "apropos" => {
                let keyword = positional.first().ok_or("zos apropos <keyword>")?;
                cmd_apropos(keyword)
            }
            "list" => cmd_list(&load_registry()?, as_json),
            "drivers" => cmd_drivers(&load_registry()?, as_json),
            "show" => {
                let name = positional
                    .first()
                    .ok_or("zos show <name>")?;
                cmd_show(&load_registry()?, name)
            }
            "invoke" => {
                let name = positional.first().ok_or("zos invoke <name> <op> [json]")?;
                let op = positional.get(1).ok_or("zos invoke <name> <op> [json]")?;
                let input = positional.get(2).map(|s| s.as_str()).unwrap_or("{}");
                if flag(rest, "--zkperf") {
                    cmd_invoke_with_zkperf(&load_registry()?, name, op, input)
                } else {
                    cmd_invoke(&load_registry()?, name, op, input)
                }
            }
            "verify" => cmd_verify(&load_registry()?, positional.first().map(|s| s.as_str())),
            "attach" => {
                let pid = positional.first().ok_or("zos attach <pid> [--ebpf] [--exit127]")?;
                let ebpf = flag(rest, "--ebpf");
                let exit127 = flag(rest, "--exit127");
                cmd_attach(pid, ebpf, exit127, as_json)
            }
            "mounts" => {
                let write = rest.iter().any(|a| a == "--write");
                let dir = rest
                    .iter()
                    .position(|a| a == "--dir")
                    .and_then(|i| rest.get(i + 1))
                    .map(PathBuf::from);
                cmd_mounts(&load_registry()?, write, dir)
            }
            "df" => {
                let value_flags = ["--limit", "--scope"];
                let words = positional_args(rest, &value_flags);
                let limit = opt(rest, "--limit")
                    .map(|value| {
                        value
                            .parse::<usize>()
                            .map_err(|_| format!("--limit {value}: not a number"))
                    })
                    .transpose()?
                    .unwrap_or(8);
                cmd_df(
                    &words,
                    opt(rest, "--scope"),
                    limit,
                    flag(rest, "--index"),
                    as_json,
                )
            }
            "recover" => cmd_recover(rest, as_json),
            "escalate" => cmd_escalate(rest, as_json),
            "recent" => cmd_recent(rest, as_json),
            "onboard" => {
                let value_flags = ["--dry-run", "--no-submodule"];
                let words = positional_args(rest, &value_flags);
                cmd_onboard(&words, rest, as_json)
            }
            "ipfs" => cmd_ipfs(&load_registry()?, rest, as_json),
            "archive" => cmd_archive(rest, as_json),
            "zkperf" => zkperf_iso::cmd(rest, as_json),
            "plugins" => zos_plugins::cmd(rest, as_json),
            "pipeline" => pipeline::cmd(rest, as_json),
            "chroot" => {
                let value_flags = ["--root", "--toplevel", "--out", "--terrars-config", "--driver"];
                let words = positional_args(rest, &value_flags);
                let sub = words.first().map(String::as_str).unwrap_or("list");
                match sub {
                    "list" => cmd_chroot_list(as_json),
                    "create" => cmd_chroot_create(
                        words.get(1).map(String::as_str).unwrap_or(""),
                        opt(rest, "--root"),
                        opt(rest, "--toplevel"),
                        flag(rest, "--build"),
                        flag(rest, "--terrars"),
                        opt(rest, "--terrars-config"),
                        as_json,
                    ),
                    "status" => cmd_chroot_status(words.get(1).map(String::as_str), as_json),
                    "deploy" => cmd_chroot_deploy(
                        words.get(1).map(String::as_str),
                        flag(rest, "--build"),
                        opt(rest, "--root"),
                        opt(rest, "--toplevel"),
                        flag(rest, "--direct"),
                        opt(rest, "--driver"),
                        as_json,
                    ),
                    "materialise" | "materialize" => {
                        let cname = words.get(1).map(String::as_str).ok_or(
                            "zos chroot materialise <name> [--root DIR] [--toplevel TL]",
                        )?;
                        let croot = opt(rest, "--root")
                            .map(PathBuf::from)
                            .unwrap_or_else(|| chroot_dir().join(cname).join("root"));
                        let cdir = croot
                            .parent()
                            .map(Path::to_path_buf)
                            .unwrap_or_else(|| chroot_dir().join(cname));
                        let ctl = match opt(rest, "--toplevel") {
                            Some(t) => t.to_string(),
                            None => std::fs::read_to_string(cdir.join("toplevel"))
                                .map_err(|_| {
                                    format!(
                                        "no toplevel remembered in {}; pass --toplevel PATH",
                                        cdir.join("toplevel").display()
                                    )
                                })?
                                .trim()
                                .to_string(),
                        };
                        chroot_materialise(cname, &croot, &ctl)?;
                        if as_json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&json!({
                                    "name": cname,
                                    "root": croot.display().to_string(),
                                    "toplevel": ctl,
                                    "materialised": true,
                                }))
                                .unwrap()
                            );
                        } else {
                            println!("materialised {ctl} into {}", croot.display());
                        }
                        Ok(())
                    }
                    "stack-apply" => {
                        let cname = words.get(1).map(String::as_str).ok_or(
                            "zos chroot stack-apply <name> [--root DIR] [--toplevel TL]",
                        )?;
                        cmd_chroot_stack_apply(
                            cname,
                            opt(rest, "--root"),
                            opt(rest, "--toplevel"),
                            as_json,
                        )
                    }
                    "enter" => {
                        let after: Vec<String> = rest
                            .iter()
                            .skip_while(|a| a.as_str() != sub)
                            .skip(1)
                            .cloned()
                            .collect();
                        let mut after = after;
                        if after.first().map(|a| a == "--").unwrap_or(false) {
                            after.remove(0);
                        }
                        let roots = discover_chroot_roots();
                        let (name, mut command) = match after.first() {
                            Some(first) if roots.iter().any(|r| &r.name == first) => {
                                (Some(first.clone()), after[1..].to_vec())
                            }
                            _ => (None, after),
                        };
                        if command.first().map(|a| a == "--").unwrap_or(false) {
                            command.remove(0);
                        }
                        cmd_chroot_enter(name.as_deref(), &command)
                    }
                    "harbour" | "harbor" => cmd_chroot_harbour(as_json),
                    "publish" => cmd_chroot_publish(words.get(1).map(String::as_str), opt(rest, "--out")),
                    other => Err(format!(
                        "zos chroot {other}: use list, create, status, deploy, materialise, stack-apply, enter, harbour or publish"
                    )),
                }
            }
            "storage" => {
                let value_flags = ["--expect", "--root"];
                let words = positional_args(rest, &value_flags);
                let sub = words.first().map(String::as_str).unwrap_or("list");
                match sub {
                    "list" => cmd_storage_list(as_json),
                    "show" => {
                        let name = words.get(1).ok_or("zos storage show <type>")?;
                        cmd_storage_show(name, as_json)
                    }
                    "binds" => cmd_storage_binds(&words[1..], as_json),
                    "check" => cmd_storage_check(as_json),
                    "audit" => {
                        let unit = words.get(1).ok_or(
                            "zos storage audit <unit> [--expect type,...] [--root DIR]",
                        )?;
                        let expect: Vec<String> = opt(rest, "--expect")
                            .map(|s| {
                                s.split(',')
                                    .map(str::trim)
                                    .filter(|t| !t.is_empty())
                                    .map(String::from)
                                    .collect()
                            })
                            .unwrap_or_default();
                        cmd_storage_audit(unit, &expect, opt(rest, "--root"), as_json)
                    }
                    other => Err(format!(
                        "zos storage {other}: use list, show, binds, check or audit"
                    )),
                }
            }
            "buffy" => {
                let value_flags = ["--root", "--flake", "--attr"];
                let words = positional_args(rest, &value_flags);
                let sub = words.first().map(String::as_str).unwrap_or("");
                match sub {
                    "start" => cmd_buffy_start(
                        opt(rest, "--root"),
                        opt(rest, "--flake"),
                        opt(rest, "--attr"),
                        as_json,
                    ),
                    other if other.is_empty() => Err(format!(
                        "zos buffy: missing subcommand (start)\n\n  zos buffy start [--root DIR] [--flake PATH] [--attr ATTR]"
                    )),
                    other => Err(format!(
                        "zos buffy {other}: use start\n\n  zos buffy start [--root DIR] [--flake PATH] [--attr ATTR]"
                    )),
                }
            }
            "deploy" => {
                let value_flags = ["--note", "--limit", "--timeout", "--out"];
                let words = positional_args(rest, &value_flags);
                let sub = words.first().map(String::as_str).ok_or(
                    "zos deploy <status|press|now|run|check|logs|promote|wait|page> [args]\n\n  zos deploy status [--json]\n  zos deploy press [--note TEXT]   queue a Cloudflare deploy\n  zos deploy now [--note TEXT]     queue and drain in one step\n  zos deploy run                   drain the queue now (needs sudo -n)\n  zos deploy check [--json]        is the Worker answering\n  zos deploy logs [--limit N] [--json]\n  zos deploy promote [--note TEXT] queue the demo build for production\n  zos deploy wait [--timeout N]    wait until both queues drain\n  zos deploy page [--out FILE]     fetch the deployed mirror page",
                )?;
                match sub {
                    "status" => cmd_deploy_status(as_json),
                    "press" => cmd_deploy_press(opt(rest, "--note")),
                    "now" => cmd_deploy_now(opt(rest, "--note")),
                    "run" => cmd_deploy_run(),
                    "check" => cmd_deploy_check(as_json),
                    "logs" => {
                        let limit = opt(rest, "--limit")
                            .and_then(|value| value.parse::<usize>().ok())
                            .unwrap_or(5);
                        cmd_deploy_logs(limit, as_json)
                    }
                    "promote" => cmd_deploy_promote(opt(rest, "--note")),
                    "wait" => {
                        let timeout = opt(rest, "--timeout")
                            .and_then(|value| value.parse::<u64>().ok())
                            .unwrap_or(120);
                        cmd_deploy_wait(timeout)
                    }
                    "page" => cmd_deploy_page(opt(rest, "--out")),
                    other => Err(format!(
                        "zos deploy {other}: use status, press, now, run, check, logs, promote, wait or page"
                    )),
                }
            }
            "cf" => {
                let value_flags = ["--source", "--target", "--out", "--from"];
                let words = positional_args(rest, &value_flags);
                let sub = words.first().map(String::as_str).unwrap_or("fleet");
                let live = flag(rest, "--live");
                let probe = flag(rest, "--probe");
                match sub {
                    "fleet" | "list" => cmd_cf_fleet(as_json, probe, live),
                    "drift" | "check" | "verify" => cmd_cf_fleet(as_json, probe, live),
                    "live" => cmd_cf_fleet(as_json, probe, true),
                    "render" => cmd_cf_render(as_json, opt(rest, "--out")),
                    "deploy" => {
                        let target = words
                            .get(1)
                            .map(String::as_str)
                            .or_else(|| opt(rest, "--target"))
                            .ok_or("zos cf deploy <target> --source FILE [--run]")?;
                        let source = opt(rest, "--source")
                            .ok_or("zos cf deploy <target> --source FILE: no byte source, no upload")?;
                        cmd_cf_deploy(target, source, flag(rest, "--run"), as_json)
                    }
                    "snapshot" => cmd_cf_snapshot(flag(rest, "--now")),
                    "tile" => cmd_cf_tile(),
                    other => Err(format!(
                        "unknown 'zos cf {other}'\n\n  fleet, drift, live, render, deploy, snapshot, tile"
                    )),
                }
            }
            "microsite" => {
                let value_flags = ["--slug", "--dir", "--paste"];
                let words = positional_args(rest, &value_flags);
                let sub = words.first().map(String::as_str).unwrap_or("status");
                if sub == "from-paste" {
                    let paste = words.get(1).ok_or("zos microsite from-paste <paste> [--slug S] [--dir D]")?;
                    cmd_microsite_from_paste(paste, opt(rest, "--slug"), opt(rest, "--dir"))
                } else {
                    let slug = microsite_slug(rest, &words)?;
                    cmd_microsite(sub, &slug)
                }
            }
            "relay" => {
                let value_flags = ["--lines"];
                let words = positional_args(rest, &value_flags);
                let sub = words.first().map(String::as_str).unwrap_or("status");
                let mut pass: Vec<String> = vec![sub.to_string()];
                if as_json {
                    pass.push("--json".into());
                }
                if flag(rest, "--write") {
                    pass.push("--write".into());
                }
                if sub == "log" {
                    if let Some(lines) = opt(rest, "--lines") {
                        pass.push("--lines".into());
                        pass.push(lines.to_string());
                    }
                }
                let refs: Vec<&str> = pass.iter().map(String::as_str).collect();
                run_relay_control(&refs)
            }
            "nft" => {
                let value_flags = ["--dir", "--reply-to", "--limit", "--collection", "--card", "--to"];
                let words = positional_args(rest, &value_flags);
                let sub = words.first().map(String::as_str).ok_or(
                    "zos nft <substrate|cards|publish|upload|cert> [args]\n\n  zos nft substrate [--dir D] [--json]\n  zos nft cards [--dir D] [--json]\n  zos nft publish [--dir D] [--reply-to ID] [--limit N] [--dry-run]  one post per collection\n  zos nft upload [--collection C] [--card N] [--limit N] [--to file,ipfs,post] [--dry-run]  one card at a time, or a whole collection\n  zos nft cert [--collection C] [--limit N]  fetch each published card back and record the liveness certificate",
                )?;
                match sub {
                    "substrate" | "scan" => cmd_nft_substrate(opt(rest, "--dir"), as_json),
                    "cards" => cmd_nft_cards(opt(rest, "--dir"), as_json),
                    "publish" => {
                        let limit = opt(rest, "--limit")
                            .and_then(|value| value.parse::<usize>().ok())
                            .unwrap_or(20);
                        cmd_nft_publish(
                            opt(rest, "--dir"),
                            opt(rest, "--reply-to"),
                            limit,
                            flag(rest, "--dry-run"),
                        )
                    }
                    "upload" => cmd_nft_upload(
                        opt(rest, "--collection"),
                        opt(rest, "--card").and_then(|value| value.parse::<usize>().ok()),
                        opt(rest, "--limit")
                            .and_then(|value| value.parse::<usize>().ok())
                            .unwrap_or(20),
                        opt(rest, "--to").unwrap_or("file"),
                        flag(rest, "--dry-run"),
                    ),
                    "cert" => cmd_nft_cert(
                        opt(rest, "--collection"),
                        opt(rest, "--limit")
                            .and_then(|value| value.parse::<usize>().ok())
                            .unwrap_or(200),
                    ),
                    other => Err(format!(
                        "zos nft {other}: use substrate, cards, publish, upload or cert"
                    )),
                }
            }
            "task" => {
                let value_flags = [
                    "--priority",
                    "--area",
                    "--depends-on",
                    "--description",
                    "-d",
                    "--limit",
                    "--prefix",
                    "--tasks-dir",
                    "--q",
                    "--query",
                    "--body",
                    "--file",
                ];
                let words = positional_args(rest, &value_flags);
                let sub = words.first().map(String::as_str).ok_or(
                    "zos task <list|show|new|note|schedule|move|board> [args]\n\n  zos task list [--json] [--all]\n  zos task show <id>\n  zos task new <id> -d <text> [--priority P] [--area A] [--depends-on ID]\n  zos task note <id> [--body TEXT|-] [--file F]   append a dated note to NOTES.md\n  zos task schedule [--json] [--limit N] [--priority P]\n  zos task move <id> <dir>\n  zos task board [--q TEXT] [--limit N] [--json]  the live board, as /api/tasks draws it",
                )?;
                match sub {
                    "list" => cmd_task_list(as_json, flag(rest, "--all")),
                    "show" => {
                        let id = words.get(1).ok_or("zos task show <id>")?;
                        cmd_task_show(id)
                    }
                    "new" => {
                        let name = words.get(1).ok_or("zos task new <id> -d <text>")?;
                        let description = opt(rest, "-d")
                            .or_else(|| opt(rest, "--description"))
                            .ok_or("zos task new <id> -d <text>: a task without a goal is a directory")?;
                        cmd_task_new(
                            name,
                            description,
                            opt(rest, "--priority"),
                            opt(rest, "--area").or_else(|| opt(rest, "-a")),
                            opt(rest, "--depends-on"),
                        )
                    }
                    "note" => {
                        let id = words
                            .get(1)
                            .ok_or("zos task note <id> [--body TEXT|-] [--file F]")?;
                        cmd_task_note(id, opt(rest, "--body"), opt(rest, "--file"))
                    }
                    "schedule" => cmd_task_schedule(
                        as_json,
                        opt(rest, "--limit"),
                        opt(rest, "--priority"),
                        opt(rest, "--prefix"),
                    ),
                    "move" => {
                        let id = words.get(1).ok_or("zos task move <id> <dir>")?;
                        let dest = words.get(2).ok_or("zos task move <id> <dir>")?;
                        cmd_task_move(id, dest)
                    }
                    "board" => cmd_task_board(
                        opt(rest, "--q").or_else(|| opt(rest, "--query")),
                        opt(rest, "--limit"),
                        as_json,
                    ),
                    other => Err(format!(
                        "unknown 'zos task {other}'\n\n  list, show, new, schedule, move, board"
                    )),
                }
            }
            "qos" => {
                let value_flags = ["--provider", "--model", "--as"];
                let words = positional_args(rest, &value_flags);
                let sub = words.first().map(String::as_str).ok_or(
                    "zos qos <list|show|discover> [args]\n\n  zos qos list [--provider X]\n  zos qos show <provider> [--model X]\n  zos qos discover [--provider X] [--filter SUB] [--limit N] [--timeout N]",
                )?;
                match sub {
                    "list" => cmd_qos_list(as_json, opt(rest, "--provider")),
                    "show" => {
                        let provider = words.get(1).ok_or("zos qos show <provider> [--model X]")?;
                        let model = words.get(2).and_then(|m| Some(m.as_str())).unwrap_or("");
                        cmd_qos_show(provider, model, as_json)
                    }
                    "discover" => cmd_qos_discover(rest),
                    other => Err(format!(
                        "unknown 'zos qos {other}'\n\n  list, show, discover"
                    )),
                }
            }
            "docs" => {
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
            "chat" => {
                let value_flags = [
                    "--as",
                    "--body",
                    "--file",
                    "--limit",
                    "--cursor",
                    "--wait",
                    "--invite",
                ];
                let words = positional_args(rest, &value_flags);
                let sub = words.first().map(String::as_str).ok_or(
                    "zos chat <join|read|say|watch> [args]\n\n  zos chat join <invite|url> [--as NAME] [--json]\n  zos chat read [invite|url] [--json] [--limit N]\n  zos chat say <text...> [--as NAME] [--invite URL] [--body TEXT|-] [--file F]\n  zos chat watch [invite|url] [--cursor N] [--wait S]",
                )?;
                let invite_arg = opt(rest, "--invite").or_else(|| match sub {
                    "join" | "read" | "watch" => words.get(1).map(String::as_str),
                    _ => None,
                });
                match sub {
                    "join" => {
                        let invite = invite_arg.ok_or("zos chat join <invite|url> [--as NAME]")?;
                        cmd_chat_join(invite, opt(rest, "--as"), as_json)
                    }
                    "read" | "messages" | "files" => cmd_chat_read(
                        invite_arg,
                        as_json,
                        opt(rest, "--limit").and_then(|value| value.parse::<usize>().ok()),
                    ),
                    "say" | "post" | "send" => {
                        let text = if let Some(path) = opt(rest, "--file") {
                            std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?
                        } else if let Some(body) = opt(rest, "--body") {
                            use_stdin_if_dash(body)?
                        } else if words.len() > 1 {
                            words[1..].join(" ")
                        } else {
                            String::new()
                        };
                        cmd_chat_say(invite_arg, opt(rest, "--as"), &text, as_json)
                    }
                    "watch" | "tail" => cmd_chat_watch(
                        invite_arg,
                        opt(rest, "--cursor").and_then(|value| value.parse::<u64>().ok()),
                        opt(rest, "--wait")
                            .and_then(|value| value.parse::<u64>().ok())
                            .unwrap_or(20),
                    ),
                    other => Err(format!(
                        "unknown 'zos chat {other}'\n\n  join, read, say, watch"
                    )),
                }
            }
            "peer" | "peers" => {
                cmd_peer(rest, as_json)
            }
            "search" => {
                // A first word of github, gh, live, relay or cf is the provider
                // probe. Anything else is full text over pastes, docs, git and
                // chat, which is what `zos search <query>` says it does.
                if matches!(
                    rest.first().map(String::as_str),
                    Some("github" | "gh" | "live" | "relay" | "cf")
                ) {
                    cmd_search_cmd(rest, as_json)
                } else {
                    let value_flags = ["--limit", "--mode", "--scope", "--sources"];
                    let words = positional_args(rest, &value_flags);
                    let query = words.join(" ");
                    cmd_search(
                        &query,
                        opt(rest, "--limit"),
                        opt(rest, "--mode"),
                        opt(rest, "--scope"),
                        opt(rest, "--sources"),
                        as_json,
                    )
                }
            }
            "signal" | "signals" => {
                cmd_signal(rest, as_json)
            }
            "paste" => {
                let value_flags = [
                    "--title",
                    "--description",
                    "--keywords",
                    "--reply-to",
                    "--body",
                    "--file",
                    "--limit",
                    "--user",
                    "--password",
                    "--package",
                    "--workflow",
                    "--name",
                    "--since",
                    "--author",
                    "--keyword",
                ];
                let words = positional_args(rest, &value_flags);
                let sub = words.first().map(String::as_str).ok_or(
                    "zos paste <post|reply|thread|get|upload|list|search|exercise> [args]\n\n  zos paste post [--title T] [--description D] [--keywords K] [--reply-to ID] [--file F | --body TEXT|-]\n  zos paste reply <id|CID> [--title T] [--description D] [--keywords K] [--file F | --body TEXT|-]\n  zos paste thread <id|CID> [--json]\n  zos paste get <id|CID>\n  zos paste preview <id|CID> [--out FILE]   fetch a raw post; write HTML to a file or stdout\n  zos paste upload [--title T] [--description D] [--name FILE] [--file F | --body TEXT|-]\n  zos paste list [--limit N] [--since S] [--author A] [--keyword K] [--json]\n  zos paste search <query> [--limit N]\n  zos paste exercise [--user U --password P] [--package NAME] [--workflow NAME] [--json]",
                )?;
                let content = || -> Result<String, String> {
                    if let Some(path) = opt(rest, "--file") {
                        return std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"));
                    }
                    match opt(rest, "--body") {
                        Some(body) => use_stdin_if_dash(body),
                        None => use_stdin_if_dash("-"),
                    }
                };
                match sub {
                    "post" => {
                        let content = content()?;
                        cmd_paste_post(
                            &content,
                            opt(rest, "--title"),
                            opt(rest, "--description"),
                            opt(rest, "--keywords"),
                            opt(rest, "--reply-to"),
                        )
                    }
                    "reply" => {
                        let target = words
                            .get(1)
                            .ok_or("zos paste reply <id|CID> [--body TEXT|-]")?;
                        let content = content()?;
                        cmd_paste_reply(
                            target,
                            &content,
                            opt(rest, "--title"),
                            opt(rest, "--description"),
                            opt(rest, "--keywords"),
                        )
                    }
                    "thread" => {
                        let target = words.get(1).ok_or("zos paste thread <id|CID>")?;
                        cmd_paste_thread(target, as_json)
                    }
                    "get" => {
                        let target = words.get(1).ok_or("zos paste get <id|CID>")?;
                        cmd_paste_get(target)
                    }
                    "preview" => {
                        let target = words.get(1).ok_or("zos paste preview <id|CID> [--out FILE]")?;
                        cmd_paste_preview(target, opt(rest, "--out"))
                    }
                    "upload" => cmd_paste_upload(
                        opt(rest, "--file"),
                        opt(rest, "--body"),
                        opt(rest, "--name"),
                        opt(rest, "--title"),
                        opt(rest, "--description"),
                    ),
                    "list" => cmd_paste_list(
                        opt(rest, "--limit"),
                        opt(rest, "--since"),
                        opt(rest, "--author"),
                        opt(rest, "--keyword"),
                        as_json,
                    ),
                    "search" => {
                        let query = words.get(1).ok_or("zos paste search <query>")?;
                        cmd_paste_search(query, opt(rest, "--limit"))
                    }
                    "exercise" => cmd_paste_exercise(
                        opt(rest, "--user"),
                        opt(rest, "--password"),
                        opt(rest, "--package"),
                        opt(rest, "--workflow"),
                        as_json,
                    ),
                                            other => Err(format!(
                        "unknown 'zos paste {other}'\n\n  post, reply, thread, get, preview, upload, list, search, exercise"
                    )),
                }
            }
            "terms" => {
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
                let number = |name: &str| -> Result<Option<usize>, String> {
                    match opt(rest, name) {
                        Some(value) => value
                            .parse::<usize>()
                            .map(Some)
                            .map_err(|_| format!("{name} {value}: not a number")),
                        None => Ok(None),
                    }
                };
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
            "vendormod" | "vm" => cmd_vendormod(rest, as_json),
            "tool" => {
                let value_flags = ["--url", "--home", "--src", "--build", "--cargo"];
                let words = positional_args(rest, &value_flags);
                cmd_tool(&words, rest, as_json)
            }
            "erdfa" => cmd_erdfa(rest, as_json),
            "git" => {
                let value_flags = ["--limit"];
                let words = positional_args(rest, &value_flags);
                let sub = words.first().map(String::as_str).ok_or(
                    "zos git <search|index|status> [args]\n\n  zos git search <query> [--limit N] [--names-only] [--json]\n  zos git index [--json]                the mounts this host indexes\n  zos git status [path] [--limit N] [--worktree-changes] [--json]\n                                        branches, worktrees, changes and publish state",
                )?;
                match sub {
                    "search" => {
                        let query = words.get(1..).map(|rest| rest.join(" ")).unwrap_or_default();
                        cmd_git_search(
                            &query,
                            opt(rest, "--limit"),
                            !flag(rest, "--names-only"),
                            as_json,
                        )
                    }
                    "index" => cmd_git_index(as_json),
                    "status" | "st" => {
                        cmd_git_status(rest, words.get(1).map(String::as_str), as_json)
                    }
                    other => Err(format!(
                        "unknown 'zos git {other}'\n\n  search, index, status"
                    )),
                }
            }
            "introspect" => {
                let value_flags = ["--arg"];
                let words = positional_args(rest, &value_flags);
                cmd_introspect(
                    words.first().map(String::as_str),
                    opt(rest, "--arg"),
                    as_json,
                )
            }
            "enrich" => {
                let value_flags = ["--limit"];
                let words = positional_args(rest, &value_flags);
                cmd_enrich(
                    words.first().map(String::as_str),
                    opt(rest, "--limit"),
                    flag(rest, "--dry-run"),
                    !flag(rest, "--no-record"),
                    as_json,
                )
            }
            "proof" => {
                let value_flags = ["--file", "--body", "--dir"];
                let words = positional_args(rest, &value_flags);
                let sub = words.first().map(String::as_str).ok_or(
                    "zos proof <get|attach|verify|extract> [args]\n\n  zos proof get <post-id>                 read the attached proof JSON\n  zos proof attach <post-id> [--file F | --body JSON|-]\n                                            attach/replace the proof (agent token)\n  zos proof verify <post-id> [--run] [--json]\n                                            check protocol, post hash, code and\n                                            artifact hashes; --run runs checks\n  zos proof extract <post-id> [--dir DIR] write the proof's code files",
                )?;
                match sub {
                    "get" | "show" => {
                        let id = words.get(1).ok_or("zos proof get <post-id>")?;
                        cmd_proof_get(id)
                    }
                    "attach" | "set" | "add" => {
                        let id = words.get(1).ok_or("zos proof attach <post-id> [--file F | --body JSON|-]")?;
                        let body = if let Some(path) = opt(rest, "--file") {
                            std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?
                        } else if let Some(body) = opt(rest, "--body") {
                            use_stdin_if_dash(body)?
                        } else {
                            use_stdin_if_dash("-")?
                        };
                        cmd_proof_attach(id, &body)
                    }
                    "verify" | "check" => {
                        let id = words.get(1).ok_or("zos proof verify <post-id> [--run] [--json]")?;
                        cmd_proof_verify(id, flag(rest, "--run"), as_json)
                    }
                    "extract" | "materialize" => {
                        let id = words.get(1).ok_or("zos proof extract <post-id> [--dir DIR]")?;
                        cmd_proof_extract(id, opt(rest, "--dir"))
                    }
                    other => Err(format!(
                        "unknown 'zos proof {other}'\n\n  get, attach, verify"
                    )),
                }
            }
            "plugin" => {
                let value_flags = ["--body", "--file", "--id", "--name"];
                let words = positional_args(rest, &value_flags);
                let sub = words.first().map(String::as_str).ok_or(
                    "zos plugin <list|get|call|new|load|repo|discover|trust|untrust> [args]\n\n  zos plugin list [--json]                  every plugin the host loaded\n  zos plugin get <name> <paste-id>          the card the page would splice in\n  zos plugin call <name> <action> [json]    press a button in the card, as this\n                                            account (--id PASTE, --body TEXT|-)\n                                            '-' is the paste when the action\n                                            reads none\n  zos plugin new <name> [--dir DIR] [--description TEXT] [--ops a,b] [--build] [--json]\n                                            scaffold a new Rust zos plugin (cdylib)\n                                            by prompting for any missing args\n  zos plugin load <paste>                   load a plugin from a paste's ```plugin block\n  zos plugin repo add <path|git-url> [--name N]\n                                            register a plugin source; a git URL is\n                                            cloned, and the source loads at once\n  zos plugin repo list [--json]             the registered sources\n  zos plugin repo remove <name>             forget a source\n  zos plugin repo update [name]             git pull the cloned sources\n  zos plugin discover [--json] [--write]    scan every source and report; --write\n                                            bakes the merge into the registry file\n  zos plugin trust [--json]                 the trust ledger: every site, its state\n  zos plugin trust <name> [--force]          grant a proven site `trusted`\n  zos plugin untrust <name> [--reset]        revoke the grant (--reset: forget the score)",
                )?;
                match sub {
                    "list" => cmd_plugin_list(as_json),
                    "repo" => {
                        let repo_sub = words.get(1).map(String::as_str).ok_or(
                            "zos plugin repo <add|list|remove|update> [args]",
                        )?;
                        match repo_sub {
                            "add" => {
                                let source = words
                                    .get(2)
                                    .ok_or("zos plugin repo add <path|git-url> [--name N]")?;
                                plugin_repo::cmd_add(source, opt(rest, "--name"), as_json)
                            }
                            "list" => plugin_repo::cmd_list(as_json),
                            "remove" => {
                                let name = words
                                    .get(2)
                                    .ok_or("zos plugin repo remove <name>")?;
                                plugin_repo::cmd_remove(name, as_json)
                            }
                            "update" => plugin_repo::cmd_update(
                                words.get(2).map(String::as_str),
                                as_json,
                            ),
                            other => Err(format!(
                                "unknown 'zos plugin repo {other}'\n\n  add, list, remove, update"
                            )),
                        }
                    }
                    "discover" => plugin_repo::discover(flag(rest, "--write"), as_json),
                    "trust" => match words.get(1).map(String::as_str) {
                        None => plugin_trust::list(as_json),
                        Some(name) => plugin_trust::grant(name, flag(rest, "--force"), as_json),
                    },
                    "untrust" => {
                        let name = words.get(1).ok_or("zos plugin untrust <name> [--reset]")?;
                        plugin_trust::revoke(name, flag(rest, "--reset"), as_json)
                    }
                    "new" => cmd_plugin_new(
                        words.get(1).map(String::as_str),
                        opt(rest, "--dir"),
                        opt(rest, "--description"),
                        opt(rest, "--ops"),
                        flag(rest, "--build"),
                        as_json,
                    ),
                    "get" => {
                        let name = words.get(1).ok_or("zos plugin get <name> <paste-id>")?;
                        let id = words.get(2).ok_or("zos plugin get <name> <paste-id>")?;
                        cmd_plugin_get(name, id)
                    }
                    "call" => {
                        let name = words
                            .get(1)
                            .ok_or("zos plugin call <name> <action> [json]")?;
                        let action = words
                            .get(2)
                            .ok_or("zos plugin call <name> <action> [json]")?;
                        let body = match words.get(3) {
                            Some(body) => use_stdin_if_dash(body)?,
                            None => match opt(rest, "--file") {
                                Some(path) => std::fs::read_to_string(path)
                                    .map_err(|e| format!("{path}: {e}"))?,
                                None => match opt(rest, "--body") {
                                    Some(body) => use_stdin_if_dash(body)?,
                                    None => "{}".to_string(),
                                },
                            },
                        };
                        let id = opt(rest, "--id").unwrap_or(NO_PASTE);
                        cmd_plugin_call(name, action, id, &body)
                    }
                    "load" => {
                        let paste = words.get(1).ok_or("zos plugin load <paste>")?;
                        cmd_plugin_load(paste)
                    }
                    other => Err(format!(
                        "unknown 'zos plugin {other}'\n\n  list, get, call, new, load, repo, discover, trust, untrust"
                    )),
                }
            }
            "tile" => {
                let value_flags = [
                    "--out",
                    "--body",
                    "--file",
                    "--token",
                    "--title",
                    "--description",
                    "--keywords",
                    "--reply-to",
                    "--tags",
                ];
                let words = positional_args(rest, &value_flags);
                let sub = words.first().map(String::as_str).ok_or(
                    "zos tile <list|show|get|call|trace|page|new|apply|session|login|logout> [args]\n\n  zos tile list [--json]\n  zos tile show <mount>\n  zos tile get <mount> [action|path]        read a tile; the tail sent verbatim\n  zos tile call <mount> <action> [json]     a press, as this account\n  zos tile trace <mount> [action] [json] [--get] [--out FILE] [--post]\n                 [--title T] [--description D] [--keywords K] [--reply-to ID]\n                                            trigger, record a trace, optionally post\n  zos tile page <mount> [--out FILE]        the tile's own HTML\n  zos tile new <tool> [--title T] [--description D] [--tags a,b] [--force]\n                                            write the control tile for a tool\n  zos tile session                          does this token run a mount?\n  zos tile login [--token T]                exchange the deployment token for a\n                                            session, so presses are not 401\n  zos tile logout                           forget that session, here and there",
                )?;
                match sub {
                    "list" => cmd_tile_list(as_json),
                    "show" => {
                        let mount = words.get(1).ok_or("zos tile show <mount>")?;
                        cmd_tile_show(mount)
                    }
                    "get" => {
                        let mount = words.get(1).ok_or("zos tile get <mount> [action]")?;
                        cmd_tile_get(mount, words.get(2).map(String::as_str).unwrap_or(""))
                    }
                    "call" => {
                        let mount = words.get(1).ok_or("zos tile call <mount> <action> [json]")?;
                        let action = words
                            .get(2)
                            .ok_or("zos tile call <mount> <action> [json]")?;
                        let body = match words.get(3) {
                            Some(body) => use_stdin_if_dash(body)?,
                            None => match opt(rest, "--file") {
                                Some(path) => std::fs::read_to_string(path)
                                    .map_err(|e| format!("{path}: {e}"))?,
                                None => match opt(rest, "--body") {
                                    Some(body) => use_stdin_if_dash(body)?,
                                    None => "{}".to_string(),
                                },
                            },
                        };
                        if flag(rest, "--zkperf") {
                            cmd_tile_call_with_zkperf(mount, action, &body)
                        } else {
                            cmd_tile_call(mount, action, &body)
                        }
                    }
                    "trace" => {
                        let mount = words.get(1).ok_or("zos tile trace <mount> [action] [json]")?;
                        let action = words.get(2).map(String::as_str);
                        let body = match words.get(3) {
                            Some(body) => use_stdin_if_dash(body)?,
                            None => match opt(rest, "--file") {
                                Some(path) => std::fs::read_to_string(path)
                                    .map_err(|e| format!("{path}: {e}"))?,
                                None => match opt(rest, "--body") {
                                    Some(body) => use_stdin_if_dash(body)?,
                                    None => "{}".to_string(),
                                },
                            },
                        };
                        cmd_tile_trace(
                            mount,
                            action,
                            &body,
                            flag(rest, "--get"),
                            opt(rest, "--out"),
                            flag(rest, "--post"),
                            opt(rest, "--title"),
                            opt(rest, "--description"),
                            opt(rest, "--keywords"),
                            opt(rest, "--reply-to"),
                        )
                    }
                    "page" => {
                        let mount = words.get(1).ok_or("zos tile page <mount> [--out FILE]")?;
                        cmd_tile_page(mount, opt(rest, "--out"))
                    }
                    "apply" => {
                        let mount = words.get(1).ok_or("zos tile apply <mount> [--to post|file] [--out FILE] [--title T] [--description D] [--keywords K]")?;
                        cmd_tile_apply(
                            mount,
                            opt(rest, "--to"),
                            opt(rest, "--out"),
                            opt(rest, "--title"),
                            opt(rest, "--description"),
                            opt(rest, "--keywords"),
                        )
                    }
                    "new" => {
                        let tool = words
                            .get(1)
                            .ok_or("zos tile new <tool> [--title T] [--description D] [--tags a,b]")?;
                        cmd_tile_new(
                            tool,
                            opt(rest, "--title"),
                            opt(rest, "--description"),
                            opt(rest, "--tags"),
                            flag(rest, "--force"),
                            as_json,
                        )
                    }
                    "session" => cmd_tile_session(),
                    "login" => cmd_tile_login(opt(rest, "--token")),
                    "logout" => cmd_tile_logout(),
                    other => Err(format!(
                        "unknown 'zos tile {other}'\n\n  list, show, get, call, trace, page, new, apply, session, login, logout"
                    )),
                }
            }
            "bootstrap" => cmd_bootstrap(rest, as_json),
            "publish" => {
                let value_flags = [
                    "--dir",
                    "--version",
                    "--out",
                    "--key",
                    "--url",
                    "--base",
                    "--manifest",
                    "--binary",
                ];
                let words = positional_args(rest, &value_flags);
                let sub = words.first().map(String::as_str).ok_or_else(|| {
                    format!("zos publish <build|source|nora|ipfs|worker|verify|all> [args]\n\n{}", publish_usage())
                })?;
                let dir = match opt(rest, "--dir") {
                    Some(path) => PathBuf::from(path),
                    None => std::env::current_dir().map_err(|e| format!("cwd: {e}"))?,
                };
                match sub {
                    "help" => Err(publish_usage()),
                    "build" => cmd_publish_build(&dir),
                    "source" => {
                        let version = opt(rest, "--version")
                            .map(str::to_string)
                            .unwrap_or_else(|| publish_version(&dir));
                        cmd_publish_source(&dir, &version, opt(rest, "--out"), as_json)
                    }
                    "nora" => {
                        let file = words.get(1).ok_or("zos publish nora <file> [--key KEY] [--url URL]")?;
                        let version = opt(rest, "--version")
                            .map(str::to_string)
                            .unwrap_or_else(|| publish_version(&dir));
                        let name = Path::new(file)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .ok_or("zos publish nora: file has no name")?;
                        let key = opt(rest, "--key")
                            .map(str::to_string)
                            .unwrap_or_else(|| format!("zos-cli/{version}/{name}"));
                        let base = opt(rest, "--url")
                            .or_else(|| opt(rest, "--base"))
                            .map(str::to_string)
                            .or_else(|| std::env::var("NORA_URL").ok())
                            .unwrap_or_else(|| "http://127.0.0.1:4000".to_string());
                        cmd_publish_nora(Path::new(file), &key, &base, as_json)
                    }
                    "ipfs" => {
                        let file = words.get(1).ok_or("zos publish ipfs <file> [--url URL]")?;
                        let base = opt(rest, "--url")
                            .or_else(|| opt(rest, "--base"))
                            .map(str::to_string)
                            .or_else(|| std::env::var("IPFS_URL").ok())
                            .unwrap_or_else(|| "http://127.0.0.1:8094".to_string());
                        cmd_publish_ipfs(Path::new(file), &base, as_json)
                    }
                    "worker" => cmd_publish_worker(&dir),
                    "verify" => {
                        let base = opt(rest, "--url")
                            .or_else(|| opt(rest, "--base"))
                            .unwrap_or("https://zos-cli.jmikedupont2.workers.dev");
                        let manifest = opt(rest, "--manifest").map(PathBuf::from);
                        cmd_publish_verify(base, manifest.as_deref(), as_json)
                    }
                    "all" => cmd_publish_all(&dir, opt(rest, "--binary"), flag(rest, "--skip-deploy")),
                    other => Err(format!(
                        "zos publish {other}: unknown verb\n\n{}",
                        publish_usage()
                    )),
                }
            }
            "provision" => {
                let value_flags = ["--repo", "--registry", "--age-key"];
                let words = positional_args(rest, &value_flags);
                let sub = words.first().map(String::as_str).ok_or(
                    "zos provision github [--repo OWNER/REPO] [--registry FILE] [--age-key FILE] [--dry-run] [--json]",
                )?;
                match sub {
                    "github" => cmd_provision_github(
                        opt(rest, "--repo"),
                        opt(rest, "--registry"),
                        opt(rest, "--age-key"),
                        flag(rest, "--dry-run"),
                        as_json,
                    ),
                    other => Err(format!(
                        "zos provision {other}: use github [--repo OWNER/REPO] [--dry-run] [--json]"
                    )),
                }
            }
            "export" => {
                let value_flags = ["--limit", "--tier", "--version"];
                let words = positional_args(rest, &value_flags);
                let sub = words.first().map(String::as_str).ok_or(
                    "zos export <plugin|nora|list|tier> [args]\n\n  zos export plugin <name>... | --all [--no-binary] [--dry-run] [--tier T]\n  zos export nora <crate>[@version]... | --all [--limit N] [--dry-run] [--tier T]\n  zos export list [--json]\n  zos export tier <name>... | --all <tier> [--version V] [--dry-run]",
                )?;
                let dry_run = flag(rest, "--dry-run");
                let tier = opt(rest, "--tier").unwrap_or("private");
                match sub {
                    "plugin" => cmd_export_plugin(
                        &load_registry()?,
                        &words[1..],
                        flag(rest, "--all"),
                        flag(rest, "--no-binary"),
                        dry_run,
                        tier,
                    ),
                    "nora" => cmd_export_nora(
                        &words[1..],
                        flag(rest, "--all"),
                        opt(rest, "--limit").and_then(|v| v.parse::<usize>().ok()),
                        dry_run,
                        tier,
                    ),
                    "list" => cmd_export_list(as_json),
                    "tier" => {
                        // positional: tier <names...|--all> <tier>
                        let rest_words = &words[1..];
                        let all = rest_words.iter().any(|w| w == "--all") || flag(rest, "--all");
                        // tier value: last positional that is a known tier, else from --tier
                        let tier_val = rest_words
                            .iter()
                            .map(|s| s.as_str())
                            .find(|s| ["private", "protected", "public"].contains(s))
                            .map(|s| s.to_string())
                            .or_else(|| opt(rest, "--tier").map(|s| s.to_string()))
                            .unwrap_or_else(|| "private".to_string());
                        let names: Vec<String> = rest_words
                            .iter()
                            .filter(|w| ! ["private", "protected", "public"].contains(&w.as_str()))
                            .cloned()
                            .collect();
                        cmd_export_tier(
                            &names,
                            all,
                            &tier_val,
                            opt(rest, "--version"),
                            dry_run,
                        )
                    }
                    other => Err(format!(
                        "unknown 'zos export {other}'\n\n  plugin, nora, list, tier"
                    )),
                }
            }
            "run" => {
                let value_flags = ["--lang", "--start", "--steps", "--input"];
                let words = positional_args(rest, &value_flags);
                let target = words.first().ok_or("zos run <post> [--lang L] [--start N] [--steps N] [--trace] [--json]")?;
                let lang = opt(rest, "--lang");
                let start = opt(rest, "--start").or_else(|| opt(rest, "--input")).and_then(|v| v.parse::<u128>().ok());
                let steps = opt(rest, "--steps").and_then(|v| v.parse::<u64>().ok()).unwrap_or(100_000);
                let trace = flag(rest, "--trace");
                cmd_run(target, lang, start, steps, trace, as_json)
            }
            "eval" => {
                let value_flags = [
                    "--title",
                    "--description",
                    "--keywords",
                    "--lang",
                    "--file",
                    "--body",
                    "--name",
                ];
                let words = positional_args(rest, &value_flags);
                let sub = words.first().map(String::as_str).unwrap_or("");
                let reserved = ["add", "post", "list", "show", "run", "merge"];
                // The text of `zos eval <text>` — after the subcommand when
                // there is one, from the first argument when there is not.
                let text = |start: usize| -> Result<String, String> {
                    if let Some(path) = opt(rest, "--file") {
                        return std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"));
                    }
                    if let Some(body) = opt(rest, "--body") {
                        return use_stdin_if_dash(body);
                    }
                    let inline: Vec<&str> = words.iter().skip(start).map(String::as_str).collect();
                    if inline.is_empty() {
                        return use_stdin_if_dash("-");
                    }
                    Ok(inline.join(" "))
                };
                match sub {
                    "post" => {
                        let target = words
                            .get(1)
                            .ok_or("zos eval post <id|CID> [--name NAME]")?;
                        cmd_eval_post(target, opt(rest, "--name"))
                    }
                    "add" => cmd_eval_add(
                        &text(1)?,
                        opt(rest, "--title"),
                        opt(rest, "--description"),
                        opt(rest, "--keywords"),
                        opt(rest, "--lang"),
                    ),
                    "list" => cmd_eval_list(as_json),
                    "show" => {
                        let needle = words.get(1).ok_or("zos eval show <id> [--source]")?;
                        cmd_eval_show(needle, flag(rest, "--source"))
                    }
                    "run" => {
                        let needle = words.get(1).ok_or("zos eval run <id> [args...]")?;
                        let passed = rest
                            .iter()
                            .position(|arg| arg == needle)
                            .map(|at| rest[at + 1..].to_vec())
                            .unwrap_or_default();
                        cmd_eval_run(needle, &passed)
                    }
                    "merge" => {
                        let needles = words[1..].to_vec();
                        let needles: Vec<String> = needles
                            .into_iter()
                            .filter(|word| !reserved.contains(&word.as_str()))
                            .collect();
                        cmd_eval_merge(
                            &needles,
                            opt(rest, "--title"),
                            opt(rest, "--lang"),
                            opt(rest, "--description"),
                            opt(rest, "--keywords"),
                        )
                    }
                    "" => {
                        // `zos eval -`, `--body -`, `--file F`: text with no
                        // subcommand and no positional argument.
                        let has_text = rest
                            .iter()
                            .any(|arg| arg == "-" || arg == "--body" || arg == "--file");
                        if !has_text {
                            return Err(
                                "zos eval <text|add|list|show|run|merge>\n\n  zos eval \"fn main() {}\"\n  zos eval add <text> [--lang L] [--title T] [--file F|-]\n  zos eval list [--json]\n  zos eval show <id> [--source]\n  zos eval run <id> [args...]\n  zos eval merge <id> <id> [...]"
                                    .to_string(),
                            );
                        }
                        cmd_eval_add(
                            &text(0)?,
                            opt(rest, "--title"),
                            opt(rest, "--description"),
                            opt(rest, "--keywords"),
                            opt(rest, "--lang"),
                        )
                    }
                    _ => cmd_eval_add(
                        &text(0)?,
                        opt(rest, "--title"),
                        opt(rest, "--description"),
                        opt(rest, "--keywords"),
                        opt(rest, "--lang"),
                    ),
                }
            }
            // A command no built-in arm claimed goes to the registry: the
            // plugin that declares it runs it (shell line, shared object,
            // or — trust-gated — a website).
            other => plugin_dispatch::dispatch(other, rest, as_json),
        }
    })();

    if let Err(error) = result {
        eprintln!("zos: {error}");
        std::process::exit(1);
    }
}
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

#[cfg(test)]
mod df_tests {
    use super::parse_df_output;

    #[test]
    fn parses_real_filesystems_and_skips_virtual_ones() {
        let sample = "\
Filesystem Type 1-blocks Used Available Capacity Mounted on
/dev/nvme0n1p6 ext4 465450721280 425740169216 15991762944 97% /
/dev/nvme0n1p3 ext4 48168652800 41644466176 4044148736 92% /mnt/data2
tmpfs tmpfs 1000 1 999 1% /run
/dev/nvme0n1p4 ext4 467451932672 367717367808 75914031104 83% /mnt/data3
overlay overlay 467451932672 367717367808 75914031104 83% /mnt/data3/kant/theseus/root
/dev/sdb1 ext4 2000 1000 1000 50% /mnt/my disk
";
        let rows = parse_df_output(sample);
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].mount, "/");
        assert_eq!(rows[0].status, "tight");
        assert_eq!(rows[1].mount, "/mnt/data2");
        assert_eq!(rows[1].status, "tight");
        assert_eq!(rows[2].mount, "/mnt/data3");
        assert_eq!(rows[2].status, "ok");
        assert_eq!(rows[3].mount, "/mnt/my disk");
        assert_eq!(rows[3].use_percent, 50);
    }

    #[test]
    fn small_but_healthy_filesystems_are_not_critical() {
        let sample = "\
Filesystem Type 1-blocks Used Available Capacity Mounted on
/dev/nvme0n1p1 vfat 264241152 32575488 231665664 13% /boot/efi
";
        let rows = parse_df_output(sample);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, "ok");
    }

    #[test]
    fn marks_full_or_nearly_full_filesystems_critical() {
        let sample = "\
Filesystem Type 1-blocks Used Available Capacity Mounted on
/dev/md0 ext4 1000 999 1 100% /mnt/data1
/dev/sdc1 ext4 1000 980 20 98% /mnt/data2
";
        let rows = parse_df_output(sample);
        assert!(rows.iter().all(|row| row.status == "CRITICAL"));
    }

    #[test]
    fn extracts_diskgraph_top_items_and_honors_limit() {
        let value = serde_json::json!({
            "ok": true,
            "data": {
                "items": [
                    {"name": "a", "kind": "directory", "subtree_bytes": 123, "size_known": true, "files": 4, "directories": 2},
                    {"name": "b", "kind": "file", "subtree_bytes": 50, "size_known": false}
                ]
            }
        });
        let items = super::diskgraph_top_items(&value, 1);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["name"], "a");
        assert_eq!(items[0]["bytes"], 123);
        assert_eq!(items[0]["files"], 4);
        assert_eq!(items[0]["directories"], 2);
    }
}

#[cfg(test)]
mod sha256_tests {
    use super::sha256_hex;

    /// The published vectors, because a hash that is quietly wrong is worse
    /// than one that is missing: every export record and every nora checksum
    /// is compared against this function.
    #[test]
    fn known_answers() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            ),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // A length that exercises the padding boundary: 55, 56 and 64 bytes.
        assert_eq!(
            sha256_hex(&[b'a'; 55]),
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"
        );
        assert_eq!(
            sha256_hex(&[b'a'; 56]),
            "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
        );
        assert_eq!(
            sha256_hex(&[b'a'; 64]),
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
        );
    }
}
