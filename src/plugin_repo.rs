//! Plugin repositories — the sources beyond the main registry.
//!
//!   zos plugin repo add <path|git-url> [--name N]  register a source (a git URL is
//!                                                  cloned first) and show what it adds
//!   zos plugin repo list [--json]                  every registered source
//!   zos plugin repo remove <name>                  forget a source
//!   zos plugin repo update [name]                  git pull the cloned sources
//!   zos plugin discover [--json]                   scan every source and report;
//!                                                  --write bakes the merge into
//!                                                  the main registry file
//!
//! A registered source persists in `~/.config/zos/repos.json` and is merged
//! into every registry read, so it takes effect the moment it is added — no
//! rebuild step, no discovery pass to forget. The main registry wins a name
//! conflict: a repository adds plugins, it does not replace them.
//!
//! A source that has rotted (a deleted checkout, a malformed manifest) is
//! skipped with a warning instead of failing the read: one bad repository
//! must not break every command that touches the registry.

use crate::Entry;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

const REPOS_ENV: &str = "ZOS_REPOS_FILE";
const REPOS_REL: &str = ".config/zos/repos.json";
const CLONES_REL: &str = ".local/share/zos/repos";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Repo {
    pub name: String,
    /// `dir` (a path as given) or `git` (a URL, cloned into `path`).
    #[serde(rename = "type", default = "default_kind")]
    kind: String,
    /// What the user registered: a path or a git URL.
    pub source: String,
    /// Where manifests are read from — the clone directory for a git source.
    pub path: String,
}

fn default_kind() -> String {
    "dir".to_string()
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct RepoFile {
    #[serde(default)]
    repos: Vec<Repo>,
}

fn repos_path() -> PathBuf {
    if let Ok(explicit) = std::env::var(REPOS_ENV) {
        return PathBuf::from(explicit);
    }
    zos_plugin_sdk::home_dir().join(REPOS_REL)
}

fn clones_dir() -> PathBuf {
    zos_plugin_sdk::home_dir().join(CLONES_REL)
}

fn load_repos() -> Result<Vec<Repo>, String> {
    let path = repos_path();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let file: RepoFile =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(file.repos)
}

fn save_repos(repos: &[Repo]) -> Result<(), String> {
    let path = repos_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let text = serde_json::to_string_pretty(&RepoFile {
        repos: repos.to_vec(),
    })
    .map_err(|e| e.to_string())?;
    write_private(&path, &text)
}

/// Write a file nobody else reads: same-directory temp, mode 600, rename.
fn write_private(path: &Path, text: &str) -> Result<(), String> {
    let tmp = path.with_file_name(format!(
        "{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        std::process::id()
    ));
    std::fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(())
}

/// The registered sources that exist right now, for the registry merge.
/// A missing checkout is skipped with a warning: config rots, and the rest
/// of the registry must keep working when one source does.
pub fn registered() -> Vec<(String, PathBuf)> {
    match load_repos() {
        Ok(repos) => repos
            .into_iter()
            .filter_map(|repo| {
                let path = PathBuf::from(&repo.path);
                if path.is_dir() {
                    Some((repo.name, path))
                } else {
                    eprintln!(
                        "zos: repo '{}' points at {}, which is not a directory; skipped",
                        repo.name, repo.path
                    );
                    None
                }
            })
            .collect(),
        Err(error) => {
            eprintln!("zos: {error}");
            Vec::new()
        }
    }
}

/// The entries one source contributes. A registry JSON file, a single
/// manifest, or a directory of plugin directories — in that order of
/// preference. Malformed manifests are skipped with a warning.
pub fn scan(name: &str, path: &Path) -> Vec<Entry> {
    if path.is_file() {
        return scan_registry_file(name, path);
    }
    for candidate in [
        "zos-plugin-registry.json",
        "plugins/zos-plugin-registry.json",
        "manifest.json",
    ] {
        let candidate = path.join(candidate);
        if candidate.is_file() {
            return scan_registry_file(name, &candidate);
        }
    }
    let mut manifests = Vec::new();
    for subdir in ["plugins", ""] {
        let dir = if subdir.is_empty() { path.to_path_buf() } else { path.join(subdir) };
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        dirs.sort();
        for dir in dirs {
            let manifest = dir.join("manifest.json");
            if manifest.is_file() && !manifests.contains(&manifest) {
                manifests.push(manifest);
            }
        }
    }
    let mut out = Vec::new();
    for manifest in manifests {
        match crate::entry_from_manifest(&manifest) {
            Ok(mut entry) => {
                entry.repo = name.to_string();
                out.push(entry);
            }
            Err(error) => eprintln!("zos: skipping {error}"),
        }
    }
    out
}

/// A registry JSON file read entry by entry: one bad entry is skipped with
/// a warning, not fatal to the whole source.
fn scan_registry_file(name: &str, path: &Path) -> Vec<Entry> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) => {
            eprintln!("zos: {}: {error}", path.display());
            return Vec::new();
        }
    };
    let value: Value = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("zos: {}: {error}", path.display());
            return Vec::new();
        }
    };
    let list = value
        .as_array()
        .cloned()
        .or_else(|| value.get("plugins").and_then(Value::as_array).cloned())
        .or_else(|| value.get("entries").and_then(Value::as_array).cloned())
        .unwrap_or_default();
    let mut out = Vec::new();
    for item in list {
        match serde_json::from_value::<Entry>(item) {
            Ok(mut entry) => {
                if entry.name.is_empty() {
                    continue;
                }
                entry.repo = name.to_string();
                out.push(entry);
            }
            Err(error) => eprintln!("zos: {}: skipping entry: {error}", path.display()),
        }
    }
    out
}

fn is_git_source(source: &str) -> bool {
    source.starts_with("git@")
        || source.starts_with("ssh://")
        || source.starts_with("git://")
        || source.starts_with("http://")
        || source.starts_with("https://")
}

/// A source's name from what the user gave it: the last path segment,
/// minus a trailing `.git`.
fn default_name(source: &str) -> String {
    let tail = source
        .trim_end_matches('/')
        .rsplit(['/', ':'])
        .next()
        .unwrap_or(source);
    tail.strip_suffix(".git").unwrap_or(tail).to_string()
}

// ---------------------------------------------------------------------------
// zos plugin repo …
// ---------------------------------------------------------------------------

pub fn cmd_add(source: &str, name: Option<&str>, as_json: bool) -> Result<(), String> {
    let mut repos = load_repos()?;
    let name = name
        .map(str::to_string)
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| default_name(source));
    if let Some(existing) = repos.iter().find(|r| r.name == name) {
        if existing.source == source {
            // Idempotent: `repo add` twice is a no-op, not an error, so a
            // setup script can run it without checking first.
            say(as_json, &format!("repo '{name}' is already registered"));
            return Ok(());
        }
        return Err(format!(
            "repo '{name}' is already registered from {}; `zos plugin repo remove {name}` first",
            existing.source
        ));
    }
    let kind = if is_git_source(source) { "git" } else { "dir" };
    let path = if kind == "git" {
        let dir = clones_dir().join(&name);
        if !dir.join(".git").is_dir() {
            if dir.exists() {
                return Err(format!(
                    "{} exists but is not a git checkout; remove it or pick another --name",
                    dir.display()
                ));
            }
            std::fs::create_dir_all(clones_dir())
                .map_err(|e| format!("{}: {e}", clones_dir().display()))?;
            say(as_json, &format!("cloning {source}"));
            let status = std::process::Command::new("git")
                .args(["clone", "--depth", "1", source])
                .arg(&dir)
                .status()
                .map_err(|e| format!("git clone: {e}"))?;
            if !status.success() {
                return Err(format!("git clone {source} failed ({status})"));
            }
        }
        dir
    } else {
        let given = PathBuf::from(source);
        if !given.is_dir() {
            return Err(format!("{}: not a directory", given.display()));
        }
        std::fs::canonicalize(&given).unwrap_or(given)
    };
    let entries = scan(&name, &path);
    repos.push(Repo {
        name: name.clone(),
        kind: kind.to_string(),
        source: source.to_string(),
        path: path.display().to_string(),
    });
    save_repos(&repos)?;
    say(
        as_json,
        &format!(
            "registered repo '{name}' — {} plugin(s) now load from it",
            entries.len()
        ),
    );
    Ok(())
}

pub fn cmd_remove(name: &str, as_json: bool) -> Result<(), String> {
    let mut repos = load_repos()?;
    let before = repos.len();
    let removed = repos.iter().find(|r| r.name == name).cloned();
    repos.retain(|r| r.name != name);
    if repos.len() == before {
        let known: Vec<&str> = repos.iter().map(|r| r.name.as_str()).collect();
        return Err(format!(
            "no repo named '{name}'{}",
            if known.is_empty() {
                String::new()
            } else {
                format!("; registered: {}", known.join(", "))
            }
        ));
    }
    save_repos(&repos)?;
    say(
        as_json,
        &format!(
            "removed repo '{name}' (its files stay at {})",
            removed.map(|r| r.path).unwrap_or_default()
        ),
    );
    Ok(())
}

pub fn cmd_list(as_json: bool) -> Result<(), String> {
    let repos = load_repos()?;
    if as_json {
        let rows: Vec<Value> = repos
            .iter()
            .map(|repo| {
                let path = PathBuf::from(&repo.path);
                let plugins = if path.exists() { scan(&repo.name, &path).len() } else { 0 };
                serde_json::json!({
                    "name": repo.name,
                    "type": repo.kind,
                    "source": repo.source,
                    "path": repo.path,
                    "plugins": plugins,
                    "present": path.is_dir(),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({ "repos": rows }))
                .map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    if repos.is_empty() {
        println!("no repositories registered; `zos plugin repo add <path|git-url>` adds one");
        return Ok(());
    }
    let width = repos
        .iter()
        .map(|r| r.name.chars().count())
        .max()
        .unwrap_or(0)
        .max(6);
    for repo in &repos {
        let path = PathBuf::from(&repo.path);
        let (count, state) = if path.is_dir() {
            (scan(&repo.name, &path).len(), String::new())
        } else {
            (0, " (missing)".to_string())
        };
        println!(
            "{:<width$} {:<4} {count:>4} plugin(s){state}  {}",
            repo.name, repo.kind, repo.source
        );
    }
    Ok(())
}

pub fn cmd_update(name: Option<&str>, as_json: bool) -> Result<(), String> {
    let repos = load_repos()?;
    let wanted: Vec<&Repo> = repos
        .iter()
        .filter(|repo| name.map(|n| n == repo.name).unwrap_or(true))
        .collect();
    if let Some(name) = name {
        if wanted.is_empty() {
            return Err(format!("no repo named '{name}'"));
        }
    }
    let mut failures = Vec::new();
    let mut updated = 0;
    for repo in wanted {
        if repo.kind != "git" {
            say(as_json, &format!("{}: a directory, nothing to pull", repo.name));
            continue;
        }
        say(as_json, &format!("{}: git pull --ff-only", repo.name));
        let status = std::process::Command::new("git")
            .args(["-C", &repo.path, "pull", "--ff-only"])
            .status()
            .map_err(|e| format!("git pull: {e}"))?;
        if status.success() {
            updated += 1;
        } else {
            failures.push(repo.name.clone());
        }
    }
    if !failures.is_empty() {
        return Err(format!("git pull failed for: {}", failures.join(", ")));
    }
    say(as_json, &format!("updated {updated} repo(s)"));
    Ok(())
}

// ---------------------------------------------------------------------------
// zos plugin discover
// ---------------------------------------------------------------------------

/// Scan every source — the main registry, the `ZOS_PLUGIN_REPOS` extras and
/// the registered repositories — and say what each contributes. With
/// `--write`, bake the merge into the main registry file (after a `.bak`),
/// so tools that read the registry JSON directly see the same set.
pub fn discover(write: bool, as_json: bool) -> Result<(), String> {
    let registry = crate::registry_path();
    let mut rows: Vec<(String, String, Vec<Entry>)> = Vec::new();
    let mut seen: Vec<String> = Vec::new();

    // The main registry first: it wins every name conflict, so its names
    // are the ones that count.
    let main = crate::load_registry_main().unwrap_or_else(|error| {
        eprintln!("zos: {error}");
        Vec::new()
    });
    let main_names: Vec<String> = main.iter().map(|e| e.name.clone()).collect();
    seen.extend(main_names.iter().cloned());
    rows.push((
        "registry".to_string(),
        registry.display().to_string(),
        main.clone(),
    ));

    for extra in crate::extra_registry_paths() {
        let entries = crate::entries_from_extra(&extra).unwrap_or_else(|error| {
            eprintln!("zos: {error}");
            Vec::new()
        });
        let fresh: Vec<Entry> = entries
            .into_iter()
            .filter(|e| !e.name.is_empty() && !seen.contains(&e.name))
            .collect();
        seen.extend(fresh.iter().map(|e| e.name.clone()));
        rows.push((
            "env".to_string(),
            extra.display().to_string(),
            fresh,
        ));
    }

    for (name, path) in registered() {
        let entries = scan(&name, &path);
        let mut fresh = Vec::new();
        for entry in entries {
            if entry.name.is_empty() {
                continue;
            }
            if seen.contains(&entry.name) {
                continue;
            }
            seen.push(entry.name.clone());
            fresh.push(entry);
        }
        rows.push((name, path.display().to_string(), fresh));
    }

    let total = seen.len();
    // What the file should hold: the merge, main registry first (it is
    // the first source), so a reader that knows only this file sees the
    // same set the CLI does.
    let mut merged: Vec<Entry> = Vec::new();
    for (_, _, entries) in &rows {
        merged.extend(entries.iter().cloned());
    }
    if write {
        // Keep the previous registry: a discover that went wrong must be
        // one `mv` away from undone.
        if registry.is_file() {
            let backup = registry.with_extension("json.bak");
            std::fs::copy(&registry, &backup)
                .map_err(|e| format!("backup {}: {e}", backup.display()))?;
        }
        let text = serde_json::to_string_pretty(&merged).map_err(|e| e.to_string())?;
        write_private(&registry, &format!("{text}\n"))?;
        say(
            as_json,
            &format!(
                "wrote {} plugin(s) to {} (previous kept at {})",
                merged.len(),
                registry.display(),
                registry.with_extension("json.bak").display()
            ),
        );
    }

    if as_json {
        let sources: Vec<Value> = rows
            .iter()
            .map(|(name, path, entries)| {
                serde_json::json!({
                    "name": name,
                    "path": path,
                    "plugins": entries.len(),
                    "names": entries.iter().map(|e| e.name.clone()).collect::<Vec<_>>(),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "sources": sources,
                "total": total,
                "written": write,
            }))
            .map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    let width = rows
        .iter()
        .map(|(name, _, _)| name.chars().count())
        .max()
        .unwrap_or(0)
        .max(8);
    for (name, path, entries) in &rows {
        println!("{name:<width$} {count:>4} plugin(s)  {path}", count = entries.len());
    }
    println!("\n{total} plugin(s) across {} source(s)", rows.len());
    Ok(())
}

fn say(as_json: bool, message: &str) {
    if as_json {
        eprintln!("[repo] {message}");
    } else {
        println!("{message}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("zos-repo-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_manifest(dir: &Path, name: &str, extra: Value) {
        let plugin = dir.join(name);
        std::fs::create_dir_all(&plugin).unwrap();
        let mut manifest = json!({
            "name": name,
            "version": "0.1.0",
            "description": format!("{name} plugin"),
            "type": "tool",
        });
        for (key, value) in extra.as_object().unwrap() {
            manifest[key] = value.clone();
        }
        std::fs::write(plugin.join("manifest.json"), manifest.to_string()).unwrap();
    }

    #[test]
    fn scans_a_directory_of_plugin_directories() {
        let root = temp_dir("scan");
        write_manifest(&root, "alpha", json!({"commands": {"alpha": "echo hi"}}));
        write_manifest(&root, "beta", json!({}));
        let entries = scan("test", &root);
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["alpha", "beta"]);
        assert_eq!(entries[0].repo, "test");
        assert_eq!(
            entries[0].declared_commands().get("alpha").map(String::as_str),
            Some("echo hi")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_bad_manifest_is_skipped_not_fatal() {
        let root = temp_dir("bad");
        write_manifest(&root, "good", json!({}));
        std::fs::create_dir_all(root.join("broken")).unwrap();
        std::fs::write(root.join("broken/manifest.json"), "{not json").unwrap();
        let entries = scan("test", &root);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "good");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn names_are_derived_from_the_source() {
        assert_eq!(default_name("https://github.com/x/plugins.git"), "plugins");
        assert_eq!(default_name("/srv/zos/my-plugins"), "my-plugins");
        assert_eq!(default_name("git@host:team/tools.git"), "tools");
    }

    #[test]
    fn git_urls_and_paths_are_told_apart() {
        assert!(is_git_source("https://github.com/x/y"));
        assert!(is_git_source("git@host:x/y.git"));
        assert!(!is_git_source("/srv/plugins"));
        assert!(!is_git_source("./plugins"));
    }
}
