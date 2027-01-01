//! What the machine running the bootstrap has to provide.
//!
//! `zos bootstrap zos` needs four things a browser does not have: a
//! filesystem, `git`, `gzip`, and HTTP. Each one is a method here, and each
//! target implements them differently — `native.rs` shells out exactly as the
//! CLI always has, and the wasm side is driven by JavaScript, which does the
//! fetching and hands the bytes back.
//!
//! Everything *between* those calls is shared, which is the point: the
//! sequence, the hashing, the manifest and the report are one implementation,
//! not two that have to be kept in step.
//!
//! Paths stay `Path`/`PathBuf` on purpose. They are string wrappers with no
//! syscalls behind them, so they compile for `wasm32-unknown-unknown` unchanged
//! and the ported code reads like the code it came from.

use serde::Serialize;
use serde_json::Value;
use std::path::{Path, PathBuf};

/// The answer `zos bootstrap zos --json` prints, in the order it prints it.
/// CI parses this shape, so the field order and names are part of the contract.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub version: String,
    pub commit: String,
    pub dirty: bool,
    pub binary: String,
    pub manifest: String,
    pub assets: String,
    pub deployed: bool,
    pub published: bool,
    pub cargo: Value,
    pub files: Vec<Value>,
    pub checked: usize,
    pub errors: Vec<String>,
    pub ok: bool,
    /// Where the run happened, so the caller can do the CLI-only tail (the
    /// `wrangler` deploy) against the same tree without re-deriving it.
    /// Skipped on the wire: this is not part of the report CI parses.
    #[serde(skip)]
    pub dir: PathBuf,
}

/// Everything the run is told rather than discovers.
#[derive(Debug, Clone)]
pub struct Opts {
    pub dir: Option<PathBuf>,
    pub binary: Option<PathBuf>,
    pub version: Option<String>,
    pub skip_publish: bool,
    pub nora_base: String,
    pub nora_public: String,
    pub ipfs_url: String,
    pub pastebin_api: String,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            dir: None,
            binary: None,
            version: None,
            skip_publish: false,
            nora_base: "http://127.0.0.1:4000".to_string(),
            nora_public: "https://solana.solfunmeme.com/nora".to_string(),
            ipfs_url: "http://127.0.0.1:8094".to_string(),
            pastebin_api: "http://127.0.0.1:8090".to_string(),
        }
    }
}

/// The four platform operations, plus the two only a machine can supply.
///
/// Error strings are part of the contract too: they end up in `report.errors`
/// and in the `FAIL` lines CI greps for, so each method formats them the way
/// the shell-out it replaced did.
pub trait Host {
    // ── environment ─────────────────────────────────────────────────────
    fn env(&self, key: &str) -> Option<String>;
    fn cwd(&self) -> Result<PathBuf, String>;
    fn current_exe(&self) -> Result<PathBuf, String>;

    /// A token that may live behind `sops` rather than in the environment.
    /// A browser has no `sops`, so it only ever sees `env`.
    fn secret(&mut self, key: &str) -> Result<String, String>;

    // ── filesystem ──────────────────────────────────────────────────────
    fn read(&mut self, path: &Path) -> Result<Vec<u8>, String>;
    fn write(&mut self, path: &Path, data: &[u8]) -> Result<(), String>;
    fn copy(&mut self, from: &Path, to: &Path) -> Result<(), String>;
    fn mkdirs(&mut self, path: &Path) -> Result<(), String>;
    fn exists(&self, path: &Path) -> bool;
    fn is_file(&self, path: &Path) -> bool;
    fn is_dir(&self, path: &Path) -> bool;
    fn list_files(&mut self, dir: &Path) -> Result<Vec<PathBuf>, String>;
    fn remove_file(&mut self, path: &Path) -> Result<(), String>;
    fn remove_dir_all(&mut self, path: &Path) -> Result<(), String>;

    fn read_to_string(&mut self, path: &Path) -> Result<String, String> {
        Ok(String::from_utf8_lossy(&self.read(path)?).into_owned())
    }

    // ── HTTP ────────────────────────────────────────────────────────────
    /// `header` is the one extra request header the pastebin block API needs
    /// (`x-ipfs-token`); every other call sends none.
    fn request(
        &mut self,
        method: &str,
        url: &str,
        body: Option<&[u8]>,
        header: Option<&str>,
    ) -> Result<(u16, Vec<u8>), String>;

    // ── git ─────────────────────────────────────────────────────────────
    fn git(&mut self, root: &Path, args: &[&str]) -> Result<String, String>;

    /// The deterministic source tarball of HEAD — `git archive --format=tar
    /// --prefix=zos-cli/ HEAD` piped through `gzip -9`, mtime 0. A browser
    /// cannot run either, so its implementation fetches those bytes instead.
    fn source_tarball(&mut self, root: &Path) -> Result<Vec<u8>, String>;

    // ── only on a machine ───────────────────────────────────────────────
    /// `cargo publish` — a browser can PUT bytes to nora but cannot run the
    /// cargo that builds, signs and uploads a crate. A run on a host where
    /// this is false reports the index state instead of publishing.
    fn can_publish_crate(&self) -> bool {
        false
    }
    fn publish_crate(&mut self, _dir: &Path, _base: &str) -> Result<(), String> {
        Err("cargo publish is not available here".to_string())
    }
}

/// `--deploy` is deliberately not on the trait. It shells out to `wrangler`,
/// which has no browser form at all, so the deploy tail stays in the CLI: the
/// caller runs it after [`crate::run`] and folds what it finds into the report.
pub const DEPLOY_IS_CLI_ONLY: &str =
    "--deploy runs wrangler and has no browser form; it stays in the CLI";
