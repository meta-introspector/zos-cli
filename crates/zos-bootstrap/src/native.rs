//! The host the CLI has always had: a real filesystem, `curl`, `git`, `gzip`
//! and `cargo`, all reached by spawning them exactly as this binary did
//! before the sequence moved out.
//!
//! Nothing here is clever. The point of the file is that these are the *only*
//! places the portable code touches the machine, so what a browser has to
//! implement is a short, closed list.

use crate::host::Host;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Default)]
pub struct NativeHost {
    /// Resolves a secret that may live behind `sops` rather than in the
    /// environment. It stays a hook because `sops`, the registry path and the
    /// age key file are the CLI's business, not the portable core's.
    pub secret_hook: Option<Box<dyn FnMut(&str) -> Result<String, String>>>,
}

impl NativeHost {
    pub fn new() -> Self {
        Self::default()
    }
}

fn curl_status(body: &mut Vec<u8>, method: &str, url: &str) -> Result<u16, String> {
    let pos = body
        .iter()
        .rposition(|b| *b == b'\n')
        .ok_or_else(|| format!("{method} {url}: no HTTP status"))?;
    let status: u16 = String::from_utf8_lossy(&body[pos + 1..])
        .trim()
        .parse()
        .unwrap_or(0);
    body.truncate(pos);
    Ok(status)
}

impl Host for NativeHost {
    // ── environment ─────────────────────────────────────────────────────
    fn env(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }

    fn cwd(&self) -> Result<PathBuf, String> {
        std::env::current_dir().map_err(|e| e.to_string())
    }

    fn current_exe(&self) -> Result<PathBuf, String> {
        std::env::current_exe().map_err(|e| e.to_string())
    }

    fn secret(&mut self, key: &str) -> Result<String, String> {
        if let Some(value) = self.env(key) {
            if !value.trim().is_empty() {
                return Ok(value.trim().to_string());
            }
        }
        match &mut self.secret_hook {
            Some(hook) => hook(key),
            None => Err(format!("{key} is not set")),
        }
    }

    // ── filesystem ──────────────────────────────────────────────────────
    fn read(&mut self, path: &Path) -> Result<Vec<u8>, String> {
        std::fs::read(path).map_err(|e| e.to_string())
    }

    fn write(&mut self, path: &Path, data: &[u8]) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        std::fs::write(path, data).map_err(|e| e.to_string())
    }

    fn copy(&mut self, from: &Path, to: &Path) -> Result<(), String> {
        // A leftover artifact can be read-only, and copy has to truncate it.
        // Unlinking needs write on the *directory*, which is always there.
        if to.exists() {
            let _ = std::fs::remove_file(to);
        }
        std::fs::copy(from, to).map(|_| ()).map_err(|e| e.to_string())
    }

    fn mkdirs(&mut self, path: &Path) -> Result<(), String> {
        std::fs::create_dir_all(path).map_err(|e| e.to_string())
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn is_file(&self, path: &Path) -> bool {
        path.is_file()
    }

    fn is_dir(&self, path: &Path) -> bool {
        path.is_dir()
    }

    fn list_files(&mut self, dir: &Path) -> Result<Vec<PathBuf>, String> {
        let rd = std::fs::read_dir(dir).map_err(|e| e.to_string())?;
        Ok(rd.flatten().map(|entry| entry.path()).collect())
    }

    fn remove_file(&mut self, path: &Path) -> Result<(), String> {
        std::fs::remove_file(path).map_err(|e| e.to_string())
    }

    fn remove_dir_all(&mut self, path: &Path) -> Result<(), String> {
        std::fs::remove_dir_all(path).map_err(|e| e.to_string())
    }

    // ── HTTP ────────────────────────────────────────────────────────────
    fn request(
        &mut self,
        method: &str,
        url: &str,
        body: Option<&[u8]>,
        header: Option<&str>,
    ) -> Result<(u16, Vec<u8>), String> {
        use std::io::Write;

        // A bodyless request is the GET shape: it follows redirects and gives
        // up after two minutes. With a body it is the PUT/POST shape, which
        // streams on stdin and allows five.
        let mut command = if body.is_none() {
            let mut c = Command::new("curl");
            c.args(["-sS", "-L", "--max-time", "120", "-w", "\n%{http_code}"]);
            c
        } else {
            let mut c = Command::new("curl");
            c.args([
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
            ]);
            if let Some(header) = header {
                c.args(["-H", header]);
            }
            c
        };
        let mut child = command
            .arg(url)
            .stdin(if body.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("curl: {e}"))?;
        if let (Some(data), Some(mut stdin)) = (body, child.stdin.take()) {
            let _ = stdin.write_all(data);
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("curl: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "{method} {url}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let mut body = out.stdout;
        let status = curl_status(&mut body, method, url)?;
        Ok((status, body))
    }

    // ── git ─────────────────────────────────────────────────────────────
    fn git(&mut self, root: &Path, args: &[&str]) -> Result<String, String> {
        let out = Command::new("git")
            .args(["-c", "safe.directory=*", "-C"])
            .arg(root)
            .args(args)
            .output()
            .map_err(|e| format!("git: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }

    fn source_tarball(&mut self, root: &Path) -> Result<Vec<u8>, String> {
        use std::io::Write;

        let archive = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["archive", "--format=tar", "--prefix=zos-cli/", "HEAD"])
            .output()
            .map_err(|e| format!("git: {e}"))?;
        if !archive.status.success() {
            return Err(format!(
                "git archive failed: {}",
                String::from_utf8_lossy(&archive.stderr).trim()
            ));
        }
        let mut child = Command::new("gzip")
            .args(["-n", "-9", "-c"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("gzip: {e}"))?;
        // gzip has to be read from and written to at the same time: feeding it
        // the whole archive before collecting any output deadlocks once the
        // compressed stream passes the 64KB pipe buffer, because gzip then stops
        // reading its stdin, this write blocks, and `wait_with_output` — which
        // is what would drain the output — never runs. The source tarball is
        // ~300KB compressed, so that is not a corner case: it hangs every run.
        // The write goes to its own thread while this one collects the output.
        let mut stdin = child.stdin.take().ok_or("gzip: no stdin")?;
        let payload = archive.stdout;
        let writer = std::thread::spawn(move || {
            let result = stdin.write_all(&payload);
            // Closing is what tells gzip the input is finished; leaving the
            // handle alive in the thread would have it wait for more forever.
            drop(stdin);
            result.map_err(|e| format!("gzip: {e}"))
        });
        let gz = child.wait_with_output().map_err(|e| format!("gzip: {e}"))?;
        // gzip's own failure first: a broken pipe shows up here as EPIPE, and
        // reporting that instead of gzip's status would hide the real reason.
        let wrote = writer
            .join()
            .map_err(|e| format!("gzip: writer: {e:?}"))?;
        if !gz.status.success() {
            return Err(format!(
                "gzip failed: {}",
                String::from_utf8_lossy(&gz.stderr).trim()
            ));
        }
        wrote?;
        Ok(gz.stdout)
    }

    // ── cargo ───────────────────────────────────────────────────────────
    fn can_publish_crate(&self) -> bool {
        true
    }

    fn publish_crate(&mut self, dir: &Path, base: &str) -> Result<(), String> {
        let out = Command::new("cargo")
            .args(["publish", "--registry", "nora", "--no-verify", "--allow-dirty"])
            .current_dir(dir)
            .env(
                "CARGO_REGISTRIES_NORA_INDEX",
                format!("sparse+{base}/cargo/index/"),
            )
            .env("CARGO_REGISTRIES_NORA_TOKEN", "anonymous")
            .output()
            .map_err(|e| format!("cargo publish zos-cli: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "cargo publish zos-cli: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
    }
}
