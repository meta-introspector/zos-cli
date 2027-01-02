//! What a zos plugin and the zos binary share.
//!
//! Two crates need `opt`, `home_dir` and `print_answer`: the binary that
//! dispatches, and every plugin it dispatches to. They live here so a
//! helper is written once — a plugin that parses flags differently from
//! the host is a plugin whose flags surprise people.
//!
//! The crate also carries the C ABI the host dlopens (`zos_plugin!`) and
//! the output buffer a plugin answers with: a plugin returns its answer
//! as a string instead of writing to the terminal, so the host can print
//! it, shape it, or fail on it.

use std::cell::RefCell;
use std::path::PathBuf;

// ---------------------------------------------------------------------------
// arguments
// ---------------------------------------------------------------------------

/// Arguments that are not flags and not the value of a flag.
pub fn positional_args(args: &[String], with_value: &[&str]) -> Vec<String> {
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

pub fn opt<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

pub fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

pub fn use_stdin_if_dash(value: &str) -> Result<String, String> {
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

/// `--limit N` as a number, with the flag named in the error.
pub fn number<T: std::str::FromStr>(args: &[String], name: &str) -> Result<Option<T>, String> {
    match opt(args, name) {
        None => Ok(None),
        Some(value) => value
            .parse::<T>()
            .map(Some)
            .map_err(|_| format!("{name} {value}: not a number")),
    }
}

// ---------------------------------------------------------------------------
// walking a source tree
// ---------------------------------------------------------------------------

/// Directories that hold build output, dependency copies or VCS metadata —
/// none of them is the code, and all of them are large.
pub const SKIP_DIRS: [&str; 9] = [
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

// ---------------------------------------------------------------------------
// paths, dates, answers
// ---------------------------------------------------------------------------

pub fn home_dir() -> PathBuf {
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
pub fn passwd_home() -> Result<PathBuf, String> {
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

/// `date +%F`. A date is the one thing this code needs from the system that
/// `std` does not expose without a dependency.
pub fn today() -> Result<String, String> {
    let output = std::process::Command::new("date")
        .arg("+%F")
        .output()
        .map_err(|e| format!("date: {e}"))?;
    if !output.status.success() {
        return Err("date failed".to_string());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

pub fn unix_stamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The answer, shaped for the terminal: JSON is pretty-printed when it is
/// JSON, and verbatim when it is not. Returned as text so a plugin can put
/// it into its own answer instead of writing to stdout.
pub fn format_answer(as_json: bool, answer: &str) -> String {
    if as_json {
        return format!("{answer}\n");
    }
    match serde_json::from_str::<serde_json::Value>(answer) {
        Ok(value) => match serde_json::to_string_pretty(&value) {
            Ok(pretty) => format!("{pretty}\n"),
            Err(_) => format!("{answer}\n"),
        },
        Err(_) => answer.to_string(),
    }
}

/// The answer, as the host prints it: JSON is pretty-printed when it is
/// JSON, and verbatim when it is not.
pub fn print_answer(as_json: bool, answer: &str) -> Result<(), String> {
    print!("{}", format_answer(as_json, answer));
    Ok(())
}

// ---------------------------------------------------------------------------
// HTTP — one implementation for the host and every plugin it dispatches to
// ---------------------------------------------------------------------------

const PASTEBIN_URL_ENV: &str = "ZOS_PASTEBIN_URL";
const PASTEBIN_TOKEN_ENV: &str = "ZOS_PASTEBIN_TOKEN";
const PASTEBIN_TOKEN_FILE_ENV: &str = "ZOS_PASTEBIN_TOKEN_FILE";
const DEFAULT_PASTEBIN: &str = "http://127.0.0.1:8090";

pub fn urlencode(value: &str) -> String {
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

pub fn pastebin_base() -> String {
    std::env::var(PASTEBIN_URL_ENV)
        .unwrap_or_else(|_| DEFAULT_PASTEBIN.to_string())
        .trim_end_matches('/')
        .to_string()
}

/// The pastebin token, looked for where this machine keeps it. Never printed.
pub fn pastebin_token() -> Result<String, String> {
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

pub fn http_text(url: &str) -> Result<String, String> {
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

pub fn http_post_json(url: &str, body: &str) -> Result<String, String> {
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

/// One HTTP call through curl, configured from a file so the token does not
/// appear in the process list.
pub fn http_via_curl(
    method: &str,
    url: &str,
    body: Option<&str>,
    token: Option<&str>,
) -> Result<String, String> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("zos-http-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let escape = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let mut config = format!("url = \"{}\"\n", escape(url));
    if let Some(token) = token {
        config.push_str(&format!(
            "header = \"Authorization: Bearer {}\"\n",
            escape(token)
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
    }
    let output = std::process::Command::new("curl")
        .arg("--config")
        .arg(&config_path)
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    let _ = std::fs::remove_dir_all(&dir);
    if !output.status.success() {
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

/// The pastebin, with its token when this machine has one.
pub fn public_http(method: &str, path: &str, body: Option<&str>) -> Result<String, String> {
    let url = format!("{}{}", pastebin_base(), path);
    let token = pastebin_token().ok();
    http_via_curl(method, &url, body, token.as_deref())
}

// ---------------------------------------------------------------------------
// the answer a plugin builds
// ---------------------------------------------------------------------------

thread_local! {
    static OUT: RefCell<String> = const { RefCell::new(String::new()) };
}

/// Append to this call's answer. A plugin's `println!` becomes `zos_out!`,
/// so the text travels back to the host instead of racing the host's own
/// stdout from inside its process.
pub fn push_output(text: &str) {
    OUT.with(|out| out.borrow_mut().push_str(text));
}

/// The answer so far, and the buffer reset for the next call.
pub fn take_output() -> String {
    OUT.with(|out| out.borrow_mut().split_off(0))
}

#[macro_export]
macro_rules! zos_out {
    ($($arg:tt)*) => {
        $crate::push_output(&format!($($arg)*))
    };
}

/// `zos_out!` with the line break `println!` would have added.
#[macro_export]
macro_rules! zos_outln {
    ($($arg:tt)*) => {
        $crate::push_output(&format!($($arg)*));
        $crate::push_output("\n");
    };
}

/// The `command` operation's input: which command, with what arguments.
pub struct CommandInput {
    pub command: String,
    pub args: Vec<String>,
    pub as_json: bool,
}

/// Parse `{"command","args","as_json"}` — what the host sends when a
/// plugin owns a command name.
pub fn command_input(input: &str) -> Result<CommandInput, String> {
    let value: serde_json::Value =
        serde_json::from_str(input).map_err(|e| format!("input: {e}"))?;
    let command = value
        .get("command")
        .and_then(serde_json::Value::as_str)
        .ok_or("input: no command")?
        .to_string();
    let args = value
        .get("args")
        .and_then(serde_json::Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let as_json = value
        .get("as_json")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    Ok(CommandInput {
        command,
        args,
        as_json,
    })
}

// ---------------------------------------------------------------------------
// the C ABI the host dlopens
// ---------------------------------------------------------------------------

/// The exports `invoke_binary` looks for, generated from the plugin's own
/// two functions and the two constants every plugin names itself with:
///
/// ```ignore
/// const ZOS_PLUGIN_NAME: &str = "docs";
/// const ZOS_PLUGIN_VERSION: &str = "0.1.0";
///
/// struct Handle { /* the plugin's state */ }
/// fn init(config: String) -> Handle { … }
/// fn invoke(handle: &mut Handle, op: &str, input: &str) -> String { … }
/// zos_plugin!(Handle, init, invoke);
/// ```
///
/// `invoke` answers the `command` operation by returning its text; the
/// host prints it. Anything it printed with `zos_out!` is appended, so a
/// command that writes as it goes still answers in one piece. Everything
/// else (`about`, `state`, a tile's actions) is the plugin's to define.
#[macro_export]
macro_rules! zos_plugin {
    ($handle:ty, $init:path, $invoke:path) => {
        #[no_mangle]
        pub extern "C" fn zos_plugin_init(
            config_json: *const ::std::os::raw::c_char,
        ) -> *mut ::std::os::raw::c_void {
            let config = unsafe { $crate::read_cstr(config_json) };
            let handle = $init(config);
            ::std::boxed::Box::into_raw(::std::boxed::Box::new(handle))
                as *mut ::std::os::raw::c_void
        }

        #[no_mangle]
        pub extern "C" fn zos_plugin_destroy(handle: *mut ::std::os::raw::c_void) {
            if !handle.is_null() {
                unsafe {
                    ::std::mem::drop(::std::boxed::Box::from_raw(handle as *mut $handle));
                }
            }
        }

        #[no_mangle]
        pub extern "C" fn zos_plugin_invoke(
            handle: *mut ::std::os::raw::c_void,
            operation: *const ::std::os::raw::c_char,
            json_input: *const ::std::os::raw::c_char,
        ) -> *mut ::std::os::raw::c_char {
            let operation = unsafe { $crate::read_cstr(operation) };
            let input = unsafe { $crate::read_cstr(json_input) };
            let answer = if handle.is_null() {
                "{\"ok\":false,\"error\":\"no handle\"}".to_string()
            } else {
                let handle = unsafe { &mut *(handle as *mut $handle) };
                let _ = $crate::take_output();
                let returned = $invoke(handle, &operation, &input);
                let printed = $crate::take_output();
                if returned.is_empty() {
                    printed
                } else if printed.is_empty() {
                    returned
                } else {
                    format!("{returned}{printed}")
                }
            };
            match ::std::ffi::CString::new(answer.replace('\0', "")) {
                Ok(text) => text.into_raw(),
                Err(_) => ::std::ptr::null_mut(),
            }
        }

        #[no_mangle]
        pub extern "C" fn zos_plugin_free_string(pointer: *mut ::std::os::raw::c_char) {
            if !pointer.is_null() {
                unsafe {
                    ::std::mem::drop(::std::ffi::CString::from_raw(pointer));
                }
            }
        }

        #[no_mangle]
        pub extern "C" fn zos_plugin_name() -> *const ::std::os::raw::c_char {
            $crate::leak_cstr(ZOS_PLUGIN_NAME)
        }

        #[no_mangle]
        pub extern "C" fn zos_plugin_version() -> *const ::std::os::raw::c_char {
            $crate::leak_cstr(ZOS_PLUGIN_VERSION)
        }

        #[no_mangle]
        pub extern "C" fn zos_plugin_description() -> *const ::std::os::raw::c_char {
            $crate::leak_cstr(DESCRIPTION)
        }
    };
}

/// A C string the host may read for as long as it likes: leaked once at
/// load, never freed, because the host has no way to say when it is done.
pub fn leak_cstr(value: &'static str) -> *const std::os::raw::c_char {
    match std::ffi::CString::new(value) {
        Ok(text) => text.into_raw(),
        Err(_) => std::ptr::null(),
    }
}

/// Read a C string the host passed in. Null reads as empty: a host that
/// omits the config is not a host that must be worked around.
///
/// # Safety
/// `pointer` must be null or a C string the caller owns for this call.
pub unsafe fn read_cstr(pointer: *const std::os::raw::c_char) -> String {
    if pointer.is_null() {
        return String::new();
    }
    std::ffi::CStr::from_ptr(pointer)
        .to_string_lossy()
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_are_not_positional() {
        let args: Vec<String> = ["scan", "--wave", "3", "--json", "src"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(opt(&args, "--wave"), Some("3"));
        assert!(flag(&args, "--json"));
        assert_eq!(positional_args(&args, &["--wave"]), vec!["scan", "src"]);
        assert_eq!(number::<usize>(&args, "--wave").unwrap(), Some(3));
        assert_eq!(number::<usize>(&args, "--limit").unwrap(), None);
    }

    #[test]
    fn stdin_is_read_only_when_it_is_dash() {
        assert_eq!(use_stdin_if_dash("body").unwrap(), "body");
    }

    #[test]
    fn the_command_input_carries_the_arguments() {
        let input = command_input(r#"{"command":"list","args":["a","b"],"as_json":true}"#).unwrap();
        assert_eq!(input.command, "list");
        assert_eq!(input.args, vec!["a", "b"]);
        assert!(input.as_json);
        assert!(command_input("{}").is_err());
    }

    #[test]
    fn output_is_taken_once() {
        push_output("one");
        push_output(" two");
        assert_eq!(take_output(), "one two");
        assert_eq!(take_output(), "");
    }
}
