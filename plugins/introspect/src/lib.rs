//! `zos introspect` — the compiler front end, resolved against the pastebin.
//!
//! This is a plugin, not a built-in: `zos introspect ...` reaches it through
//! the registry (`commands: {"introspect": ...}`), the host dlopens this crate
//! and asks for the `command` operation.

use serde_json::json;
use zos_plugin_sdk::{
    command_input, format_answer, opt, positional_args, public_http, take_output, urlencode,
    zos_out, zos_plugin,
};

const ZOS_PLUGIN_NAME: &str = "introspect";
const ZOS_PLUGIN_VERSION: &str = "0.1.0";
const DESCRIPTION: &str = "the compiler front end, resolved against the pastebin";
const SUBCOMMANDS: &[&str] = &["plugins", "drivers", "probe", "zombie"];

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
                json!({ "stderr": format!("zos introspect: {error}\n"), "code": 1 }).to_string()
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
    let rest = &parsed.args;
    let as_json = parsed.as_json;

    const HELP: &str = "zos introspect <plugins|drivers|probe|zombie> [--arg VALUE] [--json]\n\n  plugins                     the zos plugin manifest resolved against /nix/store\n  drivers [--arg DIR]         rustc drivers, macros, lints and wrappers in a tree\n  probe --arg NAME|FILE       run rustc's front end over a plugin crate\n  zombie                      the zombie rustc driver: hooks, network, stubs";

    let value_flags = ["--arg"];
    let words = positional_args(rest, &value_flags);
    let Some(function) = words.first().map(String::as_str) else {
        return Err(HELP.to_string());
    };
    let arg = opt(rest, "--arg");
    match function {
        "plugins" | "drivers" | "probe" | "zombie" => {
            let mut path = format!("/api/introspect/{function}");
            if let Some(arg) = arg {
                path.push_str(&format!("?arg={}", urlencode(arg)));
            }
            let answer = public_http("GET", &path, None)?;
            zos_out!("{}", format_answer(as_json, &answer));
            Ok(())
        }
        other => Err(format!("unknown 'zos introspect {other}'\n\n{HELP}")),
    }
}

zos_plugin!(Handle, init, invoke);
