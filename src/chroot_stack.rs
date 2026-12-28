//! The chroot declaration, authored by terrars (the Rust Terraform stack builder).
//!
//! `terrars` (the crate at /mnt/data1/time-2026/02-february/27/terrars) builds a
//! Terraform stack from Rust: `BuildStack` holds resources, and `serialize`
//! writes the `stack.tf.json`. No shell wrapper and no `terraform` are called
//! here — the stack is the declaration; `zos chroot deploy` is the actuator.
//!
//! The chroot itself is declared as a kagenti-native `AgentRuntime`
//! (`kagenti_native_agent.chroot_<name>`): kagenti-native is the control plane
//! that builds the chroot — `zos chroot deploy` POSTs this body to
//! `/apis/kagenti/v1/deploy`, the daemon installs and starts the unit, and the
//! unit runs `zos chroot materialise` to write the system-manager profile into
//! the root. The body is the camelCase wire shape `kagenti-api/src/types.rs`
//! deserializes; snake_case is rejected by the daemon.
//!
//! Each unit the profile declares is still its own `terraform_data.unit_<name>`
//! resource with the store path the profile gives it, so a unit that the chroot
//! must carry is visible in the stack by name.

use serde_json::{json, Value};
use std::path::Path;
use std::rc::Rc;
use terrars::{Referable, Resource, Resource_, Stack};

/// The built-in Terraform resource type `terraform_data` needs no provider
/// download: an offline host can still plan this stack.
const TYPE: &str = "terraform_data";

/// The kagenti-native resource type: one AgentRuntime per chroot.
const KAGENTI_TYPE: &str = "kagenti_native_agent";

/// Default control plane. The system unit `kagenti-daemon.service` binds it.
pub const KAGENTI_DEFAULT_URL: &str = "http://127.0.0.1:8480";

struct TerraformData {
    tf_id: String,
    value: Value,
}

impl TerraformData {
    fn build(stack: &mut Stack, tf_id: String, input: Value) -> Rc<Self> {
        let r = Rc::new(Self {
            tf_id,
            value: input,
        });
        stack.add_resource(r.clone());
        r
    }
}

impl Referable for TerraformData {
    fn extract_ref(&self) -> String {
        format!("{TYPE}.{}", self.tf_id)
    }
}

impl Resource for TerraformData {}

impl Resource_ for TerraformData {
    fn extract_resource_type(&self) -> String {
        TYPE.into()
    }

    fn extract_tf_id(&self) -> String {
        self.tf_id.clone()
    }

    fn extract_value(&self) -> Value {
        json!({ "input": self.value })
    }
}

struct KagentiAgent {
    tf_id: String,
    value: Value,
}

impl KagentiAgent {
    fn build(stack: &mut Stack, tf_id: String, body: Value) -> Rc<Self> {
        let r = Rc::new(Self { tf_id, value: body });
        stack.add_resource(r.clone());
        r
    }
}

impl Referable for KagentiAgent {
    fn extract_ref(&self) -> String {
        format!("{KAGENTI_TYPE}.{}", self.tf_id)
    }
}

impl Resource for KagentiAgent {}

impl Resource_ for KagentiAgent {
    fn extract_resource_type(&self) -> String {
        KAGENTI_TYPE.into()
    }

    fn extract_tf_id(&self) -> String {
        self.tf_id.clone()
    }

    fn extract_value(&self) -> Value {
        self.value.clone()
    }
}

fn ident(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

/// The kagenti-native agent name for one chroot: `chroot-<name>`.
/// kagenti-daemon accepts `[A-Za-z0-9._-]`, max 64, starting alphanumeric.
pub fn agent_name(name: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let clean = clean.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
    let clean: String = if clean.is_empty() {
        "chroot".to_string()
    } else {
        clean.chars().take(57).collect()
    };
    format!("chroot-{clean}")
}

/// The `AgentRuntime` body that builds one chroot through kagenti-native.
///
/// `exe` is the `zos` binary the unit runs (`command[0]`); kagenti-daemon
/// refuses a program inside a home directory, so this must be a store or
/// `/mnt/data3` path. The daemon installs a `systemd --user` unit as the
/// caller's account, and the driver needs root (the profile's `/etc` entries
/// are read-only store links), so the command elevates with `sudo -n`.
/// `restartPolicy: "no"` because the build is a one-shot: a failed build must
/// stay failed, not restart every 5 s.
pub fn agent_body(
    name: &str,
    root: &Path,
    toplevel: Option<&str>,
    exe: &str,
) -> Value {
    let mut command = vec![
        "/usr/bin/sudo".to_string(),
        "-n".to_string(),
        exe.to_string(),
        "chroot".to_string(),
        "materialise".to_string(),
        name.to_string(),
        "--root".to_string(),
        root.display().to_string(),
    ];
    if let Some(tl) = toplevel {
        command.push("--toplevel".to_string());
        command.push(tl.to_string());
    }
    agent_body_command(
        name,
        command,
        vec![
            ("CHROOT_MACHINE".to_string(), name.to_string()),
            ("CHROOT_ROOT".to_string(), root.display().to_string()),
        ],
    )
}

/// Build an `AgentRuntime` body that runs an arbitrary command for one chroot.
pub fn agent_body_command(
    name: &str,
    command: Vec<String>,
    env: Vec<(String, String)>,
) -> Value {
    json!({
        "name": agent_name(name),
        "namespace": "default",
        "nixPackage": "",
        "command": command,
        "env": env.into_iter().map(|(n, v)| json!({ "name": n, "value": v })).collect::<Vec<_>>(),
        "ports": [],
        "systemdOverrides": { "restartPolicy": "no" },
    })
}

/// What `cmd_chroot_create --terrars` knows about the new chroot.
pub struct ChrootDecl<'a> {
    pub name: &'a str,
    pub root: &'a Path,
    pub toplevel: Option<&'a str>,
    pub config: Option<&'a Value>,
    /// The `zos` binary the kagenti-native agent unit runs.
    pub exe: &'a str,
}

/// Build the terrars stack for one chroot.
///
/// Units come from `<toplevel>/services/services.json` (system-manager's own
/// `services.json`: unit name -> {masked, storePath}). A missing toplevel or
/// services file leaves the unit list empty; the kagenti-native chroot agent
/// resource is still declared.
pub fn build_stack(decl: &ChrootDecl) -> terrars::Stack {
    let mut stack = terrars::BuildStack {}.build();

    let services: Vec<(String, Value)> = decl
        .toplevel
        .and_then(|t| std::fs::read_to_string(Path::new(t).join("services/services.json")).ok())
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.as_object().cloned())
        .map(|m| m.into_iter().collect())
        .unwrap_or_default();

    let mut body = agent_body(decl.name, decl.root, decl.toplevel, decl.exe);
    if let Some(Value::Object(extra)) = decl.config {
        if let Some(obj) = body.as_object_mut() {
            for (k, v) in extra {
                obj.insert(k.clone(), v.clone());
            }
        }
    }

    KagentiAgent::build(
        &mut stack,
        format!("chroot_{}", ident(decl.name)),
        body,
    );

    for (unit, spec) in &services {
        TerraformData::build(
            &mut stack,
            format!("unit_{}", ident(unit)),
            json!({
                "kind": "chroot-unit",
                "chroot": decl.name,
                "unit": unit,
                "masked": spec["masked"],
                "storePath": spec["storePath"],
            }),
        );
    }

    stack
}

/// Build the stack and write `<dir>/stack.tf.json` plus the kagenti-native
/// deploy body `<dir>/kagenti-agent.json`. Returns the summary the caller puts
/// in its JSON answer.
pub fn write_stack(decl: &ChrootDecl, dir: &Path) -> Result<Value, String> {
    let stack = build_stack(decl);
    let state = Path::new("state.tfstate");
    let bytes = stack
        .serialize(state)
        .map_err(|e| format!("serializing terrars stack: {e:?}"))?;
    let path = dir.join("stack.tf.json");
    std::fs::write(&path, &bytes).map_err(|e| format!("writing {}: {e}", path.display()))?;

    let body = agent_body(decl.name, decl.root, decl.toplevel, decl.exe);
    let agent_path = dir.join("kagenti-agent.json");
    let body_bytes =
        serde_json::to_vec_pretty(&body).map_err(|e| format!("serializing agent body: {e}"))?;
    std::fs::write(&agent_path, &body_bytes)
        .map_err(|e| format!("writing {}: {e}", agent_path.display()))?;

    let doc: Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("reading back {}: {e}", path.display()))?;
    let units = doc["resource"]["terraform_data"]
        .as_object()
        .map(|m| m.len())
        .unwrap_or(0);
    let agents = doc["resource"][KAGENTI_TYPE]
        .as_object()
        .map(|m| m.len())
        .unwrap_or(0);
    Ok(json!({
        "path": path.display().to_string(),
        "bytes": bytes.len(),
        "resources": units + agents,
        "units": units,
        "agents": agents,
        "agent": agent_name(decl.name),
        "agent_path": agent_path.display().to_string(),
        "toplevel": decl.toplevel,
    }))
}
