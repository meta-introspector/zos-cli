//! zos-bootstrap — the `zos bootstrap zos` sequence, portable between a
//! machine with a filesystem, `git`, `gzip` and `curl`, and a browser with
//! `fetch`.
//!
//! The split is deliberate: [pure] holds what is a pure function (hashing,
//! CIDs, the status page), [host] holds the four things only a platform can
//! do, [run] holds the sequence on top of them, and [native] is the machine
//! implementation the CLI has always had. A wasm build links [pure], [host]
//! and [run] with a JavaScript-driven host instead of [native].

pub mod host;
pub mod pure;
pub mod run;

#[cfg(not(target_arch = "wasm32"))]
pub mod native;

pub use host::{Host, Opts, Report};
#[cfg(not(target_arch = "wasm32"))]
pub use native::NativeHost;
pub use pure::{archive_raw_cid, bootstrap_zos_page, sha256_hex};
pub use run::{nora_index_path, publish_version, run};
