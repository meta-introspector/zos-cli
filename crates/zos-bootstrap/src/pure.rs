//! zos-bootstrap — the `zos bootstrap zos` sequence, portable between a
//! machine with a filesystem and curl and a browser with `fetch`.
//!
//! Everything in this module is a pure function: bytes in, answer out. It has
//! no filesystem, no network and no subprocess, which is what lets the same
//! code be linked into the `zos` binary and into a wasm module a static site
//! loads. The three things a browser cannot do — read a file, run `git` and
//! `gzip`, talk HTTP — are behind the `Host` trait in this crate, with one
//! implementation per target.
//!
//! Two builds, one source, the rule `crates/nora-wasm` already follows.

use serde_json::Value;

pub fn sha256_hex(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (bytes.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(bytes.len() + 72);
    msg.extend_from_slice(bytes);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d) = (h[0], h[1], h[2], h[3]);
        let (mut e, mut f, mut g, mut hh) = (h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    h.iter().map(|v| format!("{v:08x}")).collect()
}

pub fn archive_hex32(hex: &str) -> Result<Vec<u8>, String> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(format!("expected 32-byte hex digest, got {} chars", bytes.len()));
    }
    let mut out = Vec::with_capacity(32);
    for pair in bytes.chunks(2) {
        let s = std::str::from_utf8(pair).map_err(|_| "bad hex".to_string())?;
        out.push(u8::from_str_radix(s, 16).map_err(|_| format!("bad hex byte {s}"))?);
    }
    Ok(out)
}

pub fn archive_base32_nopad(data: &[u8]) -> String {
    const A: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for byte in data {
        buffer = (buffer << 8) | *byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(A[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn archive_raw_cid(data: &[u8]) -> Result<String, String> {
    let digest = archive_hex32(&sha256_hex(data))?;
    let mut block = vec![0x01, 0x55, 0x12, 0x20];
    block.extend_from_slice(&digest);
    Ok(format!("b{}", archive_base32_nopad(&block)))
}

pub fn bootstrap_zos_page(artifacts: &Value) -> String {
    let version = artifacts.get("version").and_then(Value::as_str).unwrap_or("");
    let commit = artifacts.get("commit").and_then(Value::as_str).unwrap_or("");
    let published = artifacts.get("published").and_then(Value::as_str).unwrap_or("");
    let repo = artifacts.get("repo").and_then(Value::as_str).unwrap_or("");
    let files = artifacts
        .get("files")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut rows = String::new();
    for f in &files {
        let name = f.get("name").and_then(Value::as_str).unwrap_or("");
        let role = f.get("role").and_then(Value::as_str).unwrap_or("");
        let bytes = f.get("bytes").and_then(Value::as_u64).unwrap_or(0);
        let sha = f.get("sha256").and_then(Value::as_str).unwrap_or("");
        let cid = f.get("cid").and_then(Value::as_str).unwrap_or("");
        let nora = f.get("nora").and_then(Value::as_str).unwrap_or("");
        rows.push_str(&format!(
            "<tr><td><code>{name}</code></td><td>{role}</td><td>{bytes}</td><td><code title=\"{sha}\">{}</code></td><td><a href=\"{nora}\">nora</a> · <a href=\"/ipfs/{cid}\">cloudflare ipfs</a></td></tr>\n",
            &sha[..16.min(sha.len())]
        ));
    }
    let first_bin = files
        .iter()
        .find(|f| f.get("role").and_then(Value::as_str) == Some("binary"))
        .and_then(|f| f.get("cid"))
        .and_then(Value::as_str)
        .unwrap_or("");
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>zos-cli — source and binaries</title></head><body>\n<h1>zos-cli — source and binaries</h1>\n<p>Version {version} · commit <code>{}</code> · published {published}</p>\n<p>Source repository: <a href=\"{repo}\">{repo}</a><br>\nArtifact manifest: <a href=\"/artifacts.json\">/artifacts.json</a> · CID list: <a href=\"/api/list\">/api/list</a></p>\n<p>Browser wasm runtime: <a href=\"/demo.html\">NORA wasm demo</a> · <a href=\"/nora.wasm\">/nora.wasm</a> · <a href=\"/nora-wasm.js\">/nora-wasm.js</a></p>\n<table><thead><tr><th>file</th><th>role</th><th>bytes</th><th>sha256</th><th>mirrors</th></tr></thead><tbody>\n{rows}</tbody></table>\n<h2>Install the binary</h2>\n<pre>curl -fL https://zos-cli.jmikedupont2.workers.dev/ipfs/{first_bin} -o zos\nchmod +x zos\nsha256sum zos</pre>\n</body></html>\n",
        &commit[..12.min(commit.len())]
    )
}


#[cfg(test)]
mod golden {
    use super::*;

    /// FIPS 180-2 vectors — the extraction out of `src/main.rs` is proved
    /// against the standard, not against itself.
    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn cid_of_small_input_is_stable() {
        assert_eq!(
            archive_raw_cid(b"zos").unwrap(),
            "bafkreics2fbowaujwzmd2vh4nvoneasg5lsk3f2d62wta4sey62s7ocftm"
        );
    }

    /// The CID the CLI published to nora for the 0.2.2 source tarball. Built
    /// here from the sha256 nora holds for those bytes using the production
    /// encoder, so the whole path — hex to digest to base32 — is checked
    /// against a live artifact without shipping 317KB of payload in a test.
    #[test]
    fn published_source_cid_round_trips() {
        const SHA: &str = "1971b6891f0bf86d39b0e86f8308eb192ac0e059459cb9af2d88a7a459e6d9d4";
        const CID: &str = "bafkreiazog3ishyl7bwttmhin6bqr2yzflaoawkfts426lmiu6sftzwz2q";
        let digest = archive_hex32(SHA).unwrap();
        let mut block = vec![0x01u8, 0x55, 0x12, 0x20];
        block.extend_from_slice(&digest);
        assert_eq!(format!("b{}", archive_base32_nopad(&block)), CID);
        // and the same shape archive_raw_cid produces for those bytes
        assert_eq!(archive_raw_cid(b"zos").unwrap().len(), 59);
    }

    #[test]
    fn hex_rejects_a_short_digest() {
        assert!(archive_hex32("deadbeef").is_err());
    }

    #[test]
    fn page_renders_the_artifact_it_is_given() {
        let artifacts = serde_json::json!({
            "version": "0.2.2",
            "commit": "eca27c2b59ee7e0c7d34d56410d74274049a09d7",
            "published": "2026-12-31",
            "repo": "https://github.com/meta-introspector/zos-cli",
            "files": [{
                "name": "zos-0.2.2-x86_64-linux",
                "role": "binary",
                "bytes": 4281088,
                "sha256": "46c656e806d0a71c000000000000000000000000000000000000000000000000",
                "cid": "bafkreicgyzloqbwqu4omsuy",
                "nora": "https://example/nora/raw/zos-cli/0.2.2/zos",
            }],
        });
        let page = bootstrap_zos_page(&artifacts);
        assert!(page.contains("zos-0.2.2-x86_64-linux"));
        assert!(page.contains("bafkreicgyzloqbwqu4omsuy"));
        assert!(page.contains("<table>"));
        assert!(!page.contains("{rows}"));
    }
}
