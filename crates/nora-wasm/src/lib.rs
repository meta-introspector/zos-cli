//! nora-wasm — pure hash/pin operations from NORA, in a form a browser can hold.
//!
//! NORA is a full artifact registry server (TCP listener, TLS, S3 storage,
//! Tokio async runtime). What runs in a browser is only the part that is a
//! pure function: SHA-256 artifact pinning, verification against a pinned
//! hash, and NDJSON pin-log parsing/serialization. There is no network,
//! no filesystem, no Tokio — the driver in `nora-wasm.js` does `fetch`
//! and hands bytes in; every answer is checked against the hash before use.
//!
//! Two builds, one source:
//!
//!   * `--target wasm32-unknown-unknown --crate-type cdylib` → `nora.wasm`,
//!     the `#[no_mangle] extern "C"` functions at the bottom of this file;
//!   * the host build, which is what `cargo test` runs, so the hash
//!     algorithms are proved against known vectors before the wasm is shipped.
//!
//! Zero dependencies, deliberately: a static site's module should be one small
//! file you can read.

// ── sha256, the same algorithm NORA uses in hash_pin_store ──────────────────
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in msg.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3],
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
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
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
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256(data))
}

fn hex_encode(bytes: &[u8]) -> String {
    const CHARS: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(CHARS[(b >> 4) as usize]);
        out.push(CHARS[(b & 0x0f) as usize]);
    }
    String::from_utf8(out).unwrap()
}

pub fn hex_decode(hex_str: &str) -> Option<Vec<u8>> {
    if hex_str.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(hex_str.len() / 2);
    let bytes = hex_str.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

pub fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ── NDJSON pin log, same format as NORA's hash_pin_store ─────────────────────
// Each line: {"k":"storage/key","h":"sha256hex"}
// An empty `h` marks a deletion (tombstone).

#[derive(Debug)]
pub struct PinEntry {
    pub key: String,
    pub hash: Option<String>,
}

/// Parse one NDJSON pin line into a PinEntry. Returns None on malformed input.
pub fn pin_parse_line(line: &str) -> Option<PinEntry> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Find "k" key: {"k":"value"}
    let k_pos = trimmed.find("\"k\"")?;
    let colon = trimmed[k_pos..].find(':')?;
    let after_colon = &trimmed[k_pos + colon + 1..];
    let quote_start = after_colon.find('"')?;
    let key_end = after_colon[quote_start + 1..].find('"')?;
    let key = &after_colon[quote_start + 1..quote_start + 1 + key_end];

    // From the key closing quote, find "h"
    let after_key = &after_colon[quote_start + 1 + key_end + 1..];
    let h_pos = after_key.find("\"h\"")?;
    let h_colon = after_key[h_pos..].find(':')?;
    let h_after_colon = &after_key[h_pos + h_colon + 1..];
    let h_trim = h_after_colon.trim_start();

    let hash = if let Some(q) = h_trim.strip_prefix('"') {
        let end = q.find('"')?;
        let hex = &q[..end];
        if hex.is_empty() {
            None
        } else {
            Some(hex.to_string())
        }
    } else {
        // "h":null or missing value — tombstone
        None
    };

    Some(PinEntry {
        key: key.to_string(),
        hash,
    })
}

/// Parse all NDJSON pin lines from a string, last entry per key wins.
/// A tombstone (empty h) removes the key, matching NORA's replay logic:
/// `if entry.h.is_empty() { pins.remove(&entry.k); } else { pins.insert(...) }`
pub fn pin_parse_all(text: &str) -> Vec<(String, Option<String>)> {
    let mut pins: Vec<(String, Option<String>)> = Vec::new();
    for line in text.lines() {
        if let Some(entry) = pin_parse_line(line) {
            match pins.iter().position(|(k, _)| k == &entry.key) {
                Some(pos) => {
                    if entry.hash.is_none() {
                        // Tombstone: remove the pin (NORA replay semantics)
                        pins.remove(pos);
                    } else {
                        pins[pos] = (entry.key, entry.hash);
                    }
                }
                None => {
                    if entry.hash.is_some() {
                        pins.push((entry.key, entry.hash));
                    }
                }
            }
        }
    }
    pins
}

/// Serialize pins back to NDJSON format.
pub fn pin_serialize(pins: &[(String, Option<String>)]) -> String {
    let mut out = String::new();
    for (key, hash) in pins {
        match hash {
            Some(h) => out.push_str(&format!("{{\"k\":\"{}\",\"h\":\"{}\"}}\n", key, h)),
            None => out.push_str(&format!("{{\"k\":\"{}\",\"h\":null}}\n", key)),
        }
    }
    out
}

// ── wasm ABI ─────────────────────────────────────────────────────────────────

// ── allocator ──
use std::alloc::{alloc, dealloc, Layout};

#[no_mangle]
pub extern "C" fn alloc_bytes(n: usize) -> *mut u8 {
    unsafe { alloc(Layout::from_size_align(n.max(1), 8).unwrap()) }
}

#[no_mangle]
pub extern "C" fn free_bytes(p: *mut u8, n: usize) {
    unsafe { dealloc(p, Layout::from_size_align(n.max(1), 8).unwrap()) }
}

/// Compute SHA-256 hex digest of data, like NORA's hash_pin_store::sha256_hex.
///
/// Writes the hex string into `out_buf` (must be at least 65 bytes) and
/// returns the number of bytes written (not counting the null terminator).
#[no_mangle]
pub extern "C" fn nora_sha256_hex(data_ptr: *const u8, data_len: usize, out_buf: *mut u8) -> usize {
    if data_ptr.is_null() || out_buf.is_null() {
        return 0;
    }
    let data = unsafe { std::slice::from_raw_parts(data_ptr, data_len) };
    let hex = sha256_hex(data);
    let bytes = hex.as_bytes();
    let n = bytes.len();
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf, n);
        *out_buf.add(n) = 0;
    }
    n
}

/// Compute SHA-256 digest as raw bytes into `out_buf` (must be at least 32 bytes).
/// Returns 32 on success, 0 on null pointer.
#[no_mangle]
pub extern "C" fn nora_sha256(data_ptr: *const u8, data_len: usize, out_buf: *mut u8) -> usize {
    if data_ptr.is_null() || out_buf.is_null() {
        return 0;
    }
    let data = unsafe { std::slice::from_raw_parts(data_ptr, data_len) };
    let digest = sha256(data);
    unsafe {
        std::ptr::copy_nonoverlapping(digest.as_ptr(), out_buf, 32);
    }
    32
}

/// Verify data integrity against a pinned hash (hex string).
///
/// Returns 1 if the hash matches or no pin exists; 0 on mismatch or error.
/// `expected_hex_ptr` points to a null-terminated hex string (64 chars).
#[no_mangle]
pub extern "C" fn nora_verify(
    data_ptr: *const u8,
    data_len: usize,
    expected_hex_ptr: *const u8,
    expected_len: usize,
) -> i32 {
    if data_ptr.is_null() || expected_hex_ptr.is_null() {
        return 0;
    }
    let data = unsafe { std::slice::from_raw_parts(data_ptr, data_len) };
    let expected = unsafe { std::slice::from_raw_parts(expected_hex_ptr, expected_len) };
    let expected_str = match std::str::from_utf8(expected) {
        Ok(s) => s,
        Err(_) => return 0,
    };
    let actual = sha256_hex(data);
    if expected_str == actual {
        1
    } else {
        0
    }
}

/// Parse NDJSON pin-log text. Results are written as alternating
/// key/hash pairs into `out_buf` as null-terminated strings:
///   key1\0hash1_or_empty\0key2\0hash2_or_empty\0...
/// Returns the total bytes written (not counting the final double null).
#[no_mangle]
pub extern "C" fn nora_pin_parse(
    text_ptr: *const u8,
    text_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> usize {
    if text_ptr.is_null() || out_buf.is_null() || out_cap == 0 {
        return 0;
    }
    let text = unsafe { std::slice::from_raw_parts(text_ptr, text_len) };
    let text_str = match std::str::from_utf8(text) {
        Ok(s) => s,
        Err(_) => return 0,
    };
    let pins = pin_parse_all(text_str);
    let mut written = 0;
    for (key, hash) in &pins {
        let key_bytes = key.as_bytes();
        if written + key_bytes.len() + 1 > out_cap {
            break;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(key_bytes.as_ptr(), out_buf.add(written), key_bytes.len());
            written += key_bytes.len();
            *out_buf.add(written) = 0;
            written += 1;
        }
        let hash_bytes = match hash {
            Some(h) => h.as_bytes(),
            None => b"",
        };
        if written + hash_bytes.len() + 1 > out_cap {
            break;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(
                hash_bytes.as_ptr(),
                out_buf.add(written),
                hash_bytes.len(),
            );
            written += hash_bytes.len();
            *out_buf.add(written) = 0;
            written += 1;
        }
    }
    // Final double null to mark end
    if written + 1 > out_cap {
        written
    } else {
        unsafe {
            *out_buf.add(written) = 0;
        }
        written + 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vector() {
        // "abc" → ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
        let digest = sha256(b"abc");
        let expected = hex_decode("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            .unwrap();
        assert_eq!(digest.as_slice(), expected.as_slice());
    }

    #[test]
    fn sha256_empty() {
        // "" → e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        let digest = sha256(b"");
        let expected = hex_decode("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
            .unwrap();
        assert_eq!(digest.as_slice(), expected.as_slice());
    }

    #[test]
    fn pin_parse_roundtrip() {
        let input = r#"{"k":"storage/pkg-a@1.0","h":"abc123"}
{"k":"storage/pkg-b@2.0","h":""}
{"k":"storage/pkg-a@1.0","h":"def456"}"#;
        let pins = pin_parse_all(input);
        // pkg-b tombstone removed it; pkg-a last-write-wins with "def456"
        assert_eq!(pins.len(), 1);
        assert_eq!(pins[0].0, "storage/pkg-a@1.0");
        assert_eq!(pins[0].1, Some("def456".to_string()));
    }

    #[test]
    fn pin_tombstone_removes() {
        let input = r#"{"k":"storage/x@1","h":"aa"}
{"k":"storage/x@1","h":""}"#;
        let pins = pin_parse_all(input);
        assert!(pins.is_empty(), "tombstone must remove the pin");
    }

    #[test]
    fn pin_serialize_roundtrip() {
        let pins = vec![
            ("storage/a@1.0".to_string(), Some("abc".to_string())),
            ("storage/b@2.0".to_string(), Some("def456".to_string())),
        ];
        let out = pin_serialize(&pins);
        let reparsed = pin_parse_all(&out);
        assert_eq!(reparsed.len(), 2);
        assert_eq!(reparsed[0].0, "storage/a@1.0");
        assert_eq!(reparsed[0].1, Some("abc".to_string()));
        assert_eq!(reparsed[1].0, "storage/b@2.0");
        assert_eq!(reparsed[1].1, Some("def456".to_string()));
    }

    #[test]
    fn pin_serialize_empty_h_is_tombstone() {
        // A pin record with empty h is a tombstone in the store
        let out = pin_serialize(&[("storage/x@1".to_string(), None)]);
        assert!(out.contains("storage/x@1"));
        let reparsed = pin_parse_all(&out);
        assert!(reparsed.is_empty(), "tombstone must not produce a pin");
    }
}
