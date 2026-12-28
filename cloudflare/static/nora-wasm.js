// nora-wasm.js — browser driver for nora.wasm.
//
// Loads nora.wasm and exposes pure sections from NORA's hash_pin_store:
//   sha256Hex(data) → hex digest
//   sha256Bytes(data) → 32-byte digest
//   verify(data, expectedHex) → boolean
//   pinParse(text) → [{key, hash}]
//   pinSerialize(pins) → NDJSON text
//
// No network in the wasm: the driver does fetch() and hands bytes in.

let wasm = null;
const ENC = new TextEncoder();
const DEC = new TextDecoder();

export async function loadWasm(path = "nora.wasm") {
    const response = await fetch(path);
    const bytes = await response.arrayBuffer();
    const module = await WebAssembly.instantiate(bytes, { env: {} });
    wasm = module.instance.exports;
    return wasm;
}

function writeBytes(bytes) {
    const ptr = wasm.alloc_bytes(bytes.length);
    new Uint8Array(wasm.memory.buffer, ptr, bytes.length).set(bytes);
    return ptr;
}

function readCString(ptr) {
    const buf = new Uint8Array(wasm.memory.buffer);
    let end = ptr;
    while (buf[end] !== 0) end++;
    return DEC.decode(buf.slice(ptr, end));
}

export async function sha256Hex(data) {
    if (!wasm) await loadWasm();
    const bytes = typeof data === "string" ? ENC.encode(data) : new Uint8Array(data);
    const dataPtr = writeBytes(bytes);
    const outPtr = wasm.alloc_bytes(65);
    wasm.nora_sha256_hex(dataPtr, bytes.length, outPtr);
    const hex = readCString(outPtr);
    wasm.free_bytes(dataPtr, bytes.length);
    wasm.free_bytes(outPtr, 65);
    return hex;
}

export async function sha256Bytes(data) {
    if (!wasm) await loadWasm();
    const bytes = typeof data === "string" ? ENC.encode(data) : new Uint8Array(data);
    const dataPtr = writeBytes(bytes);
    const outPtr = wasm.alloc_bytes(32);
    wasm.nora_sha256(dataPtr, bytes.length, outPtr);
    const digest = new Uint8Array(wasm.memory.buffer, outPtr, 32).slice();
    wasm.free_bytes(dataPtr, bytes.length);
    wasm.free_bytes(outPtr, 32);
    return digest;
}

export async function verify(data, expectedHex) {
    if (!wasm) await loadWasm();
    const bytes = typeof data === "string" ? ENC.encode(data) : new Uint8Array(data);
    const expected = ENC.encode(expectedHex);
    const dataPtr = writeBytes(bytes);
    const expPtr = writeBytes(expected);
    const ok = wasm.nora_verify(dataPtr, bytes.length, expPtr, expected.length) === 1;
    wasm.free_bytes(dataPtr, bytes.length);
    wasm.free_bytes(expPtr, expected.length);
    return ok;
}

export async function pinParse(text) {
    if (!wasm) await loadWasm();
    const bytes = ENC.encode(text);
    const textPtr = writeBytes(bytes);
    const cap = 1 << 20;
    const outPtr = wasm.alloc_bytes(cap);
    const n = wasm.nora_pin_parse(textPtr, bytes.length, outPtr, cap);
    const raw = new Uint8Array(wasm.memory.buffer, outPtr, n);
    const parts = DEC.decode(raw).split("\0").filter(Boolean);
    const pins = [];
    for (let i = 0; i + 1 < parts.length; i += 2) {
        pins.push({ key: parts[i], hash: parts[i + 1] || null });
    }
    wasm.free_bytes(textPtr, bytes.length);
    wasm.free_bytes(outPtr, cap);
    return pins;
}
