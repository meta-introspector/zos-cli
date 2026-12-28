// zos-cli — public IPFS page for the zos-cli source and binaries.
//
// GET /                   HTML page with repo, source, binary, hashes, links
// GET /artifacts.json     artifact metadata (published to nora and IPFS too)
// GET /api/list           list of published CIDs
// GET /ipfs/<cid>         exact bytes of a published file, with hash headers
// GET /demo.html          interactive NORA WAM demo
// GET /nora.wasm          NORA registry pure functions compiled to wasm
// GET /nora-wasm.js       JS driver for nora.wasm
// With ?format=raw or Accept: application/vnd.ipld.raw the response is a
// trustless raw-gateway block: the bytes are the CID block.

const RAW_TYPE = "application/vnd.ipld.raw";

function cors(headers) {
  headers.set("Access-Control-Allow-Origin", "*");
  headers.set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS");
  headers.set("Access-Control-Allow-Headers", "Accept, Range, Content-Type");
  headers.set("Access-Control-Expose-Headers",
    "Content-Length, Content-Range, ETag, X-Ipfs-Roots, X-Ipfs-Sha256, X-Ipfs-Cid");
  return headers;
}

function json(status, obj) {
  return Response.json(obj, {
    status,
    headers: cors(new Headers({ "Cache-Control": "no-store" })),
  });
}

async function asset(env, path, origin) {
  return env.ASSETS.fetch(new Request(new URL(path, origin).toString()));
}

function serveFile(res, reqMethod) {
  const h = cors(new Headers(res.headers));
  const ct = h.get("Content-Type") || "application/octet-stream";
  h.set("Content-Type", ct);
  h.set("Cache-Control", "public, max-age=31536000, immutable");
  return new Response(reqMethod === "HEAD" ? null : res.body, { status: 200, headers: h });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const method = request.method;

    if (method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: cors(new Headers({ "Access-Control-Max-Age": "86400" })),
      });
    }
    if (method !== "GET" && method !== "HEAD") {
      return new Response("method not allowed\n", {
        status: 405,
        headers: cors(new Headers({ "Content-Type": "text/plain" })),
      });
    }

    // Static assets: nora.wasm, nora-wasm.js, demo.html, index.html,
    // artifacts.json, manifest.json, files/<cid>
    const staticPaths = [
      "/", "/index.html", "/demo.html", "/nora.wasm", "/nora-wasm.js",
      "/artifacts.json", "/manifest.json",
    ];
    if (staticPaths.includes(url.pathname)) {
      const res = await asset(env, url.pathname, url.origin);
      if (!res.ok) {
        return json(404, { error: `asset missing: ${url.pathname}` });
      }
      const ct = url.pathname.endsWith(".wasm")
        ? "application/wasm"
        : url.pathname.endsWith(".js")
          ? "application/javascript"
          : url.pathname.endsWith(".html")
            ? "text/html; charset=utf-8"
            : url.pathname.endsWith(".json")
              ? "application/json"
              : "application/octet-stream";
      const h = cors(new Headers(res.headers));
      h.set("Content-Type", ct);
      h.set("Cache-Control", "public, max-age=31536000, immutable");
      return new Response(method === "HEAD" ? null : res.body, { status: 200, headers: h });
    }

    if (url.pathname === "/api/list" || url.pathname === "/manifest.json") {
      const res = await asset(env, "/manifest.json", url.origin);
      if (!res.ok) return json(404, { error: "manifest is not published" });
      const man = await res.json();
      const cids = Object.keys(man);
      const doc = { service: "zos-cli ipfs", count: cids.length, cids, files: man };
      return json(200, doc);
    }

    const m = url.pathname.match(/^\/ipfs\/([A-Za-z0-9]+)\/?$/);
    if (!m) {
      return json(404, { error: "not found: GET /, /demo.html, /nora.wasm, /nora-wasm.js, /artifacts.json, /api/list, /ipfs/<cid>" });
    }
    const cid = m[1];
    const manRes = await asset(env, "/manifest.json", url.origin);
    if (!manRes.ok) return json(500, { error: "manifest is not published" });
    const man = await manRes.json();
    const meta = man[cid];
    if (!meta) {
      return json(404, { error: "cid is not published here", cid });
    }
    const res = await asset(env, `/files/${cid}`, url.origin);
    if (!res.ok) {
      return json(500, { error: "published but file missing in assets", cid });
    }
    const wantsRaw = url.searchParams.get("format") === "raw" ||
      (request.headers.get("Accept") || "").includes(RAW_TYPE);
    const h = cors(new Headers());
    h.set("Content-Type", wantsRaw ? RAW_TYPE : (meta.type || "application/octet-stream"));
    h.set("Content-Length", String(meta.bytes));
    h.set("Cache-Control", "public, max-age=31536000, immutable");
    h.set("ETag", `"${cid}"`);
    h.set("X-Ipfs-Roots", cid);
    h.set("X-Ipfs-Cid", cid);
    h.set("X-Content-Type-Options", "nosniff");
    if (meta.sha256) h.set("X-Ipfs-Sha256", meta.sha256);
    return new Response(method === "HEAD" ? null : res.body, { status: 200, headers: h });
  },
};
