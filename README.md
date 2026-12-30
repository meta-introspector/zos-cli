# zos-cli

`zos` is the command-line driver for the ZOS plugin registry. It loads plugins
by manifest, drives the `ffi`, program, and HTTP plugin shapes, and includes
the `zos ipfs` verbs for the local pastebin and IPFS node:

```text
zos ipfs check [cid...]
zos ipfs recent [--source index|pins] [--limit N]
zos ipfs dl <cid|recent>... [--limit N] [--no-wait] [--interval S] [--timeout S]
zos ipfs jobs [--json]
```

This repository is the standalone home of the `zos-cli` crate. It was split
out from `meta-introspector/zos-server`.

## Smart diskfree: `zos df`

`zos df` combines live filesystem usage with the local DiskGraph index built
from `~/git/diskgraph` and stored in `/mnt/data3/diskgraph-data`:

```text
zos df [PATH...] [--limit N] [--scope ID] [--index] [--json]
```

It prints real filesystems with `ok` / `tight` / `CRITICAL` health, then the
DiskGraph store health, latest snapshot, and biggest directories when a
snapshot is available. If the selected scope has no published snapshot,
`zos df --index` enqueues a walk; `--json` exposes both sections for tools.

Overrides: `ZOS_DISKGRAPH_BIN`, `ZOS_DISKGRAPH_DATA`, `ZOS_DISKGRAPH_SCOPE`,
`ZOS_DISKGRAPH_TILE`. Procedure and current state:
`~/DOCS/2026-12-23-zos-df-smart-diskfree.md`.

## Self-hosting bootstrap phases: `zos bootstrap`

`zos bootstrap` manages the three-phase self-hosting bootstrap of freebuff2
(host Nix build, rebuild inside the ISO chroot, publish to IPFS/Nora and rebuild
from the published source):

```text
zos bootstrap status [--dir DIR] [--json]
zos bootstrap doctor [--dir DIR] [--json]
zos bootstrap phase1 [--dir DIR] [--out-root DIR]
zos bootstrap phase2 [--dir DIR] [--iso ISO] [--out-root DIR]
zos bootstrap phase3 [--dir DIR] [--iso ISO] [--skip-publish] [--out-root DIR]
zos bootstrap all [--dir DIR] [--out-root DIR] [--skip-publish]
```

The repo defaults to `$ZOS_FREEBUFF2_DIR`, else `~/projects/freebuff2`. The
phases run `tools/bootstrap-three-phase.sh` in that repo and read its outputs
under `publish/three-phase/`. See `docs/THREE_PHASE_BOOTSTRAP.md` in freebuff2.

## Build

```bash
nix build .#zos-cli
./result/bin/zos --help
```

The flake builds the `zos` binary with crane from the pinned `Cargo.lock`.

With a local Rust toolchain:

```bash
cargo build --release --bin zos
```

## Publish

The pipelight pipeline builds the flake output, pushes the source tarball and
binary to nora raw, adds the same bytes to IPFS, writes the Worker assets and
page, deploys the Cloudflare Worker, and checks the public URLs:

```bash
cd /home/mdupont/projects/zos-cli
pipelight run publish-zos-cli
```

Or run the script directly with an already built binary:

```bash
python3 scripts/publish.py --binary ./result/bin/zos
```

Each part of the publish pipeline also has a `zos publish` verb:

```text
zos publish build [--dir DIR]      nix build .#zos-cli; prints the store path
zos publish source [--dir DIR] [--version V] [--out FILE]
                                   deterministic source tarball of git HEAD
zos publish nora <file> [--key K] [--url URL] [--version V] [--dir DIR]
                                   PUT one file to nora raw (409-safe)
zos publish ipfs <file> [--url URL]
                                   add one file to IPFS; prints its CID
zos publish worker [--dir DIR]     deploy the Cloudflare Worker from cloudflare/
                                   with the SOPS registry credentials
zos publish verify [--url BASE] [--manifest FILE]
                                   check page, /artifacts.json, /api/list,
                                   /ipfs/<cid> bytes and sha256, nora URLs
zos publish all [--dir DIR] [--binary PATH] [--skip-deploy]
                                   run scripts/publish.py end to end
```

Run these from the repository root (or pass `--dir`). `zos publish all` reuses
the script, so the source tarball, hashes, and CIDs match the script's output.

The Worker also serves `/demo` (from `demo.html`), `/nora.wasm` and
`/nora-wasm.js` (the NORA WAM demo and the wasm built from `crates/nora-wasm`).
Keep those three files in
`cloudflare/static/`; the publish script copies them into the Worker assets.
IPFS adds use `IPFS_URL/api/ipfs/add`; when that API is not running, the script
falls back to raw-block PUT + pin on the pastebin IPFS node
(`PASTEBIN_IPFS_API`, default `http://127.0.0.1:8090`, token
`IPFS_WRITE_TOKEN`).

## Provision GitHub Actions secrets from SOPS

`zos provision github` copies the secrets a GitHub workflow needs from the SOPS
registry into repository Actions secrets with `gh secret set`. Values are never
printed.

```bash
zos provision github --repo meta-introspector/kant-zk-pastebin --dry-run
zos provision github --repo meta-introspector/kant-zk-pastebin
```

It sets:

- `CLOUDFLARE_API_TOKEN` from `cloudflare.api_token`
- `CLOUDFLARE_ACCOUNT_ID` from `cloudflare.account_id`
- `KANT_ROOM_INVITE` from `KANT_ROOM_INVITE`
- `IPFS_WRITE_TOKEN` from `IPFS_WRITE_TOKEN`

The registry defaults to `/mnt/data1/kant/pastebin/.sops/registry.sops.yaml`
(`KANT_SOPS_REGISTRY` overrides it). The age key defaults to
`~/.config/sops/age/keys.txt` (`SOPS_AGE_KEY_FILE` overrides it). The target
repository comes from `--repo` or `GITHUB_REPOSITORY`. `gh` must be logged in.

## Release ISO to archive.org and Cloudflare IPFS

`zos archive publish-iso` mirrors a release ISO to the Internet Archive item and
publishes its IPFS chunk list and chunks to the Cloudflare `ipfs-public` Worker.
The default file is the ZOS packages 2 add-on ISO.

```bash
zos archive publish-iso /mnt/data3/zos-packages2-iso/zos-packages-2.iso --json
```

It verifies the ISO chunk list, copies the chunks and chunk-list JSON into
`/mnt/data3/kant/ipfs-public`, updates the Worker manifest and `public.tsv`,
deploys the Worker once, verifies every `/ipfs/<cid>` with `HEAD`, uploads the
ISO to archive.org when it is absent, waits for it to appear in the item
metadata, and records it in `/mnt/data3/zos-release/archive-org.json`.

Use `zos archive cf-ipfs <file> --json` for the Cloudflare IPFS half only, and
`zos archive upload <file> --json` for the archive.org half only.

Procedure and current URLs:
`~/DOCS/2026-12-26-zos-packages2-archive-cf-ipfs.md`.

Artifacts are published at:

- nora raw: `https://solana.solfunmeme.com/nora/raw/zos-cli/<version>/<file>`
- IPFS via the Cloudflare Worker: `https://zos-cli.jmikedupont2.workers.dev/ipfs/<cid>`
- page: `https://zos-cli.jmikedupont2.workers.dev/`
- artifact manifest: `https://zos-cli.jmikedupont2.workers.dev/artifacts.json`

The `kant-zk-pastebin` workflow `.github/workflows/update-room.yml` uses
`KANT_ROOM_INVITE` to post build check-ins on push and a `message` input on
`workflow_dispatch`. `.github/workflows/archive-results.yml` uses
`IPFS_WRITE_TOKEN` to store perf data and reports on the IPFS node, then
posts the CIDs to the room. The Cloudflare secrets are also used by its
other workflows. File publishing to Cloudflare IPFS runs on the host with
`scripts/publish-cloudflare.py`.

`scripts/publish.py` reads the Cloudflare token from the SOPS registry
(`/mnt/data1/kant/pastebin/.sops/registry.sops.yaml`) with the user's age key.
It never prints credential values.

## Cloudflare Worker

`cloudflare/worker.js` serves the page, `/artifacts.json`, `/api/list`, and
`/ipfs/<cid>` from Worker assets. `cloudflare/assets/` is generated by the
publish script and is not committed. Deploy needs `wrangler` on PATH and the
SOPS age key.

## License

AGPL-3.0. See `Cargo.toml`.
