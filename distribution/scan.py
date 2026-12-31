#!/usr/bin/env python3
"""Inventory the zos self-hosting distribution from the running host.

    python3 distribution/scan.py [--out distribution/inventory.json]
                                 [--manifest distribution/distribution.toml]

It writes two things: the full evidence as JSON, and `distribution.toml` — one
table per source, which `distribution/sync.sh` reads to decide what to fetch
and what to build.

For every running systemd service (system and user) it records the process it
actually runs — `/proc/<pid>/exe` and `argv`, not the unit's `ExecStart`, which
for a nix-built binary names the dynamic loader — and then answers two
questions about that binary:

  * **where does its code come from?** the git repository that contains it and
    that repository's `origin` URL (a GitHub remote can be fetched as an
    archive), or the nix store package that produced it;
  * **how is it built?** nix, cargo (`target/release`), a script run by an
    interpreter, or a prebuilt binary somebody installed.

The result is the evidence `distribution.toml` is written from. Re-run it
after adding or removing services; it never guesses — a source it cannot
resolve is recorded as `bin:<path>` rather than attributed to a repository
that merely happens to be nearby.

An interpreter counts as the *runtime* a script needs, not as its source:
`node /srv/foo.mjs` is serving the code in the repository containing
`foo.mjs`, and node is one of the tools needed to run it.
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import os
import pathlib
import re
import subprocess
import sys

NIX_PATH = re.compile(r"^/nix/store/[a-z0-9]{32}-([^/]+)")

# Extensions that mark a file as the thing being run rather than an option.
CODE_SUFFIXES = (
    ".py", ".sh", ".mjs", ".cjs", ".js", ".ts", ".tsx", ".rb", ".pl", ".lua",
    ".rake", ".bash", ".zsh",
)

# Binaries whose first argument is the file to run rather than a flag.
INTERPRETERS = {
    "python",
    "python3",
    "python3.10",
    "python3.11",
    "python3.12",
    "node",
    "nodejs",
    "bash",
    "sh",
    "zsh",
    "deno",
    "bun",
    "perl",
    "ruby",
}


def run(cmd: list[str], timeout: int = 20) -> str:
    try:
        return subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def units(scope: str) -> list[str]:
    cmd = ["systemctl", "list-units", "--type=service", "--state=running",
           "--no-legend", "--no-pager"]
    if scope == "user":
        cmd.insert(1, "--user")
    return [line.split()[0] for line in run(cmd).splitlines() if line.strip()]


def main_pid(scope: str, unit: str) -> int:
    cmd = ["systemctl", "show", "-p", "MainPID", "--value", unit]
    if scope == "user":
        cmd.insert(1, "--user")
    value = run(cmd).strip()
    return int(value) if value.isdigit() else 0


def describe(scope: str, unit: str) -> dict | None:
    pid = main_pid(scope, unit)
    if pid <= 0:
        return None
    try:
        raw = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        argv = [part.decode(errors="replace") for part in raw if part]
        exe = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return None
    if not argv:
        return None
    return {"scope": scope, "unit": unit, "pid": pid, "exe": exe, "argv": argv}


def containing_repo(path: str) -> tuple[str | None, str | None]:
    """The git repository holding `path`, and its origin URL if it has one."""
    current = os.path.dirname(path) or "/"
    for _ in range(12):
        if os.path.isdir(os.path.join(current, ".git")):
            url = run(["git", "-C", current, "remote", "get-url", "origin"]).strip()
            return current, (url or None)
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    return None, None


def payload(argv: list[str], exe: str) -> tuple[str, str]:
    """The file a service actually runs: argv[1] when the exe is an interpreter.

    `node --import tsx foo.mjs` and `python3 -u foo.py` both bury the script
    behind options, so the first argument that names an existing code file
    wins; failing that, the first existing absolute path.
    """
    program = os.path.basename(exe)
    if program not in INTERPRETERS or len(argv) < 2:
        return exe, ""
    fallback = ""
    for candidate in argv[1:]:
        if not candidate or candidate.startswith("-"):
            continue
        if not os.path.exists(candidate):
            continue
        if candidate.lower().endswith(CODE_SUFFIXES):
            return candidate, "script"
        if not fallback:
            fallback = candidate
    if fallback:
        return fallback, "script"
    return exe, ""


def resolve(entry: dict) -> dict:
    """Turn a running process into the source and build that produced it.

    The distinction that matters is *whose code is this process running*.
    `node /srv/foo.mjs` runs a nix package as its interpreter, but the code
    being served is `foo.mjs` and its repository is the source — so the nix
    package is recorded as the runtime that carries it, not as the source.
    """
    exe = entry["exe"].removesuffix(" (deleted)")
    real, kind_note = payload(entry["argv"], exe)

    match = NIX_PATH.match(exe)
    interpreter = match.group(1) if match else None

    if real == exe and interpreter:
        # The binary itself came out of the nix store: nix is the source.
        source, build = f"nix:{interpreter}", "nix"
        repo, remote = None, None
    else:
        repo, remote = containing_repo(real)
        if remote:
            source, build = remote, "git"
        elif repo:
            source, build = repo, "git"
        elif kind_note == "script":
            source, build = real, "script"
        else:
            source, build = f"bin:{real}", "prebuilt"
        if "/target/release/" in real:
            build = "cargo"

    return {
        **entry,
        "exe": exe,
        "runs": real,
        "interpreter": interpreter,
        # The interpreter is only a *runtime dependency* when the service runs
        # someone else's script; a binary straight out of the store is its own
        # source and is already recorded as such.
        "runtime": (
            f"nix:{interpreter}" if interpreter and real != exe else None
        ),
        "repo": repo,
        "remote": remote,
        "source": source,
        "build": build,
    }


def archive_url(remote: str, branch: str | None) -> str | None:
    """The tarball GitHub serves for `remote`'s default branch.

    `https://github.com/owner/repo.git` becomes
    `https://github.com/owner/repo/archive/refs/heads/<branch>.tar.gz` — the
    one URL that works from anywhere on the internet, which is the point of
    naming it: a GitHub-hosted runner cannot reach nora, but it can reach
    this. A checkout mirrored at `.../github.com/owner/repo` names its
    upstream in the path itself, so that counts as evidence too.
    """
    match = re.match(
        r"^(?:https://github\.com/|git@github\.com:)([^/]+)/([^/]+?)(?:\.git)?$",
        remote,
    ) or re.search(r"/github\.com/([^/]+)/([^/]+?)(?:\.git)?/?$", remote)
    if not match:
        return None
    owner, repo = match.group(1), match.group(2)
    return (
        f"https://github.com/{owner}/{repo}/archive/refs/heads/"
        f"{branch or 'main'}.tar.gz"
    )


def default_branch(repo: str | None) -> str | None:
    if not repo:
        return None
    out = run(["git", "-C", repo, "symbolic-ref", "--short", "HEAD"]).strip()
    return out or None


def manifest(document: dict) -> str:
    """The same inventory as one TOML table per source — what sync.sh reads."""
    services = document["services_detail"]
    grouped: dict[str, list[dict]] = collections.defaultdict(list)
    for service in services:
        grouped[service["source"]].append(service)

    lines = [
        "# The zos self-hosting distribution: where the code of every running",
        "# tool comes from and how it is built.",
        "#",
        "# Generated by `python3 distribution/scan.py` from the live host, so",
        "# re-running the scanner after installing or removing a service is the",
        "# way to update this file. `distribution/sync.sh` reads it.",
        "#",
        "#   source  github archive URL when the code is on GitHub, otherwise the",
        "#           local path it was found at — local is what this host has,",
        "#           the archive is what any other machine can fetch",
        "#   path    the checkout this host already has, when there is one, so",
        "#           sync does not download what is already on disk",
        "#   build   nix | cargo | git | script | prebuilt",
        "#   units   the services that run this source right now",
        "#   runtime the nix packages the source needs to run (interpreters)",
        "",
        f'generated = "{document["generated"]}"',
        f"host = \"{document['host']}\"",
        f"services = {document['services']}",
        f"sources = {document['sources']}",
        "",
        "[runtime]",
    ]
    for name, count in document.get("by_runtime", {}).items():
        lines.append(f'"{name}" = {count}')

    for source in sorted(grouped):
        entries = grouped[source]
        builds = collections.Counter(e["build"] for e in entries)
        build = builds.most_common(1)[0][0]
        runtimes = sorted({e["runtime"] for e in entries if e["runtime"]})
        paths = sorted({e["repo"] for e in entries if e.get("repo")})
        branch = default_branch(paths[0] if paths else None)
        archive = archive_url(source, branch)

        lines += ["", f'[source."{source}"]']
        lines.append(f'build = "{build}"')
        if paths:
            lines.append(f"path = {json.dumps(paths[0])}")
        if archive:
            lines.append(f'github = "{archive}"')
        if branch:
            lines.append(f'branch = "{branch}"')
        if runtimes:
            lines.append(f"runtime = {json.dumps(runtimes)}")
        lines.append(f"units = {json.dumps(sorted(e['unit'] for e in entries))}")
        lines.append(f"count = {len(entries)}")

    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="distribution/inventory.json")
    parser.add_argument(
        "--manifest",
        default="distribution/distribution.toml",
        help="where to write the TOML manifest sync.sh reads",
    )
    args = parser.parse_args()

    services: list[dict] = []
    for scope in ("system", "user"):
        for unit in units(scope):
            entry = describe(scope, unit)
            if entry:
                services.append(resolve(entry))

    by_source: dict[str, list[str]] = collections.defaultdict(list)
    by_runtime: dict[str, int] = collections.Counter()
    for service in services:
        by_source[service["source"]].append(service["unit"])
        if service["runtime"]:
            by_runtime[service["runtime"]] += 1

    document = {
        "generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "host": os.uname().nodename,
        "services": len(services),
        "sources": len(by_source),
        "builds": dict(collections.Counter(s["build"] for s in services)),
        "by_source": {k: sorted(v) for k, v in sorted(by_source.items())},
        "by_runtime": dict(sorted(by_runtime.items(), key=lambda kv: -kv[1])),
        "services_detail": services,
    }

    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(document, indent=2) + "\n")

    manifest_path = pathlib.Path(args.manifest)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(manifest(document))

    print(f"{len(services)} running services, {len(by_source)} distinct sources")
    for build, count in sorted(document["builds"].items(), key=lambda kv: -kv[1]):
        print(f"  {count:3}  built by {build}")
    if by_runtime:
        print("runtime they need:")
        for name, count in sorted(by_runtime.items(), key=lambda kv: -kv[1]):
            print(f"  {count:3}  {name}")
    print(f"wrote {out}")
    print(f"wrote {manifest_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
