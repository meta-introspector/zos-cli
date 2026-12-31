#!/usr/bin/env python3
"""Turn `zos bootstrap zos --json` into the page nginx serves at /zos/.

    scripts/bootstrap-status-page.py build/bootstrap.json \
        --out /var/www/solana.solfunmeme.com/zos

Writes `status.json` (the report, verbatim) and `index.html` (the phone-sized
dashboard) into --out, which must be writable by the runner. It never fails
the pipeline: a run that died before producing a report still gets a page
saying so, with whatever the GitHub Actions environment knows.

Links point at three places, because the dashboard is read in three
situations: the LAN nginx root (phone on this network), the Cloudflare
Worker (phone on mobile data), and the Actions run itself (the log).
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import pathlib
import sys

WORKER = "https://zos-cli.jmikedupont2.workers.dev"

CSS = """
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body { font: 14px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace;
       margin: 0; padding: 1rem; color: #ddd; background: #101014; }
h1 { font-size: 1.1rem; margin: 0 0 .25rem; }
h2 { font-size: .95rem; margin: 1.25rem 0 .4rem; color: #9ad; }
a { color: #7cc4ff; }
.badge { display: inline-block; padding: .15rem .5rem; border-radius: .3rem;
         font-weight: 700; }
.ok { background: #123; color: #6f6; border: 1px solid #2f6; }
.bad { background: #311; color: #f88; border: 1px solid #f44; }
.meta { color: #888; font-size: .85rem; }
table { border-collapse: collapse; width: 100%; margin-top: .35rem; }
th, td { border: 1px solid #333; padding: .3rem .45rem; text-align: left;
         vertical-align: top; word-break: break-all; }
th { background: #1c1c1c; }
.scroll { overflow-x: auto; }
ul { margin: .35rem 0; padding-left: 1.1rem; }
li.err { color: #f88; }
code { color: #9ecbff; }
footer { margin-top: 1.5rem; color: #666; font-size: .8rem; }
"""


def human(n: object) -> str:
    if not isinstance(n, (int, float)):
        return "-"
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return str(n)


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def build_page(report: dict | None, run: dict, note: str) -> str:
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    # Every value below is escaped where it is built, and the meta table no
    # longer escapes on the way out: the badge and the log link are markup,
    # and escaping the whole cell rendered them as literal text on the page.
    esc = html.escape
    if report is None:
        badge = '<span class="badge bad">NO REPORT</span>'
        # A note now carries the step's stdout and stderr tails, so its
        # newlines have to become line breaks rather than collapse.
        headline = esc(note).replace("\n", "<br>")
    elif report.get("ok"):
        badge = '<span class="badge ok">OK</span>'
        headline = (
            f"published {esc(str(report.get('version', '?')))} "
            f"{esc(str(report.get('commit', ''))[:12])}"
        )
    else:
        badge = '<span class="badge bad">ERRORS</span>'
        headline = esc(
            f"{len(report.get('errors', []))} error(s), report not ok"
        )

    rows = [
        ("status", f"{badge} {headline}"),
        ("generated", esc(now)),
        ("repository", esc(str(run["repository"]))),
        (
            "run",
            f'{esc(str(run["run"]))} '
            f'(<a href="{esc(str(run["url"]), quote=True)}">log</a>)',
        ),
        ("commit", esc(str(run["commit"]))),
        ("ref", esc(str(run["ref"]))),
    ]
    if report:
        rows += [
            ("version", esc(str(report.get("version", "-")))),
            ("commit", esc(str(report.get("commit", "-")))),
            ("dirty", "yes" if report.get("dirty") else "no"),
            ("binary", esc(str(report.get("binary", "-")))),
            ("published", "yes" if report.get("published") else "no"),
            ("deployed", "yes" if report.get("deployed") else "no"),
            ("checked", esc(str(report.get("checked", 0)))),
        ]

    meta = "".join(
        f"<tr><th>{esc(k)}</th><td>{v}</td></tr>" for k, v in rows
    )

    files = ""
    if report:
        body = []
        for entry in report.get("files", []):
            name = html.escape(str(entry.get("name", "-")))
            cid = str(entry.get("cid", ""))
            nora = str(entry.get("nora", ""))
            links = []
            if cid:
                links.append(f'<a href="{WORKER}/ipfs/{html.escape(cid)}">cid</a>')
            if nora:
                links.append(f'<a href="{html.escape(nora)}">nora</a>')
            body.append(
                "<tr>"
                f"<td>{html.escape(str(entry.get('role', '-')))}</td>"
                f"<td>{name}</td>"
                f"<td>{human(entry.get('bytes'))}</td>"
                f"<td><code>{str(entry.get('sha256', ''))[:16]}</code></td>"
                f"<td><code>{html.escape(cid[:20])}</code></td>"
                f"<td>{' · '.join(links)}</td>"
                "</tr>"
            )
        if body:
            files = (
                "<h2>artifacts</h2><div class='scroll'><table>"
                "<tr><th>role</th><th>name</th><th>size</th>"
                "<th>sha256</th><th>cid</th><th>links</th></tr>"
                + "".join(body)
                + "</table></div>"
            )

    errors = ""
    if report and report.get("errors"):
        items = "".join(
            f'<li class="err">{html.escape(str(e))}</li>'
            for e in report["errors"]
        )
        errors = f"<h2>errors</h2><ul>{items}</ul>"

    cargo = ""
    if report and isinstance(report.get("cargo"), dict):
        info = report["cargo"]
        cargo = (
            "<h2>nora cargo index</h2><div class='scroll'><table>"
            + "".join(
                f"<tr><th>{html.escape(str(k))}</th>"
                f"<td>{html.escape(str(v))}</td></tr>"
                for k, v in info.items()
                if not isinstance(v, (dict, list))
            )
            + "</table></div>"
        )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="60">
<title>zos bootstrap status</title>
<style>{CSS}</style></head><body>
<h1>zos bootstrap <span class="meta">— self-hosting pipeline</span></h1>
<div class="scroll"><table>{meta}</table></div>
{files}{cargo}{errors}
<footer>refreshes every 60s · page written by
<code>scripts/bootstrap-status-page.py</code> ·
<a href="{WORKER}/">worker</a> · <a href="{esc(str(run["url"]), quote=True)}">actions</a></footer>
</body></html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", nargs="?", default="build/bootstrap.json")
    parser.add_argument(
        "--out",
        default=env("ZOS_STATUS_DIR", "/var/www/solana.solfunmeme.com/zos"),
    )
    parser.add_argument("--note", default="", help="why there is no report")
    args = parser.parse_args()

    report = None
    path = pathlib.Path(args.report)
    if path.is_file():
        try:
            report = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError) as exc:
            args.note = f"{path}: {exc}"

    run = {
        "repository": env("GITHUB_REPOSITORY", "meta-introspector/zos-cli"),
        "run": env("GITHUB_RUN_NUMBER") or env("GITHUB_RUN_ID", "?"),
        "url": (
            f'https://github.com/{env("GITHUB_REPOSITORY", "meta-introspector/zos-cli")}'
            f'/actions/runs/{env("GITHUB_RUN_ID", "")}'
            if env("GITHUB_RUN_ID")
            else "#"
        ),
        "commit": env("GITHUB_SHA", "-"),
        "ref": env("GITHUB_REF", "-"),
    }

    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    page = build_page(report, run, args.note or "the bootstrap produced no report")
    (out / "index.html").write_text(page)
    (out / "status.json").write_text(
        json.dumps(
            {
                "run": run,
                "note": args.note,
                "report": report,
                "written": dt.datetime.now(dt.timezone.utc).isoformat(),
            },
            indent=2,
        )
        + "\n"
    )
    print(f"wrote {out / 'index.html'} and {out / 'status.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
