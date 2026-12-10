"""Minimal server-rendered UI and JSON API, standard library only."""
from __future__ import annotations

import html
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import bundle, db, pipeline

CSS = """
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body { margin: 0; font: 15px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace;
       background: #0d1117; color: #c9d1d9; }
main { max-width: 1100px; margin: 0 auto; padding: 32px 20px 80px; }
a { color: #58a6ff; text-decoration: none; }
a:hover { text-decoration: underline; }
h1 { font-size: 22px; margin: 0 0 4px; }
h2 { font-size: 16px; margin: 28px 0 10px; color: #8b949e; font-weight: 500; }
.sub { color: #8b949e; margin: 0 0 24px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin: 20px 0; }
.card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 14px; }
.card b { display: block; font-size: 24px; color: #e6edf3; }
.card span { color: #8b949e; font-size: 12px; }
table { width: 100%; border-collapse: collapse; margin: 10px 0; font-size: 13px; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #21262d; vertical-align: top; }
th { color: #8b949e; font-weight: 500; }
.badge { padding: 2px 8px; border-radius: 999px; font-size: 11px; border: 1px solid #30363d; }
.s-ATTESTED, .s-CLOSED_FALSE_POSITIVE, .s-MERGED { color: #3fb950; border-color: #238636; }
.s-READY, .s-VERIFYING, .s-PATCHING { color: #d29922; border-color: #9e6a03; }
.s-NEEDS_HUMAN, .s-NEEDS_REWORK, .s-REJECTED, .s-UNPROVEN { color: #f85149; border-color: #da3633; }
.s-QUEUED, .s-TRIAGED, .s-PROVEN, .s-PLANNING { color: #8b949e; }
button { background: #21262d; color: #e6edf3; border: 1px solid #30363d; border-radius: 6px;
         padding: 7px 12px; font: inherit; font-size: 13px; cursor: pointer; }
button:hover { border-color: #58a6ff; }
button.primary { background: #238636; border-color: #2ea043; }
select, input { background: #0d1117; color: #e6edf3; border: 1px solid #30363d;
                border-radius: 6px; padding: 6px 8px; font: inherit; font-size: 13px; }
pre { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 14px;
      overflow: auto; font-size: 12px; }
.row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin: 14px 0; }
.ok { color: #3fb950; } .bad { color: #f85149; }
ul.events { list-style: none; padding: 0; }
ul.events li { padding: 4px 0; border-bottom: 1px solid #21262d; font-size: 13px; }
"""


def _page(title: str, body: str) -> str:
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title><style>{CSS}</style></head>
<body><main>{body}</main></body></html>"""


def _badge(state: str) -> str:
    return f'<span class="badge s-{html.escape(state)}">{html.escape(state)}</span>'


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep the terminal quiet
        return

    # ---- helpers ---------------------------------------------------------
    def _send(self, body: str, status: int = 200, ctype: str = "text/html; charset=utf-8") -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _redirect(self, location: str) -> None:
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _form(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8") if length else ""
        return {k: v[0] for k, v in parse_qs(raw).items()}

    # ---- routes ----------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        try:
            if path == "/":
                self.dashboard()
            elif path.startswith("/case/"):
                self.case(path.split("/", 2)[2])
            elif path.startswith("/bundle/"):
                self.bundle(path.split("/", 2)[2])
            elif path == "/api/cases":
                self.api_cases()
            elif path == "/healthz":
                self._send("ok", ctype="text/plain")
            else:
                self._send("not found", 404, "text/plain")
        except Exception as exc:  # noqa: BLE001
            self._send(f"error: {exc}", 500, "text/plain")

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        try:
            if path == "/run-all":
                for case in db.rows("SELECT * FROM cases ORDER BY rowid"):
                    if case["state"] in {"QUEUED", "RECEIVED", "NEEDS_REWORK"}:
                        pipeline.run_case(case["id"])
                self._redirect("/")
            elif path == "/scan":
                pipeline.ingest_scan()
                self._redirect("/")
            elif path.startswith("/case/"):
                parts = path.split("/")
                case_id, action = parts[2], parts[3] if len(parts) > 3 else ""
                form = self._form()
                actor = form.get("actor", "")
                if action == "approve":
                    pipeline.approve_case(case_id, actor, form.get("reason", ""))
                elif action == "reject":
                    pipeline.reject_case(case_id, actor, form.get("reason", ""))
                elif action == "close":
                    pipeline.close_false_positive(case_id, actor, form.get("reason", ""))
                self._redirect(f"/case/{case_id}")
            else:
                self._send("not found", 404, "text/plain")
        except Exception as exc:  # noqa: BLE001
            self._send(f"error: {exc}", 400, "text/plain")

    # ---- pages -----------------------------------------------------------
    def dashboard(self) -> None:
        tenant = db.one("SELECT * FROM tenants LIMIT 1") or {"name": "No tenant"}
        metrics = pipeline.metrics()
        cases = db.rows(
            "SELECT c.*, f.severity FROM cases c JOIN findings f ON f.id = c.finding_id ORDER BY c.rowid"
        )
        rows = []
        for case in cases:
            rows.append(
                "<tr>"
                f'<td><a href="/case/{html.escape(case["id"])}">{html.escape(case["id"])}</a></td>'
                f'<td>{html.escape(case["repo_id"])}</td>'
                f'<td>{html.escape(case["severity"])}</td>'
                f'<td>{html.escape(case["title"])}</td>'
                f'<td>{_badge(case["state"])}</td>'
                f'<td>{html.escape(case["approver"] or "-")}</td>'
                "</tr>"
            )
        cards = "".join(
            f'<div class="card"><b>{value}</b><span>{label}</span></div>'
            for label, value in (
                ("cases", metrics["total"]),
                ("attested", metrics["attested"]),
                ("closed", metrics["closed"]),
                ("engineer-hours saved", metrics["engineer_hours_saved"]),
            )
        )
        body = f"""
        <h1>{html.escape(tenant['name'])}</h1>
        <p class="sub">Fix factory &middot; tier T1 &middot; local demo</p>
        <div class="cards">{cards}</div>
        <div class="row">
          <form method="post" action="/run-all"><button class="primary">Run all cases</button></form>
          <form method="post" action="/scan"><button>Scan repositories</button></form>
          <a href="/api/cases">JSON</a>
        </div>
        <table><thead><tr><th>case</th><th>repo</th><th>severity</th><th>title</th><th>state</th><th>approver</th></tr></thead>
        <tbody>{''.join(rows)}</tbody></table>
        """
        self._send(_page("Fullcowl dashboard", body))

    def case(self, case_id: str) -> None:
        detail = pipeline.case_detail(case_id)
        case = detail["case"]
        finding = detail["finding"] or {}
        verification = db.loads(case.get("verification"), [])
        checks = "".join(
            f'<tr><td>{html.escape(item["name"])}</td>'
            f'<td class="{"ok" if item["passed"] else "bad"}">{"pass" if item["passed"] else "fail"}</td>'
            f'<td>{html.escape(item.get("detail", ""))}</td></tr>'
            for item in verification
        )
        runs = "".join(
            f"<tr><td>{html.escape(run['station'])}</td><td>{html.escape(run['status'])}</td>"
            f"<td>{html.escape(run['detail'] or '')}</td></tr>"
            for run in detail["runs"]
        )
        events = "".join(
            f"<li>{html.escape(event['created_at'])} &middot; {html.escape(event['type'])} "
            f"<span class=\"sub\">{html.escape(event['payload'] or '')}</span></li>"
            for event in detail["events"]
        )
        users = db.rows("SELECT id, name FROM users WHERE approves != '[]' ORDER BY id")
        options = "".join(f'<option value="{html.escape(u["id"])}">{html.escape(u["name"])}</option>' for u in users)
        actions = ""
        if case["state"] == "READY":
            actions = f"""
            <h2>Decision</h2>
            <form method="post" action="/case/{html.escape(case_id)}/approve" class="row">
              <select name="actor">{options}</select>
              <button class="primary">Approve and ship</button>
            </form>
            <form method="post" action="/case/{html.escape(case_id)}/reject" class="row">
              <select name="actor">{options}</select>
              <input name="reason" placeholder="reason" size="30">
              <button>Reject</button>
            </form>
            """
        elif case["state"] in {"UNPROVEN", "NEEDS_HUMAN", "NEEDS_REWORK"}:
            actions = f"""
            <h2>Triage</h2>
            <form method="post" action="/case/{html.escape(case_id)}/close" class="row">
              <select name="actor">{options}</select>
              <input name="reason" placeholder="reason" size="30">
              <button>Close</button>
            </form>
            """
        bundle_link = ""
        if detail["bundle"]:
            bundle_link = f'<p>Bundle: <a href="/bundle/{html.escape(case_id)}">{html.escape(detail["bundle"]["digest"][:16])}</a></p>'

        body = f"""
        <p><a href="/">&larr; dashboard</a></p>
        <h1>{html.escape(case['id'])} {_badge(case['state'])}</h1>
        <p class="sub">{html.escape(case['title'])}</p>
        <table>
          <tr><th>repo</th><td>{html.escape(case['repo_id'])}</td></tr>
          <tr><th>rule</th><td>{html.escape(finding.get('rule_id', ''))}</td></tr>
          <tr><th>location</th><td>{html.escape(finding.get('file', ''))}:{finding.get('line', '')}</td></tr>
          <tr><th>severity</th><td>{html.escape(finding.get('severity', ''))}</td></tr>
          <tr><th>expected</th><td>{html.escape(case['expected'])}</td></tr>
          <tr><th>approver</th><td>{html.escape(case['approver'] or '-')}</td></tr>
          <tr><th>reason</th><td>{html.escape(case.get('reason') or '-')}</td></tr>
          <tr><th>commit</th><td>{html.escape(case.get('commit_sha') or '-')}</td></tr>
        </table>
        {bundle_link}
        <h2>Verification</h2>
        <table><thead><tr><th>oracle</th><th>result</th><th>detail</th></tr></thead><tbody>{checks or '<tr><td colspan=3>not run yet</td></tr>'}</tbody></table>
        <h2>Runs</h2>
        <table><thead><tr><th>station</th><th>status</th><th>detail</th></tr></thead><tbody>{runs or '<tr><td colspan=3>none</td></tr>'}</tbody></table>
        <h2>Events</h2>
        <ul class="events">{events or '<li>none</li>'}</ul>
        {actions}
        """
        self._send(_page(case_id, body))

    def bundle(self, case_id: str) -> None:
        row = db.one("SELECT * FROM bundles WHERE case_id=?", (case_id,))
        if not row:
            self._send("bundle not found", 404, "text/plain")
            return
        result = bundle.verify_bundle(row["path"])
        manifest = (db.loads((__import__("pathlib").Path(row["path"]) / "manifest.json").read_text(), {}))
        checks = "".join(
            f'<tr><td>{html.escape(c["name"])}</td>'
            f'<td class="{"ok" if c["passed"] else "bad"}">{"pass" if c["passed"] else "fail"}</td></tr>'
            for c in result["checks"]
        )
        body = f"""
        <p><a href="/case/{html.escape(case_id)}">&larr; case</a></p>
        <h1>Bundle {html.escape(case_id)}</h1>
        <p class="sub">valid: <span class="{'ok' if result['valid'] else 'bad'}">{result['valid']}</span> &middot; {html.escape(result['reason'])}</p>
        <table><thead><tr><th>check</th><th>result</th></tr></thead><tbody>{checks}</tbody></table>
        <h2>Manifest</h2>
        <pre>{html.escape(json.dumps(manifest, indent=2, sort_keys=True))}</pre>
        """
        self._send(_page(f"Bundle {case_id}", body))

    def api_cases(self) -> None:
        cases = db.rows("SELECT * FROM cases ORDER BY rowid")
        self._send(json.dumps(cases, indent=2), ctype="application/json")


def serve(port: int = 8080) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"Fullcowl UI: http://127.0.0.1:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
