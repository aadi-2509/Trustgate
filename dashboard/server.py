import json
import sqlite3
from urllib.parse import urlsplit

from contextlib import closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "dashboard/static"

DATABASE = ROOT / "reports/monitoring/trustgate.db"
REGISTRY = ROOT / "config/assets.json"

PRIORITIES = ("P1", "P2", "P3", "P4")


def now():
    return datetime.now(timezone.utc).isoformat()


def read_report(path):

    if not path.is_file():
        return None

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None

    except (OSError, ValueError):
        return None


def security_evidence():

    kubernetes = read_report(
        ROOT / "reports/kubernetes/verification.json"
    )

    portfolio = read_report(
        ROOT / "reports/portfolio/assessment.json"
    )

    kube_data = None
    portfolio_data = None

    if kubernetes:

        controls = kubernetes.get("controls") or []

        kube_data = {
            "status": kubernetes.get("status"),
            "verified_at": kubernetes.get("verified_at"),
            "total_checks": kubernetes.get("total_checks", 0),
            "passed": sum(
                c.get("status") == "passed"
                for c in controls
            ),
            "controls": controls,
        }

    if portfolio:

        portfolio_data = {
            "status": portfolio.get("status"),
            "successful": portfolio.get(
                "successful_assessments", 0
            ),
            "failed": portfolio.get(
                "failed_assessments", 0
            ),
            "generated_at": (
                portfolio.get("summary") or {}
            ).get("generated_at"),
            "assessments": [
                {
                    "asset": a.get("asset"),
                    "status": a.get("assessment_status"),
                }
                for a in portfolio.get("assessments", [])
            ],
        }

    return {
        "kubernetes": kube_data,
        "portfolio": portfolio_data,
    }


def load_database():

    if not DATABASE.is_file():
        return {}, [], []

    uri = DATABASE.resolve().as_uri() + "?mode=ro"

    with closing(
        sqlite3.connect(uri, uri=True, timeout=5)
    ) as connection:

        connection.row_factory = sqlite3.Row

        connection.execute("PRAGMA query_only = ON")
        connection.execute("BEGIN")

        assets = {
            row["asset"]: row["target"]
            for row in connection.execute(
                "SELECT asset, target FROM assets"
            )
        }

        findings = [
            dict(row)
            for row in connection.execute(
                """
                SELECT asset, finding_id, identifier,
                       category, priority, score,
                       provisional, status, first_seen,
                       last_seen, resolved_at, due_at,
                       occurrences, reopen_count, observation
                FROM findings
                ORDER BY priority, due_at
                """
            )
        ]

        history = [
            dict(row)
            for row in connection.execute(
                """
                SELECT asset, observed_at,
                       total_findings, new_findings,
                       resolved_findings, reopened_findings,
                       active_findings, unconfirmed_absences
                FROM scans
                ORDER BY observed_at, id
                """
            )
        ]

    return assets, findings, history


def overview():

    registry = json.loads(
        REGISTRY.read_text(encoding="utf-8")
    )

    stored_assets, stored_findings, stored_history = (
        load_database()
    )

    assets = []
    findings = []
    history = []

    current_time = datetime.now(timezone.utc)

    for entry in registry["assets"]:

        if not entry.get("enabled"):
            continue

        name = entry["name"]

        target = str(
            (ROOT / entry["target"]).resolve()
        )

        recorded_target = stored_assets.get(name)

        comparable = recorded_target == target

        asset_findings = [
            f for f in stored_findings
            if f["asset"] == name and comparable
        ]

        asset_history = [
            h for h in stored_history
            if h["asset"] == name and comparable
        ]

        for finding in asset_findings:

            due = datetime.fromisoformat(
                finding["due_at"].replace("Z", "+00:00")
            )

            finding["overdue"] = (
                finding["status"] != "resolved"
                and due <= current_time
            )

        active = [
            f for f in asset_findings
            if f["status"] != "resolved"
        ]

        if recorded_target and not comparable:
            data_status = "target_changed"

        elif asset_history:
            data_status = "recorded"

        else:
            data_status = "not_assessed"

        assets.append({
            "name": name,
            "owner": entry["owner"],
            "criticality": entry["criticality"],
            "exposure": entry["exposure"],
            "data_status": data_status,
            "active": len(active),
            "resolved": len(asset_findings) - len(active),
            "overdue": sum(f["overdue"] for f in active),
            "scan_count": len(asset_history),
            "last_scan": (
                asset_history[-1]["observed_at"]
                if asset_history else None
            ),
        })

        findings.extend(asset_findings)
        history.extend(asset_history)

    active = [
        f for f in findings
        if f["status"] != "resolved"
    ]

    return {
        "organization": registry.get(
            "organization", "TrustGate"
        ),
        "generated_at": now(),
        "database_available": DATABASE.is_file(),

        "summary": {
            "registered_assets": len(assets),
            "assessed_assets": sum(
                a["data_status"] == "recorded"
                for a in assets
            ),
            "active": len(active),
            "resolved": len(findings) - len(active),
            "overdue": sum(f["overdue"] for f in active),
            "unconfirmed": sum(
                f["observation"] == "coverage_changed"
                for f in active
            ),
            "priorities": {
                priority: sum(
                    f["priority"] == priority
                    for f in active
                )
                for priority in PRIORITIES
            },
        },

        "assets": assets,
        "findings": findings,
        "history": history,
        "evidence": security_evidence(),
    }


class Handler(BaseHTTPRequestHandler):

    def respond(self, body, content_type, status=200):

        self.send_response(status)

        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")

        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "connect-src 'self'; "
            "img-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'none'; "
            "form-action 'none'"
        )

        self.end_headers()

        self.wfile.write(body)

    def do_GET(self):

        if self.headers.get("Host") not in (
            "127.0.0.1:8501",
            "localhost:8501",
        ):
            self.respond(
                b"Invalid host",
                "text/plain",
                403,
            )
            return

        routes = {
            "/": ("index.html", "text/html; charset=utf-8"),
            "/styles.css": ("styles.css", "text/css"),
            "/app.js": ("app.js", "application/javascript"),
        }

        try:

            if urlsplit(self.path).path == "/api/overview":

                body = json.dumps(
                    overview(),
                    allow_nan=False,
                ).encode()

                self.respond(
                    body,
                    "application/json",
                )

            elif urlsplit(self.path).path in routes:

                filename, content_type = routes[urlsplit(self.path).path]

                self.respond(
                    (STATIC / filename).read_bytes(),
                    content_type,
                )

            else:

                self.respond(
                    b"Not found",
                    "text/plain",
                    404,
                )

        except Exception as error:

            print(
                f"[ERROR] Dashboard: {error}",
                flush=True,
            )

            self.respond(
                b'{"error":"Unable to load security data"}',
                "application/json",
                500,
            )


if __name__ == "__main__":

    server = ThreadingHTTPServer(
        ("127.0.0.1", 8501),
        Handler,
    )

    print("=" * 55)
    print("TRUSTGATE SECURITY COMMAND CENTER")
    print("http://localhost:8501")
    print("Read-only local security dashboard")
    print("=" * 55)

    try:
        server.serve_forever()

    except KeyboardInterrupt:
        print("\nDashboard stopped")

    finally:
        server.server_close()
