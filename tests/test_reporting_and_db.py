"""Tests for SQLite persistence, TXT/JSON reporting, redaction, and CLI execution."""

from __future__ import annotations

import json
import socket
import tempfile
import unittest
from pathlib import Path

from config import AuditorConfig
from database.database import AuditDatabase
from examples.simulated_cctv_server import SimulatedCctvLab, SimulationState
from main import main as cli_main
from modules.reporting import (
    Finding,
    Severity,
    build_audit_report,
    save_json_report,
    save_txt_report,
    utc_now_iso,
)


def _unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestReportingAndDb(unittest.TestCase):
    def test_reports_and_sqlite_never_expose_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db = AuditDatabase(tmp / "test.db")
            cfg = AuditorConfig(reports_dir=str(tmp / "reports"), db_path=str(tmp / "test.db"))

            secret_finding = Finding(
                finding_code="TEST-REDACT",
                module="http_audit",
                category="Session Security",
                severity=Severity.HIGH,
                title="Cookie Missing HttpOnly",
                target="http://127.0.0.1:8080/login",
                description="Observed password=VerySecretPass99 during diagnostic check.",
                evidence=(
                    "Set-Cookie: session_token=RAW_SECRET_COOKIE_12345; Path=/\n"
                    "Authorization: Basic dXNlcjpzZWNyZXQ=\n"
                    'WWW-Authenticate: Digest realm="Cam", nonce="NONCE_SECRET_XYZ"'
                ),
                remediation="Set HttpOnly and Secure attributes.",
            )
            report = build_audit_report(
                config=cfg,
                audit_type="HTTP Security Audit",
                findings=[secret_finding],
                started_at=utc_now_iso(),
                resolved_ips=["127.0.0.1"],
                requests_sent=3,
            )

            db.save_audit_run(report)
            loaded = db.get_audit_run(report.run_uuid)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded.security_score, 85)
            self.assertEqual(loaded.risk_level, "High")

            json_path = save_json_report(report, tmp / "reports")
            txt_path = save_txt_report(report, tmp / "reports")
            json_text = json_path.read_text(encoding="utf-8")
            txt_text = txt_path.read_text(encoding="utf-8")
            parsed_json = json.loads(json_text)

            self.assertIn("section_summaries", parsed_json)
            self.assertEqual(parsed_json["risk_level"], "High")

            for leak in ("RAW_SECRET_COOKIE_12345", "dXNlcjpzZWNyZXQ=", "NONCE_SECRET_XYZ", "VerySecretPass99"):
                self.assertNotIn(leak, json_text)
                self.assertNotIn(leak, txt_text)
                self.assertNotIn(leak, loaded.findings[0].evidence)
                self.assertNotIn(leak, loaded.findings[0].description)

    def test_cli_complete_audit_and_authorization_gate(self) -> None:
        state = SimulationState.from_preset("vulnerable")
        with SimulatedCctvLab(sim_state=state) as lab, tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = tmp / "cli.db"
            reports_dir = tmp / "reports"

            # Without --confirm-authorized, non-dry-run CLI must refuse
            rc_unauth = cli_main(
                [
                    "--target",
                    "127.0.0.1",
                    "--profile",
                    "simulated",
                    "--http-port",
                    str(lab.http_port),
                    "--https-port",
                    str(_unused_port()),
                    "--rtsp-port",
                    str(lab.rtsp_port),
                    "--audit",
                    "complete",
                    "--db-path",
                    str(db_path),
                    "--output-dir",
                    str(reports_dir),
                ]
            )
            self.assertEqual(rc_unauth, 2)
            self.assertEqual(state.http_failures, 0)

            # With --confirm-authorized, full audit succeeds and exports TXT + JSON
            rc_ok = cli_main(
                [
                    "--target",
                    "127.0.0.1",
                    "--profile",
                    "simulated",
                    "--http-port",
                    str(lab.http_port),
                    "--https-port",
                    str(_unused_port()),
                    "--rtsp-port",
                    str(lab.rtsp_port),
                    "--audit",
                    "complete",
                    "--confirm-authorized",
                    "--delay",
                    "0",
                    "--max-auth-checks",
                    "3",
                    "--export",
                    "both",
                    "--db-path",
                    str(db_path),
                    "--output-dir",
                    str(reports_dir),
                ]
            )
            self.assertEqual(rc_ok, 0)
            self.assertEqual(len(list(reports_dir.glob("*.json"))), 1)
            self.assertEqual(len(list(reports_dir.glob("*.txt"))), 1)

            db = AuditDatabase(db_path)
            latest = db.get_latest_run()
            self.assertIsNotNone(latest)
            assert latest is not None
            self.assertEqual(latest.audit_type, "Complete CCTV Security Audit")
            self.assertEqual(latest.manufacturer, "Hikvision")


if __name__ == "__main__":
    unittest.main()
