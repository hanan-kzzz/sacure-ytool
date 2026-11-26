"""SQLite database storage for audit runs and security findings."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from modules.reporting import AuditReport, Finding, Severity, redact_sensitive


class AuditDatabase:
    """Manages SQLite persistence for CCTV security audit runs and findings."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            with conn:
                yield conn
        finally:
            conn.close()

    def initialize(self) -> None:
        """Create required database tables and indexes if they do not exist."""
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_uuid TEXT NOT NULL UNIQUE,
                    target_host TEXT NOT NULL,
                    resolved_ips_json TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    profile_name TEXT NOT NULL,
                    audit_type TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    completed_at TEXT NOT NULL,
                    dry_run INTEGER NOT NULL,
                    requests_sent INTEGER NOT NULL,
                    security_score INTEGER NOT NULL,
                    risk_grade TEXT NOT NULL,
                    severity_counts_json TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id INTEGER NOT NULL,
                    finding_code TEXT NOT NULL,
                    module TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    target TEXT NOT NULL,
                    description TEXT NOT NULL,
                    evidence TEXT NOT NULL,
                    remediation TEXT NOT NULL,
                    reference TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    FOREIGN KEY (run_id) REFERENCES audit_runs(id) ON DELETE CASCADE
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_runs_completed ON audit_runs(completed_at DESC);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_findings_run_id ON findings(run_id);"
            )

    def save_audit_run(self, report: AuditReport) -> int:
        """Persist an AuditReport and its redacted findings using parameterized SQL."""
        sanitized_meta = redact_sensitive(json.dumps(report.metadata))
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO audit_runs (
                    run_uuid,
                    target_host,
                    resolved_ips_json,
                    profile,
                    profile_name,
                    audit_type,
                    started_at,
                    completed_at,
                    dry_run,
                    requests_sent,
                    security_score,
                    risk_grade,
                    severity_counts_json,
                    metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    report.run_uuid,
                    report.target_host,
                    json.dumps(report.resolved_ips),
                    report.profile,
                    report.profile_name,
                    report.audit_type,
                    report.started_at,
                    report.completed_at,
                    1 if report.dry_run else 0,
                    report.requests_sent,
                    report.security_score,
                    report.risk_grade,
                    json.dumps(report.severity_counts),
                    sanitized_meta,
                ),
            )
            run_id = int(cursor.lastrowid)

            for finding in report.findings:
                conn.execute(
                    """
                    INSERT INTO findings (
                        run_id,
                        finding_code,
                        module,
                        category,
                        severity,
                        title,
                        target,
                        description,
                        evidence,
                        remediation,
                        reference,
                        timestamp
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        run_id,
                        finding.finding_code,
                        finding.module,
                        finding.category,
                        finding.severity.value,
                        redact_sensitive(finding.title),
                        finding.target,
                        redact_sensitive(finding.description),
                        redact_sensitive(finding.evidence),
                        redact_sensitive(finding.remediation),
                        finding.reference,
                        finding.timestamp,
                    ),
                )
        return run_id

    def list_audit_runs(self, limit: int = 20) -> list[dict[str, object]]:
        """List recent audit runs sorted newest-first."""
        safe_limit = max(1, min(100, int(limit)))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    id,
                    run_uuid,
                    target_host,
                    profile,
                    audit_type,
                    started_at,
                    completed_at,
                    dry_run,
                    requests_sent,
                    security_score,
                    risk_grade,
                    severity_counts_json
                FROM audit_runs
                ORDER BY id DESC
                LIMIT ?;
                """,
                (safe_limit,),
            ).fetchall()

        results: list[dict[str, object]] = []
        for row in rows:
            results.append(
                {
                    "id": row["id"],
                    "run_uuid": row["run_uuid"],
                    "target_host": row["target_host"],
                    "profile": row["profile"],
                    "audit_type": row["audit_type"],
                    "started_at": row["started_at"],
                    "completed_at": row["completed_at"],
                    "dry_run": bool(row["dry_run"]),
                    "requests_sent": row["requests_sent"],
                    "security_score": row["security_score"],
                    "risk_grade": row["risk_grade"],
                    "severity_counts": json.loads(row["severity_counts_json"]),
                }
            )
        return results

    def _row_to_report(self, conn: sqlite3.Connection, run_row: sqlite3.Row) -> AuditReport:
        finding_rows = conn.execute(
            """
            SELECT
                finding_code,
                module,
                category,
                severity,
                title,
                target,
                description,
                evidence,
                remediation,
                reference,
                timestamp
            FROM findings
            WHERE run_id = ?
            ORDER BY id ASC;
            """,
            (run_row["id"],),
        ).fetchall()

        findings = [
            Finding(
                finding_code=frow["finding_code"],
                module=frow["module"],
                category=frow["category"],
                severity=Severity(frow["severity"]),
                title=frow["title"],
                target=frow["target"],
                description=frow["description"],
                evidence=frow["evidence"],
                remediation=frow["remediation"],
                reference=frow["reference"],
                timestamp=frow["timestamp"],
            )
            for frow in finding_rows
        ]

        return AuditReport(
            run_uuid=run_row["run_uuid"],
            target_host=run_row["target_host"],
            resolved_ips=json.loads(run_row["resolved_ips_json"]),
            profile=run_row["profile"],
            profile_name=run_row["profile_name"],
            audit_type=run_row["audit_type"],
            started_at=run_row["started_at"],
            completed_at=run_row["completed_at"],
            dry_run=bool(run_row["dry_run"]),
            requests_sent=run_row["requests_sent"],
            security_score=run_row["security_score"],
            risk_grade=run_row["risk_grade"],
            severity_counts=json.loads(run_row["severity_counts_json"]),
            findings=findings,
            metadata=json.loads(run_row["metadata_json"]),
        )

    def get_audit_run(self, run_uuid: str) -> AuditReport | None:
        """Retrieve a full AuditReport by its UUID."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM audit_runs WHERE run_uuid = ?;",
                (run_uuid,),
            ).fetchone()
            if row is None:
                return None
            return self._row_to_report(conn, row)

    def get_latest_run(self) -> AuditReport | None:
        """Retrieve the most recently saved AuditReport."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM audit_runs ORDER BY id DESC LIMIT 1;",
            ).fetchone()
            if row is None:
                return None
            return self._row_to_report(conn, row)
