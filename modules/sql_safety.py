"""Defensive SQL injection prevention and login input-validation assessment."""

from __future__ import annotations

import re
import socket
import uuid
from dataclasses import dataclass, field

import requests

from config import AuditorConfig
from modules.authentication import (
    SafeHttpClient,
    build_synthetic_basic_header,
    build_synthetic_digest_header,
    discover_http_login_endpoint,
    parse_www_authenticate,
)
from modules.reporting import (
    BudgetExceededError,
    Finding,
    RequestBudget,
    Severity,
    build_base_url,
    redact_sensitive,
)

# Strictly harmless non-exploitative boundary inputs (no boolean bypass, UNION, or time-delay payloads)
HARMLESS_VALIDATION_PROBES: tuple[tuple[str, str], ...] = (
    ("unmatched_single_quote", "audit_probe_'"),
    ("unmatched_double_quote", 'audit_probe_"'),
    ("trailing_backslash", "audit_probe_\\"),
    ("comment_fragment", "audit_probe_/*"),
    ("semicolon_token", "audit_probe_;test"),
    ("oversized_username", "audit_probe_" + ("A" * 256)),
)

_DB_ERROR_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SQLite", re.compile(r"(sqlite3\.|sqlite_error|unrecognized token|near \".*\": syntax error)", re.I)),
    ("MySQL", re.compile(r"(you have an error in your sql syntax|mysql_fetch|mysqli_|mariadb)", re.I)),
    ("PostgreSQL", re.compile(r"(pg_query|pg_exec|postgresql|unterminated quoted string at or near|psqlexception)", re.I)),
    ("MSSQL/ODBC", re.compile(r"(microsoft ole db|odbc sql server|unclosed quotation mark after|mssql_query)", re.I)),
    ("Oracle", re.compile(r"(ora-\d{4,5}|oracle error|quoted string not properly terminated)", re.I)),
    ("Generic SQL", re.compile(r"(sqlstate\[|sql syntax|syntax error in sql|database error|sqlcommand|prepared statement)", re.I)),
)

_TRACEBACK_RE = re.compile(r"(traceback \(most recent call last\)|stack trace:|exception in thread)", re.I)
_AUTH_FAILURE_HINTS = ("invalid", "incorrect", "failed", "unauthorized", "denied", "error", "wrong")


@dataclass
class ProbeObservation:
    """Result of submitting one harmless input-validation probe."""

    probe_name: str
    status_code: int | None
    elapsed_ms: float
    matched_db_engine: str = ""
    matched_error_snippet: str = ""
    server_error_or_traceback: bool = False
    unexpected_auth_success: bool = False


@dataclass
class SqlSafetyResult:
    """Aggregated SQL safety / input-validation test results."""

    tested_url: str = ""
    probes_run: int = 0
    observations: list[ProbeObservation] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


def _port_open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _detect_database_error(body: str) -> tuple[str, str]:
    """Identify explicit SQL error patterns without assuming a DB engine without evidence."""
    if not body:
        return "", ""
    for engine_label, pattern in _DB_ERROR_PATTERNS:
        match = pattern.search(body)
        if match:
            snippet = redact_sensitive(match.group(0))[:120]
            return engine_label, snippet
    return "", ""


def _looks_like_unexpected_login_success(resp: requests.Response) -> bool:
    """Detect if a probe returned an authenticated session/JSON success rather than a login failure."""
    if resp.status_code != 200:
        return False

    lower_body = resp.text.lower()
    if any(hint in lower_body for hint in _AUTH_FAILURE_HINTS):
        return False
    if 'type="password"' in lower_body or "type='password'" in lower_body:
        return False

    if "Set-Cookie" in resp.headers:
        return True

    ctype = resp.headers.get("Content-Type", "").lower()
    if "application/json" in ctype:
        if any(tok in lower_body for tok in ('"authenticated": true', '"authenticated":true', '"success": true', '"success":true')):
            return True
    return False


def run_sql_safety_assessment(
    config: AuditorConfig,
    budget: RequestBudget | None = None,
) -> tuple[list[Finding], SqlSafetyResult]:
    """Run Menu Option 6: harmless SQL injection prevention & input validation assessment."""
    validation = config.validate_target()
    active_budget = budget or RequestBudget(
        max_requests=config.max_requests,
        delay_seconds=config.request_delay_seconds,
    )
    result = SqlSafetyResult()
    profile = config.get_profile()

    if config.dry_run:
        result.findings.append(
            Finding(
                finding_code="SQL-DRY-RUN",
                module="sql_safety",
                category="Dry-Run",
                severity=Severity.INFO,
                title="SQL Injection Prevention Assessment Dry-Run Plan",
                target=config.target_host,
                description=(
                    "Dry-run mode active; no test probes were transmitted. Would evaluate input sanitization, "
                    "server-side error handling, and SQL error disclosure using harmless syntactic probes."
                ),
                evidence=(
                    f"Target={config.target_host} ({', '.join(validation.resolved_ips)}), "
                    f"Probes={', '.join(name for name, _ in HARMLESS_VALIDATION_PROBES)}"
                ),
                remediation="Re-run without --dry-run after confirming authorization to execute harmless probes.",
            )
        )
        return result.findings, result

    scheme: str | None = None
    port: int | None = None
    if _port_open(config.target_host, config.https_port, config.timeout_seconds):
        scheme, port = "https", config.https_port
    elif _port_open(config.target_host, config.http_port, config.timeout_seconds):
        scheme, port = "http", config.http_port

    if scheme is None or port is None:
        result.findings.append(
            Finding(
                finding_code="SQL-HTTP-UNREACHABLE",
                module="sql_safety",
                category="SQL Injection Prevention",
                severity=Severity.INFO,
                title="HTTP/HTTPS Interface Unreachable for Input Validation Assessment",
                target=config.target_host,
                description="Neither HTTP nor HTTPS port accepted connections for login input validation checks.",
                evidence=f"Checked HTTP:{config.http_port} and HTTPS:{config.https_port}.",
                remediation="Ensure target web interface is online and port settings match the device profile.",
            )
        )
        return result.findings, result

    base_url = build_base_url(scheme, config.target_host, port)
    run_tag = uuid.uuid4().hex[:8]
    synthetic_pw = f"invalid-validation-check-{run_tag}"

    leaked_engines: list[str] = []
    server_500_probes: list[str] = []
    unexpected_accepts: list[str] = []

    with SafeHttpClient(config, budget=active_budget) as client:
        login_url, mode, initial_challenge = discover_http_login_endpoint(
            client, config, base_url
        )
        result.tested_url = login_url
        _, parsed_digest = parse_www_authenticate(initial_challenge)

        for probe_name, probe_value in HARMLESS_VALIDATION_PROBES:
            if active_budget.remaining <= 0:
                break

            try:
                if mode == "json":
                    resp, elapsed_ms = client.request(
                        "POST",
                        login_url,
                        json_body={
                            profile.form_username_field: probe_value,
                            profile.form_password_field: synthetic_pw,
                        },
                    )
                elif mode == "form":
                    resp, elapsed_ms = client.request(
                        "POST",
                        login_url,
                        data={
                            profile.form_username_field: probe_value,
                            profile.form_password_field: synthetic_pw,
                        },
                    )
                elif mode == "digest" and parsed_digest is not None:
                    from urllib.parse import urlparse

                    req_path = urlparse(login_url).path or "/"
                    auth_hdr = build_synthetic_digest_header(
                        parsed_digest, probe_value, synthetic_pw, "GET", req_path
                    )
                    resp, elapsed_ms = client.request(
                        "GET",
                        login_url,
                        headers={"Authorization": auth_hdr},
                    )
                else:
                    resp, elapsed_ms = client.request(
                        "GET",
                        login_url,
                        headers={
                            "Authorization": build_synthetic_basic_header(
                                probe_value, synthetic_pw
                            )
                        },
                    )
            except BudgetExceededError:
                break
            except requests.RequestException as exc:
                result.observations.append(
                    ProbeObservation(
                        probe_name=probe_name,
                        status_code=None,
                        elapsed_ms=0.0,
                        matched_error_snippet=redact_sensitive(str(exc)),
                    )
                )
                continue

            result.probes_run += 1
            db_engine, db_snippet = _detect_database_error(resp.text)
            is_500_or_trace = resp.status_code >= 500 or bool(_TRACEBACK_RE.search(resp.text))
            unexpected_ok = _looks_like_unexpected_login_success(resp)

            obs = ProbeObservation(
                probe_name=probe_name,
                status_code=resp.status_code,
                elapsed_ms=round(elapsed_ms, 2),
                matched_db_engine=db_engine,
                matched_error_snippet=db_snippet,
                server_error_or_traceback=is_500_or_trace,
                unexpected_auth_success=unexpected_ok,
            )
            result.observations.append(obs)

            if db_engine:
                leaked_engines.append(f"{probe_name} -> {db_engine} ('{db_snippet}')")
            if is_500_or_trace:
                server_500_probes.append(f"{probe_name} -> HTTP {resp.status_code}")
            if unexpected_ok:
                unexpected_accepts.append(f"{probe_name} -> HTTP {resp.status_code}")

            # Stop early if critical auth anomaly or repeated server errors occur
            if unexpected_ok:
                break

    if leaked_engines:
        result.findings.append(
            Finding(
                finding_code="SQL-ERROR-DISCLOSURE",
                module="sql_safety",
                category="SQL Injection Prevention",
                severity=Severity.CRITICAL,
                title="Database Syntax/Driver Error Exposed on Harmless Special-Character Input",
                target=result.tested_url,
                description=(
                    "Submitting harmless quote/delimiter characters to the login handler caused the server "
                    "to return database error details, strongly indicating unparameterized query construction "
                    "and verbose error handling."
                ),
                evidence="; ".join(leaked_engines[:3]),
                remediation=(
                    "Use parameterized queries / prepared statements for all credential lookups, apply strict "
                    "server-side input allowlists, and return generic authentication failure messages without DB errors."
                ),
                reference="CWE-89: SQL Injection / CWE-209: Error Message Information Exposure",
            )
        )

    if server_500_probes:
        result.findings.append(
            Finding(
                finding_code="SQL-UNHANDLED-500",
                module="sql_safety",
                category="Input Validation",
                severity=Severity.HIGH,
                title="Unhandled Server Exception (HTTP 500 / Stack Trace) on Benign Input Probe",
                target=result.tested_url,
                description=(
                    "Harmless special-character or boundary inputs triggered an unhandled HTTP 500 error or "
                    "stack trace rather than clean client rejection (HTTP 400/401/422)."
                ),
                evidence="; ".join(server_500_probes[:4]),
                remediation=(
                    "Enforce strict server-side schema/length validation, catch parsing exceptions cleanly, and "
                    "use parameterized database APIs."
                ),
                reference="CWE-20: Improper Input Validation",
            )
        )

    if unexpected_accepts:
        result.findings.append(
            Finding(
                finding_code="SQL-UNEXPECTED-AUTH-BEHAVIOR",
                module="sql_safety",
                category="SQL Injection Prevention",
                severity=Severity.CRITICAL,
                title="Anomalous Authentication Acceptance on Malformed Input Probe",
                target=result.tested_url,
                description=(
                    "A harmless malformed username probe produced an apparent authenticated session or success "
                    "response instead of rejecting invalid credentials."
                ),
                evidence="; ".join(unexpected_accepts),
                remediation="Audit authentication verification and query parameterization logic immediately.",
                reference="CWE-89 / CWE-287",
            )
        )

    if not result.findings and result.probes_run > 0:
        statuses = sorted({o.status_code for o in result.observations if o.status_code is not None})
        result.findings.append(
            Finding(
                finding_code="SQL-INPUT-VALIDATION-OK",
                module="sql_safety",
                category="SQL Injection Prevention",
                severity=Severity.INFO,
                title="Login Endpoint Handled Harmless Input Probes Safely Without SQL Error Leakage",
                target=result.tested_url,
                description=(
                    f"Executed {result.probes_run} harmless syntactic and boundary input validation probes. "
                    "No SQL error leakage, HTTP 500 exceptions, or anomalous auth acceptances were observed."
                ),
                evidence=f"Endpoint={result.tested_url} (mode={mode}), Observed statuses={statuses}",
                remediation="Continue enforcing parameterized database queries and strict server-side input validation.",
            )
        )

    return result.findings, result
