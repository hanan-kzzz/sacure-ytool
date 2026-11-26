"""Defensive brute-force resistance, rate-limit, and account-lockout assessment."""

from __future__ import annotations

import socket
import uuid
from dataclasses import dataclass, field
from typing import Any

import requests

from config import AuditorConfig, HARD_MAX_AUTH_CHECKS
from modules.authentication import (
    SafeHttpClient,
    build_synthetic_basic_header,
    build_synthetic_digest_header,
    discover_http_login_endpoint,
    parse_www_authenticate,
    send_rtsp_request,
)
from modules.reporting import (
    BudgetExceededError,
    Finding,
    RequestBudget,
    Severity,
    build_base_url,
    redact_sensitive,
)


@dataclass
class AttemptRecord:
    """Telemetry recorded for a single defensive authentication check."""

    attempt: int
    protocol: str
    status_code: int | None
    elapsed_ms: float
    throttled: bool = False
    locked_out: bool = False
    note: str = ""


@dataclass
class RateLimitSummary:
    """Aggregated telemetry and findings from HTTP and RTSP rate-limit checks."""

    http_attempts: list[AttemptRecord] = field(default_factory=list)
    rtsp_attempts: list[AttemptRecord] = field(default_factory=list)
    http_throttled: bool = False
    http_lockout: bool = False
    rtsp_throttled: bool = False
    rtsp_lockout: bool = False
    stopped_early_reason: str = ""
    findings: list[Finding] = field(default_factory=list)


def _port_open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _detect_lockout_keyword(text: str, keywords: tuple[str, ...]) -> str | None:
    lowered = text.lower()
    for kw in keywords:
        if kw in lowered:
            return kw
    return None


def _latency_stats(records: list[AttemptRecord]) -> tuple[float, float, float, bool]:
    """Return (min_ms, avg_ms, max_ms, progressive_slowdown_detected)."""
    times = [r.elapsed_ms for r in records if r.elapsed_ms > 0]
    if not times:
        return 0.0, 0.0, 0.0, False
    min_t = min(times)
    avg_t = sum(times) / len(times)
    max_t = max(times)
    slowdown = len(times) >= 3 and times[-1] >= max(times[0] * 2.5, times[0] + 400.0)
    return round(min_t, 2), round(avg_t, 2), round(max_t, 2), slowdown


def assess_http_rate_limit(
    config: AuditorConfig,
    budget: RequestBudget,
    summary: RateLimitSummary,
) -> None:
    """Test HTTP authentication rate limiting and lockout with synthetic invalid probes."""
    profile = config.get_profile()
    scheme: str | None = None
    port: int | None = None

    if _port_open(config.target_host, config.https_port, config.timeout_seconds):
        scheme, port = "https", config.https_port
    elif _port_open(config.target_host, config.http_port, config.timeout_seconds):
        scheme, port = "http", config.http_port

    if scheme is None or port is None:
        return

    base_url = build_base_url(scheme, config.target_host, port)
    checks_cap = min(config.max_auth_checks, HARD_MAX_AUTH_CHECKS)
    run_tag = uuid.uuid4().hex[:8]

    with SafeHttpClient(config, budget=budget) as client:
        target_url, auth_mode, initial_challenge = discover_http_login_endpoint(
            client, config, base_url
        )
        prior_status: int | None = None

        for attempt in range(1, checks_cap + 1):
            if budget.remaining <= 0:
                summary.stopped_early_reason = "Audit request budget exhausted."
                break

            # Synthetic non-password token strictly for failed-auth rate-limit verification
            synthetic_probe = f"invalid-audit-probe-{run_tag}-{attempt}"
            req_headers: dict[str, str] = {}
            req_data: dict[str, str] | None = None
            req_json: dict[str, str] | None = None
            method = "GET" if auth_mode in {"digest", "basic"} else "POST"

            if auth_mode == "digest":
                challenge_hdr = initial_challenge
                if attempt > 1 and budget.remaining > 1:
                    try:
                        c_resp, _ = client.request("GET", target_url)
                        challenge_hdr = c_resp.headers.get("WWW-Authenticate", challenge_hdr)
                    except (requests.RequestException, BudgetExceededError):
                        pass
                _, parsed_digest = parse_www_authenticate(challenge_hdr)
                if parsed_digest is not None:
                    from urllib.parse import urlparse

                    req_path = urlparse(target_url).path or "/"
                    req_headers["Authorization"] = build_synthetic_digest_header(
                        parsed_digest, config.test_username, synthetic_probe, "GET", req_path
                    )
            elif auth_mode == "basic":
                req_headers["Authorization"] = build_synthetic_basic_header(
                    config.test_username, synthetic_probe
                )
            elif auth_mode == "json":
                req_json = {
                    profile.form_username_field: config.test_username,
                    profile.form_password_field: synthetic_probe,
                }
            else:
                req_data = {
                    profile.form_username_field: config.test_username,
                    profile.form_password_field: synthetic_probe,
                }

            try:
                resp, elapsed_ms = client.request(
                    method,
                    target_url,
                    headers=req_headers or None,
                    data=req_data,
                    json_body=req_json,
                )
            except BudgetExceededError:
                summary.stopped_early_reason = "Audit request budget reached."
                break
            except requests.RequestException as exc:
                summary.http_attempts.append(
                    AttemptRecord(
                        attempt=attempt,
                        protocol=scheme.upper(),
                        status_code=None,
                        elapsed_ms=0.0,
                        throttled=True,
                        note=f"Connection terminated/timed out: {redact_sensitive(str(exc))}",
                    )
                )
                summary.http_throttled = True
                summary.stopped_early_reason = "Connection reset/refused during auth probes."
                break

            lock_kw = _detect_lockout_keyword(resp.text, profile.lockout_keywords)
            has_retry_after = "Retry-After" in resp.headers
            has_ratelimit_hdr = any(
                h.lower().startswith("x-ratelimit") for h in resp.headers
            )

            is_throttled = resp.status_code == 429 or has_retry_after
            is_locked = (
                resp.status_code == 423
                or (resp.status_code == 403 and prior_status == 401)
                or lock_kw is not None
            )

            note_parts: list[str] = [f"HTTP {resp.status_code}"]
            if has_retry_after:
                note_parts.append(f"Retry-After={resp.headers['Retry-After']}")
            if has_ratelimit_hdr:
                note_parts.append("X-RateLimit header present")
            if lock_kw:
                note_parts.append(f"lockout keyword='{lock_kw}'")

            record = AttemptRecord(
                attempt=attempt,
                protocol=scheme.upper(),
                status_code=resp.status_code,
                elapsed_ms=round(elapsed_ms, 2),
                throttled=is_throttled,
                locked_out=is_locked,
                note="; ".join(note_parts),
            )
            summary.http_attempts.append(record)
            prior_status = resp.status_code

            if is_throttled:
                summary.http_throttled = True
            if is_locked:
                summary.http_lockout = True

            if is_throttled or is_locked:
                summary.stopped_early_reason = (
                    f"Stopped immediately at attempt {attempt}: {record.note}"
                )
                break

            if resp.status_code == 200 and auth_mode in {"digest", "basic"}:
                summary.stopped_early_reason = (
                    f"Stopped immediately at attempt {attempt}: unexpected HTTP 200 on synthetic invalid token."
                )
                summary.findings.append(
                    Finding(
                        finding_code="RATE-HTTP-UNEXPECTED-200",
                        module="rate_limit",
                        category="Authentication Resilience",
                        severity=Severity.CRITICAL,
                        title="Endpoint Accepted Invalid Synthetic Probe Without Rejection",
                        target=target_url,
                        description="Target returned HTTP 200 when presented with a synthetic invalid authentication probe.",
                        evidence=f"Attempt {attempt} ({auth_mode}) returned HTTP 200.",
                        remediation="Inspect authentication enforcement logic immediately.",
                    )
                )
                break

    if not summary.http_attempts:
        return

    min_t, avg_t, max_t, slowdown = _latency_stats(summary.http_attempts)
    timing_evidence = (
        f"Attempts={len(summary.http_attempts)}/{checks_cap}, User={config.test_username}, "
        f"Latency(min/avg/max)={min_t}/{avg_t}/{max_t} ms"
    )

    if summary.http_lockout or summary.http_throttled:
        summary.findings.append(
            Finding(
                finding_code="RATE-HTTP-PROTECTED",
                module="rate_limit",
                category="Brute-Force Resistance",
                severity=Severity.INFO,
                title="HTTP Login Rate-Limiting / Account Lockout Detected",
                target=target_url,
                description=(
                    "The HTTP authentication endpoint enforced throttling or temporary lockout "
                    "after repeated invalid authentication checks on the single test account."
                ),
                evidence=f"{timing_evidence}; Trigger: {summary.stopped_early_reason}",
                remediation="Maintain temporary lockout/throttling thresholds and verify Retry-After headers and audit logging.",
            )
        )
    elif slowdown:
        summary.findings.append(
            Finding(
                finding_code="RATE-HTTP-DELAY-ONLY",
                module="rate_limit",
                category="Brute-Force Resistance",
                severity=Severity.LOW,
                title="HTTP Authentication Applies Progressive Delay Without Explicit Lockout",
                target=target_url,
                description="Response latency increased significantly across failed checks, but no HTTP 429 or lockout response was triggered.",
                evidence=timing_evidence,
                remediation="Complement progressive backoff with explicit HTTP 429 rate-limiting and temporary account lockout.",
                reference="OWASP Authentication Cheat Sheet",
            )
        )
    else:
        summary.findings.append(
            Finding(
                finding_code="RATE-HTTP-MISSING",
                module="rate_limit",
                category="Brute-Force Resistance",
                severity=Severity.HIGH,
                title="Missing HTTP Login Rate-Limiting and Account Lockout",
                target=target_url,
                description=(
                    f"All {len(summary.http_attempts)} consecutive failed authentication checks for test account "
                    f"'{config.test_username}' received uniform non-throttled responses with no lockout or backoff."
                ),
                evidence=f"{timing_evidence}; Statuses={[r.status_code for r in summary.http_attempts]}",
                remediation=(
                    "Implement IP and per-account rate limiting (HTTP 429 + Retry-After), exponential backoff, "
                    "and temporary account lockout after 5 failed attempts."
                ),
                reference="CWE-307: Improper Restriction of Excessive Authentication Attempts",
            )
        )


def assess_rtsp_rate_limit(
    config: AuditorConfig,
    budget: RequestBudget,
    summary: RateLimitSummary,
) -> None:
    """Test RTSP authentication rate limiting with synthetic invalid probes."""
    if not _port_open(config.target_host, config.rtsp_port, config.timeout_seconds):
        return

    profile = config.get_profile()
    rtsp_path = profile.rtsp_paths[0] if profile.rtsp_paths else "/"
    target_rtsp = f"rtsp://{config.target_host}:{config.rtsp_port}{rtsp_path}"
    checks_cap = min(config.max_auth_checks, HARD_MAX_AUTH_CHECKS)
    run_tag = uuid.uuid4().hex[:8]
    cseq = 1

    # Inspect initial challenge on DESCRIBE
    try:
        probe = send_rtsp_request(config, "DESCRIBE", rtsp_path, cseq=cseq, budget=budget)
        cseq += 1
    except (OSError, ValueError, BudgetExceededError):
        return

    if probe.status_code == 200:
        # Unauthenticated stream exposure is already flagged by auth/rtsp audit
        return

    scheme, digest_chal = parse_www_authenticate(probe.www_authenticate)
    if scheme not in {"Digest", "Basic"}:
        return

    uri = f"rtsp://{config.target_host}:{config.rtsp_port}{rtsp_path}"

    for attempt in range(1, checks_cap + 1):
        if budget.remaining <= 0:
            break

        synthetic_probe = f"invalid-audit-probe-{run_tag}-{attempt}"
        auth_header = ""
        if scheme == "Digest" and digest_chal is not None:
            auth_header = build_synthetic_digest_header(
                digest_chal, config.test_username, synthetic_probe, "DESCRIBE", uri
            )
        else:
            auth_header = build_synthetic_basic_header(config.test_username, synthetic_probe)

        try:
            resp = send_rtsp_request(
                config,
                "DESCRIBE",
                rtsp_path,
                cseq=cseq,
                headers={"Authorization": auth_header},
                budget=budget,
            )
            cseq += 1
        except BudgetExceededError:
            break
        except (OSError, ValueError) as exc:
            summary.rtsp_attempts.append(
                AttemptRecord(
                    attempt=attempt,
                    protocol="RTSP",
                    status_code=None,
                    elapsed_ms=0.0,
                    throttled=True,
                    note=f"RTSP connection dropped/blocked: {redact_sensitive(str(exc))}",
                )
            )
            summary.rtsp_throttled = True
            break

        # Update digest challenge if server issued a fresh nonce
        if resp.www_authenticate:
            new_scheme, new_chal = parse_www_authenticate(resp.www_authenticate)
            if new_scheme == "Digest" and new_chal is not None:
                digest_chal = new_chal

        lock_kw = _detect_lockout_keyword(
            f"{resp.reason_phrase} {resp.body}", profile.lockout_keywords
        )
        is_throttled = resp.status_code == 429 or "retry-after" in resp.headers
        is_locked = resp.status_code == 403 or lock_kw is not None

        summary.rtsp_attempts.append(
            AttemptRecord(
                attempt=attempt,
                protocol="RTSP",
                status_code=resp.status_code,
                elapsed_ms=round(resp.elapsed_ms, 2),
                throttled=is_throttled,
                locked_out=is_locked,
                note=f"RTSP {resp.status_code} {resp.reason_phrase}",
            )
        )

        if is_throttled:
            summary.rtsp_throttled = True
        if is_locked:
            summary.rtsp_lockout = True
        if is_throttled or is_locked:
            break

    if not summary.rtsp_attempts:
        return

    min_t, avg_t, max_t, slowdown = _latency_stats(summary.rtsp_attempts)
    timing_evidence = (
        f"Attempts={len(summary.rtsp_attempts)}/{checks_cap}, User={config.test_username}, "
        f"Latency(min/avg/max)={min_t}/{avg_t}/{max_t} ms"
    )

    if summary.rtsp_throttled or summary.rtsp_lockout:
        summary.findings.append(
            Finding(
                finding_code="RATE-RTSP-PROTECTED",
                module="rate_limit",
                category="RTSP Brute-Force Resistance",
                severity=Severity.INFO,
                title="RTSP Authentication Enforces Rate-Limiting / Lockout",
                target=target_rtsp,
                description="RTSP endpoint throttled or locked repeated invalid authentication probes.",
                evidence=f"{timing_evidence}; Statuses={[r.status_code for r in summary.rtsp_attempts]}",
                remediation="Maintain RTSP authentication throttling and monitor failed RTSP connection spikes.",
            )
        )
    elif slowdown:
        summary.findings.append(
            Finding(
                finding_code="RATE-RTSP-DELAY-ONLY",
                module="rate_limit",
                category="RTSP Brute-Force Resistance",
                severity=Severity.LOW,
                title="RTSP Authentication Applies Delay Without Explicit Lockout",
                target=target_rtsp,
                description="RTSP authentication slowed down across attempts without returning 429/403 lockout.",
                evidence=timing_evidence,
                remediation="Combine delay with explicit temporary IP/account lockout on RTSP authentication failures.",
            )
        )
    else:
        summary.findings.append(
            Finding(
                finding_code="RATE-RTSP-MISSING",
                module="rate_limit",
                category="RTSP Brute-Force Resistance",
                severity=Severity.HIGH,
                title="Missing RTSP Authentication Rate-Limiting",
                target=target_rtsp,
                description=(
                    f"All {len(summary.rtsp_attempts)} invalid RTSP authentication probes on '{config.test_username}' "
                    "were processed uniformly without throttling, lockout, or backoff."
                ),
                evidence=f"{timing_evidence}; Statuses={[r.status_code for r in summary.rtsp_attempts]}",
                remediation=(
                    "Enable camera authentication lockout (e.g., Hikvision Illegal Login Lock) and enforce "
                    "firewall/network rate-limiting on TCP port 554."
                ),
                reference="CWE-307: Improper Restriction of Excessive Authentication Attempts",
            )
        )


def run_rate_limit_assessment(
    config: AuditorConfig,
    budget: RequestBudget | None = None,
) -> tuple[list[Finding], RateLimitSummary]:
    """Run Menu Option 5: HTTP and RTSP brute-force resistance assessment."""
    validation = config.validate_target()
    active_budget = budget or RequestBudget(
        max_requests=config.max_requests,
        delay_seconds=config.request_delay_seconds,
    )
    summary = RateLimitSummary()

    if config.dry_run:
        summary.findings.append(
            Finding(
                finding_code="RATE-DRY-RUN",
                module="rate_limit",
                category="Dry-Run",
                severity=Severity.INFO,
                title="Rate-Limit & Lockout Assessment Dry-Run Plan",
                target=config.target_host,
                description=(
                    f"Dry-run mode active; would execute up to {min(config.max_auth_checks, HARD_MAX_AUTH_CHECKS)} "
                    f"synthetic invalid auth probes against single test account '{config.test_username}'."
                ),
                evidence=(
                    f"Target={config.target_host} ({', '.join(validation.resolved_ips)}), "
                    f"MaxAuthChecks={config.max_auth_checks}, HTTP={config.http_port}, RTSP={config.rtsp_port}"
                ),
                remediation="Run without --dry-run after confirming authorization to execute live checks.",
            )
        )
        return summary.findings, summary

    assess_http_rate_limit(config, active_budget, summary)
    assess_rtsp_rate_limit(config, active_budget, summary)

    if not summary.findings:
        summary.findings.append(
            Finding(
                finding_code="RATE-NO-AUTH-ENDPOINT",
                module="rate_limit",
                category="Brute-Force Resistance",
                severity=Severity.INFO,
                title="No Reachable Authenticated HTTP/RTSP Endpoints Found for Rate-Limit Probe",
                target=config.target_host,
                description="Neither HTTP/HTTPS nor RTSP presented a testable authenticated endpoint.",
                evidence=f"HTTP:{config.http_port}, HTTPS:{config.https_port}, RTSP:{config.rtsp_port}",
                remediation="Verify target device profile and open ports in Configuration.",
            )
        )

    return summary.findings, summary
