"""RTSP protocol configuration, authentication, session, and transport security auditor."""

from __future__ import annotations

import socket
import time
from dataclasses import dataclass, field
from typing import Any

from config import AuditorConfig
from modules.authentication import (
    evaluate_challenge_configuration,
    parse_www_authenticate,
    send_rtsp_request,
)
from modules.rate_limit import RateLimitSummary, assess_rtsp_rate_limit
from modules.reporting import (
    BudgetExceededError,
    Finding,
    RequestBudget,
    Severity,
    build_base_url,
    redact_sensitive,
)

_RISKY_RTSP_METHODS = frozenset({"RECORD", "ANNOUNCE", "SET_PARAMETER", "REDIRECT"})


@dataclass
class RtspAuditResult:
    """Structured telemetry and findings from an RTSP security audit."""

    port_open: bool = False
    connect_latency_ms: float | None = None
    server_banner: str = ""
    public_methods: list[str] = field(default_factory=list)
    auth_scheme: str = "Unknown"
    unauthenticated_paths: list[str] = field(default_factory=list)
    idle_timeout_enforced: bool | None = None
    findings: list[Finding] = field(default_factory=list)


def _probe_tcp(host: str, port: int, timeout: float) -> tuple[bool, float | None]:
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, round((time.perf_counter() - start) * 1000.0, 2)
    except OSError:
        return False, None


def _check_partial_request_timeout(
    config: AuditorConfig,
    budget: RequestBudget,
) -> tuple[bool | None, float]:
    """Send an incomplete RTSP request and observe if the server closes idle sockets."""
    if budget.remaining <= 0:
        return None, 0.0
    budget.consume("RTSP partial-header timeout check")

    wait_cap = min(config.timeout_seconds, 2.0)
    uri = f"{build_base_url('rtsp', config.target_host, config.rtsp_port)}/"
    partial_msg = f"OPTIONS {uri} RTSP/1.0\r\nCSeq: 1\r\n".encode("utf-8")

    start = time.perf_counter()
    try:
        with socket.create_connection(
            (config.target_host, config.rtsp_port),
            timeout=wait_cap,
        ) as sock:
            sock.settimeout(wait_cap)
            sock.sendall(partial_msg)
            try:
                data = sock.recv(1024)
                elapsed = (time.perf_counter() - start) * 1000.0
                # Server closed or responded with error cleanly (e.g. 400/408)
                if data == b"" or b"400" in data or b"408" in data:
                    return True, round(elapsed, 2)
                return False, round(elapsed, 2)
            except (socket.timeout, TimeoutError):
                elapsed = (time.perf_counter() - start) * 1000.0
                return False, round(elapsed, 2)
    except OSError:
        elapsed = (time.perf_counter() - start) * 1000.0
        return True, round(elapsed, 2)


def _inspect_session_header_value(
    session_hdr: str,
    target_rtsp: str,
) -> list[Finding]:
    """Inspect an RTSP Session header for weak length/sequential IDs or missing timeout."""
    findings: list[Finding] = []
    if not session_hdr:
        return findings

    parts = [p.strip() for p in session_hdr.split(";") if p.strip()]
    sess_id = parts[0] if parts else ""
    has_timeout = any(p.lower().startswith("timeout=") for p in parts[1:])

    if sess_id and (len(sess_id) < 8 or sess_id.isdigit()):
        findings.append(
            Finding(
                finding_code="RTSP-WEAK-SESSION-ID",
                module="rtsp_audit",
                category="RTSP Session Management",
                severity=Severity.MEDIUM,
                title="Predictable or Short RTSP Session Identifier Observed",
                target=target_rtsp,
                description=(
                    "Observed RTSP Session header uses a short or purely numeric identifier, "
                    "making session hijacking/guessing easier on shared segments."
                ),
                evidence=f"Session: [REDACTED] (length={len(sess_id)}, numeric_only={sess_id.isdigit()})",
                remediation="Use cryptographically random RTSP session identifiers of at least 64-128 bits.",
                reference="CWE-330: Use of Insufficiently Random Values",
            )
        )

    if not has_timeout:
        findings.append(
            Finding(
                finding_code="RTSP-SESSION-NO-TIMEOUT",
                module="rtsp_audit",
                category="RTSP Session Management",
                severity=Severity.LOW,
                title="RTSP Session Header Omits Explicit Timeout Parameter",
                target=target_rtsp,
                description="RTSP Session header did not declare an explicit ';timeout=' attribute.",
                evidence=f"Session: [REDACTED] ({'; '.join(parts[1:]) or 'no timeout parameter'})",
                remediation="Enforce bounded RTSP session idle timeouts (typically 30-60 seconds).",
                reference="RFC 2326 Section 12.37",
            )
        )
    return findings


def run_rtsp_audit(
    config: AuditorConfig,
    budget: RequestBudget | None = None,
    *,
    include_rate_limit: bool = True,
) -> tuple[list[Finding], RtspAuditResult]:
    """Run comprehensive defensive RTSP security assessment."""
    validation = config.validate_target()
    active_budget = budget or RequestBudget(
        max_requests=config.max_requests,
        delay_seconds=config.request_delay_seconds,
    )
    result = RtspAuditResult()
    profile = config.get_profile()
    base_rtsp = build_base_url("rtsp", config.target_host, config.rtsp_port)

    if config.dry_run:
        result.findings.append(
            Finding(
                finding_code="RTSP-DRY-RUN",
                module="rtsp_audit",
                category="Dry-Run",
                severity=Severity.INFO,
                title="RTSP Security Audit Dry-Run Plan",
                target=base_rtsp,
                description=(
                    "Dry-run mode enabled; no RTSP sockets were opened. Planned checks include TCP port "
                    "availability, OPTIONS inspection, unauthenticated DESCRIBE/SETUP access checks, "
                    "Basic/Digest config inspection, session handling, timeout hygiene, and plaintext risk."
                ),
                evidence=(
                    f"Target={config.target_host} ({', '.join(validation.resolved_ips)}), "
                    f"Port={config.rtsp_port}, Profile={profile.key}, Paths={', '.join(profile.rtsp_paths)}"
                ),
                remediation="Disable dry-run after confirming laboratory authorization to execute RTSP checks.",
            )
        )
        return result.findings, result

    result.port_open, result.connect_latency_ms = _probe_tcp(
        config.target_host, config.rtsp_port, config.timeout_seconds
    )
    if not result.port_open:
        result.findings.append(
            Finding(
                finding_code="RTSP-PORT-CLOSED",
                module="rtsp_audit",
                category="Availability",
                severity=Severity.INFO,
                title=f"RTSP Port {config.rtsp_port} Is Not Reachable",
                target=base_rtsp,
                description="TCP connection to the configured RTSP port was refused or timed out.",
                evidence=f"TCP {config.target_host}:{config.rtsp_port} unreachable.",
                remediation="Confirm RTSP service status and port number if RTSP streaming is enabled.",
            )
        )
        return result.findings, result

    # 1. RTSP OPTIONS inspection
    try:
        opt_resp = send_rtsp_request(config, "OPTIONS", "/", cseq=1, budget=active_budget)
        result.server_banner = opt_resp.headers.get("server", "")
        result.public_methods = opt_resp.public_methods

        if result.server_banner:
            result.findings.append(
                Finding(
                    finding_code="RTSP-BANNER-INFO",
                    module="rtsp_audit",
                    category="Information Disclosure",
                    severity=Severity.LOW
                    if any(ch.isdigit() for ch in result.server_banner)
                    else Severity.INFO,
                    title="RTSP Server Banner Identified",
                    target=base_rtsp,
                    description="RTSP OPTIONS response disclosed server/firmware identification string.",
                    evidence=f"Server: {result.server_banner}; Public: {', '.join(result.public_methods) or '<none>'}",
                    remediation="Minimize server version banners where camera firmware allows.",
                    reference="CWE-200",
                )
            )

        risky_exposed = sorted(_RISKY_RTSP_METHODS.intersection(result.public_methods))
        if risky_exposed:
            result.findings.append(
                Finding(
                    finding_code="RTSP-EXCESSIVE-METHODS",
                    module="rtsp_audit",
                    category="RTSP Configuration",
                    severity=Severity.MEDIUM,
                    title=f"RTSP Advertises State-Changing/Write Methods ({', '.join(risky_exposed)})",
                    target=base_rtsp,
                    description=(
                        "RTSP Public header lists methods beyond read-only playback (OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN). "
                        "Verify these methods are strictly authenticated and required."
                    ),
                    evidence=f"Public: {', '.join(result.public_methods)}",
                    remediation="Disable unneeded RTSP write/control methods such as RECORD, ANNOUNCE, or SET_PARAMETER.",
                    reference="RFC 2326",
                )
            )
    except (OSError, ValueError, BudgetExceededError) as exc:
        result.findings.append(
            Finding(
                finding_code="RTSP-OPTIONS-ERROR",
                module="rtsp_audit",
                category="RTSP Protocol",
                severity=Severity.LOW,
                title="RTSP OPTIONS Probe Failed or Returned Non-Standard Response",
                target=base_rtsp,
                description="Unable to parse a standard RTSP/1.0 response to OPTIONS.",
                evidence=redact_sensitive(str(exc)),
                remediation="Verify that the port serves standard RTSP/1.0 traffic.",
            )
        )

    # 2. Unauthorized access protection & authentication mechanism inspection on DESCRIBE
    auth_inspected = False
    cseq = 2
    for rtsp_path in profile.rtsp_paths:
        if active_budget.remaining <= 0:
            break
        target_uri = f"{base_rtsp}{rtsp_path}"
        try:
            desc_resp = send_rtsp_request(
                config, "DESCRIBE", rtsp_path, cseq=cseq, budget=active_budget
            )
            cseq += 1
        except (OSError, ValueError, BudgetExceededError):
            continue

        if "session" in desc_resp.headers:
            result.findings.extend(
                _inspect_session_header_value(desc_resp.headers["session"], target_uri)
            )

        if desc_resp.status_code == 200:
            result.unauthenticated_paths.append(rtsp_path)
            result.auth_scheme = "None (Unauthenticated)"
            result.findings.append(
                Finding(
                    finding_code="RTSP-UNAUTHENTICATED-STREAM",
                    module="rtsp_audit",
                    category="RTSP Access Control",
                    severity=Severity.CRITICAL,
                    title=f"Unauthenticated RTSP Stream Access Permitted ({rtsp_path})",
                    target=target_uri,
                    description=(
                        "RTSP DESCRIBE succeeded with 200 OK without authentication, allowing any reachable "
                        "client to inspect stream SDP descriptors and request video playback."
                    ),
                    evidence=f"DESCRIBE {rtsp_path} -> 200 OK (Content-Type={desc_resp.headers.get('content-type', 'unknown')})",
                    remediation="Enable RTSP Digest authentication immediately and disable guest/anonymous RTSP access.",
                    reference="CWE-306: Missing Authentication for Critical Function",
                )
            )
            break

        if desc_resp.status_code == 401 and desc_resp.www_authenticate and not auth_inspected:
            auth_inspected = True
            scheme, _ = parse_www_authenticate(desc_resp.www_authenticate)
            result.auth_scheme = scheme

            second_hdr = None
            if scheme == "Digest" and active_budget.remaining > 0:
                try:
                    desc_resp2 = send_rtsp_request(
                        config, "DESCRIBE", rtsp_path, cseq=cseq, budget=active_budget
                    )
                    cseq += 1
                    second_hdr = desc_resp2.www_authenticate
                except (OSError, ValueError, BudgetExceededError):
                    second_hdr = None

            result.findings.extend(
                evaluate_challenge_configuration(
                    "RTSP",
                    target_uri,
                    desc_resp.www_authenticate,
                    is_encrypted_transport=False,
                    second_www_authenticate=second_hdr,
                )
            )
            break

    # 3. Plaintext credential / transport risk assessment
    if result.auth_scheme == "Digest":
        result.findings.append(
            Finding(
                finding_code="RTSP-PLAINTEXT-TRANSPORT",
                module="rtsp_audit",
                category="Transport Security",
                severity=Severity.MEDIUM,
                title="RTSP Operates Over Unencrypted Plaintext TCP (rtsp://)",
                target=base_rtsp,
                description=(
                    "While Digest hashing avoids sending raw passwords, standard RTSP over TCP leaves "
                    "usernames, Digest challenges, session IDs, SDP media attributes, and video control traffic unencrypted."
                ),
                evidence=f"RTSP port {config.rtsp_port} communicates over plaintext TCP without TLS (RTSPS).",
                remediation=(
                    "Enable RTSPS (RTSP over TLS) if supported by firmware, or isolate cameras on a dedicated "
                    "encrypted VLAN / VPN tunnel to the NVR."
                ),
                reference="CWE-319: Cleartext Transmission of Sensitive Information",
            )
        )

    # 4. RTSP session handling & unauthenticated control method check
    if active_budget.remaining > 0:
        check_path = profile.rtsp_paths[0] if profile.rtsp_paths else "/"
        try:
            sess_resp = send_rtsp_request(
                config,
                "GET_PARAMETER",
                check_path,
                cseq=cseq,
                headers={"Session": "999999999"},
                budget=active_budget,
            )
            cseq += 1
            if sess_resp.status_code == 454:
                result.findings.append(
                    Finding(
                        finding_code="RTSP-UNAUTH-SESSION-PROBE",
                        module="rtsp_audit",
                        category="RTSP Session Management",
                        severity=Severity.MEDIUM,
                        title="RTSP Processes Session Lookup Before Authentication Check",
                        target=f"{base_rtsp}{check_path}",
                        description=(
                            "An unauthenticated GET_PARAMETER request with a fabricated Session header returned "
                            "454 Session Not Found instead of 401 Unauthorized, permitting unauthenticated session probing."
                        ),
                        evidence="GET_PARAMETER with fabricated Session -> 454 Session Not Found (expected 401).",
                        remediation="Enforce authentication validation before inspecting or acting on RTSP Session IDs.",
                        reference="CWE-287: Improper Authentication",
                    )
                )
            elif "session" in sess_resp.headers:
                result.findings.extend(
                    _inspect_session_header_value(
                        sess_resp.headers["session"], f"{base_rtsp}{check_path}"
                    )
                )
        except (OSError, ValueError, BudgetExceededError):
            pass

    # 5. Unauthenticated SETUP check (verify stream setup cannot proceed without auth)
    if active_budget.remaining > 0 and not result.unauthenticated_paths:
        check_path = profile.rtsp_paths[0] if profile.rtsp_paths else "/"
        try:
            setup_resp = send_rtsp_request(
                config,
                "SETUP",
                check_path,
                cseq=cseq,
                headers={"Transport": "RTP/AVP;unicast;client_port=50000-50001"},
                budget=active_budget,
            )
            cseq += 1
            if setup_resp.status_code == 200:
                result.findings.append(
                    Finding(
                        finding_code="RTSP-UNAUTH-SETUP",
                        module="rtsp_audit",
                        category="RTSP Access Control",
                        severity=Severity.CRITICAL,
                        title="RTSP SETUP Permitted Without Authentication",
                        target=f"{base_rtsp}{check_path}",
                        description="RTSP SETUP created a transport session without authentication.",
                        evidence=f"SETUP {check_path} -> 200 OK",
                        remediation="Require authentication across all RTSP session lifecycle methods (DESCRIBE, SETUP, PLAY).",
                        reference="CWE-306",
                    )
                )
            elif "session" in setup_resp.headers:
                result.findings.extend(
                    _inspect_session_header_value(
                        setup_resp.headers["session"], f"{base_rtsp}{check_path}"
                    )
                )
        except (OSError, ValueError, BudgetExceededError):
            pass

    # 6. RTSP connection timeout check
    timeout_enforced, elapsed_ms = _check_partial_request_timeout(config, active_budget)
    result.idle_timeout_enforced = timeout_enforced
    if timeout_enforced is False:
        result.findings.append(
            Finding(
                finding_code="RTSP-SLOW-CLIENT-TIMEOUT",
                module="rtsp_audit",
                category="RTSP Availability",
                severity=Severity.LOW,
                title="RTSP Server Kept Incomplete Request Socket Open Beyond Probe Window",
                target=base_rtsp,
                description=(
                    "An incomplete RTSP request socket remained open past the bounded probe window, "
                    "indicating possible susceptibility to slow-client connection exhaustion if max-connections is small."
                ),
                evidence=f"Partial RTSP header held open for >={elapsed_ms} ms without 400/408 disconnect.",
                remediation="Configure aggressive RTSP header-read timeouts (e.g., 5s) and per-IP connection limits.",
                reference="CWE-400: Uncontrolled Resource Consumption",
            )
        )

    # 7. Optional integrated RTSP authentication rate-limit verification
    if include_rate_limit and active_budget.remaining > 1:
        rl_summary = RateLimitSummary()
        assess_rtsp_rate_limit(config, active_budget, rl_summary)
        result.findings.extend(rl_summary.findings)

    return result.findings, result
