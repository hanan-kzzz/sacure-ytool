"""HTTP and HTTPS security assessment module for CCTV web interfaces."""

from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import requests

from config import AuditorConfig
from modules.authentication import (
    SafeHttpClient,
    evaluate_challenge_configuration,
    evaluate_login_form_html,
    parse_www_authenticate,
    scan_exposed_credentials,
)
from modules.reporting import (
    BudgetExceededError,
    Finding,
    RequestBudget,
    Severity,
    build_base_url,
    redact_sensitive,
)
from modules.security_headers import (
    analyze_headers_and_cookies,
    extract_set_cookie_headers,
)

_WEAK_TLS_VERSIONS = frozenset({"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"})
_WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "ANON")


@dataclass
class TlsInspectionResult:
    """TLS handshake, cipher, and certificate verification summary."""

    reachable: bool
    tls_version: str = ""
    cipher_name: str = ""
    cipher_bits: int = 0
    verified: bool = False
    verify_error: str = ""
    subject_cn: str = ""
    issuer_cn: str = ""
    not_after: str = ""


@dataclass
class HttpAuditResult:
    """Structured result from an HTTP/HTTPS audit run."""

    http_open: bool = False
    https_open: bool = False
    http_latency_ms: float | None = None
    https_latency_ms: float | None = None
    tls: TlsInspectionResult | None = None
    discovered_endpoints: list[dict[str, Any]] = field(default_factory=list)
    auth_mechanisms: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


def _probe_tcp_port(host: str, port: int, timeout: float) -> tuple[bool, float | None]:
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            elapsed = (time.perf_counter() - start) * 1000.0
            return True, round(elapsed, 2)
    except OSError:
        return False, None


def inspect_tls_configuration(host: str, port: int, timeout: float) -> TlsInspectionResult:
    """Inspect TLS protocol version, cipher strength, and certificate trust."""
    # First pass: strict verification to collect cert fields & verify chain/hostname
    strict_ctx = ssl.create_default_context()
    verify_error = ""
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with strict_ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                cipher = tls_sock.cipher() or ("", "", 0)
                cert = tls_sock.getpeercert() or {}
                subj = dict(item[0] for item in cert.get("subject", ()) if item)
                iss = dict(item[0] for item in cert.get("issuer", ()) if item)
                return TlsInspectionResult(
                    reachable=True,
                    tls_version=tls_sock.version() or "Unknown",
                    cipher_name=str(cipher[0]),
                    cipher_bits=int(cipher[2] or 0),
                    verified=True,
                    subject_cn=str(subj.get("commonName", "")),
                    issuer_cn=str(iss.get("commonName", "")),
                    not_after=str(cert.get("notAfter", "")),
                )
    except ssl.SSLCertVerificationError as exc:
        verify_error = getattr(exc, "verify_message", str(exc))
    except (ssl.SSLError, OSError) as exc:
        return TlsInspectionResult(reachable=False, verify_error=str(exc))

    # Second pass: connect without chain verification solely to read TLS version & cipher
    relaxed_ctx = ssl.create_default_context()
    relaxed_ctx.check_hostname = False
    relaxed_ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with relaxed_ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                cipher = tls_sock.cipher() or ("", "", 0)
                return TlsInspectionResult(
                    reachable=True,
                    tls_version=tls_sock.version() or "Unknown",
                    cipher_name=str(cipher[0]),
                    cipher_bits=int(cipher[2] or 0),
                    verified=False,
                    verify_error=verify_error,
                )
    except (ssl.SSLError, OSError) as exc:
        return TlsInspectionResult(reachable=False, verify_error=str(exc))


def _evaluate_tls_findings(target_url: str, tls_info: TlsInspectionResult) -> list[Finding]:
    findings: list[Finding] = []
    if not tls_info.reachable:
        return findings

    if tls_info.tls_version in _WEAK_TLS_VERSIONS:
        findings.append(
            Finding(
                finding_code="HTTPS-WEAK-TLS-VERSION",
                module="http_audit",
                category="HTTPS / TLS",
                severity=Severity.HIGH,
                title=f"Deprecated TLS Protocol Negotiated ({tls_info.tls_version})",
                target=target_url,
                description="Server negotiated an outdated SSL/TLS version susceptible to downgrade and cryptographic weaknesses.",
                evidence=f"Negotiated protocol={tls_info.tls_version}, cipher={tls_info.cipher_name}",
                remediation="Disable SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.2 or TLS 1.3.",
                reference="CWE-326: Inadequate Encryption Strength",
            )
        )
    else:
        findings.append(
            Finding(
                finding_code="HTTPS-TLS-VERSION-OK",
                module="http_audit",
                category="HTTPS / TLS",
                severity=Severity.INFO,
                title=f"Modern TLS Protocol Negotiated ({tls_info.tls_version})",
                target=target_url,
                description="HTTPS endpoint negotiated a modern TLS protocol version.",
                evidence=f"Protocol={tls_info.tls_version}, Cipher={tls_info.cipher_name} ({tls_info.cipher_bits}-bit)",
                remediation="Continue enforcing TLS 1.2+ with AEAD cipher suites.",
            )
        )

    upper_cipher = tls_info.cipher_name.upper()
    if any(tok in upper_cipher for tok in _WEAK_CIPHER_TOKENS) or (
        0 < tls_info.cipher_bits < 128
    ):
        findings.append(
            Finding(
                finding_code="HTTPS-WEAK-CIPHER",
                module="http_audit",
                category="HTTPS / TLS",
                severity=Severity.HIGH,
                title=f"Weak TLS Cipher Suite Negotiated ({tls_info.cipher_name})",
                target=target_url,
                description="HTTPS server negotiated a weak or legacy cipher suite.",
                evidence=f"Cipher={tls_info.cipher_name}, Bits={tls_info.cipher_bits}",
                remediation="Restrict cipher configuration to strong ECDHE AEAD suites (AES-GCM / ChaCha20-Poly1305).",
                reference="CWE-327",
            )
        )

    if not tls_info.verified:
        lower_err = tls_info.verify_error.lower()
        sev = Severity.MEDIUM if "expired" in lower_err else Severity.LOW
        findings.append(
            Finding(
                finding_code="HTTPS-CERT-UNTRUSTED",
                module="http_audit",
                category="HTTPS / TLS",
                severity=sev,
                title="HTTPS Certificate Failed Trust/Hostname Verification",
                target=target_url,
                description=(
                    "The HTTPS certificate is self-signed, expired, or does not match the target hostname. "
                    "Operators may be conditioned to ignore browser TLS warnings."
                ),
                evidence=f"Certificate verification detail: {tls_info.verify_error or 'untrusted certificate'}",
                remediation="Provision certificates signed by an internal laboratory/enterprise CA with matching SANs.",
                reference="CWE-295: Improper Certificate Validation",
            )
        )
    elif tls_info.not_after:
        try:
            expiry = datetime.strptime(tls_info.not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
            days_left = (expiry - datetime.now(timezone.utc)).days
            if days_left < 30:
                findings.append(
                    Finding(
                        finding_code="HTTPS-CERT-EXPIRING",
                        module="http_audit",
                        category="HTTPS / TLS",
                        severity=Severity.LOW,
                        title="HTTPS Certificate Nearing Expiration",
                        target=target_url,
                        description=f"HTTPS certificate expires in {days_left} days.",
                        evidence=f"notAfter={tls_info.not_after}",
                        remediation="Rotate the device TLS certificate before expiration.",
                    )
                )
        except ValueError:
            pass

    return findings


def run_http_audit(
    config: AuditorConfig,
    budget: RequestBudget | None = None,
) -> tuple[list[Finding], HttpAuditResult]:
    """Run comprehensive defensive HTTP/HTTPS audit on the validated lab target."""
    validation = config.validate_target()
    active_budget = budget or RequestBudget(
        max_requests=config.max_requests,
        delay_seconds=config.request_delay_seconds,
    )
    result = HttpAuditResult()
    profile = config.get_profile()

    if config.dry_run:
        result.findings.append(
            Finding(
                finding_code="HTTP-DRY-RUN",
                module="http_audit",
                category="Dry-Run",
                severity=Severity.INFO,
                title="HTTP/HTTPS Security Audit Dry-Run Plan",
                target=config.target_host,
                description=(
                    "Dry-run mode active; no HTTP or TLS connections were made. Planned probes cover "
                    "HTTP/HTTPS port detection, TLS inspection, login endpoints, headers, cookies, and auth challenges."
                ),
                evidence=(
                    f"Target={config.target_host} ({', '.join(validation.resolved_ips)}), "
                    f"Profile={profile.key}, HTTP={config.http_port}, HTTPS={config.https_port}, "
                    f"Paths={', '.join(profile.http_login_paths)}"
                ),
                remediation="Disable dry-run after confirming laboratory authorization to run live probes.",
            )
        )
        return result.findings, result

    result.http_open, result.http_latency_ms = _probe_tcp_port(
        config.target_host, config.http_port, config.timeout_seconds
    )
    result.https_open, result.https_latency_ms = _probe_tcp_port(
        config.target_host, config.https_port, config.timeout_seconds
    )

    if not result.http_open and not result.https_open:
        result.findings.append(
            Finding(
                finding_code="HTTP-PORTS-UNREACHABLE",
                module="http_audit",
                category="Availability",
                severity=Severity.INFO,
                title="Neither HTTP Nor HTTPS Port Is Reachable",
                target=config.target_host,
                description="Configured HTTP and HTTPS ports did not accept TCP connections.",
                evidence=f"Checked HTTP:{config.http_port} (closed) and HTTPS:{config.https_port} (closed).",
                remediation="Verify target device/simulator is running and ports match device profile.",
            )
        )
        return result.findings, result

    # Protocol-level HTTPS posture checks
    if result.http_open and not result.https_open:
        result.findings.append(
            Finding(
                finding_code="HTTP-NO-HTTPS",
                module="http_audit",
                category="HTTPS / TLS",
                severity=Severity.HIGH,
                title="HTTPS Service Unavailable — Cleartext HTTP Only",
                target=build_base_url("http", config.target_host, config.http_port),
                description=(
                    "The camera web interface is reachable over unencrypted HTTP without an active HTTPS endpoint, "
                    "exposing login credentials, cookies, and configuration requests."
                ),
                evidence=f"TCP {config.http_port} open; TCP {config.https_port} closed/refused.",
                remediation="Enable HTTPS on the CCTV device or terminate TLS via a local management reverse proxy.",
                reference="CWE-319: Cleartext Transmission of Sensitive Information",
            )
        )

    if result.https_open:
        https_base = build_base_url("https", config.target_host, config.https_port)
        tls_info = inspect_tls_configuration(
            config.target_host, config.https_port, config.timeout_seconds
        )
        result.tls = tls_info
        result.findings.extend(_evaluate_tls_findings(https_base, tls_info))

    endpoints_to_audit: list[tuple[str, int]] = []
    if result.https_open:
        endpoints_to_audit.append(("https", config.https_port))
    if result.http_open:
        endpoints_to_audit.append(("http", config.http_port))

    checked_headers_for_scheme: set[str] = set()
    checked_auth_for_url: set[str] = set()

    with SafeHttpClient(config, budget=active_budget) as client:
        # If both HTTP and HTTPS are open, test whether HTTP enforces redirect to HTTPS
        if result.http_open and result.https_open and active_budget.remaining > 0:
            http_root = f"{build_base_url('http', config.target_host, config.http_port)}/"
            try:
                redir_resp, _ = client.request("GET", http_root)
                loc = redir_resp.headers.get("Location", "")
                if not (redir_resp.is_redirect and loc.lower().startswith("https://")):
                    result.findings.append(
                        Finding(
                            finding_code="HTTP-NO-HTTPS-REDIRECT",
                            module="http_audit",
                            category="HTTPS / TLS",
                            severity=Severity.MEDIUM,
                            title="Plaintext HTTP Does Not Redirect to HTTPS",
                            target=http_root,
                            description=(
                                "Although HTTPS is available, HTTP requests are served directly instead of "
                                "redirecting clients to HTTPS."
                            ),
                            evidence=f"GET {http_root} returned HTTP {redir_resp.status_code} (Location={loc or '<none>'}).",
                            remediation="Configure HTTP->HTTPS permanent redirection (301/308) or disable plaintext HTTP.",
                            reference="CWE-319",
                        )
                    )
            except (requests.RequestException, BudgetExceededError):
                pass

        for scheme, port in endpoints_to_audit:
            base = build_base_url(scheme, config.target_host, port)
            is_https = scheme == "https"

            for path in profile.http_login_paths:
                if active_budget.remaining <= 0:
                    break
                url = f"{base}{path}"
                try:
                    resp, elapsed_ms = client.request("GET", url)
                except BudgetExceededError:
                    break
                except requests.RequestException as exc:
                    result.discovered_endpoints.append(
                        {"url": url, "status": "error", "detail": redact_sensitive(str(exc))}
                    )
                    continue

                result.discovered_endpoints.append(
                    {
                        "url": url,
                        "status": resp.status_code,
                        "elapsed_ms": round(elapsed_ms, 1),
                        "server": resp.headers.get("Server", ""),
                    }
                )

                # Inspect security headers & cookies once per reachable scheme on primary landing/login response
                if scheme not in checked_headers_for_scheme and resp.status_code in {200, 401, 403}:
                    checked_headers_for_scheme.add(scheme)
                    cookies = extract_set_cookie_headers(resp)
                    hdr_res = analyze_headers_and_cookies(
                        target_url=url,
                        headers=resp.headers,
                        set_cookie_headers=cookies,
                        is_https=is_https,
                        is_login_or_admin=True,
                    )
                    result.findings.extend(hdr_res.findings)

                # Inspect authentication challenge or login form
                www_auth = resp.headers.get("WWW-Authenticate", "")
                if resp.status_code == 401 and www_auth and url not in checked_auth_for_url:
                    checked_auth_for_url.add(url)
                    scheme_name, _ = parse_www_authenticate(www_auth)
                    if scheme_name not in result.auth_mechanisms:
                        result.auth_mechanisms.append(scheme_name)

                    second_www = None
                    if scheme_name == "Digest" and active_budget.remaining > 0:
                        try:
                            resp2, _ = client.request("GET", url)
                            second_www = resp2.headers.get("WWW-Authenticate")
                        except (requests.RequestException, BudgetExceededError):
                            second_www = None
                    result.findings.extend(
                        evaluate_challenge_configuration(
                            "HTTP", url, www_auth, is_https, second_www
                        )
                    )
                elif resp.status_code == 200 and "<input" in resp.text.lower():
                    form_findings = evaluate_login_form_html(url, resp.text, is_https)
                    if form_findings and "Form" not in result.auth_mechanisms:
                        result.auth_mechanisms.append("Form")
                    result.findings.extend(form_findings)

                    # Scan page source for hardcoded credentials
                    cred_findings = scan_exposed_credentials(url, resp.text)
                    result.findings.extend(cred_findings)

            # Check sensitive info endpoints for missing authentication
            for info_path in profile.http_info_paths:
                if active_budget.remaining <= 0:
                    break
                info_url = f"{base}{info_path}"
                try:
                    info_resp, _ = client.request("GET", info_url)
                except (requests.RequestException, BudgetExceededError):
                    continue

                if info_resp.status_code == 200 and info_resp.text.strip():
                    lowered_body = info_resp.text.lower()
                    if any(
                        kw in lowered_body
                        for kw in ("device", "serial", "firmware", "mac", "model", "version")
                    ):
                        result.findings.append(
                            Finding(
                                finding_code="HTTP-UNAUTH-DEVICE-INFO",
                                module="http_audit",
                                category="Access Control",
                                severity=Severity.HIGH,
                                title="Unauthenticated Device Information Endpoint Exposed",
                                target=info_url,
                                description="Endpoint exposes device/firmware metadata without requiring authentication.",
                                evidence=f"GET {info_url} returned HTTP 200 ({len(info_resp.text)} bytes).",
                                remediation="Require valid authentication for all device info, ISAPI, and configuration routes.",
                                reference="CWE-306: Missing Authentication for Critical Function",
                            )
                        )
                elif info_resp.status_code == 401 and info_resp.headers.get("WWW-Authenticate"):
                    sname, _ = parse_www_authenticate(info_resp.headers["WWW-Authenticate"])
                    if sname not in result.auth_mechanisms:
                        result.auth_mechanisms.append(sname)

    return result.findings, result
