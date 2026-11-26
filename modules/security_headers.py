"""HTTP security header and session cookie security inspection."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Mapping, Sequence

import requests

from modules.reporting import (
    Finding,
    Severity,
    redact_cookie_header,
)

_SESSION_COOKIE_HINTS = (
    "session",
    "sess",
    "sid",
    "token",
    "auth",
    "jwt",
    "websession",
    "cookie",
)


@dataclass
class CookieInspection:
    """Parsed security metadata for a single Set-Cookie header (value omitted)."""

    name: str
    redacted_header: str
    has_httponly: bool
    has_secure: bool
    samesite: str | None
    is_session_like: bool


@dataclass
class HeaderInspectionResult:
    """Summary of HTTP security header and cookie posture for an endpoint."""

    target_url: str
    is_https: bool
    present_headers: dict[str, str] = field(default_factory=dict)
    missing_headers: list[str] = field(default_factory=list)
    cookies: list[CookieInspection] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


def extract_set_cookie_headers(response: requests.Response) -> list[str]:
    """Extract individual Set-Cookie header values from a requests.Response."""
    raw = getattr(response, "raw", None)
    if raw is not None and getattr(raw, "headers", None) is not None:
        raw_headers = raw.headers
        if hasattr(raw_headers, "getlist"):
            values = list(raw_headers.getlist("Set-Cookie"))
            if values:
                return values

    combined = response.headers.get("Set-Cookie")
    if not combined:
        return []

    # Fallback splitting multiple Set-Cookie headers joined with commas without breaking Expires=Wed, ...
    parts = re.split(r",\s*(?=[A-Za-z0-9_!#$%&'*+.^`|~-]+=)", combined)
    return [part.strip() for part in parts if part.strip()]


def parse_set_cookie(header_value: str) -> CookieInspection:
    """Parse cookie attributes from a Set-Cookie header while redacting its value."""
    segments = [seg.strip() for seg in header_value.split(";") if seg.strip()]
    cookie_name = "unknown"
    if segments and "=" in segments[0]:
        cookie_name = segments[0].split("=", 1)[0].strip()

    has_httponly = False
    has_secure = False
    samesite: str | None = None

    for attr in segments[1:]:
        lower_attr = attr.lower()
        if lower_attr == "httponly":
            has_httponly = True
        elif lower_attr == "secure":
            has_secure = True
        elif lower_attr.startswith("samesite="):
            samesite = attr.split("=", 1)[1].strip()

    lower_name = cookie_name.lower()
    is_session_like = any(hint in lower_name for hint in _SESSION_COOKIE_HINTS)

    return CookieInspection(
        name=cookie_name,
        redacted_header=redact_cookie_header(header_value),
        has_httponly=has_httponly,
        has_secure=has_secure,
        samesite=samesite,
        is_session_like=is_session_like,
    )


def analyze_headers_and_cookies(
    target_url: str,
    headers: Mapping[str, str],
    set_cookie_headers: Sequence[str],
    is_https: bool,
    is_login_or_admin: bool = True,
) -> HeaderInspectionResult:
    """Inspect HTTP response headers and Set-Cookie attributes for security posture."""
    lowered = {k.lower(): v for k, v in headers.items()}
    result = HeaderInspectionResult(target_url=target_url, is_https=is_https)

    # 1. HSTS
    hsts = lowered.get("strict-transport-security")
    if is_https:
        if not hsts:
            result.missing_headers.append("Strict-Transport-Security")
            result.findings.append(
                Finding(
                    finding_code="HDR-HSTS-MISSING",
                    module="security_headers",
                    category="Security Headers",
                    severity=Severity.MEDIUM,
                    title="Missing Strict-Transport-Security (HSTS) Header",
                    target=target_url,
                    description="HTTPS endpoint does not advertise HSTS, allowing potential SSL-stripping downgrade on initial connections.",
                    evidence="Response lacked Strict-Transport-Security header over HTTPS.",
                    remediation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' once HTTPS is stably deployed.",
                    reference="OWASP Secure Headers Project - HSTS",
                )
            )
        else:
            result.present_headers["Strict-Transport-Security"] = hsts
            max_age_match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
            if max_age_match and int(max_age_match.group(1)) < 15552000:
                result.findings.append(
                    Finding(
                        finding_code="HDR-HSTS-SHORT",
                        module="security_headers",
                        category="Security Headers",
                        severity=Severity.LOW,
                        title="Short HSTS max-age Policy",
                        target=target_url,
                        description="HSTS max-age is shorter than recommended 180 days (15552000 seconds).",
                        evidence=f"Strict-Transport-Security: {hsts}",
                        remediation="Increase HSTS max-age to at least 15552000 (or 31536000) seconds.",
                        reference="OWASP Secure Headers Project",
                    )
                )

    # 2. Content-Security-Policy
    csp = lowered.get("content-security-policy")
    if not csp:
        result.missing_headers.append("Content-Security-Policy")
        result.findings.append(
            Finding(
                finding_code="HDR-CSP-MISSING",
                module="security_headers",
                category="Security Headers",
                severity=Severity.MEDIUM,
                title="Missing Content-Security-Policy (CSP) Header",
                target=target_url,
                description="No Content-Security-Policy header is configured to restrict script execution and framing in the camera web UI.",
                evidence="Response lacked Content-Security-Policy header.",
                remediation="Configure a strict CSP (e.g., \"default-src 'self'; frame-ancestors 'none'\") compatible with the management UI.",
                reference="OWASP Secure Headers Project - CSP",
            )
        )
    else:
        result.present_headers["Content-Security-Policy"] = csp
        if "'unsafe-inline'" in csp.lower() or "'unsafe-eval'" in csp.lower():
            result.findings.append(
                Finding(
                    finding_code="HDR-CSP-WEAK",
                    module="security_headers",
                    category="Security Headers",
                    severity=Severity.LOW,
                    title="Permissive Content-Security-Policy Directives",
                    target=target_url,
                    description="CSP permits 'unsafe-inline' or 'unsafe-eval', weakening XSS defense-in-depth.",
                    evidence=f"Content-Security-Policy: {csp}",
                    remediation="Remove 'unsafe-inline' and 'unsafe-eval' where firmware/UI refactoring allows, using nonces or hashes.",
                    reference="OWASP CSP Cheat Sheet",
                )
            )

    # 3. X-Frame-Options (unless CSP frame-ancestors already restricts)
    xfo = lowered.get("x-frame-options")
    has_frame_ancestors = bool(csp and "frame-ancestors" in csp.lower())
    if not xfo:
        result.missing_headers.append("X-Frame-Options")
        if not has_frame_ancestors:
            result.findings.append(
                Finding(
                    finding_code="HDR-XFO-MISSING",
                    module="security_headers",
                    category="Security Headers",
                    severity=Severity.MEDIUM,
                    title="Missing Clickjacking Protection (X-Frame-Options)",
                    target=target_url,
                    description="Web administration endpoint lacks X-Frame-Options and CSP frame-ancestors, leaving it vulnerable to UI redressing / clickjacking.",
                    evidence="Neither X-Frame-Options nor CSP frame-ancestors is present.",
                    remediation="Set 'X-Frame-Options: DENY' (or SAMEORIGIN if embedded internally) and CSP 'frame-ancestors'.",
                    reference="OWASP Clickjacking Defense Cheat Sheet",
                )
            )
    else:
        result.present_headers["X-Frame-Options"] = xfo
        if xfo.strip().upper() not in {"DENY", "SAMEORIGIN"}:
            result.findings.append(
                Finding(
                    finding_code="HDR-XFO-WEAK",
                    module="security_headers",
                    category="Security Headers",
                    severity=Severity.LOW,
                    title="Non-Standard X-Frame-Options Value",
                    target=target_url,
                    description="X-Frame-Options header value is not DENY or SAMEORIGIN.",
                    evidence=f"X-Frame-Options: {xfo}",
                    remediation="Set 'X-Frame-Options: DENY' or 'SAMEORIGIN'.",
                    reference="RFC 7034",
                )
            )

    # 4. X-Content-Type-Options
    xcto = lowered.get("x-content-type-options")
    if not xcto or xcto.strip().lower() != "nosniff":
        result.missing_headers.append("X-Content-Type-Options")
        result.findings.append(
            Finding(
                finding_code="HDR-XCTO-MISSING",
                module="security_headers",
                category="Security Headers",
                severity=Severity.LOW,
                title="Missing X-Content-Type-Options: nosniff",
                target=target_url,
                description="MIME-type sniffing protection is missing, allowing browsers to misinterpret content types.",
                evidence=f"X-Content-Type-Options: {xcto or '<missing>'}",
                remediation="Send 'X-Content-Type-Options: nosniff' on all HTTP responses.",
                reference="OWASP Secure Headers Project",
            )
        )
    else:
        result.present_headers["X-Content-Type-Options"] = xcto

    # 5. Referrer-Policy
    ref_pol = lowered.get("referrer-policy")
    if not ref_pol:
        result.missing_headers.append("Referrer-Policy")
        result.findings.append(
            Finding(
                finding_code="HDR-REFERRER-MISSING",
                module="security_headers",
                category="Security Headers",
                severity=Severity.LOW,
                title="Missing Referrer-Policy Header",
                target=target_url,
                description="No Referrer-Policy header is set to limit URL leakage in Referer headers.",
                evidence="Response lacked Referrer-Policy header.",
                remediation="Set 'Referrer-Policy: no-referrer' or 'strict-origin-when-cross-origin'.",
                reference="OWASP Secure Headers Project",
            )
        )
    else:
        result.present_headers["Referrer-Policy"] = ref_pol

    # 6. Cache-Control on login/admin responses
    if is_login_or_admin:
        cache_ctrl = lowered.get("cache-control", "")
        if "no-store" not in cache_ctrl.lower():
            result.missing_headers.append("Cache-Control: no-store")
            result.findings.append(
                Finding(
                    finding_code="HDR-CACHE-SENSITIVE",
                    module="security_headers",
                    category="Security Headers",
                    severity=Severity.LOW,
                    title="Missing 'no-store' Cache-Control on Login/Admin Page",
                    target=target_url,
                    description="Authentication or management pages without 'Cache-Control: no-store' may be cached by browsers or intermediate proxies.",
                    evidence=f"Cache-Control: {cache_ctrl or '<missing>'}",
                    remediation="Set 'Cache-Control: no-store, no-cache, must-revalidate' and 'Pragma: no-cache' on authentication and admin pages.",
                    reference="OWASP Session Management / Caching",
                )
            )
        else:
            result.present_headers["Cache-Control"] = cache_ctrl

    # 7. Server / Technology Banner Disclosure
    for banner_hdr in ("server", "x-powered-by", "x-aspnet-version"):
        if banner_hdr in lowered and lowered[banner_hdr].strip():
            val = lowered[banner_hdr].strip()
            result.present_headers[banner_hdr] = val
            if any(ch.isdigit() for ch in val) or "/" in val:
                result.findings.append(
                    Finding(
                        finding_code="HDR-BANNER-DISCLOSURE",
                        module="security_headers",
                        category="Information Disclosure",
                        severity=Severity.LOW,
                        title=f"Verbose Server/Firmware Banner Disclosure ({banner_hdr})",
                        target=target_url,
                        description="The HTTP server exposes product or version metadata that aids device fingerprinting.",
                        evidence=f"{banner_hdr}: {val}",
                        remediation="Configure the embedded web server or reverse proxy to suppress or minimize Server/X-Powered-By version strings.",
                        reference="CWE-200: Exposure of Sensitive Information",
                    )
                )

    # 8. Session Cookie Security Checks
    for raw_cookie in set_cookie_headers:
        cookie = parse_set_cookie(raw_cookie)
        result.cookies.append(cookie)
        base_sev = Severity.HIGH if cookie.is_session_like else Severity.MEDIUM

        if not cookie.has_httponly:
            result.findings.append(
                Finding(
                    finding_code="COOKIE-NO-HTTPONLY",
                    module="security_headers",
                    category="Session Security",
                    severity=base_sev,
                    title=f"Cookie '{cookie.name}' Missing HttpOnly Attribute",
                    target=target_url,
                    description="Cookie is accessible to client-side JavaScript (document.cookie), increasing session theft impact if XSS occurs.",
                    evidence=f"Set-Cookie: {cookie.redacted_header}",
                    remediation=f"Set the 'HttpOnly' flag on cookie '{cookie.name}'.",
                    reference="CWE-1004: Sensitive Cookie Without 'HttpOnly' Flag",
                )
            )

        if not cookie.has_secure:
            sev_secure = Severity.HIGH if (not is_https and cookie.is_session_like) else Severity.MEDIUM
            result.findings.append(
                Finding(
                    finding_code="COOKIE-NO-SECURE",
                    module="security_headers",
                    category="Session Security",
                    severity=sev_secure,
                    title=f"Cookie '{cookie.name}' Missing Secure Attribute",
                    target=target_url,
                    description="Cookie lacks the 'Secure' attribute and may be transmitted over unencrypted HTTP connections.",
                    evidence=f"Set-Cookie: {cookie.redacted_header}",
                    remediation=f"Serve the admin portal strictly over HTTPS and add the 'Secure' flag to '{cookie.name}'.",
                    reference="CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
                )
            )

        if not cookie.samesite:
            result.findings.append(
                Finding(
                    finding_code="COOKIE-NO-SAMESITE",
                    module="security_headers",
                    category="Session Security",
                    severity=Severity.LOW,
                    title=f"Cookie '{cookie.name}' Missing SameSite Attribute",
                    target=target_url,
                    description="Cookie lacks an explicit SameSite policy (Strict or Lax), weakening cross-site request forgery (CSRF) protection.",
                    evidence=f"Set-Cookie: {cookie.redacted_header}",
                    remediation=f"Add 'SameSite=Strict' or 'SameSite=Lax' to cookie '{cookie.name}'.",
                    reference="OWASP SameSite Cookie Guidance",
                )
            )
        elif cookie.samesite.lower() == "none" and not cookie.has_secure:
            result.findings.append(
                Finding(
                    finding_code="COOKIE-SAMESITE-NONE-INSECURE",
                    module="security_headers",
                    category="Session Security",
                    severity=Severity.MEDIUM,
                    title=f"Cookie '{cookie.name}' Uses SameSite=None Without Secure",
                    target=target_url,
                    description="SameSite=None cookies without the Secure flag are rejected by modern browsers and unsafe over HTTP.",
                    evidence=f"Set-Cookie: {cookie.redacted_header}",
                    remediation="Avoid SameSite=None on admin cookies; use SameSite=Strict/Lax over HTTPS.",
                    reference="RFC 6265bis",
                )
            )

    if not result.findings:
        result.findings.append(
            Finding(
                finding_code="HDR-HARDENED",
                module="security_headers",
                category="Security Headers",
                severity=Severity.INFO,
                title="HTTP Security Headers and Cookie Flags Properly Configured",
                target=target_url,
                description="All checked HTTP security headers and cookie attributes met defensive baseline checks.",
                evidence=f"Verified headers: {', '.join(sorted(result.present_headers)) or 'none'}",
                remediation="Maintain current header hardening configuration across firmware updates.",
            )
        )

    return result
