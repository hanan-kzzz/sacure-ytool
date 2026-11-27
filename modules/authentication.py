"""HTTP and RTSP authentication mechanism inspection and shared protocol clients."""

from __future__ import annotations

import base64
import hashlib
import re
import socket
import ssl
import time
import urllib3
from dataclasses import dataclass, field
from typing import Mapping, Sequence
from urllib.parse import urljoin, urlparse

import requests

from config import AuditorConfig, TargetValidationError, validate_target
from modules.reporting import (
    Finding,
    RequestBudget,
    Severity,
    build_base_url,
    redact_sensitive,
    redact_www_authenticate,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_DIGEST_PARAM_RE = re.compile(
    r'([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|([^\s,]+))'
)
_FORM_TAG_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
_PASSWORD_INPUT_RE = re.compile(
    r'<input\b[^>]*type\s*=\s*["\']?password["\']?[^>]*>', re.IGNORECASE
)
_CSRF_HINT_RE = re.compile(
    r"(csrf|_token|authenticity_token|xsrf|nonce|anti[-_]?forgery)", re.IGNORECASE
)

# Patterns for detecting hardcoded credentials exposed in client-side page source
_JS_CREDENTIAL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    # const/let/var SOMETHING_USERNAME = "value"  or  VALID_PASSWORD = 'value'
    ("variable_assignment", re.compile(
        r"""(?:const|let|var)\s+([A-Za-z_]\w*(?:user(?:name)?|login|account)\w*)\s*=\s*["']([^"']+)["']""",
        re.IGNORECASE,
    )),
    ("variable_assignment", re.compile(
        r"""(?:const|let|var)\s+([A-Za-z_]\w*(?:passw(?:or)?d|secret|pin|credential)\w*)\s*=\s*["']([^"']+)["']""",
        re.IGNORECASE,
    )),
    # username: "value" or password: "value" in object literals
    ("object_literal", re.compile(
        r"""["']?(user(?:name)?|login|account)["']?\s*[:=]\s*["']([^"']{1,64})["']""",
        re.IGNORECASE,
    )),
    ("object_literal", re.compile(
        r"""["']?(passw(?:or)?d|secret|pin|credential)["']?\s*[:=]\s*["']([^"']{1,64})["']""",
        re.IGNORECASE,
    )),
    # HTML comments: <!-- username: admin  password: admin123 -->
    ("html_comment", re.compile(
        r"<!--[^>]*?((?:user(?:name)?|login)\s*[:=]\s*\S+)[^>]*?-->",
        re.IGNORECASE,
    )),
    ("html_comment", re.compile(
        r"<!--[^>]*?((?:passw(?:or)?d|secret|pin)\s*[:=]\s*\S+)[^>]*?-->",
        re.IGNORECASE,
    )),
]


@dataclass
class DigestChallenge:
    """Parsed HTTP/RTSP Digest authentication challenge parameters."""

    scheme: str
    raw_redacted: str
    realm: str = ""
    nonce: str = ""
    qop: str = ""
    algorithm: str = "MD5"
    opaque: str = ""
    stale: str = ""
    extra_params: dict[str, str] = field(default_factory=dict)


@dataclass
class RtspResponse:
    """Parsed RTSP/1.0 response returned by the socket client."""

    raw_text: str
    protocol: str
    status_code: int
    reason_phrase: str
    headers: dict[str, str]
    body: str
    elapsed_ms: float

    @property
    def www_authenticate(self) -> str:
        return self.headers.get("www-authenticate", "")

    @property
    def public_methods(self) -> list[str]:
        raw = self.headers.get("public", "")
        return [item.strip().upper() for item in raw.split(",") if item.strip()]


class SafeHttpClient:
    """Budget-enforced HTTP client restricted to validated local lab targets."""

    def __init__(self, config: AuditorConfig, budget: RequestBudget | None = None) -> None:
        self.config = config
        self.budget = budget or RequestBudget(
            max_requests=config.max_requests,
            delay_seconds=config.request_delay_seconds,
        )
        self.session = requests.Session()
        self.session.trust_env = False
        self.session.headers.update({"User-Agent": "CCTV-Security-Auditor/1.0"})

    def close(self) -> None:
        self.session.close()

    def __enter__(self) -> SafeHttpClient:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        data: object | None = None,
        json_body: object | None = None,
        auth: tuple[str, str] | None = None,
        allow_redirects: bool = False,
    ) -> tuple[requests.Response, float]:
        """Execute a single budgeted HTTP request after validating URL target safety."""
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"}:
            raise TargetValidationError(f"Unsupported URL scheme: {parsed.scheme}")
        host = parsed.hostname
        if not host:
            raise TargetValidationError(f"Invalid target URL without hostname: {url}")

        # Re-validate destination host on every call to prevent SSRF or redirect escapes
        validate_target(host, self.config.allowed_targets)
        self.budget.consume(f"HTTP {method.upper()} {url}")

        start = time.perf_counter()
        response = self.session.request(
            method=method.upper(),
            url=url,
            headers=dict(headers) if headers else None,
            data=data,
            json=json_body,
            auth=auth,
            timeout=self.config.timeout_seconds,
            verify=self.config.verify_tls,
            allow_redirects=False,
            proxies={"http": None, "https": None},
        )
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        # Optionally follow at most 2 same-target validated redirects
        if allow_redirects and response.is_redirect and "Location" in response.headers:
            location = response.headers["Location"]
            next_url = requests.compat.urljoin(url, location)
            next_parsed = urlparse(next_url)
            if next_parsed.hostname:
                validate_target(next_parsed.hostname, self.config.allowed_targets)
                self.budget.consume(f"HTTP REDIRECT {method.upper()} {next_url}")
                start2 = time.perf_counter()
                response = self.session.request(
                    method=method.upper(),
                    url=next_url,
                    headers=dict(headers) if headers else None,
                    timeout=self.config.timeout_seconds,
                    verify=self.config.verify_tls,
                    allow_redirects=False,
                    proxies={"http": None, "https": None},
                )
                elapsed_ms += (time.perf_counter() - start2) * 1000.0

        return response, elapsed_ms


def _recv_rtsp_message(sock: socket.socket) -> str:
    """Read an RTSP header block and any declared Content-Length body."""
    buffer = bytearray()
    header_end = -1
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buffer.extend(chunk)
        header_end = buffer.find(b"\r\n\r\n")
        if header_end != -1:
            break
        if len(buffer) > 65536:
            break

    if header_end == -1:
        return buffer.decode("utf-8", errors="replace")

    header_bytes = bytes(buffer[:header_end])
    body_bytes = bytearray(buffer[header_end + 4 :])
    header_text = header_bytes.decode("utf-8", errors="replace")

    content_length = 0
    for line in header_text.splitlines()[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            if k.strip().lower() == "content-length":
                try:
                    content_length = max(0, min(65536, int(v.strip())))
                except ValueError:
                    content_length = 0

    while len(body_bytes) < content_length:
        chunk = sock.recv(min(4096, content_length - len(body_bytes)))
        if not chunk:
            break
        body_bytes.extend(chunk)

    return header_text + "\r\n\r\n" + bytes(body_bytes[:content_length]).decode("utf-8", errors="replace")


def parse_rtsp_response(raw_text: str, elapsed_ms: float) -> RtspResponse:
    """Parse a raw RTSP/1.0 response string into structured headers and body."""
    if "\r\n\r\n" in raw_text:
        head, body = raw_text.split("\r\n\r\n", 1)
    elif "\n\n" in raw_text:
        head, body = raw_text.split("\n\n", 1)
    else:
        head, body = raw_text, ""

    lines = [line.rstrip("\r") for line in head.splitlines() if line.strip()]
    if not lines:
        raise ValueError("Empty RTSP response received from server.")

    status_parts = lines[0].split(" ", 2)
    protocol = status_parts[0] if status_parts else "RTSP/1.0"
    try:
        status_code = int(status_parts[1]) if len(status_parts) > 1 else 0
    except ValueError as exc:
        raise ValueError(f"Malformed RTSP status line: {lines[0]}") from exc
    reason_phrase = status_parts[2] if len(status_parts) > 2 else ""

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            key_lower = key.strip().lower()
            if key_lower in headers:
                headers[key_lower] = f"{headers[key_lower]}, {value.strip()}"
            else:
                headers[key_lower] = value.strip()

    return RtspResponse(
        raw_text=raw_text,
        protocol=protocol,
        status_code=status_code,
        reason_phrase=reason_phrase,
        headers=headers,
        body=body,
        elapsed_ms=elapsed_ms,
    )


def send_rtsp_request(
    config: AuditorConfig,
    method: str,
    path: str = "/",
    *,
    cseq: int = 1,
    headers: Mapping[str, str] | None = None,
    budget: RequestBudget | None = None,
    use_tls: bool = False,
) -> RtspResponse:
    """Send a single validated RTSP/1.0 request over TCP (or TLS if configured)."""
    validate_target(config.target_host, config.allowed_targets)
    if budget is not None:
        budget.consume(f"RTSP {method.upper()} {path}")

    clean_path = path if path.startswith("/") else f"/{path}"
    scheme = "rtsps" if use_tls else "rtsp"
    uri = f"{build_base_url(scheme, config.target_host, config.rtsp_port)}{clean_path}"

    request_lines = [
        f"{method.upper()} {uri} RTSP/1.0",
        f"CSeq: {cseq}",
        "User-Agent: CCTV-Security-Auditor/1.0",
    ]
    if headers:
        for k, v in headers.items():
            request_lines.append(f"{k}: {v}")
    payload = ("\r\n".join(request_lines) + "\r\n\r\n").encode("utf-8")

    start = time.perf_counter()
    raw_sock = socket.create_connection(
        (config.target_host, config.rtsp_port),
        timeout=config.timeout_seconds,
    )
    sock: socket.socket = raw_sock
    try:
        if use_tls:
            ctx = ssl.create_default_context()
            if not config.verify_tls:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(raw_sock, server_hostname=config.target_host)
        sock.settimeout(config.timeout_seconds)
        sock.sendall(payload)
        raw_text = _recv_rtsp_message(sock)
    finally:
        sock.close()

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return parse_rtsp_response(raw_text, elapsed_ms)


def parse_www_authenticate(header_value: str) -> tuple[str, DigestChallenge | None]:
    """Identify HTTP/RTSP authentication scheme and parse Digest challenge fields."""
    if not header_value or not header_value.strip():
        return "None", None

    stripped = header_value.strip()
    lowered = stripped.lower()

    if "digest" in lowered:
        digest_start = lowered.index("digest")
        digest_segment = stripped[digest_start + len("digest") :].strip()
        params: dict[str, str] = {}
        for match in _DIGEST_PARAM_RE.finditer(digest_segment):
            key = match.group(1).lower()
            val = match.group(2) if match.group(2) is not None else match.group(3)
            params[key] = val

        challenge = DigestChallenge(
            scheme="Digest",
            raw_redacted=redact_www_authenticate(stripped),
            realm=params.get("realm", ""),
            nonce=params.get("nonce", ""),
            qop=params.get("qop", ""),
            algorithm=params.get("algorithm", "MD5"),
            opaque=params.get("opaque", ""),
            stale=params.get("stale", ""),
            extra_params=params,
        )
        return "Digest", challenge

    if lowered.startswith("basic") or " basic " in lowered:
        return "Basic", None
    if lowered.startswith("bearer"):
        return "Bearer", None

    scheme = stripped.split(" ", 1)[0]
    return scheme, None


def build_synthetic_digest_header(
    challenge: DigestChallenge,
    username: str,
    invalid_token: str,
    method: str,
    uri: str,
) -> str:
    """Build a synthetic Digest Authorization header using an invalid test token.

    Used strictly by rate-limit verification to observe failed-login throttling
    with a single designated test user and a synthetic non-password token.
    """
    algo_norm = challenge.algorithm.upper()
    hash_fn = hashlib.sha256 if "SHA-256" in algo_norm or "SHA256" in algo_norm else hashlib.md5

    ha1_hex = hash_fn(f"{username}:{challenge.realm}:{invalid_token}".encode("utf-8")).hexdigest()
    ha2_hex = hash_fn(f"{method.upper()}:{uri}".encode("utf-8")).hexdigest()

    if challenge.qop:
        qop_choice = "auth" if "auth" in challenge.qop.lower() else challenge.qop.split(",")[0].strip()
        nc = "00000001"
        cnonce = hashlib.md5(invalid_token.encode("utf-8")).hexdigest()[:16]
        resp_input = f"{ha1_hex}:{challenge.nonce}:{nc}:{cnonce}:{qop_choice}:{ha2_hex}"
        response_hex = hash_fn(resp_input.encode("utf-8")).hexdigest()
        header = (
            f'Digest username="{username}", realm="{challenge.realm}", '
            f'nonce="{challenge.nonce}", uri="{uri}", algorithm={challenge.algorithm}, '
            f'qop={qop_choice}, nc={nc}, cnonce="{cnonce}", response="{response_hex}"'
        )
    else:
        response_hex = hash_fn(f"{ha1_hex}:{challenge.nonce}:{ha2_hex}".encode("utf-8")).hexdigest()
        header = (
            f'Digest username="{username}", realm="{challenge.realm}", '
            f'nonce="{challenge.nonce}", uri="{uri}", response="{response_hex}"'
        )

    if challenge.opaque:
        header += f', opaque="{challenge.opaque}"'
    return header


def build_synthetic_basic_header(username: str, invalid_token: str) -> str:
    """Encode a Basic Authorization header for synthetic failed-auth rate-limit checks."""
    encoded = base64.b64encode(f"{username}:{invalid_token}".encode("utf-8")).decode("ascii")
    return f"Basic {encoded}"


def evaluate_challenge_configuration(
    protocol_label: str,
    target_label: str,
    www_authenticate: str,
    is_encrypted_transport: bool,
    second_www_authenticate: str | None = None,
) -> list[Finding]:
    """Evaluate Basic/Digest WWW-Authenticate headers for configuration weaknesses."""
    findings: list[Finding] = []
    scheme, digest = parse_www_authenticate(www_authenticate)
    mod = "authentication"

    if scheme == "Basic":
        if not is_encrypted_transport:
            findings.append(
                Finding(
                    finding_code=f"{protocol_label.upper()}-AUTH-BASIC-CLEARTEXT",
                    module=mod,
                    category="Authentication",
                    severity=Severity.CRITICAL,
                    title=f"{protocol_label} Basic Authentication Over Unencrypted Transport",
                    target=target_label,
                    description=(
                        f"The {protocol_label} service uses HTTP Basic authentication without TLS encryption. "
                        "Base64-encoded credentials are trivially reversible if intercepted on the network."
                    ),
                    evidence=f"WWW-Authenticate: {redact_www_authenticate(www_authenticate)}",
                    remediation=(
                        f"Disable Basic authentication over plaintext {protocol_label}; require Digest (SHA-256) "
                        "and encapsulate management/stream traffic inside TLS (HTTPS/RTSPS) or an isolated management VLAN."
                    ),
                    reference="CWE-522: Insufficiently Protected Credentials",
                )
            )
        else:
            findings.append(
                Finding(
                    finding_code=f"{protocol_label.upper()}-AUTH-BASIC-OVER-TLS",
                    module=mod,
                    category="Authentication",
                    severity=Severity.MEDIUM,
                    title=f"{protocol_label} Relies on Legacy Basic Authentication",
                    target=target_label,
                    description=(
                        "Even over TLS, Basic authentication lacks replay-resistant challenge nonces, "
                        "session lifetimes, and browser logout invalidation."
                    ),
                    evidence=f"WWW-Authenticate: {redact_www_authenticate(www_authenticate)}",
                    remediation="Prefer Digest (SHA-256 with qop=auth) or short-lived HttpOnly session tokens.",
                    reference="RFC 7617",
                )
            )
        return findings

    if scheme == "Digest" and digest is not None:
        if not digest.qop:
            findings.append(
                Finding(
                    finding_code=f"{protocol_label.upper()}-DIGEST-NO-QOP",
                    module=mod,
                    category="Authentication",
                    severity=Severity.MEDIUM,
                    title=f"{protocol_label} Digest Challenge Missing 'qop' (Legacy RFC 2069)",
                    target=target_label,
                    description=(
                        "Digest authentication without qop='auth' omits client nonces (cnonce) and request "
                        "counters (nc), weakening replay and precomputation protection."
                    ),
                    evidence=f"WWW-Authenticate: {digest.raw_redacted}",
                    remediation="Enable RFC 7616 Digest authentication with qop=\"auth\" and SHA-256.",
                    reference="RFC 7616",
                )
            )

        if digest.algorithm.upper() in {"MD5", "MD5-SESS", ""}:
            findings.append(
                Finding(
                    finding_code=f"{protocol_label.upper()}-DIGEST-MD5",
                    module=mod,
                    category="Authentication",
                    severity=Severity.LOW,
                    title=f"{protocol_label} Digest Uses Legacy MD5 Algorithm",
                    target=target_label,
                    description=(
                        "Digest authentication uses MD5 rather than SHA-256. While standard on many embedded "
                        "cameras, MD5 is cryptographically deprecated."
                    ),
                    evidence=f"Digest algorithm={digest.algorithm or 'MD5 (default)'}, qop={digest.qop or '<none>'}",
                    remediation="Upgrade camera firmware or enable SHA-256 Digest where supported, and enforce TLS transport.",
                    reference="RFC 7616",
                )
            )

        if second_www_authenticate:
            _, second_digest = parse_www_authenticate(second_www_authenticate)
            if (
                second_digest is not None
                and digest.nonce
                and second_digest.nonce
                and digest.nonce == second_digest.nonce
            ):
                findings.append(
                    Finding(
                        finding_code=f"{protocol_label.upper()}-DIGEST-STATIC-NONCE",
                        module=mod,
                        category="Authentication",
                        severity=Severity.MEDIUM,
                        title=f"{protocol_label} Digest Reuses Identical Nonce Across Challenges",
                        target=target_label,
                        description=(
                            "Consecutive unauthenticated challenges returned the same Digest nonce value, "
                            "increasing replay susceptibility if nonce lifetimes are unbounded."
                        ),
                        evidence="Two sequential 401 Digest responses produced identical nonce values (redacted).",
                        remediation="Generate unique per-challenge, time-bound Digest nonces on each 401 response.",
                        reference="RFC 7616 Section 5.6",
                    )
                )

        if not findings:
            findings.append(
                Finding(
                    finding_code=f"{protocol_label.upper()}-DIGEST-OK",
                    module=mod,
                    category="Authentication",
                    severity=Severity.INFO,
                    title=f"{protocol_label} Digest Authentication Challenge Configured",
                    target=target_label,
                    description=f"{protocol_label} enforces Digest authentication with challenge parameters.",
                    evidence=f"WWW-Authenticate: {digest.raw_redacted}",
                    remediation="Ensure Digest is paired with TLS (HTTPS/RTSPS) and account lockout controls.",
                )
            )
        return findings

    if scheme != "None":
        findings.append(
            Finding(
                finding_code=f"{protocol_label.upper()}-AUTH-CUSTOM",
                module=mod,
                category="Authentication",
                severity=Severity.INFO,
                title=f"{protocol_label} Uses '{scheme}' Authentication Scheme",
                target=target_label,
                description=f"Detected non-Basic/Digest WWW-Authenticate scheme '{scheme}'.",
                evidence=f"WWW-Authenticate: {redact_www_authenticate(www_authenticate)}",
                remediation="Verify that token lifetimes, replay protection, and TLS encryption are enforced.",
            )
        )
    return findings


def evaluate_login_form_html(target_url: str, html_body: str, is_https: bool) -> list[Finding]:
    """Inspect HTML login page content for cleartext submission or missing CSRF hints."""
    findings: list[Finding] = []
    if not html_body or not _PASSWORD_INPUT_RE.search(html_body):
        return findings

    if not is_https:
        findings.append(
            Finding(
                finding_code="HTTP-LOGIN-CLEARTEXT-FORM",
                module="authentication",
                category="Authentication",
                severity=Severity.HIGH,
                title="HTML Password Login Served Over Unencrypted HTTP",
                target=target_url,
                description=(
                    "A login form containing a password input field is served over plaintext HTTP, "
                    "exposing submitted credentials and session cookies to local network interception."
                ),
                evidence=f"Detected <input type=\"password\"> on HTTP URL {target_url}.",
                remediation="Serve the management portal exclusively over HTTPS and redirect HTTP requests to HTTPS.",
                reference="CWE-319: Cleartext Transmission of Sensitive Information",
            )
        )

    forms = _FORM_TAG_RE.findall(html_body)
    for attrs, body in forms:
        if _PASSWORD_INPUT_RE.search(body):
            action_match = re.search(r'action\s*=\s*["\']([^"\']+)["\']', attrs, re.IGNORECASE)
            if action_match and action_match.group(1).lower().startswith("http://"):
                findings.append(
                    Finding(
                        finding_code="HTTP-FORM-INSECURE-ACTION",
                        module="authentication",
                        category="Authentication",
                        severity=Severity.HIGH,
                        title="Login Form Action Targets Unencrypted HTTP Endpoint",
                        target=target_url,
                        description="The HTML login form submits credentials explicitly to an http:// action URL.",
                        evidence=f"Form action={action_match.group(1)}",
                        remediation="Use relative or https:// form action URLs.",
                        reference="CWE-319",
                    )
                )
            if not _CSRF_HINT_RE.search(body):
                findings.append(
                    Finding(
                        finding_code="HTTP-LOGIN-NO-CSRF-TOKEN",
                        module="authentication",
                        category="Authentication",
                        severity=Severity.LOW,
                        title="Login Form Lacks Apparent Anti-CSRF Token Field",
                        target=target_url,
                        description="No CSRF token input indicator was found inside the HTML login form.",
                        evidence=f"Password form inspected on {target_url} without CSRF hidden token pattern.",
                        remediation="Include anti-CSRF tokens on login/state-changing forms alongside SameSite cookies.",
                        reference="OWASP Login CSRF Prevention",
                    )
                )
            break

    return findings


def scan_exposed_credentials(target_url: str, html_body: str) -> list[Finding]:
    """Scan HTML/JS page source for hardcoded credentials exposed to the client.

    Returns findings listing every username/password-like value found in
    JavaScript variables, object literals, or HTML comments.
    """
    findings: list[Finding] = []
    if not html_body:
        return findings

    exposed_items: list[tuple[str, str, str]] = []  # (source_type, field_name, value)

    for source_type, pattern in _JS_CREDENTIAL_PATTERNS:
        for match in pattern.finditer(html_body):
            field_name = match.group(1).strip()
            value = match.group(2).strip() if match.lastindex and match.lastindex >= 2 else ""
            if not value:
                continue
            # Skip common false positives
            if value.lower() in {"text", "password", "hidden", "submit", "button",
                                 "username", "true", "false", "null", "undefined",
                                 "password", "current-password"}:
                continue
            if len(value) > 128 or value.startswith("function"):
                continue
            exposed_items.append((source_type, field_name, value))

    if not exposed_items:
        return findings

    # Deduplicate by (field_name, value)
    seen: set[tuple[str, str]] = set()
    unique_items: list[tuple[str, str, str]] = []
    for src, name, val in exposed_items:
        key = (name.lower(), val)
        if key not in seen:
            seen.add(key)
            unique_items.append((src, name, val))

    evidence_lines = []
    for src, name, val in unique_items:
        evidence_lines.append(f"  [{src}] {name} = \"{val}\"")

    findings.append(
        Finding(
            finding_code="HTTP-HARDCODED-CREDENTIALS",
            module="authentication",
            category="Credential Exposure",
            severity=Severity.CRITICAL,
            title="Hardcoded Credentials Exposed in Client-Side Page Source",
            target=target_url,
            description=(
                f"The login page HTML/JavaScript source contains {len(unique_items)} "
                f"hardcoded credential value(s) visible to any user who views the page source. "
                "An attacker can read these values directly from the browser developer tools "
                "or by fetching the page and gain full authenticated access."
            ),
            evidence="Exposed credentials found in page source:\n" + "\n".join(evidence_lines),
            remediation=(
                "NEVER embed usernames, passwords, API keys, or secrets in client-side "
                "HTML or JavaScript. Move all credential validation to server-side code "
                "and use secure session tokens after authentication."
            ),
            reference="CWE-798: Use of Hard-coded Credentials",
        )
    )

    return findings


def discover_http_login_endpoint(
    client: SafeHttpClient,
    config: AuditorConfig,
    base_url: str,
) -> tuple[str, str, str]:
    """Identify primary HTTP login endpoint and submission mode ('digest', 'basic', 'json', 'form')."""
    profile = config.get_profile()
    fallback_url = f"{base_url}{profile.http_login_paths[0]}"
    fallback_mode = "json" if profile.supports_json_login else "form"

    for path in profile.http_login_paths:
        if client.budget.remaining <= 0:
            break
        url = f"{base_url}{path}"
        try:
            resp, _ = client.request("GET", url)
        except requests.RequestException:
            continue

        www_auth = resp.headers.get("WWW-Authenticate", "")
        if resp.status_code == 401 and www_auth:
            scheme, _ = parse_www_authenticate(www_auth)
            if scheme == "Digest":
                return url, "digest", www_auth
            if scheme == "Basic":
                return url, "basic", www_auth

        ctype = resp.headers.get("Content-Type", "").lower()
        if "/api/" in path.lower() or "application/json" in ctype:
            if resp.status_code in {200, 401, 405}:
                return url, "json", ""

        if resp.status_code == 200 and _PASSWORD_INPUT_RE.search(resp.text):
            target_url = url
            for attrs, body in _FORM_TAG_RE.findall(resp.text):
                if _PASSWORD_INPUT_RE.search(body):
                    action_match = re.search(
                        r'action\s*=\s*["\']([^"\']+)["\']', attrs, re.IGNORECASE
                    )
                    if action_match:
                        candidate = urljoin(url, action_match.group(1).strip())
                        parsed_cand = urlparse(candidate)
                        if parsed_cand.hostname:
                            try:
                                validate_target(parsed_cand.hostname, config.allowed_targets)
                                target_url = candidate
                            except TargetValidationError:
                                target_url = url
                    break
            return target_url, "form", ""

    return fallback_url, fallback_mode, ""


def _check_port_open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def run_authentication_assessment(
    config: AuditorConfig,
    budget: RequestBudget | None = None,
) -> tuple[list[Finding], dict[str, object]]:
    """Run Menu Option 4: focused HTTP + RTSP authentication mechanism assessment."""
    validation = config.validate_target()
    active_budget = budget or RequestBudget(
        max_requests=config.max_requests,
        delay_seconds=config.request_delay_seconds,
    )
    findings: list[Finding] = []
    summary: dict[str, object] = {
        "http_scheme": None,
        "http_auth_mechanisms": [],
        "rtsp_auth_mechanism": None,
        "resolved_ips": list(validation.resolved_ips),
    }

    if config.dry_run:
        profile = config.get_profile()
        findings.append(
            Finding(
                finding_code="AUTH-DRY-RUN",
                module="authentication",
                category="Dry-Run",
                severity=Severity.INFO,
                title="Authentication Assessment Dry-Run Plan",
                target=config.target_host,
                description=(
                    "Dry-run enabled; no network packets were transmitted. Planned checks cover HTTP/HTTPS "
                    "login mechanism discovery, Digest/Basic challenge inspection, and RTSP authentication."
                ),
                evidence=(
                    f"Target={config.target_host}, Profile={profile.key}, "
                    f"HTTP={config.http_port}, HTTPS={config.https_port}, RTSP={config.rtsp_port}"
                ),
                remediation="Re-run without --dry-run after confirming lab authorization to execute checks.",
            )
        )
        return findings, summary

    profile = config.get_profile()

    # 1. HTTP / HTTPS authentication inspection
    with SafeHttpClient(config, budget=active_budget) as client:
        for scheme, port in (("https", config.https_port), ("http", config.http_port)):
            if not _check_port_open(config.target_host, port, config.timeout_seconds):
                continue

            summary["http_scheme"] = summary["http_scheme"] or scheme
            base = build_base_url(scheme, config.target_host, port)
            is_https = scheme == "https"
            mechanisms_found: list[str] = list(summary["http_auth_mechanisms"])  # type: ignore[arg-type]

            for path in profile.http_login_paths:
                if active_budget.remaining <= 0:
                    break
                url = f"{base}{path}"
                try:
                    resp, _ = client.request("GET", url)
                except requests.RequestException:
                    continue

                www_auth = resp.headers.get("WWW-Authenticate", "")
                if resp.status_code == 401 and www_auth:
                    scheme_name, _ = parse_www_authenticate(www_auth)
                    if scheme_name not in mechanisms_found:
                        mechanisms_found.append(scheme_name)
                    second_www = None
                    if scheme_name == "Digest" and active_budget.remaining > 0:
                        try:
                            resp2, _ = client.request("GET", url)
                            second_www = resp2.headers.get("WWW-Authenticate")
                        except requests.RequestException:
                            second_www = None
                    findings.extend(
                        evaluate_challenge_configuration(
                            "HTTP", url, www_auth, is_https, second_www
                        )
                    )
                elif resp.status_code == 200 and _PASSWORD_INPUT_RE.search(resp.text):
                    if "Form" not in mechanisms_found:
                        mechanisms_found.append("Form")
                    findings.extend(evaluate_login_form_html(url, resp.text, is_https))
                    findings.extend(scan_exposed_credentials(url, resp.text))

            # Check sensitive info endpoints for missing authentication
            for info_path in profile.http_info_paths:
                if active_budget.remaining <= 0:
                    break
                info_url = f"{base}{info_path}"
                try:
                    info_resp, _ = client.request("GET", info_url)
                except requests.RequestException:
                    continue

                if info_resp.status_code == 200 and info_resp.text.strip():
                    body_low = info_resp.text.lower()
                    if any(tok in body_low for tok in ("device", "serial", "firmware", "mac", "model", "version")):
                        findings.append(
                            Finding(
                                finding_code="HTTP-UNAUTH-DEVICE-INFO",
                                module="authentication",
                                category="Authentication",
                                severity=Severity.HIGH,
                                title="Device Information Endpoint Accessible Without Authentication",
                                target=info_url,
                                description="Management/device metadata endpoint returned HTTP 200 without requiring authentication.",
                                evidence=f"GET {info_url} returned HTTP 200 ({len(info_resp.text)} bytes).",
                                remediation="Require authentication on all device status, configuration, and ISAPI/API endpoints.",
                                reference="CWE-306: Missing Authentication for Critical Function",
                            )
                        )
                elif info_resp.status_code == 401 and info_resp.headers.get("WWW-Authenticate"):
                    sname, _ = parse_www_authenticate(info_resp.headers["WWW-Authenticate"])
                    if sname not in mechanisms_found:
                        mechanisms_found.append(sname)

            summary["http_auth_mechanisms"] = mechanisms_found

    # 2. RTSP authentication inspection
    if _check_port_open(config.target_host, config.rtsp_port, config.timeout_seconds):
        rtsp_path = profile.rtsp_paths[0] if profile.rtsp_paths else "/"
        for candidate_path in profile.rtsp_paths[:2]:
            if active_budget.remaining <= 0:
                break
            try:
                rtsp_resp = send_rtsp_request(
                    config, "DESCRIBE", candidate_path, cseq=1, budget=active_budget
                )
            except (OSError, ValueError):
                break

            target_rtsp = f"rtsp://{config.target_host}:{config.rtsp_port}{candidate_path}"
            if rtsp_resp.status_code == 200:
                summary["rtsp_auth_mechanism"] = "None (Unauthenticated)"
                findings.append(
                    Finding(
                        finding_code="RTSP-UNAUTHENTICATED-STREAM",
                        module="authentication",
                        category="RTSP Authentication",
                        severity=Severity.CRITICAL,
                        title="RTSP Stream Metadata Accessible Without Authentication",
                        target=target_rtsp,
                        description=(
                            "RTSP DESCRIBE returned 200 OK without credentials, indicating unauthenticated "
                            "access to media stream descriptors and potentially live video feeds."
                        ),
                        evidence=f"RTSP DESCRIBE {candidate_path} -> {rtsp_resp.status_code} {rtsp_resp.reason_phrase}",
                        remediation="Enable mandatory RTSP Digest authentication for all stream channels and disable anonymous viewing.",
                        reference="CWE-306: Missing Authentication for Critical Function",
                    )
                )
                break

            if rtsp_resp.status_code == 401 and rtsp_resp.www_authenticate:
                scheme_name, _ = parse_www_authenticate(rtsp_resp.www_authenticate)
                summary["rtsp_auth_mechanism"] = scheme_name
                second_hdr = None
                if scheme_name == "Digest" and active_budget.remaining > 0:
                    try:
                        rtsp_resp2 = send_rtsp_request(
                            config, "DESCRIBE", candidate_path, cseq=2, budget=active_budget
                        )
                        second_hdr = rtsp_resp2.www_authenticate
                    except (OSError, ValueError):
                        second_hdr = None

                findings.extend(
                    evaluate_challenge_configuration(
                        "RTSP",
                        target_rtsp,
                        rtsp_resp.www_authenticate,
                        is_encrypted_transport=False,
                        second_www_authenticate=second_hdr,
                    )
                )
                break
            if rtsp_resp.status_code in {403, 404}:
                continue
            rtsp_path = candidate_path

        if summary["rtsp_auth_mechanism"] is None and not findings:
            findings.append(
                Finding(
                    finding_code="RTSP-AUTH-INDETERMINATE",
                    module="authentication",
                    category="RTSP Authentication",
                    severity=Severity.INFO,
                    title="RTSP Authentication Status Could Not Be Triggered on Default Paths",
                    target=f"rtsp://{config.target_host}:{config.rtsp_port}{rtsp_path}",
                    description="RTSP server responded without an explicit 200 or 401 challenge on checked profile paths.",
                    evidence=f"Checked RTSP paths: {', '.join(profile.rtsp_paths[:2])}",
                    remediation="Verify the exact camera RTSP stream URI and manually confirm Digest authentication is enforced.",
                )
            )

    return findings, summary
