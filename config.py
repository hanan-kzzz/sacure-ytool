"""Configuration management, device profiles, and safety validation for CCTV Security Auditor."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Sequence

APP_NAME = "CCTV Security Auditor"
APP_VERSION = "1.0.0"

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_REPORTS_DIR = BASE_DIR / "reports"
DEFAULT_DB_PATH = BASE_DIR / "database" / "auditor.db"

DEFAULT_TARGET = "127.0.0.1"
DEFAULT_ALLOWED_TARGETS: tuple[str, ...] = ("127.0.0.1", "localhost", "::1")

HARD_MAX_REQUESTS = 100
HARD_MAX_AUTH_CHECKS = 10
MIN_TIMEOUT_SECONDS = 0.5
MAX_TIMEOUT_SECONDS = 30.0
MIN_DELAY_SECONDS = 0.0
MAX_DELAY_SECONDS = 10.0

_HOST_PATTERN = re.compile(r"^[a-zA-Z0-9._:-]+$")

_RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_IPV4_LOOPBACK = ipaddress.IPv4Network("127.0.0.0/8")
_IPV6_ULA = ipaddress.IPv6Network("fc00::/7")


class TargetValidationError(ValueError):
    """Raised when a target host violates laboratory allowlist or safety policies."""


@dataclass(frozen=True)
class DeviceProfile:
    """Compatibility profile describing endpoint patterns for a CCTV device family."""

    key: str
    display_name: str
    description: str
    http_ports: tuple[int, ...]
    https_ports: tuple[int, ...]
    rtsp_ports: tuple[int, ...]
    http_login_paths: tuple[str, ...]
    http_info_paths: tuple[str, ...]
    rtsp_paths: tuple[str, ...]
    lockout_keywords: tuple[str, ...]
    form_username_field: str = "username"
    form_password_field: str = "password"
    supports_json_login: bool = False
    notes: str = ""


DEVICE_PROFILES: dict[str, DeviceProfile] = {
    "hikvision": DeviceProfile(
        key="hikvision",
        display_name="Hikvision IP Camera",
        description="Hikvision web portal & ISAPI / RTSP compatibility profile.",
        http_ports=(80, 8000),
        https_ports=(443,),
        rtsp_ports=(554,),
        http_login_paths=(
            "/",
            "/doc/page/login.asp",
            "/ISAPI/Security/userCheck",
            "/SDK/activateStatus",
        ),
        http_info_paths=(
            "/ISAPI/System/deviceInfo",
            "/ISAPI/System/status",
            "/doc/script/config.js",
        ),
        rtsp_paths=(
            "/",
            "/Streaming/Channels/101",
            "/Streaming/Channels/102",
        ),
        lockout_keywords=(
            "lock",
            "locktime",
            "retrylogincount",
            "too many",
            "account locked",
            "frozen",
        ),
        form_username_field="username",
        form_password_field="password",
        supports_json_login=False,
        notes=(
            "Hikvision firmware commonly uses Digest auth on /ISAPI/ and "
            "session tokens or challenge login on web endpoints; lockout fields "
            "may appear in ISAPI XML responses."
        ),
    ),
    "zibronics": DeviceProfile(
        key="zibronics",
        display_name="Zibronics IP Camera",
        description="Zibronics embedded web UI & RTSP compatibility profile.",
        http_ports=(80, 8080),
        https_ports=(443, 8443),
        rtsp_ports=(554, 8554),
        http_login_paths=(
            "/",
            "/login.html",
            "/login.asp",
            "/cgi-bin/login.cgi",
            "/api/auth",
        ),
        http_info_paths=(
            "/cgi-bin/deviceinfo.cgi",
            "/api/device/info",
            "/system.ini",
        ),
        rtsp_paths=(
            "/",
            "/live/ch00_0",
            "/h264Preview_01_main",
            "/stream1",
        ),
        lockout_keywords=(
            "locked",
            "lockout",
            "too many",
            "try again",
            "blocked",
            "rate limit",
        ),
        form_username_field="username",
        form_password_field="password",
        supports_json_login=True,
        notes=(
            "Zibronics OEM firmware varies across hardware revisions (Boa/GoAhead/"
            "embedded HTTPd); security headers, cookie flags, and rate limiting "
            "differ significantly by firmware generation."
        ),
    ),
    "onvif": DeviceProfile(
        key="onvif",
        display_name="Generic ONVIF-Compatible Camera",
        description="Standards-based ONVIF device service & RTSP profile.",
        http_ports=(80, 8080),
        https_ports=(443,),
        rtsp_ports=(554,),
        http_login_paths=(
            "/",
            "/login",
            "/onvif/device_service",
            "/onvif/media_service",
        ),
        http_info_paths=(
            "/onvif/device_service",
            "/api/info",
        ),
        rtsp_paths=(
            "/",
            "/onvif1",
            "/stream1",
            "/media/video1",
        ),
        lockout_keywords=(
            "locked",
            "lockout",
            "too many",
            "rate limit",
            "try again",
            "throttled",
        ),
        form_username_field="username",
        form_password_field="password",
        supports_json_login=True,
        notes=(
            "ONVIF devices expose SOAP services on /onvif/device_service and may "
            "enforce WS-UsernameToken or HTTP Digest independently of RTSP."
        ),
    ),
    "simulated": DeviceProfile(
        key="simulated",
        display_name="Local Simulated HTTP & RTSP Lab Server",
        description="Local laboratory test server profile for safe validation.",
        http_ports=(8080,),
        https_ports=(8443,),
        rtsp_ports=(8554,),
        http_login_paths=(
            "/",
            "/login",
            "/api/login",
            "/api/auth",
        ),
        http_info_paths=(
            "/api/device/info",
            "/status",
        ),
        rtsp_paths=(
            "/",
            "/live/stream1",
        ),
        lockout_keywords=(
            "locked",
            "lockout",
            "too many",
            "rate limit",
            "try again",
            "blocked",
        ),
        form_username_field="username",
        form_password_field="password",
        supports_json_login=True,
        notes=(
            "Designed for local testing against examples/simulated_cctv_server.py "
            "or unittest mock servers on 127.0.0.1."
        ),
    ),
}


@dataclass(frozen=True)
class TargetValidationResult:
    """Result of evaluating a target against local laboratory safety constraints."""

    host: str
    normalized_host: str
    resolved_ips: tuple[str, ...]
    is_loopback: bool
    is_private_lab: bool
    allowed: bool
    reason: str


def _unwrap_ip(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Extract underlying IPv4 address if wrapped in an IPv4-mapped IPv6 address."""
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _classify_ip(ip_str: str) -> tuple[bool, bool, str]:
    """Return (is_loopback, is_rfc1918_or_ula_private, rejection_reason)."""
    parsed = _unwrap_ip(ipaddress.ip_address(ip_str))

    if parsed.is_multicast or parsed.is_unspecified or parsed.is_link_local:
        return False, False, f"Address {parsed} is link-local, multicast, or unspecified."

    if isinstance(parsed, ipaddress.IPv4Address):
        if parsed in _IPV4_LOOPBACK:
            return True, False, ""
        if any(parsed in net for net in _RFC1918_NETWORKS):
            return False, True, ""
        if parsed.is_reserved:
            return False, False, f"Address {parsed} is reserved."
        return False, False, f"Public or non-lab IPv4 address {parsed} is prohibited."

    if parsed.is_loopback:
        return True, False, ""
    if parsed in _IPV6_ULA:
        return False, True, ""
    if parsed.is_reserved:
        return False, False, f"Address {parsed} is reserved."
    return False, False, f"Public or non-lab IPv6 address {parsed} is prohibited."


def _validate_allowlist_entries(allowed_targets: Sequence[str]) -> set[str]:
    """Normalize allowlist entries while rejecting wildcards, CIDRs, or ranges."""
    normalized: set[str] = set()
    for raw in allowed_targets:
        item = raw.strip().lower()
        if not item:
            continue
        if any(bad in item for bad in ("*", "/", ",", " ", "@")):
            raise TargetValidationError(
                f"Invalid allowlist entry '{raw}': wildcards, CIDRs, ranges, and credentials are prohibited."
            )
        if item.startswith("[") and item.endswith("]"):
            item = item[1:-1]
        normalized.add(item)
    return normalized


def validate_target(
    host: str,
    allowed_targets: Sequence[str] = DEFAULT_ALLOWED_TARGETS,
) -> TargetValidationResult:
    """Validate that a single target host is local/lab-scoped and explicitly allowlisted.

    Blocks public IPs, CIDR notations, wildcards, multi-host lists, URLs,
    link-local metadata addresses, and any host not present in `allowed_targets`.
    """
    if not isinstance(host, str):
        raise TargetValidationError("Target host must be a string.")

    cleaned = host.strip()
    if not cleaned:
        raise TargetValidationError("Target host cannot be empty.")

    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]

    forbidden_tokens = ("/", "*", ",", "?", "#", "@", " ", "\t", "\n", "\r")
    if any(tok in cleaned for tok in forbidden_tokens) or "://" in cleaned:
        raise TargetValidationError(
            f"Target '{host}' must be a single hostname or IP address without schemes, paths, CIDRs, or wildcards."
        )

    if not _HOST_PATTERN.match(cleaned):
        raise TargetValidationError(f"Target '{host}' contains invalid hostname characters.")

    normalized_host = cleaned.lower()
    allowlist_set = _validate_allowlist_entries(allowed_targets)

    # Reject explicit host:port syntax for IPv4/hostnames (IPv6 literals contain colons)
    if ":" in normalized_host:
        try:
            ipaddress.IPv6Address(normalized_host)
        except ValueError as exc:
            raise TargetValidationError(
                f"Target '{host}' must not include a port; use dedicated port configuration."
            ) from exc

    resolved_ips_list: list[str] = []
    try:
        ip_literal = ipaddress.ip_address(normalized_host)
        resolved_ips_list.append(str(ip_literal))
    except ValueError:
        try:
            addr_info = socket.getaddrinfo(normalized_host, None, proto=socket.IPPROTO_TCP)
        except OSError as exc:
            raise TargetValidationError(
                f"Could not resolve target hostname '{normalized_host}': {exc}"
            ) from exc

        for entry in addr_info:
            sockaddr = entry[4]
            if sockaddr:
                ip_val = sockaddr[0].split("%")[0]
                if ip_val not in resolved_ips_list:
                    resolved_ips_list.append(ip_val)

    if not resolved_ips_list:
        raise TargetValidationError(f"Target '{normalized_host}' did not resolve to any IP address.")

    all_loopback = True
    any_private = False
    for ip_str in resolved_ips_list:
        is_lo, is_priv, reason = _classify_ip(ip_str)
        if reason:
            raise TargetValidationError(reason)
        if not is_lo:
            all_loopback = False
        if is_priv:
            any_private = True

    in_allowlist = normalized_host in allowlist_set or any(
        ip_str.lower() in allowlist_set for ip_str in resolved_ips_list
    )
    if not in_allowlist:
        raise TargetValidationError(
            f"Target '{normalized_host}' ({', '.join(resolved_ips_list)}) is not in the configured "
            f"local laboratory allowlist: {sorted(allowlist_set)}."
        )

    return TargetValidationResult(
        host=host,
        normalized_host=normalized_host,
        resolved_ips=tuple(resolved_ips_list),
        is_loopback=all_loopback,
        is_private_lab=any_private,
        allowed=True,
        reason="Target verified within local laboratory allowlist.",
    )


def validate_port(port: int, name: str = "port") -> int:
    """Validate TCP port range."""
    if not isinstance(port, int) or port < 1 or port > 65535:
        raise ValueError(f"Invalid {name}: {port}. Must be between 1 and 65535.")
    return port


@dataclass
class AuditorConfig:
    """Runtime configuration for CCTV Security Auditor."""

    target_host: str = DEFAULT_TARGET
    profile: str = "simulated"
    http_port: int = 8080
    https_port: int = 8443
    rtsp_port: int = 8554
    allowed_targets: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOWED_TARGETS))
    timeout_seconds: float = 5.0
    max_requests: int = 40
    max_auth_checks: int = 5
    request_delay_seconds: float = 0.2
    test_username: str = "lab_audit_test"
    test_password: str = ""
    password_file: str = ""
    dry_run: bool = False
    authorized_confirmed: bool = False
    verify_tls: bool = False
    reports_dir: str = str(DEFAULT_REPORTS_DIR)
    db_path: str = str(DEFAULT_DB_PATH)

    def __post_init__(self) -> None:
        self.clamp_limits()

    def clamp_limits(self) -> None:
        """Enforce safety upper/lower bounds on ports, timeouts, and request budgets."""
        if self.profile not in DEVICE_PROFILES:
            raise ValueError(
                f"Unknown profile '{self.profile}'. Available: {', '.join(DEVICE_PROFILES)}"
            )
        validate_port(self.http_port, "http_port")
        validate_port(self.https_port, "https_port")
        validate_port(self.rtsp_port, "rtsp_port")

        self.timeout_seconds = max(
            MIN_TIMEOUT_SECONDS, min(MAX_TIMEOUT_SECONDS, float(self.timeout_seconds))
        )
        self.max_requests = max(1, min(HARD_MAX_REQUESTS, int(self.max_requests)))
        self.max_auth_checks = max(1, min(HARD_MAX_AUTH_CHECKS, int(self.max_auth_checks)))
        self.request_delay_seconds = max(
            MIN_DELAY_SECONDS, min(MAX_DELAY_SECONDS, float(self.request_delay_seconds))
        )
        if not self.test_username.strip():
            self.test_username = "lab_audit_test"
        # test_password is runtime-only: never persisted, never displayed in full

    def get_profile(self) -> DeviceProfile:
        """Return the active DeviceProfile."""
        return DEVICE_PROFILES[self.profile]

    def apply_profile_defaults(self, profile_key: str) -> None:
        """Switch profile and adopt its default primary HTTP, HTTPS, and RTSP ports."""
        if profile_key not in DEVICE_PROFILES:
            raise ValueError(f"Unknown profile '{profile_key}'.")
        self.profile = profile_key
        prof = DEVICE_PROFILES[profile_key]
        self.http_port = prof.http_ports[0]
        self.https_port = prof.https_ports[0]
        self.rtsp_port = prof.rtsp_ports[0]
        self.clamp_limits()

    def validate_target(self) -> TargetValidationResult:
        """Validate `target_host` against `allowed_targets` and local-lab policy."""
        return validate_target(self.target_host, self.allowed_targets)

    def add_allowed_target(self, host: str) -> TargetValidationResult:
        """Validate that `host` is a single local-lab IP/hostname and add it to the allowlist."""
        cleaned = host.strip().lower()
        if cleaned.startswith("[") and cleaned.endswith("]"):
            cleaned = cleaned[1:-1]
        candidate_list = list(dict.fromkeys([*self.allowed_targets, cleaned]))
        result = validate_target(cleaned, candidate_list)
        self.allowed_targets = candidate_list
        return result

    def to_safe_dict(self) -> dict[str, Any]:
        """Serialize configuration while never persisting session authorization flags or passwords."""
        data = asdict(self)
        data["authorized_confirmed"] = False
        # NEVER persist the test password or password file path to disk
        data.pop("test_password", None)
        data.pop("password_file", None)
        return data

    def save_json(self, path: str | Path) -> Path:
        """Save non-sensitive configuration to a JSON file."""
        target_path = Path(path)
        target_path.parent.mkdir(parents=True, exist_ok=True)
        with target_path.open("w", encoding="utf-8") as handle:
            json.dump(self.to_safe_dict(), handle, indent=2)
        return target_path

    @classmethod
    def load_json(cls, path: str | Path) -> AuditorConfig:
        """Load configuration from a JSON file, always requiring fresh authorization."""
        source_path = Path(path)
        with source_path.open("r", encoding="utf-8") as handle:
            raw: dict[str, Any] = json.load(handle)

        allowed_fields = {
            "target_host",
            "profile",
            "http_port",
            "https_port",
            "rtsp_port",
            "allowed_targets",
            "timeout_seconds",
            "max_requests",
            "max_auth_checks",
            "request_delay_seconds",
            "test_username",
            "dry_run",
            "verify_tls",
            "reports_dir",
            "db_path",
            # test_password is intentionally NOT in allowed_fields — never load from disk
        }
        filtered = {k: v for k, v in raw.items() if k in allowed_fields}
        # Never restore authorized_confirmed=True from disk
        filtered["authorized_confirmed"] = False
        return cls(**filtered)
