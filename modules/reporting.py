"""Reporting, data models, request budgeting, and sensitive-data redaction."""

from __future__ import annotations

import json
import re
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from config import APP_NAME, APP_VERSION, AuditorConfig


class Severity(str, Enum):
    """Standardized finding severity ratings."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)

SEVERITY_DEDUCTIONS: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFO: 0,
}

SEVERITY_RICH_STYLES: dict[Severity, str] = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "green",
}

_AUTH_HEADER_RE = re.compile(
    r"(?im)^(Authorization|Proxy-Authorization)\s*:\s*([A-Za-z0-9_-]+)\s+([^\r\n]+)"
)
_AUTH_INLINE_RE = re.compile(
    r"(?i)\b(Authorization|Proxy-Authorization)\s*[:=]\s*(Basic|Digest|Bearer|Negotiate)\s+[^\r\n;,]+"
)
_SET_COOKIE_RE = re.compile(r"(?im)^(Set-Cookie|Cookie)\s*:\s*([^\r\n]+)")
_RTSP_SESSION_RE = re.compile(r"(?im)^(Session)\s*:\s*([^;\r\n]+)(;[^\r\n]*)?$")
_WWW_NONCE_RE = re.compile(r'(?i)\b(nonce|opaque|cnonce|response)\s*=\s*"([^"]*)"')
_KV_SECRET_RE = re.compile(
    r'(?i)(?<![A-Za-z0-9_-])(password|passwd|pwd|pass|token|secret|api_key|apikey|session_id|sessionid|sid)\b'
    r'(\s*[:=]\s*)(["\']?)([^\s"\',;&}\r\n]+)(\3)'
)

_COOKIE_ATTRIBUTE_NAMES = frozenset(
    {"path", "domain", "expires", "max-age", "secure", "httponly", "samesite", "partitioned", "priority"}
)


class BudgetExceededError(RuntimeError):
    """Raised when an audit reaches its configured maximum request budget."""


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_base_url(scheme: str, host: str, port: int) -> str:
    """Construct a safe base URL, bracketing IPv6 literal hosts if needed."""
    clean_host = host.strip()
    if ":" in clean_host and not (clean_host.startswith("[") and clean_host.endswith("]")):
        clean_host = f"[{clean_host}]"
    return f"{scheme}://{clean_host}:{port}"


def redact_cookie_header(header_value: str) -> str:
    """Redact cookie values from a Cookie or Set-Cookie header while keeping security attributes."""
    parts = [part.strip() for part in header_value.split(";")]
    sanitized_parts: list[str] = []
    for index, part in enumerate(parts):
        if not part:
            continue
        if "=" in part:
            name, _value = part.split("=", 1)
            name_clean = name.strip()
            if index == 0 or name_clean.lower() not in _COOKIE_ATTRIBUTE_NAMES:
                sanitized_parts.append(f"{name_clean}=[REDACTED]")
            else:
                sanitized_parts.append(f"{name_clean}={_value.strip()}")
        else:
            sanitized_parts.append(part)
    return "; ".join(sanitized_parts)


def redact_www_authenticate(header_value: str) -> str:
    """Redact volatile challenge tokens (nonce/opaque/response) from WWW-Authenticate headers."""
    return _WWW_NONCE_RE.sub(lambda m: f'{m.group(1)}="[REDACTED]"', header_value)


def redact_sensitive(text: str, extra_secrets: Sequence[str] = ()) -> str:
    """Remove passwords, auth tokens, Digest nonces, RTSP session IDs, and cookie values."""
    if not text:
        return ""

    sanitized = str(text)
    for secret in extra_secrets:
        if secret and len(secret) >= 2:
            sanitized = sanitized.replace(secret, "[REDACTED]")

    sanitized = _AUTH_HEADER_RE.sub(r"\1: \2 [REDACTED]", sanitized)
    sanitized = _AUTH_INLINE_RE.sub(r"\1: \2 [REDACTED]", sanitized)
    sanitized = _SET_COOKIE_RE.sub(
        lambda m: f"{m.group(1)}: {redact_cookie_header(m.group(2))}",
        sanitized,
    )
    sanitized = _RTSP_SESSION_RE.sub(
        lambda m: f"{m.group(1)}: [REDACTED]{m.group(3) or ''}",
        sanitized,
    )
    sanitized = _WWW_NONCE_RE.sub(lambda m: f'{m.group(1)}="[REDACTED]"', sanitized)
    sanitized = _KV_SECRET_RE.sub(r"\1\2\3[REDACTED]\5", sanitized)
    return sanitized


@dataclass
class RequestBudget:
    """Tracks and enforces per-audit request limits and polite inter-request delays."""

    max_requests: int
    delay_seconds: float = 0.0
    used_requests: int = 0
    history: list[str] = field(default_factory=list)

    @property
    def remaining(self) -> int:
        return max(0, self.max_requests - self.used_requests)

    def consume(self, label: str = "") -> int:
        """Consume one request slot or raise BudgetExceededError if exhausted."""
        if self.used_requests >= self.max_requests:
            raise BudgetExceededError(
                f"Audit request budget reached ({self.used_requests}/{self.max_requests})."
            )
        if self.used_requests > 0 and self.delay_seconds > 0:
            time.sleep(self.delay_seconds)
        self.used_requests += 1
        if label:
            self.history.append(redact_sensitive(label))
        return self.remaining


@dataclass
class Finding:
    """Structured security finding with guaranteed redacted evidence."""

    finding_code: str
    module: str
    category: str
    severity: Severity
    title: str
    target: str
    description: str
    evidence: str
    remediation: str
    reference: str = ""
    timestamp: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        if isinstance(self.severity, str):
            self.severity = Severity(self.severity)
        self.description = redact_sensitive(self.description)
        self.evidence = redact_sensitive(self.evidence)
        self.remediation = redact_sensitive(self.remediation)

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding to JSON-friendly dictionary."""
        return {
            "finding_code": self.finding_code,
            "module": self.module,
            "category": self.category,
            "severity": self.severity.value,
            "title": self.title,
            "target": self.target,
            "description": self.description,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "reference": self.reference,
            "timestamp": self.timestamp,
        }


def compute_security_score(findings: Iterable[Finding]) -> tuple[int, str, dict[str, int]]:
    """Compute overall score (0-100), letter grade, and per-severity counts.

    Duplicate finding codes contribute full weight once so repeated endpoints
    do not arbitrarily distort the score below zero prematurely.
    """
    counts: dict[str, int] = {sev.value: 0 for sev in SEVERITY_ORDER}
    deduction = 0
    seen_codes: set[str] = set()

    for finding in findings:
        counts[finding.severity.value] += 1
        dedup_key = f"{finding.finding_code}:{finding.severity.value}"
        if dedup_key not in seen_codes:
            deduction += SEVERITY_DEDUCTIONS[finding.severity]
            seen_codes.add(dedup_key)

    score = max(0, min(100, 100 - deduction))
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"
    return score, grade, counts


def compute_risk_level(findings: Iterable[Finding]) -> str:
    """Determine overall risk level based on highest severity finding observed."""
    present = {f.severity for f in findings}
    if Severity.CRITICAL in present:
        return "Critical"
    if Severity.HIGH in present:
        return "High"
    if Severity.MEDIUM in present:
        return "Medium"
    if Severity.LOW in present:
        return "Low"
    return "Minimal"


def infer_manufacturer(
    findings: Iterable[Finding],
    metadata: Mapping[str, Any] | None = None,
    profile: str = "",
) -> str:
    """Identify likely camera manufacturer from banners, headers, or metadata if reliable."""
    hints: list[str] = []
    if metadata:
        hints.append(json.dumps(metadata, default=str))
    for item in findings:
        hints.append(f"{item.evidence} {item.description}")
    blob = " ".join(hints).lower()

    if "hikvision" in blob or "hik-webs" in blob or "app-webs" in blob or "/isapi/" in blob:
        return "Hikvision"
    if "zibronics" in blob or "zebronics" in blob:
        return "Zibronics"
    if "dahua" in blob:
        return "Dahua"
    if "axis" in blob:
        return "Axis"
    if "simulated" in blob or profile == "simulated":
        return "Simulated Laboratory Device"
    if "onvif" in blob:
        return "ONVIF-Compatible Device"
    return "Unidentified"


def summarize_sections(findings: Sequence[Finding]) -> dict[str, dict[str, Any]]:
    """Group finding counts and highest risk by core security assessment domain."""
    domains: dict[str, tuple[str, ...]] = {
        "http_security": ("http_audit", "security_headers"),
        "rtsp_security": ("rtsp_audit",),
        "authentication_assessment": ("authentication", "rate_limit"),
        "sql_injection_prevention": ("sql_safety",),
    }
    summaries: dict[str, dict[str, Any]] = {}
    for section_key, mod_names in domains.items():
        matched = [f for f in findings if f.module in mod_names]
        counts = {sev.value: 0 for sev in SEVERITY_ORDER}
        for f in matched:
            counts[f.severity.value] += 1
        summaries[section_key] = {
            "total_findings": len(matched),
            "highest_severity": compute_risk_level(matched) if matched else "Not Assessed",
            "severity_counts": counts,
        }
    return summaries


@dataclass
class AuditReport:
    """Complete security audit report ready for display, storage, and export."""

    run_uuid: str
    target_host: str
    resolved_ips: list[str]
    profile: str
    profile_name: str
    audit_type: str
    started_at: str
    completed_at: str
    dry_run: bool
    requests_sent: int
    security_score: int
    risk_grade: str
    severity_counts: dict[str, int]
    findings: list[Finding]
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def risk_level(self) -> str:
        return compute_risk_level(self.findings)

    @property
    def manufacturer(self) -> str:
        explicit = self.metadata.get("manufacturer")
        if isinstance(explicit, str) and explicit.strip():
            return explicit.strip()
        return infer_manufacturer(self.findings, self.metadata, self.profile)

    def to_dict(self) -> dict[str, Any]:
        """Convert the full report into a redacted JSON-serializable dict."""
        return {
            "tool": APP_NAME,
            "version": APP_VERSION,
            "run_uuid": self.run_uuid,
            "target": {
                "host": self.target_host,
                "resolved_ips": list(self.resolved_ips),
                "profile": self.profile,
                "profile_name": self.profile_name,
                "manufacturer": self.manufacturer,
            },
            "audit_type": self.audit_type,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "dry_run": self.dry_run,
            "requests_sent": self.requests_sent,
            "security_score": self.security_score,
            "risk_grade": self.risk_grade,
            "risk_level": self.risk_level,
            "severity_counts": dict(self.severity_counts),
            "section_summaries": summarize_sections(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "metadata": json.loads(redact_sensitive(json.dumps(self.metadata))),
        }


def build_audit_report(
    config: AuditorConfig,
    audit_type: str,
    findings: Sequence[Finding],
    started_at: str,
    resolved_ips: Sequence[str] = (),
    requests_sent: int = 0,
    metadata: dict[str, Any] | None = None,
    run_uuid: str | None = None,
) -> AuditReport:
    """Build an AuditReport from collected findings sorted by severity."""
    severity_rank = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}
    sorted_findings = sorted(findings, key=lambda item: severity_rank[item.severity])
    score, grade, counts = compute_security_score(sorted_findings)
    profile_obj = config.get_profile()

    return AuditReport(
        run_uuid=run_uuid or str(uuid.uuid4()),
        target_host=config.target_host,
        resolved_ips=list(resolved_ips),
        profile=config.profile,
        profile_name=profile_obj.display_name,
        audit_type=audit_type,
        started_at=started_at,
        completed_at=utc_now_iso(),
        dry_run=config.dry_run,
        requests_sent=requests_sent,
        security_score=score,
        risk_grade=grade,
        severity_counts=counts,
        findings=sorted_findings,
        metadata=metadata or {},
    )


def _safe_filename_part(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", value).strip("_") or "target"


def save_json_report(report: AuditReport, output_dir: str | Path) -> Path:
    """Write a redacted JSON security audit report to disk."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    safe_target = _safe_filename_part(report.target_host)
    file_path = out_dir / f"cctv_audit_{safe_target}_{stamp}_{report.run_uuid[:8]}.json"
    with file_path.open("w", encoding="utf-8") as handle:
        json.dump(report.to_dict(), handle, indent=2)
    return file_path


def format_txt_report(report: AuditReport) -> str:
    """Render a clean human-readable TXT security report."""
    sections = summarize_sections(report.findings)
    lines: list[str] = [
        "=" * 78,
        f"{APP_NAME} v{APP_VERSION} - SECURITY AUDIT REPORT",
        "=" * 78,
        f"Run ID         : {report.run_uuid}",
        f"Audit Type     : {report.audit_type}",
        f"Target Host    : {report.target_host}",
        f"Resolved IPs   : {', '.join(report.resolved_ips) if report.resolved_ips else 'N/A'}",
        f"Device Profile : {report.profile_name} ({report.profile})",
        f"Manufacturer   : {report.manufacturer}",
        f"Mode           : {'DRY-RUN (Simulation)' if report.dry_run else 'Authorized Active Audit'}",
        f"Started (UTC)  : {report.started_at}",
        f"Completed (UTC): {report.completed_at}",
        f"Requests Sent  : {report.requests_sent}",
        "-" * 78,
        f"OVERALL SECURITY SCORE : {report.security_score}/100 (Grade {report.risk_grade})",
        f"OVERALL RISK LEVEL     : {report.risk_level}",
        "-" * 78,
        "Severity Summary:",
    ]

    for sev in SEVERITY_ORDER:
        lines.append(f"  - {sev.value:<10}: {report.severity_counts.get(sev.value, 0)}")

    lines.append("")
    lines.append("Assessment Sections Summary:")
    section_labels = {
        "http_security": "HTTP Security",
        "rtsp_security": "RTSP Security",
        "authentication_assessment": "Authentication & Rate-Limit",
        "sql_injection_prevention": "SQL Injection Prevention",
    }
    for key, label in section_labels.items():
        sec = sections[key]
        lines.append(
            f"  - {label:<28}: {sec['total_findings']} finding(s), "
            f"Highest={sec['highest_severity']}"
        )

    lines.extend(["", "=" * 78, "DETAILED FINDINGS", "=" * 78])

    if not report.findings:
        lines.append("No findings recorded.")
    else:
        for index, finding in enumerate(report.findings, start=1):
            lines.extend(
                [
                    "",
                    f"[{index}] [{finding.severity.value.upper()}] {finding.title} ({finding.finding_code})",
                    f"    Module     : {finding.module} | Category: {finding.category}",
                    f"    Target     : {finding.target}",
                    f"    Timestamp  : {finding.timestamp}",
                    f"    Description: {finding.description}",
                    f"    Evidence   : {finding.evidence}",
                    f"    Remediation: {finding.remediation}",
                ]
            )
            if finding.reference:
                lines.append(f"    Reference  : {finding.reference}")

    lines.extend(
        [
            "",
            "-" * 78,
            "NOTICE: Passwords, authentication tokens, Digest nonces, and session",
            "cookie values are automatically redacted from this report.",
            "=" * 78,
        ]
    )
    return redact_sensitive("\n".join(lines)) + "\n"


def save_txt_report(report: AuditReport, output_dir: str | Path) -> Path:
    """Write a redacted TXT security audit report to disk."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    safe_target = _safe_filename_part(report.target_host)
    file_path = out_dir / f"cctv_audit_{safe_target}_{stamp}_{report.run_uuid[:8]}.txt"
    with file_path.open("w", encoding="utf-8") as handle:
        handle.write(format_txt_report(report))
    return file_path
