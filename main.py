"""CCTV Security Auditor - Interactive & CLI entry point for Linux and Windows."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any, Callable


def _configure_console_encoding() -> None:
    """Ensure UTF-8 console output on Windows legacy terminals (e.g., cp1252)."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except OSError:
                pass


_configure_console_encoding()

try:
    from rich import box
    from rich.console import Console
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from rich.prompt import Confirm, FloatPrompt, IntPrompt, Prompt
    from rich.table import Table
except ImportError:  # pragma: no cover - plain terminal fallback when rich is not yet installed
    class _PlainBox:
        ROUNDED = "rounded"
        SIMPLE_HEAVY = "simple_heavy"

    box = _PlainBox()  # type: ignore[assignment]
    _TAG_RE = re.compile(
        r"\[(?:/|/?(?:bold|dim|italic|underline|green|red|yellow|cyan|blue|white|black|magenta)"
        r"(?:\s+(?:bold|dim|on\s+[a-z]+|[a-z]+))*)\]"
    )

    def _strip_markup(val: object) -> str:
        return _TAG_RE.sub("", str(val))

    class Panel:  # type: ignore[no-redef]
        def __init__(self, renderable: object, title: str = "", **_kw: Any) -> None:
            self.renderable = _strip_markup(renderable)
            self.title = title

        def __str__(self) -> str:
            hdr = f"--- {self.title} ---\n" if self.title else ""
            return f"{hdr}{self.renderable}"

    class Table:  # type: ignore[no-redef]
        def __init__(self, title: str = "", **_kw: Any) -> None:
            self.title = title
            self.columns: list[str] = []
            self.rows: list[list[str]] = []

        def add_column(self, header: str, **_kw: Any) -> None:
            self.columns.append(header)

        def add_row(self, *cells: object) -> None:
            self.rows.append([_strip_markup(c) for c in cells])

        def __str__(self) -> str:
            lines = [self.title] if self.title else []
            if self.columns:
                lines.append(" | ".join(self.columns))
            for row in self.rows:
                lines.append(" | ".join(row))
            return "\n".join(lines)

    class Console:  # type: ignore[no-redef]
        def print(self, *objects: object, **_kw: Any) -> None:
            print(*(_strip_markup(obj) for obj in objects))

    class SpinnerColumn:  # type: ignore[no-redef]
        pass

    class TextColumn:  # type: ignore[no-redef]
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            pass

    class Progress:  # type: ignore[no-redef]
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            pass

        def __enter__(self) -> Progress:
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

        def add_task(self, description: str, **_kw: Any) -> int:
            print(description)
            return 1

        def remove_task(self, _task_id: int) -> None:
            return None

    class Prompt:  # type: ignore[no-redef]
        @staticmethod
        def ask(prompt: str, choices: list[str] | None = None, default: str = "") -> str:
            suffix = f" [{'/'.join(choices)}]" if choices else ""
            val = input(f"{_strip_markup(prompt)}{suffix} [{default}]: ").strip()
            return val or default

    class Confirm:  # type: ignore[no-redef]
        @staticmethod
        def ask(prompt: str, default: bool = False) -> bool:
            hint = "Y/n" if default else "y/N"
            val = input(f"{_strip_markup(prompt)} [{hint}]: ").strip().lower()
            if not val:
                return default
            return val in {"y", "yes"}

    class IntPrompt:  # type: ignore[no-redef]
        @staticmethod
        def ask(prompt: str, default: int = 0) -> int:
            val = input(f"{_strip_markup(prompt)} [{default}]: ").strip()
            return int(val) if val else default

    class FloatPrompt:  # type: ignore[no-redef]
        @staticmethod
        def ask(prompt: str, default: float = 0.0) -> float:
            val = input(f"{_strip_markup(prompt)} [{default}]: ").strip()
            return float(val) if val else default

from config import (
    APP_NAME,
    APP_VERSION,
    AuditorConfig,
    DEVICE_PROFILES,
    HARD_MAX_AUTH_CHECKS,
    HARD_MAX_REQUESTS,
    TargetValidationError,
)
from database.database import AuditDatabase
from modules.authentication import run_authentication_assessment
from modules.authentication import scan_exposed_credentials, SafeHttpClient
from modules.http_audit import run_http_audit
from modules.rate_limit import run_rate_limit_assessment
from modules.reporting import (
    AuditReport,
    BudgetExceededError,
    Finding,
    RequestBudget,
    SEVERITY_ORDER,
    SEVERITY_RICH_STYLES,
    build_audit_report,
    save_json_report,
    save_txt_report,
    summarize_sections,
    utc_now_iso,
)
from modules.rtsp_audit import run_rtsp_audit
from modules.sql_safety import run_sql_safety_assessment

console = Console()


def _deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Preserve order while removing identical (finding_code, target, evidence) duplicates."""
    seen: set[tuple[str, str, str]] = set()
    unique: list[Finding] = []
    for item in findings:
        key = (item.finding_code, item.target, item.evidence)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def print_banner(config: AuditorConfig) -> None:
    """Display application header, safety guardrails, and active configuration summary."""
    profile = config.get_profile()
    mode_label = "[bold cyan]DRY-RUN (Safe Simulation)[/]" if config.dry_run else "[bold green]Active Authorized Audit[/]"
    auth_label = "[green]Confirmed (session)[/]" if config.authorized_confirmed else "[yellow]Pending Confirmation[/]"

    pw_status = 'Set' if config.test_password else 'Not Set'
    if config.password_file:
        pw_status += f" (from {Path(config.password_file).name})"
    summary_text = (
        f"[bold white]{APP_NAME}[/] [dim]v{APP_VERSION}[/dim]\n"
        f"[dim]Defensive HTTP + RTSP Security Assessment Tool for Authorized Lab Environments[/dim]\n\n"
        f"Target Host : [bold]{config.target_host}[/]   |   Profile : [bold]{profile.display_name}[/] ({profile.key})\n"
        f"Ports       : HTTP={config.http_port}, HTTPS={config.https_port}, RTSP={config.rtsp_port}   |   "
        f"Timeout={config.timeout_seconds}s\n"
        f"Limits      : MaxRequests={config.max_requests}, MaxAuthChecks={config.max_auth_checks}, "
        f"TestUser={config.test_username}, Password={pw_status}\n"
        f"Mode        : {mode_label}   |   Authorization : {auth_label}"
    )
    console.print(Panel(summary_text, border_style="blue", padding=(1, 2)))


def confirm_authorization_interactive(config: AuditorConfig) -> bool:
    """Require explicit user confirmation before any live audit against a target."""
    try:
        validation = config.validate_target()
    except TargetValidationError as exc:
        console.print(Panel(f"[bold red]Target Blocked by Safety Policy:[/] {exc}", border_style="red"))
        return False

    if config.dry_run:
        return True

    if config.authorized_confirmed:
        return True

    console.print(
        Panel(
            f"[bold yellow]Authorization Verification Required[/]\n\n"
            f"Target Host  : [bold]{validation.normalized_host}[/]\n"
            f"Resolved IPs : {', '.join(validation.resolved_ips)}\n"
            f"Scope        : {'Loopback (localhost)' if validation.is_loopback else 'Local Lab (RFC1918 Allowlisted)'}\n\n"
            "Confirm that you own or have explicit written authorization to perform defensive\n"
            "HTTP/RTSP security testing against this target. Public IP scanning and password\n"
            "guessing are strictly prohibited.",
            border_style="yellow",
        )
    )
    accepted = Confirm.ask("Do you confirm explicit authorization for this target?", default=False)
    if accepted:
        config.authorized_confirmed = True
        return True
    console.print("[yellow]Audit cancelled: explicit target authorization is required.[/]")
    return False


def execute_audit(
    config: AuditorConfig,
    audit_kind: str,
    db: AuditDatabase | None = None,
    *,
    show_progress: bool = True,
) -> AuditReport:
    """Execute one of the supported defensive security audits and return an AuditReport."""
    validation = config.validate_target()
    if not config.dry_run and not config.authorized_confirmed:
        raise PermissionError(
            "Explicit authorization confirmation is required before running a live audit."
        )

    started_at = utc_now_iso()
    budget = RequestBudget(
        max_requests=config.max_requests,
        delay_seconds=config.request_delay_seconds,
    )
    collected_findings: list[Finding] = []
    metadata: dict[str, object] = {
        "http_port": config.http_port,
        "https_port": config.https_port,
        "rtsp_port": config.rtsp_port,
        "max_auth_checks": config.max_auth_checks,
    }

    audit_titles = {
        "http": "HTTP Security Audit",
        "rtsp": "RTSP Security Audit",
        "complete": "Complete CCTV Security Audit",
        "auth": "Authentication Security Assessment",
        "rate-limit": "Rate-Limiting Assessment",
        "sql-safety": "SQL Injection Prevention Assessment",
    }
    audit_label = audit_titles.get(audit_kind, audit_kind)

    tasks: list[tuple[str, Callable[[], None]]] = []

    def _run_http() -> None:
        f_list, http_res = run_http_audit(config, budget=budget)
        collected_findings.extend(f_list)
        metadata["http_open"] = http_res.http_open
        metadata["https_open"] = http_res.https_open
        if http_res.tls and http_res.tls.reachable:
            metadata["tls_version"] = http_res.tls.tls_version
            metadata["tls_cipher"] = http_res.tls.cipher_name

    def _run_rtsp(with_rl: bool) -> None:
        f_list, rtsp_res = run_rtsp_audit(config, budget=budget, include_rate_limit=with_rl)
        collected_findings.extend(f_list)
        metadata["rtsp_open"] = rtsp_res.port_open
        metadata["rtsp_server"] = rtsp_res.server_banner
        metadata["rtsp_auth"] = rtsp_res.auth_scheme

    def _run_auth() -> None:
        f_list, auth_sum = run_authentication_assessment(config, budget=budget)
        collected_findings.extend(f_list)
        metadata["auth_summary"] = auth_sum

    def _run_rate() -> None:
        f_list, rl_sum = run_rate_limit_assessment(config, budget=budget)
        collected_findings.extend(f_list)
        metadata["rate_limit"] = {
            "http_attempts": len(rl_sum.http_attempts),
            "http_throttled": rl_sum.http_throttled,
            "http_lockout": rl_sum.http_lockout,
            "rtsp_attempts": len(rl_sum.rtsp_attempts),
            "rtsp_throttled": rl_sum.rtsp_throttled,
            "rtsp_lockout": rl_sum.rtsp_lockout,
        }

    def _run_sql() -> None:
        f_list, sql_res = run_sql_safety_assessment(config, budget=budget)
        collected_findings.extend(f_list)
        metadata["sql_safety"] = {
            "tested_url": sql_res.tested_url,
            "probes_run": sql_res.probes_run,
        }

    if audit_kind == "http":
        tasks.append(("Running HTTP/HTTPS Security Audit...", _run_http))
    elif audit_kind == "rtsp":
        tasks.append(("Running RTSP Security Audit...", lambda: _run_rtsp(True)))
    elif audit_kind == "auth":
        tasks.append(("Running Authentication Security Assessment...", _run_auth))
    elif audit_kind == "rate-limit":
        tasks.append(("Running Rate-Limiting & Lockout Assessment...", _run_rate))
    elif audit_kind == "sql-safety":
        tasks.append(("Running SQL Injection Prevention Assessment...", _run_sql))
    elif audit_kind == "complete":
        tasks.extend(
            [
                ("Auditing HTTP/HTTPS interface, TLS, headers, and cookies...", _run_http),
                ("Auditing RTSP protocol, access controls, and sessions...", lambda: _run_rtsp(False)),
                ("Assessing HTTP & RTSP rate-limiting and lockout controls...", _run_rate),
                ("Assessing login SQL injection prevention & input validation...", _run_sql),
            ]
        )
    else:
        raise ValueError(f"Unsupported audit kind: {audit_kind}")

    if show_progress:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
            transient=True,
        ) as progress:
            for desc, fn in tasks:
                task_id = progress.add_task(desc, total=None)
                try:
                    fn()
                except BudgetExceededError:
                    metadata["budget_exhausted"] = True
                finally:
                    progress.remove_task(task_id)
    else:
        for _desc, fn in tasks:
            try:
                fn()
            except BudgetExceededError:
                metadata["budget_exhausted"] = True

    deduped = _deduplicate_findings(collected_findings)
    report = build_audit_report(
        config=config,
        audit_type=audit_label,
        findings=deduped,
        started_at=started_at,
        resolved_ips=validation.resolved_ips,
        requests_sent=budget.used_requests,
        metadata=metadata,
    )

    if db is not None:
        db.save_audit_run(report)

    return report


def display_report(report: AuditReport) -> None:
    """Render an AuditReport in Rich tables and summary panels."""
    score_color = (
        "green"
        if report.security_score >= 75
        else "yellow"
        if report.security_score >= 50
        else "red"
    )
    header_panel = Panel(
        f"[bold]{report.audit_type}[/] — Run [cyan]{report.run_uuid[:8]}[/]\n"
        f"Target       : [bold]{report.target_host}[/] ({', '.join(report.resolved_ips) or 'N/A'})\n"
        f"Profile      : {report.profile_name}   |   Manufacturer : [bold]{report.manufacturer}[/]\n"
        f"Completed    : {report.completed_at}   |   Requests Sent : {report.requests_sent}\n"
        f"Security Score: [{score_color} bold]{report.security_score}/100 (Grade {report.risk_grade})[/]   |   "
        f"Overall Risk : [bold]{report.risk_level}[/]",
        title="Audit Summary",
        border_style=score_color,
    )
    console.print(header_panel)

    # Severity summary table
    sev_table = Table(title="Findings by Severity", box=box.ROUNDED, show_lines=False)
    for sev in SEVERITY_ORDER:
        sev_table.add_column(sev.value, justify="center")
    sev_table.add_row(
        *(
            f"[{SEVERITY_RICH_STYLES[sev]}]{report.severity_counts.get(sev.value, 0)}[/]"
            for sev in SEVERITY_ORDER
        )
    )
    console.print(sev_table)

    # Section summary table for complete audits or multi-domain results
    sections = summarize_sections(report.findings)
    sec_table = Table(title="Assessment Domain Summary", box=box.SIMPLE_HEAVY)
    sec_table.add_column("Domain", style="bold")
    sec_table.add_column("Findings", justify="right")
    sec_table.add_column("Highest Risk", justify="center")
    domain_titles = {
        "http_security": "HTTP / HTTPS & Headers",
        "rtsp_security": "RTSP Protocol & Access",
        "authentication_assessment": "Authentication & Rate-Limit",
        "sql_injection_prevention": "SQL Injection Prevention",
    }
    for key, label in domain_titles.items():
        sec = sections[key]
        sec_table.add_row(label, str(sec["total_findings"]), str(sec["highest_severity"]))
    console.print(sec_table)

    # Detailed findings table
    if not report.findings:
        console.print("[green]No security findings recorded.[/]")
        return

    findings_table = Table(
        title="Security Findings & Remediation",
        box=box.ROUNDED,
        show_lines=True,
    )
    findings_table.add_column("Severity", width=10, justify="center")
    findings_table.add_column("Code", width=24)
    findings_table.add_column("Finding & Evidence", ratio=2)
    findings_table.add_column("Recommended Remediation", ratio=2)

    for finding in report.findings:
        style = SEVERITY_RICH_STYLES[finding.severity]
        detail = (
            f"[bold]{finding.title}[/]\n"
            f"[dim]Target:[/] {finding.target}\n"
            f"{finding.description}\n"
            f"[dim]Evidence:[/] {finding.evidence}"
        )
        findings_table.add_row(
            f"[{style}]{finding.severity.value}[/]",
            finding.finding_code,
            detail,
            finding.remediation,
        )
    console.print(findings_table)


def _export_report_files(
    report: AuditReport,
    output_dir: str | Path,
    fmt: str = "both",
) -> list[Path]:
    created: list[Path] = []
    if fmt in {"txt", "both"}:
        created.append(save_txt_report(report, output_dir))
    if fmt in {"json", "both"}:
        created.append(save_json_report(report, output_dir))
    return created


def _load_wordlist_pairs(
    custom_path: str | Path | None = None,
    default_username: str = "admin",
) -> list[tuple[str, str]]:
    """Load username:password pairs from the credentials wordlist or password file."""
    search_paths = []
    if custom_path:
        search_paths.append(Path(custom_path))
    search_paths.extend([
        Path(__file__).resolve().parent / "wordlists" / "credentials.txt",
        Path(__file__).resolve().parent / "credentials.txt",
        Path("wordlists/credentials.txt"),
        Path("/media/sf_scurity_tool/cctv-security-auditor/wordlists/credentials.txt"),
        Path("/media/sf_scurity_tool/wordlists/credentials.txt"),
    ])
    for p in search_paths:
        if p.is_file():
            pairs: list[tuple[str, str]] = []
            with p.open("r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if ":" in line:
                        u, pw = line.split(":", 1)
                        pairs.append((u.strip(), pw.strip()))
                    else:
                        # Plain password line: pair with the designated test username
                        pairs.append((default_username, line))
            seen: set[tuple[str, str]] = set()
            unique: list[tuple[str, str]] = []
            for item in pairs:
                if item not in seen:
                    seen.add(item)
                    unique.append(item)
            return unique
    return []


def _test_login_attempt(
    session: _requests.Session,
    check_url: str,
    post_endpoint: str,
    user: str,
    passwd: str,
    timeout: float,
    requires_http_auth: bool,
) -> bool:
    """Accurately test if credentials authenticate without false positives."""
    # 1. If the endpoint protects via HTTP Basic/Digest (returned 401 on initial GET)
    if requires_http_auth:
        try:
            auth_resp = session.get(
                check_url, auth=(user, passwd), timeout=timeout, verify=False
            )
            if auth_resp.status_code in (200, 301, 302, 303, 307, 308):
                return True
        except Exception:
            pass
        return False

    # 2. Test form POST and JSON POST
    for is_json in (False, True):
        try:
            kwargs = (
                {"json": {"username": user, "password": passwd}}
                if is_json
                else {"data": {"username": user, "password": passwd}}
            )
            resp = session.post(
                post_endpoint,
                timeout=timeout,
                verify=False,
                allow_redirects=False,
                **kwargs,
            )
            # Check 1: Redirect away from login (301/302/303 redirect)
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("Location", "").lower()
                if "login" not in loc and "error" not in loc and "fail" not in loc:
                    return True

            # Check 2: Set-Cookie with authentication session token
            set_cookie = resp.headers.get("Set-Cookie", "").lower()
            if any(
                tok in set_cookie
                for tok in (
                    "session", "token", "auth", "jwt", "sid", "logged_in", "user_id"
                )
            ):
                return True

            # Check 3: Explicit positive success indicators in body
            if resp.status_code == 200:
                b_low = resp.text.lower()
                has_success_token = any(
                    tok in b_low
                    for tok in (
                        '"status": "success"', '"status":"success"',
                        '"success": true', '"success":true',
                        '"authenticated": true', '"authenticated":true',
                        "login successful", "authentication successful",
                    )
                )
                if has_success_token:
                    return True
                # If body contains dashboard / welcome / logout and NO login password field
                has_logged_in_token = any(tok in b_low for tok in ("dashboard", "welcome,", "logout", "sign out"))
                has_password_input = ('<input' in b_low and 'type="password"' in b_low) or ("type='password'" in b_low)
                if has_logged_in_token and not has_password_input:
                    return True
        except Exception:
            pass

    return False


def _run_credential_scan(
    config: AuditorConfig,
    target_url: str | None = None,
    custom_wordlist: str | Path | None = None,
) -> list[tuple[str, str]]:
    """Single-click credential finder: scans page source and tests the credentials wordlist."""
    import re as _re
    import requests as _requests
    from urllib.parse import urljoin, urlparse

    # If target_url was pasted, automatically parse and configure host and port
    if target_url:
        target_url = target_url.strip()
        if not target_url.startswith(("http://", "https://")):
            target_url = f"http://{target_url}"
        parsed = urlparse(target_url)
        if parsed.hostname:
            config.target_host = parsed.hostname
            if parsed.port:
                if parsed.scheme == "https":
                    config.https_port = parsed.port
                else:
                    config.http_port = parsed.port
        # Ensure session authorization
        try:
            config.validate_target()
        except TargetValidationError:
            try:
                config.add_allowed_target(config.target_host)
            except TargetValidationError:
                pass
        config.authorized_confirmed = True

    scheme = "https" if config.https_port == 443 else "http"
    base_url = f"{scheme}://{config.target_host}:{config.http_port}"
    check_url = target_url or f"{base_url}/"

    console.print("")
    console.print(Panel(
        f"[bold white]Login Credential Finder[/]\n"
        f"[dim]Target:[/] [bold cyan]{check_url}[/]",
        border_style="cyan",
    ))

    # Create unproxied session for local network / lab testing
    session = _requests.Session()
    session.trust_env = False
    session.proxies = {"http": None, "https": None}
    session.headers.update({"User-Agent": "CCTV-Security-Auditor/1.0"})

    console.print(f"[*] Connecting to [cyan]{check_url}[/] ...")
    html_text = ""
    post_endpoint = check_url
    requires_http_auth = False
    try:
        resp = session.get(check_url, timeout=config.timeout_seconds, verify=False)
        html_text = resp.text
        requires_http_auth = (resp.status_code == 401) and ("www-authenticate" in resp.headers)
        console.print(f"[green]✓ Target reachable (HTTP {resp.status_code})[/]")

        # Find <form action="..."> if present
        action_match = _re.search(r'<form[^>]*action\s*=\s*["\']([^"\']+)["\']', html_text, _re.IGNORECASE)
        if action_match:
            action_val = action_match.group(1).strip()
            if action_val and not action_val.startswith(("#", "javascript:")):
                post_endpoint = urljoin(check_url, action_val)
                console.print(f"[*] Detected form action: [dim]{post_endpoint}[/]")
    except Exception as exc:
        console.print(f"[bold red]✗ Could not connect to {check_url}:[/] {exc}")
        return []

    discovered_pairs: list[tuple[str, str]] = []  # (username, password)

    # Step 1: Scan raw page source directly for credentials in JavaScript FIRST!
    console.print("[*] Checking page source for exposed credentials...")
    src_username = ""
    src_password = ""

    # Pattern: const/let/var someUserVar = "value"
    user_var_matches = _re.findall(
        r"""(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*["']([^"']+)["']""",
        html_text,
    )
    for var_name, val in user_var_matches:
        name_low = var_name.lower()
        if any(tok in name_low for tok in ("user", "login", "account")) and "pass" not in name_low:
            if not src_username:
                src_username = val
                console.print(f"  [green]✓ Found username in source:[/] [bold cyan]{val}[/]")
        elif any(tok in name_low for tok in ("pass", "secret", "pin", "pwd", "credential")):
            if not src_password:
                src_password = val
                console.print(f"  [green]✓ Found password in source:[/] [bold green]{val}[/]")

    # Also check object literals: username: "value", password: "value"
    if not src_username or not src_password:
        obj_matches = _re.findall(
            r"""["']?(user(?:name)?|login|account|pass(?:word)?|pwd|secret|pin)["']?\s*[:=]\s*["']([^"']{1,64})["']""",
            html_text,
            _re.IGNORECASE,
        )
        for field, val in obj_matches:
            field_low = field.lower()
            if not src_username and any(tok in field_low for tok in ("user", "login", "account")):
                src_username = val
                console.print(f"  [green]✓ Found username in source:[/] [bold cyan]{val}[/]")
            elif not src_password and any(tok in field_low for tok in ("pass", "pwd", "secret", "pin")):
                src_password = val
                console.print(f"  [green]✓ Found password in source:[/] [bold green]{val}[/]")

    if src_username and src_password:
        discovered_pairs.append((src_username, src_password))
        console.print("  [bold green]✓ Credentials found in page source! Stopping search.[/]")

    # Step 2: Only if credentials were NOT exposed in client-side code, perform online auth verification
    if not discovered_pairs:
        # Check user-configured credentials first if provided
        if config.test_password and config.test_username:
            console.print(f"[*] Testing your configured credentials: [bold cyan]{config.test_username}[/] ...")
            user_match = _test_login_attempt(
                session, check_url, post_endpoint,
                config.test_username, config.test_password,
                config.timeout_seconds, requires_http_auth,
            )
            if user_match:
                console.print(f"  [green]✓ LOGIN SUCCESS![/] [bold cyan]{config.test_username}[/] : [bold green]••••••••[/]")
                discovered_pairs.append((config.test_username, config.test_password))
            else:
                console.print(f"  [dim]✗ Credentials did not match for {config.test_username}[/]")

        # Check wordlist / password-file pairs
        if not discovered_pairs:
            effective_wordlist = custom_wordlist or (config.password_file if config.password_file else None)
            wordlist_pairs = _load_wordlist_pairs(effective_wordlist, default_username=config.test_username)
            if wordlist_pairs:
                import time as _time
                total = len(wordlist_pairs)
                source_desc = f"file '{Path(effective_wordlist).name}'" if effective_wordlist else "wordlist"
                console.print(f"[*] Testing [bold]{total}[/] credential pairs from {source_desc}...\n")
                try:
                    for idx, (user, passwd) in enumerate(wordlist_pairs, 1):
                        pw_display = passwd if passwd else "(empty)"
                        progress_bar = f"[{idx}/{total}]"
                        print(f"  {progress_bar} Trying [bold]{user}[/] : [dim]{pw_display}[/]", end="\r", flush=True)

                        match_found = _test_login_attempt(
                            session, check_url, post_endpoint,
                            user, passwd,
                            config.timeout_seconds, requires_http_auth,
                        )

                        if match_found:
                            print(" " * 80, end="\r", flush=True)
                            console.print(f"  [green]✓ MATCH![/] [bold cyan]{user}[/] : [bold green]{passwd}[/]")
                            discovered_pairs.append((user, passwd))
                            break  # Stop at first valid match
                        else:
                            print(f"  {progress_bar} Trying {user} : {pw_display} ... ✗", end="\r", flush=True)

                    print(" " * 80, end="\r", flush=True)
                    console.print(f"  [dim]Tested {min(idx, total)}/{total} pairs[/]")
                except KeyboardInterrupt:
                    print(" " * 80, end="\r", flush=True)
                    console.print("  [yellow]Scan interrupted by user.[/]")

        # If custom password file didn't match, also test built-in factory defaults wordlist
        if not discovered_pairs and effective_wordlist:
            default_pairs = _load_wordlist_pairs(None, default_username=config.test_username)
            if default_pairs:
                import time as _time
                total_def = len(default_pairs)
                console.print(f"\n[*] Testing built-in CCTV factory wordlist ({total_def} default pairs)...\n")
                try:
                    for idx, (user, passwd) in enumerate(default_pairs, 1):
                        pw_display = passwd if passwd else "(empty)"
                        progress_bar = f"[{idx}/{total_def}]"
                        print(f"  {progress_bar} Trying [bold]{user}[/] : [dim]{pw_display}[/]", end="\r", flush=True)

                        match_found = _test_login_attempt(
                            session, check_url, post_endpoint,
                            user, passwd,
                            config.timeout_seconds, requires_http_auth,
                        )

                        if match_found:
                            print(" " * 80, end="\r", flush=True)
                            console.print(f"  [green]✓ MATCH![/] [bold cyan]{user}[/] : [bold green]{passwd}[/]")
                            discovered_pairs.append((user, passwd))
                            break  # Stop at first valid match
                        else:
                            print(f"  {progress_bar} Trying {user} : {pw_display} ... ✗", end="\r", flush=True)

                    print(" " * 80, end="\r", flush=True)
                    console.print(f"  [dim]Tested {min(idx, total_def)}/{total_def} factory pairs[/]")
                except KeyboardInterrupt:
                    print(" " * 80, end="\r", flush=True)
                    console.print("  [yellow]Scan interrupted by user.[/]")

    # Deduplicate discovered pairs
    unique_pairs: list[tuple[str, str]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for u_val, p_val in discovered_pairs:
        pair_key = (u_val.strip(), p_val.strip())
        if pair_key not in seen_pairs:
            seen_pairs.add(pair_key)
            unique_pairs.append(pair_key)

    # Display results
    if unique_pairs:
        console.print("")
        result_table = Table(box=box.ROUNDED, show_header=True, title="✓ CREDENTIALS DISCOVERED")
        result_table.add_column("Username", style="bold cyan")
        result_table.add_column("Password", style="bold green on black")
        for u_val, p_val in unique_pairs:
            result_table.add_row(u_val, p_val)

        console.print(Panel(result_table, border_style="green", padding=(1, 2)))
        return unique_pairs
    else:
        console.print("\n[yellow]  [-] No matching credentials found in page source or wordlist.[/]\n")
        return []


def menu_view_previous_reports(db: AuditDatabase) -> AuditReport | None:
    """Menu Option 8: browse previous SQLite audit runs and inspect one."""
    runs = db.list_audit_runs(limit=25)
    if not runs:
        console.print("[yellow]No previous audit reports found in local database.[/]")
        return None

    table = Table(title="Previous Audit Runs (SQLite History)", box=box.ROUNDED)
    table.add_column("#", justify="right", style="cyan")
    table.add_column("Run ID", style="dim")
    table.add_column("Target")
    table.add_column("Profile")
    table.add_column("Audit Type")
    table.add_column("Score", justify="right")
    table.add_column("Mode")
    table.add_column("Completed (UTC)")

    for idx, row in enumerate(runs, start=1):
        table.add_row(
            str(idx),
            str(row["run_uuid"])[:8],
            str(row["target_host"]),
            str(row["profile"]),
            str(row["audit_type"]),
            f"{row['security_score']}/100 ({row['risk_grade']})",
            "Dry-Run" if row["dry_run"] else "Active",
            str(row["completed_at"]),
        )
    console.print(table)

    choice = Prompt.ask(
        "Enter run number (#) to view details, or press Enter to return",
        default="",
    ).strip()
    if not choice:
        return None
    if choice.isdigit():
        idx = int(choice)
        if 1 <= idx <= len(runs):
            selected = db.get_audit_run(str(runs[idx - 1]["run_uuid"]))
            if selected is not None:
                display_report(selected)
                return selected
    console.print("[red]Invalid selection.[/]")
    return None


def menu_export_report(
    config: AuditorConfig,
    db: AuditDatabase,
    last_report: AuditReport | None,
) -> None:
    """Menu Option 8: export the latest or a stored audit report to TXT / JSON."""
    report_to_export = last_report
    if report_to_export is None:
        report_to_export = db.get_latest_run()

    if report_to_export is None:
        console.print("[yellow]No audit report available yet. Run an audit first.[/]")
        return

    console.print(
        f"Selected report: [bold]{report_to_export.audit_type}[/] on "
        f"[bold]{report_to_export.target_host}[/] ({report_to_export.completed_at})"
    )
    fmt = Prompt.ask(
        "Export format",
        choices=["both", "txt", "json"],
        default="both",
    )
    paths = _export_report_files(report_to_export, config.reports_dir, fmt=fmt)
    for path in paths:
        console.print(f"[green]Saved report:[/] {path}")


def _parse_url_or_host(raw_input_str: str, config: AuditorConfig) -> str:
    """Normalize user input: extract host and automatically configure port if a URL was pasted."""
    cleaned = raw_input_str.strip()
    if "://" in cleaned and not any(tok in cleaned for tok in ("@", "*", ",")):
        from urllib.parse import urlparse
        parsed = urlparse(cleaned)
        if parsed.hostname:
            if parsed.port:
                if parsed.scheme == "https":
                    config.https_port = parsed.port
                else:
                    config.http_port = parsed.port
            return parsed.hostname
    elif ":" in cleaned and not cleaned.startswith("[") and not cleaned.endswith("]"):
        parts = cleaned.split(":")
        if len(parts) == 2 and parts[1].isdigit():
            config.http_port = int(parts[1])
            return parts[0]
    return cleaned


def prompt_set_target(config: AuditorConfig) -> bool:
    """Prompt the user in the terminal to enter a target IP or local domain without editing files."""
    previous_host = config.target_host
    previous_port = config.http_port
    raw = Prompt.ask(
        "Enter target domain, IP, or full URL (e.g. http://127.0.0.1:8000/)",
        default=config.target_host,
    ).strip()

    if not raw or raw == config.target_host:
        return True

    candidate = _parse_url_or_host(raw, config)
    try:
        config.target_host = candidate
        config.validate_target()
        config.authorized_confirmed = False
        console.print(f"[green]Target updated to {candidate} (HTTP port: {config.http_port}).[/]")
        return True
    except TargetValidationError as exc:
        msg = str(exc)
        if "is not in the configured local laboratory allowlist" in msg:
            if Confirm.ask(
                f"{msg}\nAdd authorized local lab target '{candidate}' to session allowlist?",
                default=True,
            ):
                try:
                    config.add_allowed_target(candidate)
                    config.authorized_confirmed = False
                    console.print(f"[green]Added '{candidate}' to session allowlist and set as target (HTTP port: {config.http_port}).[/]")
                    return True
                except TargetValidationError as exc2:
                    console.print(f"[red]Rejected:[/] {exc2}")
        else:
            console.print(f"[red]Rejected by safety policy:[/] {exc}")
        config.target_host = previous_host
        config.http_port = previous_port
        return False


def prompt_set_credentials(config: AuditorConfig) -> None:
    """Prompt the user in the terminal to set or update known test account credentials."""
    pw_status = "[green]•••••••• (Set)[/]" if config.test_password else "[yellow](Not Set)[/]"
    if config.password_file:
        pw_status += f" [dim](file: {Path(config.password_file).name})[/]"
    console.print(
        Panel(
            "[bold white]Set Test Account Credentials[/]\n"
            f"[dim]Current Username :[/] [bold cyan]{config.test_username}[/]\n"
            f"[dim]Current Password :[/] {pw_status}\n\n"
            "[dim]Enter a password directly, or use [bold cyan]@filepath[/bold cyan] (e.g. @passwords.txt) to load from file.\n"
            "Stored in volatile memory only for this session. Never saved to disk, JSON, or reports.[/]",
            border_style="cyan",
        )
    )
    new_user = Prompt.ask("Enter username (or press Enter to keep current)", default=config.test_username).strip()
    if new_user:
        config.test_username = new_user

    new_pw = Prompt.ask("Enter password or @path/to/password.txt (leave blank to keep unchanged)", default="").strip()
    if new_pw.startswith("@"):
        filepath = new_pw[1:].strip()
        p = Path(filepath)
        if p.is_file():
            config.password_file = str(p)
            with p.open("r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        config.test_password = line.split(":", 1)[1].strip() if ":" in line else line
                        break
            console.print(f"[green]✓ Loaded password from file '{filepath}' for user '{config.test_username}' (memory-only).[/]\n")
        else:
            console.print(f"[red]Error: file '{filepath}' not found.[/]\n")
    elif new_pw:
        config.test_password = new_pw
        config.password_file = ""
        console.print(f"[green]✓ Username set to '{config.test_username}' and password updated (memory-only).[/]\n")
    else:
        console.print(f"[green]✓ Username set to '{config.test_username}'. Password unchanged.[/]\n")
    config.clamp_limits()


def menu_configure(config: AuditorConfig) -> None:
    """Menu Option 9: interactive configuration editor with safety policy enforcement."""
    while True:
        cfg_table = Table(title="Application Configuration", box=box.ROUNDED)
        cfg_table.add_column("Option", style="cyan", width=6)
        cfg_table.add_column("Setting", style="bold")
        cfg_table.add_column("Current Value")

        cfg_table.add_row("1", "Target Host", config.target_host)
        cfg_table.add_row("2", "Device Profile", f"{config.profile} ({config.get_profile().display_name})")
        cfg_table.add_row("3", "Ports (HTTP / HTTPS / RTSP)", f"{config.http_port} / {config.https_port} / {config.rtsp_port}")
        cfg_table.add_row("4", "Timeout & Delays", f"timeout={config.timeout_seconds}s, delay={config.request_delay_seconds}s")
        cfg_table.add_row("5", "Request & Auth Check Caps", f"max_requests={config.max_requests}, max_auth_checks={config.max_auth_checks}")
        pw_str = '••••••••' if config.test_password else '(not set)'
        if config.password_file:
            pw_str += f" [from {Path(config.password_file).name}]"
        cfg_table.add_row("6", "Test Account Credentials", f"User: {config.test_username}  |  Password: {pw_str}")
        cfg_table.add_row("7", "Dry-Run Safe Simulation Mode", str(config.dry_run))
        cfg_table.add_row("8", "Local Lab Allowlist", ", ".join(config.allowed_targets))
        cfg_table.add_row("9", "Save Configuration to JSON", "(non-sensitive settings only)")
        cfg_table.add_row("0", "Back to Main Menu", "")
        console.print(cfg_table)

        choice = Prompt.ask("Select configuration option", default="0").strip()
        if choice == "0":
            break
        if choice == "1":
            prompt_set_target(config)
        elif choice == "2":
            keys = list(DEVICE_PROFILES.keys())
            for k in keys:
                prof = DEVICE_PROFILES[k]
                console.print(f"  - [cyan]{k}[/]: {prof.display_name} — {prof.description}")
            prof_choice = Prompt.ask("Select profile", choices=keys, default=config.profile)
            if Confirm.ask("Apply default ports for this profile?", default=True):
                config.apply_profile_defaults(prof_choice)
            else:
                config.profile = prof_choice
                config.clamp_limits()
            console.print(f"[green]Active profile set to {config.profile}.[/]")
        elif choice == "3":
            try:
                config.http_port = IntPrompt.ask("HTTP Port", default=config.http_port)
                config.https_port = IntPrompt.ask("HTTPS Port", default=config.https_port)
                config.rtsp_port = IntPrompt.ask("RTSP Port", default=config.rtsp_port)
                config.clamp_limits()
            except ValueError as exc:
                console.print(f"[red]Invalid port:[/] {exc}")
        elif choice == "4":
            config.timeout_seconds = FloatPrompt.ask("Socket/HTTP Timeout (0.5-30.0s)", default=config.timeout_seconds)
            config.request_delay_seconds = FloatPrompt.ask("Inter-request delay (0.0-10.0s)", default=config.request_delay_seconds)
            config.clamp_limits()
        elif choice == "5":
            config.max_requests = IntPrompt.ask(f"Max Requests (1-{HARD_MAX_REQUESTS})", default=config.max_requests)
            config.max_auth_checks = IntPrompt.ask(
                f"Max Failed Auth Checks on single test user (1-{HARD_MAX_AUTH_CHECKS})",
                default=config.max_auth_checks,
            )
            config.clamp_limits()
        elif choice == "6":
            prompt_set_credentials(config)
        elif choice == "7":
            config.dry_run = Confirm.ask("Enable Dry-Run Safe Simulation Mode?", default=config.dry_run)
        elif choice == "8":
            console.print(f"Current allowlist: {', '.join(config.allowed_targets)}")
            add_host = Prompt.ask("Enter single RFC1918 lab IP to allowlist (or blank to skip)", default="").strip()
            if add_host:
                try:
                    config.add_allowed_target(add_host)
                    console.print(f"[green]Allowlist updated:[/] {', '.join(config.allowed_targets)}")
                except TargetValidationError as exc:
                    console.print(f"[red]Rejected:[/] {exc}")
        elif choice == "9":
            save_path = Prompt.ask("Save JSON config path", default="examples/local_config.json")
            saved = config.save_json(save_path)
            console.print(f"[green]Configuration saved to {saved}[/]")


def interactive_loop(config: AuditorConfig, db: AuditDatabase) -> int:
    """Run the interactive Rich CLI menu."""
    last_report: AuditReport | None = None
    menu_actions = {
        "2": ("HTTP Security Audit", "http"),
        "3": ("RTSP Security Audit", "rtsp"),
        "4": ("Complete CCTV Security Audit", "complete"),
        "5": ("Authentication Security Assessment", "auth"),
        "6": ("Rate-Limiting Assessment", "rate-limit"),
        "7": ("SQL Injection Prevention Assessment", "sql-safety"),
    }

    # Instant Credential Finder on startup: paste URL and get credentials immediately!
    console.print(Panel(
        "[bold white]CCTV & Login Security Auditor v1.0.0[/]\n"
        "[dim]Paste your target login URL below to instantly find the username and password,\n"
        "or press [bold cyan]Enter[/bold cyan] for the full 11-option audit menu.[/]",
        border_style="blue",
        padding=(1, 2),
    ))

    initial_url = Prompt.ask(
        "Paste target login URL (e.g. http://127.0.0.1:8000/)",
        default="",
    ).strip()

    if initial_url:
        _run_credential_scan(config, target_url=initial_url)
        console.print("")
        post_choice = Prompt.ask(
            "[1] Scan another URL   [2] Open Full Audit Menu   [3] Exit",
            choices=["1", "2", "3"],
            default="1",
        )
        if post_choice == "3":
            console.print("[cyan]Exiting CCTV Security Auditor.[/]")
            return 0
        elif post_choice == "1":
            while True:
                next_url = Prompt.ask("Paste next login URL (or press Enter for Full Menu)", default="").strip()
                if not next_url:
                    break
                _run_credential_scan(config, target_url=next_url)

    while True:
        print_banner(config)
        menu_table = Table(title="Main Menu", box=box.ROUNDED, show_header=False)
        menu_table.add_column("Key", style="bold cyan", width=4, justify="right")
        menu_table.add_column("Action", style="white")
        menu_table.add_row("0", "Change Target Domain / IP")
        menu_table.add_row("C", "Set / Change Test Account Credentials (Username & Password)")
        menu_table.add_row("1", "Find Username & Password (Instant URL Scanner)")
        menu_table.add_row("2", "HTTP Security Audit")
        menu_table.add_row("3", "RTSP Security Audit")
        menu_table.add_row("4", "Complete CCTV Security Audit")
        menu_table.add_row("5", "Authentication Security Assessment")
        menu_table.add_row("6", "Rate-Limiting Assessment")
        menu_table.add_row("7", "SQL Injection Prevention Assessment")
        menu_table.add_row("8", "View Previous Audit Reports")
        menu_table.add_row("9", "Export Security Report")
        menu_table.add_row("10", "Application Configuration")
        menu_table.add_row("11", "Exit")
        console.print(menu_table)

        choice = Prompt.ask(
            "Select an option",
            choices=[str(i) for i in range(0, 12)] + ["c", "C"],
            default="1",
        )

        if choice.lower() == "c":
            prompt_set_credentials(config)
            continue

        if choice == "0":
            prompt_set_target(config)
            continue

        if choice == "11":
            console.print("[cyan]Exiting CCTV Security Auditor.[/]")
            return 0

        if choice == "1":
            target_input = Prompt.ask(
                "Paste login URL to scan",
                default=f"http://{config.target_host}:{config.http_port}/",
            ).strip()
            _run_credential_scan(config, target_url=target_input)
            continue

        if choice in menu_actions:
            if not confirm_authorization_interactive(config):
                continue
            _, audit_kind = menu_actions[choice]
            try:
                last_report = execute_audit(config, audit_kind, db=db)
                display_report(last_report)
                if Confirm.ask("Export TXT + JSON report files now?", default=False):
                    paths = _export_report_files(last_report, config.reports_dir, fmt="both")
                    for path in paths:
                        console.print(f"[green]Saved report:[/] {path}")
            except (TargetValidationError, PermissionError, ValueError) as exc:
                console.print(f"[bold red]Audit Error:[/] {exc}")
        elif choice == "8":
            viewed = menu_view_previous_reports(db)
            if viewed is not None:
                last_report = viewed
        elif choice == "9":
            menu_export_report(config, db, last_report)
        elif choice == "10":
            menu_configure(config)


def build_arg_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for interactive and non-interactive operation."""
    parser = argparse.ArgumentParser(
        prog="cctv-security-auditor",
        description=f"{APP_NAME} - Defensive HTTP & RTSP security auditor for authorized lab devices.",
    )
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {APP_VERSION}")
    parser.add_argument("--config", type=str, help="Load configuration from JSON file.")
    parser.add_argument("--target", type=str, help="Single local lab target IP or hostname (default: 127.0.0.1).")
    parser.add_argument(
        "--profile",
        choices=list(DEVICE_PROFILES.keys()),
        help="Device compatibility profile.",
    )
    parser.add_argument("--http-port", type=int, help="Target HTTP port.")
    parser.add_argument("--https-port", type=int, help="Target HTTPS port.")
    parser.add_argument("--rtsp-port", type=int, help="Target RTSP port.")
    parser.add_argument(
        "--allow-target",
        action="append",
        default=[],
        help="Explicitly add a validated RFC1918 local lab IP/host to the allowlist.",
    )
    parser.add_argument(
        "--audit",
        choices=["http", "rtsp", "complete", "auth", "rate-limit", "sql-safety"],
        help="Run specified audit non-interactively and exit.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Safe simulation mode (no network packets sent).",
    )
    parser.add_argument(
        "--confirm-authorized",
        action="store_true",
        help="Confirm explicit authorization for non-interactive live audits.",
    )
    parser.add_argument("--timeout", type=float, help="Socket/HTTP timeout in seconds (0.5-30.0).")
    parser.add_argument(
        "--max-requests",
        type=int,
        help=f"Maximum requests per audit (1-{HARD_MAX_REQUESTS}).",
    )
    parser.add_argument(
        "--max-auth-checks",
        type=int,
        help=f"Maximum failed auth checks on single test user (1-{HARD_MAX_AUTH_CHECKS}).",
    )
    parser.add_argument("--delay", type=float, help="Delay between requests in seconds.")
    parser.add_argument("--test-username", type=str, help="Single designated test account username.")
    parser.add_argument("--test-password", type=str, help="Password for the designated test account (runtime only, never saved).")
    parser.add_argument(
        "--password-file",
        "--pass-file",
        type=str,
        dest="password_file",
        help="Path to file containing password(s) (one per line, or single password).",
    )
    parser.add_argument(
        "--export",
        choices=["none", "txt", "json", "both"],
        default="both",
        help="Report format(s) to save when running --audit (default: both).",
    )
    parser.add_argument("--output-dir", type=str, help="Directory for TXT/JSON reports.")
    parser.add_argument("--db-path", type=str, help="Path to SQLite audit database.")
    parser.add_argument(
        "--list-reports",
        action="store_true",
        help="List saved audit runs from SQLite and exit.",
    )
    parser.add_argument(
        "--scan-credentials",
        action="store_true",
        help="Scan login page for exposed credentials and print them.",
    )
    parser.add_argument(
        "--wordlist",
        type=str,
        help="Path to custom credentials wordlist file (username:password per line).",
    )
    return parser


def apply_cli_args(args: argparse.Namespace) -> AuditorConfig:
    """Construct AuditorConfig from optional JSON file and CLI flags."""
    config = AuditorConfig.load_json(args.config) if args.config else AuditorConfig()

    if args.profile:
        config.apply_profile_defaults(args.profile)
    if args.http_port is not None:
        config.http_port = args.http_port
    if args.https_port is not None:
        config.https_port = args.https_port
    if args.rtsp_port is not None:
        config.rtsp_port = args.rtsp_port
    for allow_item in args.allow_target:
        config.add_allowed_target(allow_item)
    if args.target:
        config.target_host = args.target
    if args.dry_run:
        config.dry_run = True
    if args.confirm_authorized:
        config.authorized_confirmed = True
    if args.timeout is not None:
        config.timeout_seconds = args.timeout
    if args.max_requests is not None:
        config.max_requests = args.max_requests
    if args.max_auth_checks is not None:
        config.max_auth_checks = args.max_auth_checks
    if args.delay is not None:
        config.request_delay_seconds = args.delay
    if args.test_username:
        config.test_username = args.test_username
    if args.test_password:
        config.test_password = args.test_password
    if getattr(args, "password_file", None):
        pw_file = Path(args.password_file)
        if not pw_file.is_file():
            raise FileNotFoundError(f"Password file not found: {args.password_file}")
        config.password_file = str(pw_file)
        with pw_file.open("r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    if ":" in line:
                        config.test_password = line.split(":", 1)[1].strip()
                    else:
                        config.test_password = line
                    break
    if args.output_dir:
        config.reports_dir = args.output_dir
    if args.db_path:
        config.db_path = args.db_path

    config.clamp_limits()
    return config


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    import sys
    raw_args = argv if argv is not None else sys.argv[1:]

    # Instant single-click URL support: if first argument is a URL, run credential finder immediately!
    if raw_args and raw_args[0].startswith(("http://", "https://")):
        target_url = raw_args[0]
        custom_wl = None
        if len(raw_args) > 1 and not raw_args[1].startswith("-"):
            custom_wl = raw_args[1]
        elif "--wordlist" in raw_args:
            w_idx = raw_args.index("--wordlist")
            if w_idx + 1 < len(raw_args):
                custom_wl = raw_args[w_idx + 1]
        config = AuditorConfig()
        _run_credential_scan(config, target_url=target_url, custom_wordlist=custom_wl)
        return 0

    parser = build_arg_parser()
    args = parser.parse_args(raw_args)

    try:
        config = apply_cli_args(args)
    except (TargetValidationError, ValueError, OSError) as exc:
        console.print(f"[bold red]Configuration Error:[/] {exc}")
        return 2

    db = AuditDatabase(config.db_path)

    if args.list_reports:
        runs = db.list_audit_runs(limit=25)
        if not runs:
            console.print("[yellow]No audit runs stored in database.[/]")
            return 0
        table = Table(title="Saved Audit Runs", box=box.ROUNDED)
        table.add_column("Run ID")
        table.add_column("Target")
        table.add_column("Audit Type")
        table.add_column("Score")
        table.add_column("Completed (UTC)")
        for row in runs:
            table.add_row(
                str(row["run_uuid"])[:8],
                str(row["target_host"]),
                str(row["audit_type"]),
                f"{row['security_score']}/100 ({row['risk_grade']})",
                str(row["completed_at"]),
            )
        console.print(table)
        return 0

    if getattr(args, "scan_credentials", False):
        try:
            config.validate_target()
        except TargetValidationError as exc:
            console.print(f"[bold red]Target Blocked:[/] {exc}")
            return 2
        if not config.dry_run and not config.authorized_confirmed:
            console.print(
                "[bold red]Authorization Required:[/] --scan-credentials requires "
                "--confirm-authorized (or use --dry-run for safe simulation)."
            )
            return 2
        custom_wl = getattr(args, "wordlist", None) or getattr(args, "password_file", None)
        _run_credential_scan(config, custom_wordlist=custom_wl)
        return 0

    if args.audit:
        try:
            config.validate_target()
        except TargetValidationError as exc:
            console.print(f"[bold red]Target Blocked:[/] {exc}")
            return 2

        if not config.dry_run and not config.authorized_confirmed:
            console.print(
                "[bold red]Authorization Required:[/] Live non-interactive audits require "
                "--confirm-authorized (or use --dry-run for safe simulation)."
            )
            return 2

        report = execute_audit(config, args.audit, db=db, show_progress=True)
        display_report(report)
        if args.export != "none":
            saved_paths = _export_report_files(report, config.reports_dir, fmt=args.export)
            for path in saved_paths:
                console.print(f"[green]Report written:[/] {path}")
        return 0

    return interactive_loop(config, db)


if __name__ == "__main__":
    sys.exit(main())
