"""Local simulated HTTP and RTSP CCTV lab server for authorized offline testing."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import secrets
import socketserver
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


@dataclass
class SimulationState:
    """Thread-safe configuration and attempt counters for the simulated CCTV server."""

    mode: str = "vulnerable"  # "vulnerable" or "hardened"
    vendor_banner: str = "Simulated-CCTV-Webs/1.0"
    rtsp_banner: str = "Simulated-RTSP-Server/1.0"
    http_auth_mode: str = "form"  # "form", "basic", "digest"
    rtsp_auth_mode: str = "none"  # "none", "basic", "digest"
    hardened_headers: bool = False
    hardened_cookies: bool = False
    enable_rate_limit: bool = False
    rate_limit_threshold: int = 3
    simulate_sql_error: bool = True
    require_rtsp_auth_before_session: bool = False
    close_partial_rtsp: bool = True
    digest_static_nonce: bool = False
    # Ephemeral per-instance synthetic password (never hardcoded)
    _ephemeral_secret: str = field(default_factory=lambda: secrets.token_hex(16))
    _static_nonce: str = field(default_factory=lambda: secrets.token_hex(8))
    _lock: threading.Lock = field(default_factory=threading.Lock)
    http_failures: int = 0
    rtsp_failures: int = 0

    @classmethod
    def from_preset(cls, mode: str) -> SimulationState:
        if mode == "hardened":
            return cls(
                mode="hardened",
                vendor_banner="CCTV-Webs",
                rtsp_banner="CCTV-RTSP",
                http_auth_mode="digest",
                rtsp_auth_mode="digest",
                hardened_headers=True,
                hardened_cookies=True,
                enable_rate_limit=True,
                rate_limit_threshold=3,
                simulate_sql_error=False,
                require_rtsp_auth_before_session=True,
                close_partial_rtsp=True,
                digest_static_nonce=False,
            )
        return cls(
            mode="vulnerable",
            vendor_banner="Hikvision-Webs/2.1",
            rtsp_banner="Zibronics-RTSP/1.2",
            http_auth_mode="form",
            rtsp_auth_mode="none",
            hardened_headers=False,
            hardened_cookies=False,
            enable_rate_limit=False,
            simulate_sql_error=True,
            require_rtsp_auth_before_session=False,
            close_partial_rtsp=False,
            digest_static_nonce=True,
        )

    def next_nonce(self) -> str:
        if self.digest_static_nonce:
            return self._static_nonce
        return secrets.token_hex(12)

    def record_http_failure(self) -> tuple[int, bool]:
        with self._lock:
            self.http_failures += 1
            locked = self.enable_rate_limit and self.http_failures >= self.rate_limit_threshold
            return self.http_failures, locked

    def record_rtsp_failure(self) -> tuple[int, bool]:
        with self._lock:
            self.rtsp_failures += 1
            locked = self.enable_rate_limit and self.rtsp_failures >= self.rate_limit_threshold
            return self.rtsp_failures, locked


class _SimHttpHandler(BaseHTTPRequestHandler):
    server_version = "SimulatedCCTV"
    sys_version = ""

    @property
    def sim(self) -> SimulationState:
        return self.server.sim_state  # type: ignore[attr-defined]

    def version_string(self) -> str:
        return self.sim.vendor_banner

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _apply_headers(self) -> None:
        if self.sim.hardened_headers:
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

        cookie_flags = "Path=/; HttpOnly; SameSite=Strict" if self.sim.hardened_cookies else "Path=/"
        self.send_header("Set-Cookie", f"cctv_session=sim_cookie_value_999; {cookie_flags}")

    def _send_json(self, status: int, payload: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self._apply_headers()
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: int, html: str, extra_headers: dict[str, str] | None = None) -> None:
        body = html.encode("utf-8")
        self.send_response(status)
        self._apply_headers()
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _challenge_header(self) -> str:
        nonce = self.sim.next_nonce()
        if self.sim.http_auth_mode == "basic":
            return 'Basic realm="CCTV Lab Camera"'
        return f'Digest realm="CCTV Lab Camera", qop="auth", algorithm=SHA-256, nonce="{nonce}"'

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]

        if path in {"/", "/login", "/doc/page/login.asp", "/login.html"}:
            if self.sim.http_auth_mode in {"basic", "digest"}:
                auth_hdr = self.headers.get("Authorization", "")
                if auth_hdr:
                    _, locked = self.sim.record_http_failure()
                    if locked:
                        self._send_json(
                            429,
                            {"error": "Too many failed attempts; temporarily locked"},
                            {"Retry-After": "60"},
                        )
                        return
                self._send_json(401, {"error": "Authentication required"}, {"WWW-Authenticate": self._challenge_header()})
                return

            csrf_input = '<input type="hidden" name="csrf_token" value="sim-token">' if self.sim.hardened_headers else ""
            html = (
                "<html><head><title>CCTV Lab Login</title></head><body>"
                "<form method='POST' action='/api/login'>"
                f"{csrf_input}"
                "<input type='text' name='username'>"
                "<input type='password' name='password'>"
                "<button type='submit'>Login</button></form></body></html>"
            )
            self._send_html(200, html)
            return

        if path in {"/api/device/info", "/ISAPI/System/deviceInfo", "/cgi-bin/deviceinfo.cgi"}:
            if self.sim.mode == "vulnerable":
                self._send_json(
                    200,
                    {"device": "LabCamera-Sim", "firmware": "V5.5.80", "serial": "SIM-0001"},
                )
            else:
                self._send_json(401, {"error": "Unauthorized"}, {"WWW-Authenticate": self._challenge_header()})
            return

        if path in {"/api/login", "/api/auth", "/ISAPI/Security/userCheck"}:
            if self.sim.http_auth_mode in {"basic", "digest"}:
                auth_hdr = self.headers.get("Authorization", "")
                if auth_hdr:
                    _, locked = self.sim.record_http_failure()
                    if locked:
                        self._send_json(
                            429,
                            {"error": "Too many requests; account locked"},
                            {"Retry-After": "60"},
                        )
                        return
                self._send_json(401, {"error": "Unauthorized"}, {"WWW-Authenticate": self._challenge_header()})
            else:
                self._send_json(405, {"error": "POST required"})
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw_body = self.rfile.read(min(length, 16384)).decode("utf-8", errors="replace")

        username = ""
        ctype = self.headers.get("Content-Type", "").lower()
        if "application/json" in ctype:
            try:
                parsed = json.loads(raw_body)
                username = str(parsed.get("username", ""))
            except ValueError:
                self._send_json(400, {"error": "Invalid JSON"})
                return
        else:
            for pair in raw_body.split("&"):
                if pair.startswith("username="):
                    from urllib.parse import unquote_plus

                    username = unquote_plus(pair.split("=", 1)[1])

        if path in {"/api/login", "/api/auth", "/login", "/cgi-bin/login.cgi"}:
            # Safe deterministic error simulation (NO database query executed)
            if self.sim.simulate_sql_error and any(ch in username for ch in ("'", '"', "\\")):
                self._send_html(
                    500,
                    "Internal Server Error: sqlite3.OperationalError: near \"'\": syntax error",
                )
                return

            if len(username) > 128 or any(ch in username for ch in ("'", '"', ";", "\\", "/*")):
                self._send_json(400, {"error": "Invalid input format"})
                return

            _, locked = self.sim.record_http_failure()
            if locked:
                self._send_json(
                    429,
                    {"error": "Too many failed login attempts; account temporarily locked"},
                    {"Retry-After": "60"},
                )
                return

            self._send_json(401, {"error": "Invalid username or password"})
            return

        self._send_json(404, {"error": "Not found"})


class _SimRtspHandler(socketserver.BaseRequestHandler):
    @property
    def sim(self) -> SimulationState:
        return self.server.sim_state  # type: ignore[attr-defined]

    def handle(self) -> None:
        self.request.settimeout(1.5)
        while True:
            buf = bytearray()
            while True:
                try:
                    chunk = self.request.recv(4096)
                except OSError:
                    if self.sim.close_partial_rtsp and buf:
                        self.request.sendall(
                            f"RTSP/1.0 408 Request Timeout\r\nServer: {self.sim.rtsp_banner}\r\n\r\n".encode("utf-8")
                        )
                    return
                if not chunk:
                    return
                buf.extend(chunk)
                if b"\r\n\r\n" in buf or b"\n\n" in buf:
                    break
                if len(buf) > 16384:
                    return

            text = buf.decode("utf-8", errors="replace")
            lines = [ln.rstrip("\r") for ln in text.splitlines() if ln.strip()]
            if not lines:
                return
            parts = lines[0].split(" ", 2)
            method = parts[0].upper() if parts else ""
            headers: dict[str, str] = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            cseq = headers.get("cseq", "1")

            resp = self._dispatch_rtsp(method, cseq, headers)
            self.request.sendall(resp.encode("utf-8"))

    def _challenge_line(self) -> str:
        if self.sim.rtsp_auth_mode == "basic":
            return 'WWW-Authenticate: Basic realm="Simulated-RTSP"'
        nonce = self.sim.next_nonce()
        if self.sim.mode == "hardened":
            return f'WWW-Authenticate: Digest realm="Simulated-RTSP", qop="auth", algorithm=SHA-256, nonce="{nonce}"'
        return f'WWW-Authenticate: Digest realm="Simulated-RTSP", nonce="{nonce}"'

    def _format_resp(self, status: str, extra_headers: list[str] | None = None, body: str = "") -> str:
        hdrs = [f"RTSP/1.0 {status}", f"Server: {self.sim.rtsp_banner}"]
        if extra_headers:
            hdrs.extend(extra_headers)
        if body:
            hdrs.append(f"Content-Length: {len(body.encode('utf-8'))}")
        return "\r\n".join(hdrs) + "\r\n\r\n" + body

    def _dispatch_rtsp(self, method: str, cseq: str, headers: dict[str, str]) -> str:
        if method == "OPTIONS":
            public = (
                "OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN"
                if self.sim.mode == "hardened"
                else "OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN, SET_PARAMETER"
            )
            return self._format_resp("200 OK", [f"CSeq: {cseq}", f"Public: {public}"])

        auth = headers.get("authorization", "")

        if method == "GET_PARAMETER" and "session" in headers:
            if not self.sim.require_rtsp_auth_before_session and not auth:
                return self._format_resp("454 Session Not Found", [f"CSeq: {cseq}"])

        if self.sim.rtsp_auth_mode == "none":
            if method == "DESCRIBE":
                sdp = "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=Simulated Stream\r\nm=video 0 RTP/AVP 96\r\n"
                return self._format_resp(
                    "200 OK",
                    [f"CSeq: {cseq}", "Content-Type: application/sdp"],
                    sdp,
                )
            if method == "SETUP":
                return self._format_resp(
                    "200 OK",
                    [f"CSeq: {cseq}", "Session: 12345", "Transport: RTP/AVP;unicast;server_port=50002-50003"],
                )
            return self._format_resp("200 OK", [f"CSeq: {cseq}"])

        # Authenticated RTSP mode
        if auth:
            _, locked = self.sim.record_rtsp_failure()
            if locked:
                return self._format_resp(
                    "429 Too Many Requests",
                    [f"CSeq: {cseq}", "Retry-After: 60"],
                )
        return self._format_resp("401 Unauthorized", [f"CSeq: {cseq}", self._challenge_line()])


class _ThreadedHttpServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], sim_state: SimulationState) -> None:
        self.sim_state = sim_state
        super().__init__(server_address, _SimHttpHandler)


class _ThreadedRtspServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], sim_state: SimulationState) -> None:
        self.sim_state = sim_state
        super().__init__(server_address, _SimRtspHandler)


class SimulatedCctvLab:
    """Context-managed localhost HTTP + RTSP CCTV simulator for safe lab testing."""

    def __init__(
        self,
        sim_state: SimulationState | None = None,
        http_port: int = 0,
        rtsp_port: int = 0,
    ) -> None:
        self.state = sim_state or SimulationState.from_preset("vulnerable")
        self._http_server = _ThreadedHttpServer(("127.0.0.1", http_port), self.state)
        self._rtsp_server = _ThreadedRtspServer(("127.0.0.1", rtsp_port), self.state)
        self.http_port: int = int(self._http_server.server_address[1])
        self.rtsp_port: int = int(self._rtsp_server.server_address[1])
        self._http_thread = threading.Thread(target=self._http_server.serve_forever, daemon=True)
        self._rtsp_thread = threading.Thread(target=self._rtsp_server.serve_forever, daemon=True)

    def start(self) -> SimulatedCctvLab:
        self._http_thread.start()
        self._rtsp_thread.start()
        return self

    def stop(self) -> None:
        self._http_server.shutdown()
        self._http_server.server_close()
        self._rtsp_server.shutdown()
        self._rtsp_server.server_close()

    def __enter__(self) -> SimulatedCctvLab:
        return self.start()

    def __exit__(self, *_args: object) -> None:
        self.stop()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Localhost-only simulated CCTV HTTP + RTSP server for lab testing."
    )
    parser.add_argument(
        "--mode",
        choices=["vulnerable", "hardened"],
        default="vulnerable",
        help="Security posture preset to simulate (default: vulnerable).",
    )
    parser.add_argument("--http-port", type=int, default=8080, help="Local HTTP port (default: 8080).")
    parser.add_argument("--rtsp-port", type=int, default=8554, help="Local RTSP port (default: 8554).")
    args = parser.parse_args()

    state = SimulationState.from_preset(args.mode)
    lab = SimulatedCctvLab(sim_state=state, http_port=args.http_port, rtsp_port=args.rtsp_port)
    lab.start()
    print(
        f"Simulated CCTV Lab ({args.mode}) listening on 127.0.0.1 "
        f"[HTTP:{lab.http_port}, RTSP:{lab.rtsp_port}]. Press Ctrl+C to stop."
    )
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nStopping simulated CCTV server...")
    finally:
        lab.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
