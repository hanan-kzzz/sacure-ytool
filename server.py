"""Minimal local HTTP server for serving login.html with credential validation."""

from __future__ import annotations

import argparse
import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

BASE_DIR = Path(__file__).resolve().parent
LOGIN_FILE = BASE_DIR / "login.html"

# Server-side credentials — common default for lab testing
SERVER_USERNAME = "admin"
SERVER_PASSWORD = "admin123"


class LocalHTTPServer(ThreadingHTTPServer):
    """HTTP server configured for fast local socket reuse."""

    allow_reuse_address = True


class LoginPageHandler(BaseHTTPRequestHandler):
    """Serves only login.html on / and /login.html."""

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send_login_page(self, send_body: bool = True) -> None:
        if not LOGIN_FILE.is_file():
            self.send_error(HTTPStatus.NOT_FOUND, "login.html not found")
            return
        content = LOGIN_FILE.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if send_body:
            self.wfile.write(content)

    def _is_login_route(self) -> bool:
        return self.path.split("?", 1)[0] in {"/", "/login.html"}

    def do_GET(self) -> None:
        if self._is_login_route():
            self._send_login_page(send_body=True)
            return
        self.send_error(HTTPStatus.NOT_FOUND, "Not Found")

    def do_HEAD(self) -> None:
        if self._is_login_route():
            self._send_login_page(send_body=False)
            return
        self.send_error(HTTPStatus.NOT_FOUND, "Not Found")

    def do_POST(self) -> None:
        if self._is_login_route():
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw_body = self.rfile.read(min(length, 65536)).decode("utf-8", errors="replace") if length > 0 else ""

            username = ""
            password = ""
            ctype = self.headers.get("Content-Type", "").lower()
            if "application/json" in ctype:
                try:
                    parsed = json.loads(raw_body)
                    username = str(parsed.get("username", ""))
                    password = str(parsed.get("password", ""))
                except (ValueError, AttributeError):
                    self._send_json(400, {"error": "Invalid JSON"})
                    return
            else:
                params = parse_qs(raw_body, keep_blank_values=True)
                username = params.get("username", [""])[0]
                password = params.get("password", [""])[0]

            valid_users = {SERVER_USERNAME.lower(), "ghssalanallur", "ghssalr9078.principal@gmail.com"}
            valid_passwords = {SERVER_PASSWORD, "alanallur@09078"}
            if username.strip().lower() in valid_users and password in valid_passwords:
                self._send_json(200, {"status": "success", "message": "Login successful"})
            else:
                self._send_json(401, {"status": "error", "message": "Invalid username or password"})
            return
        self.send_error(HTTPStatus.NOT_FOUND, "Not Found")

    def _send_json(self, status_code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def create_server(host: str, port: int) -> tuple[LocalHTTPServer, int]:
    """Bind the local HTTP server, falling back across nearby ports if busy."""
    ports = [port] if port != 8000 else list(range(8000, 8011))
    last_error: OSError | None = None
    for candidate in ports:
        try:
            server = LocalHTTPServer((host, candidate), LoginPageHandler)
            return server, server.server_address[1]
        except OSError as exc:
            last_error = exc
    raise last_error if last_error is not None else OSError("Unable to bind local port")


def main() -> None:
    parser = argparse.ArgumentParser(description="Host login.html locally.")
    parser.add_argument("--host", default="127.0.0.1", help="Host interface to bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Port to listen on (default: 8000)")
    args = parser.parse_args()

    server, bound_port = create_server(args.host, args.port)
    print(f"Serving login.html at http://{args.host}:{bound_port}/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
