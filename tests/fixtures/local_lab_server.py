"""Deterministic local lab HTTP server for live integration testing."""

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import ClassVar


class LocalLabHandler(BaseHTTPRequestHandler):
    """Deterministic HTTP request handler implementing deliberate security configurations."""

    server_version = "Apache/2.4.51 (Unix) OpenSSL/1.1.1l"
    sys_version = ""

    PAGES: ClassVar[dict[str, tuple[int, dict[str, str], str]]] = {
        "/": (
            200,
            {
                "Content-Type": "text/html",
                "Server": "Apache/2.4.51 (Unix)",
            },
            """<!DOCTYPE html>
            <html>
              <head><title>Local Lab Portal</title></head>
              <body>
                <h1>Welcome to Local Lab</h1>
                <a href="/profile">Profile</a>
                <a href="/admin">Admin Console</a>
                <a href="/backups/">Backups Directory</a>
                <a href="https://external-unauthorized.com/leak">Offsite Link</a>
              </body>
            </html>
            """,
        ),
        "/profile": (
            200,
            {
                "Content-Type": "text/html",
                "Set-Cookie": "session_id=live_secret_token_12345; Path=/; SameSite=None",
                "Server": "Apache/2.4.51 (Unix)",
            },
            """<!DOCTYPE html>
            <html>
              <head><title>User Profile</title></head>
              <body>
                <h1>User Profile Page</h1>
                <p>Welcome back, analyst.</p>
              </body>
            </html>
            """,
        ),
        "/admin": (
            200,
            {
                "Content-Type": "text/html",
                "Cache-Control": "public, max-age=86400",
                "Server": "Apache/2.4.51 (Unix)",
            },
            """<!DOCTYPE html>
            <html>
              <head><title>Admin Console</title></head>
              <body>
                <h1>Administrative Control Panel</h1>
                <form action="/admin/update" method="POST">
                  <input type="text" name="setting_key">
                  <button type="submit">Save</button>
                </form>
              </body>
            </html>
            """,
        ),
        "/backups/": (
            200,
            {
                "Content-Type": "text/html",
                "Server": "Apache/2.4.51 (Unix)",
            },
            """<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">
            <html>
              <head><title>Index of /backups</title></head>
              <body>
                <h1>Index of /backups</h1>
                <table>
                  <tr><th>Name</th><th>Last modified</th><th>Size</th></tr>
                  <tr><td><a href="/">Parent Directory</a></td><td></td><td>-</td></tr>
                  <tr><td><a href="db_backup.sql">db_backup.sql</a></td><td>2024-01-01</td><td>2.4M</td></tr>
                </table>
              </body>
            </html>
            """,
        ),
    }

    def do_GET(self) -> None:  # noqa: N802
        clean_path = self.path.split("?")[0]
        if clean_path in self.PAGES:
            status, headers, body = self.PAGES[clean_path]
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))
        else:
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Not Found")

    def do_HEAD(self) -> None:  # noqa: N802
        clean_path = self.path.split("?")[0]
        if clean_path in self.PAGES:
            status, headers, _ = self.PAGES[clean_path]
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Allow", "GET, HEAD, OPTIONS, TRACE")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
        self.end_headers()

    def log_message(self, _format: str, *_args: object) -> None:
        """Suppress default HTTP server logging in test output."""
        return


class LocalLabServer:
    """Manages background thread hosting LocalLabHandler on loopback."""

    def __init__(self, port: int = 0) -> None:
        self.server = HTTPServer(("127.0.0.1", port), LocalLabHandler)
        self.port = self.server.server_port
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
