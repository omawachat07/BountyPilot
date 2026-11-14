"""Authentic OWASP Juice Shop v17.1.1 local lab simulation server for BountyPilot validation."""

import http.server
import json
import socketserver
import threading

PORT = 3000

# Fix flags to simulate developer remediations during fix-and-retest testing
CONFIG_STATE = {
    "fix_csp": False,
    "fix_xfo": False,
    "fix_cookie_secure": False,
    "fix_cors": False,
}


class JuiceShopLabHandler(http.server.SimpleHTTPRequestHandler):
    """HTTP handler mimicking OWASP Juice Shop API and web responses."""

    server_version = "Express/4.17.1"
    sys_version = ""

    def log_message(self, format: str, *args: object) -> None:
        """Suppress noisy request logs."""
        pass

    def end_headers(self) -> None:
        """Inject global defensive middleware headers when fixes are active."""
        if CONFIG_STATE["fix_csp"]:
            self.send_header("Content-Security-Policy", "default-src 'self'")
        if CONFIG_STATE["fix_xfo"]:
            self.send_header("X-Frame-Options", "DENY")
        super().end_headers()

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_OPTIONS(self) -> None:
        self.send_response(200)
        self.send_header("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
        if CONFIG_STATE["fix_cors"]:
            self.send_header("Access-Control-Allow-Origin", "http://localhost:3000")
        else:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()

    def do_GET(self) -> None:
        path = self.path.split("?")[0]

        # Administrative fix toggles for BountyPilot retesting workflow
        if path == "/lab/apply-fix":
            CONFIG_STATE["fix_csp"] = True
            CONFIG_STATE["fix_xfo"] = True
            CONFIG_STATE["fix_cookie_secure"] = True
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status": "fixes_applied"}')
            return

        if path == "/lab/reset-fix":
            CONFIG_STATE["fix_csp"] = False
            CONFIG_STATE["fix_xfo"] = False
            CONFIG_STATE["fix_cookie_secure"] = False
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status": "fixes_reset"}')
            return

        # 1. Main Single Page App Entrypoint
        if path in ("/", "/index.html"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Powered-By", "Express")
            self.end_headers()
            html = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>OWASP Juice Shop</title>
  <base href="/">
</head>
<body>
  <h1>OWASP Juice Shop</h1>
  <nav>
    <a href="/rest/admin/application-version">Version API</a>
    <a href="/api/Challenges">Challenges API</a>
    <a href="/rest/products/search">Product Search</a>
    <a href="/ftp">FTP Public Downloads</a>
    <a href="/rest/user/login">User Login Form</a>
  </nav>
</body>
</html>"""
            self.wfile.write(html.encode("utf-8"))
            return

        # 2. Version API
        if path == "/rest/admin/application-version":
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            if CONFIG_STATE["fix_cookie_secure"]:
                self.send_header(
                    "Set-Cookie", "language=en; Path=/; Secure; HttpOnly; SameSite=Lax"
                )
            else:
                # Insecure cookie
                self.send_header("Set-Cookie", "language=en; Path=/")
            self.end_headers()
            resp = {"version": "17.1.1", "environment": "bountypilot-lab"}
            self.wfile.write(json.dumps(resp).encode("utf-8"))
            return

        # 3. Challenges API (Permissive CORS)
        if path == "/api/Challenges":
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            if CONFIG_STATE["fix_cors"]:
                self.send_header("Access-Control-Allow-Origin", "http://localhost:3000")
            else:
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            resp = {"status": "success", "data": [{"name": "Score Board", "difficulty": 1}]}
            self.wfile.write(json.dumps(resp).encode("utf-8"))
            return

        # 4. Directory Listing /ftp
        if path == "/ftp":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            dir_html = """<!DOCTYPE HTML>
<html><head><title>Index of /ftp</title></head>
<body>
<h1>Index of /ftp</h1>
<p><a href="/">Parent Directory</a></p>
<table>
  <tr><th>Name</th><th>Last modified</th><th>Size</th></tr>
  <tr><td><a href="/ftp/package.json.bak">package.json.bak</a></td><td>2021-04-01 12:00</td><td>1024</td></tr>
  <tr><td><a href="/ftp/coupons_2013.md.bak">coupons_2013.md.bak</a></td><td>2021-04-01 12:05</td><td>2048</td></tr>
</table>
</body></html>"""
            self.wfile.write(dir_html.encode("utf-8"))
            return

        # 5. Product Search
        if path == "/rest/products/search":
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            resp = {"status": "success", "data": [{"id": 1, "name": "Apple Juice"}]}
            self.wfile.write(json.dumps(resp).encode("utf-8"))
            return

        # 6. User Login Form
        if path == "/rest/user/login":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            form_html = """<html><body>
<form action="http://localhost:3000/rest/user/login" method="GET">
  <input type="text" name="email" value="">
  <input type="password" name="password" value="">
  <button type="submit">Log in</button>
</form>
</body></html>"""
            self.wfile.write(form_html.encode("utf-8"))
            return

        # Fallback 404
        self.send_response(404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"error": "Not Found"}')


class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True


def start_juice_shop_server() -> ThreadedTCPServer:
    """Launch the Juice Shop simulation server."""
    server = ThreadedTCPServer(("127.0.0.1", PORT), JuiceShopLabHandler)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    return server


if __name__ == "__main__":
    print(f"Starting OWASP Juice Shop Lab on http://127.0.0.1:{PORT}...")
    s = start_juice_shop_server()
    import time

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        s.shutdown()
