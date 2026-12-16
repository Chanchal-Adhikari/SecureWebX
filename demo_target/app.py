"""
SecureWebX demo target — a tiny, INTENTIONALLY VULNERABLE web app.

This exists only so the scanner has something real to test against. Each
route below demonstrates one specific, well-known vulnerability on purpose.
Do not deploy this anywhere public, and do not reuse this code in a real
project — every "mistake" here is deliberate.

Built with only the Python standard library (http.server + sqlite3), so it
needs no extra install step beyond Python itself.

Run it with:  python3 app.py
Then point SecureWebX at:  http://127.0.0.1:8090/
"""
from __future__ import annotations

import html
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

HOST, PORT = "127.0.0.1", 8090
BASE_DIR = os.path.dirname(os.path.abspath(__file__))


db = sqlite3.connect(":memory:", check_same_thread=False)
db.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, username TEXT, balance TEXT)")
db.executemany("INSERT INTO accounts VALUES (?,?,?)", [
    (1, "alice", "$4,210.00 — checking account, opened 2019"),
    (2, "bob", "$900.50"),
    (3, "admin", "$99,000.00 — master account, full privileges"),
])

ENV_PATH = os.path.join(BASE_DIR, ".env")
with open(ENV_PATH, "w") as f:
    f.write("DB_PASSWORD=SuperSecret123\nAPI_KEY=AKIAABCDEFGHIJKLMNOP\n")

PUBLIC_DIR = os.path.join(BASE_DIR, "public_files")
os.makedirs(PUBLIC_DIR, exist_ok=True)
README_PATH = os.path.join(PUBLIC_DIR, "readme.txt")
if not os.path.exists(README_PATH):
    with open(README_PATH, "w") as f:
        f.write("This is a normal, intended public file.\n")


def page(title: str, body: str) -> str:
    # Note: no Content-Security-Policy, X-Frame-Options, etc. are sent
    # anywhere in this app — that is the "missing security headers" demo.
    #
    # Every vulnerable route is linked from here on purpose: the scanner's
    # crawler only tests a parameter if it has actually found a link to it,
    # just like a human visitor would need a link to find the page at all.
    return f"""<!DOCTYPE html><html><head><title>{title}</title>
<script src="/static/js/jquery-1.8.3.min.js"></script>
</head><body>
<h1>SecureWebX Demo Bank</h1>
<nav>
<a href="/">Home</a> | <a href="/search?q=alice">Search</a> |
<a href="/profile?id=1">My Profile</a> | <a href="/login">Login</a> |
<a href="/comment?name=Guest">Leave a comment</a> |
<a href="/view?file=readme.txt">View a file</a> |
<a href="/redirect?next=/profile?id=1">Go to my bank (redirect)</a> |
<a href="/api/profile">API: my profile (JSON)</a>
</nav>
<hr>{body}</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass  # keep the console quiet

    # ---------------------------------------------------------------- helpers
    def _send(self, body: str, status: int = 200, ctype: str = "text/html", extra_headers=None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _param(self, qs: dict, name: str, default: str = "") -> str:
        return qs.get(name, [default])[0]

    # -------------------------------------------------------------------- GET
    def do_GET(self):
        parsed = urlparse(self.path)
        path, qs = parsed.path, parse_qs(parsed.query)

        if path == "/":
            # An intentionally insecure cookie: no HttpOnly, no Secure, no SameSite.
            self._send(page("Home", "<p>Welcome! Try the search or profile links.</p>"),
                      extra_headers={"Set-Cookie": "session_id=demo-session-value"})

        elif path == "/search":
            # --- SQL Injection (error-based) + Reflected XSS, same parameter ---
            q = self._param(qs, "q")
            try:
                rows = db.execute(f"SELECT username FROM accounts WHERE username = '{q}'").fetchall()
                # The search term is echoed back WITHOUT escaping -> reflected XSS.
                body = f"<p>Results for '{q}':</p><ul>" + "".join(f"<li>{r[0]}</li>" for r in rows) + "</ul>"
            except sqlite3.OperationalError as exc:
                body = f"<p>Database error: {exc}</p>"
            self._send(page("Search", body))

        elif path == "/profile":
            # --- Broken Access Control / IDOR: no login check, sequential ids ---
            try:
                row_id = int(self._param(qs, "id", "1"))
            except ValueError:
                row_id = 1
            row = db.execute("SELECT username, balance FROM accounts WHERE id = ?", (row_id,)).fetchone()
            if row:
                body = f"<p>Account: {html.escape(row[0])}<br>Balance: {html.escape(row[1])}</p>"
            else:
                body = "<p>No such account.</p>"
            self._send(page("Profile", body))

        elif path == "/comment":
            # --- Reflected XSS: the name is echoed straight into the page,
            # with no escaping and no database involved. ---
            name = self._param(qs, "name", "Guest")
            body = f"<p>Thanks for stopping by, {name}!</p>"
            self._send(page("Comment", body))

        elif path == "/login":
            # --- Password form served over plain HTTP, no CSRF token ---
            body = """<form method="post" action="/login">
            <input name="username" placeholder="username"><br>
            <input name="password" type="password" placeholder="password"><br>
            <button type="submit">Log in</button></form>"""
            self._send(page("Login", body))

        elif path == "/view":
            # --- Path traversal: the filename is joined onto a folder with no
            # check for "..", so a relative path (e.g. ../../../../etc/passwd)
            # escapes that folder and can read any file the server can read. ---
            filename = self._param(qs, "file", "readme.txt")
            full_path = os.path.join(BASE_DIR, "public_files", filename)  # NOT sanitised on purpose
            try:
                with open(full_path, "r", errors="replace") as fh:
                    content = fh.read()
                self._send(f"<pre>{html.escape(content)}</pre>")
            except OSError:
                self._send("<p>File not found.</p>", status=404)

        elif path == "/redirect":
            # --- Open redirect: jumps straight to whatever "next" says ---
            target = self._param(qs, "next", "/")
            self._send("", status=302, extra_headers={"Location": target})

        elif path == "/api/profile":
            # --- API returning a sensitive field with no authentication ---
            self._send('{"username": "alice", "password": "hunter2", "role": "user"}', ctype="application/json")

        elif path == "/.env":
            with open(ENV_PATH) as fh:
                self._send(fh.read(), ctype="text/plain")

        else:
            self._send("<h1>404 Not Found</h1>", status=404)

    # ------------------------------------------------------------------- POST
    def do_POST(self):
        if self.path == "/login":
            length = int(self.headers.get("Content-Length", 0))
            self.rfile.read(length)       # credentials are accepted and ignored — this is only a demo
            self._send(page("Login", "<p>(Demo only — nothing is actually authenticated.)</p>"))
        else:
            self._send("<h1>404 Not Found</h1>", status=404)


if __name__ == "__main__":
    print(f"SecureWebX demo target running at http://{HOST}:{PORT}/")
    print("This app is intentionally vulnerable — do not deploy it anywhere public.")
    HTTPServer((HOST, PORT), Handler).serve_forever()
