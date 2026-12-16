# SecureWebX

Automated Web Application Vulnerability Assessment & Security Scanner
*"Scan Smarter, Secure Faster"*

A real, working full-stack project: a FastAPI backend that actually crawls a
target site and tests it for common OWASP Top 10 issues, with the existing
HTML/CSS/JS front end wired up to it (signup, login, and a live scanning
dashboard).

---

## 1. Project structure

```
SecureWebX/
├── backend/              FastAPI app, scanner engine, tests
│   ├── app/
│   │   ├── main.py           app entrypoint — also serves frontend/
│   │   ├── config.py         settings (reads backend/.env)
│   │   ├── models.py         database tables (User, Scan, Finding, ScanLog)
│   │   ├── schemas.py        request/response shapes
│   │   ├── security.py       password hashing, JWT tokens, login throttle
│   │   ├── deps.py           "who is the logged-in user" dependency
│   │   ├── routers/
│   │   │   ├── auth.py       /api/auth/signup, /login, /me
│   │   │   └── scans.py      /api/scans ...
│   │   └── scanner/          the scanner itself (see §4)
│   ├── tests/             pytest suite (34 tests)
│   └── requirements.txt
├── demo_target/          a small, intentionally vulnerable site to test against
│   └── app.py
├── frontend/             the existing UI, now calling the real API
│   ├── index.html            landing page (login/signup picker)
│   ├── login.html
│   ├── signup.html
│   └── securewebx-dashboard.html
└── README.md             this file
```

## 2. Running it (one process, no build step)

```bash
cd backend
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open **http://127.0.0.1:8000/** — that's it. `main.py` serves the frontend
files directly, so the browser and the API are on the same origin and there
is nothing else to configure (no CORS setup, no separate dev server).

Sign up, log in, and you'll land on the dashboard. To scan something safe,
start the bundled demo target in a second terminal:

```bash
cd demo_target
python3 app.py
```

It listens on `http://127.0.0.1:8090/`. Because that's a local/private
address, you also need to allow the scanner to target it — put this in
`backend/.env` (copy `.env.example` first) and restart the server:

```
ALLOW_PRIVATE_TARGETS=true
```

Paste `http://127.0.0.1:8090/` into the dashboard's Target URL field,
pick **Full Comprehensive**, and click **Start Scan**. It should find
around 15–17 real findings in a few seconds — SQL injection, reflected
XSS, an exposed `.env` file, missing security headers, and more.

**Leave `ALLOW_PRIVATE_TARGETS` unset (or `false`) for anything other than
local testing** — it exists specifically to allow scanning `127.0.0.1`, and
switching it on in a real deployment would let the scanner be pointed at
internal/private infrastructure it shouldn't be able to reach.

## 3. Running the tests

```bash
cd backend
pip install -r requirements.txt   # includes pytest + httpx
pytest -v
```

34 tests, covering:
- signup/login validation, duplicate-email rejection, the login throttle
- a scan's full lifecycle through the API (create → poll → complete/stop)
- that a scan only shows up for the user who owns it
- the SSRF guard (rejects private/internal addresses unless explicitly allowed)
- each check function individually, run directly against the live demo
  target, so a failing test points straight at which check broke

## 4. How the scanner works (viva walkthrough)

A scan goes through three stages, run in a background thread so the API
can respond instantly and the frontend polls for progress:

1. **Validate the target** (`scanner/ssrf.py`) — resolve the hostname and
   reject it if it points at a private/internal/loopback address. This
   stops the scanner being abused to probe internal networks.

2. **Crawl it** (`scanner/crawler.py`) — a plain breadth-first crawl:
   fetch a page, pull out every link and form action with a small HTML
   parser (`scanner/parsing.py`), and repeat for same-site links up to a
   page/depth limit. Nothing cleverer than a queue.

3. **Run the checks** (`scanner/passive.py`, `scanner/active.py`) against
   everything that was crawled. Each check is one function that looks for
   one specific thing:

   | Check | What it does |
   |---|---|
   | Security headers | looks for missing CSP / X-Frame-Options / HSTS / nosniff |
   | Cookies | checks HttpOnly / Secure / SameSite flags |
   | Transport & TLS | HTTP vs HTTPS, certificate validity/expiry |
   | CORS | sends a fake Origin header, sees if the server trusts it |
   | Error disclosure | looks for stack traces / raw DB errors in responses |
   | Secrets | regex for AWS keys, private keys, hard-coded passwords |
   | Outdated libraries | reads the version out of `<script>` URLs (jQuery, Bootstrap) |
   | Forms / CSRF | POST forms with no anti-CSRF token field |
   | JWT | decodes any JWT found and checks for `alg:none` / no expiry |
   | Sensitive files | directly requests `/.env`, `/.git/HEAD`, etc. |
   | API exposure | JSON responses that contain password/secret-looking fields |
   | **Active** — Reflected XSS | injects a harmless `<svg onload>` tag, checks if it comes back unescaped |
   | **Active** — SQL Injection | a single quote (error-based) and a true/false comparison (boolean-based blind) |
   | **Active** — Open redirect | sets a `?next=` style parameter to an external URL |
   | **Active** — Path traversal | `../../../etc/passwd` in a `file=` style parameter |
   | **Active** — Access control | tries a neighbouring numeric `id=` and compares the response |

   "Shallow" and "Heuristic" modes only run the passive checks (Heuristic
   just crawls more pages); "Full" also runs the active ones.

Every finding and log line is written to SQLite as it's produced
(`scanner/store.py`), which is what the frontend is polling —
`GET /api/scans/{id}?since_log=N&since_finding=M` only returns what's new
since the last poll.

### Why some things were deliberately left out

A few more advanced techniques were tried and then removed on purpose,
because they'd be hard to defend confidently in a viva without a much
longer explanation: time-based blind SQL injection (needs a clock/statistics
argument), cracking a JWT's signing secret via HMAC brute force, and an
entropy-based heuristic for spotting secrets. The simpler checks that
replaced them cover the same ground (error-based + boolean-based SQLi,
basic JWT checks, pattern-based secret detection) and are easy to explain
line by line.

### Known limitations (worth saying in the viva, not hiding)

- The crawler only tests a parameter if it actually found a link to it —
  just like a real visitor would need a link to reach a page at all. (This
  is also exactly why the demo target links every vulnerable route from
  its own homepage.)
- The IDOR/broken-access-control check is a heuristic (it compares response
  length for a neighbouring ID) — a real finding needs a human to confirm it,
  the same as most automated scanners' access-control checks.
- `MAX_CONCURRENT_SCANS` (default 3) and per-scan time/request budgets exist
  so the scanner can't be made to run forever or hammer a target; a scan
  that hits its budget finishes with whatever it found rather than hanging.
- This is a teaching/portfolio project, not a hardened production tool —
  see the next section for what that specifically means.

## 5. Security notes

- Passwords are hashed with bcrypt (never stored or logged in plain text).
- Sessions are JWTs signed with a server-side secret (`backend/.secret_key`,
  generated automatically on first run if `SECRET_KEY` isn't set).
- Login is rate-limited per IP+email (5 failures / 15 minutes) to slow down
  password guessing.
- The SSRF guard in §4 is the main safety mechanism for the scanner itself —
  **never set `ALLOW_PRIVATE_TARGETS=true` outside of local testing.**
- Only use this scanner against sites you own or have explicit permission
  to test. Scanning sites you don't have permission for is illegal in most
  jurisdictions, demo/teaching purpose or not.
