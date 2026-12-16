"""Passive checks.

"Passive" means these only look at normal responses (plus a handful of
harmless GET requests to known file paths) — they never try to break
anything. Each function checks one thing, which keeps each one short enough
to explain on its own.
"""
from __future__ import annotations

import base64
import json
import re
import secrets as pysecrets
import socket
import ssl
import time

from .common import FindingData
from .context import ScanContext
from .knowledge import (COMMENT_HINT_RE, CSRF_FIELD_RE, DB_ERRORS, DIRECTORY_LISTING_RE, ERROR_PATTERNS,
                        INTERNAL_IP_RE, JWT_RE, LIBRARIES, SECRET_PATTERNS, SESSION_COOKIE_RE, SENSITIVE_PROBES,
                        SHALLOW_PROBES, library_advisory, mask_secret, version_tuple)

A05 = "A05:2021 Security Misconfiguration"
A02 = "A02:2021 Cryptographic Failures"
A01 = "A01:2021 Broken Access Control"
A07 = "A07:2021 Identification and Authentication Failures"
A06 = "A06:2021 Vulnerable and Outdated Components"


def _snippet(text: str, start: int, end: int, pad: int = 60) -> str:
    chunk = text[max(0, start - pad): end + pad]
    return " ".join(chunk.split())[:220]


def _html_pages(ctx: ScanContext, limit: int = 15):
    return [p for p in ctx.pages if p.resp.is_html and 200 <= p.status < 400][:limit]


# ------------------------------------------------------------------ headers
def check_security_headers(ctx: ScanContext) -> None:
    """OWASP calls missing security headers 'Security Misconfiguration'. We
    just look at the response headers of each page and see which of the
    well-known protective headers are missing."""
    mod = "Headers"
    for p in _html_pages(ctx):
        h, ep = p.resp.headers, ctx.ep(p.url)
        if not h.get("Content-Security-Policy"):
            ctx.add(FindingData("headers.csp", "medium", "Missing Content-Security-Policy header",
                                "No Content-Security-Policy is sent, so the browser has no allow-list for scripts, "
                                "which makes cross-site scripting much easier to exploit.",
                                "Send a Content-Security-Policy such as \"default-src 'self'\".",
                                ep, evidence="Header not present", owasp=A05, cwe="CWE-693", module=mod, compliance=True),
                    key=("headers.csp",))
        if not h.get("X-Frame-Options") and "frame-ancestors" not in h.get("Content-Security-Policy", "").lower():
            ctx.add(FindingData("headers.xfo", "medium", "Clickjacking: missing X-Frame-Options",
                                "Pages can be embedded in another site's frame, which enables clickjacking attacks.",
                                "Send 'X-Frame-Options: DENY' (or SAMEORIGIN).",
                                ep, evidence="Header not present", owasp=A05, cwe="CWE-1021", module=mod, compliance=True),
                    key=("headers.xfo",))
        if h.get("X-Content-Type-Options", "").lower() != "nosniff":
            ctx.add(FindingData("headers.nosniff", "low", "Missing X-Content-Type-Options: nosniff",
                                "Browsers may guess ('sniff') a different content type and execute it unexpectedly.",
                                "Send 'X-Content-Type-Options: nosniff' on all responses.",
                                ep, evidence="Header not present", owasp=A05, cwe="CWE-693", module=mod, compliance=True),
                    key=("headers.nosniff",))
        if p.url.startswith("https://") and not h.get("Strict-Transport-Security"):
            ctx.add(FindingData("headers.hsts", "low", "Missing HTTP Strict-Transport-Security (HSTS)",
                                "Without HSTS, browsers can be tricked into using plain HTTP for this site.",
                                "Send 'Strict-Transport-Security: max-age=31536000'.",
                                ep, evidence="Header not present", owasp=A02, cwe="CWE-319", module=mod, compliance=True),
                    key=("headers.hsts",))


def check_disclosure_headers(ctx: ScanContext) -> None:
    """Some servers announce their exact software version in headers —
    handy for us, but it also helps a real attacker pick a matching exploit."""
    mod = "Headers"
    for p in ctx.pages[:8]:
        h, ep = p.resp.headers, ctx.ep(p.url)
        server = h.get("Server", "")
        if re.search(r"\d", server):
            ctx.add(FindingData("disclosure.server", "low", "Server software version disclosed",
                                "The Server header reveals the exact software and version in use.",
                                "Configure the web server to hide its version string.",
                                ep, evidence=f"Server: {server}", owasp=A05, cwe="CWE-200", module=mod),
                    key=("disclosure.server",))
        powered = h.get("X-Powered-By", "")
        if powered:
            ctx.add(FindingData("disclosure.powered", "low", "Technology disclosed via X-Powered-By",
                                "This header reveals the back-end framework/language in use.",
                                "Remove the X-Powered-By header.", ep, evidence=f"X-Powered-By: {powered}",
                                owasp=A05, cwe="CWE-200", module=mod), key=("disclosure.powered",))


# ------------------------------------------------------------------ cookies
def _parse_cookie(raw: str):
    parts = [x.strip() for x in raw.split(";")]
    name = parts[0].split("=", 1)[0].strip()
    attrs = {}
    for a in parts[1:]:
        k, _, v = a.partition("=")
        attrs[k.strip().lower()] = v.strip() or True
    return name, attrs


def check_cookies(ctx: ScanContext) -> None:
    """Checks the three cookie security flags: HttpOnly, Secure, SameSite."""
    mod = "Cookies"
    cookies: dict[str, tuple[dict, str]] = {}
    for p in ctx.pages:
        for raw in p.resp.set_cookies:
            name, attrs = _parse_cookie(raw)
            cookies.setdefault(name, (attrs, p.url))

    session_total, session_protected = 0, 0
    for name, (attrs, url) in cookies.items():
        session_like = bool(SESSION_COOKIE_RE.search(name))
        https, ep = url.startswith("https://"), ctx.ep(url)
        if session_like:
            session_total += 1
            if str(attrs.get("samesite", "")).lower() in ("lax", "strict"):
                session_protected += 1
        if not attrs.get("httponly"):
            ctx.add(FindingData("cookies.httponly", "medium" if session_like else "low",
                                f"Cookie '{name}' is missing the HttpOnly flag",
                                "JavaScript can read this cookie, so an XSS bug could steal it.",
                                "Set the HttpOnly attribute on cookies that JavaScript does not need.",
                                ep, parameter=name, evidence=f"Set-Cookie: {name}=… (no HttpOnly)",
                                owasp=A07, cwe="CWE-1004", module=mod, compliance=True))
        if https and not attrs.get("secure"):
            ctx.add(FindingData("cookies.secure", "medium" if session_like else "low",
                                f"Cookie '{name}' is missing the Secure flag",
                                "The cookie may be sent over plain HTTP where it can be intercepted.",
                                "Set the Secure attribute on all cookies served over HTTPS.",
                                ep, parameter=name, evidence=f"Set-Cookie: {name}=… (no Secure)",
                                owasp=A02, cwe="CWE-614", module=mod, compliance=True))
        if not attrs.get("samesite"):
            ctx.add(FindingData("cookies.samesite", "low", f"Cookie '{name}' has no SameSite attribute",
                                "Without SameSite the cookie is sent on cross-site requests, which aids CSRF.",
                                "Set SameSite=Lax (or Strict).", ep, parameter=name,
                                evidence=f"Set-Cookie: {name}=… (no SameSite)", owasp=A01, cwe="CWE-1275",
                                module=mod, compliance=True))
    ctx.samesite_ok = session_total > 0 and session_protected == session_total


# ---------------------------------------------------------------- transport
def check_transport(ctx: ScanContext) -> None:
    """Checks that the site (and its forms) use HTTPS, not plain HTTP."""
    mod = "Transport"
    t = ctx.target
    if t.scheme == "http":
        ctx.add(FindingData("transport.http", "low" if t.is_private else "medium",
                            "Site is served over unencrypted HTTP",
                            "Traffic, including any passwords and session cookies, can be read on the network.",
                            "Serve the site over HTTPS and redirect HTTP to HTTPS.",
                            "/", evidence=f"Target URL scheme is http://{t.netloc}",
                            owasp=A02, cwe="CWE-319", module=mod, compliance=True))
        return
    for p in _html_pages(ctx):
        for f in p.forms:
            if any(i["type"] == "password" for i in f.inputs) and f.action.startswith("http://"):
                ctx.add(FindingData("transport.form", "high", "HTTPS page submits a password form over HTTP",
                                    "The form sends credentials unencrypted even though the page itself is HTTPS.",
                                    "Change the form action to an https:// URL.", ctx.ep(p.url),
                                    evidence=f"action={f.action}", owasp=A02, cwe="CWE-319", module=mod,
                                    compliance=True))


def check_tls(ctx: ScanContext) -> None:
    """Opens a TLS connection like a browser would and checks the
    certificate: is it trusted, and is it close to expiring?"""
    t = ctx.target
    if t.scheme != "https":
        return
    mod = "TLS"
    ctx.http.guard()
    try:
        context = ssl.create_default_context()
        with socket.create_connection((t.host, t.port), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=t.host) as tls:
                cert = tls.getpeercert()
        days_left = (ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400
        if days_left < 30:
            ctx.add(FindingData("tls.expiry", "high" if days_left < 7 else "medium",
                                f"TLS certificate expires in {int(days_left)} day(s)",
                                "An expired certificate makes browsers show a security warning.",
                                "Renew the certificate (and set up automatic renewal).",
                                "/", evidence=f"notAfter: {cert['notAfter']}", owasp=A02, cwe="CWE-298",
                                module=mod, compliance=True))
    except ssl.SSLCertVerificationError as exc:
        reason = (exc.verify_message or str(exc)).lower()
        if "expired" in reason:
            title, sev = "TLS certificate has expired", "high"
        elif "self" in reason and "signed" in reason:
            title, sev = "Self-signed TLS certificate", "medium"
        else:
            title, sev = "TLS certificate is not trusted", "medium"
        ctx.add(FindingData("tls.cert", sev, title,
                            "Browsers cannot confirm they are talking to the real server, so they show a warning.",
                            "Install a certificate from a trusted certificate authority for this host name.",
                            "/", evidence=(exc.verify_message or str(exc))[:200], owasp=A02, cwe="CWE-295",
                            module=mod, compliance=True))
    except (ssl.SSLError, OSError) as exc:
        ctx.log("warn", f"TLS check skipped: {str(exc)[:100]}")


# --------------------------------------------------------------- CORS / methods
def check_cors(ctx: ScanContext) -> None:
    """Sends a request pretending to come from 'https://evil.example' and
    sees whether the server's CORS headers allow that origin to read the
    response."""
    mod = "CORS"
    evil = "https://evil.example"
    start = ctx.pages[0].url if ctx.pages else ctx.target.url
    r = ctx.http.get(start, headers={"Origin": evil})
    if r is None:
        return
    acao = r.headers.get("Access-Control-Allow-Origin", "")
    creds = r.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
    if acao == evil:
        ctx.add(FindingData("cors.reflect", "high" if creds else "medium",
                            "CORS policy reflects any Origin" + (" and allows credentials" if creds else ""),
                            "The server trusts whatever Origin it is sent, so any website can read this response"
                            + (" using the visitor's cookies." if creds else "."),
                            "Validate the Origin against a fixed allow-list instead of reflecting it back.",
                            ctx.ep(start), evidence=f"Origin: {evil} -> Access-Control-Allow-Origin: {acao}",
                            owasp=A05, cwe="CWE-942", module=mod))
    elif acao == "*":
        ctx.add(FindingData("cors.wildcard", "low", "Wildcard CORS (Access-Control-Allow-Origin: *)",
                            "Any website may read responses from this endpoint.",
                            "Restrict allowed origins if the data is not meant to be fully public.",
                            ctx.ep(start), evidence="Access-Control-Allow-Origin: *", owasp=A05, cwe="CWE-942", module=mod))


def check_http_methods(ctx: ScanContext) -> None:
    """Asks the server which HTTP methods it allows (an OPTIONS request)."""
    mod = "Methods"
    opt = ctx.http.request("OPTIONS", ctx.target.url)
    if opt is None:
        return
    allow = opt.headers.get("Allow", "").upper()
    risky = [m for m in ("PUT", "DELETE", "TRACE") if m in allow]
    if risky:
        ctx.add(FindingData("methods.allow", "low", "Potentially dangerous HTTP methods advertised",
                            "The server advertises methods that are rarely needed on a public endpoint.",
                            "Disable HTTP methods the application does not use.", ctx.ep(ctx.target.url),
                            evidence=f"Allow: {allow}", owasp=A05, cwe="CWE-749", module=mod))


# ----------------------------------------------------------- content analysis
def check_error_disclosure(ctx: ScanContext) -> None:
    """Requests a page that doesn't exist, and also looks at every crawled
    page, for text that looks like a stack trace or a raw database error."""
    mod = "Disclosure"
    probe_path = f"/swx-{pysecrets.token_hex(4)}-notfound"
    r = ctx.http.get(ctx.base + probe_path)
    sources = [(ctx.ep(p.url), p.text) for p in ctx.pages if p.text]
    if r is not None:
        sources.append((probe_path, r.text))
    for ep, text in sources:
        for name, rx in ERROR_PATTERNS:
            m = rx.search(text)
            if m:
                ctx.add(FindingData("errors.trace", "medium", f"{name} disclosed",
                                    "Detailed error output reveals file paths, code structure and software versions.",
                                    "Disable debug mode in production; show a generic error page instead.",
                                    ep, evidence=_snippet(text, m.start(), m.end()), owasp=A05, cwe="CWE-209", module=mod))
        for db, rx in DB_ERRORS:
            m = rx.search(text)
            if m:
                ctx.add(FindingData("errors.db", "medium", f"{db} database error message disclosed",
                                    "A raw database error leaks query structure and strongly suggests SQL injection.",
                                    "Catch database errors in code and show a generic message.",
                                    ep, evidence=_snippet(text, m.start(), m.end()), owasp=A05, cwe="CWE-209", module=mod))


def check_secrets(ctx: ScanContext) -> None:
    """Runs a short list of regular expressions (AWS keys, private keys,
    'password = ...') over every page's HTML looking for secrets that
    shouldn't be visible to visitors."""
    mod = "Secrets"
    for p in ctx.pages:
        if not p.text:
            continue
        ep = ctx.ep(p.url)
        for name, sev, rx in SECRET_PATTERNS:
            for m in list(rx.finditer(p.text))[:3]:
                shown = mask_secret(m.group(0))
                ctx.add(FindingData("secrets.exposed", sev, f"{name} exposed in page content",
                                    "Secrets embedded in a page are visible to every visitor.",
                                    "Remove the secret from client-side code, and rotate it immediately.",
                                    ep, evidence=shown, owasp=A02, cwe="CWE-798", module=mod),
                        key=("secrets.exposed", name, ep, shown))


def check_comments_and_leaks(ctx: ScanContext) -> None:
    """Looks inside <!-- HTML comments --> for leftover debug notes, and
    scans the page text for internal (private-network) IP addresses."""
    mod = "Disclosure"
    for p in _html_pages(ctx, 30):
        ep = ctx.ep(p.url)
        for c in p.comments[:40]:
            if COMMENT_HINT_RE.search(c):
                ctx.add(FindingData("leak.comment", "low", "Sensitive-looking information in an HTML comment",
                                    "Developer comments are visible to everyone and may reveal credentials or internal notes.",
                                    "Remove comments from production HTML.", ep,
                                    evidence=" ".join(c.split())[:140], owasp=A05, cwe="CWE-615", module=mod),
                        key=("leak.comment", ep, c.strip()[:40]))
        m = INTERNAL_IP_RE.search(p.text)
        if m:
            ctx.add(FindingData("leak.ip", "low", "Internal IP address disclosed",
                                "Internal network addresses help an attacker map out the infrastructure.",
                                "Remove internal addresses from responses.", ep, evidence=m.group(0),
                                owasp=A05, cwe="CWE-200", module=mod), key=("leak.ip", m.group(0)))


def check_libraries(ctx: ScanContext) -> None:
    """Reads the version number out of <script> tag URLs (e.g.
    jquery-1.8.3.min.js) and compares it to a small table of known-vulnerable
    versions."""
    mod = "Components"
    for p in _html_pages(ctx, 30):
        for s in p.scripts:
            for name, rx in LIBRARIES:
                m = rx.search(s["src"])
                if not m:
                    continue
                adv = library_advisory(name, version_tuple(m.group(1)))
                if adv:
                    sev, cve, summary = adv
                    ctx.add(FindingData("libs.outdated", sev, f"Outdated {name} {m.group(1)}", summary,
                                        f"Upgrade {name} to the latest release.", ctx.ep(p.url),
                                        evidence=s["src"][:200], owasp=A06, cwe="CWE-1104", cve=cve, module=mod),
                            key=("libs.outdated", name, m.group(1)))


# ----------------------------------------------------- forms / authentication
def check_forms(ctx: ScanContext) -> None:
    """Looks at every <form method="post"> and checks it has a CSRF token
    field (a hidden random value used to prove the request really came from
    the site's own page)."""
    mod = "Forms"
    for p in ctx.pages:
        ep = ctx.ep(p.url)
        for f in p.forms:
            has_pw = any(i["type"] == "password" for i in f.inputs)
            if has_pw and f.action.startswith("http://"):
                ctx.add(FindingData("forms.pw_http", "high", "Password submitted over unencrypted HTTP",
                                    "Credentials are sent in clear text and can be captured on the network.",
                                    "Serve the login form and its action URL over HTTPS only.", ep,
                                    evidence=f"{f.method.upper()} {ctx.ep(f.action)}", owasp=A02, cwe="CWE-319",
                                    module=mod, compliance=True), key=("forms.pw_http", ctx.ep(f.action)))
            if f.method != "post":
                continue
            names = [i["name"] for i in f.inputs if i["name"]]
            has_token = any(CSRF_FIELD_RE.search(n) for n in names)
            if names and not has_token:
                ctx.add(FindingData("forms.csrf", "low" if ctx.samesite_ok else "medium",
                                    "Missing anti-CSRF token in POST form",
                                    "The form has no unpredictable token, so another site could trick a logged-in "
                                    "user's browser into submitting it (Cross-Site Request Forgery)."
                                    + (" Risk is reduced because session cookies use SameSite." if ctx.samesite_ok else ""),
                                    "Add a per-session CSRF token to the form and verify it on the server.",
                                    ep, evidence=f"POST {ctx.ep(f.action)} fields: {', '.join(names[:6])}",
                                    owasp=A01, cwe="CWE-352", module=mod),
                        key=("forms.csrf", ctx.ep(f.action)))


def _b64json(part: str):
    try:
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except Exception:  # noqa: BLE001
        return None


def check_jwt(ctx: ScanContext) -> None:
    """JWTs (JSON Web Tokens) look like 'xxxxx.yyyyy.zzzzz'. The first two
    parts are only base64-encoded, not encrypted, so we can decode and read
    them directly and check for well-known mistakes."""
    mod = "JWT"
    found: dict[str, str] = {}
    for p in ctx.pages:
        for blob in list(p.resp.set_cookies) + [p.text[:200_000]]:
            for m in JWT_RE.finditer(blob):
                found.setdefault(m.group(0), ctx.ep(p.url))
    for token, ep in list(found.items())[:6]:
        try:
            head_b64, pay_b64, _sig = token.split(".")
        except ValueError:
            continue
        header, payload = _b64json(head_b64), _b64json(pay_b64)
        if not isinstance(header, dict) or not isinstance(payload, dict):
            continue
        tag = token[:10] + "…"
        if str(header.get("alg", "")).lower() == "none":
            ctx.add(FindingData("jwt.none", "critical", "JWT accepts the 'none' algorithm",
                                "A token with alg=none has no signature at all, so anyone can forge one.",
                                "Reject 'none' and require a specific signing algorithm on the server.", ep,
                                evidence=f"token {tag} alg=none", owasp=A07, cwe="CWE-347", module=mod))
        if "exp" not in payload:
            ctx.add(FindingData("jwt.noexp", "medium", "JWT has no expiry (exp claim)",
                                "A stolen token would stay valid forever.",
                                "Issue short-lived tokens with an 'exp' claim.", ep,
                                evidence=f"token {tag} claims: {', '.join(list(payload)[:6])}", owasp=A07,
                                cwe="CWE-613", module=mod), key=("jwt.noexp", ep))
        sensitive = [k for k in payload if re.search(r"pass|pwd|secret", k, re.I)]
        if sensitive:
            ctx.add(FindingData("jwt.sensitive", "high", "Sensitive data stored in JWT payload",
                                "JWT payloads are only encoded, not encrypted — anyone holding the token can read them.",
                                "Keep secrets out of tokens; store only a user identifier.", ep,
                                evidence=f"claims: {', '.join(sensitive)}", owasp=A02, cwe="CWE-312", module=mod))


# --------------------------------------------------------- files / API / listing
def check_sensitive_files(ctx: ScanContext) -> None:
    """Directly requests a short list of well-known sensitive paths (like
    /.env or /.git/HEAD) and only reports a finding if the response actually
    matches what that file should look like (avoids false positives from
    custom 404 pages)."""
    mod = "Exposure"
    probes = [p for p in SENSITIVE_PROBES if p[0] in SHALLOW_PROBES] if ctx.mode == "shallow" else SENSITIVE_PROBES
    for path, sig, sev, title, desc, rem in probes:
        r = ctx.http.get(ctx.base + path, follow=False, max_bytes=60_000)
        if r is not None and r.status == 200 and sig.search(r.text):
            ctx.add(FindingData("files.sensitive", sev, title, desc, rem, path,
                                evidence=f"HTTP 200, content matches expected signature",
                                owasp="A05:2021 Security Misconfiguration", module=mod))
    for p in ctx.pages:
        if p.text and DIRECTORY_LISTING_RE.search(p.text):
            ctx.add(FindingData("files.listing", "medium", "Directory listing enabled",
                                "The server lists directory contents, which can expose file names it shouldn't.",
                                "Disable directory indexing in the web server configuration.", ctx.ep(p.url),
                                evidence="Response contains an 'Index of' style listing",
                                owasp="A05:2021 Security Misconfiguration", module=mod))


def check_api(ctx: ScanContext) -> None:
    """If any crawled URL returned JSON, check whether that JSON contains
    field names like "password" or "secret" — a sign the API is returning
    more than it should."""
    mod = "API"
    pattern = re.compile(r'"(password|pwd|secret|api_?key|token)"\s*:\s*"[^"]{3,}"', re.I)
    for p in ctx.pages:
        if p.status == 200 and p.resp.is_json and p.text:
            keys = sorted({m.group(1).lower() for m in pattern.finditer(p.text)})
            if keys:
                ctx.add(FindingData("api.sensitive", "high", "API response contains sensitive fields",
                                    "A JSON response includes credential-like fields.",
                                    "Never return secrets or password hashes in API responses.",
                                    ctx.ep(p.url), evidence=f"Fields present: {', '.join(keys)}",
                                    owasp=A01, cwe="CWE-200", module=mod))
