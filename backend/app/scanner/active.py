"""Active checks — these send a handful of test values (payloads) and see
how the application reacts. Every payload here is read-only: nothing is
ever updated or deleted, and endpoints that look destructive (logout,
delete, checkout, ...) are always skipped, see knowledge.DESTRUCTIVE_RE.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .common import FindingData
from .context import ScanContext
from .knowledge import DB_ERRORS, DESTRUCTIVE_RE, FILE_PARAM_RE, REDIRECT_PARAM_RE

A03 = "A03:2021 Injection"
A01 = "A01:2021 Broken Access Control"

# A harmless marker tag. If it comes back in the HTML *unescaped* (still a
# real <svg> tag, not turned into &lt;svg&gt;), the page is vulnerable to
# reflected XSS.
XSS_MARKER = "swx9f3"
XSS_PAYLOAD = f'"\'><svg id={XSS_MARKER} onload=1>'
XSS_REFLECT_RE = re.compile(rf"<svg[^>]*\bid=(['\"]?){XSS_MARKER}\1[^>]*\bonload=", re.I)

# Error-based SQLi: a lone quote often breaks a hand-built SQL query.
SQLI_ERROR_PAYLOADS = ["'", "\"", "' OR '1'='1"]
# Boolean-based blind SQLi: a true condition should look like the normal
# page; a false condition should look different (e.g. "no results").
SQLI_TRUE = "1 OR 1=1"
SQLI_FALSE = "1 AND 1=2"

TRAVERSAL_PAYLOAD = "../../../../../../etc/passwd"
TRAVERSAL_SIGNATURE = re.compile(r"root:.*:0:0:")

REDIRECT_TARGET = "https://securewebx-redirect-check.invalid/landed"


def _candidate_urls(ctx: ScanContext, limit: int):
    """GET URLs that carry at least one query parameter and aren't destructive."""
    seen = set()
    for p in ctx.pages:
        parts = urlsplit(p.url)
        if parts.query and not DESTRUCTIVE_RE.search(parts.path):
            key = (parts.path, tuple(sorted(k for k, _ in parse_qsl(parts.query))))
            if key not in seen:
                seen.add(key)
                yield p.url
                if len(seen) >= limit:
                    return


def _with_param(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    q = dict(parse_qsl(parts.query, keep_blank_values=True))
    q[name] = value
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q), ""))


# ------------------------------------------------------------------------ XSS
def check_reflected_xss(ctx: ScanContext) -> None:
    """For every query parameter, re-request the page with the parameter
    set to a small <svg> payload and check whether it comes back as real
    HTML (vulnerable) or as escaped text like &lt;svg&gt; (safe)."""
    mod = "XSS"
    budget = 25 if ctx.mode == "full" else 10
    tested = 0
    for url in _candidate_urls(ctx, budget):
        parts = urlsplit(url)
        for name, _ in parse_qsl(parts.query, keep_blank_values=True):
            if tested >= budget:
                return
            tested += 1
            ctx.http.guard()
            r = ctx.http.get(_with_param(url, name, XSS_PAYLOAD), follow=False)
            if r is not None and "html" in r.content_type and XSS_REFLECT_RE.search(r.text):
                ctx.add(FindingData("xss.reflected", "high", f"Reflected XSS via '{name}' parameter",
                                    "The parameter value is echoed into the HTML response without encoding, so an "
                                    "attacker-controlled <script>/tag would execute in the victim's browser.",
                                    "HTML-encode all output and add a Content-Security-Policy as defence in depth.",
                                    ctx.ep(url), parameter=name,
                                    evidence=f"Parameter '{name}' reflected unescaped: {XSS_PAYLOAD}",
                                    owasp=A03, cwe="CWE-79", module=mod), key=("xss.reflected", ctx.ep(url), name))


# ------------------------------------------------------------------------ SQLi
def _db_error_in(text: str) -> str | None:
    for name, rx in DB_ERRORS:
        if rx.search(text):
            return name
    return None


def check_sql_injection(ctx: ScanContext) -> None:
    """Two classic, well-documented techniques:
    1) Error-based — send a quote and see if a database error appears.
    2) Boolean-based blind — compare the page for an always-true condition
       vs. an always-false one; if they differ, the parameter reaches the
       SQL WHERE clause.
    """
    mod = "SQLi"
    budget = 20 if ctx.mode == "full" else 8
    tested = 0
    for url in _candidate_urls(ctx, budget):
        baseline = ctx.http.get(url, follow=False)
        if baseline is None:
            continue
        parts = urlsplit(url)
        for name, _ in parse_qsl(parts.query, keep_blank_values=True):
            if tested >= budget:
                return
            tested += 1

            # 1) error-based
            found = False
            for payload in SQLI_ERROR_PAYLOADS:
                ctx.http.guard()
                r = ctx.http.get(_with_param(url, name, payload), follow=False)
                if r is None:
                    continue
                db = _db_error_in(r.text)
                if db and not _db_error_in(baseline.text):
                    ctx.add(FindingData("sqli.error", "critical",
                                        f"SQL Injection via '{name}' parameter (error-based)",
                                        f"Submitting a single quote triggers a {db} error, showing the value reaches "
                                        "a SQL query unsanitised. This usually allows reading or modifying the database.",
                                        "Use parameterised queries / prepared statements for all database access — "
                                        "never build SQL by joining strings together.",
                                        ctx.ep(url), parameter=name, evidence=f"{name}={payload} -> {db} error",
                                        owasp=A03, cwe="CWE-89", module=mod), key=("sqli", ctx.ep(url), name))
                    found = True
                    break
            if found:
                continue

            # 2) boolean-based blind
            ctx.http.guard()
            r_true = ctx.http.get(_with_param(url, name, SQLI_TRUE), follow=False)
            ctx.http.guard()
            r_false = ctx.http.get(_with_param(url, name, SQLI_FALSE), follow=False)
            if r_true and r_false and r_true.text:
                len_true, len_false = len(r_true.text), len(r_false.text)
                differ_enough = abs(len_true - len_false) > max(25, len_true * 0.05)
                status_flip = r_true.status != r_false.status
                if status_flip or differ_enough:
                    ctx.add(FindingData("sqli.bool", "critical",
                                        f"SQL Injection via '{name}' parameter (boolean-based blind)",
                                        "A true condition (…OR 1=1) and a false one (…AND 1=2) produce clearly "
                                        "different responses, showing the value controls the query's logic.",
                                        "Use parameterised queries / prepared statements for all database access.",
                                        ctx.ep(url), parameter=name,
                                        evidence=f"len(1=1)={len_true}, len(1=2)={len_false}, "
                                                f"status {r_true.status}/{r_false.status}",
                                        owasp=A03, cwe="CWE-89", module=mod), key=("sqli", ctx.ep(url), name))


# -------------------------------------------------------------- open redirect
def check_open_redirect(ctx: ScanContext) -> None:
    """Looks for parameters named like 'url' or 'next', sets them to an
    external address, and checks whether the server actually redirects
    there."""
    mod = "Redirect"
    budget = 15
    tested = 0
    for p in ctx.pages:
        parts = urlsplit(p.url)
        for name, _ in parse_qsl(parts.query, keep_blank_values=True):
            if not REDIRECT_PARAM_RE.match(name) or tested >= budget:
                continue
            tested += 1
            ctx.http.guard()
            r = ctx.http.get(_with_param(p.url, name, REDIRECT_TARGET), follow=False)
            if r is None:
                continue
            dest = r.redirect_to or r.headers.get("Location", "")
            if r.status in (301, 302, 303, 307, 308) and dest and \
                    urlsplit(dest).netloc == urlsplit(REDIRECT_TARGET).netloc:
                ctx.add(FindingData("redirect.open", "medium", f"Open redirect via '{name}' parameter",
                                    "The parameter controls where the site redirects to, without checking the "
                                    "destination — useful for phishing links that start on this trusted domain.",
                                    "Only redirect to a fixed allow-list of paths/domains.",
                                    ctx.ep(p.url), parameter=name,
                                    evidence=f"{name}={REDIRECT_TARGET} -> {r.status} Location: {dest}",
                                    owasp=A01, cwe="CWE-601", module=mod), key=("redirect.open", ctx.ep(p.url), name))


# ------------------------------------------------------------ path traversal
def check_path_traversal(ctx: ScanContext) -> None:
    """Looks for parameters named like 'file' or 'path', and tries to read
    /etc/passwd with a classic ../../.. sequence."""
    mod = "Traversal"
    budget = 10
    tested = 0
    for url in _candidate_urls(ctx, budget * 2):
        parts = urlsplit(url)
        for name, _ in parse_qsl(parts.query, keep_blank_values=True):
            if not FILE_PARAM_RE.match(name) or tested >= budget:
                continue
            tested += 1
            ctx.http.guard()
            r = ctx.http.get(_with_param(url, name, TRAVERSAL_PAYLOAD), follow=False)
            if r is not None and TRAVERSAL_SIGNATURE.search(r.text):
                ctx.add(FindingData("traversal.lfi", "critical", f"Path traversal / local file inclusion via '{name}'",
                                    "A '../' sequence returned the contents of a system file, meaning the parameter "
                                    "is used to build a file path without sanitising it.",
                                    "Never build file paths from user input; map input to a fixed allow-list instead.",
                                    ctx.ep(url), parameter=name, evidence=f"{name}={TRAVERSAL_PAYLOAD} returned /etc/passwd",
                                    owasp=A01, cwe="CWE-22", module=mod), key=("traversal.lfi", ctx.ep(url), name))


# --------------------------------------------------------- broken access control
def check_access_control(ctx: ScanContext) -> None:
    """A simple IDOR (Insecure Direct Object Reference) heuristic: if a URL
    has a numeric id= parameter, try the neighbouring number and see if a
    different record comes back with no sign of an access check."""
    mod = "Access Control"
    id_param_re = re.compile(r"^(id|uid|user_?id|order_?id|account_?id)$", re.I)
    budget, tested = 8, 0
    for p in ctx.pages:
        if p.status != 200:
            continue
        parts = urlsplit(p.url)
        for name, value in parse_qsl(parts.query, keep_blank_values=True):
            if not (id_param_re.match(name) and value.isdigit()) or tested >= budget:
                continue
            tested += 1
            n = int(value)
            ctx.http.guard()
            r = ctx.http.get(_with_param(p.url, name, str(n + 1)), follow=False)
            if r is not None and r.status == 200 and r.text and \
                    abs(len(r.text) - len(p.text)) > max(20, len(p.text) * 0.03):
                ctx.add(FindingData("access.idor", "medium", f"Possible insecure direct object reference via '{name}'",
                                    f"Changing '{name}' from {n} to {n + 1} returned a different page with no visible "
                                    "authorization check, suggesting records may be reachable by guessing IDs.",
                                    "Check server-side that the logged-in user is allowed to access that specific "
                                    "record, not just that they are logged in at all.",
                                    ctx.ep(p.url), parameter=name,
                                    evidence=f"{name}={n} and {name}={n + 1} both return 200 with different content",
                                    owasp=A01, cwe="CWE-639", module=mod), key=("access.idor", parts.path, name))
