"""Detection signatures used by the checks — plain regular expressions and
small lookup tables. Keeping these in one file makes it easy to point to
"this is where the patterns live" in a viva.
"""
from __future__ import annotations

import re

I = re.I

# ------------------------------------------------------------ database errors
# If a page shows one of these after we send it a single quote ('), the
# quote almost certainly reached a SQL query unescaped -> SQL Injection.
DB_ERRORS = [
    ("MySQL", re.compile(r"You have an error in your SQL syntax|mysql_fetch|Warning: mysqli?_", I)),
    ("PostgreSQL", re.compile(r"PG::SyntaxError|pg_query\(\)|syntax error at or near", I)),
    ("SQLite", re.compile(r"sqlite3\.(Operational|Programming)Error|unrecognized token|"
                          r"near \"[^\"]{0,40}\": syntax error", I)),
    ("SQL Server", re.compile(r"Unclosed quotation mark after the character string|\[SQL Server\]", I)),
    ("Generic SQL", re.compile(r"SQLSTATE\[\w+\]|SQL syntax.{0,40}error", I)),
]

# ------------------------------------------------ stack traces / debug pages
ERROR_PATTERNS = [
    ("Python traceback", re.compile(r"Traceback \(most recent call last\)")),
    ("PHP error message", re.compile(r"(Warning|Fatal error|Notice): .{3,200} in .{1,200} on line \d+", I)),
    ("Framework debug mode", re.compile(r"Werkzeug Debugger|DEBUG = True|Whoops, looks like something went wrong", I)),
]

# -------------------------------------------------------------------- secrets
# A short list of recognisable secret formats. Kept small on purpose —
# enough to demonstrate the technique without a huge table to maintain.
SECRET_PATTERNS = [
    ("AWS access key ID", "critical", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Private key block", "critical", re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----")),
    ("Hard-coded password/API key", "high",
     re.compile(r"""(?:password|secret|api[_-]?key)\s*[:=]\s*["'][^"'\s]{6,}["']""", I)),
]

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{5,}\.eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*")
COMMENT_HINT_RE = re.compile(r"password|secret|api[_-]?key|token|todo|fixme|admin", I)
INTERNAL_IP_RE = re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
                            r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")

# ------------------------------------------------------- sensitive file probes
# (path, signature to confirm it's real, severity, title, description, remediation)
_R = "Remove the file from the web root and rotate any secrets it contained."
SENSITIVE_PROBES = [
    ("/.git/HEAD", re.compile(r"^ref:\s*refs/", re.M), "high", "Exposed Git repository",
     "The .git folder is readable, which lets anyone download the full source code and history.", _R),
    ("/.env", re.compile(r"^[A-Z][A-Z0-9_]{2,}=.+", re.M), "critical", "Exposed environment file (.env)",
     "This file normally contains database passwords and API keys, and it is publicly readable.", _R),
    ("/backup.sql", re.compile(r"CREATE TABLE|INSERT INTO", I), "critical", "Exposed database backup",
     "A SQL dump is downloadable and may contain user data and password hashes.", _R),
    ("/phpinfo.php", re.compile(r"phpinfo\(\)|PHP Version", I), "medium", "phpinfo() page exposed",
     "phpinfo() reveals server paths and configuration useful to an attacker.", "Delete phpinfo.php from the server."),
    ("/.htpasswd", re.compile(r"^[\w.\-]+:[^\s:]{8,}$", re.M), "critical", "Exposed .htpasswd file",
     "Password hashes for HTTP authentication are downloadable.", _R),
]
# Shallow mode only checks the two most common/critical ones, to stay quick.
SHALLOW_PROBES = {"/.git/HEAD", "/.env"}

DIRECTORY_LISTING_RE = re.compile(r"<title>Index of /|Directory listing for /", I)

# -------------------------------------------------------- vulnerable libraries
# Two well-known libraries are enough to demonstrate "detect the version from
# the <script> URL, compare to a known-bad version".
LIBRARIES = [
    ("jQuery", re.compile(r"jquery[-.]v?(\d+\.\d+\.\d+)", I)),
    ("Bootstrap", re.compile(r"bootstrap[-.]v?(\d+\.\d+\.\d+)", I)),
]


def version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", text)[:3])


def library_advisory(name: str, ver: tuple[int, ...]):
    """Return (severity, cve, summary) if this version is known-vulnerable."""
    if name == "jQuery" and ver < (3, 5, 0):
        return ("medium", "CVE-2020-11022",
                "jQuery before 3.5.0 can be tricked into executing attacker HTML passed to functions like "
                ".html() — a cross-site scripting issue.")
    if name == "Bootstrap" and ((3, 0, 0) <= ver < (3, 4, 1) or (4, 0, 0) <= ver < (4, 3, 1)):
        return ("medium", "CVE-2019-8331",
                "This Bootstrap version has an XSS issue in the tooltip/popover component (CVE-2019-8331).")
    return None


# ----------------------------------------------------------- parameter hints
FILE_PARAM_RE = re.compile(r"^(file|filename|path|page|doc|document|template|include|folder|view)$", I)
REDIRECT_PARAM_RE = re.compile(r"^(url|next|redirect|redirect_?url|return|return_?url|continue|dest|goto|target)$", I)
CSRF_FIELD_RE = re.compile(r"csrf|xsrf|authenticity|_token|^token$", I)
DESTRUCTIVE_RE = re.compile(r"logout|log-out|signout|delete|remove|checkout|payment|cancel", I)
SESSION_COOKIE_RE = re.compile(r"sess|sid\b|auth|token|jwt|login", I)


def mask_secret(value: str) -> str:
    """Never show a full secret in a report — only a masked preview."""
    value = value.strip()
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}{'*' * min(12, len(value) - 6)}{value[-2:]}"
