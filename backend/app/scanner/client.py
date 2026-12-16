"""A small wrapper around the `requests` library used by every check.

On top of a plain GET/OPTIONS request it adds the few safety rules a scanner
needs:
  * never follow a redirect to a different site (stay in scope),
  * stop immediately if the user pressed Stop, the time budget ran out, or
    the request-count budget ran out (`guard()`),
  * cap how many bytes of a response we read, so a huge file can't stall
    the scan.
"""
from __future__ import annotations

import re
import threading
import time
from urllib.parse import urljoin, urlsplit

import requests
import urllib3

from .common import Resp, ScanCancelled, ScanLimitReached

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

USER_AGENT = "SecureWebX-Scanner/3.0 (+authorized security assessment)"
_CHARSET_RE = re.compile(r"charset=([\w\-]+)", re.I)


class ScanHTTP:
    def __init__(self, target, cancel: threading.Event, deadline: float, max_requests: int,
                 timeout: float = 8.0, delay: float = 0.03) -> None:
        self.target = target
        self.cancel = cancel
        self.deadline = deadline
        self.max_requests = max_requests
        self.timeout = timeout
        self.delay = delay
        self.requests_made = 0
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
        })

    def guard(self) -> None:
        """Raises if the scan should stop now. Every loop in the scanner
        calls this before doing another request."""
        if self.cancel.is_set():
            raise ScanCancelled()
        if time.time() > self.deadline:
            raise ScanLimitReached("time limit reached")
        if self.requests_made >= self.max_requests:
            raise ScanLimitReached("request budget reached")

    def in_scope(self, url: str) -> bool:
        """True if `url` is on the same host as the scan target."""
        return urlsplit(url).netloc.lower() == self.target.netloc

    def request(self, method: str, url: str, *, params=None, headers=None, follow: bool = True,
               max_bytes: int = 400_000, max_redirects: int = 5, timeout: float | None = None) -> Resp | None:
        """Perform one request, following same-site redirects. Returns None
        on a network failure or if the URL is outside the target's site."""
        current = url
        for _hop in range(max_redirects + 1):
            if not self.in_scope(current):
                return None
            self.guard()

            started = time.perf_counter()
            try:
                raw = self.session.request(method, current, params=params, headers=headers,
                                           allow_redirects=False, stream=True,
                                           timeout=timeout or self.timeout, verify=True)
            except requests.exceptions.RequestException:
                return None
            self.requests_made += 1

            try:
                body = self._read(raw, max_bytes)
            finally:
                raw.close()

            ctype = raw.headers.get("Content-Type", "").lower()
            m = _CHARSET_RE.search(ctype)
            text = body.decode(m.group(1) if m else "utf-8", errors="replace") if body else ""
            resp = Resp(url=current, status=raw.status_code, headers=raw.headers, text=text,
                       content_type=ctype, elapsed=time.perf_counter() - started,
                       set_cookies=self._set_cookies(raw))
            if self.delay:
                time.sleep(self.delay)

            location = raw.headers.get("Location")
            if raw.status_code in (301, 302, 303, 307, 308) and location:
                dest = urljoin(current, location)
                resp.redirect_to = dest
                if not follow or not self.in_scope(dest):
                    return resp
                current, params = dest, None
                continue
            return resp
        return resp  # redirect limit reached; return what we have

    @staticmethod
    def _read(raw, max_bytes: int) -> bytes:
        chunks, size = [], 0
        for chunk in raw.iter_content(8192):
            chunks.append(chunk)
            size += len(chunk)
            if size >= max_bytes:
                break
        return b"".join(chunks)[:max_bytes]

    @staticmethod
    def _set_cookies(raw) -> list[str]:
        try:
            return list(raw.raw.headers.getlist("Set-Cookie"))
        except Exception:  # noqa: BLE001 - header API differs slightly between urllib3 versions
            value = raw.headers.get("Set-Cookie")
            return [value] if value else []

    def get(self, url: str, **kw) -> Resp | None:
        return self.request("GET", url, **kw)
