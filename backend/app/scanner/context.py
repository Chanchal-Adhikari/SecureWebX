"""State shared by all checks during one scan."""
from __future__ import annotations

from urllib.parse import urlsplit

from .client import ScanHTTP
from .common import FindingData, ScanCancelled, ScanLimitReached
from .crawler import CrawlResult
from .ssrf import Target


class ScanContext:
    def __init__(self, target: Target, mode: str, http: ScanHTTP, store) -> None:
        self.target = target
        self.mode = mode                      # shallow | full | heuristic
        self.http = http
        self.store = store
        self.crawl = CrawlResult()
        self.samesite_ok = False              # set by the cookie check, used by the CSRF check
        self._keys: set = set()
        self.checks_run = 0

    # -------------------------------------------------------------- convenience
    @property
    def base(self) -> str:
        return f"{self.target.scheme}://{self.target.netloc}"

    @property
    def pages(self):
        return self.crawl.pages

    @staticmethod
    def ep(url: str) -> str:
        parts = urlsplit(url)
        path = parts.path or "/"
        return (path + (f"?{parts.query}" if parts.query else ""))[:300]

    def log(self, level: str, message: str) -> None:
        self.store.log(level, message)

    def add(self, finding: FindingData, key=None) -> bool:
        """Record a finding once. `key` controls de-duplication (default: check+title+endpoint+param)."""
        key = key or (finding.check_id, finding.title, finding.endpoint, finding.parameter)
        if key in self._keys:
            return False
        self._keys.add(key)
        self.store.add_finding(finding)
        self.log(f"find:{finding.severity}", f"[{finding.severity.upper()}] {finding.title} — {finding.endpoint}")
        return True

    def run_check(self, name: str, fn) -> None:
        """Run one check; a crash in a check must never abort the scan."""
        try:
            fn(self)
        except (ScanCancelled, ScanLimitReached):
            raise
        except Exception as exc:  # noqa: BLE001
            self.log("warn", f"Check '{name}' failed and was skipped ({type(exc).__name__}: {str(exc)[:120]})")
        finally:
            self.checks_run += 1
            self.store.update(checks_run=self.checks_run, requests_made=self.http.requests_made)
