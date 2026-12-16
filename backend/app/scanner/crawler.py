"""A simple breadth-first crawler.

It starts at the target URL, downloads the page, pulls out every link and
form action, and repeats for same-site links — like a human clicking every
link — until it hits the page limit or the depth limit for the chosen scan
mode. That's the whole algorithm; nothing more clever than a queue.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urldefrag, urlsplit, urlunsplit

from .client import ScanHTTP
from .common import Page, ScanLimitReached
from .knowledge import DESTRUCTIVE_RE
from .parsing import parse_page

SKIP_EXT = {".jpg", ".jpeg", ".png", ".gif", ".svg", ".ico", ".webp", ".css", ".woff", ".woff2",
            ".ttf", ".mp3", ".mp4", ".zip", ".pdf", ".doc", ".docx", ".xls", ".xlsx"}


@dataclass
class CrawlResult:
    pages: list[Page] = field(default_factory=list)
    unreachable: bool = False


def normalize(url: str) -> str:
    """Strip the #fragment and make sure the path is never empty, so the
    same page isn't queued twice under two slightly different spellings."""
    parts = urlsplit(urldefrag(url)[0])
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", parts.query, ""))


def _skippable(url: str) -> bool:
    path = urlsplit(url).path.lower()
    if any(path.endswith(ext) for ext in SKIP_EXT):
        return True
    return bool(DESTRUCTIVE_RE.search(path))      # never click logout/delete links


class Crawler:
    def __init__(self, http: ScanHTTP, start_url: str, max_depth: int, max_pages: int, log, progress) -> None:
        self.http = http
        self.start_url = normalize(start_url)
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.log = log
        self.progress = progress              # callback(pages_count)
        self.result = CrawlResult()
        self._seen: set[str] = {self.start_url}

    def _queue_links(self, page: Page, queue: deque, depth: int) -> None:
        candidates = list(page.links) + [f.action for f in page.forms if f.method == "get"]
        for link in candidates:
            if not self.http.in_scope(link) or _skippable(link):
                continue
            norm = normalize(link)
            if norm in self._seen:
                continue
            self._seen.add(norm)
            queue.append((link, depth))

    def _visit(self, url: str, depth: int, queue: deque) -> Page | None:
        """Fetch one URL WITHOUT following redirects. This matters for the
        open-redirect check: if we silently followed a redirect, the
        original URL (with its ?next=... parameter) would be lost and
        that check would never get a chance to test it. Instead we record
        the redirect itself as a page, and separately queue its target so
        crawling still reaches the destination."""
        r = self.http.get(url, follow=False)
        if r is None:
            return None
        page = parse_page(r, depth)
        self.result.pages.append(page)
        self.log("module", f"Crawled {urlsplit(r.url).path or '/'} [{r.status}]")

        if r.redirect_to and self.http.in_scope(r.redirect_to):
            norm = normalize(r.redirect_to)
            if norm not in self._seen:
                self._seen.add(norm)
                queue.append((r.redirect_to, depth))
        return page

    def crawl(self) -> CrawlResult:
        queue: deque[tuple[str, int]] = deque()
        first = self._visit(self.start_url, 0, queue)
        if first is None:
            self.result.unreachable = True
            return self.result
        self.progress(len(self.result.pages))  # otherwise a 1-page crawl never reports any progress
        self._queue_links(first, queue, depth=1)

        try:
            while queue and len(self.result.pages) < self.max_pages:
                url, depth = queue.popleft()
                page = self._visit(url, depth, queue)
                if page is not None and depth < self.max_depth:
                    self._queue_links(page, queue, depth + 1)
                self.progress(len(self.result.pages))
        except ScanLimitReached as exc:
            self.log("warn", f"Crawl stopped: {exc}")

        return self.result
