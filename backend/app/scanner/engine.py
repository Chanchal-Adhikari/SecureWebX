"""Runs one scan from start to finish in a background thread.

The flow is deliberately linear and easy to narrate:
  1. validate the target URL (reject private/internal addresses),
  2. crawl the site to collect pages,
  3. run each check function from the list below against the crawled pages,
  4. save the findings and mark the scan as completed.
"""
from __future__ import annotations

import logging
import threading
import time
import traceback
from datetime import datetime, timezone

from ..config import settings
from ..db import SessionLocal
from ..models import Scan
from . import active, passive
from .client import ScanHTTP
from .common import ScanCancelled, ScanLimitReached
from .context import ScanContext
from .crawler import Crawler
from .ssrf import TargetError, validate_target
from .store import ScanStore

logger = logging.getLogger("securewebx.scanner")

# Each scan mode is just a different crawl size/budget, plus whether the
# "active" checks (XSS, SQLi, ...) run at all:
#   shallow    -> headers/cookies/etc. on the home page only, very quick
#   heuristic  -> the same pattern-based checks, but across more pages
#   full       -> a deeper crawl, PLUS the active injection checks
DEPTH_CONFIG = {
    "shallow":   dict(max_depth=0, max_pages=1,  time_budget=20, max_requests=40,  active=False),
    "heuristic": dict(max_depth=2, max_pages=20, time_budget=45, max_requests=150, active=False),
    "full":      dict(max_depth=2, max_pages=25, time_budget=70, max_requests=220, active=True),
}

PASSIVE_CHECKS = [
    ("Security headers", passive.check_security_headers),
    ("Server information disclosure", passive.check_disclosure_headers),
    ("Cookie security attributes", passive.check_cookies),
    ("Transport security (HTTP vs HTTPS)", passive.check_transport),
    ("TLS certificate", passive.check_tls),
    ("CORS policy", passive.check_cors),
    ("HTTP methods", passive.check_http_methods),
    ("Error message / stack trace disclosure", passive.check_error_disclosure),
    ("Hard-coded secrets", passive.check_secrets),
    ("HTML comments & internal IPs", passive.check_comments_and_leaks),
    ("Outdated JavaScript libraries", passive.check_libraries),
    ("Form security (CSRF token / HTTPS)", passive.check_forms),
    ("JWT inspection", passive.check_jwt),
    ("Sensitive files & directory listing", passive.check_sensitive_files),
    ("API response exposure", passive.check_api),
]
ACTIVE_CHECKS = [
    ("Reflected XSS", active.check_reflected_xss),
    ("SQL injection", active.check_sql_injection),
    ("Open redirect", active.check_open_redirect),
    ("Path traversal", active.check_path_traversal),
    ("Broken access control (IDOR heuristic)", active.check_access_control),
]

# ------------------------------------------------------------- scan registry
# A plain dict of "scan id -> stop flag", protected by a lock. This is what
# the Stop button in the UI sets, and what the checks loop watches.
_lock = threading.Lock()
_cancel_events: dict[int, threading.Event] = {}
_semaphore = threading.Semaphore(settings.max_concurrent_scans)


def request_stop(scan_id: int) -> bool:
    with _lock:
        ev = _cancel_events.get(scan_id)
    if ev is None:
        return False
    ev.set()
    return True


def start_scan_thread(scan_id: int) -> None:
    thread = threading.Thread(target=_run, args=(scan_id,), name=f"scan-{scan_id}", daemon=True)
    thread.start()


def _run(scan_id: int) -> None:
    cancel = threading.Event()
    with _lock:
        _cancel_events[scan_id] = cancel
    store = ScanStore(scan_id=scan_id, session_factory=SessionLocal)
    acquired = False
    try:
        store.log("sys", "Scan queued.")
        _semaphore.acquire()           # wait for a free slot (at most MAX_CONCURRENT_SCANS run together)
        acquired = True
        if cancel.is_set():
            store.finish("stopped")
            return

        db = SessionLocal()
        try:
            scan = db.get(Scan, scan_id)
            if scan is None:
                return
            target_url, depth = scan.target_url, scan.depth
            scan.status = "running"
            scan.started_at = datetime.now(timezone.utc)
            db.commit()
        finally:
            db.close()

        cfg = DEPTH_CONFIG[depth]
        store.log("sys", f"Target locked: {target_url}")
        store.log("sys", f"Initiating {depth} scan…")

        try:
            target = validate_target(target_url, settings.allow_private_targets)
        except TargetError as exc:
            store.log("error", str(exc))
            store.finish("error", error=str(exc))
            return

        deadline = time.time() + cfg["time_budget"]
        http = ScanHTTP(target, cancel, deadline, cfg["max_requests"])

        crawler = Crawler(http, target.url, cfg["max_depth"], cfg["max_pages"], log=store.log,
                          progress=lambda n: store.update(pages_crawled=n, requests_made=http.requests_made))
        store.log("sys", "Crawling target…")
        try:
            result = crawler.crawl()
        except ScanCancelled:
            store.finish("stopped")
            return

        if result.unreachable:
            store.log("error", "Could not reach the target (connection failed or refused).")
            store.finish("error", error="Could not connect to the target. Check the URL and that it is reachable.")
            return
        store.log("sys", f"Crawl complete — {len(result.pages)} page(s), {http.requests_made} request(s) made.")

        ctx = ScanContext(target, depth, http, store)
        ctx.crawl = result

        checks = list(PASSIVE_CHECKS) + (ACTIVE_CHECKS if cfg["active"] else [])
        store.update(checks_total=len(checks))
        try:
            for name, fn in checks:
                if cancel.is_set():
                    raise ScanCancelled()
                store.log("module", f"Running check: {name}")
                ctx.run_check(name, fn)
        except ScanCancelled:
            store.log("warn", "Scan stopped by user request.")
            store.finish("stopped")
            return
        except ScanLimitReached as exc:
            store.log("warn", f"Scan budget reached ({exc}); finishing with results gathered so far.")

        store.log("ok", "Scan complete.")
        store.finish("completed")

    except Exception as exc:  # noqa: BLE001 - a crashed scan must still reach a terminal state
        logger.error("scan %s crashed: %s\n%s", scan_id, exc, traceback.format_exc())
        try:
            store.log("error", "The scanner hit an unexpected internal error and stopped.")
            store.finish("error", error="Internal scanner error — see server logs for details.")
        except Exception:  # noqa: BLE001
            pass
    finally:
        if acquired:
            _semaphore.release()
        with _lock:
            _cancel_events.pop(scan_id, None)
