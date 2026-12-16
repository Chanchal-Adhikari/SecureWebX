"""These tests call individual check functions directly (no HTTP API, no
background thread) against the real demo target, so a failure points
straight at which check broke."""
import threading
import time

import pytest

from app.scanner import active, passive
from app.scanner.client import ScanHTTP
from app.scanner.context import ScanContext
from app.scanner.crawler import Crawler
from app.scanner.ssrf import validate_target


@pytest.fixture()
def ctx(demo_target_url):
    target = validate_target(demo_target_url, allow_private=True)
    http = ScanHTTP(target, threading.Event(), time.time() + 30, max_requests=200)
    crawler = Crawler(http, target.url, max_depth=2, max_pages=20, log=lambda *a: None, progress=lambda *a: None)
    result = crawler.crawl()
    assert not result.unreachable
    context = ScanContext(target, "full", http, _FakeStore())
    context.crawl = result
    return context


class _FakeStore:
    """Minimal stand-in for ScanStore, so checks can run without a database.
    It keeps every finding it's given, so tests can inspect them directly."""
    def __init__(self):
        self.findings = []

    def log(self, level, message):
        pass

    def add_finding(self, finding):
        self.findings.append(finding)

    def update(self, **fields):
        pass


def _ids(ctx) -> set[str]:
    """The set of check_id values actually recorded as findings — this is
    the real identifier each check reports, not an internal dedup key."""
    return {f.check_id for f in ctx.store.findings}


def test_crawler_finds_all_known_pages(ctx):
    # The demo app links every vulnerable route from its homepage nav, so a
    # working crawler should reach all of them within a couple of clicks.
    visited = {p.url for p in ctx.pages}
    assert any("/search" in u for u in visited)
    assert any("/profile" in u for u in visited)
    assert any("/comment" in u for u in visited)
    assert any("/view" in u for u in visited)
    assert any("/redirect" in u for u in visited)
    assert any("/api/profile" in u for u in visited)


def test_headers_check_flags_missing_csp(ctx):
    passive.check_security_headers(ctx)
    assert "headers.csp" in _ids(ctx)


def test_cookie_check_flags_missing_httponly(ctx):
    passive.check_cookies(ctx)
    assert "cookies.httponly" in _ids(ctx)


def test_secrets_check_finds_aws_key_in_env_file(ctx):
    passive.check_sensitive_files(ctx)
    passive.check_secrets(ctx)
    assert "files.sensitive" in _ids(ctx)


def test_forms_check_flags_missing_csrf_token(ctx):
    passive.check_forms(ctx)
    assert "forms.csrf" in _ids(ctx)


def test_xss_check_finds_comment_endpoint(ctx):
    active.check_reflected_xss(ctx)
    assert "xss.reflected" in _ids(ctx)


def test_sql_injection_check_finds_search_endpoint(ctx):
    active.check_sql_injection(ctx)
    assert "sqli.error" in _ids(ctx)


def test_path_traversal_check_finds_view_endpoint(ctx):
    active.check_path_traversal(ctx)
    assert "traversal.lfi" in _ids(ctx)


def test_open_redirect_check_finds_redirect_endpoint(ctx):
    active.check_open_redirect(ctx)
    assert "redirect.open" in _ids(ctx)


def test_access_control_check_finds_profile_endpoint(ctx):
    active.check_access_control(ctx)
    assert "access.idor" in _ids(ctx)
