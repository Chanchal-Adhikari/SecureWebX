"""Shared pytest fixtures: a fresh temp database per test, plus a running
copy of the intentionally-vulnerable demo target for the scanner tests."""
from __future__ import annotations

import importlib.util
import os
import sys
import threading
import time
from http.server import HTTPServer

import pytest

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROJECT_DIR = os.path.dirname(BACKEND_DIR)
sys.path.insert(0, BACKEND_DIR)
# Note: demo_target/app.py is deliberately NOT added to sys.path as "app" —
# that would shadow the backend's own "app" package (same name, since the
# demo target's main file happens to also be called app.py). It's loaded by
# explicit file path instead, under a different internal name.


def _load_demo_app():
    path = os.path.join(PROJECT_DIR, "demo_target", "app.py")
    spec = importlib.util.spec_from_file_location("securewebx_demo_target", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def client(tmp_path, monkeypatch):
    """A TestClient wired to a throwaway SQLite file, reset for every test."""
    db_path = tmp_path / "test.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key-not-for-production")
    monkeypatch.setenv("ALLOW_PRIVATE_TARGETS", "true")  # the demo target runs on 127.0.0.1

    for mod in list(sys.modules):
        if mod == "app" or mod.startswith("app."):
            del sys.modules[mod]

    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="session")
def demo_target_url():
    """Starts the real demo_target app once per test session on a free port."""
    demo_app = _load_demo_app()
    server = HTTPServer(("127.0.0.1", 0), demo_app.Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.2)
    yield f"http://127.0.0.1:{port}/"
    server.shutdown()
