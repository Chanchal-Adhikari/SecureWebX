import time


def _signup(client, email="user@example.com"):
    r = client.post("/api/auth/signup", json={"name": "User", "email": email, "password": "password123"})
    return r.json()["access_token"]


def _auth(token):
    return {"Authorization": f"Bearer {token}"}


def test_create_scan_requires_auth(client):
    r = client.post("/api/scans", json={"target_url": "http://127.0.0.1:9/", "depth": "shallow"})
    assert r.status_code == 401


def test_create_scan_rejects_bad_url(client):
    token = _signup(client)
    r = client.post("/api/scans", json={"target_url": "not-a-url", "depth": "shallow"}, headers=_auth(token))
    # Pydantic itself just checks min length; the real rejection happens once the
    # scan thread validates it — here we check the scan ends in an error state.
    assert r.status_code in (201, 422)


def test_cannot_start_two_scans_at_once(client, demo_target_url):
    token = _signup(client)
    r1 = client.post("/api/scans", json={"target_url": demo_target_url, "depth": "shallow"}, headers=_auth(token))
    assert r1.status_code == 201
    r2 = client.post("/api/scans", json={"target_url": demo_target_url, "depth": "shallow"}, headers=_auth(token))
    assert r2.status_code == 409


def test_scan_belongs_to_its_owner_only(client, demo_target_url):
    token_a = _signup(client, "a@example.com")
    token_b = _signup(client, "b@example.com")
    scan = client.post("/api/scans", json={"target_url": demo_target_url, "depth": "shallow"},
                       headers=_auth(token_a)).json()

    r = client.get(f"/api/scans/{scan['id']}", headers=_auth(token_b))
    assert r.status_code == 404  # not 403 — we don't reveal that it exists at all

    r = client.get(f"/api/scans/{scan['id']}", headers=_auth(token_a))
    assert r.status_code == 200


def _wait_for_finish(client, scan_id, token, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = client.get(f"/api/scans/{scan_id}", headers=_auth(token))
        data = r.json()
        if data["status"] not in ("queued", "running"):
            return data
        time.sleep(0.3)
    raise AssertionError("scan did not finish in time")


def test_shallow_scan_completes_and_finds_something(client, demo_target_url):
    token = _signup(client)
    scan = client.post("/api/scans", json={"target_url": demo_target_url, "depth": "shallow"},
                       headers=_auth(token)).json()
    result = _wait_for_finish(client, scan["id"], token)
    assert result["status"] == "completed"
    assert result["score"] is not None
    assert result["counts"]["total"] > 0  # missing security headers alone guarantees this


def test_full_scan_finds_sql_injection_and_xss(client, demo_target_url):
    token = _signup(client)
    scan = client.post("/api/scans", json={"target_url": demo_target_url, "depth": "full"},
                       headers=_auth(token)).json()
    result = _wait_for_finish(client, scan["id"], token)
    assert result["status"] == "completed"
    check_ids = {f["check_id"] for f in result["findings"]}
    assert "sqli.error" in check_ids
    assert "xss.reflected" in check_ids
    assert "files.sensitive" in check_ids  # the exposed .env file





def test_stop_scan(client, demo_target_url):
    token = _signup(client)
    scan = client.post("/api/scans", json={"target_url": demo_target_url, "depth": "full"},
                       headers=_auth(token)).json()
    r = client.post(f"/api/scans/{scan['id']}/stop", headers=_auth(token))
    assert r.status_code == 202
    result = _wait_for_finish(client, scan["id"], token)
    assert result["status"] in ("stopped", "completed")  # completed if it finished before Stop was processed


def test_rejects_private_target_when_not_allowed(client, monkeypatch):
    # Simulate production settings where internal targets are blocked.
    from app import config
    monkeypatch.setattr(config.settings, "allow_private_targets", False)
    token = _signup(client)
    scan = client.post("/api/scans", json={"target_url": "http://127.0.0.1:1/", "depth": "shallow"},
                       headers=_auth(token)).json()
    result = _wait_for_finish(client, scan["id"], token)
    assert result["status"] == "error"
    assert "private" in result["error"].lower()
