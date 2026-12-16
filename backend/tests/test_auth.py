def test_signup_then_login(client):
    r = client.post("/api/auth/signup", json={"name": "Alice", "email": "alice@example.com", "password": "password123"})
    assert r.status_code == 201
    assert r.json()["user"]["email"] == "alice@example.com"
    assert "access_token" in r.json()

    r = client.post("/api/auth/login", json={"email": "alice@example.com", "password": "password123"})
    assert r.status_code == 200
    assert r.json()["user"]["name"] == "Alice"


def test_signup_duplicate_email_rejected(client):
    body = {"name": "Alice", "email": "dup@example.com", "password": "password123"}
    assert client.post("/api/auth/signup", json=body).status_code == 201
    r = client.post("/api/auth/signup", json=body)
    assert r.status_code == 409


def test_signup_rejects_short_password(client):
    r = client.post("/api/auth/signup", json={"name": "Bob", "email": "bob@example.com", "password": "short"})
    assert r.status_code == 422


def test_signup_rejects_bad_email(client):
    r = client.post("/api/auth/signup", json={"name": "Bob", "email": "not-an-email", "password": "password123"})
    assert r.status_code == 422


def test_login_wrong_password_rejected(client):
    client.post("/api/auth/signup", json={"name": "Carl", "email": "carl@example.com", "password": "password123"})
    r = client.post("/api/auth/login", json={"email": "carl@example.com", "password": "wrong-password"})
    assert r.status_code == 401


def test_login_unknown_email_rejected(client):
    r = client.post("/api/auth/login", json={"email": "nobody@example.com", "password": "password123"})
    assert r.status_code == 401


def test_login_throttles_after_repeated_failures(client):
    client.post("/api/auth/signup", json={"name": "Dana", "email": "dana@example.com", "password": "password123"})
    for _ in range(5):
        r = client.post("/api/auth/login", json={"email": "dana@example.com", "password": "wrong"})
        assert r.status_code == 401
    r = client.post("/api/auth/login", json={"email": "dana@example.com", "password": "wrong"})
    assert r.status_code == 429


def test_me_requires_token(client):
    assert client.get("/api/auth/me").status_code == 401

    signup = client.post("/api/auth/signup", json={"name": "Eve", "email": "eve@example.com", "password": "password123"})
    token = signup.json()["access_token"]
    r = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert r.json()["email"] == "eve@example.com"


def test_me_rejects_garbage_token(client):
    r = client.get("/api/auth/me", headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401
