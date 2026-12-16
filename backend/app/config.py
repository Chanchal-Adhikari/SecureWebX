"""Application settings.

Values come from real environment variables first, then from an optional
`backend/.env` file. Nothing here needs to be edited for a normal local run.
"""
from __future__ import annotations

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent          # .../backend
PROJECT_DIR = BASE_DIR.parent                              # .../SecureWebX


def _load_dotenv(path: Path) -> None:
    """Tiny .env reader (KEY=VALUE per line). Real env vars always win."""
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


_load_dotenv(BASE_DIR / ".env")


def _bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _load_secret_key() -> str:
    """Use SECRET_KEY if given, otherwise create one once and keep it on disk."""
    env_key = os.getenv("SECRET_KEY", "").strip()
    if env_key:
        return env_key
    key_file = BASE_DIR / ".secret_key"
    if key_file.is_file():
        stored = key_file.read_text(encoding="utf-8").strip()
        if stored:
            return stored
    key = secrets.token_urlsafe(64)
    key_file.write_text(key, encoding="utf-8")
    try:
        os.chmod(key_file, 0o600)
    except OSError:  # e.g. Windows
        pass
    return key


class Settings:
    def __init__(self) -> None:
        self.app_name = "SecureWebX"
        self.database_url = os.getenv("DATABASE_URL", f"sqlite:///{(BASE_DIR / 'securewebx.db').as_posix()}")
        self.secret_key = _load_secret_key()
        self.jwt_algorithm = "HS256"
        self.access_token_minutes = int(os.getenv("ACCESS_TOKEN_MINUTES", "720"))
        self.allow_private_targets = _bool("ALLOW_PRIVATE_TARGETS", False)
        self.max_concurrent_scans = int(os.getenv("MAX_CONCURRENT_SCANS", "3"))
        self.frontend_dir = Path(os.getenv("FRONTEND_DIR", str(PROJECT_DIR / "frontend")))

        default_origins = [
            "http://localhost:8000", "http://127.0.0.1:8000",
            "http://localhost:5500", "http://127.0.0.1:5500",   # VS Code Live Server
            "http://localhost:3000", "http://127.0.0.1:3000",
        ]
        extra = [o.strip() for o in os.getenv("CORS_ORIGINS", "").split(",") if o.strip()]
        self.cors_origins = default_origins + extra

        # login throttling
        self.login_max_failures = 5
        self.login_window_seconds = 15 * 60


settings = Settings()
