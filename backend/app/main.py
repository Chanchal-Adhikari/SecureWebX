from __future__ import annotations

import logging

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from .config import settings
from .db import Base, engine
from .routers import auth, scans

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

Base.metadata.create_all(bind=engine)

app = FastAPI(title="SecureWebX API", version="3.0.0",
             description="Automated web application vulnerability assessment & security scanner.")

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,          # the API uses a Bearer token, not cookies
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    # Normalise every error to {"detail": "..."} so the front end can show
    # exc.detail directly regardless of which endpoint failed.
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail}, headers=exc.headers)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    # FastAPI's default shape for a 422 is {"detail": [{...}, ...]} — one
    # object per invalid field. The front end just wants one readable
    # sentence, so take the first problem and say so in plain English.
    errors = exc.errors()
    if errors:
        field = ".".join(str(p) for p in errors[0]["loc"] if p != "body") or "input"
        message = f"{field}: {errors[0]['msg']}"
    else:
        message = "Invalid input."
    return JSONResponse(status_code=422, content={"detail": message})


app.include_router(auth.router)
app.include_router(scans.router)


@app.get("/api/health", tags=["meta"])
def health():
    return {"status": "ok", "service": settings.app_name}


# Serve the existing front-end files as-is (index.html, login.html, signup.html,
# securewebx-dashboard.html) so the whole app can be run from one process:
#   uvicorn app.main:app --reload
# then open http://127.0.0.1:8000/
if settings.frontend_dir.is_dir():
    app.mount("/", StaticFiles(directory=str(settings.frontend_dir), html=True), name="frontend")
else:  # pragma: no cover - convenience message if someone moves the folder
    logging.getLogger("securewebx").warning("Frontend directory not found at %s — API-only mode.",
                                            settings.frontend_dir)
