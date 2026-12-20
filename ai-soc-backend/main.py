import argparse
import json
import os
import re
import secrets
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, RedirectResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

import auth
from analyst import AnalystError, explain

from database import import_alert, list_alerts
from prioritization import prioritize
from workflow import investigate

app = FastAPI(title="Local SOC")

FRONTEND = Path(__file__).resolve().parent.parent / "frontend"
app.mount("/assets", StaticFiles(directory=FRONTEND / "assets"), name="assets")
configured_hosts = [host.strip() for host in os.getenv("SENTINEL_ALLOWED_HOSTS", "").split(",") if host.strip()]
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=configured_hosts or ["127.0.0.1", "localhost", "testserver"],
)

SESSION_COOKIE = "sentinel_session"
CSRF_COOKIE = "sentinel_csrf"
LOGIN_ATTEMPTS = {}
RATE_LIMIT = {}
SECURE_COOKIES = os.getenv("SENTINEL_SECURE_COOKIES", "").lower() in {"1", "true", "yes"}


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    )
    return response


def session_user(request):
    return auth.get_session(request.cookies.get(SESSION_COOKIE))


def require_session(request):
    user = session_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required")
    return user


def ensure_csrf(request):
    cookie_token = request.cookies.get(CSRF_COOKIE)
    header_token = request.headers.get("X-CSRF-Token")
    if not cookie_token or not header_token or not secrets.compare_digest(cookie_token, header_token):
        raise HTTPException(status_code=403, detail="Invalid CSRF token")


def set_csrf(response):
    token = secrets.token_urlsafe(32)
    response.set_cookie(
        CSRF_COOKIE, token, httponly=False, secure=SECURE_COOKIES,
        samesite="strict", max_age=2 * 60 * 60, path="/",
    )
    return token


def client_key(request):
    forwarded = request.headers.get("x-forwarded-for")
    return (forwarded.split(",")[0].strip() if forwarded else request.client.host if request.client else "unknown")


def rate_limited(request, limit=10, window=60):
    key = client_key(request)
    now = time.time()
    timestamps = [stamp for stamp in RATE_LIMIT.get(key, []) if now - stamp < window]
    if len(timestamps) >= limit:
        RATE_LIMIT[key] = timestamps
        return True
    timestamps.append(now)
    RATE_LIMIT[key] = timestamps
    return False


def validate_password(password):
    return (
        len(password) >= 12
        and re.search(r"[a-z]", password)
        and re.search(r"[A-Z]", password)
        and re.search(r"\d", password)
        and re.search(r"[^A-Za-z0-9]", password)
    )


def validate_username(username):
    return bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{2,49}", username or ""))


@app.get("/login", include_in_schema=False)
def login_page(request: Request):
    if session_user(request):
        return RedirectResponse("/", status_code=302)
    response = FileResponse(FRONTEND / "login.html")
    set_csrf(response)
    return response


@app.get("/signup", include_in_schema=False)
def signup_page(request: Request):
    if session_user(request):
        return RedirectResponse("/", status_code=302)
    response = FileResponse(FRONTEND / "signup.html")
    set_csrf(response)
    return response


@app.post("/api/auth/login")
async def login(request: Request):
    ensure_csrf(request)
    if rate_limited(request, 5, 60):
        raise HTTPException(status_code=429, detail="Too many attempts")
    payload = await request.json()
    username = str(payload.get("username", "")).strip()
    password = str(payload.get("password", ""))
    if not validate_username(username) or not password:
        raise HTTPException(status_code=400, detail="Invalid credentials")
    lock = LOGIN_ATTEMPTS.get(username.lower())
    if lock and lock["until"] > time.time():
        raise HTTPException(status_code=429, detail="Account temporarily locked")
    if not auth.authenticate(username, password):
        entry = LOGIN_ATTEMPTS.setdefault(username.lower(), {"count": 0, "until": 0})
        entry["count"] += 1
        if entry["count"] >= 5:
            entry["until"] = time.time() + 15 * 60
            entry["count"] = 0
        raise HTTPException(status_code=401, detail="Invalid credentials")
    LOGIN_ATTEMPTS.pop(username.lower(), None)
    response = JSONResponse({"ok": True})
    token = auth.create_session(username)
    response.set_cookie(
        SESSION_COOKIE, token, httponly=True, secure=SECURE_COOKIES,
        samesite="strict", max_age=auth.SESSION_TTL_SECONDS, path="/",
    )
    set_csrf(response)
    return response


@app.post("/api/auth/signup")
async def signup(request: Request):
    ensure_csrf(request)
    if rate_limited(request, 5, 60):
        raise HTTPException(status_code=429, detail="Too many attempts")
    payload = await request.json()
    username = str(payload.get("username", "")).strip()
    password = str(payload.get("password", ""))
    confirmation = str(payload.get("confirmation", ""))
    if not validate_username(username):
        raise HTTPException(status_code=400, detail="Username must contain 3-50 letters, numbers, dots, underscores or hyphens")
    if not validate_password(password):
        raise HTTPException(status_code=400, detail="Password must be at least 12 characters and contain uppercase, lowercase, number and symbol")
    if not secrets.compare_digest(password, confirmation):
        raise HTTPException(status_code=400, detail="Passwords do not match")
    if not auth.create_user(username, password):
        raise HTTPException(status_code=409, detail="Username already exists")
    return JSONResponse({"ok": True})


@app.get("/api/auth/me")
def auth_me(request: Request):
    user = session_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required")
    return {"username": user}


@app.post("/api/auth/logout")
def logout(request: Request):
    ensure_csrf(request)
    auth.delete_session(request.cookies.get(SESSION_COOKIE))
    response = JSONResponse({"ok": True})
    response.delete_cookie(SESSION_COOKIE, path="/")
    set_csrf(response)
    return response


@app.get("/", include_in_schema=False)
def frontend(request: Request):
    if not session_user(request):
        return RedirectResponse("/login", status_code=302)
    return FileResponse(FRONTEND / "index.html")


@app.get("/api/alerts")
def alerts(request: Request = None):
    if request is not None:
        require_session(request)
    return list_alerts()


@app.get("/api/alerts/priorities")
def alert_priorities(request: Request = None):
    if request is not None:
        require_session(request)
    return prioritize(list_alerts())


@app.post("/api/alerts/{manager}/{alert_id}/explanation")
def explain_alert(manager: str, alert_id: str, request: Request):
    require_session(request)
    ensure_csrf(request)
    try:
        return explain(manager, alert_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except AnalystError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/api/alerts/{manager}/{alert_id}/investigation")
def investigate_alert(manager: str, alert_id: str, request: Request):
    require_session(request)
    ensure_csrf(request)
    try:
        return investigate(manager, alert_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except AnalystError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Import a local Wazuh alert")
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    try:
        inserted = import_alert(json.loads(args.path.read_text(encoding="utf-8-sig")))
    except (ValueError, KeyError, TypeError, OSError) as exc:
        parser.exit(1, f"Import failed: {exc}\n")
    print("Imported" if inserted else "Already imported")
