"""Private, single-owner SnebaStar server. Run behind an HTTPS reverse proxy."""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from collections import deque
from contextlib import contextmanager
from pathlib import Path
from threading import Lock
from urllib.parse import parse_qs, urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse

ROOT = Path(__file__).resolve().parents[1]
DB = Path(os.environ.get("SNEBASTAR_DB", "/data/snebastar.sqlite3"))
STEAM_DIR = Path(os.environ.get("STEAM_DATA_DIR", "/snapshots/current"))
ORIGIN = os.environ.get("SNEBASTAR_ORIGIN", "").rstrip("/")
PASSWORD = os.environ.get("SNEBASTAR_PASSWORD", "")
SECRET = os.environ.get("SNEBASTAR_SESSION_SECRET", "")
if (urlsplit(ORIGIN).scheme != "https" or not urlsplit(ORIGIN).hostname
        or urlsplit(ORIGIN).path or len(PASSWORD) < 20 or len(SECRET) < 32):
    raise RuntimeError("Set HTTPS SNEBASTAR_ORIGIN, strong password and session secret.")
MAX_BYTES = 2 * 1024 * 1024
COOKIE = "__Host-snebastar"
TTL = 30 * 86400
KEY = re.compile(r"(?:meta|acts|layout|steam|hook|recent_purchases_v1|path[0-9]+_[a-z0-9_]+|(?:p_|rating_|history_)[a-zA-Z0-9_-]{1,100})\Z")
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
attempts = deque()
attempt_lock = Lock()

@contextmanager
def connection():
    DB.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB, timeout=10)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("CREATE TABLE IF NOT EXISTS storage (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, initialized INTEGER NOT NULL, items TEXT NOT NULL)")
        conn.execute("INSERT OR IGNORE INTO storage VALUES (1,0,0,'{}')")
        conn.commit()
        yield conn
    finally:
        conn.close()

def snapshot(conn):
    rev, initialized, items = conn.execute("SELECT revision,initialized,items FROM storage WHERE id=1").fetchone()
    return {"revision": rev, "initialized": bool(initialized), "items": json.loads(items)}

def encoded(items):
    result = json.dumps(items, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    if len(result.encode("utf-8")) > MAX_BYTES:
        raise HTTPException(413, "Storage exceeds limit")
    return result

def validate_key(key):
    if not isinstance(key, str) or not KEY.fullmatch(key):
        raise HTTPException(400, "Invalid storage key")

def validate_value(key, value):
    if not isinstance(value, str) or len(value.encode("utf-8")) > 256 * 1024:
        raise HTTPException(400, "Invalid storage value")
    if key.startswith("path"):
        if value not in ("1", "true"):
            raise HTTPException(400, "Invalid migration marker")
        return
    try:
        obj = json.loads(value)
    except (ValueError, TypeError):
        raise HTTPException(400, "Storage value must contain JSON")
    if key.startswith("p_") and (not isinstance(obj, dict) or obj.get("s") not in (None, "done", "drop", "play")):
        raise HTTPException(400, "Invalid game status")

def signature(payload):
    return hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()

def new_session():
    payload = f"{int(time.time()) + TTL}.{secrets.token_urlsafe(24)}"
    return payload + "." + signature(payload)

def authenticated(request):
    try:
        payload, digest = request.cookies.get(COOKIE, "").rsplit(".", 1)
        return int(payload.split(".", 1)[0]) > time.time() and hmac.compare_digest(signature(payload), digest)
    except (ValueError, TypeError):
        return False

def require_auth(request):
    if not authenticated(request):
        raise HTTPException(401, "Authentication required")

def require_origin(request, api=False):
    if request.headers.get("origin") != ORIGIN:
        raise HTTPException(403, "Invalid origin")
    if api and request.headers.get("x-snebastar") != "1":
        raise HTTPException(403, "Missing request header")

async def read_body(request, limit=MAX_BYTES):
    data = bytearray()
    async for chunk in request.stream():
        data.extend(chunk)
        if len(data) > limit:
            raise HTTPException(413, "Request too large")
    return bytes(data)

async def read_json(request):
    try:
        obj = json.loads(await read_body(request))
        if not isinstance(obj, dict):
            raise ValueError()
        return obj
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(400, "Invalid JSON")

@app.middleware("http")
async def protection(request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    return response

def page(title, content):
    return HTMLResponse("""<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>""" + title + """</title><style>body{background:#090e1a;color:#e9edf7;font:16px system-ui;margin:0;padding:24px}main{max-width:540px;margin:12vh auto 0;background:#141e30;border:1px solid #293a53;border-radius:20px;padding:24px}h1{font-size:26px}p{line-height:1.55;color:#b8c5d8}input,textarea,button{box-sizing:border-box;font:inherit;width:100%;margin:12px 0;padding:14px;border:1px solid #425472;border-radius:9px;background:#0c1423;color:#f1f3f6}button{background:#d6bb82;color:#111927;font-weight:700;cursor:pointer}a{color:#d6bb82}small{color:#acb8ca}</style><main><h1>""" + title + "</h1>" + content + "</main></html>")

@app.get("/login")
def login_page(request: Request):
    if authenticated(request):
        return RedirectResponse("/", 303)
    return page("SnebaStar", '<p>Личный игровой маршрут. Введи пароль сервера.</p><form method="post" action="/login"><label>Пароль<input name="password" type="password" autocomplete="current-password" required maxlength="256"></label><button>Войти</button></form>')

@app.post("/login")
async def login(request: Request):
    require_origin(request)
    now = time.monotonic()
    with attempt_lock:
        while attempts and attempts[0] < now - 600:
            attempts.popleft()
        if len(attempts) >= 10:
            raise HTTPException(429, "Too many login attempts")
        attempts.append(now)
    raw = await read_body(request, 4096)
    try:
        password = parse_qs(raw.decode("utf-8")).get("password", [""])[0]
    except UnicodeDecodeError:
        raise HTTPException(400, "Invalid form")
    if not hmac.compare_digest(password.encode(), PASSWORD.encode()):
        return page("Пароль не подошёл", '<p>Проверь пароль.</p><a href="/login">Повторить вход</a>')
    with attempt_lock:
        attempts.clear()
    response = RedirectResponse("/", 303)
    response.set_cookie(COOKIE, new_session(), max_age=TTL, secure=True, httponly=True, samesite="lax", path="/")
    return response

@app.get("/logout")
def logout_page(request: Request):
    require_auth(request)
    return page("Выход", '<form method="post" action="/logout"><button>Выйти из аккаунта</button></form><a href="/">Назад</a>')

@app.post("/logout")
def logout(request: Request):
    require_auth(request)
    require_origin(request)
    response = RedirectResponse("/login", 303)
    response.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="lax")
    return response

@app.get("/")
def index(request: Request):
    if not authenticated(request):
        return RedirectResponse("/login", 303)
    with connection() as conn:
        if not snapshot(conn)["initialized"]:
            return RedirectResponse("/migration", 303)
    return FileResponse(ROOT / "index.html", media_type="text/html")

@app.get("/migration")
def migration(request: Request):
    if not authenticated(request):
        return RedirectResponse("/login", 303)
    with connection() as conn:
        if snapshot(conn)["initialized"]:
            return RedirectResponse("/", 303)
    return page("Перенос SnebaStar", """<p>В старом Telegram-приложении открой «Статус и перенос» → «Полная копия для сервера». Скопируй полученный JSON целиком. Вставь сюда. Это одноразовый перенос: пока не завершишь его, сервер не создаст новую очередь игр.</p><textarea id="backup" rows="8" placeholder="JSON резервной копии" spellcheck="false"></textarea><button id="submit">Перенести данные</button><p id="note" role="status"></p><script>document.getElementById('submit').onclick=async()=>{const b=document.getElementById('submit'),n=document.getElementById('note');b.disabled=true;try{const backup=JSON.parse(document.getElementById('backup').value);const r=await fetch('/api/migrate',{method:'POST',headers:{'Content-Type':'application/json','X-SnebaStar':'1'},body:JSON.stringify(backup)});if(!r.ok){const j=await r.json();throw Error(j.detail||r.status);}location.replace('/');}catch(e){n.textContent='Не удалось перенести: '+e.message;b.disabled=false;}};</script>""")

@app.get("/api/storage")
def get_storage(request: Request):
    require_auth(request)
    with connection() as conn:
        return snapshot(conn)

@app.get("/api/revision")
def get_revision(request: Request):
    require_auth(request)
    with connection() as conn:
        row = conn.execute("SELECT revision,initialized FROM storage WHERE id=1").fetchone()
    return {"revision": row[0], "initialized": bool(row[1])}

@app.post("/api/storage")
async def write_storage(request: Request):
    require_auth(request)
    require_origin(request, api=True)
    obj = await read_json(request)
    revision, key, value = obj.get("revision"), obj.get("key"), obj.get("value")
    if type(revision) is not int or "value" not in obj:
        raise HTTPException(400, "Invalid update")
    validate_key(key)
    if value is not None:
        validate_value(key, value)
    with connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        current = snapshot(conn)
        if not current["initialized"]:
            raise HTTPException(409, "Migration required")
        if revision != current["revision"]:
            raise HTTPException(409, "Revision conflict")
        items = current["items"]
        if value is None:
            items.pop(key, None)
        else:
            items[key] = value
        if len(items) > 2000:
            raise HTTPException(413, "Too many keys")
        new_revision = revision + 1
        conn.execute("UPDATE storage SET revision=?,items=? WHERE id=1", (new_revision, encoded(items)))
        conn.commit()
    return {"revision": new_revision}

@app.post("/api/migrate")
async def migrate(request: Request):
    require_auth(request)
    require_origin(request, api=True)
    backup = await read_json(request)
    items = backup.get("items")
    if backup.get("format") != "snebastar-cloud-v1" or not isinstance(items, dict) or not items or len(items) > 2000:
        raise HTTPException(400, "Expected a full SnebaStar backup")
    if not any(k.startswith("p_") for k in items):
        raise HTTPException(400, "Backup has no game statuses")
    for key, value in items.items():
        validate_key(key)
        validate_value(key, value)
    data = encoded(items)
    with connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        current = snapshot(conn)
        if current["initialized"]:
            raise HTTPException(409, "Migration already completed")
        conn.execute("UPDATE storage SET revision=1,initialized=1,items=? WHERE id=1", (data,))
        conn.commit()
    return {"revision": 1, "keys": len(items)}

@app.get("/backup")
def backup(request: Request):
    require_auth(request)
    with connection() as conn:
        data = snapshot(conn)
    if not data["initialized"]:
        raise HTTPException(409, "Migration required")
    return JSONResponse({"format": "snebastar-cloud-v1", "items": data["items"]}, headers={"Content-Disposition": 'attachment; filename="snebastar-backup.json"'})

@app.get("/steam-data/steam.json")
def steam_data(request: Request):
    require_auth(request)
    path = STEAM_DIR / "steam.json"
    if not path.is_file():
        raise HTTPException(503, "Steam snapshot missing")
    return FileResponse(path, media_type="application/json")

@app.get("/steam-data/steam-achievements/{appid}.json")
def steam_achievements(request: Request, appid: str):
    require_auth(request)
    if not re.fullmatch(r"[0-9]{1,12}", appid):
        raise HTTPException(404)
    path = STEAM_DIR / "steam-achievements" / (appid + ".json")
    if not path.is_file():
        raise HTTPException(404)
    return FileResponse(path, media_type="application/json")

@app.get("/manifest.webmanifest")
def manifest():
    return JSONResponse({"name":"SnebaStar","short_name":"SnebaStar","start_url":"/","scope":"/","display":"standalone","background_color":"#090e1a","theme_color":"#090e1a","icons":[{"src":"/icon.svg","sizes":"any","type":"image/svg+xml","purpose":"any"}]}, media_type="application/manifest+json")

@app.get("/icon.svg")
def icon():
    return FileResponse(ROOT / "server" / "icon.svg", media_type="image/svg+xml")

@app.get("/health")
def health():
    return {"ok": True}
