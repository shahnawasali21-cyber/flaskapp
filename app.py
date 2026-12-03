"""
File Vault: a multi-user web app and API for storing, editing and automating files.

Accounts      register with email + password, verify the email, sign in.
API keys      each account can create many keys; scripts use them instead of a password.
Files         folders and files of any type, per account. Edit text, CSV and Excel in the browser.
Automation    everything the web app does is available over the API with an API key.

API (send header  X-API-Key: <key>  or  Authorization: Bearer <key>):

  GET    /api/me                         account and storage usage
  GET    /api/list?path=&recursive=0     list a folder
  GET    /api/stat?path=                 info about a file or folder
  GET    /api/files/<path>               download a file (ETag = version)
  PUT    /api/files/<path>               create or overwrite a file (raw body or multipart "file")
  POST   /api/files/<path>               append raw bytes to a file (created if missing)
  DELETE /api/files/<path>               delete a file
  POST   /api/folders/<path>             create a folder (and missing parents)
  DELETE /api/folders/<path>?recursive=1 delete a folder
  POST   /api/move                       {"from": "...", "to": "...", "overwrite": false}
  GET    /api/sheet/<path>               read a .csv/.xlsx as JSON
  PUT    /api/sheet/<path>               write a whole .csv/.xlsx from JSON

Safe concurrent edits: every file has a version. GET returns it as ETag. Send
"If-Match: <version>" on PUT to fail with 412 if someone else changed the file, or
"If-None-Match: *" to create only if it doesn't exist yet.

Key management (/api/keys) works only from a signed-in browser session, so a leaked
key cannot create more keys.
"""
import csv
import hashlib
import io
import math
import os
import re
import secrets
import shutil
import smtplib
import sqlite3
import threading
import time
import uuid
from collections import defaultdict, deque
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from datetime import time as dtime
from email.message import EmailMessage
from functools import wraps

from flask import (Flask, g, jsonify, redirect, request, send_from_directory, session)
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

try:
    import fcntl  # Linux / macOS
except ImportError:  # Windows: in-process lock only, so run a single worker
    fcntl = None

csv.field_size_limit(50_000_000)

# ---------------------------------------------------------------- configuration
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATA_DIR = os.path.abspath(os.environ.get("DATA_DIR", os.path.join(BASE_DIR, "data")))
FILES_DIR = os.path.join(DATA_DIR, "files")
DB_PATH = os.path.join(DATA_DIR, "vault.db")
LOCK_FILE = os.path.join(DATA_DIR, ".write.lock")
WEB_DIR = os.path.join(BASE_DIR, "web")
if not os.path.exists(os.path.join(WEB_DIR, "index.html")) and os.path.exists(os.path.join(BASE_DIR, "index.html")):
    WEB_DIR = BASE_DIR          # flat layout: index.html, app.css, app.js next to app.py
WEB_FILES = {"index.html", "app.css", "app.js"}   # the only files the web server will ever serve

MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", "500"))
USER_QUOTA_BYTES = int(float(os.environ.get("USER_QUOTA_MB", "2048")) * 1024 * 1024)
ALLOW_REGISTRATION = os.environ.get("ALLOW_REGISTRATION", "1") != "0"
PUBLIC_URL = os.environ.get("PUBLIC_URL", "").rstrip("/")

SMTP_HOST = os.environ.get("SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
SMTP_FROM = os.environ.get("SMTP_FROM", "") or SMTP_USER
SMTP_SSL = os.environ.get("SMTP_SSL", "0") == "1"      # 1 = implicit TLS (port 465)

MAX_KEYS_PER_USER = 25
MAX_NAME = 200
MAX_DEPTH = 20
MAX_LIST_ITEMS = 20000
MAX_SHEET_CELLS = 2_000_000
MAX_SHEET_FILE_BYTES = 50 * 1024 * 1024
VERIFY_HOURS = 24

os.makedirs(FILES_DIR, exist_ok=True)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("SESSION_COOKIE_SECURE") == "1" or PUBLIC_URL.startswith("https://")
)
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=14)
if os.environ.get("TRUST_PROXY") == "1":   # behind nginx/Caddy: trust X-Forwarded-* headers
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)


def load_secret_key():
    env = os.environ.get("SECRET_KEY", "").strip()
    if env:
        return env
    path = os.path.join(DATA_DIR, ".secret_key")
    if not os.path.exists(path):
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(secrets.token_hex(32))
        except FileExistsError:
            pass
    with open(path) as fh:
        return fh.read().strip()


app.config["SECRET_KEY"] = load_secret_key()


# ---------------------------------------------------------------- errors
class ApiError(Exception):
    def __init__(self, status, message, **extra):
        super().__init__(message)
        self.status, self.message, self.extra = status, message, extra


@app.errorhandler(ApiError)
def handle_api_error(e):
    body = {"error": e.message}
    body.update(e.extra)
    return jsonify(body), e.status


@app.errorhandler(HTTPException)
def handle_http_error(e):
    if e.code and 300 <= e.code < 400:
        return e
    msg = {404: "Not found.", 405: "Method not allowed.",
           413: f"Too large (max {MAX_UPLOAD_MB} MB per request)."}.get(e.code, e.description)
    return jsonify(error=msg), e.code


@app.errorhandler(Exception)
def handle_unexpected(e):
    app.logger.exception("Unhandled error")
    return jsonify(error="Something went wrong on the server."), 500


# ---------------------------------------------------------------- database
def connect():
    db = sqlite3.connect(DB_PATH, timeout=30)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db


def get_db():
    if "db" not in g:
        g.db = connect()
    return g.db


@app.teardown_appcontext
def close_db(_):
    db = g.pop("db", None)
    if db:
        db.close()


def init_db():
    db = connect()
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            verified INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS email_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            token_hash TEXT NOT NULL UNIQUE,
            expires_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS api_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            label TEXT NOT NULL,
            key_hash TEXT NOT NULL UNIQUE,
            prefix TEXT NOT NULL,
            created_at TEXT NOT NULL,
            last_used_at TEXT,
            revoked INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS nodes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            parent_id INTEGER NOT NULL DEFAULT 0,
            name TEXT NOT NULL,
            is_folder INTEGER NOT NULL,
            stored_name TEXT,
            size INTEGER NOT NULL DEFAULT 0,
            version INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(user_id, parent_id, name)
        );
        CREATE INDEX IF NOT EXISTS idx_nodes_parent ON nodes(user_id, parent_id);
        """
    )
    db.commit()
    db.close()


init_db()


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------- write lock
# One writer at a time (across threads and gunicorn workers), so concurrent scripts
# can never corrupt a file or the folder tree.
_thread_lock = threading.Lock()


@contextmanager
def write_lock():
    with _thread_lock:
        if fcntl is None:
            yield
            return
        with open(LOCK_FILE, "w") as lf:
            fcntl.flock(lf, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lf, fcntl.LOCK_UN)


# ---------------------------------------------------------------- email
def send_email(to, subject, body):
    if not SMTP_HOST:
        print(f"\n=== EMAIL (SMTP not configured, so it was NOT sent) ===\n"
              f"To: {to}\nSubject: {subject}\n\n{body}\n=== END EMAIL ===\n", flush=True)
        return

    def _send():
        try:
            msg = EmailMessage()
            msg["From"], msg["To"], msg["Subject"] = SMTP_FROM, to, subject
            msg.set_content(body)
            if SMTP_SSL:
                s = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=20)
            else:
                s = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20)
                s.starttls()
            if SMTP_USER:
                s.login(SMTP_USER, SMTP_PASSWORD)
            s.send_message(msg)
            s.quit()
        except Exception as exc:  # never crash a request because of mail
            print("EMAIL SEND FAILED:", exc, flush=True)

    threading.Thread(target=_send, daemon=True).start()


def email_mode():
    return "smtp" if SMTP_HOST else "console"


# ---------------------------------------------------------------- rate limiting (per process)
_hits = defaultdict(deque)
_hits_lock = threading.Lock()


def rate_limited(bucket, limit, window_seconds):
    t = time.time()
    with _hits_lock:
        if len(_hits) > 20000:
            for k in [k for k, q in _hits.items() if not q or q[-1] < t - 3600]:
                _hits.pop(k, None)
        q = _hits[bucket]
        while q and q[0] < t - window_seconds:
            q.popleft()
        if len(q) >= limit:
            return True
        q.append(t)
        return False


def client_ip():
    return request.remote_addr or "?"


# ---------------------------------------------------------------- auth helpers
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")


def hash_token(raw):
    return hashlib.sha256(raw.encode()).hexdigest()


def json_body():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise ApiError(400, "Send a JSON object with Content-Type: application/json.")
    return body


def issue_verification(db, user_id, email):
    token = secrets.token_urlsafe(32)
    expires = (datetime.now(timezone.utc) + timedelta(hours=VERIFY_HOURS)).isoformat(timespec="seconds")
    db.execute("DELETE FROM email_tokens WHERE user_id=?", (user_id,))
    db.execute("INSERT INTO email_tokens(user_id, token_hash, expires_at) VALUES (?,?,?)",
               (user_id, hash_token(token), expires))
    db.commit()
    base = PUBLIC_URL or request.host_url.rstrip("/")
    send_email(
        email, "Verify your email for File Vault",
        f"Open this link to verify your email address:\n\n{base}/verify?token={token}\n\n"
        f"The link works for {VERIFY_HOURS} hours. If you didn't create an account, ignore this email.",
    )


@app.route("/auth/register", methods=["POST"])
def auth_register():
    if not ALLOW_REGISTRATION:
        raise ApiError(403, "Registration is closed on this server.")
    if rate_limited(("reg", client_ip()), 10, 3600):
        raise ApiError(429, "Too many sign-ups from this address. Try again later.")
    body = json_body()
    email = str(body.get("email", "")).strip().lower()
    password = str(body.get("password", ""))
    if not EMAIL_RE.match(email):
        raise ApiError(400, "Enter a valid email address.")
    if len(password) < 8:
        raise ApiError(400, "Use a password with at least 8 characters.")
    if len(password) > 128:
        raise ApiError(400, "Use a password with at most 128 characters.")
    db = get_db()
    user = db.execute("SELECT id, verified FROM users WHERE email=?", (email,)).fetchone()
    if user is None:
        cur = db.execute("INSERT INTO users(email, password_hash, created_at) VALUES (?,?,?)",
                         (email, generate_password_hash(password), now()))
        db.commit()
        issue_verification(db, cur.lastrowid, email)
    elif not user["verified"] and not rate_limited(("resend", email), 3, 3600):
        issue_verification(db, user["id"], email)
    # Same answer in every case so the form can't be used to find out who has an account.
    return jsonify(ok=True, email_delivery=email_mode(),
                   message="Check your email for a verification link."), 201


@app.route("/auth/resend", methods=["POST"])
def auth_resend():
    body = json_body()
    email = str(body.get("email", "")).strip().lower()
    if rate_limited(("resend-ip", client_ip()), 10, 3600):
        raise ApiError(429, "Too many requests. Try again later.")
    db = get_db()
    user = db.execute("SELECT id, verified FROM users WHERE email=?", (email,)).fetchone()
    if user and not user["verified"] and not rate_limited(("resend", email), 3, 3600):
        issue_verification(db, user["id"], email)
    return jsonify(ok=True, email_delivery=email_mode(),
                   message="If that account needs verifying, a new link is on its way.")


@app.route("/verify")
def verify_email():
    token = request.args.get("token", "")
    db = get_db()
    row = db.execute("SELECT id, user_id, expires_at FROM email_tokens WHERE token_hash=?",
                     (hash_token(token),)).fetchone()
    if not row or row["expires_at"] < now():
        return redirect("/#/login?verify=invalid")
    db.execute("UPDATE users SET verified=1 WHERE id=?", (row["user_id"],))
    db.execute("DELETE FROM email_tokens WHERE user_id=?", (row["user_id"],))
    db.commit()
    return redirect("/#/login?verified=1")


@app.route("/auth/login", methods=["POST"])
def auth_login():
    body = json_body()
    email = str(body.get("email", "")).strip().lower()
    password = str(body.get("password", ""))
    if rate_limited(("login-ip", client_ip()), 40, 900) or rate_limited(("login", email), 10, 900):
        raise ApiError(429, "Too many sign-in attempts. Wait a few minutes and try again.")
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if user is None:
        check_password_hash(generate_password_hash("x"), password)   # keep timing similar
        raise ApiError(401, "Email or password is wrong.")
    if not check_password_hash(user["password_hash"], password):
        raise ApiError(401, "Email or password is wrong.")
    if not user["verified"]:
        raise ApiError(403, "Verify your email first. Open the link we sent you.", code="unverified")
    session.clear()
    session.permanent = True
    session["uid"] = user["id"]
    session["csrf"] = secrets.token_hex(16)
    return jsonify(email=user["email"], csrf=session["csrf"])


@app.route("/auth/logout", methods=["POST"])
def auth_logout():
    session.clear()
    return jsonify(ok=True)


def session_user():
    uid = session.get("uid")
    if not uid:
        return None
    user = get_db().execute("SELECT id, email, verified FROM users WHERE id=?", (uid,)).fetchone()
    return user if user and user["verified"] else None


@app.route("/auth/me")
def auth_me():
    user = session_user()
    if not user:
        raise ApiError(401, "Not signed in.")
    return jsonify(email=user["email"], csrf=session["csrf"], email_delivery=email_mode())


def api_auth(key_ok=True):
    """Accept an API key header, or a signed-in browser session (with CSRF token for changes)."""
    def deco(f):
        @wraps(f)
        def wrapper(*a, **kw):
            raw = request.headers.get("X-API-Key", "").strip()
            auth = request.headers.get("Authorization", "")
            if not raw and auth.lower().startswith("bearer "):
                raw = auth[7:].strip()
            db = get_db()
            if raw:
                if not key_ok:
                    raise ApiError(403, "This action needs a signed-in browser session, not an API key.")
                row = db.execute(
                    "SELECT k.id, k.user_id, k.last_used_at FROM api_keys k JOIN users u ON u.id=k.user_id "
                    "WHERE k.key_hash=? AND k.revoked=0 AND u.verified=1", (hash_token(raw),)).fetchone()
                if not row:
                    raise ApiError(401, "Invalid or revoked API key.")
                g.uid, g.via = row["user_id"], "key"
                ts = now()
                if row["last_used_at"] != ts:
                    db.execute("UPDATE api_keys SET last_used_at=? WHERE id=?", (ts, row["id"]))
                    db.commit()
            else:
                user = session_user()
                if not user:
                    raise ApiError(401, "Not signed in. Send your API key in the X-API-Key header.")
                if request.method not in ("GET", "HEAD", "OPTIONS"):
                    sent = request.headers.get("X-CSRF-Token", "")
                    if not sent or not secrets.compare_digest(sent, session.get("csrf", "")):
                        raise ApiError(403, "Missing or wrong CSRF token. Reload the page.")
                g.uid, g.via = user["id"], "session"
            return f(*a, **kw)
        return wrapper
    return deco


# ---------------------------------------------------------------- account + keys
def storage_used(db, uid):
    return db.execute("SELECT COALESCE(SUM(size),0) FROM nodes WHERE user_id=? AND is_folder=0",
                      (uid,)).fetchone()[0]


@app.route("/api/me")
@api_auth()
def api_me():
    db = get_db()
    user = db.execute("SELECT email FROM users WHERE id=?", (g.uid,)).fetchone()
    return jsonify(email=user["email"], storage_used=storage_used(db, g.uid),
                   storage_limit=USER_QUOTA_BYTES)


def key_json(r):
    return {"id": r["id"], "label": r["label"], "prefix": r["prefix"], "created_at": r["created_at"],
            "last_used_at": r["last_used_at"], "revoked": bool(r["revoked"])}


@app.route("/api/keys", methods=["GET"])
@api_auth(key_ok=False)
def keys_list():
    rows = get_db().execute("SELECT * FROM api_keys WHERE user_id=? ORDER BY id DESC", (g.uid,)).fetchall()
    return jsonify(keys=[key_json(r) for r in rows])


@app.route("/api/keys", methods=["POST"])
@api_auth(key_ok=False)
def keys_create():
    label = str(json_body().get("label", "")).strip()[:60] or "key"
    db = get_db()
    active = db.execute("SELECT COUNT(*) FROM api_keys WHERE user_id=? AND revoked=0", (g.uid,)).fetchone()[0]
    if active >= MAX_KEYS_PER_USER:
        raise ApiError(400, f"You can have up to {MAX_KEYS_PER_USER} active keys. Revoke one first.")
    raw = "fvk_" + secrets.token_urlsafe(32)
    cur = db.execute("INSERT INTO api_keys(user_id, label, key_hash, prefix, created_at) VALUES (?,?,?,?,?)",
                     (g.uid, label, hash_token(raw), raw[:8], now()))
    db.commit()
    row = db.execute("SELECT * FROM api_keys WHERE id=?", (cur.lastrowid,)).fetchone()
    return jsonify(key=raw, **key_json(row)), 201


@app.route("/api/keys/<int:key_id>", methods=["DELETE"])
@api_auth(key_ok=False)
def keys_revoke(key_id):
    db = get_db()
    cur = db.execute("UPDATE api_keys SET revoked=1 WHERE id=? AND user_id=?", (key_id, g.uid))
    db.commit()
    if not cur.rowcount:
        raise ApiError(404, "Key not found.")
    return jsonify(revoked=key_id)


# ---------------------------------------------------------------- paths and nodes
BAD_CHARS = re.compile(r"[\x00-\x1f\x7f\\]")
ROOT = {"id": 0, "is_folder": 1, "name": "", "size": 0, "version": 1, "created_at": "", "updated_at": ""}


def split_path(p):
    parts = [x for x in (p or "").split("/") if x != ""]
    if len(parts) > MAX_DEPTH:
        raise ApiError(400, f"Path is too deep (max {MAX_DEPTH} levels).")
    for x in parts:
        if x in (".", ".."):
            raise ApiError(400, "'.' and '..' are not allowed in paths.")
        if len(x) > MAX_NAME:
            raise ApiError(400, f"Names can be at most {MAX_NAME} characters.")
        if BAD_CHARS.search(x):
            raise ApiError(400, "Names can't contain control characters or backslashes.")
        if x != x.strip():
            raise ApiError(400, "Names can't start or end with a space.")
    return parts


def join_path(base, name):
    return f"{base}/{name}" if base else name


def find_child(db, uid, parent_id, name):
    return db.execute("SELECT * FROM nodes WHERE user_id=? AND parent_id=? AND name=?",
                      (uid, parent_id, name)).fetchone()


def resolve(db, uid, parts):
    """Return the node at this path (ROOT for []), or None."""
    parent, node = 0, ROOT
    for i, name in enumerate(parts):
        node = find_child(db, uid, parent, name)
        if node is None:
            return None
        if i < len(parts) - 1 and not node["is_folder"]:
            return None
        parent = node["id"]
    return node


def ensure_folders(db, uid, parts):
    """mkdir -p. Returns the id of the last folder (0 for root). Call with the write lock held."""
    parent = 0
    for i, name in enumerate(parts):
        node = find_child(db, uid, parent, name)
        if node is None:
            ts = now()
            cur = db.execute(
                "INSERT INTO nodes(user_id, parent_id, name, is_folder, created_at, updated_at) VALUES (?,?,?,1,?,?)",
                (uid, parent, name, ts, ts))
            parent = cur.lastrowid
        elif not node["is_folder"]:
            raise ApiError(409, f"'{'/'.join(parts[:i + 1])}' is a file, so it can't contain other items.")
        else:
            parent = node["id"]
    return parent


def node_json(row, path):
    is_folder = bool(row["is_folder"])
    return {"name": row["name"], "path": path, "type": "folder" if is_folder else "file",
            "size": None if is_folder else row["size"], "version": row["version"],
            "created_at": row["created_at"], "updated_at": row["updated_at"]}


def user_dir(uid):
    d = os.path.join(FILES_DIR, str(uid))
    os.makedirs(d, exist_ok=True)
    return d


def descendants(db, uid, folder_id):
    out, queue = [], [folder_id]
    while queue:
        pid = queue.pop()
        for r in db.execute("SELECT * FROM nodes WHERE user_id=? AND parent_id=?", (uid, pid)).fetchall():
            out.append(r)
            if r["is_folder"]:
                queue.append(r["id"])
    return out


def delete_nodes(db, uid, rows):
    for r in rows:
        if not r["is_folder"] and r["stored_name"]:
            try:
                os.remove(os.path.join(user_dir(uid), r["stored_name"]))
            except FileNotFoundError:
                pass
    ids = [r["id"] for r in rows]
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        db.execute(f"DELETE FROM nodes WHERE user_id=? AND id IN ({','.join('?' * len(chunk))})",
                   (uid, *chunk))


# ---------------------------------------------------------------- list / stat
@app.route("/api/list")
@api_auth()
def api_list():
    parts = split_path(request.args.get("path", ""))
    db = get_db()
    node = resolve(db, g.uid, parts)
    if node is None:
        raise ApiError(404, "Folder not found.")
    if not node["is_folder"]:
        raise ApiError(400, "That path is a file, not a folder.")
    base = "/".join(parts)
    recursive = request.args.get("recursive", "") in ("1", "true", "yes")
    items, truncated = [], False
    queue = [(node["id"], base)]
    while queue and not truncated:
        pid, pbase = queue.pop(0)
        rows = db.execute("SELECT * FROM nodes WHERE user_id=? AND parent_id=? "
                          "ORDER BY is_folder DESC, name COLLATE NOCASE", (g.uid, pid)).fetchall()
        for r in rows:
            p = join_path(pbase, r["name"])
            items.append(node_json(r, p))
            if recursive and r["is_folder"]:
                queue.append((r["id"], p))
            if len(items) >= MAX_LIST_ITEMS:
                truncated = True
                break
        if not recursive:
            break
    return jsonify(path=base, items=items, truncated=truncated)


@app.route("/api/stat")
@api_auth()
def api_stat():
    parts = split_path(request.args.get("path", ""))
    node = resolve(get_db(), g.uid, parts)
    if node is None:
        raise ApiError(404, "Not found.")
    return jsonify(node_json(node, "/".join(parts)))


# ---------------------------------------------------------------- read / write files
def etag_headers(resp, version):
    resp.headers["ETag"] = f'"{version}"'
    return resp


def parse_etag(value):
    if value is None:
        return None
    v = value.strip()
    if v.startswith("W/"):
        v = v[2:]
    return v.strip('"')


@app.route("/api/files/<path:p>", methods=["GET"])
@api_auth()
def api_read(p):
    parts = split_path(p)
    node = resolve(get_db(), g.uid, parts)
    if node is None:
        raise ApiError(404, "File not found.")
    if node["is_folder"]:
        raise ApiError(400, "That path is a folder. Use /api/list to see what's inside.")
    resp = send_from_directory(user_dir(g.uid), node["stored_name"], as_attachment=True,
                               download_name=node["name"], mimetype="application/octet-stream",
                               etag=str(node["version"]), conditional=False)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


def body_to_tmp(uid):
    tmp = os.path.join(user_dir(uid), "tmp-" + uuid.uuid4().hex)
    try:
        if request.mimetype == "multipart/form-data":
            f = request.files.get("file")
            if not f:
                raise ApiError(400, "Send the file in a multipart field named 'file', or send the raw body.")
            f.save(tmp)
        else:
            with open(tmp, "wb") as out:
                shutil.copyfileobj(request.stream, out, 1 << 20)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    return tmp


def check_preconditions(existing):
    if_match = parse_etag(request.headers.get("If-Match"))
    if_none = parse_etag(request.headers.get("If-None-Match"))
    if if_none == "*" and existing is not None:
        raise ApiError(412, "A file with this name already exists.",
                       current_version=existing["version"])
    if if_match is not None:
        if existing is None:
            raise ApiError(412, "The file no longer exists.")
        if if_match != "*" and if_match != str(existing["version"]):
            raise ApiError(412, "The file changed since you loaded it.",
                           current_version=existing["version"])


def commit_file(db, uid, parts, tmp, mode="replace"):
    """Move a finished temp file into place. Call with the write lock held. Returns (row, created)."""
    if not parts:
        raise ApiError(400, "A file path is required.")
    name = parts[-1]
    parent = resolve(db, uid, parts[:-1])
    existing = None
    if parent is not None:
        if not parent["is_folder"]:
            raise ApiError(409, "A file exists where a folder is needed.")
        existing = find_child(db, uid, parent["id"], name)
    if existing is not None and existing["is_folder"]:
        raise ApiError(409, "A folder with this name already exists.")
    check_preconditions(existing)

    size = os.path.getsize(tmp)
    old = existing["size"] if existing is not None else 0
    new_total = storage_used(db, uid) - (old if mode == "replace" else 0) + size
    if new_total > USER_QUOTA_BYTES:
        raise ApiError(413, f"Storage limit reached ({USER_QUOTA_BYTES // (1024 * 1024)} MB). Delete something first.")

    parent_id = parent["id"] if parent is not None else ensure_folders(db, uid, parts[:-1])
    ts = now()
    if existing is not None:
        dest = os.path.join(user_dir(uid), existing["stored_name"])
        if mode == "append":
            with open(dest, "ab") as out, open(tmp, "rb") as src:
                shutil.copyfileobj(src, out, 1 << 20)
            os.remove(tmp)
        else:
            os.replace(tmp, dest)
        db.execute("UPDATE nodes SET size=?, version=version+1, updated_at=? WHERE id=?",
                   (os.path.getsize(dest), ts, existing["id"]))
        node_id, created = existing["id"], False
    else:
        stored = uuid.uuid4().hex
        dest = os.path.join(user_dir(uid), stored)
        os.replace(tmp, dest)
        try:
            cur = db.execute(
                "INSERT INTO nodes(user_id, parent_id, name, is_folder, stored_name, size, created_at, updated_at) "
                "VALUES (?,?,?,0,?,?,?,?)", (uid, parent_id, name, stored, size, ts, ts))
        except Exception:
            os.remove(dest)
            raise
        node_id, created = cur.lastrowid, True
    db.commit()
    return db.execute("SELECT * FROM nodes WHERE id=?", (node_id,)).fetchone(), created


def write_response(row, parts, created):
    resp = jsonify(node_json(row, "/".join(parts)))
    resp.status_code = 201 if created else 200
    return etag_headers(resp, row["version"])


@app.route("/api/files/<path:p>", methods=["PUT", "POST"])
@api_auth()
def api_write(p):
    """PUT replaces the file (creating it and any missing folders). POST appends to it."""
    parts = split_path(p)
    mode = "append" if request.method == "POST" else "replace"
    tmp = body_to_tmp(g.uid)
    try:
        with write_lock():
            row, created = commit_file(get_db(), g.uid, parts, tmp, mode)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    return write_response(row, parts, created)


@app.route("/api/files/<path:p>", methods=["DELETE"])
@api_auth()
def api_delete_file(p):
    parts = split_path(p)
    db = get_db()
    with write_lock():
        node = resolve(db, g.uid, parts)
        if node is None or not parts:
            raise ApiError(404, "File not found.")
        if node["is_folder"]:
            raise ApiError(400, "That path is a folder. Use DELETE /api/folders/<path>.")
        if request.headers.get("If-Match"):
            check_preconditions(node)
        delete_nodes(db, g.uid, [node])
        db.commit()
    return jsonify(deleted="/".join(parts))


# ---------------------------------------------------------------- folders and move
@app.route("/api/folders/<path:p>", methods=["POST"])
@api_auth()
def api_mkdir(p):
    parts = split_path(p)
    db = get_db()
    with write_lock():
        existing = resolve(db, g.uid, parts)
        if existing is not None and not existing["is_folder"]:
            raise ApiError(409, "A file with this name already exists.")
        created = existing is None
        if created:
            ensure_folders(db, g.uid, parts)
            db.commit()
        node = resolve(db, g.uid, parts)
    resp = jsonify(created=created, **node_json(node, "/".join(parts)))
    resp.status_code = 201 if created else 200
    return resp


@app.route("/api/folders/<path:p>", methods=["DELETE"])
@api_auth()
def api_rmdir(p):
    parts = split_path(p)
    recursive = request.args.get("recursive", "") in ("1", "true", "yes")
    db = get_db()
    with write_lock():
        node = resolve(db, g.uid, parts)
        if node is None or not parts:
            raise ApiError(404, "Folder not found.")
        if not node["is_folder"]:
            raise ApiError(400, "That path is a file. Use DELETE /api/files/<path>.")
        kids = descendants(db, g.uid, node["id"])
        if kids and not recursive:
            raise ApiError(409, "The folder isn't empty. Add ?recursive=1 to delete it and everything in it.")
        delete_nodes(db, g.uid, kids + [node])
        db.commit()
    return jsonify(deleted="/".join(parts), items_removed=len(kids))


@app.route("/api/move", methods=["POST"])
@api_auth()
def api_move():
    body = json_body()
    src_parts = split_path(str(body.get("from", "")))
    dst_parts = split_path(str(body.get("to", "")))
    overwrite = bool(body.get("overwrite", False))
    if not src_parts or not dst_parts:
        raise ApiError(400, "Both 'from' and 'to' paths are required.")
    db = get_db()
    with write_lock():
        src = resolve(db, g.uid, src_parts)
        if src is None:
            raise ApiError(404, "Nothing exists at the 'from' path.")
        if src_parts == dst_parts:
            return jsonify(node_json(src, "/".join(dst_parts)))
        if src["is_folder"] and dst_parts[:len(src_parts)] == src_parts:
            raise ApiError(400, "A folder can't be moved into itself.")
        dst_parent = resolve(db, g.uid, dst_parts[:-1])
        if dst_parent is not None and not dst_parent["is_folder"]:
            raise ApiError(409, "A file exists where a folder is needed.")
        parent_id = dst_parent["id"] if dst_parent is not None else ensure_folders(db, g.uid, dst_parts[:-1])
        clash = find_child(db, g.uid, parent_id, dst_parts[-1])
        if clash is not None:
            if overwrite and not clash["is_folder"] and not src["is_folder"]:
                delete_nodes(db, g.uid, [clash])
            else:
                raise ApiError(409, "Something with that name already exists at the destination.")
        db.execute("UPDATE nodes SET parent_id=?, name=?, updated_at=? WHERE id=?",
                   (parent_id, dst_parts[-1], now(), src["id"]))
        db.commit()
        node = db.execute("SELECT * FROM nodes WHERE id=?", (src["id"],)).fetchone()
    return jsonify(node_json(node, "/".join(dst_parts)))


# ---------------------------------------------------------------- spreadsheets (.csv / .xlsx as JSON)
BOM = b"\xef\xbb\xbf"
INVALID_SHEET_CHARS = re.compile(r"[\[\]:*?/\\]")


def ext_of(name):
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def json_cell(v):
    if v is None or isinstance(v, (str, bool, int)):
        return v
    if isinstance(v, float):
        return v if math.isfinite(v) else str(v)
    if isinstance(v, (datetime, date, dtime)):
        return v.isoformat()
    if isinstance(v, timedelta):
        return v.total_seconds()
    return str(v)


def trim_rows(rows):
    while rows and all(c is None or c == "" for c in rows[-1]):
        rows.pop()
    return rows


def read_csv_rows(path):
    raw = open(path, "rb").read()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("cp1252", errors="replace")
    return [row for row in csv.reader(io.StringIO(text, newline=""))]


def read_xlsx_sheets(path):
    from openpyxl import load_workbook
    try:
        with open(path, "rb") as fh:
            wb = load_workbook(fh)
    except Exception:
        raise ApiError(409, "This file isn't a valid .xlsx workbook.")
    sheets = []
    for ws in wb.worksheets:
        rows = [[json_cell(v) for v in r] for r in ws.iter_rows(values_only=True)]
        sheets.append({"name": ws.title, "rows": trim_rows(rows)})
    return sheets


def sheet_node_or_error(parts, must_exist=True):
    if not parts:
        raise ApiError(400, "A file path is required.")
    if ext_of(parts[-1]) not in ("csv", "xlsx"):
        raise ApiError(400, "The spreadsheet API works with .csv and .xlsx files.")
    node = resolve(get_db(), g.uid, parts)
    if node is None and must_exist:
        raise ApiError(404, "File not found.")
    if node is not None and node["is_folder"]:
        raise ApiError(400, "That path is a folder.")
    return node


@app.route("/api/sheet/<path:p>", methods=["GET"])
@api_auth()
def sheet_read(p):
    parts = split_path(p)
    node = sheet_node_or_error(parts)
    if node["size"] > MAX_SHEET_FILE_BYTES:
        raise ApiError(413, "This file is too large for the spreadsheet API. Download it instead.")
    path = os.path.join(user_dir(g.uid), node["stored_name"])
    kind = ext_of(parts[-1])
    if kind == "csv":
        sheets = [{"name": "Sheet1", "rows": read_csv_rows(path)}]
    else:
        sheets = read_xlsx_sheets(path)
    cells = sum(len(r) for s in sheets for r in s["rows"])
    if cells > MAX_SHEET_CELLS:
        raise ApiError(413, "This spreadsheet is too large for the JSON API. Download it instead.")
    resp = jsonify(path="/".join(parts), type=kind, version=node["version"], sheets=sheets)
    return etag_headers(resp, node["version"])


def parse_sheet_payload(body, kind):
    if "sheets" not in body and "rows" in body:
        body = {"sheets": [{"name": "Sheet1", "rows": body["rows"]}]}
    sheets = body.get("sheets")
    if not isinstance(sheets, list) or not sheets:
        raise ApiError(400, 'Send {"sheets": [{"name": "Sheet1", "rows": [[...], ...]}]} or {"rows": [[...]]}.')
    if kind == "csv" and len(sheets) != 1:
        raise ApiError(400, "A .csv file has exactly one sheet.")
    if len(sheets) > 100:
        raise ApiError(400, "At most 100 sheets per workbook.")
    seen, total, out = set(), 0, []
    for sh in sheets:
        if not isinstance(sh, dict) or not isinstance(sh.get("rows"), list):
            raise ApiError(400, "Each sheet needs a 'name' and a 'rows' list.")
        name = str(sh.get("name", "Sheet1")).strip()
        if kind == "xlsx":
            if not name or len(name) > 31 or INVALID_SHEET_CHARS.search(name) or name[0] == "'" or name[-1] == "'":
                raise ApiError(400, f"Invalid sheet name '{name}'. Use 1-31 characters, none of []:*?/\\")
            if name.lower() in seen:
                raise ApiError(400, f"Duplicate sheet name '{name}'.")
            seen.add(name.lower())
        rows = []
        for r in sh["rows"]:
            if not isinstance(r, list):
                raise ApiError(400, "Each row must be a list of cell values.")
            for v in r:
                if not (v is None or isinstance(v, (str, int, float, bool))):
                    raise ApiError(400, "Cell values must be text, numbers, true/false or null.")
                if isinstance(v, float) and not math.isfinite(v):
                    raise ApiError(400, "NaN and Infinity are not allowed as cell values.")
            total += len(r)
            rows.append(r)
        if total > MAX_SHEET_CELLS:
            raise ApiError(413, "Too many cells in one request.")
        out.append({"name": name, "rows": rows})
    return out


def same_value(old, new):
    if old is None and new is None:
        return True
    if isinstance(old, (datetime, date, dtime)):
        return isinstance(new, str) and new == old.isoformat()
    if isinstance(old, bool) or isinstance(new, bool):
        return old is new
    if isinstance(old, (int, float)) and isinstance(new, (int, float)):
        return old == new
    return old == new


def build_xlsx(tmp, existing_path, sheets):
    """Write cell values into the existing workbook (keeping formatting where cells are unchanged)."""
    from openpyxl import Workbook, load_workbook
    if existing_path:
        try:
            with open(existing_path, "rb") as fh:
                wb = load_workbook(fh)
        except Exception:
            raise ApiError(409, "The existing file isn't a valid .xlsx workbook. Replace it with a raw upload first.")
    else:
        wb = Workbook()
        wb.remove(wb.active)
    by_title = {ws.title.lower(): ws for ws in wb.worksheets}
    ordered = []
    for sh in sheets:
        ws = by_title.get(sh["name"].lower()) or wb.create_sheet(sh["name"])
        rows = sh["rows"]
        for ri, row in enumerate(rows, start=1):
            for ci, val in enumerate(row, start=1):
                cell = ws._cells.get((ri, ci))
                if cell is None:
                    if val is not None:
                        ws.cell(ri, ci).value = val
                elif not same_value(cell.value, val):
                    cell.value = val
        nrows = len(rows)
        ncols = max((len(r) for r in rows), default=0)
        if ws.max_row > nrows:
            ws.delete_rows(nrows + 1, ws.max_row - nrows)
        if ws.max_column > ncols:
            ws.delete_cols(ncols + 1, ws.max_column - ncols)
        ordered.append(ws)
    for ws in list(wb.worksheets):
        if ws not in ordered:
            wb.remove(ws)
    wb._sheets = ordered
    wb.active = 0
    with open(tmp, "wb") as out:
        wb.save(out)


def build_csv(tmp, existing_path, rows):
    bom = True
    if existing_path:
        with open(existing_path, "rb") as fh:
            bom = fh.read(3) == BOM
    with open(tmp, "w", newline="", encoding="utf-8-sig" if bom else "utf-8") as fh:
        w = csv.writer(fh)
        for r in rows:
            w.writerow(["" if v is None else ("TRUE" if v is True else "FALSE" if v is False else v) for v in r])


@app.route("/api/sheet/<path:p>", methods=["PUT"])
@api_auth()
def sheet_write(p):
    parts = split_path(p)
    kind = ext_of(parts[-1]) if parts else ""
    sheet_node_or_error(parts, must_exist=False)
    sheets = parse_sheet_payload(json_body(), kind)
    tmp = os.path.join(user_dir(g.uid), "tmp-" + uuid.uuid4().hex)
    db = get_db()
    try:
        with write_lock():
            existing = resolve(db, g.uid, parts)
            check_preconditions(existing)
            existing_path = (os.path.join(user_dir(g.uid), existing["stored_name"])
                             if existing is not None else None)
            if kind == "csv":
                build_csv(tmp, existing_path, sheets[0]["rows"])
            else:
                build_xlsx(tmp, existing_path, sheets)
            row, created = commit_file(db, g.uid, parts, tmp, "replace")
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    return write_response(row, parts, created)


# ---------------------------------------------------------------- web app (static files)
def web_missing():
    return jsonify(
        error="Web app files not found.",
        fix="Put index.html, app.css and app.js either in a folder named 'web' next to app.py, "
            "or in the same folder as app.py.",
        looked_in=[os.path.join(BASE_DIR, "web"), BASE_DIR]), 404


@app.route("/")
def index():
    if not os.path.exists(os.path.join(WEB_DIR, "index.html")):
        return web_missing()
    return send_from_directory(WEB_DIR, "index.html")


@app.route("/assets/<path:filename>")
def assets(filename):
    if filename not in WEB_FILES:
        return jsonify(error="Not found."), 404
    if not os.path.exists(os.path.join(WEB_DIR, filename)):
        return web_missing()
    return send_from_directory(WEB_DIR, filename)


@app.route("/dashboard/")
def old_dashboard():
    return redirect("/")


@app.after_request
def secure_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers["Referrer-Policy"] = "no-referrer"
    path = request.path
    if path.startswith("/api/") or path.startswith("/auth/"):
        resp.headers["Cache-Control"] = "no-store"
    else:
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Cache-Control"] = "no-cache"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
            "img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
    return resp


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    print(f"\nFile Vault running at http://{host}:{port}")
    print(f"  Data folder:   {DATA_DIR}")
    print(f"  Registration:  {'open' if ALLOW_REGISTRATION else 'closed'}")
    if SMTP_HOST:
        print(f"  Email:         sending through {SMTP_HOST}")
        if not PUBLIC_URL:
            print("  WARNING: set PUBLIC_URL (for example https://vault.example.com) so verification "
                  "links use your real address.")
    else:
        print("  Email:         SMTP not configured. Verification links are printed in this console.")
    if not os.path.exists(os.path.join(WEB_DIR, "index.html")):
        print("  WARNING: web app files missing. Put index.html, app.css, app.js in a 'web' folder "
              f"next to app.py, or in {BASE_DIR}")
    print()
    app.run(host=host, port=port)
