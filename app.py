import os
import sqlite3
import time
import uuid
from datetime import datetime, timedelta
from urllib.parse import urlparse

import boto3
from botocore.exceptions import ClientError
from flask import (
    Flask,
    Response,
    jsonify,
    redirect,
    render_template_string,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or os.urandom(32).hex()
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
USE_POSTGRES = DATABASE_URL.startswith(("postgres://", "postgresql://"))
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql://" + DATABASE_URL[len("postgres://") :]

SQLITE_PATH = "/tmp/hackpal_prod_final.db"

TIGRIS_ENDPOINT_URL = (
    os.environ.get("TIGRIS_ENDPOINT_URL") or "https://fly.storage.tigris.dev"
).strip()
TIGRIS_ACCESS_KEY_ID = (os.environ.get("TIGRIS_ACCESS_KEY_ID") or "").strip()
TIGRIS_SECRET_ACCESS_KEY = (os.environ.get("TIGRIS_SECRET_ACCESS_KEY") or "").strip()
TIGRIS_BUCKET_NAME = (os.environ.get("TIGRIS_BUCKET_NAME") or "").strip()
TIGRIS_REGION = (os.environ.get("TIGRIS_REGION") or "auto").strip()

RETENTION_DAYS = max(1, int(os.environ.get("RETENTION_DAYS") or "7"))
CLEANUP_INTERVAL_SEC = 6 * 3600
_last_cleanup_ts = 0.0

LOGO_ICON_URL = (
    "https://hacktube-v1.t3.tigrisfiles.io/icon.png"
    "?X-Amz-Algorithm=AWS4-HMAC-SHA256"
    "&X-Amz-Credential=tid_byXpgUyiaQPNO_otpVGnwCaRiDBGSbGXiuBmEsmjGMqCOMoCEQ%2F20261212%2Fauto%2Fs3%2Faws4_request"
    "&X-Amz-Date=20261212T202209Z"
    "&X-Amz-Expires=7776000"
    "&X-Amz-SignedHeaders=host"
    "&X-Amz-Signature=e8e749a804cceb403d832aa1716a228517da9f55d2dbae2b02a37c0fc4878f4d"
)


def tigris_enabled() -> bool:
    return bool(
        TIGRIS_ENDPOINT_URL
        and TIGRIS_ACCESS_KEY_ID
        and TIGRIS_SECRET_ACCESS_KEY
        and TIGRIS_BUCKET_NAME
    )


def get_tigris_client():
    return boto3.client(
        "s3",
        endpoint_url=TIGRIS_ENDPOINT_URL,
        aws_access_key_id=TIGRIS_ACCESS_KEY_ID,
        aws_secret_access_key=TIGRIS_SECRET_ACCESS_KEY,
        region_name=TIGRIS_REGION,
    )


def upload_to_tigris(
    file_bytes: bytes, original_name: str, content_type: str, folder: str = "uploads"
) -> str:
    safe_name = secure_filename(original_name or "file") or "file"
    key = f"{folder}/{uuid.uuid4().hex}_{safe_name}"
    if tigris_enabled():
        s3 = get_tigris_client()
        s3.put_object(
            Bucket=TIGRIS_BUCKET_NAME,
            Key=key,
            Body=file_bytes,
            ContentType=content_type or "application/octet-stream",
        )
    else:
        local_dir = os.path.join("/tmp/tigris_store", folder)
        os.makedirs(local_dir, exist_ok=True)
        with open(os.path.join("/tmp/tigris_store", key), "wb") as fh:
            fh.write(file_bytes)
    return key


def fetch_from_tigris(key: str):
    if not key or ".." in key:
        return None
    if tigris_enabled():
        try:
            s3 = get_tigris_client()
            obj = s3.get_object(Bucket=TIGRIS_BUCKET_NAME, Key=key)
            data = obj["Body"].read()
            ctype = obj.get("ContentType") or "application/octet-stream"
            return data, ctype
        except ClientError as exc:
            app.logger.warning("Tigris fetch error: %s", exc)
            return None
    local_path = os.path.join("/tmp/tigris_store", key)
    if os.path.isfile(local_path):
        with open(local_path, "rb") as fh:
            return fh.read(), "application/octet-stream"
    return None


def delete_from_tigris(key: str):
    if not key or ".." in key:
        return
    if tigris_enabled():
        try:
            s3 = get_tigris_client()
            s3.delete_object(Bucket=TIGRIS_BUCKET_NAME, Key=key)
        except Exception:
            pass
    else:
        local_path = os.path.join("/tmp/tigris_store", key)
        if os.path.isfile(local_path):
            try:
                os.remove(local_path)
            except Exception:
                pass


class DBWrapper:
    def __init__(self, conn, is_pg: bool):
        self.conn = conn
        self.is_pg = is_pg

    def _adapt(self, sql: str) -> str:
        return sql.replace("?", "%s") if self.is_pg else sql

    def execute(self, sql: str, params=()):
        cur = self.conn.cursor()
        cur.execute(self._adapt(sql), params)
        return cur

    def commit(self):
        self.conn.commit()

    def close(self):
        self.conn.close()


def get_db() -> DBWrapper:
    if USE_POSTGRES:
        import psycopg2
        from psycopg2.extras import RealDictCursor

        parsed = urlparse(DATABASE_URL)
        conn = psycopg2.connect(
            dbname=parsed.path.lstrip("/"),
            user=parsed.username,
            password=parsed.password,
            host=parsed.hostname,
            port=parsed.port or 5432,
            sslmode="require",
            cursor_factory=RealDictCursor,
        )
        return DBWrapper(conn, True)

    conn = sqlite3.connect(SQLITE_PATH)
    conn.row_factory = sqlite3.Row
    return DBWrapper(conn, False)


def init_db():
    db = get_db()
    try:
        if USE_POSTGRES:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id SERIAL PRIMARY KEY,
                    full_name TEXT NOT NULL,
                    username TEXT UNIQUE NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    avatar_key TEXT NOT NULL DEFAULT '',
                    is_admin INTEGER NOT NULL DEFAULT 0,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS user_settings (
                    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                    appear_offline INTEGER NOT NULL DEFAULT 0,
                    delivery_mode TEXT NOT NULL DEFAULT 'direct',
                    theme TEXT NOT NULL DEFAULT 'dark',
                    lang TEXT NOT NULL DEFAULT 'ar',
                    font_scale REAL NOT NULL DEFAULT 1.0
                )
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS messages (
                    id SERIAL PRIMARY KEY,
                    sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    recipient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    body TEXT NOT NULL DEFAULT '',
                    media_kind TEXT NOT NULL DEFAULT 'text',
                    media_key TEXT NOT NULL DEFAULT '',
                    media_name TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'delivered',
                    hidden_for_sender INTEGER NOT NULL DEFAULT 0,
                    hidden_for_recipient INTEGER NOT NULL DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
        else:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    full_name TEXT NOT NULL,
                    username TEXT UNIQUE NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    avatar_key TEXT NOT NULL DEFAULT '',
                    is_admin INTEGER NOT NULL DEFAULT 0,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS user_settings (
                    user_id INTEGER PRIMARY KEY,
                    appear_offline INTEGER NOT NULL DEFAULT 0,
                    delivery_mode TEXT NOT NULL DEFAULT 'direct',
                    theme TEXT NOT NULL DEFAULT 'dark',
                    lang TEXT NOT NULL DEFAULT 'ar',
                    font_scale REAL NOT NULL DEFAULT 1.0
                )
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sender_id INTEGER NOT NULL,
                    recipient_id INTEGER NOT NULL,
                    body TEXT NOT NULL DEFAULT '',
                    media_kind TEXT NOT NULL DEFAULT 'text',
                    media_key TEXT NOT NULL DEFAULT '',
                    media_name TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'delivered',
                    hidden_for_sender INTEGER NOT NULL DEFAULT 0,
                    hidden_for_recipient INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
        db.commit()

        admin_email = (os.environ.get("ADMIN_EMAIL") or "admin@hackpal.local").strip().lower()
        admin_user = (os.environ.get("ADMIN_USERNAME") or "admin").strip().lower()
        admin_pass = os.environ.get("ADMIN_PASSWORD") or "ChangeMe@2026!"

        row = db.execute(
            "SELECT id FROM users WHERE LOWER(username) = ? OR LOWER(email) = ?",
            (admin_user, admin_email),
        ).fetchone()
        if not row:
            db.execute(
                """
                INSERT INTO users (full_name, username, email, password_hash, is_admin, is_active)
                VALUES (?, ?, ?, ?, 1, 1)
                """,
                ("System Admin", admin_user, admin_email, generate_password_hash(admin_pass)),
            )
            db.commit()
            created = db.execute(
                "SELECT id FROM users WHERE LOWER(username) = ?", (admin_user,)
            ).fetchone()
            if created:
                db.execute("INSERT INTO user_settings (user_id) VALUES (?)", (created["id"],))
                db.commit()
    finally:
        db.close()


def run_retention_cleanup_if_due():
    global _last_cleanup_ts
    now_ts = time.time()
    if now_ts - _last_cleanup_ts < CLEANUP_INTERVAL_SEC:
        return
    _last_cleanup_ts = now_ts
    cutoff = datetime.utcnow() - timedelta(days=RETENTION_DAYS)
    db = get_db()
    try:
        if USE_POSTGRES:
            old_rows = db.execute(
                "SELECT id, media_key FROM messages WHERE created_at < ?",
                (cutoff,),
            ).fetchall()
        else:
            old_rows = db.execute(
                "SELECT id, media_key FROM messages WHERE datetime(created_at) < datetime(?)",
                (cutoff.strftime("%Y-%m-%d %H:%M:%S"),),
            ).fetchall()
        for r in old_rows:
            if r["media_key"]:
                delete_from_tigris(r["media_key"])
            db.execute("DELETE FROM messages WHERE id = ?", (r["id"],))
        db.commit()
    except Exception as exc:
        app.logger.warning("Retention cleanup failed: %s", exc)
    finally:
        db.close()


try:
    init_db()
except Exception as exc:
    app.logger.error("DB init error: %s", exc)


def current_user():
    run_retention_cleanup_if_due()
    uid = session.get("user_id")
    if not uid:
        return None
    db = get_db()
    try:
        user = db.execute(
            "SELECT id, full_name, username, email, avatar_key, is_admin, is_active FROM users WHERE id = ?",
            (uid,),
        ).fetchone()
        if not user or not user["is_active"]:
            return None
        return dict(user)
    finally:
        db.close()


def get_user_settings(user_id: int) -> dict:
    db = get_db()
    try:
        row = db.execute(
            "SELECT appear_offline, delivery_mode, theme, lang, font_scale FROM user_settings WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        if not row:
            db.execute("INSERT INTO user_settings (user_id) VALUES (?)", (user_id,))
            db.commit()
            return {
                "appear_offline": 0,
                "delivery_mode": "direct",
                "theme": "dark",
                "lang": "ar",
                "font_scale": 1.0,
            }
        return dict(row)
    finally:
        db.close()

HTML_TEMPLATE = r"""
<!DOCTYPE html>
<html lang="ar" dir="rtl" data-theme="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>HackPal</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Cinzel+Decorative:wght@700;900&family=Cairo:wght@400;600;700;800&display=swap" rel="stylesheet">
  <style>
    :root {
      --font-scale: 1;
      --bg: #050a14;
      --surface: rgba(10, 22, 40, 0.58);
      --surface-2: rgba(14, 32, 56, 0.5);
      --glass: rgba(16, 38, 66, 0.44);
      --glass-hover: rgba(20, 184, 166, 0.16);
      --glass-border: rgba(56, 189, 248, 0.26);
      --emerald-glow: rgba(16, 185, 129, 0.24);
      --sapphire-glow: rgba(56, 189, 248, 0.28);
      --text: #f1f5f9;
      --muted: #94a3b8;
      --border: rgba(45, 212, 191, 0.18);
      --accent: #38bdf8;
      --accent-2: #10b981;
      --accent-soft: rgba(56, 189, 248, 0.18);
      --danger: #ef4444;
      --online: #22c55e;
      --shadow-card: 0 12px 32px -6px rgba(2, 12, 27, 0.72), 0 0 18px rgba(56, 189, 248, 0.12), inset 0 1px 0 rgba(255, 255, 255, 0.08);
      --shadow-soft: 0 6px 20px -4px rgba(2, 12, 27, 0.55), 0 0 12px rgba(16, 185, 129, 0.1);
      --shadow-hover: 0 14px 36px -6px rgba(14, 165, 233, 0.28), 0 0 22px rgba(16, 185, 129, 0.22), inset 0 1px 0 rgba(255, 255, 255, 0.16);
    }

    [data-theme="light"] {
      --bg: #e7f4fa;
      --surface: rgba(255, 255, 255, 0.65);
      --surface-2: rgba(240, 251, 255, 0.58);
      --glass: rgba(255, 255, 255, 0.56);
      --glass-hover: rgba(13, 148, 136, 0.14);
      --glass-border: rgba(14, 165, 233, 0.28);
      --emerald-glow: rgba(16, 185, 129, 0.2);
      --sapphire-glow: rgba(2, 132, 199, 0.22);
      --text: #0f172a;
      --muted: #334155;
      --border: rgba(14, 165, 233, 0.22);
      --accent: #0284c7;
      --accent-2: #0d9488;
      --accent-soft: rgba(2, 132, 199, 0.14);
      --danger: #dc2626;
      --online: #16a34a;
      --shadow-card: 0 10px 28px -6px rgba(2, 132, 199, 0.16), 0 0 16px rgba(13, 148, 136, 0.12), inset 0 1px 0 rgba(255, 255, 255, 0.75);
      --shadow-soft: 0 4px 16px -3px rgba(2, 132, 199, 0.14), 0 0 10px rgba(16, 185, 129, 0.1);
      --shadow-hover: 0 14px 32px -6px rgba(2, 132, 199, 0.26), 0 0 20px rgba(13, 148, 136, 0.2), inset 0 1px 0 rgba(255, 255, 255, 0.9);
    }

    * { box-sizing: border-box; margin: 0; padding: 0; }

    body {
      font-family: 'Cairo', sans-serif;
      background:
        radial-gradient(circle at 14% 12%, rgba(56, 189, 248, 0.17), transparent 44%),
        radial-gradient(circle at 86% 18%, rgba(16, 185, 129, 0.15), transparent 42%),
        radial-gradient(circle at 50% 88%, rgba(14, 165, 233, 0.12), transparent 50%),
        var(--bg);
      color: var(--text);
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      font-size: calc(clamp(14px, 0.9vw + 8px, 17px) * var(--font-scale));
      transition: background 0.25s ease, color 0.22s ease;
    }

    img {
      -webkit-user-select: none;
      user-select: none;
      -webkit-user-drag: none;
      -webkit-touch-callout: none;
    }

    body:not(.logged-in) .auth-chrome { display: none !important; }
    body:not(.logged-in) .when-logged-in { display: none !important; }
    body.logged-in .when-logged-out { display: none !important; }
    body:not(.is-admin) .when-admin { display: none !important; }

    .tip-bubble {
      position: fixed;
      top: 0;
      left: 0;
      padding: 4px 10px;
      border-radius: 8px;
      background: var(--surface);
      backdrop-filter: blur(14px);
      color: var(--text);
      border: 1px solid var(--accent);
      box-shadow: var(--shadow-hover);
      font-size: 0.76em;
      font-weight: 700;
      z-index: 220;
      pointer-events: none;
      opacity: 0;
      transition: opacity 0.14s ease;
      white-space: nowrap;
    }
    .tip-bubble.show { opacity: 1; }

    header.topbar {
      position: sticky;
      top: 0;
      z-index: 60;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 8px 18px;
      background: var(--surface);
      backdrop-filter: blur(16px);
      border-bottom: 1px solid var(--border);
      box-shadow: var(--shadow-soft);
    }

    .brand-logo {
      display: inline-flex;
      align-items: center;
      gap: 9px;
      text-decoration: none;
      padding: 3px 9px 3px 4px;
      border-radius: 12px;
      background: rgba(11, 24, 54, 0.84);
      border: 1px solid rgba(56, 189, 248, 0.38);
      box-shadow: 0 4px 16px rgba(2, 6, 23, 0.45), 0 0 12px rgba(56, 189, 248, 0.16);
      transition: all 0.2s ease;
      cursor: pointer;
    }
    .brand-logo:hover {
      background: rgba(16, 36, 78, 0.95);
      border-color: var(--accent);
      box-shadow: var(--shadow-hover);
    }

    .brand-badge {
      width: 30px;
      height: 30px;
      border-radius: 9px;
      background: linear-gradient(135deg, #09152e, #122854);
      border: 1px solid rgba(56, 189, 248, 0.52);
      display: grid;
      place-items: center;
      overflow: hidden;
    }
    .brand-badge img { width: 100%; height: 100%; object-fit: cover; display: block; }
    .brand-name { font-family: 'Cinzel Decorative', serif; font-weight: 900; font-size: 1.08em; letter-spacing: 0.05em; color: #f8fafc; }

    .top-search-form {
      flex: 1 1 230px;
      max-width: 420px;
      display: flex;
      align-items: center;
      gap: 6px;
      background: var(--glass);
      border: 1px solid var(--glass-border);
      border-radius: 11px;
      padding: 3px 8px;
      box-shadow: var(--shadow-soft);
    }
    .top-search-form:hover, .top-search-form:focus-within { border-color: var(--accent); box-shadow: var(--shadow-hover); }
    .top-search-form input {
      flex: 1;
      min-width: 0;
      border: none;
      background: transparent;
      color: var(--text);
      font-family: inherit;
      font-size: 0.85em;
      padding: 4px;
      outline: none;
    }
    .search-submit-btn {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      border: 1px solid rgba(56, 189, 248, 0.35);
      background: linear-gradient(135deg, rgba(56, 189, 248, 0.22), rgba(16, 185, 129, 0.18));
      color: var(--text);
      border-radius: 8px;
      padding: 4px 10px;
      font-family: inherit;
      font-size: 0.8em;
      font-weight: 700;
      cursor: pointer;
    }

    .top-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 7px; }

    .mini-btn {
      padding: 6px 10px;
      border-radius: 9px;
      border: 1px solid var(--glass-border);
      background: var(--glass);
      color: var(--text);
      font-family: inherit;
      font-size: 0.8em;
      font-weight: 600;
      cursor: pointer;
      box-shadow: var(--shadow-soft);
    }
    .mini-btn:hover { border-color: var(--accent); color: var(--accent); box-shadow: var(--shadow-hover); }

    .avatar-wrap { position: relative; }

    .avatar-circle {
      width: 36px;
      height: 36px;
      border-radius: 50%;
      border: 2px solid var(--accent);
      background: linear-gradient(135deg, rgba(56, 189, 248, 0.85), rgba(16, 185, 129, 0.85));
      color: #fff;
      font-weight: 800;
      font-size: 0.86em;
      display: grid;
      place-items: center;
      overflow: hidden;
      cursor: pointer;
      flex-shrink: 0;
      box-shadow: 0 0 14px var(--sapphire-glow);
    }
    .avatar-circle img { width: 100%; height: 100%; object-fit: cover; display: none; }
    .avatar-circle.has-photo img { display: block; }
    .avatar-circle.has-photo span { display: none; }

    .avatar-menu {
      display: none;
      position: absolute;
      top: calc(100% + 9px);
      inset-inline-end: 0;
      width: 220px;
      background: var(--surface);
      backdrop-filter: blur(18px);
      border: 1px solid var(--glass-border);
      border-radius: 14px;
      padding: 7px;
      box-shadow: var(--shadow-card);
      z-index: 90;
    }
    .avatar-menu.open { display: flex; flex-direction: column; gap: 3px; }

    .panel-item {
      padding: 7px 11px;
      border-radius: 8px;
      border: none;
      background: transparent;
      color: var(--text);
      font-family: inherit;
      font-size: 0.84em;
      text-align: start;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 8px;
      text-decoration: none;
    }
    .panel-item:hover { background: var(--glass-hover); color: var(--accent); }
    .menu-sep { height: 1px; background: var(--border); margin: 4px 0; }
    .logout-item { color: var(--danger) !important; font-weight: 700; }

    .shell { flex: 1; display: flex; min-height: calc(100vh - 96px); }

    aside.sidebar {
      width: 68px;
      flex-shrink: 0;
      background: var(--surface);
      backdrop-filter: blur(16px);
      border-inline-end: 1px solid var(--border);
      padding: 12px 10px;
      display: flex;
      flex-direction: column;
      gap: 8px;
      transition: width 0.22s ease;
      overflow: hidden;
    }
    aside.sidebar.hover-mode:hover, aside.sidebar.manual-open { width: 245px; }

    .side-box-btn {
      width: 100%;
      height: 42px;
      padding: 0;
      border-radius: 11px;
      border: 1px solid var(--glass-border);
      background: var(--glass);
      color: var(--text);
      font-family: inherit;
      font-size: 0.84em;
      font-weight: 600;
      cursor: pointer;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 10px;
      white-space: nowrap;
    }
    aside.sidebar.hover-mode:hover .side-box-btn, aside.sidebar.manual-open .side-box-btn {
      justify-content: flex-start;
      padding: 0 12px;
    }
    .side-box-btn:hover, .side-box-btn.active {
      border-color: var(--accent);
      background: var(--glass-hover);
      color: var(--accent);
      box-shadow: var(--shadow-hover);
    }
    .side-label { display: none; overflow: hidden; text-overflow: ellipsis; }
    aside.sidebar.hover-mode:hover .side-label, aside.sidebar.manual-open .side-label { display: inline; }

    .sidebar-foot { margin-top: auto; padding-top: 8px; border-top: 1px solid var(--border); font-size: 0.8em; }
    .hover-setting-row { display: none; align-items: center; gap: 7px; color: var(--muted); cursor: pointer; padding: 6px 4px; white-space: nowrap; }
    aside.sidebar.hover-mode:hover .hover-setting-row, aside.sidebar.manual-open .hover-setting-row { display: flex; }

    @media (max-width: 780px) { aside.sidebar { display: none; } }

    main.page-host { flex: 1; max-width: min(1180px, 96vw); width: 100%; margin: 20px auto; padding: 0 14px; }
    .page-view { display: none; }
    .page-view.active { display: block; }
    .centered-auth { max-width: 440px; margin: 18px auto; }

    .card {
      background: var(--surface);
      backdrop-filter: blur(16px);
      border: 1px solid var(--glass-border);
      border-radius: 18px;
      padding: 18px;
      box-shadow: var(--shadow-card);
    }
    .card:hover { border-color: rgba(56, 189, 248, 0.36); box-shadow: var(--shadow-hover); }
    .muted { color: var(--muted); font-size: 0.84em; }
    .handle { direction: ltr; unicode-bidi: isolate; }

    .field { margin-top: 12px; }
    .field label { display: block; font-size: 0.84em; margin-bottom: 5px; color: var(--muted); }
    .input-wrap { position: relative; display: flex; align-items: center; }
    .input-wrap input, .input-wrap select {
      width: 100%;
      padding: 10px 12px;
      border-radius: 11px;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      font-family: inherit;
      font-size: 0.88em;
      outline: none;
    }
    .input-wrap input:focus, .input-wrap select:focus { border-color: var(--accent); box-shadow: 0 0 14px var(--sapphire-glow); }

    .primary-btn {
      margin-top: 14px;
      width: 100%;
      padding: 10px 14px;
      border-radius: 11px;
      border: 1px solid rgba(56, 189, 248, 0.45);
      background: linear-gradient(135deg, rgba(2, 132, 199, 0.9), rgba(13, 148, 136, 0.85));
      color: #fff;
      font-family: inherit;
      font-size: 0.92em;
      font-weight: 700;
      cursor: pointer;
      box-shadow: var(--shadow-soft);
    }
    .primary-btn:hover { box-shadow: var(--shadow-hover); }

    .link-btn {
      background: none;
      border: none;
      color: var(--accent);
      font-family: inherit;
      font-size: inherit;
      font-weight: 700;
      cursor: pointer;
      text-decoration: underline;
      text-underline-offset: 3px;
      display: inline-flex;
      align-items: center;
      gap: 4px;
    }
    .link-btn:hover { color: var(--accent-2); }

    .home-grid {
      display: grid;
      grid-template-columns: 330px 1fr;
      gap: 18px;
      align-items: stretch;
    }
    @media (max-width: 860px) { .home-grid { grid-template-columns: 1fr; } }

    .fixed-frame {
      height: 560px;
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }

    .scroll-box {
      flex: 1;
      overflow-y: auto;
      padding-inline-end: 4px;
      margin-top: 10px;
    }

    .fixed-item {
      height: 70px;
      flex-shrink: 0;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 10px 12px;
      border-radius: 12px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      margin-bottom: 8px;
      cursor: pointer;
      overflow: hidden;
    }
    .fixed-item:hover, .fixed-item.active { border-color: var(--accent); background: var(--glass-hover); }

    .chat-top-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding-bottom: 10px;
      border-bottom: 1px solid var(--border);
    }

    .peer-click {
      display: flex;
      align-items: center;
      gap: 10px;
      cursor: pointer;
    }
    .peer-click:hover strong { color: var(--accent); }

    .peer-subrow {
      display: flex;
      align-items: center;
      gap: 10px;
      margin-top: 2px;
      font-size: 0.8em;
    }

    .online-pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      color: var(--online);
      font-weight: 700;
      text-shadow: 0 0 12px rgba(34, 197, 94, 0.75);
    }
    .online-glow-dot {
      width: 9px;
      height: 9px;
      border-radius: 50%;
      background: var(--online);
      box-shadow: 0 0 8px var(--online), 0 0 18px rgba(34, 197, 94, 0.95);
    }

    .rank-tag {
      padding: 2px 9px;
      border-radius: 999px;
      background: var(--accent-soft);
      border: 1px solid var(--glass-border);
      color: var(--accent);
      font-size: 0.78em;
      font-weight: 700;
    }

    .menu-wrap { position: relative; }
    .dots-btn {
      width: 34px;
      height: 34px;
      border-radius: 9px;
      border: 1px solid var(--glass-border);
      background: var(--glass);
      color: var(--text);
      font-size: 1.05em;
      font-weight: 800;
      cursor: pointer;
      display: grid;
      place-items: center;
    }
    .dots-btn:hover { border-color: var(--accent); box-shadow: var(--shadow-hover); }

    .drop-menu {
      display: none;
      position: absolute;
      top: calc(100% + 6px);
      inset-inline-end: 0;
      min-width: 190px;
      background: var(--surface);
      backdrop-filter: blur(18px);
      border: 1px solid var(--glass-border);
      border-radius: 12px;
      padding: 6px;
      box-shadow: var(--shadow-card);
      z-index: 85;
    }
    .drop-menu.open { display: flex; flex-direction: column; gap: 3px; }

    .msg-row {
      display: flex;
      align-items: flex-start;
      gap: 6px;
      margin-bottom: 10px;
    }
    .msg-row.mine { justify-content: flex-start; }
    .msg-row.theirs { justify-content: flex-end; }

    .msg-bubble {
      max-width: 78%;
      padding: 10px 13px;
      border-radius: 13px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      box-shadow: var(--shadow-soft);
      word-break: break-word;
    }
    .msg-row.mine .msg-bubble {
      background: linear-gradient(135deg, rgba(2, 132, 199, 0.22), rgba(16, 185, 129, 0.16));
      border-color: rgba(56, 189, 248, 0.34);
    }

    .mention-chip {
      color: var(--accent);
      font-weight: 700;
      background: var(--accent-soft);
      padding: 0 5px;
      border-radius: 6px;
    }

    .msg-side-tools {
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 4px;
    }

    .dl-mini-btn {
      width: 28px;
      height: 28px;
      border-radius: 8px;
      border: 1px solid var(--glass-border);
      background: var(--glass);
      color: var(--accent);
      font-size: 0.8em;
      font-weight: 700;
      cursor: pointer;
      display: grid;
      place-items: center;
      text-decoration: none;
    }
    .dl-mini-btn:hover { border-color: var(--accent-2); box-shadow: var(--shadow-hover); }

    .msg-img {
      margin-top: 7px;
      width: 210px;
      height: 150px;
      object-fit: cover;
      border-radius: 10px;
      border: 1px solid var(--glass-border);
      display: block;
      cursor: zoom-in;
    }

    .composer {
      display: flex;
      align-items: center;
      gap: 8px;
      padding-top: 10px;
      border-top: 1px solid var(--border);
      position: relative;
    }

    .plus-rot-btn {
      width: 38px;
      height: 38px;
      border-radius: 11px;
      border: 1px solid var(--glass-border);
      background: var(--glass);
      color: var(--text);
      font-size: 1.25em;
      font-weight: 800;
      cursor: pointer;
      display: grid;
      place-items: center;
      transition: transform 0.24s ease, border-color 0.2s ease;
      flex-shrink: 0;
    }
    .plus-rot-btn.rotated {
      transform: rotate(45deg);
      border-color: var(--accent-2);
      color: var(--accent-2);
    }

    .attach-popup {
      display: none;
      position: absolute;
      bottom: calc(100% + 8px);
      inset-inline-start: 0;
      background: var(--surface);
      backdrop-filter: blur(18px);
      border: 1px solid var(--glass-border);
      border-radius: 12px;
      padding: 6px;
      box-shadow: var(--shadow-card);
      z-index: 90;
    }
    .attach-popup.open { display: flex; flex-direction: column; gap: 3px; min-width: 155px; }

    .composer input[type="text"] {
      flex: 1;
      min-width: 0;
      padding: 9px 12px;
      border-radius: 11px;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      font-family: inherit;
      font-size: 0.88em;
      outline: none;
    }

    .mention-box {
      display: none;
      position: absolute;
      bottom: calc(100% + 8px);
      inset-inline-start: 50px;
      width: 240px;
      background: var(--surface);
      backdrop-filter: blur(18px);
      border: 1px solid var(--accent);
      border-radius: 11px;
      padding: 5px;
      box-shadow: var(--shadow-card);
      z-index: 95;
    }
    .mention-box.open { display: block; }
    .mention-opt {
      padding: 6px 9px;
      border-radius: 8px;
      cursor: pointer;
      font-size: 0.82em;
      display: flex;
      justify-content: space-between;
    }
    .mention-opt:hover { background: var(--glass-hover); }

    .send-btn {
      padding: 9px 15px;
      border-radius: 11px;
      border: 1px solid rgba(56, 189, 248, 0.45);
      background: linear-gradient(135deg, rgba(2, 132, 199, 0.9), rgba(13, 148, 136, 0.85));
      color: #fff;
      font-family: inherit;
      font-size: 0.86em;
      font-weight: 700;
      cursor: pointer;
      flex-shrink: 0;
    }

    .modal-backdrop {
      display: none;
      position: fixed;
      inset: 0;
      background: rgba(2, 6, 23, 0.78);
      backdrop-filter: blur(8px);
      z-index: 150;
      align-items: center;
      justify-content: center;
      padding: 16px;
    }
    .modal-backdrop.open { display: flex; }

    .modal-card {
      max-width: 640px;
      width: 100%;
      max-height: 85vh;
      overflow-y: auto;
      background: var(--surface);
      border: 1px solid var(--glass-border);
      border-radius: 18px;
      padding: 20px;
      box-shadow: var(--shadow-card);
    }

    .toast {
      position: fixed;
      bottom: 16px;
      inset-inline-start: 16px;
      max-width: 340px;
      padding: 10px 14px;
      border-radius: 12px;
      background: var(--surface);
      backdrop-filter: blur(16px);
      border: 1px solid var(--accent);
      box-shadow: var(--shadow-hover);
      font-size: 0.84em;
      display: none;
      z-index: 160;
    }
    .toast.show { display: block; }

    footer {
      border-top: 1px solid var(--border);
      padding: 10px 18px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      font-size: 0.8em;
      color: var(--muted);
      background: var(--surface);
      backdrop-filter: blur(16px);
    }
  </style>
</head>
<body class="{{ 'logged-in' if user else '' }} {{ 'is-admin' if (user and user.is_admin) else '' }}"
      data-authenticated="{{ '1' if user else '0' }}"
      data-is-admin="{{ '1' if (user and user.is_admin) else '0' }}"
      data-initial-page="{{ initial_page }}"
      data-user-id="{{ user.id if user else '' }}"
      data-user-name="{{ user.full_name if user else '' }}"
      data-user-handle="{{ user.username if user else '' }}"
      data-user-avatar="{{ user.avatar_key if user else '' }}"
      data-delivery-mode="{{ settings.delivery_mode if settings else 'direct' }}"
      data-appear-offline="{{ settings.appear_offline if settings else 0 }}"
      data-pref-theme="{{ settings.theme if settings else 'dark' }}"
      data-pref-lang="{{ settings.lang if settings else 'ar' }}"
      data-pref-scale="{{ settings.font_scale if settings else 1.0 }}">

  <div class="tip-bubble" id="tipBubble"></div>

  <header class="topbar">
    <div class="top-left">
      <a class="brand-logo" href="/"
         onmouseenter="showTip(this, t('home_tip'))" onmouseleave="hideTip()"
         onclick="handleLogo(event)">
        <div class="brand-badge">
          <img src="{{ logo_icon_url }}" alt="HackPal"
               onerror="this.style.display='none'; this.nextElementSibling.style.display='inline';" />
          <span style="display:none; font-size:0.78em; font-weight:800; color:#7dd3fc;">HP</span>
        </div>
        <span class="brand-name">HackPal</span>
      </a>
    </div>

    <form class="top-search-form auth-chrome" onsubmit="event.preventDefault(); loadUsersList();">
      <input type="search" id="topSearchInput" data-placeholder-t="search_ph"
             placeholder="بحث بـ username أو ID..." oninput="loadUsersList()" />
      <button type="submit" class="search-submit-btn">
        <span data-t="search_btn">بحث</span>
        <span>🔍</span>
      </button>
    </form>

    <div class="top-actions">
      <button type="button" class="mini-btn" onclick="stepFont(-0.08)">A-</button>
      <button type="button" class="mini-btn" onclick="stepFont(0.08)">A+</button>
      <button type="button" class="mini-btn" id="themeBtn" onclick="toggleTheme()">☀️ نهاري</button>
      <button type="button" class="mini-btn" id="langBtn" onclick="toggleLang()">EN</button>

      <div class="avatar-wrap auth-chrome">
        <div class="avatar-circle" id="topAvatar"
             onmouseenter="showTip(this, t('my_account'))" onmouseleave="hideTip()"
             onclick="toggleAvatarMenu(event)">
          <img id="topAvatarImg" alt="" />
          <span id="topAvatarInit">HP</span>
        </div>
        <div class="avatar-menu" id="avatarMenu">
          <button type="button" class="panel-item" onclick="goPage('profile')" data-t="my_account">حسابي</button>
          <button type="button" class="panel-item" onclick="goPage('settings')" data-t="nav_settings">الإعدادات</button>
          <button type="button" class="panel-item when-admin" onclick="goPage('admin')" data-t="nav_admin">لوحة الأدمن</button>
          <div class="menu-sep"></div>
          <button type="button" class="panel-item logout-item" onclick="logoutUser()" data-t="logout">تسجيل الخروج</button>
        </div>
      </div>
    </div>
  </header>

  <div class="shell">
    <aside class="sidebar hover-mode auth-chrome" id="mainSidebar">
      <button type="button" class="side-box-btn" onclick="toggleSidebarManual(event)"
              onmouseenter="showTip(this, t('toggle_sidebar'))" onmouseleave="hideTip()">
        <span>☰</span>
        <span class="side-label" data-t="toggle_sidebar">فتح / طي القائمة</span>
      </button>
      <button type="button" class="side-box-btn" data-page="home" onclick="goPage('home')"
              onmouseenter="showTip(this, t('nav_home'))" onmouseleave="hideTip()">
        <span>💬</span>
        <span class="side-label" data-t="nav_home">الرئيسية والشات</span>
      </button>
      <button type="button" class="side-box-btn" data-page="profile" onclick="goPage('profile')"
              onmouseenter="showTip(this, t('my_account'))" onmouseleave="hideTip()">
        <span>👤</span>
        <span class="side-label" data-t="my_account">حسابي</span>
      </button>
      <button type="button" class="side-box-btn" data-page="settings" onclick="goPage('settings')"
              onmouseenter="showTip(this, t('nav_settings'))" onmouseleave="hideTip()">
        <span>⚙️</span>
        <span class="side-label" data-t="nav_settings">الإعدادات</span>
      </button>
      <button type="button" class="side-box-btn when-admin" data-page="admin" onclick="goPage('admin')"
              onmouseenter="showTip(this, t('nav_admin'))" onmouseleave="hideTip()">
        <span>🛡️</span>
        <span class="side-label" data-t="nav_admin">لوحة الأدمن</span>
      </button>
      <div class="sidebar-foot">
        <label class="hover-setting-row">
          <input type="checkbox" id="hoverCheck" checked onchange="toggleHoverSidebar(this.checked)" />
          <span data-t="expand_hover">التوسع عند التمرير</span>
        </label>
      </div>
    </aside>

    <main class="page-host">
      <section class="page-view when-logged-out" id="page-login">
        <div class="centered-auth">
          <div class="card">
            <h2 data-t="login_title">تسجيل الدخول</h2>
            <p class="muted" data-t="login_sub">سجّل دخولك للوصول إلى المنصة</p>
            <form onsubmit="submitLogin(event)">
              <div class="field">
                <label data-t="id_email_user">البريد الإلكتروني أو اسم المستخدم</label>
                <div class="input-wrap"><input type="text" id="loginId" required /></div>
              </div>
              <div class="field">
                <label data-t="password">كلمة المرور</label>
                <div class="input-wrap"><input type="password" id="loginPass" required /></div>
              </div>
              <button type="submit" class="primary-btn" data-t="sign_in">دخول</button>
            </form>
            <div style="text-align:center; margin-top:16px;">
              <button type="button" class="link-btn" onclick="goPage('signup')" data-t="no_acc_link">ألا تملك حسابًا؟ أنشئ حسابًا الآن</button>
            </div>
          </div>
        </div>
      </section>

      <section class="page-view when-logged-out" id="page-signup">
        <div class="centered-auth">
          <div class="card">
            <h2 data-t="signup_title">إنشاء حساب جديد</h2>
            <form onsubmit="submitSignup(event)">
              <div class="field">
                <label data-t="full_name">الاسم الكامل</label>
                <div class="input-wrap"><input type="text" id="regName" required /></div>
              </div>
              <div class="field">
                <label data-t="username">اسم المستخدم</label>
                <div class="input-wrap"><input type="text" id="regUser" required /></div>
              </div>
              <div class="field">
                <label data-t="email">البريد الإلكتروني</label>
                <div class="input-wrap"><input type="email" id="regEmail" required /></div>
              </div>
              <div class="field">
                <label data-t="password">كلمة المرور</label>
                <div class="input-wrap"><input type="password" id="regPass" minlength="8" required /></div>
              </div>
              <div class="field">
                <label data-t="confirm_pass">تأكيد كلمة المرور</label>
                <div class="input-wrap"><input type="password" id="regPass2" minlength="8" required /></div>
              </div>
              <div class="field">
                <label style="display:flex; align-items:center; gap:7px; cursor:pointer;" class="muted">
                  <input type="checkbox" id="regAgree" required />
                  <span>
                    <span data-t="agree_prefix">أوافق على</span>
                    <button type="button" class="link-btn" onclick="openLegalModal()" data-t="legal_title">شروط الاستخدام واتفاقية الخصوصية</button>
                  </span>
                </label>
              </div>
              <button type="submit" class="primary-btn" data-t="create_acc">إنشاء الحساب</button>
            </form>
            <div style="text-align:center; margin-top:14px;">
              <button type="button" class="link-btn" onclick="goPage('login')" data-t="have_acc_link">لديك حساب بالفعل؟ تسجيل الدخول</button>
            </div>
          </div>
        </div>
      </section>

      <section class="page-view when-logged-in" id="page-home">
        <div class="home-grid">
          <div class="card fixed-frame">
            <h3 data-t="chats_title">المحادثات والأعضاء</h3>
            <div class="scroll-box" id="usersListBox"></div>
          </div>

          <div class="card fixed-frame">
            <div class="chat-top-bar">
              <div class="peer-click" id="peerHeaderBox" onclick="openPeerProfile()">
                <div class="avatar-circle" id="peerAvatar"><span id="peerAvatarInit">?</span><img id="peerAvatarImg" alt="" /></div>
                <div>
                  <strong id="peerName">—</strong>
                  <div class="peer-subrow">
                    <span class="muted handle" id="peerHandle">@user</span>
                    <span class="online-pill" id="peerOnlinePill"><span class="online-glow-dot"></span><span>Online</span></span>
                  </div>
                </div>
              </div>

              <div style="display:flex; align-items:center; gap:8px;">
                <span class="rank-tag handle" id="peerRankBadge">#1</span>
                <div class="menu-wrap">
                  <button type="button" class="dots-btn" onclick="toggleChatMenu(event)">⋮</button>
                  <div class="drop-menu" id="chatDropMenu">
                    <button type="button" class="panel-item" onclick="openPeerProfile()" data-t="view_profile">عرض البروفايل</button>
                    <button type="button" class="panel-item" onclick="clearCurrentChat(false)" data-t="clear_for_me">مسح المحادثة من عندي</button>
                    <button type="button" class="panel-item logout-item" onclick="clearCurrentChat(true)" data-t="clear_for_all">مسح المحادثة للجميع</button>
                  </div>
                </div>
              </div>
            </div>

            <div class="scroll-box" id="messagesBox"></div>

            <form class="composer" onsubmit="sendChatMessage(event)">
              <button type="button" class="plus-rot-btn" id="plusBtn" onclick="toggleAttachMenu(event)">+</button>
              <div class="attach-popup" id="attachPopup">
                <button type="button" class="panel-item" onclick="pickAttach('image')">🖼️ <span data-t="send_img">إرسال صورة</span></button>
                <button type="button" class="panel-item" onclick="pickAttach('file')">📎 <span data-t="send_file">إرسال ملف</span></button>
                <button type="button" class="panel-item" onclick="pickAttach('video')">🎬 <span data-t="send_video">إرسال فيديو</span></button>
              </div>
              <input type="file" id="attachInput" hidden onchange="handleFileSelected(this)" />

              <div class="mention-box" id="mentionBox"></div>

              <input type="text" id="chatInput" data-placeholder-t="msg_ph"
                     placeholder="اكتب رسالة أو @username..." oninput="handleMentionInput(this.value)" />
              <button type="submit" class="send-btn" data-t="send_btn">إرسال</button>
            </form>
          </div>
        </div>
      </section>

      <section class="page-view when-logged-in" id="page-profile">
        <div class="centered-auth">
          <div class="card" style="text-align:center;">
            <div class="avatar-circle" id="profileAvatar" style="width:74px; height:74px; font-size:1.4em; margin:0 auto 12px;">
              <img id="profileAvatarImg" alt="" />
              <span id="profileAvatarInit">HP</span>
            </div>
            <h2 id="profileTitle">—</h2>
            <p class="muted handle" id="profileSub">@user • #1</p>
            <div class="field" id="ownAvatarUploadRow">
              <label class="mini-btn" style="display:inline-block; cursor:pointer;">
                <span data-t="upload_avatar">تغيير صورة البروفايل (Tigris)</span>
                <input type="file" id="avatarUploadInput" accept="image/*" hidden onchange="uploadAvatar(this)" />
              </label>
            </div>
          </div>
        </div>
      </section>

      <section class="page-view when-logged-in" id="page-settings">
        <div class="card" style="max-width:680px; margin:0 auto;">
          <h2 data-t="nav_settings">الإعدادات</h2>

          <div class="field">
            <h3 data-t="sec_privacy">الخصوصية</h3>
            <label style="display:block; margin-top:8px;" class="muted" data-t="delivery_label">عندما يرسل لك شخص رسالة:</label>
            <div class="input-wrap" style="margin-top:6px;">
              <select id="deliveryModeSelect" onchange="savePrivacySettings()">
                <option value="direct" data-t="mode_direct">تصل مباشرة إلى المحادثة</option>
                <option value="request" data-t="mode_request">يصل طلب مراسلة أولاً</option>
              </select>
            </div>
            <label style="display:flex; align-items:center; gap:7px; margin-top:10px; cursor:pointer;" class="muted">
              <input type="checkbox" id="appearOfflineCheck" onchange="savePrivacySettings()" />
              <span data-t="appear_offline">إخفاء حالة الاتصال (Appear offline)</span>
            </label>
          </div>

          <hr style="border:none; border-top:1px solid var(--border); margin:18px 0;" />

          <form onsubmit="submitPasswordChange(event)">
            <h3 data-t="change_pass_title">تغيير كلمة المرور</h3>
            <div class="field">
              <label data-t="curr_pass">كلمة المرور الحالية</label>
              <div class="input-wrap"><input type="password" id="currPass" required /></div>
            </div>
            <div class="field">
              <label data-t="new_pass">كلمة المرور الجديدة (8 أحرف على الأقل)</label>
              <div class="input-wrap"><input type="password" id="newPass" minlength="8" required /></div>
            </div>
            <div class="field">
              <label data-t="confirm_pass">تأكيد كلمة المرور الجديدة</label>
              <div class="input-wrap"><input type="password" id="newPass2" minlength="8" required /></div>
            </div>
            <button type="submit" class="primary-btn" data-t="save_pass_btn">تحديث كلمة المرور</button>
          </form>
        </div>
      </section>

      <section class="page-view when-logged-in when-admin" id="page-admin">
        <div class="card">
          <h2 data-t="nav_admin">لوحة الأدمن</h2>
          <div id="adminUsersBox" style="margin-top:12px;"></div>
        </div>
      </section>
    </main>
  </div>

  <div class="modal-backdrop" id="imgPreviewModal" onclick="this.classList.remove('open')">
    <div class="modal-card" style="text-align:center;" onclick="event.stopPropagation()">
      <img id="modalPreviewImg" style="max-width:100%; max-height:68vh; border-radius:12px;" alt="" />
      <div style="margin-top:12px;">
        <button type="button" class="mini-btn" onclick="document.getElementById('imgPreviewModal').classList.remove('open')" data-t="close">إغلاق</button>
      </div>
    </div>
  </div>

  <div class="modal-backdrop" id="legalModal" onclick="this.classList.remove('open')">
    <div class="modal-card" onclick="event.stopPropagation()">
      <h2 data-t="legal_title">شروط الاستخدام واتفاقية الخصوصية</h2>
      <p id="legalBodyText" style="margin-top:10px; line-height:1.75;" class="muted"></p>
      <div style="margin-top:14px; text-align:end;">
        <button type="button" class="mini-btn" onclick="document.getElementById('legalModal').classList.remove('open')" data-t="close">إغلاق</button>
      </div>
    </div>
  </div>

  <div class="toast" id="toastBox" onclick="this.classList.remove('show')"></div>

  <footer>
    <span>© 2026 HackPal. All rights reserved.</span>
    <div>
      <button type="button" class="link-btn" onclick="openLegalModal()" data-t="legal_short">الشروط والخصوصية وإخلاء المسؤولية</button>
    </div>
  </footer>

  <script>
    const TXT = {
      ar: {
        home_tip: 'الرئيسية', my_account: 'حسابي', search_ph: 'بحث بـ username أو ID...', search_btn: 'بحث',
        toggle_sidebar: 'فتح / طي القائمة', nav_home: 'الرئيسية والشات', nav_settings: 'الإعدادات',
        nav_admin: 'لوحة الأدمن', expand_hover: 'التوسع عند التمرير', logout: 'تسجيل الخروج',
        login_title: 'تسجيل الدخول', login_sub: 'سجّل دخولك للوصول إلى المنصة',
        id_email_user: 'البريد الإلكتروني أو اسم المستخدم', password: 'كلمة المرور', sign_in: 'دخول',
        no_acc_link: 'ألا تملك حسابًا؟ أنشئ حسابًا الآن',
        signup_title: 'إنشاء حساب جديد', full_name: 'الاسم الكامل', username: 'اسم المستخدم',
        email: 'البريد الإلكتروني', confirm_pass: 'تأكيد كلمة المرور',
        agree_prefix: 'أوافق على', legal_title: 'شروط الاستخدام واتفاقية الخصوصية',
        create_acc: 'إنشاء الحساب', have_acc_link: 'لديك حساب بالفعل؟ تسجيل الدخول',
        chats_title: 'المحادثات والأعضاء', view_profile: 'عرض البروفايل',
        clear_for_me: 'مسح المحادثة من عندي', clear_for_all: 'مسح المحادثة للجميع',
        del_for_me: 'حذف من عندي', del_for_all: 'حذف للجميع',
        send_img: 'إرسال صورة', send_file: 'إرسال ملف', send_video: 'إرسال فيديو',
        msg_ph: 'اكتب رسالة أو @username...', send_btn: 'إرسال',
        upload_avatar: 'تغيير صورة البروفايل (Tigris)',
        sec_privacy: 'الخصوصية', delivery_label: 'عندما يرسل لك شخص رسالة:',
        mode_direct: 'تصل مباشرة إلى المحادثة', mode_request: 'يصل طلب مراسلة أولاً',
        appear_offline: 'إخفاء حالة الاتصال (Appear offline)',
        change_pass_title: 'تغيير كلمة المرور', curr_pass: 'كلمة المرور الحالية',
        new_pass: 'كلمة المرور الجديدة (8 أحرف على الأقل)', save_pass_btn: 'تحديث كلمة المرور',
        close: 'إغلاق', legal_short: 'الشروط والخصوصية وإخلاء المسؤولية',
        saved_ok: 'تم الحفظ.',
        legal_body: 'باستخدامك HackPal فإنك تتحمل وحدك كامل المسؤولية عن كل ما تنشره أو ترسله أو ترفعه أو تفعله عبر المنصة. يبرّئ مالك المنصة ومشغّلها ومطوروها أنفسهم تماماً وإلى أقصى حد من أي مسؤولية مدنية أو جنائية أو قانونية أو تعويضية عن أي محتوى أو سلوك أو مخالفة أو جريمة أو ضرر يرتكبه أي مستخدم. تُدار الملفات والرسائل وفق سياسة الاحتفاظ الدورية وقد تُحذف تلقائياً، ولا تضمن المنصة توفراً مستمراً دون انقطاع.'
      },
      en: {
        home_tip: 'Home', my_account: 'My Account', search_ph: 'Search by username or ID...', search_btn: 'Search',
        toggle_sidebar: 'Toggle Sidebar', nav_home: 'Home & Chat', nav_settings: 'Settings',
        nav_admin: 'Admin Panel', expand_hover: 'Expand on hover', logout: 'Log Out',
        login_title: 'Sign In', login_sub: 'Sign in to access the platform',
        id_email_user: 'Email or Username', password: 'Password', sign_in: 'Sign In',
        no_acc_link: "Don't have an account? Sign up now",
        signup_title: 'Create Account', full_name: 'Full Name', username: 'Username',
        email: 'Email', confirm_pass: 'Confirm Password',
        agree_prefix: 'I agree to', legal_title: 'Terms of Use & Privacy Agreement',
        create_acc: 'Create Account', have_acc_link: 'Already have an account? Sign In',
        chats_title: 'Chats & Members', view_profile: 'View Profile',
        clear_for_me: 'Clear chat for me', clear_for_all: 'Clear chat for everyone',
        del_for_me: 'Delete for me', del_for_all: 'Delete for everyone',
        send_img: 'Send Image', send_file: 'Send File', send_video: 'Send Video',
        msg_ph: 'Write a message or @username...', send_btn: 'Send',
        upload_avatar: 'Update Avatar (Tigris)',
        sec_privacy: 'Privacy', delivery_label: 'When someone messages you:',
        mode_direct: 'Deliver directly to chat', mode_request: 'Require a message request first',
        appear_offline: 'Appear offline',
        change_pass_title: 'Change Password', curr_pass: 'Current Password',
        new_pass: 'New Password (min 8 chars)', save_pass_btn: 'Update Password',
        close: 'Close', legal_short: 'Terms, Privacy & Disclaimer',
        saved_ok: 'Saved.',
        legal_body: 'By using HackPal, you bear sole and full responsibility for everything you post, send, upload, or do on the platform. The platform owner, operator, and developers disclaim all civil, criminal, legal, or compensatory liability to the fullest extent for any user content, conduct, violation, offense, or harm. Messages and media follow periodic retention cleanup and may be deleted automatically, with no guarantee of uninterrupted availability.'
      }
    };

    function escapeHtml(str) {
      return String(str || '').replace(/[&<>"']/g, (ch) => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
      }[ch]));
    }

    function formatBodyWithMentions(text) {
      const escaped = escapeHtml(text);
      return escaped.replace(/(^|\s)@([a-zA-Z0-9_]{1,32})/g, '$1<span class="mention-chip">@$2</span>');
    }

    let lang = 'ar';
    let fontScale = 1;
    let isAuthed = document.body.dataset.authenticated === '1';
    let isAdmin = document.body.dataset.isAdmin === '1';
    let currentUserId = Number(document.body.dataset.userId || 0);
    let usersCache = [];
    let activePeer = null;
    let pendingAttachKind = 'file';
    let tipTimer = null;

    function t(k) { return (TXT[lang] && TXT[lang][k]) || k; }

    function notify(msg) {
      const el = document.getElementById('toastBox');
      el.textContent = msg;
      el.classList.add('show');
    }

    function showTip(el, text) {
      const b = document.getElementById('tipBubble');
      b.textContent = text;
      b.classList.add('show');
      const r = el.getBoundingClientRect();
      b.style.top = '0px'; b.style.left = '0px';
      const br = b.getBoundingClientRect();
      let top = r.bottom + 6;
      if (top + br.height > window.innerHeight - 8) top = Math.max(8, r.top - br.height - 6);
      let left = Math.max(8, Math.min(window.innerWidth - br.width - 8, r.left + (r.width - br.width) / 2));
      b.style.top = Math.round(top) + 'px';
      b.style.left = Math.round(left) + 'px';
      clearTimeout(tipTimer);
      tipTimer = setTimeout(() => b.classList.remove('show'), 1500);
    }
    function hideTip() { document.getElementById('tipBubble').classList.remove('show'); }

    function openLegalModal() {
      document.getElementById('legalBodyText').textContent = t('legal_body');
      document.getElementById('legalModal').classList.add('open');
    }

    async function persistUiPrefs(patch) {
      if (!isAuthed) return;
      try {
        await fetch('/api/account/prefs', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(patch)
        });
      } catch (_) {}
    }

    function applyFontScale(val) {
      fontScale = Math.min(1.25, Math.max(0.85, Number(Number(val).toFixed(2))));
      document.documentElement.style.setProperty('--font-scale', String(fontScale));
      localStorage.setItem('hp_scale', String(fontScale));
    }

    function stepFont(d) {
      applyFontScale(fontScale + d);
      persistUiPrefs({ font_scale: fontScale });
    }

    function applyTheme(next) {
      const mode = next === 'light' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', mode);
      localStorage.setItem('hp_theme', mode);
      document.getElementById('themeBtn').textContent = mode === 'dark' ? '☀️ نهاري' : '🌙 ليلي';
    }

    function toggleTheme() {
      const cur = document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
      const next = cur === 'dark' ? 'light' : 'dark';
      applyTheme(next);
      persistUiPrefs({ theme: next });
    }

    function applyLanguage(nextLang) {
      lang = nextLang === 'en' ? 'en' : 'ar';
      document.documentElement.lang = lang;
      document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';
      localStorage.setItem('hp_lang', lang);
      document.getElementById('langBtn').textContent = lang === 'ar' ? 'EN' : 'AR';
      document.querySelectorAll('[data-t]').forEach(el => { el.textContent = t(el.dataset.t); });
      document.querySelectorAll('[data-placeholder-t]').forEach(el => { el.placeholder = t(el.dataset.placeholderT); });
      if (isAuthed) loadUsersList();
    }

    function toggleLang() {
      const next = lang === 'ar' ? 'en' : 'ar';
      applyLanguage(next);
      persistUiPrefs({ lang: next });
    }

    function initials(name) {
      const p = (name || '').trim().split(/\s+/).filter(Boolean);
      if (p.length >= 2) return (p[0][0] + p[1][0]).toUpperCase();
      return (name || 'HP').slice(0, 2).toUpperCase();
    }

    function setAvatarElement(circleId, imgId, spanId, avatarKey, name) {
      const circle = document.getElementById(circleId);
      const img = document.getElementById(imgId);
      const span = document.getElementById(spanId);
      if (span) span.textContent = initials(name);
      if (avatarKey && img) {
        img.src = '/api/media/' + encodeURIComponent(avatarKey);
        circle.classList.add('has-photo');
      } else if (circle) {
        circle.classList.remove('has-photo');
      }
    }

    function goPage(page) {
      if (!isAuthed && page !== 'login' && page !== 'signup') page = 'login';
      if (page === 'admin' && !isAdmin) page = 'home';

      document.querySelectorAll('.page-view').forEach(v => v.classList.remove('active'));
      const target = document.getElementById('page-' + page);
      if (target) target.classList.add('active');

      document.querySelectorAll('.side-box-btn[data-page]').forEach(b => {
        b.classList.toggle('active', b.dataset.page === page);
      });
      document.getElementById('avatarMenu').classList.remove('open');

      if (isAuthed && page === 'home') loadUsersList();
      if (isAuthed && page === 'profile') renderProfile(null);
      if (isAuthed && page === 'settings') syncSettingsUI();
      if (isAuthed && page === 'admin' && isAdmin) loadAdminUsers();

      if (window.history && window.history.replaceState) {
        window.history.replaceState({}, '', '/' + page);
      }
    }

    function handleLogo(e) {
      e.preventDefault();
      if (!isAuthed) goPage('login');
      else goPage('home');
    }

    function toggleAvatarMenu(e) {
      e.stopPropagation();
      document.getElementById('avatarMenu').classList.toggle('open');
    }
    function toggleChatMenu(e) {
      e.stopPropagation();
      document.getElementById('chatDropMenu').classList.toggle('open');
    }
    function toggleSidebarManual(e) {
      e.stopPropagation();
      const sb = document.getElementById('mainSidebar');
      if (!document.getElementById('hoverCheck').checked) sb.classList.toggle('manual-open');
    }
    function toggleHoverSidebar(on) {
      const sb = document.getElementById('mainSidebar');
      sb.classList.toggle('hover-mode', on);
      if (on) sb.classList.remove('manual-open');
    }

    document.addEventListener('click', (e) => {
      if (!e.target.closest('.avatar-wrap')) document.getElementById('avatarMenu').classList.remove('open');
      if (!e.target.closest('.menu-wrap')) document.getElementById('chatDropMenu').classList.remove('open');
      if (!e.target.closest('.composer')) {
        document.getElementById('attachPopup').classList.remove('open');
        document.getElementById('plusBtn').classList.remove('rotated');
        document.getElementById('mentionBox').classList.remove('open');
      }
    });

    document.addEventListener('contextmenu', (e) => {
      if (e.target && e.target.tagName === 'IMG') e.preventDefault();
    });

    async function submitLogin(e) {
      e.preventDefault();
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          identifier: document.getElementById('loginId').value.trim(),
          password: document.getElementById('loginPass').value
        })
      });
      const data = await res.json();
      if (!res.ok || !data.ok) { notify(data.error || 'Error'); return; }
      window.location.href = '/home';
    }

    async function submitSignup(e) {
      e.preventDefault();
      const res = await fetch('/api/auth/signup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          full_name: document.getElementById('regName').value.trim(),
          username: document.getElementById('regUser').value.trim(),
          email: document.getElementById('regEmail').value.trim(),
          password: document.getElementById('regPass').value,
          confirm_password: document.getElementById('regPass2').value,
          agreed: document.getElementById('regAgree').checked
        })
      });
      const data = await res.json();
      if (!res.ok || !data.ok) { notify(data.error || 'Error'); return; }
      window.location.href = '/home';
    }

    async function logoutUser() {
      await fetch('/api/auth/logout', { method: 'POST' });
      window.location.href = '/login';
    }

    async function loadUsersList() {
      const q = encodeURIComponent((document.getElementById('topSearchInput').value || '').trim());
      const res = await fetch('/api/users?q=' + q);
      if (!res.ok) return;
      const data = await res.json();
      usersCache = data.users || [];
      const box = document.getElementById('usersListBox');
      box.innerHTML = usersCache.map(u => {
        const active = activePeer && activePeer.id === u.id ? 'active' : '';
        const av = u.avatar_key
          ? `<img style="display:block;" src="/api/media/${encodeURIComponent(u.avatar_key)}" alt="" />`
          : `<span>${escapeHtml(initials(u.full_name))}</span>`;
        return `
          <div class="fixed-item ${active}" onclick="selectPeer(${Number(u.id)})">
            <div style="display:flex; align-items:center; gap:9px; min-width:0;">
              <div class="avatar-circle" style="width:34px; height:34px; font-size:0.78em;">${av}</div>
              <div style="min-width:0;">
                <strong style="display:block; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">${escapeHtml(u.full_name)}</strong>
                <span class="muted handle">@${escapeHtml(u.username)}</span>
              </div>
            </div>
            <span class="rank-tag handle">#${Number(u.rank)}</span>
          </div>
        `;
      }).join('');

      if (!activePeer && usersCache.length) {
        selectPeer(usersCache[0].id);
      }
    }

    function selectPeer(uid) {
      const u = usersCache.find(x => Number(x.id) === Number(uid));
      if (!u) return;
      activePeer = u;
      document.getElementById('peerName').textContent = u.full_name;
      document.getElementById('peerHandle').textContent = '@' + u.username;
      document.getElementById('peerRankBadge').textContent = '#' + u.rank;
      document.getElementById('peerOnlinePill').style.display = u.is_online ? 'inline-flex' : 'none';
      setAvatarElement('peerAvatar', 'peerAvatarImg', 'peerAvatarInit', u.avatar_key, u.full_name);
      loadUsersList();
      loadMessages();
    }

    function openPeerProfile() {
      if (!activePeer) return;
      renderProfile(activePeer);
      goPage('profile');
    }

    function renderProfile(targetUser) {
      const u = targetUser || {
        id: currentUserId,
        full_name: document.body.dataset.userName,
        username: document.body.dataset.userHandle,
        avatar_key: document.body.dataset.userAvatar,
        rank: 1
      };
      const isSelf = Number(u.id) === currentUserId;
      document.getElementById('profileTitle').textContent = u.full_name;
      document.getElementById('profileSub').textContent = '@' + u.username + ' • #' + (u.rank || 1);
      document.getElementById('ownAvatarUploadRow').style.display = isSelf ? 'block' : 'none';
      setAvatarElement('profileAvatar', 'profileAvatarImg', 'profileAvatarInit', u.avatar_key, u.full_name);
    }

    async function uploadAvatar(input) {
      const f = input.files && input.files[0];
      if (!f) return;
      const fd = new FormData();
      fd.append('file', f);
      const res = await fetch('/api/account/avatar', { method: 'POST', body: fd });
      const data = await res.json();
      input.value = '';
      if (!res.ok || !data.ok) { notify(data.error || 'Error'); return; }
      document.body.dataset.userAvatar = data.avatar_key;
      setAvatarElement('topAvatar', 'topAvatarImg', 'topAvatarInit', data.avatar_key, document.body.dataset.userName);
      setAvatarElement('profileAvatar', 'profileAvatarImg', 'profileAvatarInit', data.avatar_key, document.body.dataset.userName);
      notify(t('saved_ok'));
    }

    async function loadMessages() {
      if (!activePeer) return;
      const res = await fetch('/api/messages?peer_id=' + Number(activePeer.id));
      if (!res.ok) return;
      const data = await res.json();
      const box = document.getElementById('messagesBox');
      box.innerHTML = (data.messages || []).map(m => {
        const mine = Number(m.sender_id) === currentUserId;
        const canDeleteAll = mine || isAdmin;
        const mediaUrl = m.media_key ? '/api/media/' + encodeURIComponent(m.media_key) : '';
        let mediaHtml = '';
        if (m.media_kind === 'image' && mediaUrl) {
          mediaHtml = `<img class="msg-img" src="${mediaUrl}" alt="" onclick="previewImage('${mediaUrl}')" />`;
        } else if (m.media_kind === 'video' && mediaUrl) {
          mediaHtml = `<div class="muted">🎬 ${escapeHtml(m.media_name)}</div>`;
        } else if (m.media_kind === 'file' && mediaUrl) {
          mediaHtml = `<div class="muted">📎 ${escapeHtml(m.media_name)}</div>`;
        }
        const dlBtn = mediaUrl
          ? `<a class="dl-mini-btn" href="${mediaUrl}?download=1" title="Download">⬇</a>`
          : '';
        return `
          <div class="msg-row ${mine ? 'mine' : 'theirs'}">
            <div class="msg-bubble">
              <div class="muted">${mine ? (lang === 'ar' ? 'أنت' : 'You') : '@' + escapeHtml(m.sender_username)}</div>
              ${m.body ? `<div style="margin-top:4px;">${formatBodyWithMentions(m.body)}</div>` : ''}
              ${mediaHtml}
            </div>
            <div class="msg-side-tools">
              <div class="menu-wrap">
                <button type="button" class="dots-btn" style="width:28px; height:28px; font-size:0.9em;" onclick="toggleMsgMenu(event, ${Number(m.id)})">⋮</button>
                <div class="drop-menu" id="msgMenu-${Number(m.id)}">
                  <button type="button" class="panel-item" onclick="deleteSingleMsg(${Number(m.id)}, false)">${t('del_for_me')}</button>
                  ${canDeleteAll ? `<button type="button" class="panel-item logout-item" onclick="deleteSingleMsg(${Number(m.id)}, true)">${t('del_for_all')}</button>` : ''}
                </div>
              </div>
              ${dlBtn}
            </div>
          </div>
        `;
      }).join('');
      box.scrollTop = box.scrollHeight;
    }

    function toggleMsgMenu(e, id) {
      e.stopPropagation();
      document.querySelectorAll('[id^="msgMenu-"]').forEach(m => {
        if (m.id !== 'msgMenu-' + id) m.classList.remove('open');
      });
      const el = document.getElementById('msgMenu-' + id);
      if (el) el.classList.toggle('open');
    }

    async function deleteSingleMsg(msgId, forEveryone) {
      const res = await fetch('/api/messages/' + Number(msgId) + '/delete', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ for_everyone: Boolean(forEveryone) })
      });
      const data = await res.json();
      if (!res.ok || !data.ok) { notify(data.error || 'Error'); return; }
      loadMessages();
    }

    async function clearCurrentChat(forEveryone) {
      if (!activePeer) return;
      const res = await fetch('/api/chats/clear', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ peer_id: Number(activePeer.id), for_everyone: Boolean(forEveryone) })
      });
      const data = await res.json();
      if (!res.ok || !data.ok) { notify(data.error || 'Error'); return; }
      loadMessages();
    }

    function previewImage(url) {
      document.getElementById('modalPreviewImg').src = url;
      document.getElementById('imgPreviewModal').classList.add('open');
    }

    function toggleAttachMenu(e) {
      e.stopPropagation();
      const btn = document.getElementById('plusBtn');
      const pop = document.getElementById('attachPopup');
      const open = !pop.classList.contains('open');
      pop.classList.toggle('open', open);
      btn.classList.toggle('rotated', open);
    }

    function pickAttach(kind) {
      pendingAttachKind = kind;
      const inp = document.getElementById('attachInput');
      if (kind === 'image') inp.accept = 'image/*';
      else if (kind === 'video') inp.accept = 'video/*';
      else inp.accept = '*/*';
      document.getElementById('attachPopup').classList.remove('open');
      document.getElementById('plusBtn').classList.remove('rotated');
      inp.click();
    }

    async function handleFileSelected(input) {
      const f = input.files && input.files[0];
      if (!f || !activePeer) return;
      const fd = new FormData();
      fd.append('recipient_id', String(activePeer.id));
      fd.append('kind', pendingAttachKind);
      fd.append('file', f);
      const res = await fetch('/api/messages/upload', { method: 'POST', body: fd });
      const data = await res.json();
      input.value = '';
      if (!res.ok || !data.ok) { notify(data.error || 'Error'); return; }
      loadMessages();
    }

    async function handleMentionInput(val) {
      const box = document.getElementById('mentionBox');
      const match = val.match(/(?:^|\s)@([a-zA-Z0-9_]*)$/);
      if (!match) { box.classList.remove('open'); return; }
      const term = match[1].toLowerCase();
      const res = await fetch('/api/users/mention?q=' + encodeURIComponent(term));
      if (!res.ok) return;
      const data = await res.json();
      const list = data.users || [];
      if (!list.length) { box.classList.remove('open'); return; }
      box.innerHTML = list.map(u => `
        <div class="mention-opt" onclick="applyMention('${escapeHtml(u.username)}')">
          <span>${escapeHtml(u.full_name)}</span>
          <span class="muted handle">@${escapeHtml(u.username)}</span>
        </div>
      `).join('');
      box.classList.add('open');
    }

    function applyMention(username) {
      const inp = document.getElementById('chatInput');
      inp.value = inp.value.replace(/(?:^|\s)@[a-zA-Z0-9_]*$/, (m) => {
        const prefix = m.startsWith(' ') ? ' ' : '';
        return `${prefix}@${username} `;
      });
      document.getElementById('mentionBox').classList.remove('open');
      inp.focus();
    }

    async function sendChatMessage(e) {
      e.preventDefault();
      if (!activePeer) return;
      const inp = document.getElementById('chatInput');
      const body = inp.value.trim();
      if (!body) return;
      const res = await fetch('/api/messages/send', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ recipient_id: Number(activePeer.id), body })
      });
      const data = await res.json();
      if (!res.ok || !data.ok) { notify(data.error || 'Error'); return; }
      inp.value = '';
      document.getElementById('mentionBox').classList.remove('open');
      loadMessages();
    }

    function syncSettingsUI() {
      document.getElementById('deliveryModeSelect').value = document.body.dataset.deliveryMode || 'direct';
      document.getElementById('appearOfflineCheck').checked = document.body.dataset.appearOffline === '1';
    }

    async function savePrivacySettings() {
      const delivery_mode = document.getElementById('deliveryModeSelect').value;
      const appear_offline = document.getElementById('appearOfflineCheck').checked ? 1 : 0;
      const res = await fetch('/api/account/privacy', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ delivery_mode, appear_offline })
      });
      const data = await res.json();
      if (res.ok && data.ok) {
        document.body.dataset.deliveryMode = delivery_mode;
        document.body.dataset.appearOffline = String(appear_offline);
        notify(t('saved_ok'));
      }
    }

    async function submitPasswordChange(e) {
      e.preventDefault();
      const res = await fetch('/api/account/password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          current_password: document.getElementById('currPass').value,
          new_password: document.getElementById('newPass').value,
          confirm_password: document.getElementById('newPass2').value
        })
      });
      const data = await res.json();
      if (!res.ok || !data.ok) { notify(data.error || 'Error'); return; }
      document.getElementById('currPass').value = '';
      document.getElementById('newPass').value = '';
      document.getElementById('newPass2').value = '';
      notify(t('saved_ok'));
    }

    async function loadAdminUsers() {
      const res = await fetch('/api/admin/users');
      if (!res.ok) return;
      const data = await res.json();
      const box = document.getElementById('adminUsersBox');
      box.innerHTML = (data.users || []).map(u => `
        <div class="fixed-item" style="height:auto; min-height:66px; cursor:default;">
          <div>
            <strong>${escapeHtml(u.full_name)}</strong> <span class="muted handle">@${escapeHtml(u.username)} (#${Number(u.id)})</span>
            <div class="muted">${u.is_admin ? 'Admin' : 'Member'} • ${u.is_active ? 'Active' : 'Disabled'}</div>
          </div>
          <div style="display:flex; gap:6px;">
            <button type="button" class="mini-btn" onclick="adminSetRole(${Number(u.id)}, ${u.is_admin ? 0 : 1})">
              ${u.is_admin ? 'Revoke Admin' : 'Make Admin'}
            </button>
            <button type="button" class="mini-btn" onclick="adminSetActive(${Number(u.id)}, ${u.is_active ? 0 : 1})">
              ${u.is_active ? 'Disable' : 'Enable'}
            </button>
          </div>
        </div>
      `).join('');
    }

    async function adminSetRole(uid, roleVal) {
      const res = await fetch('/api/admin/users/' + Number(uid) + '/role', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ is_admin: Number(roleVal) })
      });
      const data = await res.json();
      if (res.ok && data.ok) loadAdminUsers();
      else notify(data.error || 'Error');
    }

    async function adminSetActive(uid, activeVal) {
      const res = await fetch('/api/admin/users/' + Number(uid) + '/status', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ is_active: Number(activeVal) })
      });
      const data = await res.json();
      if (res.ok && data.ok) loadAdminUsers();
      else notify(data.error || 'Error');
    }

    function initAppUI() {
      const savedTheme = isAuthed
        ? (document.body.dataset.prefTheme || localStorage.getItem('hp_theme') || 'dark')
        : (localStorage.getItem('hp_theme') || 'dark');
      const savedLang = isAuthed
        ? (document.body.dataset.prefLang || localStorage.getItem('hp_lang') || 'ar')
        : (localStorage.getItem('hp_lang') || 'ar');
      const savedScale = isAuthed
        ? (parseFloat(document.body.dataset.prefScale || localStorage.getItem('hp_scale') || '1') || 1)
        : (parseFloat(localStorage.getItem('hp_scale') || '1') || 1);

      applyTheme(savedTheme);
      applyLanguage(savedLang);
      applyFontScale(savedScale);

      if (isAuthed) {
        setAvatarElement(
          'topAvatar',
          'topAvatarImg',
          'topAvatarInit',
          document.body.dataset.userAvatar,
          document.body.dataset.userName
        );
        syncSettingsUI();
      }

      const startPage = document.body.dataset.initialPage || (isAuthed ? 'home' : 'login');
      goPage(startPage);
    }

    window.addEventListener('DOMContentLoaded', initAppUI);
  </script>
</body>
</html>
"""


@app.route("/", defaults={"subpath": ""})
@app.route("/<path:subpath>")
def index_router(subpath: str):
    user = current_user()
    clean = (subpath or "").strip("/").lower()

    if not user:
        initial_page = "signup" if clean == "signup" else "login"
        return render_template_string(
            HTML_TEMPLATE,
            user=None,
            settings=None,
            initial_page=initial_page,
            logo_icon_url=LOGO_ICON_URL,
        )

    if clean in ("login", "signup", "", "home"):
        initial_page = "home"
    elif clean.startswith("profile"):
        initial_page = "profile"
    elif clean == "settings":
        initial_page = "settings"
    elif clean == "admin":
        initial_page = "admin" if user.get("is_admin") else "home"
    else:
        initial_page = "home"

    settings = get_user_settings(user["id"])
    return render_template_string(
        HTML_TEMPLATE,
        user=user,
        settings=settings,
        initial_page=initial_page,
        logo_icon_url=LOGO_ICON_URL,
    )


@app.post("/api/auth/login")
def api_login():
    data = request.get_json(silent=True) or {}
    identifier = (data.get("identifier") or "").strip().lower()
    password = data.get("password") or ""
    if not identifier or not password:
        return jsonify({"ok": False, "error": "Missing credentials"}), 400

    db = get_db()
    try:
        row = db.execute(
            "SELECT id, password_hash, is_active FROM users WHERE LOWER(username) = ? OR LOWER(email) = ?",
            (identifier, identifier),
        ).fetchone()
        if not row or not check_password_hash(row["password_hash"], password):
            return jsonify({"ok": False, "error": "Invalid credentials"}), 401
        if not row["is_active"]:
            return jsonify({"ok": False, "error": "Account disabled"}), 403
        session["user_id"] = row["id"]
        return jsonify({"ok": True})
    finally:
        db.close()


@app.post("/api/auth/signup")
def api_signup():
    data = request.get_json(silent=True) or {}
    full_name = (data.get("full_name") or "").strip()
    username = (data.get("username") or "").strip().lower()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    confirm = data.get("confirm_password") or ""
    agreed = bool(data.get("agreed"))

    if not agreed:
        return jsonify({"ok": False, "error": "Terms required"}), 400
    if not full_name or not username or not email or len(password) < 8:
        return jsonify({"ok": False, "error": "Invalid fields"}), 400
    if password != confirm:
        return jsonify({"ok": False, "error": "Passwords do not match"}), 400

    db = get_db()
    try:
        exists = db.execute(
            "SELECT id FROM users WHERE LOWER(username) = ? OR LOWER(email) = ?",
            (username, email),
        ).fetchone()
        if exists:
            return jsonify({"ok": False, "error": "Username or email already exists"}), 409

        db.execute(
            """
            INSERT INTO users (full_name, username, email, password_hash, is_admin, is_active)
            VALUES (?, ?, ?, ?, 0, 1)
            """,
            (full_name, username, email, generate_password_hash(password)),
        )
        db.commit()
        created = db.execute(
            "SELECT id FROM users WHERE LOWER(username) = ?", (username,)
        ).fetchone()
        if created:
            db.execute("INSERT INTO user_settings (user_id) VALUES (?)", (created["id"],))
            db.commit()
            session["user_id"] = created["id"]
        return jsonify({"ok": True})
    finally:
        db.close()


@app.post("/api/auth/logout")
def api_logout():
    session.clear()
    return jsonify({"ok": True})


@app.get("/api/users")
def api_users():
    user = current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401

    q = (request.args.get("q") or "").strip().lower().lstrip("@")
    db = get_db()
    try:
        rows = db.execute(
            """
            SELECT u.id, u.full_name, u.username, u.avatar_key, u.is_active,
                   COALESCE(s.appear_offline, 0) AS appear_offline,
                   COUNT(m.id) AS msg_count
            FROM users u
            LEFT JOIN user_settings s ON s.user_id = u.id
            LEFT JOIN messages m ON m.sender_id = u.id
            WHERE u.id != ? AND u.is_active = 1
            GROUP BY u.id, u.full_name, u.username, u.avatar_key, u.is_active, s.appear_offline
            ORDER BY msg_count DESC, u.id ASC
            """,
            (user["id"],),
        ).fetchall()

        result = []
        for idx, r in enumerate(rows, start=1):
            item = dict(r)
            if q and (
                q not in item["username"].lower()
                and q not in item["full_name"].lower()
                and q != str(item["id"])
            ):
                continue
            item["rank"] = idx
            item["is_online"] = not bool(item.pop("appear_offline", 0))
            result.append(item)
        return jsonify({"users": result})
    finally:
        db.close()


@app.get("/api/users/mention")
def api_users_mention():
    user = current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    q = (request.args.get("q") or "").strip().lower()
    db = get_db()
    try:
        rows = db.execute(
            "SELECT id, full_name, username FROM users WHERE is_active = 1 ORDER BY username ASC LIMIT 25"
        ).fetchall()
        matched = [
            dict(r)
            for r in rows
            if not q or r["username"].lower().startswith(q) or q in r["username"].lower()
        ][:8]
        return jsonify({"users": matched})
    finally:
        db.close()


@app.get("/api/messages")
def api_get_messages():
    user = current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    peer_id = int(request.args.get("peer_id") or 0)
    if not peer_id:
        return jsonify({"messages": []})

    db = get_db()
    try:
        rows = db.execute(
            """
            SELECT m.id, m.sender_id, m.recipient_id, m.body, m.media_kind,
                   m.media_key, m.media_name, m.status, m.hidden_for_sender,
                   m.hidden_for_recipient, u.username AS sender_username
            FROM messages m
            JOIN users u ON u.id = m.sender_id
            WHERE ((m.sender_id = ? AND m.recipient_id = ? AND m.hidden_for_sender = 0)
                OR (m.sender_id = ? AND m.recipient_id = ? AND m.hidden_for_recipient = 0))
            ORDER BY m.id ASC
            """,
            (user["id"], peer_id, peer_id, user["id"]),
        ).fetchall()
        return jsonify({"messages": [dict(r) for r in rows]})
    finally:
        db.close()


@app.post("/api/messages/send")
def api_send_message():
    user = current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    recipient_id = int(data.get("recipient_id") or 0)
    body = (data.get("body") or "").strip()
    if not recipient_id or not body:
        return jsonify({"ok": False, "error": "Empty message"}), 400

    db = get_db()
    try:
        target = db.execute(
            "SELECT id FROM users WHERE id = ? AND is_active = 1", (recipient_id,)
        ).fetchone()
        if not target:
            return jsonify({"ok": False, "error": "Recipient not found"}), 404

        peer_settings = get_user_settings(recipient_id)
        status = (
            "pending_request"
            if peer_settings.get("delivery_mode") == "request"
            else "delivered"
        )

        db.execute(
            """
            INSERT INTO messages (sender_id, recipient_id, body, media_kind, status)
            VALUES (?, ?, ?, 'text', ?)
            """,
            (user["id"], recipient_id, body, status),
        )
        db.commit()
        return jsonify({"ok": True, "status": status})
    finally:
        db.close()


@app.post("/api/messages/upload")
def api_upload_message():
    user = current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    recipient_id = int(request.form.get("recipient_id") or 0)
    kind = (request.form.get("kind") or "file").strip().lower()
    if kind not in ("image", "file", "video"):
        kind = "file"
    f = request.files.get("file")
    if not recipient_id or not f:
        return jsonify({"ok": False, "error": "Missing file or recipient"}), 400

    raw = f.read()
    if not raw:
        return jsonify({"ok": False, "error": "Empty file"}), 400

    key = upload_to_tigris(
        raw,
        f.filename or "attachment",
        f.mimetype or "application/octet-stream",
        folder="chat_media",
    )
    peer_settings = get_user_settings(recipient_id)
    status = (
        "pending_request"
        if peer_settings.get("delivery_mode") == "request"
        else "delivered"
    )

    db = get_db()
    try:
        db.execute(
            """
            INSERT INTO messages (sender_id, recipient_id, body, media_kind, media_key, media_name, status)
            VALUES (?, ?, '', ?, ?, ?, ?)
            """,
            (user["id"], recipient_id, kind, key, f.filename or "attachment", status),
        )
        db.commit()
        return jsonify({"ok": True, "key": key})
    finally:
        db.close()


@app.post("/api/messages/<int:msg_id>/delete")
def api_delete_message(msg_id: int):
    user = current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    for_everyone = bool(data.get("for_everyone"))

    db = get_db()
    try:
        msg = db.execute("SELECT * FROM messages WHERE id = ?", (msg_id,)).fetchone()
        if not msg:
            return jsonify({"ok": False, "error": "Not found"}), 404

        is_sender = int(msg["sender_id"]) == int(user["id"])
        is_recipient = int(msg["recipient_id"]) == int(user["id"])
        if not (is_sender or is_recipient or user.get("is_admin")):
            return jsonify({"ok": False, "error": "Forbidden"}), 403

        if for_everyone:
            if not (is_sender or user.get("is_admin")):
                return jsonify(
                    {"ok": False, "error": "Only sender or admin can delete for everyone"}
                ), 403
            if msg["media_key"]:
                delete_from_tigris(msg["media_key"])
            db.execute("DELETE FROM messages WHERE id = ?", (msg_id,))
        else:
            if is_sender:
                db.execute("UPDATE messages SET hidden_for_sender = 1 WHERE id = ?", (msg_id,))
            elif is_recipient:
                db.execute(
                    "UPDATE messages SET hidden_for_recipient = 1 WHERE id = ?", (msg_id,)
                )
            elif user.get("is_admin"):
                db.execute("DELETE FROM messages WHERE id = ?", (msg_id,))
        db.commit()
        return jsonify({"ok": True})
    finally:
        db.close()


@app.post("/api/chats/clear")
def api_clear_chat():
    user = current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    peer_id = int(data.get("peer_id") or 0)
    for_everyone = bool(data.get("for_everyone"))
    if not peer_id:
        return jsonify({"ok": False, "error": "Missing peer_id"}), 400

    db = get_db()
    try:
        if for_everyone and user.get("is_admin"):
            rows = db.execute(
                """
                SELECT id, media_key FROM messages
                WHERE (sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?)
                """,
                (user["id"], peer_id, peer_id, user["id"]),
            ).fetchall()
            for r in rows:
                if r["media_key"]:
                    delete_from_tigris(r["media_key"])
            db.execute(
                """
                DELETE FROM messages
                WHERE (sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?)
                """,
                (user["id"], peer_id, peer_id, user["id"]),
            )
        else:
            db.execute(
                "UPDATE messages SET hidden_for_sender = 1 WHERE sender_id = ? AND recipient_id = ?",
                (user["id"], peer_id),
            )
            db.execute(
                "UPDATE messages SET hidden_for_recipient = 1 WHERE sender_id = ? AND recipient_id = ?",
                (peer_id, user["id"]),
            )
        db.commit()
        return jsonify({"ok": True})
    finally:
        db.close()


@app.post("/api/account/avatar")
def api_upload_avatar():
    user = current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    f = request.files.get("file")
    if not f:
        return jsonify({"ok": False, "error": "No file"}), 400
    raw = f.read()
    if not raw:
        return jsonify({"ok": False, "error": "Empty file"}), 400

    if user.get("avatar_key"):
        delete_from_tigris(user["avatar_key"])

    key = upload_to_tigris(
        raw, f.filename or "avatar.png", f.mimetype or "image/png", folder="avatars"
    )
    db = get_db()
    try:
        db.execute("UPDATE users SET avatar_key = ? WHERE id = ?", (key, user["id"]))
        db.commit()
        return jsonify({"ok": True, "avatar_key": key})
    finally:
        db.close()


@app.post("/api/account/prefs")
def api_prefs():
    user = current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    cur = get_user_settings(user["id"])

    theme = data.get("theme") if data.get("theme") in ("dark", "light") else cur["theme"]
    lang_val = data.get("lang") if data.get("lang") in ("ar", "en") else cur["lang"]
    try:
        scale_val = float(data.get("font_scale", cur["font_scale"]))
    except (TypeError, ValueError):
        scale_val = cur["font_scale"]
    scale_val = min(1.25, max(0.85, scale_val))

    db = get_db()
    try:
        db.execute(
            "UPDATE user_settings SET theme = ?, lang = ?, font_scale = ? WHERE user_id = ?",
            (theme, lang_val, scale_val, user["id"]),
        )
        db.commit()
        return jsonify({"ok": True})
    finally:
        db.close()


@app.post("/api/account/privacy")
def api_privacy():
    user = current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    delivery_mode = (
        data.get("delivery_mode")
        if data.get("delivery_mode") in ("direct", "request")
        else "direct"
    )
    appear_offline = 1 if data.get("appear_offline") else 0

    get_user_settings(user["id"])
    db = get_db()
    try:
        db.execute(
            "UPDATE user_settings SET delivery_mode = ?, appear_offline = ? WHERE user_id = ?",
            (delivery_mode, appear_offline, user["id"]),
        )
        db.commit()
        return jsonify({"ok": True})
    finally:
        db.close()


@app.post("/api/account/password")
def api_password():
    user = current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    curr = data.get("current_password") or ""
    new_p = data.get("new_password") or ""
    conf_p = data.get("confirm_password") or ""

    if len(new_p) < 8 or new_p != conf_p:
        return jsonify({"ok": False, "error": "Invalid new password"}), 400

    db = get_db()
    try:
        row = db.execute(
            "SELECT password_hash FROM users WHERE id = ?", (user["id"],)
        ).fetchone()
        if not row or not check_password_hash(row["password_hash"], curr):
            return jsonify({"ok": False, "error": "Current password incorrect"}), 400
        db.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (generate_password_hash(new_p), user["id"]),
        )
        db.commit()
        return jsonify({"ok": True})
    finally:
        db.close()


@app.get("/api/media/<path:key>")
def api_media(key: str):
    user = current_user()
    if not user:
        return redirect(url_for("index_router"))
    fetched = fetch_from_tigris(key)
    if not fetched:
        return jsonify({"error": "Not found"}), 404
    data, ctype = fetched
    resp = Response(data, mimetype=ctype)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    if request.args.get("download") == "1":
        filename = secure_filename(key.split("/")[-1].split("_", 1)[-1]) or "download"
        resp.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return resp


@app.get("/api/admin/users")
def api_admin_users():
    user = current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    if not user.get("is_admin"):
        return jsonify({"error": "Forbidden"}), 403
    db = get_db()
    try:
        rows = db.execute(
            "SELECT id, full_name, username, email, is_admin, is_active FROM users ORDER BY id ASC"
        ).fetchall()
        return jsonify({"users": [dict(r) for r in rows]})
    finally:
        db.close()


@app.post("/api/admin/users/<int:uid>/role")
def api_admin_role(uid: int):
    user = current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    if not user.get("is_admin"):
        return jsonify({"error": "Forbidden"}), 403
    data = request.get_json(silent=True) or {}
    role_val = 1 if int(data.get("is_admin") or 0) else 0
    db = get_db()
    try:
        db.execute("UPDATE users SET is_admin = ? WHERE id = ?", (role_val, uid))
        db.commit()
        return jsonify({"ok": True})
    finally:
        db.close()


@app.post("/api/admin/users/<int:uid>/status")
def api_admin_status(uid: int):
    user = current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    if not user.get("is_admin"):
        return jsonify({"error": "Forbidden"}), 403
    data = request.get_json(silent=True) or {}
    active_val = 1 if int(data.get("is_active") or 0) else 0
    db = get_db()
    try:
        db.execute("UPDATE users SET is_active = ? WHERE id = ?", (active_val, uid))
        db.commit()
        return jsonify({"ok": True})
    finally:
        db.close()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT") or "5000"), debug=False)
