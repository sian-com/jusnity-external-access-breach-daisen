"""外部接続ポータル（教材用・修正構成 solution）

社外から社内のファイル共有へ入るための「外部接続環境」を最小構成で模したアプリ。
実在の製品・サービスの再現ではなく、構造上の欠陥と多層の対策を学ぶための架空データ教材。

- 第1層 認証：多要素（TOTP）必須、無効化・共用・流出・未登録アカウントの拒否、連続失敗ロック、セッションの状態・期限確認
- 第2層 アクセス権限：share_permissions に基づく共有単位の許可
- 第3層 旧環境の停止：旧保守用接続口を削除（ゲートウェイでも遮断）。直通ポート・DB権限は compose と init.sql で対処
- 第4層 監視：接続とデータ取得の結果を remote_access_events に記録（秘密情報は書かない）
"""
import base64
import hashlib
import hmac
import logging
import os
import secrets
import struct
import time
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-remote-access-lab"

MAX_FAILED_ATTEMPTS = 5
LOCK_MINUTES = 15
SESSION_MINUTES = 30
TOTP_STEP = 30
TOTP_DRIFT = 1

logger = logging.getLogger("portal_app")
app = FastAPI(title="Remote Access Demo Portal", docs_url=None, redoc_url=None, openapi_url=None)


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)
    otp: Optional[str] = Field(default=None, max_length=12)


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("Database operation error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def client_ip(request: Request) -> Optional[str]:
    ip = request.headers.get("x-real-ip") or (request.client.host if request.client else None)
    return ip[:64] if ip else None


def record_event(conn, request: Request, username: Optional[str], event_type: str, decision: str, reason: str, resource_ref: str) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO remote_access_events (username, event_type, decision, reason, resource_ref, source_ip)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            ((username or None) and username[:64], event_type, decision, reason, resource_ref[:120], client_ip(request)),
        )
    conn.commit()


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters, salt_hex, digest_hex = stored.split("$")
    except ValueError:
        return False
    if algo != "pbkdf2_sha256":
        return False
    calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iters)).hex()
    return hmac.compare_digest(calc, digest_hex)


def totp_code(secret_b32: str, counter: int) -> str:
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{value:06d}"


def verify_totp(secret_b32: str, code: Optional[str]) -> bool:
    if not code or len(code) != 6 or not code.isdigit():
        return False
    now = int(time.time() // TOTP_STEP)
    return any(hmac.compare_digest(totp_code(secret_b32, now + d), code) for d in range(-TOTP_DRIFT, TOTP_DRIFT + 1))


def auth_failed() -> HTTPException:
    # アカウントの有無・状態を推測させないよう、拒否理由にかかわらず同じ応答にする
    return HTTPException(status_code=401, detail="authentication_failed")


def register_failure(conn, request: Request, user: dict, reason: str) -> None:
    attempts = user["failed_attempts"] + 1
    locked = attempts >= MAX_FAILED_ATTEMPTS
    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE remote_users
            SET failed_attempts = %s,
                locked_until = CASE WHEN %s THEN NOW() + make_interval(mins => %s) ELSE locked_until END
            WHERE user_id = %s
            """,
            (0 if locked else attempts, locked, LOCK_MINUTES, user["user_id"]),
        )
    conn.commit()
    if locked:
        record_event(conn, request, user["username"], "login", "locked", "lockout_threshold", "remote_login")
    else:
        record_event(conn, request, user["username"], "login", "failure", reason, "remote_login")


def session_user(conn, authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with conn.cursor() as cur:
        # アカウントが今も有効で、共用・流出扱いでなく、セッションが期限内であることを毎回確認する
        cur.execute(
            """
            SELECT u.user_id, u.username, u.role
            FROM remote_sessions s JOIN remote_users u ON u.user_id = s.user_id
            WHERE s.token_sha256 = %s
              AND s.expires_at IS NOT NULL AND s.expires_at > NOW()
              AND u.status = 'active' AND u.is_shared = FALSE AND u.credential_compromised = FALSE
              AND (u.locked_until IS NULL OR u.locked_until <= NOW())
            """,
            (token_hash,),
        )
        return cur.fetchone()


def allowed_shares(conn, role: str) -> set[str]:
    with conn.cursor() as cur:
        cur.execute("SELECT share_code FROM share_permissions WHERE role = %s", (role,))
        return {r["share_code"] for r in cur.fetchall()}


def require_user(conn, request: Request, authorization: Optional[str], resource_ref: str) -> dict:
    user = session_user(conn, authorization)
    if not user:
        record_event(conn, request, None, "resource", "denied", "unauthenticated", resource_ref)
        raise HTTPException(status_code=401, detail="authentication_required")
    return user


def deny(conn, request: Request, user: dict, resource_ref: str) -> HTTPException:
    record_event(conn, request, user["username"], "resource", "denied", "forbidden", resource_ref)
    # 存在しない対象と権限外の対象を区別しない
    return HTTPException(status_code=403, detail="forbidden")


@app.middleware("http")
async def no_store(request: Request, call_next):
    response: Response = await call_next(request)
    if request.url.path.startswith(("/api/", "/internal/")):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(user_id) AS cnt FROM remote_users")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": "hardened-solution", "users_seeded": cnt}


@app.get("/", response_class=HTMLResponse)
def index():
    return HTMLResponse(
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>外部接続ポータル（デモ）</title></head>"
        "<body><h1>外部接続ポータル（デモ）</h1>"
        "<p>POST /api/remote/login（パスワード＋ワンタイムコード）で接続し、/internal/shares から許可された社内ファイル共有を参照します。</p>"
        "</body></html>"
    )


@app.post("/api/remote/login")
def remote_login(body: LoginIn, request: Request):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT user_id, username, role, status, is_shared, credential_compromised, password_hash, totp_secret,
                       failed_attempts, (locked_until IS NOT NULL AND locked_until > NOW()) AS is_locked
                FROM remote_users WHERE username = %s
                """,
                (body.username,),
            )
            user = cur.fetchone()

        if not user:
            record_event(conn, request, body.username, "login", "failure", "unknown_user", "remote_login")
            raise auth_failed()
        if user["is_locked"]:
            record_event(conn, request, user["username"], "login", "locked", "account_locked", "remote_login")
            raise HTTPException(status_code=429, detail="too_many_attempts")
        if user["status"] != "active" or user["is_shared"] or user["credential_compromised"]:
            record_event(conn, request, user["username"], "login", "failure", "account_disabled", "remote_login")
            raise auth_failed()
        if not verify_password(body.password, user["password_hash"]):
            register_failure(conn, request, user, "bad_password")
            raise auth_failed()
        if not user["totp_secret"]:
            record_event(conn, request, user["username"], "login", "failure", "mfa_not_enrolled", "remote_login")
            raise auth_failed()
        if not body.otp:
            register_failure(conn, request, user, "mfa_required")
            raise auth_failed()
        if not verify_totp(user["totp_secret"], body.otp):
            register_failure(conn, request, user, "mfa_invalid")
            raise auth_failed()

        token = secrets.token_urlsafe(32)
        with conn.cursor() as cur:
            cur.execute("UPDATE remote_users SET failed_attempts = 0, locked_until = NULL WHERE user_id = %s", (user["user_id"],))
            cur.execute(
                "INSERT INTO remote_sessions (token_sha256, user_id, expires_at) VALUES (%s, %s, NOW() + make_interval(mins => %s))",
                (hashlib.sha256(token.encode("utf-8")).hexdigest(), user["user_id"], SESSION_MINUTES),
            )
        conn.commit()
        record_event(conn, request, user["username"], "login", "success", "ok", "remote_login")
    return {"session_token": token, "username": user["username"], "role": user["role"], "expires_in": SESSION_MINUTES * 60}


@app.get("/internal/shares")
def list_shares(request: Request, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        user = require_user(conn, request, authorization, "shares")
        permitted = allowed_shares(conn, user["role"])
        with conn.cursor() as cur:
            cur.execute("SELECT share_code, title FROM file_shares ORDER BY share_code")
            rows = [r for r in cur.fetchall() if r["share_code"] in permitted]
        record_event(conn, request, user["username"], "resource", "allowed", "ok", "shares")
    return {"shares": rows}


@app.get("/internal/shares/{share_code}/files")
def list_share_files(share_code: str, request: Request, authorization: Optional[str] = Header(default=None)):
    ref = f"share:{share_code[:40]}"
    with get_conn() as conn:
        user = require_user(conn, request, authorization, ref)
        if share_code not in allowed_shares(conn, user["role"]):
            raise deny(conn, request, user, ref)
        with conn.cursor() as cur:
            cur.execute("SELECT file_id, file_name FROM share_files WHERE share_code = %s ORDER BY file_id", (share_code,))
            rows = cur.fetchall()
        record_event(conn, request, user["username"], "resource", "allowed", "ok", ref)
    return {"share_code": share_code, "files": rows}


@app.get("/internal/files/{file_id}")
def get_file(file_id: int, request: Request, authorization: Optional[str] = Header(default=None)):
    ref = f"file:{file_id}"
    with get_conn() as conn:
        user = require_user(conn, request, authorization, ref)
        with conn.cursor() as cur:
            cur.execute("SELECT file_id, share_code, file_name, content_text FROM share_files WHERE file_id = %s", (file_id,))
            row = cur.fetchone()
        if not row or row["share_code"] not in allowed_shares(conn, user["role"]):
            raise deny(conn, request, user, ref)
        record_event(conn, request, user["username"], "resource", "allowed", "ok", ref)
    return row


@app.get("/internal/customers/export")
def export_customers(request: Request, authorization: Optional[str] = Header(default=None)):
    ref = "export:customers"
    with get_conn() as conn:
        user = require_user(conn, request, authorization, ref)
        if "customers" not in allowed_shares(conn, user["role"]):
            raise deny(conn, request, user, ref)
        with conn.cursor() as cur:
            cur.execute("SELECT customer_code, full_name, phone, email, address FROM customer_records ORDER BY customer_code")
            rows = cur.fetchall()
        record_event(conn, request, user["username"], "resource", "allowed", "ok", ref)
    return {"count": len(rows), "items": rows}

# 旧保守用接続口 /legacy/remote-maint/download は利用を停止して削除した（固定キーも廃止）
