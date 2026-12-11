"""外部接続ポータル（教材用・脆弱構成 main）

社外から社内のファイル共有へ入るための「外部接続環境」を最小構成で模したアプリ。
実在の製品・サービスの再現ではなく、構造上の欠陥を学ぶための架空データ教材。
"""
import hashlib
import hmac
import os
import secrets
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-remote-access-lab"

# 旧保守用リモート接続の固定キー（停止されないまま残っている旧接続口）
LEGACY_MAINT_KEY = "LAB-LEGACY-MAINT-KEY-0000"

app = FastAPI(title="Remote Access Demo Portal")


class LoginIn(BaseModel):
    username: str
    password: str
    otp: Optional[str] = None


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters, salt_hex, digest_hex = stored.split("$")
    except ValueError:
        return False
    if algo != "pbkdf2_sha256":
        return False
    calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iters)).hex()
    return hmac.compare_digest(calc, digest_hex)


def session_user(conn: psycopg.Connection, authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    with conn.cursor() as cur:
        # 欠陥：アカウントの状態（無効化済みか）も、セッションの有効期限も確認していない
        cur.execute(
            """
            SELECT u.user_id, u.username, u.role
            FROM remote_sessions s JOIN remote_users u ON u.user_id = s.user_id
            WHERE s.session_token = %s
            """,
            (token,),
        )
        return cur.fetchone()


def require_user(conn: psycopg.Connection, authorization: Optional[str]) -> dict:
    user = session_user(conn, authorization)
    if not user:
        raise HTTPException(status_code=401, detail="authentication_required")
    return user


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM remote_users")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": "vulnerable-main", "users_seeded": cnt}


@app.get("/", response_class=HTMLResponse)
def index():
    return HTMLResponse(
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>外部接続ポータル（デモ）</title></head>"
        "<body><h1>外部接続ポータル（デモ）</h1>"
        "<p>POST /api/remote/login で接続し、/internal/shares から社内ファイル共有を参照します。</p></body></html>"
    )


@app.post("/api/remote/login")
def remote_login(body: LoginIn):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT user_id, username, role, password_hash FROM remote_users WHERE username = %s",
                (body.username,),
            )
            user = cur.fetchone()
        # 欠陥：パスワードだけで接続できる（多要素の確認なし）。
        #       無効化済み・共用・流出済みアカウントも通る。失敗回数の制限もない。
        #       接続の成功・失敗はどこにも記録されない。
        if not user or not verify_password(body.password, user["password_hash"]):
            raise HTTPException(status_code=401, detail="invalid_credentials")
        token = secrets.token_urlsafe(24)
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO remote_sessions (session_token, user_id) VALUES (%s, %s)",
                (token, user["user_id"]),
            )
        conn.commit()
    return {"session_token": token, "username": user["username"], "role": user["role"]}


@app.get("/internal/shares")
def list_shares(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        require_user(conn, authorization)
        with conn.cursor() as cur:
            # 欠陥：役割（role）に関係なく、すべての共有を一覧できる
            cur.execute("SELECT share_code, title FROM file_shares ORDER BY share_code")
            rows = cur.fetchall()
    return {"shares": rows}


@app.get("/internal/shares/{share_code}/files")
def list_share_files(share_code: str, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        require_user(conn, authorization)
        with conn.cursor() as cur:
            cur.execute(
                "SELECT file_id, file_name FROM share_files WHERE share_code = %s ORDER BY file_id",
                (share_code,),
            )
            rows = cur.fetchall()
    return {"share_code": share_code, "files": rows}


@app.get("/internal/files/{file_id}")
def get_file(file_id: int, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        require_user(conn, authorization)
        with conn.cursor() as cur:
            # 欠陥：ファイルの属する共有をその役割が使ってよいかを確認していない
            cur.execute(
                "SELECT file_id, share_code, file_name, content_text FROM share_files WHERE file_id = %s",
                (file_id,),
            )
            row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="not_found")
    return row


@app.get("/internal/customers/export")
def export_customers(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        require_user(conn, authorization)
        with conn.cursor() as cur:
            # 欠陥：接続できた人なら誰でも顧客台帳を一括で持ち出せる
            cur.execute("SELECT customer_code, full_name, phone, email, address FROM customer_records ORDER BY customer_code")
            rows = cur.fetchall()
    return {"count": len(rows), "items": rows}


@app.get("/legacy/remote-maint/download")
def legacy_download(share: str = Query(...), x_maint_key: Optional[str] = Header(default=None)):
    # 欠陥：利用を止めたはずの旧保守用接続口。固定キーだけで社内共有を丸ごと取り出せる
    if x_maint_key != LEGACY_MAINT_KEY:
        raise HTTPException(status_code=401, detail="invalid_maint_key")
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT file_name, content_text FROM share_files WHERE share_code = %s ORDER BY file_id", (share,))
        rows = cur.fetchall()
    return {"share": share, "files": rows}
