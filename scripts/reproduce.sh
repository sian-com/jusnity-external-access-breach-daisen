#!/usr/bin/env bash
# 脆弱構成（main）で、外部接続環境まわりの4つの穴が実際に成立することを確かめる。
# 127.0.0.1 の自分のラボ以外には絶対に実行しないこと。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-25040}"
DIRECT_PORT="${LAB_DIRECT_PORT:-25041}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# 共通の小さな HTTP / TOTP クライアント（標準ライブラリのみ）
cat > "$TMP_DIR/labclient.py" <<'PY'
import base64, hashlib, hmac, json, os, struct, sys, time, urllib.error, urllib.request

BASE = os.environ["LAB_BASE_URL"]

def totp(secret_b32, offset=0):
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    counter = int(time.time() // 30) + offset
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"

def req(method, path, token=None, body=None, headers=None, base=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    r = urllib.request.Request(f"{base or BASE}{path}", data=data, method=method)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", "replace"), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), dict(e.headers)
    except Exception as e:
        return -1, f"ERR: {e}", {}

def jload(text):
    try:
        return json.loads(text)
    except Exception:
        return None

def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)
PY
export LAB_BASE_URL="$BASE_URL"
export PYTHONPATH="$TMP_DIR"

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-remote-access-lab" and d.get("users_seeded")==5 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-remote-access-lab did not become ready on ${BASE_URL} (another service may be using the port)" >&2
  exit 1
fi

pre_events="$(docker compose exec -T db psql -U postgres -d lab_remote -t -A -c "SELECT count(*) FROM remote_access_events;")"
if ! [[ "$pre_events" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read remote_access_events count (got '${pre_events}')" >&2
  exit 1
fi

echo "=== [1] Layer 1: password-only login, disabled/shared accounts, stale session, no lockout ==="
python3 - <<'PY'
from labclient import req, jload, fail

# パスワードだけで接続できる（多要素の確認なし）
st, body, _ = req("POST", "/api/remote/login", body={"username": "yamada", "password": "Lab-Yamada-2026!"})
d = jload(body) or {}
if st != 200 or not d.get("session_token"):
    fail(f"expected password-only login to succeed on vulnerable main, got {st} {body[:200]}")

# 契約終了で無効化済みの委託先アカウントが通る
st, body, _ = req("POST", "/api/remote/login", body={"username": "vendor_old", "password": "Vendor-Old-2023"})
if st != 200:
    fail(f"expected disabled vendor_old login to succeed on vulnerable main, got {st}")

# 流出済みの共用保守アカウントが通る
st, body, _ = req("POST", "/api/remote/login", body={"username": "lab_maint", "password": "Maint-2024!"})
if st != 200:
    fail(f"expected shared/compromised lab_maint login to succeed on vulnerable main, got {st}")

# 切り離されていない古いセッションで社内共有に入れる
st, body, _ = req("GET", "/internal/shares", token="sess_vendor_old_static_0001")
if st != 200 or "customers" not in body:
    fail(f"expected stale vendor session to list shares on vulnerable main, got {st}")

# 総当たりしても止まらない
codes = [req("POST", "/api/remote/login", body={"username": "suzuki", "password": f"wrong-{i}"})[0] for i in range(6)]
if codes != [401] * 6:
    fail(f"expected 6 plain 401 for wrong passwords, got {codes}")
st, body, _ = req("POST", "/api/remote/login", body={"username": "suzuki", "password": "Lab-Suzuki-2026!"})
if st != 200:
    fail(f"expected login after 6 failures to succeed (no lockout) on vulnerable main, got {st}")

print("REPRODUCED Layer 1: password-only login, disabled vendor / shared compromised accounts, stale session, and no lockout.")
PY

echo "=== [2] Layer 2: sales role reads customer ledger, HR file and bulk export ==="
python3 - <<'PY'
from labclient import req, jload, fail

st, body, _ = req("POST", "/api/remote/login", body={"username": "yamada", "password": "Lab-Yamada-2026!"})
tok = (jload(body) or {}).get("session_token")
if st != 200 or not tok:
    fail("login for yamada failed")

st, body, _ = req("GET", "/internal/files/2001", token=tok)
if st != 200 or "090-0000-0031" not in body:
    fail(f"expected sales role to read customer file 2001 on vulnerable main, got {st}")
st, body, _ = req("GET", "/internal/files/3001", token=tok)
if st != 200 or "090-0000-0012" not in body:
    fail(f"expected sales role to read HR file 3001 on vulnerable main, got {st}")
st, body, _ = req("GET", "/internal/customers/export", token=tok)
d = jload(body) or {}
if st != 200 or d.get("count") != 3 or "aya.watanabe@example.invalid" not in body:
    fail(f"expected sales role to export all 3 customers on vulnerable main, got {st}")

print("REPRODUCED Layer 2: role 'sales' read customer ledger, HR contacts and bulk-exported 3 customer records.")
PY

echo "=== [3] Layer 3: legacy maintenance entrance, direct backend port, SUPERUSER DB role ==="
python3 - <<'PY'
from labclient import req, jload, fail

st, body, _ = req("GET", "/legacy/remote-maint/download?share=customers", headers={"X-Maint-Key": "LAB-LEGACY-MAINT-KEY-0000"})
if st != 200 or "misaki.takahashi@example.invalid" not in body:
    fail(f"expected legacy maintenance entrance to return customer data on vulnerable main, got {st}")
print("REPRODUCED Layer 3a: legacy maintenance entrance returned the customer ledger with a fixed key.")
PY

direct_resp="$(curl -fsS -m 3 "http://127.0.0.1:${DIRECT_PORT}/ready" || true)"
if ! echo "$direct_resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-remote-access-lab" else 1)' 2>/dev/null; then
  echo "FAIL: expected direct backend port ${DIRECT_PORT} to serve jusnity-remote-access-lab" >&2
  exit 1
fi

is_super="$(docker compose exec -T api python3 -c 'import os,psycopg; c=psycopg.connect(os.environ["DATABASE_URL"]); print(c.execute("SELECT usesuper FROM pg_user WHERE usename=current_user").fetchone()[0])')"
if [[ "$is_super" != "True" ]]; then
  echo "FAIL: expected portal_app to be SUPERUSER on vulnerable main, got '${is_super}'" >&2
  exit 1
fi
echo "REPRODUCED Layer 3b: direct port ${DIRECT_PORT} is reachable and the app DB role is SUPERUSER."

echo "=== [4] Layer 4: no monitoring trail ==="
post_events="$(docker compose exec -T db psql -U postgres -d lab_remote -t -A -c "SELECT count(*) FROM remote_access_events;")"
if [[ "$post_events" != "$pre_events" ]]; then
  echo "FAIL: expected 0 new remote_access_events on vulnerable main (pre=${pre_events}, post=${post_events})" >&2
  exit 1
fi
echo "REPRODUCED Layer 4: logins, failures and data access left 0 rows in remote_access_events."
echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
