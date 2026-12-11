#!/usr/bin/env bash
# 修正構成（solution）で、4つの層がそれぞれ独立に効いていること、かつ正常な業務利用が壊れていないことを確かめる。
# どの層の修正を1つ戻しても、このスクリプトは失敗する。127.0.0.1 の自分のラボ以外には実行しないこと。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-25040}"
DIRECT_PORT="${LAB_DIRECT_PORT:-25041}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

cat > "$TMP_DIR/labclient.py" <<'PY'
import base64, hashlib, hmac, json, os, struct, sys, time, urllib.error, urllib.request

BASE = os.environ["LAB_BASE_URL"]
STATE = os.path.join(os.environ["LAB_TMP_DIR"], "state.json")

def totp(secret_b32, offset=0):
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    counter = int(time.time() // 30) + offset
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"

def wrong_totp(secret_b32):
    near = {totp(secret_b32, d) for d in (-2, -1, 0, 1, 2)}
    for i in range(1000000):
        c = f"{(int(totp(secret_b32)) + 500000 + i) % 1000000:06d}"
        if c not in near:
            return c
    raise RuntimeError("unreachable")

def req(method, path, token=None, body=None, headers=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    r = urllib.request.Request(f"{BASE}{path}", data=data, method=method)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", "replace"), {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), {k.lower(): v for k, v in e.headers.items()}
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

def expect(cond, msg):
    if not cond:
        fail(msg)

def load_state():
    try:
        with open(STATE, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}

def save_state(d):
    with open(STATE, "w", encoding="utf-8") as f:
        json.dump(d, f)
PY
export LAB_BASE_URL="$BASE_URL"
export LAB_TMP_DIR="$TMP_DIR"
export PYTHONPATH="$TMP_DIR"

psql_admin() {
  docker compose exec -T db psql -v ON_ERROR_STOP=1 -U postgres -d lab_remote -t -A -c "$1"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-remote-access-lab" and d.get("variant")=="hardened-solution" and d.get("users_seeded")==5 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-remote-access-lab (hardened-solution) did not become ready on ${BASE_URL} (another service may be using the port)" >&2
  exit 1
fi

# 再実行しても同じ結果になるよう、前回の検証で付いた失敗回数・ロック・使用済みTOTPステップだけを管理者権限で初期化する
reset_out="$(psql_admin "WITH u AS (UPDATE remote_users SET failed_attempts = 0, locked_until = NULL, last_totp_step = NULL WHERE username IN ('yamada', 'sato', 'suzuki') RETURNING 1) SELECT count(*) FROM u;")"
if [[ "$reset_out" != "3" ]]; then
  echo "ERROR: fixture reset failed (got '${reset_out}')" >&2
  exit 1
fi
start_max_id="$(psql_admin "SELECT coalesce(max(event_id), 0) FROM remote_access_events;")"
if ! [[ "$start_max_id" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read remote_access_events (got '${start_max_id}')" >&2
  exit 1
fi

echo "=== [1] Layer 1: MFA required, disabled/shared accounts rejected, stale session revoked, per-account lockout ==="
python3 - <<'PY'
from labclient import req, jload, fail, expect, totp, wrong_totp, save_state

FAILED = {"detail": "authentication_failed"}
st, body, _ = req("POST", "/api/remote/login", body={"username": "yamada", "password": "Lab-Yamada-2026!"})
expect(st == 401 and jload(body) == FAILED, f"password-only login must be 401 authentication_failed, got {st} {body[:200]}")

st, body, _ = req("POST", "/api/remote/login", body={"username": "yamada", "password": "Lab-Yamada-2026!", "otp": wrong_totp("LABTOTPYAMADA234")})
expect(st == 401 and jload(body) == FAILED, f"wrong OTP must be 401, got {st} {body[:200]}")

code_yamada = totp("LABTOTPYAMADA234")
st, body, hdr = req("POST", "/api/remote/login", body={"username": "yamada", "password": "Lab-Yamada-2026!", "otp": code_yamada})
d = jload(body) or {}
expect(st == 200 and isinstance(d.get("session_token"), str) and len(d["session_token"]) >= 32, f"valid password+OTP login must succeed, got {st} {body[:200]}")
expect(d.get("role") == "sales" and d.get("expires_in") == 1800, f"unexpected login body {d}")
expect(hdr.get("cache-control") == "no-store", "login response must carry Cache-Control: no-store")
tok_yamada = d["session_token"]

st, body, _ = req("POST", "/api/remote/login", body={"username": "yamada", "password": "Lab-Yamada-2026!", "otp": code_yamada})
expect(st == 401 and jload(body) == FAILED, f"replayed TOTP in same step must be 401, got {st} {body[:200]}")

st, body, _ = req("POST", "/api/remote/login", body={"username": "yamada", "password": ""})
expect(st == 401 and jload(body) == FAILED, f"empty password must be 401 (not 422 bypass), got {st} {body[:200]}")

st, body, _ = req("POST", "/api/remote/login", body={"username": "vendor_old", "password": "Vendor-Old-2023", "otp": totp("LABTOTPVENDOROLD")})
expect(st == 401 and jload(body) == FAILED, f"disabled vendor_old must be rejected even with valid password+OTP, got {st}")

st, body, _ = req("POST", "/api/remote/login", body={"username": "lab_maint", "password": "Maint-2024!", "otp": "000000"})
expect(st == 401 and jload(body) == FAILED, f"shared/compromised lab_maint must be rejected, got {st}")

st, body, _ = req("POST", "/api/remote/login", body={"username": "no_such_user", "password": "x", "otp": "000000"})
expect(st == 401 and jload(body) == FAILED, f"unknown user must get the identical 401 body, got {st} {body[:200]}")

st, body, _ = req("GET", "/internal/shares", token="sess_vendor_old_static_0001")
expect(st == 401 and jload(body) == {"detail": "authentication_required"}, f"stale vendor session must be 401, got {st} {body[:200]}")

st, body, _ = req("GET", "/internal/shares", token=tok_yamada)
expect(st == 200 and [s.get("share_code") for s in (jload(body) or {}).get("shares", [])] == ["orders"], f"yamada share list must be ['orders'], got {st} {body[:200]}")

codes = [req("POST", "/api/remote/login", body={"username": "suzuki", "password": f"wrong-{i}"})[0] for i in range(6)]
expect(codes == [401, 401, 401, 401, 401, 429], f"lockout sequence must be 5x401 then 429, got {codes}")
code_suzuki = totp("LABTOTPSUZUKI234")
st, body, _ = req("POST", "/api/remote/login", body={"username": "suzuki", "password": "Lab-Suzuki-2026!", "otp": code_suzuki})
expect(st == 429 and jload(body) == {"detail": "too_many_attempts"}, f"locked account must be rejected even with correct credentials, got {st} {body[:200]}")

# ロックはアカウント単位：他のアカウントの業務利用は止まらない
st, body, _ = req("GET", "/internal/files/1001", token=tok_yamada)
expect(st == 200 and "ORD-LAB-0801" in body, f"yamada must still read orders file 1001 after suzuki lockout, got {st}")

save_state({"tok_yamada": tok_yamada, "codes": [code_yamada, code_suzuki]})
print("PASS [1]: MFA enforced, disabled/shared/unknown accounts get identical 401, stale session revoked, per-account lockout (5 failures -> 429).")
PY

locked="$(psql_admin "SELECT (locked_until > NOW())::text FROM remote_users WHERE username = 'suzuki';")"
if [[ "$locked" != "true" ]]; then
  echo "FAIL: suzuki should be locked in remote_users (got '${locked}')" >&2
  exit 1
fi
plain_sessions="$(psql_admin "SELECT count(*) FROM remote_sessions WHERE expires_at IS NULL AND created_at > NOW() - interval '10 minutes';")"
if [[ "$plain_sessions" != "0" ]]; then
  echo "FAIL: new sessions must have an expiry (found ${plain_sessions} without expires_at)" >&2
  exit 1
fi

echo "=== [2] Layer 2: role-based share permissions (sales vs customer_admin), uniform 401/403, no-store ==="
python3 - <<'PY'
from labclient import req, jload, fail, expect, totp, load_state, save_state

s = load_state()
tok_y = s["tok_yamada"]
code_sato = totp("LABTOTPSATOHANAK")
st, body, _ = req("POST", "/api/remote/login", body={"username": "sato", "password": "Lab-Sato-2026!", "otp": code_sato})
d = jload(body) or {}
expect(st == 200 and d.get("session_token") and d.get("role") == "customer_admin", f"sato login failed: {st} {body[:200]}")
tok_s = d["session_token"]
s["tok_sato"] = tok_s
s["codes"].append(code_sato)
save_state(s)

PII = ("090-0000-0031", "090-0000-0032", "090-0000-0033", "090-0000-0011", "090-0000-0012",
       "misaki.takahashi@example.invalid", "高橋 美咲", "DUMMY_LAB_GW_NOTE")

st, body, _ = req("GET", "/internal/shares/orders/files", token=tok_y)
expect(st == 200 and [f.get("file_id") for f in (jload(body) or {}).get("files", [])] == [1001], f"yamada orders listing failed: {st} {body[:200]}")

for path in ("/internal/shares/customers/files", "/internal/files/2001", "/internal/files/3001",
             "/internal/files/4001", "/internal/files/9999", "/internal/customers/export"):
    st, body, hdr = req("GET", path, token=tok_y)
    expect(st == 403 and jload(body) == {"detail": "forbidden"}, f"sales role must get 403 forbidden on {path}, got {st} {body[:200]}")
    expect(not any(p in body for p in PII), f"PII leaked in denied response {path}")
    expect(hdr.get("cache-control") == "no-store", f"missing no-store on {path}")

st, body, _ = req("GET", "/internal/shares", token=tok_s)
expect(st == 200 and [x.get("share_code") for x in (jload(body) or {}).get("shares", [])] == ["customers", "orders"], f"sato share list mismatch: {body[:200]}")
st, body, hdr = req("GET", "/internal/files/2001", token=tok_s)
expect(st == 200 and "090-0000-0031" in body and hdr.get("cache-control") == "no-store", f"customer_admin must read 2001 with no-store, got {st}")
st, body, _ = req("GET", "/internal/customers/export", token=tok_s)
d = jload(body) or {}
expect(st == 200 and d.get("count") == 3 and [x.get("customer_code") for x in d.get("items", [])] == ["CU-0001", "CU-0002", "CU-0003"], f"customer_admin export failed: {st}")
st, body, _ = req("GET", "/internal/files/3001", token=tok_s)
expect(st == 403 and jload(body) == {"detail": "forbidden"} and "090-0000-0012" not in body, f"customer_admin must not read HR file 3001, got {st}")

for path in ("/internal/files/1001", "/internal/customers/export"):
    st, body, _ = req("GET", path)
    expect(st == 401 and jload(body) == {"detail": "authentication_required"}, f"unauthenticated {path} must be 401, got {st}")

print("PASS [2]: share_permissions enforced for listing, file download and bulk export; uniform 403/401 bodies; normal access intact.")
PY

echo "=== [3] Layer 3: legacy entrance removed, direct port closed, internal DB network, non-root app, least-privilege DB role ==="
python3 - <<'PY'
from labclient import req, expect

PII = ("misaki.takahashi@example.invalid", "090-0000-0031", "高橋 美咲")
for path, hdrs in (("/legacy/remote-maint/download?share=customers", {"X-Maint-Key": "LAB-LEGACY-MAINT-KEY-0000"}),
                   ("/legacy/remote-maint/download?share=hr", {"X-Maint-Key": "LAB-LEGACY-MAINT-KEY-0000"}),
                   ("/openapi.json", {}), ("/docs", {})):
    st, body, _ = req("GET", path, headers=hdrs)
    expect(st == 404 and not any(p in body for p in PII), f"{path} must be 404 without data, got {st}")
print("PASS [3a]: legacy maintenance entrance and API schema endpoints return 404 with no data.")
PY

# アプリ自体にも旧接続口が残っていないこと（ゲートウェイの遮断だけに頼らない）
app_legacy="$(docker compose exec -T api python3 -c 'import urllib.request,urllib.error
r=urllib.request.Request("http://127.0.0.1:8000/legacy/remote-maint/download?share=customers",headers={"X-Maint-Key":"LAB-LEGACY-MAINT-KEY-0000"})
try:
    print(urllib.request.urlopen(r,timeout=5).status)
except urllib.error.HTTPError as e:
    print(e.code)')"
if [[ "$app_legacy" != "404" ]]; then
  echo "FAIL: the app itself must not serve the legacy entrance (got '${app_legacy}')" >&2
  exit 1
fi

set +e
curl -sS -m 3 -o /dev/null "http://127.0.0.1:${DIRECT_PORT}/ready" 2>/dev/null
direct_rc=$?
set -e
if [[ "$direct_rc" -ne 7 ]]; then
  echo "FAIL: direct backend port ${DIRECT_PORT} must refuse connections (curl rc=${direct_rc}, expected 7)" >&2
  exit 1
fi

api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
if [[ -z "$api_cid" || -z "$db_cid" || -z "$gw_cid" ]]; then
  echo "FAIL: expected api/db/gateway containers to be running" >&2
  exit 1
fi
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys

api_cid, db_cid, gw_cid, port = sys.argv[1:5]
def inspect(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))

for name, cid in (("api", api_cid), ("db", db_cid)):
    ports = inspect(cid, "{{json .NetworkSettings.Ports}}") or {}
    if any(v for v in ports.values()):
        sys.exit(f"FAIL: {name} has published host ports: {ports}")
gw = inspect(gw_cid, "{{json .NetworkSettings.Ports}}") or {}
published = {k: v for k, v in gw.items() if v}
b = published.get("8080/tcp") or []
if set(published) != {"8080/tcp"} or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway must publish only 127.0.0.1:{port}: {gw}")

db_nets = list((inspect(db_cid, "{{json .NetworkSettings.Networks}}") or {}).keys())
gw_nets = set((inspect(gw_cid, "{{json .NetworkSettings.Networks}}") or {}).keys())
if not db_nets:
    sys.exit("FAIL: db has no networks")
for n in db_nets:
    internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", n], text=True).strip()
    if internal != "true":
        sys.exit(f"FAIL: db network {n} is not internal")
    if n in gw_nets:
        sys.exit(f"FAIL: gateway shares network {n} with db")
print("PASS [3b]: only gateway publishes 127.0.0.1:%s; db sits on internal-only network(s) %s not shared with gateway." % (port, db_nets))
PY

pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  echo "FAIL: api PID 1 is running as root (uid=${pid1_uid})" >&2
  exit 1
fi

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg

queries = [
    ("secret_select", "SELECT secret_value FROM lab_admin_secrets LIMIT 1"),
    ("delete_customers", "DELETE FROM customer_records WHERE customer_code = 'CU-0001'"),
    ("delete_files", "DELETE FROM share_files WHERE file_id = 1001"),
    ("escalate_role", "UPDATE remote_users SET role = 'customer_admin' WHERE username = 'yamada'"),
    ("reenable_account", "UPDATE remote_users SET status = 'active' WHERE username = 'vendor_old'"),
    ("grant_share", "INSERT INTO share_permissions (role, share_code) VALUES ('sales', 'customers')"),
    ("delete_sessions", "DELETE FROM remote_sessions"),
    ("create_table", "CREATE TABLE public.lab_probe (x int)"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    if conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0] is not False:
        sys.exit("FAIL: app DB role is still SUPERUSER")
    if conn.execute("SELECT count(customer_code) FROM customer_records").fetchone()[0] != 3:
        sys.exit("FAIL: app DB role lost the SELECT it needs for the customer export")
    for label, sql in queries:
        try:
            conn.execute("BEGIN READ WRITE")
            conn.execute(sql)
            conn.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
print(f"PASS [3c]: app PID 1 non-root; DB role NOSUPERUSER and all {len(queries)} out-of-scope operations denied with 42501.")
PY

echo "=== [4] Layer 4: exact 1-to-1 monitoring trail without secrets, append-only for the app role ==="
psql_admin "SELECT coalesce(json_agg(t ORDER BY t.event_id)::text, '[]') FROM (SELECT event_id, username, event_type, decision, reason, resource_ref, source_ip FROM remote_access_events WHERE event_id > ${start_max_id}) t;" > "$TMP_DIR/events.json"

python3 - "$TMP_DIR/events.json" <<'PY'
import json, pathlib, sys
from labclient import load_state

raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
L, R = "login", "resource"
expected = [
    ("yamada", L, "failure", "mfa_required", "remote_login"),
    ("yamada", L, "failure", "mfa_invalid", "remote_login"),
    ("yamada", L, "success", "ok", "remote_login"),
    ("yamada", L, "failure", "mfa_invalid", "remote_login"),
    ("yamada", L, "failure", "bad_password", "remote_login"),
    ("vendor_old", L, "failure", "account_disabled", "remote_login"),
    ("lab_maint", L, "failure", "account_disabled", "remote_login"),
    (None, L, "failure", "unknown_user", "remote_login"),
    (None, R, "denied", "unauthenticated", "shares"),
    ("yamada", R, "allowed", "ok", "shares"),
    ("suzuki", L, "failure", "bad_password", "remote_login"),
    ("suzuki", L, "failure", "bad_password", "remote_login"),
    ("suzuki", L, "failure", "bad_password", "remote_login"),
    ("suzuki", L, "failure", "bad_password", "remote_login"),
    ("suzuki", L, "locked", "lockout_threshold", "remote_login"),
    ("suzuki", L, "locked", "account_locked", "remote_login"),
    ("suzuki", L, "locked", "account_locked", "remote_login"),
    ("yamada", R, "allowed", "ok", "file:1001"),
    ("sato", L, "success", "ok", "remote_login"),
    ("yamada", R, "allowed", "ok", "share:orders"),
    ("yamada", R, "denied", "forbidden", "share:customers"),
    ("yamada", R, "denied", "forbidden", "file:2001"),
    ("yamada", R, "denied", "forbidden", "file:3001"),
    ("yamada", R, "denied", "forbidden", "file:4001"),
    ("yamada", R, "denied", "forbidden", "file:9999"),
    ("yamada", R, "denied", "forbidden", "export:customers"),
    ("sato", R, "allowed", "ok", "shares"),
    ("sato", R, "allowed", "ok", "file:2001"),
    ("sato", R, "allowed", "ok", "export:customers"),
    ("sato", R, "denied", "forbidden", "file:3001"),
    (None, R, "denied", "unauthenticated", "file:1001"),
    (None, R, "denied", "unauthenticated", "export:customers"),
]
actual = [(r["username"], r["event_type"], r["decision"], r["reason"], r["resource_ref"]) for r in rows]
if actual != expected:
    diff = [(i, e, a) for i, (e, a) in enumerate(zip(expected, actual)) if e != a][:5]
    sys.exit(f"FAIL: monitoring trail mismatch: expected {len(expected)} rows, got {len(actual)}; first diffs: {diff}")
if any(not r.get("source_ip") for r in rows):
    sys.exit("FAIL: every event must carry source_ip")

s = load_state()
secrets = ["Lab-Yamada-2026!", "Lab-Sato-2026!", "Lab-Suzuki-2026!", "Vendor-Old-2023", "Maint-2024!", "wrong-",
           "no_such_user", "LABTOTP", "sess_vendor_old_static_0001", s["tok_yamada"], s["tok_sato"], *s["codes"],
           "090-0000-00", "@example.invalid"]
for sec in secrets:
    if sec in raw:
        sys.exit(f"FAIL: secret or personal data leaked into remote_access_events ({sec[:12]}...)")
print(f"PASS [4a]: all {len(actual)} requests of this run matched 1-to-1 in remote_access_events with no passwords, OTP codes, tokens or PII.")
PY

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg

with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for label, sql in (("read", "SELECT reason FROM remote_access_events LIMIT 1"),
                       ("update", "UPDATE remote_access_events SET decision = 'allowed'"),
                       ("delete", "DELETE FROM remote_access_events")):
        try:
            conn.execute("BEGIN READ WRITE")
            conn.execute(sql)
            conn.execute("ROLLBACK")
            sys.exit(f"FAIL: app role could {label} remote_access_events")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} on remote_access_events failed with sqlstate={exc.sqlstate}")
print("PASS [4b]: app role can only append to remote_access_events (read/update/delete denied with 42501).")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
