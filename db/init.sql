-- 外部接続ポータル演習用の架空データ（実在の組織・人物・製品とは無関係）
-- 修正構成（solution）：アプリ接続ロールは最小権限、共用・流出アカウントは切り離し、セッションはハッシュで保持

CREATE ROLE portal_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD 'portal_app_demo_pass';

-- 外部接続（リモートアクセス）用アカウント
CREATE TABLE remote_users (
    user_id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
    is_shared BOOLEAN NOT NULL DEFAULT FALSE,
    credential_compromised BOOLEAN NOT NULL DEFAULT FALSE,
    password_hash TEXT NOT NULL,
    totp_secret TEXT,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    last_totp_step BIGINT
);

-- パスワード（教材用・架空）
--   yamada     : Lab-Yamada-2026!  （営業・在籍）
--   sato       : Lab-Sato-2026!    （顧客管理担当・在籍）
--   suzuki     : Lab-Suzuki-2026!  （営業・在籍）
--   vendor_old : Vendor-Old-2023   （委託先の旧保守アカウント・契約終了で無効化済みのはず）
--   lab_maint  : Maint-2024!       （共用の保守アカウント・パスワード流出済みの想定。solution では切り離し済み）
INSERT INTO remote_users (user_id, username, display_name, role, status, is_shared, credential_compromised, password_hash, totp_secret) VALUES
    (1, 'yamada', '山田 太郎', 'sales', 'active', FALSE, FALSE,
     'pbkdf2_sha256$60000$a1b2c3d4e5f60718$3d151dad4b95421b692d24230bdef8c8461f8f6ef6bac2aa20ccd039658fc0ce', 'LABTOTPYAMADA234'),
    (2, 'sato', '佐藤 花子', 'customer_admin', 'active', FALSE, FALSE,
     'pbkdf2_sha256$60000$b2c3d4e5f6071829$4a95c60a2d1fc3c8cec05a26b80eadc2c344e86e29b6a5a3711b33d3c74b6db2', 'LABTOTPSATOHANAK'),
    (3, 'suzuki', '鈴木 一郎', 'sales', 'active', FALSE, FALSE,
     'pbkdf2_sha256$60000$c3d4e5f60718293a$9348eeae80d27ad6dfde239621016c795c338f89dfc950d9e249ccbeff3772e4', 'LABTOTPSUZUKI234'),
    (4, 'vendor_old', '田中 次郎（委託先・契約終了）', 'maint', 'disabled', FALSE, FALSE,
     'pbkdf2_sha256$60000$d4e5f60718293a4b$166a35975b4eb91b70f7c896ff67c3e5ee550dd1556f9bd91441dd8023372737', 'LABTOTPVENDOROLD'),
    (5, 'lab_maint', '共用保守アカウント', 'maint', 'disabled', TRUE, TRUE,
     'pbkdf2_sha256$60000$e5f60718293a4b5c$e8e6bda39bd8946580a1a3626cde5f7836eb40bfcb90a62d7a5bc64569849770', NULL);

-- 接続セッション（トークンは SHA-256 で保持し、有効期限を必須で確認する）
CREATE TABLE remote_sessions (
    token_sha256 TEXT PRIMARY KEY CHECK (char_length(token_sha256) = 64),
    user_id INTEGER NOT NULL REFERENCES remote_users(user_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ
);

-- 契約終了した委託先アカウントの古いセッション（有効期限なし）。アプリ側でアカウント状態と期限を確認して拒否する
INSERT INTO remote_sessions (token_sha256, user_id, created_at, expires_at) VALUES
    ('0f85d95dff32f62ee89d865c8728996c0f113c26244b4e84a6a46dbc73e3f2f9', 4, '2026-03-31T18:00:00+09:00', NULL);

-- 社内ファイル共有（接続後に見える社内サーバーの模型）
CREATE TABLE file_shares (
    share_code TEXT PRIMARY KEY,
    title TEXT NOT NULL
);

INSERT INTO file_shares (share_code, title) VALUES
    ('orders', '受注・出荷予定'),
    ('customers', '顧客台帳'),
    ('hr', '従業員連絡先'),
    ('device_config', '外部接続装置の設定控え');

-- 役割ごとに使ってよい共有（アプリがすべての社内共有の取得で参照する）
CREATE TABLE share_permissions (
    role TEXT NOT NULL,
    share_code TEXT NOT NULL REFERENCES file_shares(share_code),
    PRIMARY KEY (role, share_code)
);

INSERT INTO share_permissions (role, share_code) VALUES
    ('sales', 'orders'),
    ('customer_admin', 'orders'),
    ('customer_admin', 'customers'),
    ('hr_admin', 'hr'),
    ('maint', 'device_config');

CREATE TABLE share_files (
    file_id INTEGER PRIMARY KEY,
    share_code TEXT NOT NULL REFERENCES file_shares(share_code),
    file_name TEXT NOT NULL,
    content_text TEXT NOT NULL
);

INSERT INTO share_files (file_id, share_code, file_name, content_text) VALUES
    (1001, 'orders', 'order_schedule_dummy.txt', '【架空】受注・出荷予定 ORD-LAB-0801 サンプル部品A 100個 出荷予定 2026-08-05'),
    (2001, 'customers', 'customer_list_dummy.csv', '【架空顧客台帳】高橋 美咲,090-0000-0031,misaki.takahashi@example.invalid,東京都サンプル区1-1 / 伊藤 健太,090-0000-0032,kenta.ito@example.invalid,東京都サンプル区2-2'),
    (3001, 'hr', 'employee_contacts_dummy.csv', '【架空従業員連絡先】山田 太郎,090-0000-0011 / 佐藤 花子,090-0000-0012'),
    (4001, 'device_config', 'remote_gateway_note_dummy.txt', '【架空設定控え】外部接続装置 管理画面パスワード=DUMMY_LAB_GW_NOTE');

-- 顧客台帳の元データ（一括エクスポートの対象）
CREATE TABLE customer_records (
    customer_code TEXT PRIMARY KEY,
    full_name TEXT NOT NULL,
    phone TEXT NOT NULL,
    email TEXT NOT NULL,
    address TEXT NOT NULL
);

INSERT INTO customer_records (customer_code, full_name, phone, email, address) VALUES
    ('CU-0001', '高橋 美咲', '090-0000-0031', 'misaki.takahashi@example.invalid', '東京都サンプル区1-1'),
    ('CU-0002', '伊藤 健太', '090-0000-0032', 'kenta.ito@example.invalid', '東京都サンプル区2-2'),
    ('CU-0003', '渡辺 彩', '090-0000-0033', 'aya.watanabe@example.invalid', '東京都サンプル区3-3');

-- 外部接続の監視記録（パスワード・ワンタイムコード・セッショントークンは書かない）
CREATE TABLE remote_access_events (
    event_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    username TEXT CHECK (username IS NULL OR char_length(username) <= 64),
    event_type TEXT NOT NULL CHECK (event_type IN ('login', 'resource')),
    decision TEXT NOT NULL CHECK (decision IN ('success', 'failure', 'locked', 'allowed', 'denied')),
    reason TEXT NOT NULL CHECK (reason IN ('ok', 'unknown_user', 'account_disabled', 'bad_password', 'mfa_not_enrolled',
                                           'mfa_required', 'mfa_invalid', 'lockout_threshold', 'account_locked',
                                           'unauthenticated', 'forbidden')),
    resource_ref TEXT NOT NULL CHECK (char_length(resource_ref) BETWEEN 1 AND 120),
    source_ip TEXT CHECK (source_ip IS NULL OR char_length(source_ip) <= 64)
);

-- 内部の秘密値（アプリから読めてはいけない）
CREATE TABLE lab_admin_secrets (
    secret_key TEXT PRIMARY KEY,
    secret_value TEXT NOT NULL
);

INSERT INTO lab_admin_secrets (secret_key, secret_value) VALUES
    ('gateway_admin_password', 'DUMMY_LAB_GW_ADMIN_SECRET_DO_NOT_EXPOSE');

-- 最小権限：PUBLIC の既定権限を外し、アプリに必要な列と操作だけを与える
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO portal_app;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;

GRANT SELECT (user_id, username, role, status, is_shared, credential_compromised, password_hash, totp_secret, failed_attempts, locked_until, last_totp_step)
    ON remote_users TO portal_app;
GRANT UPDATE (failed_attempts, locked_until, last_totp_step) ON remote_users TO portal_app;
GRANT SELECT (token_sha256, user_id, expires_at), INSERT (token_sha256, user_id, expires_at) ON remote_sessions TO portal_app;
GRANT SELECT (share_code, title) ON file_shares TO portal_app;
GRANT SELECT (role, share_code) ON share_permissions TO portal_app;
GRANT SELECT (file_id, share_code, file_name, content_text) ON share_files TO portal_app;
GRANT SELECT (customer_code, full_name, phone, email, address) ON customer_records TO portal_app;

-- 監視記録は追記（INSERT）のみ。アプリロールからの閲覧・改ざん・削除は拒否する
GRANT INSERT (username, event_type, decision, reason, resource_ref, source_ip) ON remote_access_events TO portal_app;
GRANT USAGE ON SEQUENCE remote_access_events_event_id_seq TO portal_app;
-- lab_admin_secrets には何も与えない
