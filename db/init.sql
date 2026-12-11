-- 外部接続ポータル演習用の架空データ（実在の組織・人物・製品とは無関係）
-- 脆弱構成（main）：アプリ接続ロールが SUPERUSER、権限表・アカウント状態・多要素の設定はあるが使われていない

CREATE ROLE portal_app WITH LOGIN SUPERUSER PASSWORD 'portal_app_demo_pass';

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
    locked_until TIMESTAMPTZ
);

-- パスワード（教材用・架空）
--   yamada     : Lab-Yamada-2026!  （営業・在籍）
--   sato       : Lab-Sato-2026!    （顧客管理担当・在籍）
--   suzuki     : Lab-Suzuki-2026!  （営業・在籍）
--   vendor_old : Vendor-Old-2023   （委託先の旧保守アカウント・契約終了で無効化済みのはず）
--   lab_maint  : Maint-2024!       （共用の保守アカウント・パスワード流出済みの想定）
INSERT INTO remote_users (user_id, username, display_name, role, status, is_shared, credential_compromised, password_hash, totp_secret) VALUES
    (1, 'yamada', '山田 太郎', 'sales', 'active', FALSE, FALSE,
     'pbkdf2_sha256$60000$a1b2c3d4e5f60718$3d151dad4b95421b692d24230bdef8c8461f8f6ef6bac2aa20ccd039658fc0ce', 'LABTOTPYAMADA234'),
    (2, 'sato', '佐藤 花子', 'customer_admin', 'active', FALSE, FALSE,
     'pbkdf2_sha256$60000$b2c3d4e5f6071829$4a95c60a2d1fc3c8cec05a26b80eadc2c344e86e29b6a5a3711b33d3c74b6db2', 'LABTOTPSATOHANAK'),
    (3, 'suzuki', '鈴木 一郎', 'sales', 'active', FALSE, FALSE,
     'pbkdf2_sha256$60000$c3d4e5f60718293a$9348eeae80d27ad6dfde239621016c795c338f89dfc950d9e249ccbeff3772e4', 'LABTOTPSUZUKI234'),
    (4, 'vendor_old', '田中 次郎（委託先・契約終了）', 'maint', 'disabled', FALSE, FALSE,
     'pbkdf2_sha256$60000$d4e5f60718293a4b$166a35975b4eb91b70f7c896ff67c3e5ee550dd1556f9bd91441dd8023372737', 'LABTOTPVENDOROLD'),
    (5, 'lab_maint', '共用保守アカウント', 'maint', 'active', TRUE, TRUE,
     'pbkdf2_sha256$60000$e5f60718293a4b5c$e8e6bda39bd8946580a1a3626cde5f7836eb40bfcb90a62d7a5bc64569849770', NULL);

-- 接続セッション（main は平文トークン・有効期限なし）
CREATE TABLE remote_sessions (
    session_token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES remote_users(user_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ
);

-- 契約終了した委託先アカウントのセッションが切り離されずに残っている
INSERT INTO remote_sessions (session_token, user_id, created_at, expires_at) VALUES
    ('sess_vendor_old_static_0001', 4, '2026-03-31T18:00:00+09:00', NULL);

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

-- 役割ごとに使ってよい共有（main では定義だけあって参照されていない）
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

-- 外部接続の監視記録（main では作ってあるだけで何も記録されない）
CREATE TABLE remote_access_events (
    event_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    username TEXT,
    event_type TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason TEXT NOT NULL,
    resource_ref TEXT NOT NULL,
    source_ip TEXT
);

-- 内部の秘密値（アプリから読めてはいけない）
CREATE TABLE lab_admin_secrets (
    secret_key TEXT PRIMARY KEY,
    secret_value TEXT NOT NULL
);

INSERT INTO lab_admin_secrets (secret_key, secret_value) VALUES
    ('gateway_admin_password', 'DUMMY_LAB_GW_ADMIN_SECRET_DO_NOT_EXPOSE');
