from __future__ import annotations

import hashlib
import hmac
import re
import sqlite3
import secrets
from contextlib import closing
from datetime import date, datetime
from pathlib import Path
from typing import Any


DB_PATH = Path(__file__).with_name("creator_library.db")

BRAND_MIR = "MIR"
BRAND_OKUYOSHI = "OKUYOSHI"
VALID_BRANDS = (BRAND_MIR, BRAND_OKUYOSHI)

ROLE_BOSS = "boss"
ROLE_EMPLOYEE = "employee"
VALID_USER_ROLES = (ROLE_BOSS, ROLE_EMPLOYEE)
DEFAULT_USERS = (
    ("MOMOBOSS", "BOSS123", ROLE_BOSS, "MOMO BOSS"),
    ("MOMOBD01", "BD01", ROLE_EMPLOYEE, "BD01-吕文健"),
    ("MOMOBD02", "BD02", ROLE_EMPLOYEE, "BD02-喻祖龙"),
)

STAGE_FOLLOWING_UP = "跟进中"
STAGE_CONNECTED = "已建联"
STAGE_SAMPLE_REQUEST = "样品申请"
VALID_STAGES = (STAGE_FOLLOWING_UP, STAGE_CONNECTED, STAGE_SAMPLE_REQUEST)

SAMPLE_STATUS_REVIEW = "待审核"
SAMPLE_STATUS_APPROVED = "已同意"
SAMPLE_STATUS_REJECTED = "已拒绝"
SAMPLE_STATUS_PENDING_SHIPMENT = "待发货"
SAMPLE_STATUS_SHIPPED = "已发货"
SAMPLE_STATUS_PROCESSING = "处理中"
SAMPLE_STATUS_DONE = "已完成"
SAMPLE_STATUS_CANCELLED = "已取消"
VALID_SAMPLE_STATUSES = (
    SAMPLE_STATUS_REVIEW,
    SAMPLE_STATUS_APPROVED,
    SAMPLE_STATUS_REJECTED,
    SAMPLE_STATUS_PENDING_SHIPMENT,
    SAMPLE_STATUS_SHIPPED,
    SAMPLE_STATUS_PROCESSING,
    SAMPLE_STATUS_DONE,
    SAMPLE_STATUS_CANCELLED,
)

COOPERATION_TYPE_EMPTY = "未填写"
COOPERATION_TYPE_PUBLIC = "公开合作"
COOPERATION_TYPE_DIRECT = "定向合作"
COOPERATION_TYPE_AGENCY = "机构"
COOPERATION_TYPE_OTHER = "其他"
VALID_COOPERATION_TYPES = (
    COOPERATION_TYPE_EMPTY,
    COOPERATION_TYPE_PUBLIC,
    COOPERATION_TYPE_DIRECT,
    COOPERATION_TYPE_AGENCY,
    COOPERATION_TYPE_OTHER,
)

FOLLOW_UP_STATUS_PENDING = "待跟进"
FOLLOW_UP_STATUS_NO_REPLY = "未回复"
FOLLOW_UP_STATUS_REPLIED = "已回复"
FOLLOW_UP_STATUS_INTERESTED = "有兴趣"
FOLLOW_UP_STATUS_QUOTE = "要报价"
FOLLOW_UP_STATUS_SAMPLE = "要样品"
FOLLOW_UP_STATUS_SAMPLE_SENT = "已寄样"
FOLLOW_UP_STATUS_WAITING_VIDEO = "待发视频"
FOLLOW_UP_STATUS_REJECTED = "拒绝"
FOLLOW_UP_STATUS_PAUSED = "已暂停"
FOLLOW_UP_STATUS_DONE = "已完成"
VALID_FOLLOW_UP_STATUSES = (
    FOLLOW_UP_STATUS_PENDING,
    FOLLOW_UP_STATUS_NO_REPLY,
    FOLLOW_UP_STATUS_REPLIED,
    FOLLOW_UP_STATUS_INTERESTED,
    FOLLOW_UP_STATUS_QUOTE,
    FOLLOW_UP_STATUS_SAMPLE,
    FOLLOW_UP_STATUS_SAMPLE_SENT,
    FOLLOW_UP_STATUS_WAITING_VIDEO,
    FOLLOW_UP_STATUS_REJECTED,
    FOLLOW_UP_STATUS_PAUSED,
    FOLLOW_UP_STATUS_DONE,
)

FOLLOW_UP_PRIORITY_LOW = "低"
FOLLOW_UP_PRIORITY_NORMAL = "普通"
FOLLOW_UP_PRIORITY_HIGH = "高"
VALID_FOLLOW_UP_PRIORITIES = (
    FOLLOW_UP_PRIORITY_LOW,
    FOLLOW_UP_PRIORITY_NORMAL,
    FOLLOW_UP_PRIORITY_HIGH,
)

CREATOR_FIELDS = (
    "name",
    "platform",
    "account",
    "profile_url",
    "contact_method",
    "contact_value",
    "category",
    "country_or_region",
    "custom_group",
    "is_hidden",
    "followers",
    "star_rating",
    "gmv_range",
    "expected_publish_rate",
    "avg_video_views",
    "sample_status",
    "cooperation_type",
    "sample_product",
    "connected_at",
    "sample_product_id",
    "sample_product_sku",
    "sample_commission",
    "sample_valid_remaining",
    "sample_sort_index",
    "cooperation_stage",
    "platform_status",
    "progress_synced_at",
    "progress_alert",
    "follow_up_status",
    "next_follow_up_at",
    "last_follow_up_at",
    "follow_up_priority",
    "order_notes",
    "notes",
)


SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('boss', 'employee')),
    display_name TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS creators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    brand TEXT NOT NULL DEFAULT 'MIR'
        CHECK (brand IN ('MIR', 'OKUYOSHI')),
    stage TEXT NOT NULL DEFAULT '跟进中'
        CHECK (stage IN ('跟进中', '已建联', '样品申请')),
    name TEXT,
    platform TEXT,
    account TEXT,
    profile_url TEXT,
    contact_method TEXT,
    contact_value TEXT,
    category TEXT,
    country_or_region TEXT,
    custom_group TEXT,
    is_hidden INTEGER NOT NULL DEFAULT 0,
    followers INTEGER,
    star_rating INTEGER CHECK (star_rating IS NULL OR star_rating BETWEEN 1 AND 5),
    gmv_range TEXT,
    expected_publish_rate TEXT,
    avg_video_views INTEGER,
    sample_status TEXT NOT NULL DEFAULT '待审核',
    cooperation_type TEXT NOT NULL DEFAULT '未填写',
    sample_product TEXT,
    connected_at TEXT,
    sample_product_id TEXT,
    sample_product_sku TEXT,
    sample_commission TEXT,
    sample_valid_remaining TEXT,
    sample_sort_index INTEGER,
    cooperation_stage TEXT,
    platform_status TEXT,
    progress_synced_at TEXT,
    progress_alert TEXT,
    assigned_bd_user_id INTEGER REFERENCES users(id),
    sample_decision_by_user_id INTEGER REFERENCES users(id),
    sample_decision_at TEXT,
    follow_up_status TEXT NOT NULL DEFAULT '待跟进',
    next_follow_up_at TEXT,
    last_follow_up_at TEXT,
    follow_up_priority TEXT NOT NULL DEFAULT '普通',
    order_notes TEXT,
    notes TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS follow_up_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    creator_id INTEGER NOT NULL REFERENCES creators(id) ON DELETE CASCADE,
    bd_user_id INTEGER NOT NULL REFERENCES users(id),
    contact_method TEXT NOT NULL,
    result TEXT NOT NULL,
    note TEXT,
    next_follow_up_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS creator_order_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    creator_id INTEGER NOT NULL REFERENCES creators(id) ON DELETE CASCADE,
    recorded_by_user_id INTEGER NOT NULL REFERENCES users(id),
    order_date TEXT NOT NULL,
    order_count INTEGER NOT NULL DEFAULT 1 CHECK (order_count >= 1),
    order_amount REAL CHECK (order_amount IS NULL OR order_amount >= 0),
    currency TEXT NOT NULL DEFAULT 'JPY',
    note TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS creator_connected_products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    creator_id INTEGER NOT NULL REFERENCES creators(id) ON DELETE CASCADE,
    recorded_by_user_id INTEGER REFERENCES users(id),
    product_name TEXT NOT NULL DEFAULT '',
    connected_at TEXT,
    note TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    creator_id INTEGER REFERENCES creators(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT,
    read_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS ai_model_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    provider TEXT NOT NULL DEFAULT 'openai',
    base_url TEXT NOT NULL DEFAULT 'https://api.openai.com/v1',
    model TEXT NOT NULL DEFAULT 'gpt-5.4-mini',
    api_key TEXT,
    temperature REAL NOT NULL DEFAULT 0.2,
    enabled INTEGER NOT NULL DEFAULT 0,
    updated_by_user_id INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS custom_groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    brand TEXT NOT NULL CHECK (brand IN ('MIR', 'OKUYOSHI')),
    name TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (brand, name)
);

CREATE INDEX IF NOT EXISTS idx_creators_stage ON creators(stage);
CREATE INDEX IF NOT EXISTS idx_creators_brand_group ON creators(brand, custom_group);
CREATE INDEX IF NOT EXISTS idx_creators_platform_account ON creators(platform, account);
CREATE INDEX IF NOT EXISTS idx_follow_up_logs_creator ON follow_up_logs(creator_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_creator_order_records_creator ON creator_order_records(creator_id, order_date DESC, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_creator_connected_products_creator ON creator_connected_products(creator_id, connected_at DESC, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_user_read ON notifications(user_id, read_at, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_custom_groups_brand ON custom_groups(brand, name);

CREATE TRIGGER IF NOT EXISTS trg_creators_updated_at
AFTER UPDATE ON creators
FOR EACH ROW
BEGIN
    UPDATE creators SET updated_at = CURRENT_TIMESTAMP WHERE id = OLD.id;
END;

CREATE VIEW IF NOT EXISTS "跟进中" AS
SELECT
    id,
    brand,
    name,
    platform,
    account,
    profile_url,
    contact_method,
    contact_value,
    category,
    country_or_region,
    custom_group,
    is_hidden,
    followers,
    gmv_range,
    expected_publish_rate,
    avg_video_views,
    sample_status,
    cooperation_type,
    sample_product,
    connected_at,
    sample_product_id,
    sample_product_sku,
    sample_commission,
    sample_valid_remaining,
    sample_sort_index,
    cooperation_stage,
    platform_status,
    progress_synced_at,
    progress_alert,
    assigned_bd_user_id,
    sample_decision_by_user_id,
    sample_decision_at,
    order_notes,
    notes,
    created_at,
    updated_at
FROM creators
WHERE stage = '跟进中';

CREATE VIEW IF NOT EXISTS "已建联" AS
SELECT
    id,
    brand,
    name,
    platform,
    account,
    profile_url,
    contact_method,
    contact_value,
    category,
    country_or_region,
    custom_group,
    is_hidden,
    followers,
    gmv_range,
    expected_publish_rate,
    avg_video_views,
    sample_status,
    cooperation_type,
    sample_product,
    connected_at,
    sample_product_id,
    sample_product_sku,
    sample_commission,
    sample_valid_remaining,
    sample_sort_index,
    cooperation_stage,
    platform_status,
    progress_synced_at,
    progress_alert,
    assigned_bd_user_id,
    sample_decision_by_user_id,
    sample_decision_at,
    order_notes,
    notes,
    created_at,
    updated_at
FROM creators
WHERE stage = '已建联';

CREATE VIEW IF NOT EXISTS "样品申请" AS
SELECT
    id,
    brand,
    name,
    platform,
    account,
    profile_url,
    contact_method,
    contact_value,
    category,
    country_or_region,
    custom_group,
    is_hidden,
    followers,
    gmv_range,
    expected_publish_rate,
    avg_video_views,
    sample_status,
    cooperation_type,
    sample_product,
    connected_at,
    sample_product_id,
    sample_product_sku,
    sample_commission,
    sample_valid_remaining,
    sample_sort_index,
    cooperation_stage,
    platform_status,
    progress_synced_at,
    progress_alert,
    assigned_bd_user_id,
    sample_decision_by_user_id,
    sample_decision_at,
    order_notes,
    notes,
    created_at,
    updated_at
FROM creators
WHERE stage = '样品申请';
"""


def connect(db_path: Path | str = DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_creator_library(db_path: Path | str = DB_PATH) -> Path:
    db_path = Path(db_path)
    with closing(connect(db_path)) as conn, conn:
        conn.executescript(SCHEMA_SQL)
        if not _creator_table_supports_stage(conn, STAGE_SAMPLE_REQUEST):
            _rebuild_creators_table(conn)
            conn.executescript(SCHEMA_SQL)
        _ensure_creator_columns(conn)
        _ensure_default_users(conn)
        _refresh_views(conn)
    return db_path


def _creator_table_has_column(conn: sqlite3.Connection, column: str) -> bool:
    return any(row["name"] == column for row in conn.execute("PRAGMA table_info(creators)"))


def _ensure_creator_columns(conn: sqlite3.Connection) -> None:
    if not _creator_table_has_column(conn, "brand"):
        conn.execute("ALTER TABLE creators ADD COLUMN brand TEXT NOT NULL DEFAULT 'MIR'")
    if not _creator_table_has_column(conn, "gmv_range"):
        conn.execute("ALTER TABLE creators ADD COLUMN gmv_range TEXT")
    if not _creator_table_has_column(conn, "expected_publish_rate"):
        conn.execute("ALTER TABLE creators ADD COLUMN expected_publish_rate TEXT")
    if not _creator_table_has_column(conn, "avg_video_views"):
        conn.execute("ALTER TABLE creators ADD COLUMN avg_video_views INTEGER")
    if not _creator_table_has_column(conn, "sample_status"):
        conn.execute("ALTER TABLE creators ADD COLUMN sample_status TEXT NOT NULL DEFAULT '待审核'")
    if not _creator_table_has_column(conn, "cooperation_type"):
        conn.execute("ALTER TABLE creators ADD COLUMN cooperation_type TEXT NOT NULL DEFAULT '未填写'")
    if not _creator_table_has_column(conn, "sample_product"):
        conn.execute("ALTER TABLE creators ADD COLUMN sample_product TEXT")
    if not _creator_table_has_column(conn, "connected_at"):
        conn.execute("ALTER TABLE creators ADD COLUMN connected_at TEXT")
    if not _creator_table_has_column(conn, "sample_product_id"):
        conn.execute("ALTER TABLE creators ADD COLUMN sample_product_id TEXT")
    if not _creator_table_has_column(conn, "sample_product_sku"):
        conn.execute("ALTER TABLE creators ADD COLUMN sample_product_sku TEXT")
    if not _creator_table_has_column(conn, "sample_commission"):
        conn.execute("ALTER TABLE creators ADD COLUMN sample_commission TEXT")
    if not _creator_table_has_column(conn, "sample_valid_remaining"):
        conn.execute("ALTER TABLE creators ADD COLUMN sample_valid_remaining TEXT")
    if not _creator_table_has_column(conn, "sample_sort_index"):
        conn.execute("ALTER TABLE creators ADD COLUMN sample_sort_index INTEGER")
    if not _creator_table_has_column(conn, "custom_group"):
        conn.execute("ALTER TABLE creators ADD COLUMN custom_group TEXT")
    if not _creator_table_has_column(conn, "is_hidden"):
        conn.execute("ALTER TABLE creators ADD COLUMN is_hidden INTEGER NOT NULL DEFAULT 0")
    if not _creator_table_has_column(conn, "cooperation_stage"):
        conn.execute("ALTER TABLE creators ADD COLUMN cooperation_stage TEXT")
    if not _creator_table_has_column(conn, "platform_status"):
        conn.execute("ALTER TABLE creators ADD COLUMN platform_status TEXT")
    if not _creator_table_has_column(conn, "progress_synced_at"):
        conn.execute("ALTER TABLE creators ADD COLUMN progress_synced_at TEXT")
    if not _creator_table_has_column(conn, "progress_alert"):
        conn.execute("ALTER TABLE creators ADD COLUMN progress_alert TEXT")
    if not _creator_table_has_column(conn, "assigned_bd_user_id"):
        conn.execute("ALTER TABLE creators ADD COLUMN assigned_bd_user_id INTEGER REFERENCES users(id)")
    if not _creator_table_has_column(conn, "sample_decision_by_user_id"):
        conn.execute("ALTER TABLE creators ADD COLUMN sample_decision_by_user_id INTEGER REFERENCES users(id)")
    if not _creator_table_has_column(conn, "sample_decision_at"):
        conn.execute("ALTER TABLE creators ADD COLUMN sample_decision_at TEXT")
    if not _creator_table_has_column(conn, "star_rating"):
        conn.execute("ALTER TABLE creators ADD COLUMN star_rating INTEGER CHECK (star_rating IS NULL OR star_rating BETWEEN 1 AND 5)")
    if not _creator_table_has_column(conn, "follow_up_status"):
        conn.execute("ALTER TABLE creators ADD COLUMN follow_up_status TEXT NOT NULL DEFAULT '待跟进'")
    if not _creator_table_has_column(conn, "next_follow_up_at"):
        conn.execute("ALTER TABLE creators ADD COLUMN next_follow_up_at TEXT")
    if not _creator_table_has_column(conn, "last_follow_up_at"):
        conn.execute("ALTER TABLE creators ADD COLUMN last_follow_up_at TEXT")
    if not _creator_table_has_column(conn, "follow_up_priority"):
        conn.execute("ALTER TABLE creators ADD COLUMN follow_up_priority TEXT NOT NULL DEFAULT '普通'")
    if not _creator_table_has_column(conn, "order_notes"):
        conn.execute("ALTER TABLE creators ADD COLUMN order_notes TEXT")
    conn.execute("UPDATE creators SET brand = ? WHERE brand IS NULL OR brand = ''", (BRAND_MIR,))
    conn.execute(
        "UPDATE creators SET sample_status = ? WHERE sample_status IS NULL OR sample_status = ''",
        (SAMPLE_STATUS_REVIEW,),
    )
    conn.execute(
        "UPDATE creators SET cooperation_type = ? WHERE cooperation_type IS NULL OR cooperation_type = ''",
        (COOPERATION_TYPE_EMPTY,),
    )
    conn.execute(
        "UPDATE creators SET follow_up_status = ? WHERE follow_up_status IS NULL OR follow_up_status = ''",
        (FOLLOW_UP_STATUS_PENDING,),
    )
    conn.execute(
        "UPDATE creators SET follow_up_priority = ? WHERE follow_up_priority IS NULL OR follow_up_priority = ''",
        (FOLLOW_UP_PRIORITY_NORMAL,),
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_creators_assigned_bd ON creators(assigned_bd_user_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_creators_next_follow_up ON creators(next_follow_up_at)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_creators_brand_group ON creators(brand, custom_group)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_creators_hidden ON creators(brand, is_hidden)")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS creator_order_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            creator_id INTEGER NOT NULL REFERENCES creators(id) ON DELETE CASCADE,
            recorded_by_user_id INTEGER NOT NULL REFERENCES users(id),
            order_date TEXT NOT NULL,
            order_count INTEGER NOT NULL DEFAULT 1 CHECK (order_count >= 1),
            order_amount REAL CHECK (order_amount IS NULL OR order_amount >= 0),
            currency TEXT NOT NULL DEFAULT 'JPY',
            note TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_creator_order_records_creator ON creator_order_records(creator_id, order_date DESC, created_at DESC)"
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS creator_connected_products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            creator_id INTEGER NOT NULL REFERENCES creators(id) ON DELETE CASCADE,
            recorded_by_user_id INTEGER REFERENCES users(id),
            product_name TEXT NOT NULL DEFAULT '',
            connected_at TEXT,
            note TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_creator_connected_products_creator ON creator_connected_products(creator_id, connected_at DESC, created_at DESC)"
    )
    conn.execute(
        """
        INSERT INTO creator_connected_products (creator_id, product_name, connected_at, note)
        SELECT c.id, c.sample_product, c.connected_at, '历史导入'
        FROM creators c
        WHERE COALESCE(c.sample_product, '') != ''
          AND NOT EXISTS (
              SELECT 1
              FROM creator_connected_products p
              WHERE p.creator_id = c.id
                AND p.product_name = c.sample_product
                AND COALESCE(p.connected_at, '') = COALESCE(c.connected_at, '')
          )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            creator_id INTEGER REFERENCES creators(id) ON DELETE CASCADE,
            type TEXT NOT NULL,
            title TEXT NOT NULL,
            body TEXT,
            read_at TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_notifications_user_read ON notifications(user_id, read_at, created_at DESC)")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ai_model_config (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            provider TEXT NOT NULL DEFAULT 'openai',
            base_url TEXT NOT NULL DEFAULT 'https://api.openai.com/v1',
            model TEXT NOT NULL DEFAULT 'gpt-5.4-mini',
            api_key TEXT,
            temperature REAL NOT NULL DEFAULT 0.2,
            enabled INTEGER NOT NULL DEFAULT 0,
            updated_by_user_id INTEGER REFERENCES users(id),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )


def _creator_table_supports_stage(conn: sqlite3.Connection, stage: str) -> bool:
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'creators'"
    ).fetchone()
    return bool(row and stage in row["sql"])


def _refresh_views(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        DROP VIEW IF EXISTS "跟进中";
        DROP VIEW IF EXISTS "已建联";
        DROP VIEW IF EXISTS "样品申请";

        CREATE VIEW "跟进中" AS
        SELECT
            id,
            brand,
            name,
            platform,
            account,
            profile_url,
            contact_method,
            contact_value,
            category,
            country_or_region,
            custom_group,
            is_hidden,
            followers,
            star_rating,
            gmv_range,
            expected_publish_rate,
            avg_video_views,
            sample_status,
            cooperation_type,
            sample_product,
            connected_at,
            sample_product_id,
            sample_product_sku,
            sample_commission,
            sample_valid_remaining,
            sample_sort_index,
            cooperation_stage,
            platform_status,
            progress_synced_at,
            progress_alert,
            assigned_bd_user_id,
            sample_decision_by_user_id,
            sample_decision_at,
            follow_up_status,
            next_follow_up_at,
            last_follow_up_at,
            follow_up_priority,
            order_notes,
            notes,
            created_at,
            updated_at
        FROM creators
        WHERE stage = '跟进中';

        CREATE VIEW "已建联" AS
        SELECT
            id,
            brand,
            name,
            platform,
            account,
            profile_url,
            contact_method,
            contact_value,
            category,
            country_or_region,
            custom_group,
            is_hidden,
            followers,
            star_rating,
            gmv_range,
            expected_publish_rate,
            avg_video_views,
            sample_status,
            cooperation_type,
            sample_product,
            connected_at,
            sample_product_id,
            sample_product_sku,
            sample_commission,
            sample_valid_remaining,
            sample_sort_index,
            cooperation_stage,
            platform_status,
            progress_synced_at,
            progress_alert,
            assigned_bd_user_id,
            sample_decision_by_user_id,
            sample_decision_at,
            follow_up_status,
            next_follow_up_at,
            last_follow_up_at,
            follow_up_priority,
            order_notes,
            notes,
            created_at,
            updated_at
        FROM creators
        WHERE stage = '已建联';

        CREATE VIEW "样品申请" AS
        SELECT
            id,
            brand,
            name,
            platform,
            account,
            profile_url,
            contact_method,
            contact_value,
            category,
            country_or_region,
            custom_group,
            is_hidden,
            followers,
            star_rating,
            gmv_range,
            expected_publish_rate,
            avg_video_views,
            sample_status,
            cooperation_type,
            sample_product,
            connected_at,
            sample_product_id,
            sample_product_sku,
            sample_commission,
            sample_valid_remaining,
            sample_sort_index,
            cooperation_stage,
            platform_status,
            progress_synced_at,
            progress_alert,
            assigned_bd_user_id,
            sample_decision_by_user_id,
            sample_decision_at,
            follow_up_status,
            next_follow_up_at,
            last_follow_up_at,
            follow_up_priority,
            order_notes,
            notes,
            created_at,
            updated_at
        FROM creators
        WHERE stage = '样品申请';
        """
    )


def _rebuild_creators_table(conn: sqlite3.Connection) -> None:
    old_has_brand = _creator_table_has_column(conn, "brand")
    old_has_star_rating = _creator_table_has_column(conn, "star_rating")
    old_has_gmv_range = _creator_table_has_column(conn, "gmv_range")
    old_has_expected_publish_rate = _creator_table_has_column(conn, "expected_publish_rate")
    old_has_avg_video_views = _creator_table_has_column(conn, "avg_video_views")
    old_has_sample_status = _creator_table_has_column(conn, "sample_status")
    old_has_cooperation_type = _creator_table_has_column(conn, "cooperation_type")
    old_has_sample_product = _creator_table_has_column(conn, "sample_product")
    old_has_connected_at = _creator_table_has_column(conn, "connected_at")
    old_has_sample_product_id = _creator_table_has_column(conn, "sample_product_id")
    old_has_sample_product_sku = _creator_table_has_column(conn, "sample_product_sku")
    old_has_sample_commission = _creator_table_has_column(conn, "sample_commission")
    old_has_sample_valid_remaining = _creator_table_has_column(conn, "sample_valid_remaining")
    old_has_sample_sort_index = _creator_table_has_column(conn, "sample_sort_index")
    old_has_custom_group = _creator_table_has_column(conn, "custom_group")
    old_has_is_hidden = _creator_table_has_column(conn, "is_hidden")
    old_has_cooperation_stage = _creator_table_has_column(conn, "cooperation_stage")
    old_has_platform_status = _creator_table_has_column(conn, "platform_status")
    old_has_progress_synced_at = _creator_table_has_column(conn, "progress_synced_at")
    old_has_progress_alert = _creator_table_has_column(conn, "progress_alert")
    old_has_assigned_bd_user_id = _creator_table_has_column(conn, "assigned_bd_user_id")
    old_has_sample_decision_by_user_id = _creator_table_has_column(conn, "sample_decision_by_user_id")
    old_has_sample_decision_at = _creator_table_has_column(conn, "sample_decision_at")
    old_has_follow_up_status = _creator_table_has_column(conn, "follow_up_status")
    old_has_next_follow_up_at = _creator_table_has_column(conn, "next_follow_up_at")
    old_has_last_follow_up_at = _creator_table_has_column(conn, "last_follow_up_at")
    old_has_follow_up_priority = _creator_table_has_column(conn, "follow_up_priority")
    old_has_order_notes = _creator_table_has_column(conn, "order_notes")
    brand_select = "brand" if old_has_brand else f"'{BRAND_MIR}'"
    star_rating_select = "star_rating" if old_has_star_rating else "NULL"
    gmv_range_select = "gmv_range" if old_has_gmv_range else "NULL"
    expected_publish_rate_select = (
        "expected_publish_rate" if old_has_expected_publish_rate else "NULL"
    )
    avg_video_views_select = "avg_video_views" if old_has_avg_video_views else "NULL"
    sample_status_select = "sample_status" if old_has_sample_status else f"'{SAMPLE_STATUS_REVIEW}'"
    cooperation_type_select = (
        "cooperation_type" if old_has_cooperation_type else f"'{COOPERATION_TYPE_EMPTY}'"
    )
    sample_product_select = "sample_product" if old_has_sample_product else "NULL"
    connected_at_select = "connected_at" if old_has_connected_at else "NULL"
    sample_product_id_select = "sample_product_id" if old_has_sample_product_id else "NULL"
    sample_product_sku_select = "sample_product_sku" if old_has_sample_product_sku else "NULL"
    sample_commission_select = "sample_commission" if old_has_sample_commission else "NULL"
    sample_valid_remaining_select = (
        "sample_valid_remaining" if old_has_sample_valid_remaining else "NULL"
    )
    sample_sort_index_select = "sample_sort_index" if old_has_sample_sort_index else "NULL"
    custom_group_select = "custom_group" if old_has_custom_group else "NULL"
    is_hidden_select = "is_hidden" if old_has_is_hidden else "0"
    cooperation_stage_select = "cooperation_stage" if old_has_cooperation_stage else "NULL"
    platform_status_select = "platform_status" if old_has_platform_status else "NULL"
    progress_synced_at_select = "progress_synced_at" if old_has_progress_synced_at else "NULL"
    progress_alert_select = "progress_alert" if old_has_progress_alert else "NULL"
    assigned_bd_user_id_select = "assigned_bd_user_id" if old_has_assigned_bd_user_id else "NULL"
    sample_decision_by_user_id_select = (
        "sample_decision_by_user_id" if old_has_sample_decision_by_user_id else "NULL"
    )
    sample_decision_at_select = "sample_decision_at" if old_has_sample_decision_at else "NULL"
    follow_up_status_select = (
        "follow_up_status" if old_has_follow_up_status else f"'{FOLLOW_UP_STATUS_PENDING}'"
    )
    next_follow_up_at_select = "next_follow_up_at" if old_has_next_follow_up_at else "NULL"
    last_follow_up_at_select = "last_follow_up_at" if old_has_last_follow_up_at else "NULL"
    follow_up_priority_select = (
        "follow_up_priority" if old_has_follow_up_priority else f"'{FOLLOW_UP_PRIORITY_NORMAL}'"
    )
    order_notes_select = "order_notes" if old_has_order_notes else "NULL"
    conn.executescript(
        f"""
        PRAGMA foreign_keys = OFF;

        DROP VIEW IF EXISTS "跟进中";
        DROP VIEW IF EXISTS "已建联";
        DROP VIEW IF EXISTS "样品申请";
        DROP TRIGGER IF EXISTS trg_creators_updated_at;
        DROP INDEX IF EXISTS idx_creators_stage;
        DROP INDEX IF EXISTS idx_creators_brand_group;
        DROP INDEX IF EXISTS idx_creators_hidden;
        DROP INDEX IF EXISTS idx_creators_platform_account;
        DROP INDEX IF EXISTS idx_creators_assigned_bd;
        DROP INDEX IF EXISTS idx_creators_next_follow_up;

        ALTER TABLE creators RENAME TO creators_old;

        CREATE TABLE creators (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            brand TEXT NOT NULL DEFAULT 'MIR'
                CHECK (brand IN ('MIR', 'OKUYOSHI')),
            stage TEXT NOT NULL DEFAULT '跟进中'
                CHECK (stage IN ('跟进中', '已建联', '样品申请')),
            name TEXT,
            platform TEXT,
            account TEXT,
            profile_url TEXT,
            contact_method TEXT,
            contact_value TEXT,
            category TEXT,
            country_or_region TEXT,
            custom_group TEXT,
            is_hidden INTEGER NOT NULL DEFAULT 0,
            followers INTEGER,
            star_rating INTEGER CHECK (star_rating IS NULL OR star_rating BETWEEN 1 AND 5),
            gmv_range TEXT,
            expected_publish_rate TEXT,
            avg_video_views INTEGER,
            sample_status TEXT NOT NULL DEFAULT '待审核',
            cooperation_type TEXT NOT NULL DEFAULT '未填写',
            sample_product TEXT,
            connected_at TEXT,
            sample_product_id TEXT,
            sample_product_sku TEXT,
            sample_commission TEXT,
            sample_valid_remaining TEXT,
            sample_sort_index INTEGER,
            cooperation_stage TEXT,
            platform_status TEXT,
            progress_synced_at TEXT,
            progress_alert TEXT,
            assigned_bd_user_id INTEGER REFERENCES users(id),
            sample_decision_by_user_id INTEGER REFERENCES users(id),
            sample_decision_at TEXT,
            follow_up_status TEXT NOT NULL DEFAULT '待跟进',
            next_follow_up_at TEXT,
            last_follow_up_at TEXT,
            follow_up_priority TEXT NOT NULL DEFAULT '普通',
            order_notes TEXT,
            notes TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );

        INSERT INTO creators (
            id,
            brand,
            stage,
            name,
            platform,
            account,
            profile_url,
            contact_method,
            contact_value,
            category,
            country_or_region,
            custom_group,
            is_hidden,
            followers,
            star_rating,
            gmv_range,
            expected_publish_rate,
            avg_video_views,
            sample_status,
            cooperation_type,
            sample_product,
            connected_at,
            sample_product_id,
            sample_product_sku,
            sample_commission,
            sample_valid_remaining,
            sample_sort_index,
            cooperation_stage,
            platform_status,
            progress_synced_at,
            progress_alert,
            assigned_bd_user_id,
            sample_decision_by_user_id,
            sample_decision_at,
            follow_up_status,
            next_follow_up_at,
            last_follow_up_at,
            follow_up_priority,
            order_notes,
            notes,
            created_at,
            updated_at
        )
        SELECT
            id,
            {brand_select},
            stage,
            name,
            platform,
            account,
            profile_url,
            contact_method,
            contact_value,
            category,
            country_or_region,
            {custom_group_select},
            {is_hidden_select},
            followers,
            {star_rating_select},
            {gmv_range_select},
            {expected_publish_rate_select},
            {avg_video_views_select},
            {sample_status_select},
            {cooperation_type_select},
            {sample_product_select},
            {connected_at_select},
            {sample_product_id_select},
            {sample_product_sku_select},
            {sample_commission_select},
            {sample_valid_remaining_select},
            {sample_sort_index_select},
            {cooperation_stage_select},
            {platform_status_select},
            {progress_synced_at_select},
            {progress_alert_select},
            {assigned_bd_user_id_select},
            {sample_decision_by_user_id_select},
            {sample_decision_at_select},
            {follow_up_status_select},
            {next_follow_up_at_select},
            {last_follow_up_at_select},
            {follow_up_priority_select},
            {order_notes_select},
            notes,
            created_at,
            updated_at
        FROM creators_old;

        DROP TABLE creators_old;
        PRAGMA foreign_keys = ON;
        """
    )


def hash_password(password: str) -> str:
    iterations = 120_000
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("ascii"), iterations)
    return f"pbkdf2_sha256${iterations}${salt}${digest.hex()}"


def verify_password(password: str, password_hash: str) -> bool:
    try:
        algorithm, iterations_text, salt, expected = password_hash.split("$", 3)
        iterations = int(iterations_text)
    except ValueError:
        return False
    if algorithm != "pbkdf2_sha256":
        return False
    actual = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("ascii"),
        iterations,
    ).hex()
    return hmac.compare_digest(actual, expected)


def _public_user(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    user = dict(row)
    user.pop("password_hash", None)
    user["active"] = bool(user.get("active"))
    return user


def _ensure_default_users(conn: sqlite3.Connection) -> None:
    for username, password, role, display_name in DEFAULT_USERS:
        password_hash = hash_password(password)
        conn.execute(
            """
            INSERT INTO users (username, password_hash, role, display_name, active)
            VALUES (?, ?, ?, ?, 1)
            ON CONFLICT(username) DO UPDATE SET
                password_hash = excluded.password_hash,
                role = excluded.role,
                display_name = excluded.display_name,
                active = 1
            """,
            (username, password_hash, role, display_name),
        )


def authenticate_user(
    username: str,
    password: str,
    db_path: Path | str = DB_PATH,
) -> dict[str, Any] | None:
    init_creator_library(db_path)
    normalized_username = username.strip().upper()
    with closing(connect(db_path)) as conn, conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ? AND active = 1",
            (normalized_username,),
        ).fetchone()
    if row is None or not verify_password(password, row["password_hash"]):
        return None
    return _public_user(row)


def get_user(user_id: int, db_path: Path | str = DB_PATH) -> dict[str, Any] | None:
    init_creator_library(db_path)
    with closing(connect(db_path)) as conn, conn:
        row = conn.execute(
            "SELECT * FROM users WHERE id = ? AND active = 1",
            (user_id,),
        ).fetchone()
    return _public_user(row) if row else None


def list_users(
    db_path: Path | str = DB_PATH,
    role: str | None = None,
) -> list[dict[str, Any]]:
    init_creator_library(db_path)
    if role is not None and role not in VALID_USER_ROLES:
        raise ValueError(f"role must be one of: {', '.join(VALID_USER_ROLES)}")
    sql = "SELECT * FROM users WHERE active = 1"
    params: list[Any] = []
    if role:
        sql += " AND role = ?"
        params.append(role)
    sql += " ORDER BY role, username"
    with closing(connect(db_path)) as conn, conn:
        return [_public_user(row) for row in conn.execute(sql, params)]


def _clean_custom_group_name(name: str) -> str:
    return " ".join(str(name or "").split()).strip()[:60]


def list_custom_groups(
    db_path: Path | str = DB_PATH,
    brand: str | None = None,
) -> list[str]:
    init_creator_library(db_path)
    if brand is not None and brand not in VALID_BRANDS:
        raise ValueError(f"brand must be one of: {', '.join(VALID_BRANDS)}")

    conditions: list[str] = []
    params: list[Any] = []
    if brand:
        conditions.append("brand = ?")
        params.append(brand)

    sql = "SELECT name FROM custom_groups"
    if conditions:
        sql += " WHERE " + " AND ".join(conditions)
    sql += " ORDER BY name"
    with closing(connect(db_path)) as conn, conn:
        return [row["name"] for row in conn.execute(sql, params)]


def add_custom_group(
    brand: str,
    name: str,
    db_path: Path | str = DB_PATH,
) -> str:
    init_creator_library(db_path)
    if brand not in VALID_BRANDS:
        raise ValueError(f"brand must be one of: {', '.join(VALID_BRANDS)}")
    cleaned_name = _clean_custom_group_name(name)
    if not cleaned_name:
        raise ValueError("custom group name is required")

    with closing(connect(db_path)) as conn, conn:
        conn.execute(
            """
            INSERT INTO custom_groups (brand, name)
            VALUES (?, ?)
            ON CONFLICT(brand, name) DO NOTHING
            """,
            (brand, cleaned_name),
        )
    return cleaned_name


def add_creator(db_path: Path | str = DB_PATH, **creator: Any) -> int:
    brand = creator.pop("brand", BRAND_MIR)
    if brand not in VALID_BRANDS:
        raise ValueError(f"brand must be one of: {', '.join(VALID_BRANDS)}")

    stage = creator.pop("stage", STAGE_FOLLOWING_UP)
    if stage not in VALID_STAGES:
        raise ValueError(f"stage must be one of: {', '.join(VALID_STAGES)}")
    if creator.get("sample_status") not in (None, "") and creator["sample_status"] not in VALID_SAMPLE_STATUSES:
        raise ValueError(f"sample_status must be one of: {', '.join(VALID_SAMPLE_STATUSES)}")
    if (
        creator.get("cooperation_type") not in (None, "")
        and creator["cooperation_type"] not in VALID_COOPERATION_TYPES
    ):
        raise ValueError(f"cooperation_type must be one of: {', '.join(VALID_COOPERATION_TYPES)}")
    if (
        creator.get("follow_up_status") not in (None, "")
        and creator["follow_up_status"] not in VALID_FOLLOW_UP_STATUSES
    ):
        raise ValueError(f"follow_up_status must be one of: {', '.join(VALID_FOLLOW_UP_STATUSES)}")
    if (
        creator.get("follow_up_priority") not in (None, "")
        and creator["follow_up_priority"] not in VALID_FOLLOW_UP_PRIORITIES
    ):
        raise ValueError(f"follow_up_priority must be one of: {', '.join(VALID_FOLLOW_UP_PRIORITIES)}")
    if creator.get("star_rating") not in (None, ""):
        star_rating = int(creator["star_rating"])
        if star_rating < 1 or star_rating > 5:
            raise ValueError("star_rating must be between 1 and 5")
        creator["star_rating"] = star_rating

    fields = ["brand", "stage"] + [field for field in CREATOR_FIELDS if field in creator]
    values = [brand, stage] + [creator[field] for field in fields if field not in {"brand", "stage"}]
    placeholders = ", ".join("?" for _ in fields)

    with closing(connect(db_path)) as conn, conn:
        cursor = conn.execute(
            f"INSERT INTO creators ({', '.join(fields)}) VALUES ({placeholders})",
            values,
        )
        return int(cursor.lastrowid)


def update_creator(
    creator_id: int,
    db_path: Path | str = DB_PATH,
    **creator: Any,
) -> None:
    if "brand" in creator and creator["brand"] not in VALID_BRANDS:
        raise ValueError(f"brand must be one of: {', '.join(VALID_BRANDS)}")
    if "stage" in creator and creator["stage"] not in VALID_STAGES:
        raise ValueError(f"stage must be one of: {', '.join(VALID_STAGES)}")
    if (
        "sample_status" in creator
        and creator["sample_status"] not in (None, "")
        and creator["sample_status"] not in VALID_SAMPLE_STATUSES
    ):
        raise ValueError(f"sample_status must be one of: {', '.join(VALID_SAMPLE_STATUSES)}")
    if (
        "cooperation_type" in creator
        and creator["cooperation_type"] not in (None, "")
        and creator["cooperation_type"] not in VALID_COOPERATION_TYPES
    ):
        raise ValueError(f"cooperation_type must be one of: {', '.join(VALID_COOPERATION_TYPES)}")
    if (
        "follow_up_status" in creator
        and creator["follow_up_status"] not in (None, "")
        and creator["follow_up_status"] not in VALID_FOLLOW_UP_STATUSES
    ):
        raise ValueError(f"follow_up_status must be one of: {', '.join(VALID_FOLLOW_UP_STATUSES)}")
    if (
        "follow_up_priority" in creator
        and creator["follow_up_priority"] not in (None, "")
        and creator["follow_up_priority"] not in VALID_FOLLOW_UP_PRIORITIES
    ):
        raise ValueError(f"follow_up_priority must be one of: {', '.join(VALID_FOLLOW_UP_PRIORITIES)}")
    if "star_rating" in creator and creator["star_rating"] not in (None, ""):
        star_rating = int(creator["star_rating"])
        if star_rating < 1 or star_rating > 5:
            raise ValueError("star_rating must be between 1 and 5")
        creator["star_rating"] = star_rating

    allowed_fields = ("brand", "stage", *CREATOR_FIELDS)
    updates = {field: creator[field] for field in allowed_fields if field in creator}
    if not updates:
        return

    assignments = ", ".join(f"{field} = ?" for field in updates)
    values = [*updates.values(), creator_id]
    with closing(connect(db_path)) as conn, conn:
        cursor = conn.execute(
            f"UPDATE creators SET {assignments} WHERE id = ?",
            values,
        )
        if cursor.rowcount == 0:
            raise ValueError(f"creator {creator_id} not found")


def update_sample_decision(
    creator_id: int,
    decision: str,
    decided_by_user_id: int,
    db_path: Path | str = DB_PATH,
) -> None:
    status_by_decision = {
        "approve": SAMPLE_STATUS_PENDING_SHIPMENT,
        "reject": SAMPLE_STATUS_REJECTED,
    }
    if decision not in status_by_decision:
        raise ValueError("decision must be approve or reject")

    status = status_by_decision[decision]
    assigned_bd_user_id = None if decision == "reject" else "assigned_bd_user_id"
    assignment_sql = "assigned_bd_user_id = NULL," if assigned_bd_user_id is None else ""

    with closing(connect(db_path)) as conn, conn:
        creator = conn.execute(
            "SELECT id, stage FROM creators WHERE id = ?",
            (creator_id,),
        ).fetchone()
        if creator is None:
            raise ValueError(f"creator {creator_id} not found")
        if creator["stage"] != STAGE_SAMPLE_REQUEST:
            raise ValueError("only sample requests can be approved or rejected")
        cursor = conn.execute(
            f"""
            UPDATE creators
            SET
                sample_status = ?,
                {assignment_sql}
                sample_decision_by_user_id = ?,
                sample_decision_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (status, decided_by_user_id, creator_id),
        )
        if cursor.rowcount == 0:
            raise ValueError(f"creator {creator_id} not found")


def assign_creator_to_bd(
    creator_id: int,
    bd_user_id: int,
    db_path: Path | str = DB_PATH,
) -> None:
    with closing(connect(db_path)) as conn, conn:
        bd_user = conn.execute(
            "SELECT id FROM users WHERE id = ? AND role = ? AND active = 1",
            (bd_user_id, ROLE_EMPLOYEE),
        ).fetchone()
        if bd_user is None:
            raise ValueError("BD user not found")

        creator = conn.execute(
            """
            SELECT id, brand, name, account, stage, sample_status, cooperation_type, sample_commission
            FROM creators
            WHERE id = ?
            """,
            (creator_id,),
        ).fetchone()
        if creator is None:
            raise ValueError(f"creator {creator_id} not found")
        if creator["stage"] != STAGE_SAMPLE_REQUEST:
            raise ValueError("only sample requests can be assigned")
        if creator["sample_status"] not in {SAMPLE_STATUS_APPROVED, SAMPLE_STATUS_PENDING_SHIPMENT}:
            raise ValueError("only approved or pending shipment sample requests can be assigned")
        commission_match = re.search(r"\d+(?:\.\d+)?", str(creator["sample_commission"] or ""))
        commission = float(commission_match.group(0)) if commission_match else None
        if commission is not None and abs(commission - 15) <= 0.001:
            raise ValueError("15% commission sample requests do not need BD assignment")

        conn.execute(
            """
            UPDATE creators
            SET
                assigned_bd_user_id = ?,
                follow_up_status = CASE
                    WHEN follow_up_status IS NULL OR follow_up_status = '' THEN ?
                    ELSE follow_up_status
                END,
                follow_up_priority = CASE
                    WHEN follow_up_priority IS NULL OR follow_up_priority = '' THEN ?
                    ELSE follow_up_priority
                END,
                next_follow_up_at = COALESCE(next_follow_up_at, CURRENT_TIMESTAMP)
            WHERE id = ?
            """,
            (bd_user_id, FOLLOW_UP_STATUS_PENDING, FOLLOW_UP_PRIORITY_NORMAL, creator_id),
        )
        creator_label = creator["name"] or creator["account"] or f"ID {creator_id}"
        _insert_notification(
            conn,
            user_id=bd_user_id,
            creator_id=creator_id,
            notification_type="bd_assignment",
            title="新的达人分配",
            body=f"{creator_label} 已分配给你，请在 BD 工作台查看并跟进。",
        )


def _clean_sample_text(value: Any) -> str:
    return " ".join(str(value or "").split())


def _clean_sample_int(value: Any) -> int | None:
    if value in (None, ""):
        return None
    if isinstance(value, int):
        return value
    text = _clean_sample_text(value).replace(",", "")
    if not text or text == "-":
        return None
    multiplier = 1
    if "万" in text:
        multiplier = 10000
    match = re.search(r"\d+(?:\.\d+)?", text)
    if not match:
        return None
    return int(float(match.group(0)) * multiplier)


def _normalize_sample_status(value: Any) -> str:
    text = _clean_sample_text(value)
    if text in VALID_SAMPLE_STATUSES:
        return text
    aliases = {
        SAMPLE_STATUS_REVIEW: ("待审核", "レビュー待ち", "Pending review", "Review pending", "Awaiting review", "Pending approval"),
        SAMPLE_STATUS_APPROVED: ("已同意", "承認済み", "Approved", "Accepted"),
        SAMPLE_STATUS_REJECTED: ("已拒绝", "却下済み", "拒否済み", "Rejected", "Declined"),
        SAMPLE_STATUS_PENDING_SHIPMENT: ("待发货", "発送準備完了", "発送待ち", "Ready to ship", "Pending shipment", "Awaiting shipment"),
        SAMPLE_STATUS_SHIPPED: ("已发货", "発送済み", "Shipped"),
        SAMPLE_STATUS_PROCESSING: ("处理中", "進行中", "In progress", "Processing"),
        SAMPLE_STATUS_DONE: ("已完成", "完了", "Completed"),
        SAMPLE_STATUS_CANCELLED: ("已取消", "キャンセル済み", "Canceled", "Cancelled"),
    }
    for status, status_aliases in aliases.items():
        if any(alias in text for alias in status_aliases):
            return status
    for status in VALID_SAMPLE_STATUSES:
        if status in text:
            return status
    return SAMPLE_STATUS_REVIEW


def _find_existing_sample_request(
    conn: sqlite3.Connection,
    *,
    brand: str,
    account: str,
    product: str,
    product_id: str,
    sku: str,
) -> sqlite3.Row | None:
    order_sql = "ORDER BY stage = ? DESC, updated_at DESC, id DESC LIMIT 1"
    if account and product_id:
        row = conn.execute(
            f"""
            SELECT id FROM creators
            WHERE brand = ? AND account = ? AND sample_product_id = ?
              AND COALESCE(sample_product_sku, '') = ?
            {order_sql}
            """,
            (brand, account, product_id, sku, STAGE_SAMPLE_REQUEST),
        ).fetchone()
        if row:
            return row
    if account and product:
        row = conn.execute(
            f"""
            SELECT id FROM creators
            WHERE brand = ? AND account = ? AND sample_product = ?
              AND COALESCE(sample_product_sku, '') = ?
            {order_sql}
            """,
            (brand, account, product, sku, STAGE_SAMPLE_REQUEST),
        ).fetchone()
        if row:
            return row
    if account and sku and not (product or product_id):
        row = conn.execute(
            f"""
            SELECT id FROM creators
            WHERE brand = ? AND account = ? AND sample_product_sku = ?
            {order_sql}
            """,
            (brand, account, sku, STAGE_SAMPLE_REQUEST),
        ).fetchone()
        if row:
            return row
    if account and not (product or product_id or sku):
        return conn.execute(
            f"""
            SELECT id FROM creators
            WHERE brand = ? AND account = ?
              AND COALESCE(sample_product, '') = ''
              AND COALESCE(sample_product_id, '') = ''
              AND COALESCE(sample_product_sku, '') = ''
            {order_sql}
            """,
            (brand, account, STAGE_SAMPLE_REQUEST),
        ).fetchone()
    return None


def import_sample_requests(
    brand: str,
    requests: list[dict[str, Any]],
    db_path: Path | str = DB_PATH,
) -> dict[str, Any]:
    if brand not in VALID_BRANDS:
        raise ValueError(f"brand must be one of: {', '.join(VALID_BRANDS)}")

    init_creator_library(db_path)
    created = 0
    updated = 0
    skipped = 0
    ids: list[int] = []

    with closing(connect(db_path)) as conn, conn:
        for sort_index, item in enumerate(requests, start=1):
            account = _clean_sample_text(item.get("account"))
            name = _clean_sample_text(item.get("name"))
            product = _clean_sample_text(item.get("product") or item.get("sample_product"))
            product_id = _clean_sample_text(item.get("product_id") or item.get("sample_product_id"))
            sku = _clean_sample_text(item.get("sku") or item.get("sample_product_sku"))
            if not (account or name):
                skipped += 1
                continue
            if not (product or product_id or sku):
                skipped += 1
                continue

            record = {
                "brand": brand,
                "stage": STAGE_SAMPLE_REQUEST,
                "name": name,
                "platform": _clean_sample_text(item.get("platform")) or "TikTok Shop",
                "account": account,
                "profile_url": _clean_sample_text(item.get("profile_url")),
                "contact_method": _clean_sample_text(item.get("contact_method")) or "Hubstudio",
                "contact_value": _clean_sample_text(item.get("contact_value")) or "TikTok Shop 样品申请",
                "category": _clean_sample_text(item.get("category")),
                "country_or_region": _clean_sample_text(item.get("country_or_region")) or "JP",
                "followers": _clean_sample_int(item.get("followers")),
                "gmv_range": _clean_sample_text(item.get("gmv") or item.get("sales") or item.get("gmv_range")),
                "expected_publish_rate": _clean_sample_text(
                    item.get("expected_publish_rate") or item.get("publish_rate")
                ),
                "avg_video_views": _clean_sample_int(item.get("avg_video_views")),
                "sample_status": _normalize_sample_status(item.get("sample_status") or item.get("status")),
                "cooperation_type": _clean_sample_text(item.get("cooperation_type")) or COOPERATION_TYPE_EMPTY,
                "sample_product": product,
                "sample_product_id": product_id,
                "sample_product_sku": sku,
                "sample_commission": _clean_sample_text(item.get("commission") or item.get("sample_commission")),
                "sample_valid_remaining": _clean_sample_text(
                    item.get("valid_remaining") or item.get("sample_valid_remaining")
                ),
                "sample_sort_index": sort_index,
                "notes": _clean_sample_text(item.get("notes")),
            }
            empty_overwrite_fields = {
                "sample_product_sku",
                "sample_commission",
                "sample_valid_remaining",
                "expected_publish_rate",
                "gmv_range",
            }
            record = {
                key: value
                for key, value in record.items()
                if value is not None and (value != "" or key in empty_overwrite_fields)
            }

            existing = _find_existing_sample_request(
                conn,
                brand=brand,
                account=account,
                product=product,
                product_id=product_id,
                sku=sku,
            )
            if existing:
                updates = {key: value for key, value in record.items() if key != "brand"}
                assignments = ", ".join(f"{field} = ?" for field in updates)
                conn.execute(
                    f"UPDATE creators SET {assignments} WHERE id = ?",
                    [*updates.values(), existing["id"]],
                )
                ids.append(int(existing["id"]))
                updated += 1
                continue

            fields = list(record)
            placeholders = ", ".join("?" for _ in fields)
            cursor = conn.execute(
                f"INSERT INTO creators ({', '.join(fields)}) VALUES ({placeholders})",
                [record[field] for field in fields],
            )
            ids.append(int(cursor.lastrowid))
            created += 1

    return {
        "created": created,
        "updated": updated,
        "skipped": skipped,
        "imported": created + updated,
        "ids": ids,
    }


def reconcile_sample_request_snapshot(
    brand: str,
    active_ids: list[int],
    db_path: Path | str = DB_PATH,
) -> dict[str, int]:
    if brand not in VALID_BRANDS:
        raise ValueError(f"brand must be one of: {', '.join(VALID_BRANDS)}")

    ids: list[int] = []
    seen_ids: set[int] = set()
    for value in active_ids:
        creator_id = int(value)
        if creator_id <= 0 or creator_id in seen_ids:
            continue
        seen_ids.add(creator_id)
        ids.append(creator_id)
    not_in_sql = ""
    not_in_params: list[Any] = []
    if ids:
        not_in_sql = f" AND id NOT IN ({', '.join('?' for _ in ids)})"
        not_in_params = ids

    init_creator_library(db_path)
    with closing(connect(db_path)) as conn, conn:
        stale_cursor = conn.execute(
            f"""
            UPDATE creators
            SET
                is_hidden = 1,
                sample_sort_index = NULL,
                platform_status = ?,
                progress_synced_at = CURRENT_TIMESTAMP
            WHERE brand = ?
              AND stage = ?
              AND COALESCE(is_hidden, 0) = 0
              {not_in_sql}
            """,
            ["已不在后台", brand, STAGE_SAMPLE_REQUEST, *not_in_params],
        )
        restored = 0
        if ids:
            restore_cursor = conn.executemany(
                """
                UPDATE creators
                SET
                    is_hidden = 0,
                    sample_sort_index = ?,
                    platform_status = ?,
                    progress_synced_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                [
                    (sort_index, "后台当前存在", creator_id)
                    for sort_index, creator_id in enumerate(ids, start=1)
                ],
            )
            restored = int(restore_cursor.rowcount)

    return {
        "active": len(ids),
        "stale_hidden": int(stale_cursor.rowcount),
        "restored": restored,
    }


def delete_creator(creator_id: int, db_path: Path | str = DB_PATH) -> None:
    with closing(connect(db_path)) as conn, conn:
        cursor = conn.execute("DELETE FROM creators WHERE id = ?", (creator_id,))
        if cursor.rowcount == 0:
            raise ValueError(f"creator {creator_id} not found")


def list_creators(
    db_path: Path | str = DB_PATH,
    brand: str | None = None,
    stage: str | None = None,
    search: str | None = None,
    hidden: str = "visible",
) -> list[dict[str, Any]]:
    if brand is not None and brand not in VALID_BRANDS:
        raise ValueError(f"brand must be one of: {', '.join(VALID_BRANDS)}")
    if stage is not None and stage not in VALID_STAGES:
        raise ValueError(f"stage must be one of: {', '.join(VALID_STAGES)}")
    if hidden not in {"visible", "hidden", "all"}:
        raise ValueError("hidden must be visible, hidden, or all")

    sql = """
        SELECT
            c.*,
            bd.display_name AS assigned_bd_name,
            bd.username AS assigned_bd_username,
            decision_user.display_name AS sample_decision_by_name
        FROM creators c
        LEFT JOIN users bd ON bd.id = c.assigned_bd_user_id
        LEFT JOIN users decision_user ON decision_user.id = c.sample_decision_by_user_id
    """
    params: list[Any] = []
    conditions: list[str] = []
    if brand:
        conditions.append("c.brand = ?")
        params.append(brand)
    if stage:
        conditions.append("c.stage = ?")
        params.append(stage)
    if stage == STAGE_SAMPLE_REQUEST:
        conditions.append("(COALESCE(c.account, '') != '' OR COALESCE(c.name, '') != '')")
    if hidden == "visible":
        conditions.append("COALESCE(c.is_hidden, 0) = 0")
    elif hidden == "hidden":
        conditions.append("COALESCE(c.is_hidden, 0) = 1")
    if search:
        conditions.append(
            """(
                CAST(c.id AS TEXT) LIKE ?
                OR c.name LIKE ?
                OR c.account LIKE ?
                OR c.platform LIKE ?
                OR c.contact_value LIKE ?
                OR c.category LIKE ?
                OR c.country_or_region LIKE ?
                OR c.custom_group LIKE ?
                OR c.expected_publish_rate LIKE ?
                OR c.sample_product LIKE ?
                OR c.sample_product_id LIKE ?
                OR c.sample_product_sku LIKE ?
                OR c.sample_commission LIKE ?
                OR c.sample_valid_remaining LIKE ?
                OR c.order_notes LIKE ?
                OR c.notes LIKE ?
            )"""
        )
        like_search = f"%{search}%"
        params.extend([like_search] * 16)
    if conditions:
        sql += " WHERE " + " AND ".join(conditions)
    if stage == STAGE_SAMPLE_REQUEST:
        sql += " ORDER BY c.sample_sort_index IS NULL, c.sample_sort_index ASC, c.updated_at DESC, c.id DESC"
    else:
        sql += " ORDER BY c.updated_at DESC, c.id DESC"

    with closing(connect(db_path)) as conn, conn:
        return [dict(row) for row in conn.execute(sql, params)]


def get_creator(creator_id: int, db_path: Path | str = DB_PATH) -> dict[str, Any] | None:
    with closing(connect(db_path)) as conn, conn:
        row = conn.execute(
            """
            SELECT
                c.*,
                bd.display_name AS assigned_bd_name,
                bd.username AS assigned_bd_username,
                decision_user.display_name AS sample_decision_by_name
            FROM creators c
            LEFT JOIN users bd ON bd.id = c.assigned_bd_user_id
            LEFT JOIN users decision_user ON decision_user.id = c.sample_decision_by_user_id
            WHERE c.id = ?
            """,
            (creator_id,),
        ).fetchone()
    return dict(row) if row else None


def _follow_up_date(value: Any) -> date | None:
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        return datetime.fromisoformat(text).date()
    except ValueError:
        try:
            return date.fromisoformat(text[:10])
        except ValueError:
            return None


def _follow_up_due_state(row: dict[str, Any]) -> str:
    next_date = _follow_up_date(row.get("next_follow_up_at"))
    if not row.get("last_follow_up_at"):
        return "untouched"
    if next_date is None:
        return "none"
    today = date.today()
    if next_date < today:
        return "overdue"
    if next_date == today:
        return "today"
    return "upcoming"


def _follow_up_is_active(row: dict[str, Any]) -> bool:
    return row.get("follow_up_status") not in {
        FOLLOW_UP_STATUS_REJECTED,
        FOLLOW_UP_STATUS_PAUSED,
        FOLLOW_UP_STATUS_DONE,
    }


def add_follow_up_log(
    creator_id: int,
    bd_user_id: int,
    contact_method: str,
    result: str,
    note: str = "",
    next_follow_up_at: str | None = None,
    follow_up_priority: str = FOLLOW_UP_PRIORITY_NORMAL,
    db_path: Path | str = DB_PATH,
) -> int:
    contact_method = " ".join(str(contact_method or "").split()) or "未填写"
    result = " ".join(str(result or "").split())
    note = str(note or "").strip()
    next_follow_up_at = str(next_follow_up_at or "").strip() or None
    follow_up_priority = " ".join(str(follow_up_priority or "").split()) or FOLLOW_UP_PRIORITY_NORMAL

    if result not in VALID_FOLLOW_UP_STATUSES:
        raise ValueError(f"result must be one of: {', '.join(VALID_FOLLOW_UP_STATUSES)}")
    if follow_up_priority not in VALID_FOLLOW_UP_PRIORITIES:
        raise ValueError(f"follow_up_priority must be one of: {', '.join(VALID_FOLLOW_UP_PRIORITIES)}")

    with closing(connect(db_path)) as conn, conn:
        creator = conn.execute(
            "SELECT id FROM creators WHERE id = ?",
            (creator_id,),
        ).fetchone()
        if creator is None:
            raise ValueError(f"creator {creator_id} not found")
        user = conn.execute(
            "SELECT id FROM users WHERE id = ? AND active = 1",
            (bd_user_id,),
        ).fetchone()
        if user is None:
            raise ValueError(f"user {bd_user_id} not found")

        cursor = conn.execute(
            """
            INSERT INTO follow_up_logs (
                creator_id,
                bd_user_id,
                contact_method,
                result,
                note,
                next_follow_up_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (creator_id, bd_user_id, contact_method, result, note, next_follow_up_at),
        )
        conn.execute(
            """
            UPDATE creators
            SET
                follow_up_status = ?,
                follow_up_priority = ?,
                next_follow_up_at = ?,
                last_follow_up_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (result, follow_up_priority, next_follow_up_at, creator_id),
        )
        return int(cursor.lastrowid)


def list_follow_up_logs(
    creator_id: int,
    db_path: Path | str = DB_PATH,
) -> list[dict[str, Any]]:
    with closing(connect(db_path)) as conn, conn:
        return [
            dict(row)
            for row in conn.execute(
                """
                SELECT
                    l.*,
                    u.display_name AS bd_name,
                    u.username AS bd_username
                FROM follow_up_logs l
                LEFT JOIN users u ON u.id = l.bd_user_id
                WHERE l.creator_id = ?
                ORDER BY l.created_at DESC, l.id DESC
                """,
                (creator_id,),
            )
        ]


def _clean_order_date(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return date.today().isoformat()
    text = text.replace("/", "-")
    if "T" in text:
        text = text.split("T", 1)[0]
    return date.fromisoformat(text[:10]).isoformat()


def _clean_order_amount(value: Any) -> float | None:
    text = str(value or "").replace(",", "").replace("，", "").strip()
    if not text:
        return None
    amount = float(text)
    if amount < 0:
        raise ValueError("order_amount must be greater than or equal to 0")
    return amount


def _format_order_record_note(
    *,
    order_date: str,
    order_count: int,
    order_amount: float | None,
    currency: str,
    note: str,
) -> str:
    amount_text = ""
    if order_amount is not None:
        amount_text = f"，金额 {order_amount:g} {currency}"
    note_text = f"；{note}" if note else ""
    return f"[{order_date}] 手动出单：{order_count} 单{amount_text}{note_text}"


def add_order_record(
    creator_id: int,
    recorded_by_user_id: int,
    order_date: Any = None,
    order_count: Any = 1,
    order_amount: Any = None,
    currency: str = "JPY",
    note: str = "",
    db_path: Path | str = DB_PATH,
) -> int:
    cleaned_date = _clean_order_date(order_date)
    cleaned_count = int(order_count or 1)
    if cleaned_count < 1:
        raise ValueError("order_count must be at least 1")
    cleaned_amount = _clean_order_amount(order_amount)
    cleaned_currency = re.sub(r"[^A-Za-z0-9]", "", str(currency or "JPY")).upper()[:12] or "JPY"
    cleaned_note = str(note or "").strip()

    with closing(connect(db_path)) as conn, conn:
        creator = conn.execute("SELECT id, order_notes FROM creators WHERE id = ?", (creator_id,)).fetchone()
        if creator is None:
            raise ValueError(f"creator {creator_id} not found")
        user = conn.execute(
            "SELECT id FROM users WHERE id = ? AND active = 1",
            (recorded_by_user_id,),
        ).fetchone()
        if user is None:
            raise ValueError(f"user {recorded_by_user_id} not found")

        cursor = conn.execute(
            """
            INSERT INTO creator_order_records (
                creator_id,
                recorded_by_user_id,
                order_date,
                order_count,
                order_amount,
                currency,
                note
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                creator_id,
                recorded_by_user_id,
                cleaned_date,
                cleaned_count,
                cleaned_amount,
                cleaned_currency,
                cleaned_note,
            ),
        )

        order_note = _format_order_record_note(
            order_date=cleaned_date,
            order_count=cleaned_count,
            order_amount=cleaned_amount,
            currency=cleaned_currency,
            note=cleaned_note,
        )
        existing_notes = str(creator["order_notes"] or "").strip()
        updated_notes = "\n".join(value for value in (existing_notes, order_note) if value)
        conn.execute(
            "UPDATE creators SET order_notes = ? WHERE id = ?",
            (updated_notes, creator_id),
        )
        return int(cursor.lastrowid)


def list_order_records(
    creator_id: int,
    db_path: Path | str = DB_PATH,
) -> list[dict[str, Any]]:
    with closing(connect(db_path)) as conn, conn:
        return [
            dict(row)
            for row in conn.execute(
                """
                SELECT
                    r.*,
                    u.display_name AS recorded_by_name,
                    u.username AS recorded_by_username
                FROM creator_order_records r
                LEFT JOIN users u ON u.id = r.recorded_by_user_id
                WHERE r.creator_id = ?
                ORDER BY r.order_date DESC, r.created_at DESC, r.id DESC
                """,
                (creator_id,),
            )
        ]


def order_record_summary(
    creator_id: int,
    db_path: Path | str = DB_PATH,
) -> dict[str, Any]:
    with closing(connect(db_path)) as conn, conn:
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS record_count,
                COALESCE(SUM(order_count), 0) AS total_order_count,
                MAX(order_date) AS latest_order_date
            FROM creator_order_records
            WHERE creator_id = ?
            """,
            (creator_id,),
        ).fetchone()
        amounts = {
            amount_row["currency"]: float(amount_row["total_amount"])
            for amount_row in conn.execute(
                """
                SELECT currency, SUM(order_amount) AS total_amount
                FROM creator_order_records
                WHERE creator_id = ? AND order_amount IS NOT NULL
                GROUP BY currency
                ORDER BY currency
                """,
                (creator_id,),
            )
            if amount_row["total_amount"] is not None
        }
    return {
        "record_count": int(row["record_count"] or 0),
        "total_order_count": int(row["total_order_count"] or 0),
        "latest_order_date": row["latest_order_date"],
        "amounts_by_currency": amounts,
    }


def add_connected_product(
    creator_id: int,
    recorded_by_user_id: int | None,
    product_name: str,
    connected_at: str | None = None,
    note: str = "",
    db_path: Path | str = DB_PATH,
) -> int:
    cleaned_product = " ".join(str(product_name or "").split())
    if not cleaned_product:
        raise ValueError("connected product is required")
    cleaned_connected_at = str(connected_at or "").strip()
    cleaned_note = str(note or "").strip()

    with closing(connect(db_path)) as conn, conn:
        creator = conn.execute("SELECT id FROM creators WHERE id = ?", (creator_id,)).fetchone()
        if creator is None:
            raise ValueError(f"creator {creator_id} not found")
        if recorded_by_user_id is not None:
            user = conn.execute(
                "SELECT id FROM users WHERE id = ? AND active = 1",
                (recorded_by_user_id,),
            ).fetchone()
            if user is None:
                raise ValueError(f"user {recorded_by_user_id} not found")

        existing = conn.execute(
            """
            SELECT id
            FROM creator_connected_products
            WHERE creator_id = ?
              AND product_name = ?
              AND COALESCE(connected_at, '') = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (creator_id, cleaned_product, cleaned_connected_at),
        ).fetchone()
        if existing:
            return int(existing["id"])

        cursor = conn.execute(
            """
            INSERT INTO creator_connected_products (
                creator_id,
                recorded_by_user_id,
                product_name,
                connected_at,
                note
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (creator_id, recorded_by_user_id, cleaned_product, cleaned_connected_at, cleaned_note),
        )
        conn.execute(
            """
            UPDATE creators
            SET
                sample_product = ?,
                connected_at = CASE WHEN ? = '' THEN connected_at ELSE ? END
            WHERE id = ?
            """,
            (cleaned_product, cleaned_connected_at, cleaned_connected_at, creator_id),
        )
        return int(cursor.lastrowid)


def list_connected_products(
    creator_id: int,
    db_path: Path | str = DB_PATH,
) -> list[dict[str, Any]]:
    with closing(connect(db_path)) as conn, conn:
        rows = [
            dict(row)
            for row in conn.execute(
                """
                SELECT
                    p.*,
                    u.display_name AS recorded_by_name,
                    u.username AS recorded_by_username
                FROM creator_connected_products p
                LEFT JOIN users u ON u.id = p.recorded_by_user_id
                WHERE p.creator_id = ?
                ORDER BY p.connected_at DESC, p.created_at DESC, p.id DESC
                """,
                (creator_id,),
            )
        ]
        if rows:
            return rows
        creator = conn.execute(
            """
            SELECT id, sample_product, connected_at
            FROM creators
            WHERE id = ?
            """,
            (creator_id,),
        ).fetchone()
        if creator is None or not str(creator["sample_product"] or "").strip():
            return []
        return [
            {
                "id": None,
                "creator_id": creator_id,
                "recorded_by_user_id": None,
                "product_name": creator["sample_product"],
                "connected_at": creator["connected_at"],
                "note": "历史导入",
                "created_at": None,
                "recorded_by_name": None,
                "recorded_by_username": None,
            }
        ]


def _insert_notification(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    creator_id: int | None,
    notification_type: str,
    title: str,
    body: str = "",
) -> int:
    cursor = conn.execute(
        """
        INSERT INTO notifications (user_id, creator_id, type, title, body)
        VALUES (?, ?, ?, ?, ?)
        """,
        (user_id, creator_id, notification_type, title, body),
    )
    return int(cursor.lastrowid)


def create_notification(
    user_id: int,
    creator_id: int | None,
    notification_type: str,
    title: str,
    body: str = "",
    db_path: Path | str = DB_PATH,
) -> int:
    with closing(connect(db_path)) as conn, conn:
        return _insert_notification(
            conn,
            user_id=user_id,
            creator_id=creator_id,
            notification_type=notification_type,
            title=title,
            body=body,
        )


def list_notifications(
    user_id: int,
    unread_only: bool = False,
    limit: int = 30,
    db_path: Path | str = DB_PATH,
) -> dict[str, Any]:
    conditions = ["n.user_id = ?"]
    params: list[Any] = [user_id]
    if unread_only:
        conditions.append("n.read_at IS NULL")
    with closing(connect(db_path)) as conn, conn:
        unread_count = conn.execute(
            "SELECT COUNT(*) AS total FROM notifications WHERE user_id = ? AND read_at IS NULL",
            (user_id,),
        ).fetchone()["total"]
        rows = [
            dict(row)
            for row in conn.execute(
                f"""
                SELECT
                    n.*,
                    c.name AS creator_name,
                    c.account AS creator_account,
                    c.brand AS creator_brand
                FROM notifications n
                LEFT JOIN creators c ON c.id = n.creator_id
                WHERE {" AND ".join(conditions)}
                ORDER BY n.read_at IS NOT NULL, n.created_at DESC, n.id DESC
                LIMIT ?
                """,
                [*params, limit],
            )
        ]
    return {"notifications": rows, "unread_count": int(unread_count)}


def mark_notification_read(
    notification_id: int,
    user_id: int,
    db_path: Path | str = DB_PATH,
) -> None:
    with closing(connect(db_path)) as conn, conn:
        cursor = conn.execute(
            """
            UPDATE notifications
            SET read_at = COALESCE(read_at, CURRENT_TIMESTAMP)
            WHERE id = ? AND user_id = ?
            """,
            (notification_id, user_id),
        )
        if cursor.rowcount == 0:
            raise ValueError(f"notification {notification_id} not found")


def mark_all_notifications_read(
    user_id: int,
    db_path: Path | str = DB_PATH,
) -> int:
    with closing(connect(db_path)) as conn, conn:
        cursor = conn.execute(
            """
            UPDATE notifications
            SET read_at = COALESCE(read_at, CURRENT_TIMESTAMP)
            WHERE user_id = ? AND read_at IS NULL
            """,
            (user_id,),
        )
        return int(cursor.rowcount)


def _mask_api_key(api_key: str | None) -> str | None:
    if not api_key:
        return None
    if len(api_key) <= 8:
        return "*" * len(api_key)
    return f"{api_key[:4]}...{api_key[-4:]}"


def _ai_config_payload(row: sqlite3.Row | dict[str, Any] | None, include_secret: bool = False) -> dict[str, Any]:
    if row is None:
        payload = {
            "provider": "openai",
            "base_url": "https://api.openai.com/v1",
            "model": "gpt-5.4-mini",
            "api_key": "",
            "temperature": 0.2,
            "enabled": False,
            "updated_at": None,
        }
    else:
        payload = dict(row)
        payload["enabled"] = bool(payload.get("enabled"))
        payload["temperature"] = float(payload.get("temperature") or 0.2)

    api_key = str(payload.get("api_key") or "")
    payload["has_api_key"] = bool(api_key)
    payload["api_key_hint"] = _mask_api_key(api_key)
    if not include_secret:
        payload.pop("api_key", None)
    return payload


def get_ai_config(
    db_path: Path | str = DB_PATH,
    include_secret: bool = False,
) -> dict[str, Any]:
    init_creator_library(db_path)
    with closing(connect(db_path)) as conn, conn:
        row = conn.execute("SELECT * FROM ai_model_config WHERE id = 1").fetchone()
    return _ai_config_payload(row, include_secret=include_secret)


def save_ai_config(
    config: dict[str, Any],
    user_id: int | None = None,
    db_path: Path | str = DB_PATH,
) -> dict[str, Any]:
    init_creator_library(db_path)
    provider = str(config.get("provider") or "custom").strip().lower() or "custom"
    base_url = str(config.get("base_url") or "").strip().rstrip("/")
    model = str(config.get("model") or "").strip()
    api_key = str(config.get("api_key") or "").strip()
    clear_api_key = bool(config.get("clear_api_key"))
    try:
        temperature = float(config.get("temperature", 0.2))
    except (TypeError, ValueError):
        temperature = 0.2
    temperature = min(2.0, max(0.0, temperature))
    enabled = 1 if bool(config.get("enabled")) else 0

    if not base_url.startswith(("http://", "https://")):
        raise ValueError("base_url must start with http:// or https://")
    if not model:
        raise ValueError("model is required")

    existing = get_ai_config(db_path, include_secret=True)
    if clear_api_key:
        stored_api_key = ""
    elif api_key:
        stored_api_key = api_key
    else:
        stored_api_key = str(existing.get("api_key") or "")

    with closing(connect(db_path)) as conn, conn:
        conn.execute(
            """
            INSERT INTO ai_model_config (
                id, provider, base_url, model, api_key, temperature, enabled, updated_by_user_id
            )
            VALUES (1, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                provider = excluded.provider,
                base_url = excluded.base_url,
                model = excluded.model,
                api_key = excluded.api_key,
                temperature = excluded.temperature,
                enabled = excluded.enabled,
                updated_by_user_id = excluded.updated_by_user_id,
                updated_at = CURRENT_TIMESTAMP
            """,
            (provider, base_url, model, stored_api_key, temperature, enabled, user_id),
        )
    return get_ai_config(db_path)


def follow_up_dashboard(
    user_id: int,
    user_role: str,
    filter_name: str = "active",
    brand: str | None = None,
    db_path: Path | str = DB_PATH,
) -> dict[str, Any]:
    if user_role not in VALID_USER_ROLES:
        raise ValueError(f"user_role must be one of: {', '.join(VALID_USER_ROLES)}")
    if brand is not None and brand not in VALID_BRANDS:
        raise ValueError(f"brand must be one of: {', '.join(VALID_BRANDS)}")

    access_conditions = ["c.assigned_bd_user_id IS NOT NULL", "COALESCE(c.is_hidden, 0) = 0"]
    access_params: list[Any] = []
    if user_role != ROLE_BOSS:
        access_conditions.append("c.assigned_bd_user_id = ?")
        access_params.append(user_id)

    conditions = list(access_conditions)
    params: list[Any] = list(access_params)
    if brand:
        conditions.append("c.brand = ?")
        params.append(brand)

    access_where_sql = " WHERE " + " AND ".join(access_conditions)
    where_sql = " WHERE " + " AND ".join(conditions)
    with closing(connect(db_path)) as conn, conn:
        counts_by_brand = {brand_name: 0 for brand_name in VALID_BRANDS}
        for row in conn.execute(
            f"""
            SELECT c.brand, COUNT(*) AS total
            FROM creators c
            {access_where_sql}
            GROUP BY c.brand
            """,
            access_params,
        ):
            if row["brand"] in counts_by_brand:
                counts_by_brand[row["brand"]] = int(row["total"])

        rows = [
            dict(row)
            for row in conn.execute(
                f"""
                SELECT
                    c.*,
                    bd.display_name AS assigned_bd_name,
                    bd.username AS assigned_bd_username,
                    latest.id AS latest_log_id,
                    latest.contact_method AS latest_contact_method,
                    latest.result AS latest_result,
                    latest.note AS latest_note,
                    latest.created_at AS latest_log_at
                FROM creators c
                LEFT JOIN users bd ON bd.id = c.assigned_bd_user_id
                LEFT JOIN follow_up_logs latest ON latest.id = (
                    SELECT id
                    FROM follow_up_logs
                    WHERE creator_id = c.id
                    ORDER BY created_at DESC, id DESC
                    LIMIT 1
                )
                {where_sql}
                ORDER BY
                    c.next_follow_up_at IS NULL,
                    c.next_follow_up_at ASC,
                    c.updated_at DESC,
                    c.id DESC
                """,
                params,
            )
        ]

        recent_logs = [
            dict(row)
            for row in conn.execute(
                f"""
                SELECT
                    l.*,
                    c.name AS creator_name,
                    c.account AS creator_account,
                    c.brand AS creator_brand,
                    u.display_name AS bd_name,
                    u.username AS bd_username
                FROM follow_up_logs l
                JOIN creators c ON c.id = l.creator_id
                LEFT JOIN users u ON u.id = l.bd_user_id
                {where_sql}
                ORDER BY l.created_at DESC, l.id DESC
                LIMIT 20
                """,
                params,
            )
        ]

    for row in rows:
        row["follow_up_status"] = row.get("follow_up_status") or FOLLOW_UP_STATUS_PENDING
        row["follow_up_priority"] = row.get("follow_up_priority") or FOLLOW_UP_PRIORITY_NORMAL
        row["due_state"] = _follow_up_due_state(row)

    metrics = {
        "assigned_total": len(rows),
        "active_total": sum(1 for row in rows if _follow_up_is_active(row)),
        "due_today": sum(1 for row in rows if row["due_state"] == "today"),
        "overdue": sum(1 for row in rows if row["due_state"] == "overdue"),
        "untouched": sum(1 for row in rows if row["due_state"] == "untouched"),
    }

    by_bd: dict[int, dict[str, Any]] = {}
    for row in rows:
        bd_id = int(row.get("assigned_bd_user_id") or 0)
        summary = by_bd.setdefault(
            bd_id,
            {
                "bd_user_id": bd_id,
                "bd_name": row.get("assigned_bd_name") or "未分配",
                "assigned_total": 0,
                "active_total": 0,
                "due_today": 0,
                "overdue": 0,
                "untouched": 0,
            },
        )
        summary["assigned_total"] += 1
        if _follow_up_is_active(row):
            summary["active_total"] += 1
        if row["due_state"] in {"today", "overdue", "untouched"}:
            summary[row["due_state"] if row["due_state"] != "today" else "due_today"] += 1

    def include_row(row: dict[str, Any]) -> bool:
        if filter_name == "all":
            return True
        if filter_name == "today":
            return row["due_state"] == "today"
        if filter_name == "overdue":
            return row["due_state"] == "overdue"
        if filter_name == "untouched":
            return row["due_state"] == "untouched"
        return _follow_up_is_active(row)

    return {
        "metrics": metrics,
        "by_bd": sorted(by_bd.values(), key=lambda item: (-item["overdue"], -item["due_today"], item["bd_name"])),
        "creators": [row for row in rows if include_row(row)],
        "recent_logs": recent_logs,
        "counts_by_brand": counts_by_brand,
        "brand": brand,
        "filter": filter_name,
    }


def creator_counts(
    db_path: Path | str = DB_PATH,
    brand: str | None = None,
    hidden: str = "visible",
) -> dict[str, int]:
    if brand is not None and brand not in VALID_BRANDS:
        raise ValueError(f"brand must be one of: {', '.join(VALID_BRANDS)}")
    if hidden not in {"visible", "hidden", "all"}:
        raise ValueError("hidden must be visible, hidden, or all")

    conditions: list[str] = []
    params: list[str] = []
    if brand:
        conditions.append("brand = ?")
        params.append(brand)
    if hidden == "visible":
        conditions.append("COALESCE(is_hidden, 0) = 0")
    elif hidden == "hidden":
        conditions.append("COALESCE(is_hidden, 0) = 1")
    conditions.append("(stage != ? OR COALESCE(account, '') != '' OR COALESCE(name, '') != '')")
    params.append(STAGE_SAMPLE_REQUEST)

    sql = "SELECT stage, COUNT(*) AS total FROM creators"
    if conditions:
        sql += " WHERE " + " AND ".join(conditions)
    sql += " GROUP BY stage"

    counts = {stage: 0 for stage in VALID_STAGES}
    with closing(connect(db_path)) as conn, conn:
        for row in conn.execute(sql, params):
            counts[row["stage"]] = int(row["total"])
    counts["全部"] = sum(counts.values())
    return counts


def update_stage(
    creator_id: int,
    stage: str,
    db_path: Path | str = DB_PATH,
) -> None:
    if stage not in VALID_STAGES:
        raise ValueError(f"stage must be one of: {', '.join(VALID_STAGES)}")

    with closing(connect(db_path)) as conn, conn:
        cursor = conn.execute(
            "UPDATE creators SET stage = ? WHERE id = ?",
            (stage, creator_id),
        )
        if cursor.rowcount == 0:
            raise ValueError(f"creator {creator_id} not found")


def mark_following_up(creator_id: int, db_path: Path | str = DB_PATH) -> None:
    update_stage(creator_id, STAGE_FOLLOWING_UP, db_path)


def mark_connected(creator_id: int, db_path: Path | str = DB_PATH) -> None:
    update_stage(creator_id, STAGE_CONNECTED, db_path)


def mark_sample_request(creator_id: int, db_path: Path | str = DB_PATH) -> None:
    update_stage(creator_id, STAGE_SAMPLE_REQUEST, db_path)
