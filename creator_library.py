from __future__ import annotations

import hashlib
import hmac
import sqlite3
import secrets
from contextlib import closing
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
    ("MOMOBD01", "BD01", ROLE_EMPLOYEE, "MOMO BD01"),
    ("MOMOBD02", "BD02", ROLE_EMPLOYEE, "MOMO BD02"),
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
COOPERATION_TYPE_OTHER = "其他"
VALID_COOPERATION_TYPES = (
    COOPERATION_TYPE_EMPTY,
    COOPERATION_TYPE_PUBLIC,
    COOPERATION_TYPE_DIRECT,
    COOPERATION_TYPE_OTHER,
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
    "followers",
    "gmv_range",
    "avg_video_views",
    "sample_status",
    "cooperation_type",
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
    followers INTEGER,
    gmv_range TEXT,
    avg_video_views INTEGER,
    sample_status TEXT NOT NULL DEFAULT '待审核',
    cooperation_type TEXT NOT NULL DEFAULT '未填写',
    assigned_bd_user_id INTEGER REFERENCES users(id),
    sample_decision_by_user_id INTEGER REFERENCES users(id),
    sample_decision_at TEXT,
    notes TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_creators_stage ON creators(stage);
CREATE INDEX IF NOT EXISTS idx_creators_platform_account ON creators(platform, account);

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
    followers,
    gmv_range,
    avg_video_views,
    sample_status,
    cooperation_type,
    assigned_bd_user_id,
    sample_decision_by_user_id,
    sample_decision_at,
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
    followers,
    gmv_range,
    avg_video_views,
    sample_status,
    cooperation_type,
    assigned_bd_user_id,
    sample_decision_by_user_id,
    sample_decision_at,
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
    followers,
    gmv_range,
    avg_video_views,
    sample_status,
    cooperation_type,
    assigned_bd_user_id,
    sample_decision_by_user_id,
    sample_decision_at,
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
    if not _creator_table_has_column(conn, "avg_video_views"):
        conn.execute("ALTER TABLE creators ADD COLUMN avg_video_views INTEGER")
    if not _creator_table_has_column(conn, "sample_status"):
        conn.execute("ALTER TABLE creators ADD COLUMN sample_status TEXT NOT NULL DEFAULT '待审核'")
    if not _creator_table_has_column(conn, "cooperation_type"):
        conn.execute("ALTER TABLE creators ADD COLUMN cooperation_type TEXT NOT NULL DEFAULT '未填写'")
    if not _creator_table_has_column(conn, "assigned_bd_user_id"):
        conn.execute("ALTER TABLE creators ADD COLUMN assigned_bd_user_id INTEGER REFERENCES users(id)")
    if not _creator_table_has_column(conn, "sample_decision_by_user_id"):
        conn.execute("ALTER TABLE creators ADD COLUMN sample_decision_by_user_id INTEGER REFERENCES users(id)")
    if not _creator_table_has_column(conn, "sample_decision_at"):
        conn.execute("ALTER TABLE creators ADD COLUMN sample_decision_at TEXT")
    conn.execute("UPDATE creators SET brand = ? WHERE brand IS NULL OR brand = ''", (BRAND_MIR,))
    conn.execute(
        "UPDATE creators SET sample_status = ? WHERE sample_status IS NULL OR sample_status = ''",
        (SAMPLE_STATUS_REVIEW,),
    )
    conn.execute(
        "UPDATE creators SET cooperation_type = ? WHERE cooperation_type IS NULL OR cooperation_type = ''",
        (COOPERATION_TYPE_EMPTY,),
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
            followers,
            gmv_range,
            avg_video_views,
            sample_status,
            cooperation_type,
            assigned_bd_user_id,
            sample_decision_by_user_id,
            sample_decision_at,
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
            followers,
            gmv_range,
            avg_video_views,
            sample_status,
            cooperation_type,
            assigned_bd_user_id,
            sample_decision_by_user_id,
            sample_decision_at,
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
            followers,
            gmv_range,
            avg_video_views,
            sample_status,
            cooperation_type,
            assigned_bd_user_id,
            sample_decision_by_user_id,
            sample_decision_at,
            notes,
            created_at,
            updated_at
        FROM creators
        WHERE stage = '样品申请';
        """
    )


def _rebuild_creators_table(conn: sqlite3.Connection) -> None:
    old_has_brand = _creator_table_has_column(conn, "brand")
    old_has_gmv_range = _creator_table_has_column(conn, "gmv_range")
    old_has_avg_video_views = _creator_table_has_column(conn, "avg_video_views")
    old_has_sample_status = _creator_table_has_column(conn, "sample_status")
    old_has_cooperation_type = _creator_table_has_column(conn, "cooperation_type")
    old_has_assigned_bd_user_id = _creator_table_has_column(conn, "assigned_bd_user_id")
    old_has_sample_decision_by_user_id = _creator_table_has_column(conn, "sample_decision_by_user_id")
    old_has_sample_decision_at = _creator_table_has_column(conn, "sample_decision_at")
    brand_select = "brand" if old_has_brand else f"'{BRAND_MIR}'"
    gmv_range_select = "gmv_range" if old_has_gmv_range else "NULL"
    avg_video_views_select = "avg_video_views" if old_has_avg_video_views else "NULL"
    sample_status_select = "sample_status" if old_has_sample_status else f"'{SAMPLE_STATUS_REVIEW}'"
    cooperation_type_select = (
        "cooperation_type" if old_has_cooperation_type else f"'{COOPERATION_TYPE_EMPTY}'"
    )
    assigned_bd_user_id_select = "assigned_bd_user_id" if old_has_assigned_bd_user_id else "NULL"
    sample_decision_by_user_id_select = (
        "sample_decision_by_user_id" if old_has_sample_decision_by_user_id else "NULL"
    )
    sample_decision_at_select = "sample_decision_at" if old_has_sample_decision_at else "NULL"
    conn.executescript(
        f"""
        PRAGMA foreign_keys = OFF;

        DROP VIEW IF EXISTS "跟进中";
        DROP VIEW IF EXISTS "已建联";
        DROP VIEW IF EXISTS "样品申请";
        DROP TRIGGER IF EXISTS trg_creators_updated_at;
        DROP INDEX IF EXISTS idx_creators_stage;
        DROP INDEX IF EXISTS idx_creators_platform_account;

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
            followers INTEGER,
            gmv_range TEXT,
            avg_video_views INTEGER,
            sample_status TEXT NOT NULL DEFAULT '待审核',
            cooperation_type TEXT NOT NULL DEFAULT '未填写',
            assigned_bd_user_id INTEGER REFERENCES users(id),
            sample_decision_by_user_id INTEGER REFERENCES users(id),
            sample_decision_at TEXT,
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
            followers,
            gmv_range,
            avg_video_views,
            sample_status,
            cooperation_type,
            assigned_bd_user_id,
            sample_decision_by_user_id,
            sample_decision_at,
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
            followers,
            {gmv_range_select},
            {avg_video_views_select},
            {sample_status_select},
            {cooperation_type_select},
            {assigned_bd_user_id_select},
            {sample_decision_by_user_id_select},
            {sample_decision_at_select},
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
        "approve": SAMPLE_STATUS_APPROVED,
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
            SELECT id, stage, sample_status, cooperation_type
            FROM creators
            WHERE id = ?
            """,
            (creator_id,),
        ).fetchone()
        if creator is None:
            raise ValueError(f"creator {creator_id} not found")
        if creator["stage"] != STAGE_SAMPLE_REQUEST:
            raise ValueError("only sample requests can be assigned")
        if creator["sample_status"] != SAMPLE_STATUS_APPROVED:
            raise ValueError("only approved sample requests can be assigned")
        if creator["cooperation_type"] != COOPERATION_TYPE_PUBLIC:
            raise ValueError("only public collaborations can be assigned to BD")

        conn.execute(
            "UPDATE creators SET assigned_bd_user_id = ? WHERE id = ?",
            (bd_user_id, creator_id),
        )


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
) -> list[dict[str, Any]]:
    if brand is not None and brand not in VALID_BRANDS:
        raise ValueError(f"brand must be one of: {', '.join(VALID_BRANDS)}")
    if stage is not None and stage not in VALID_STAGES:
        raise ValueError(f"stage must be one of: {', '.join(VALID_STAGES)}")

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
                OR c.notes LIKE ?
            )"""
        )
        like_search = f"%{search}%"
        params.extend([like_search] * 8)
    if conditions:
        sql += " WHERE " + " AND ".join(conditions)
    sql += " ORDER BY c.updated_at DESC, c.id DESC"

    with closing(connect(db_path)) as conn, conn:
        return [dict(row) for row in conn.execute(sql, params)]


def creator_counts(
    db_path: Path | str = DB_PATH,
    brand: str | None = None,
) -> dict[str, int]:
    if brand is not None and brand not in VALID_BRANDS:
        raise ValueError(f"brand must be one of: {', '.join(VALID_BRANDS)}")

    conditions: list[str] = []
    params: list[str] = []
    if brand:
        conditions.append("brand = ?")
        params.append(brand)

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
