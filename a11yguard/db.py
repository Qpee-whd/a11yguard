import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

DB_PATH = Path(__file__).resolve().parent.parent / "a11yguard.sqlite3"


def get_db_path() -> Path:
    configured = os.environ.get("A11YGUARD_DB")
    return Path(configured).expanduser() if configured else DB_PATH


def connect() -> sqlite3.Connection:
    path = get_db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=10000")
    return conn


@contextmanager
def transaction() -> Iterator[sqlite3.Connection]:
    conn = connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        yield conn
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


@contextmanager
def read_connection() -> Iterator[sqlite3.Connection]:
    conn = connect()
    try:
        yield conn
    finally:
        conn.close()


def init_db() -> None:
    conn = connect()
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            """CREATE TABLE IF NOT EXISTS audit_tasks (
                id TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                status TEXT NOT NULL,
                html TEXT NOT NULL,
                result_json TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS audit_findings (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL REFERENCES audit_tasks(id),
                rule TEXT NOT NULL,
                severity TEXT NOT NULL,
                line INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS repair_patches (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL REFERENCES audit_tasks(id),
                status TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT 'local_template',
                original_html TEXT NOT NULL,
                fixed_html TEXT NOT NULL,
                diff TEXT NOT NULL,
                created_at TEXT NOT NULL
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS event_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT,
                event TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )"""
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_task ON audit_findings(task_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_patches_task ON repair_patches(task_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_task_id ON event_logs(task_id, id)")
        # 增量迁移：repair_patches 旧表没有 source 列
        existing_cols = [row[1] for row in conn.execute("PRAGMA table_info(repair_patches)").fetchall()]
        if "source" not in existing_cols:
            conn.execute("ALTER TABLE repair_patches ADD COLUMN source TEXT NOT NULL DEFAULT 'local_template'")
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()
