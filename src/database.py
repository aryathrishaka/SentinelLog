import sqlite3

from pathlib import Path
from contextlib import closing

from src.timestamps import (
    DEFAULT_YEAR,
    DEFAULT_UTC_OFFSET,
    normalize_timestamp_iso
)


BASE_DIR = Path(__file__).resolve().parent.parent

DB_PATH = BASE_DIR / "data" / "database" / "sentinellog.db"


def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(DB_PATH)


def create_event_table(conn, table_name="security_events"):

    if table_name not in (
        "security_events",
        "security_events_new"
    ):
        raise ValueError("Invalid table name.")

    conn.execute(f"""
        CREATE TABLE IF NOT EXISTS {table_name} (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            timestamp_utc TEXT NOT NULL,
            source_year INTEGER NOT NULL,
            source_utc_offset TEXT NOT NULL,
            hostname TEXT NOT NULL,
            pid INTEGER,
            status TEXT NOT NULL,
            invalid_user INTEGER,
            username TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            source_port INTEGER,
            event_type TEXT NOT NULL,

            UNIQUE (
                timestamp_utc,
                hostname,
                pid,
                username,
                source_ip,
                source_port,
                event_type
            )
        )
    """)


def migrate_legacy_events(conn):

    rows = conn.execute("""
        SELECT
            id,
            timestamp,
            hostname,
            pid,
            status,
            invalid_user,
            username,
            source_ip,
            source_port,
            event_type
        FROM security_events
        ORDER BY id
    """).fetchall()

    create_event_table(
        conn,
        "security_events_new"
    )

    for row in rows:

        timestamp_utc = normalize_timestamp_iso(
            row[1],
            DEFAULT_YEAR,
            DEFAULT_UTC_OFFSET
        )

        conn.execute("""
            INSERT INTO security_events_new (
                id,
                timestamp,
                timestamp_utc,
                source_year,
                source_utc_offset,
                hostname,
                pid,
                status,
                invalid_user,
                username,
                source_ip,
                source_port,
                event_type
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            row[0],
            row[1],
            timestamp_utc,
            DEFAULT_YEAR,
            DEFAULT_UTC_OFFSET,
            *row[2:]
        ))

    migrated_count = conn.execute("""
        SELECT COUNT(*)
        FROM security_events_new
    """).fetchone()[0]

    if migrated_count != len(rows):
        raise RuntimeError(
            "Migration verification failed."
        )

    conn.execute("DROP TABLE security_events")

    conn.execute("""
        ALTER TABLE security_events_new
        RENAME TO security_events
    """)


def initialize_database():

    with closing(get_connection()) as conn:

        try:

            conn.execute("BEGIN IMMEDIATE")

            table_exists = conn.execute("""
                SELECT name
                FROM sqlite_master
                WHERE type = 'table'
                AND name = 'security_events'
            """).fetchone()

            if not table_exists:

                create_event_table(conn)

            else:

                columns = {
                    row[1]
                    for row in conn.execute(
                        "PRAGMA table_info(security_events)"
                    ).fetchall()
                }

                timestamp_columns = {
                    "timestamp_utc",
                    "source_year",
                    "source_utc_offset"
                }

                if timestamp_columns.issubset(columns):
                    pass

                elif timestamp_columns.intersection(columns):
                    raise RuntimeError(
                        "Unexpected partial timestamp schema."
                    )

                else:
                    migrate_legacy_events(conn)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_event_timestamp
                ON security_events(timestamp_utc)
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_event_source_ip
                ON security_events(source_ip)
            """)

            conn.commit()

        except Exception:

            conn.rollback()
            raise


def store_events(events):

    records = []

    for event in events:

        record = event.copy()

        record.setdefault(
            "source_year",
            DEFAULT_YEAR
        )

        record.setdefault(
            "source_utc_offset",
            DEFAULT_UTC_OFFSET
        )

        if "timestamp_utc" not in record:

            record["timestamp_utc"] = normalize_timestamp_iso(
                record["timestamp"],
                record["source_year"],
                record["source_utc_offset"]
            )

        records.append(record)

    with closing(get_connection()) as conn:

        before = conn.total_changes

        conn.executemany("""
            INSERT INTO security_events (
                timestamp,
                timestamp_utc,
                source_year,
                source_utc_offset,
                hostname,
                pid,
                status,
                invalid_user,
                username,
                source_ip,
                source_port,
                event_type
            )
            VALUES (
                :timestamp,
                :timestamp_utc,
                :source_year,
                :source_utc_offset,
                :hostname,
                :pid,
                :status,
                :invalid_user,
                :username,
                :source_ip,
                :source_port,
                :event_type
            )
            ON CONFLICT DO NOTHING
        """, records)

        conn.commit()

        return conn.total_changes - before


def get_event_count():

    with closing(get_connection()) as conn:

        result = conn.execute("""
            SELECT COUNT(*)
            FROM security_events
        """).fetchone()

        return result[0]


def get_failed_login_summary():

    with closing(get_connection()) as conn:

        return conn.execute("""
            SELECT
                source_ip,
                COUNT(*) AS failed_attempts
            FROM security_events
            WHERE event_type = 'LOGIN_FAILED'
            GROUP BY source_ip
            ORDER BY failed_attempts DESC
        """).fetchall()