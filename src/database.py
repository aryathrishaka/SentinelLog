import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "database" / "sentinellog.db"


def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(DB_PATH)


def initialize_database():
    with get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                hostname TEXT NOT NULL,
                pid INTEGER,
                status TEXT NOT NULL,
                invalid_user INTEGER,
                username TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                source_port INTEGER,
                event_type TEXT NOT NULL,

                UNIQUE (
                    timestamp, hostname, pid,
                    username, source_ip,
                    source_port, event_type
                )
            )
        """)

        conn.commit()


def store_events(events):
    with get_connection() as conn:
        before = conn.total_changes

        conn.executemany("""
            INSERT INTO security_events (
                timestamp,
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
        """, events)

        conn.commit()

        return conn.total_changes - before


def get_event_count():
    with get_connection() as conn:
        result = conn.execute(
            "SELECT COUNT(*) FROM security_events"
        ).fetchone()

        return result[0]


def get_failed_login_summary():
    with get_connection() as conn:
        return conn.execute("""
            SELECT source_ip, COUNT(*) AS failed_attempts
            FROM security_events
            WHERE event_type = 'LOGIN_FAILED'
            GROUP BY source_ip
            ORDER BY failed_attempts DESC
        """).fetchall()