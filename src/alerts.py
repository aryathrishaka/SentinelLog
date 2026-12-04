import json
import hashlib
from contextlib import closing

from src.database import get_connection


def initialize_alert_table():
    with closing(get_connection()) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_hash TEXT UNIQUE NOT NULL,
                rule_id TEXT NOT NULL,
                alert_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                hostname TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                username TEXT,
                event_count INTEGER NOT NULL,
                evidence_ids TEXT NOT NULL,
                mitre_attack TEXT,
                description TEXT,
                status TEXT NOT NULL DEFAULT 'OPEN',
                analyst_notes TEXT DEFAULT '',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.commit()


def generate_alert_hash(alert):
    identity = {
        "rule_id": alert["rule_id"],
        "hostname": alert["hostname"],
        "source_ip": alert["source_ip"],
        "timestamp": alert["timestamp"],
        "evidence_ids": alert["evidence_ids"]
    }

    payload = json.dumps(identity, sort_keys=True)

    return hashlib.sha256(
        payload.encode("utf-8")
    ).hexdigest()


def store_alerts(alerts):
    records = []

    for alert in alerts:
        record = alert.copy()

        record["alert_hash"] = generate_alert_hash(alert)

        record["evidence_ids"] = json.dumps(
            alert["evidence_ids"]
        )

        records.append(record)

    with closing(get_connection()) as conn:
        before = conn.total_changes

        conn.executemany("""
            INSERT INTO security_alerts (
                alert_hash,
                rule_id,
                alert_name,
                severity,
                timestamp,
                hostname,
                source_ip,
                username,
                event_count,
                evidence_ids,
                mitre_attack,
                description
            )
            VALUES (
                :alert_hash,
                :rule_id,
                :alert_name,
                :severity,
                :timestamp,
                :hostname,
                :source_ip,
                :username,
                :event_count,
                :evidence_ids,
                :mitre_attack,
                :description
            )
            ON CONFLICT(alert_hash) DO NOTHING
        """, records)

        conn.commit()

        return conn.total_changes - before


def get_alert_count():
    with closing(get_connection()) as conn:
        return conn.execute("""
            SELECT COUNT(*) FROM security_alerts
        """).fetchone()[0]


def get_alert_summary():
    with closing(get_connection()) as conn:
        return conn.execute("""
            SELECT severity, COUNT(*)
            FROM security_alerts
            GROUP BY severity
            ORDER BY CASE severity
                WHEN 'CRITICAL' THEN 1
                WHEN 'HIGH' THEN 2
                WHEN 'MEDIUM' THEN 3
                WHEN 'LOW' THEN 4
                ELSE 5
            END
        """).fetchall()