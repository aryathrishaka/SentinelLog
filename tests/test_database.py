import json
import pytest
from contextlib import closing

from src import database
from src.parser import parse_log_line
from src.detector import run_detection
from src.alerts import (
    initialize_alert_table,
    store_alerts,
    get_alert_count,
    get_alert_summary
)


@pytest.fixture
def test_db(tmp_path, monkeypatch):
    db_path = tmp_path / "test_sentinellog.db"

    monkeypatch.setattr(database, "DB_PATH", db_path)

    database.initialize_database()
    initialize_alert_table()

    return db_path


def make_failed_events(count=5):
    events = []

    for i in range(count):
        line = (
            f"Dec 4 10:00:{i:02d} ubuntu sshd[{1200+i}]: "
            f"Failed password for admin from "
            f"192.0.2.10 port {51000+i} ssh2"
        )

        events.append(parse_log_line(line))

    return events


def test_database_creation(test_db):
    assert test_db.exists()
    assert database.get_event_count() == 0


def test_event_insertion(test_db):
    events = make_failed_events()

    inserted = database.store_events(events)

    assert inserted == 5
    assert database.get_event_count() == 5


def test_duplicate_event_prevention(test_db):
    events = make_failed_events()

    assert database.store_events(events) == 5
    assert database.store_events(events) == 0
    assert database.get_event_count() == 5


def test_failed_login_summary(test_db):
    database.store_events(make_failed_events())

    summary = database.get_failed_login_summary()

    assert summary == [("192.0.2.10", 5)]


def test_alert_insertion(test_db):
    database.store_events(make_failed_events())

    alerts = run_detection(year=2026)

    assert len(alerts) == 1
    assert store_alerts(alerts) == 1
    assert get_alert_count() == 1


def test_duplicate_alert_prevention(test_db):
    database.store_events(make_failed_events())

    alerts = run_detection(year=2026)

    assert store_alerts(alerts) == 1
    assert store_alerts(alerts) == 0
    assert get_alert_count() == 1


def test_alert_severity_summary(test_db):
    database.store_events(make_failed_events())

    store_alerts(run_detection(year=2026))

    assert get_alert_summary() == [("HIGH", 1)]


def test_alert_evidence_storage(test_db):
    database.store_events(make_failed_events())

    store_alerts(run_detection(year=2026))

    with closing(database.get_connection()) as conn:
        row = conn.execute("""
            SELECT evidence_ids, event_count
            FROM security_alerts
        """).fetchone()

        evidence_ids = json.loads(row[0])

        stored_ids = [
            event[0]
            for event in conn.execute("""
                SELECT id FROM security_events
                ORDER BY id
            """).fetchall()
        ]

    assert evidence_ids == stored_ids
    assert row[1] == 5


def test_investigation_persistence(test_db):
    database.store_events(make_failed_events())

    alerts = run_detection(year=2026)
    store_alerts(alerts)

    notes = "Repeated failed SSH authentication detected."

    with closing(database.get_connection()) as conn:
        conn.execute("""
            UPDATE security_alerts
            SET status = ?, analyst_notes = ?
        """, ("INVESTIGATING", notes))

        conn.commit()

    with closing(database.get_connection()) as conn:
        result = conn.execute("""
            SELECT status, analyst_notes
            FROM security_alerts
        """).fetchone()

    assert result == ("INVESTIGATING", notes)


def test_reingestion_preserves_investigation(test_db):
    database.store_events(make_failed_events())

    alerts = run_detection(year=2026)
    store_alerts(alerts)

    with closing(database.get_connection()) as conn:
        conn.execute("""
            UPDATE security_alerts
            SET status = 'INVESTIGATING',
                analyst_notes = 'Under review'
        """)

        conn.commit()

    assert store_alerts(alerts) == 0

    with closing(database.get_connection()) as conn:
        result = conn.execute("""
            SELECT status, analyst_notes
            FROM security_alerts
        """).fetchone()

    assert result == ("INVESTIGATING", "Under review")