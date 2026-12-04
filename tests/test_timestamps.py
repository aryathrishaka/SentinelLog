import sqlite3

import pytest

from src import database
from src.timestamps import (
    normalize_timestamp_iso,
    parse_utc_offset,
    parse_stored_timestamp
)
from src.parser import parse_log_line
from src.detector import run_detection
from src.alerts import (
    initialize_alert_table,
    store_alerts,
    get_alert_count
)


SAMPLE_LOG = (
    "Dec  4 10:05:01 ubuntu sshd[1201]: "
    "Failed password for admin from "
    "192.0.2.10 port 51001 ssh2"
)


@pytest.fixture
def isolated_database(tmp_path, monkeypatch):

    db_path = tmp_path / "timestamp_test.db"

    monkeypatch.setattr(
        database,
        "DB_PATH",
        db_path
    )

    database.initialize_database()
    initialize_alert_table()

    return db_path


# ==================================================
# TIMESTAMP CONVERSION TESTS
# ==================================================

def test_standard_utc():

    result = normalize_timestamp_iso(
        "Dec 4 10:05:01",
        2026,
        "+00:00"
    )

    assert result == "2026-12-04T10:05:01+00:00"


def test_positive_offset():

    result = normalize_timestamp_iso(
        "Dec 4 10:05:01",
        2026,
        "+05:30"
    )

    assert result == "2026-12-04T04:35:01+00:00"


def test_negative_offset():

    result = normalize_timestamp_iso(
        "Dec 4 10:05:01",
        2026,
        "-05:00"
    )

    assert result == "2026-12-04T15:05:01+00:00"


def test_previous_year_rollover():

    result = normalize_timestamp_iso(
        "Jan 1 02:00:00",
        2027,
        "+05:30"
    )

    assert result == "2026-12-31T20:30:00+00:00"


def test_next_year_rollover():

    result = normalize_timestamp_iso(
        "Dec 31 23:30:00",
        2026,
        "-02:00"
    )

    assert result == "2027-01-01T01:30:00+00:00"


def test_valid_leap_year():

    result = normalize_timestamp_iso(
        "Feb 29 10:00:00",
        2028
    )

    assert result == "2028-02-29T10:00:00+00:00"


def test_invalid_leap_year():

    with pytest.raises(ValueError):

        normalize_timestamp_iso(
            "Feb 29 10:00:00",
            2026
        )


@pytest.mark.parametrize(
    "offset",
    [
        "IST",
        "UTC",
        "+15:00",
        "+05:99",
        "+14:30",
        "0530",
        "invalid"
    ]
)
def test_invalid_offsets(offset):

    with pytest.raises(ValueError):

        parse_utc_offset(offset)


def test_naive_stored_timestamp_rejected():

    with pytest.raises(ValueError):

        parse_stored_timestamp(
            "2026-12-04T10:05:01"
        )


# ==================================================
# PARSER TESTS
# ==================================================

def test_parser_timestamp_metadata():

    event = parse_log_line(
        SAMPLE_LOG,
        year=2026,
        utc_offset="+05:30"
    )

    assert event is not None

    assert event["source_year"] == 2026

    assert event["source_utc_offset"] == "+05:30"

    assert (
        event["timestamp_utc"]
        == "2026-12-04T04:35:01+00:00"
    )


# ==================================================
# DATABASE DEDUPLICATION TESTS
# ==================================================

def test_same_event_different_years(
    isolated_database
):

    first = parse_log_line(
        SAMPLE_LOG,
        year=2025
    )

    second = parse_log_line(
        SAMPLE_LOG,
        year=2026
    )

    inserted = database.store_events(
        [first, second]
    )

    assert inserted == 2

    assert database.get_event_count() == 2


def test_same_event_different_offsets(
    isolated_database
):

    first = parse_log_line(
        SAMPLE_LOG,
        utc_offset="+00:00"
    )

    second = parse_log_line(
        SAMPLE_LOG,
        utc_offset="+05:30"
    )

    inserted = database.store_events(
        [first, second]
    )

    assert inserted == 2


def test_equivalent_utc_events_are_duplicates(
    isolated_database
):

    first = parse_log_line(
        SAMPLE_LOG,
        utc_offset="+00:00"
    )

    second_log = SAMPLE_LOG.replace(
        "10:05:01",
        "15:35:01"
    )

    second = parse_log_line(
        second_log,
        utc_offset="+05:30"
    )

    assert (
        first["timestamp_utc"]
        == second["timestamp_utc"]
    )

    inserted = database.store_events(
        [first, second]
    )

    assert inserted == 1

    assert database.get_event_count() == 1


def test_repeated_ingestion(
    isolated_database
):

    event = parse_log_line(SAMPLE_LOG)

    assert database.store_events([event]) == 1

    assert database.store_events([event]) == 0

    assert database.get_event_count() == 1


# ==================================================
# MIGRATION TESTS
# ==================================================

def test_legacy_migration_and_idempotency(
    tmp_path,
    monkeypatch
):

    db_path = tmp_path / "legacy.db"

    monkeypatch.setattr(
        database,
        "DB_PATH",
        db_path
    )

    conn = sqlite3.connect(db_path)

    conn.execute("""
        CREATE TABLE security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            hostname TEXT NOT NULL,
            pid INTEGER,
            status TEXT NOT NULL,
            invalid_user INTEGER,
            username TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            source_port INTEGER,
            event_type TEXT NOT NULL
        )
    """)

    conn.execute("""
        INSERT INTO security_events
        VALUES (
            25,
            'Dec 4 10:05:01',
            'ubuntu',
            1201,
            'Failed',
            0,
            'admin',
            '192.0.2.10',
            51001,
            'LOGIN_FAILED'
        )
    """)

    conn.commit()
    conn.close()

    database.initialize_database()

    database.initialize_database()

    conn = sqlite3.connect(db_path)

    result = conn.execute("""
        SELECT
            id,
            timestamp,
            timestamp_utc,
            source_year,
            source_utc_offset
        FROM security_events
    """).fetchall()

    conn.close()

    assert result == [
        (
            25,
            "Dec 4 10:05:01",
            "2026-12-04T10:05:01+00:00",
            2026,
            "+00:00"
        )
    ]


# ==================================================
# CROSS-TIMEZONE DETECTION TESTS
# ==================================================

def test_cross_timezone_correlation(
    isolated_database
):

    events = []

    for index in range(5):

        offset = (
            "+00:00"
            if index % 2 == 0
            else "+05:30"
        )

        local_time = (
            f"10:00:{index:02d}"
            if offset == "+00:00"
            else f"15:30:{index:02d}"
        )

        log = (
            f"Dec 4 {local_time} "
            f"ubuntu sshd[{1300 + index}]: "
            "Failed password for admin "
            "from 192.0.2.10 "
            f"port {52000 + index} ssh2"
        )

        event = parse_log_line(
            log,
            year=2026,
            utc_offset=offset
        )

        assert event is not None

        events.append(event)

    assert database.store_events(events) == 5

    alerts = run_detection()

    brute_force_alerts = [
        alert for alert in alerts
        if alert["rule_id"] == "ssh_brute_force"
    ]

    assert len(brute_force_alerts) == 1

    assert brute_force_alerts[0]["event_count"] == 5

    assert (
        brute_force_alerts[0]["timestamp"]
        == "2026-12-04T10:00:04+00:00"
    )

    assert store_alerts(alerts) == 1

    assert store_alerts(run_detection()) == 0

    assert get_alert_count() == 1


def test_no_correlation_across_different_years(
    isolated_database
):

    events = []

    for year in range(2022, 2027):

        event = parse_log_line(
            SAMPLE_LOG,
            year=year
        )

        events.append(event)

    database.store_events(events)

    assert database.get_event_count() == 5

    assert run_detection() == []