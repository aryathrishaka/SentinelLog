from datetime import datetime, timedelta, timezone

from src.windows_detector import detect_windows_threats


BASE_TIME = datetime(
    2026, 12, 8, 10, 0, 0,
    tzinfo=timezone.utc
)


def make_event(
    event_id,
    record_id,
    seconds=0,
    username="testuser",
    source_ip="192.0.2.10",
    hostname="TEST-PC",
    logon_type=3
):
    return {
        "event_id": event_id,
        "record_id": record_id,
        "timestamp_utc": (
            BASE_TIME + timedelta(seconds=seconds)
        ).isoformat(),
        "hostname": hostname,
        "username": username,
        "source_ip": source_ip,
        "logon_type": logon_type
    }


def failed_events(count=5):
    return [
        make_event(4625, i + 1, seconds=i * 10)
        for i in range(count)
    ]


def test_empty_events():
    assert detect_windows_threats([]) == []


def test_normal_successful_login():
    events = [make_event(4624, 1)]

    assert detect_windows_threats(events) == []


def test_normal_system_service_login():
    events = [
        make_event(
            4624, 1,
            username="SYSTEM",
            source_ip=None,
            logon_type=5
        )
    ]

    assert detect_windows_threats(events) == []


def test_special_privileges_not_automatically_flagged():
    events = [make_event(4672, 1)]

    assert detect_windows_threats(events) == []


def test_below_failure_threshold():
    assert detect_windows_threats(
        failed_events(4)
    ) == []


def test_repeated_failures():
    alerts = detect_windows_threats(
        failed_events()
    )

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "windows_repeated_failures"
    assert alerts[0]["severity"] == "HIGH"
    assert alerts[0]["event_count"] == 5


def test_success_after_failures():
    events = failed_events()
    events.append(make_event(4624, 6, seconds=60))

    alerts = detect_windows_threats(events)

    assert len(alerts) == 2
    assert alerts[1]["rule_id"] == "windows_success_after_failures"
    assert alerts[1]["event_count"] == 6


def test_failures_outside_time_window():
    events = [
        make_event(4625, i + 1, seconds=i * 301)
        for i in range(5)
    ]

    assert detect_windows_threats(events) == []


def test_different_accounts_not_combined():
    events = [
        make_event(
            4625, i + 1,
            seconds=i * 10,
            username=f"user{i}"
        )
        for i in range(5)
    ]

    assert detect_windows_threats(events) == []


def test_different_source_ips_not_combined():
    events = [
        make_event(
            4625, i + 1,
            seconds=i * 10,
            source_ip=f"192.0.2.{i + 1}"
        )
        for i in range(5)
    ]

    assert detect_windows_threats(events) == []


def test_audit_log_cleared():
    alerts = detect_windows_threats([
        make_event(1102, 1)
    ])

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "windows_audit_log_cleared"
    assert alerts[0]["severity"] == "HIGH"


def test_account_created():
    alerts = detect_windows_threats([
        make_event(4720, 1)
    ])

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "windows_account_created"
    assert alerts[0]["severity"] == "MEDIUM"


def test_duplicate_events_not_counted():
    event = make_event(4625, 1)

    assert detect_windows_threats(
        [event] * 5
    ) == []


def test_unsorted_events():
    alerts = detect_windows_threats(
        list(reversed(failed_events()))
    )

    assert len(alerts) == 1
    assert alerts[0]["evidence_ids"] == [1, 2, 3, 4, 5]
