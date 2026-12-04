from datetime import datetime, timedelta, timezone

from src.detector import (
    detect_threshold,
    detect_success_after_failures,
    normalize_timestamp
)
from src.config_loader import load_detection_rules


BASE_TIME = datetime(
    2026, 12, 4, 10, 0, 0,
    tzinfo=timezone.utc
)

RULES = load_detection_rules()


def make_event(
    event_id,
    seconds,
    event_type="LOGIN_FAILED",
    ip="192.0.2.10",
    username="admin",
    hostname="ubuntu",
    invalid_user=False
):
    return {
        "id": event_id,
        "event_time": BASE_TIME + timedelta(seconds=seconds),
        "event_type": event_type,
        "hostname": hostname,
        "source_ip": ip,
        "username": username,
        "invalid_user": invalid_user
    }


def brute_force(events):
    return detect_threshold(
        events,
        "ssh_brute_force",
        RULES["ssh_brute_force"]
    )


def success_after_failures(events):
    return detect_success_after_failures(
        events,
        RULES["success_after_failures"]
    )


def test_brute_force_detected():
    events = [
        make_event(i + 1, i * 10)
        for i in range(5)
    ]

    alerts = brute_force(events)

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "HIGH"
    assert alerts[0]["event_count"] == 5


def test_below_threshold():
    events = [
        make_event(i + 1, i * 10)
        for i in range(4)
    ]

    assert brute_force(events) == []


def test_failures_outside_time_window():
    events = [
        make_event(i + 1, i * 301)
        for i in range(5)
    ]

    assert brute_force(events) == []


def test_exact_time_window_boundary():
    events = [
        make_event(1, 0),
        make_event(2, 60),
        make_event(3, 120),
        make_event(4, 180),
        make_event(5, 300)
    ]

    assert len(brute_force(events)) == 1


def test_outside_time_window_boundary():
    events = [
        make_event(1, 0),
        make_event(2, 60),
        make_event(3, 120),
        make_event(4, 180),
        make_event(5, 301)
    ]

    assert brute_force(events) == []


def test_different_ips_not_combined():
    events = [
        make_event(
            i + 1,
            i * 10,
            ip=f"192.0.2.{i + 1}"
        )
        for i in range(5)
    ]

    assert brute_force(events) == []


def test_different_hosts_not_combined():
    events = [
        make_event(
            i + 1,
            i * 10,
            hostname=f"host-{i}"
        )
        for i in range(5)
    ]

    assert brute_force(events) == []


def test_normal_successful_logins():
    events = [
        make_event(
            i + 1,
            i * 10,
            event_type="LOGIN_SUCCESS"
        )
        for i in range(10)
    ]

    assert brute_force(events) == []
    assert success_after_failures(events) == []


def test_success_after_repeated_failures():
    events = [
        make_event(i + 1, i * 10)
        for i in range(5)
    ]

    events.append(
        make_event(6, 50, event_type="LOGIN_SUCCESS")
    )

    alerts = success_after_failures(events)

    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 6
    assert alerts[0]["evidence_ids"] == [1, 2, 3, 4, 5, 6]


def test_success_from_different_ip():
    events = [
        make_event(i + 1, i * 10)
        for i in range(5)
    ]

    events.append(
        make_event(
            6,
            50,
            event_type="LOGIN_SUCCESS",
            ip="192.0.2.50"
        )
    )

    assert success_after_failures(events) == []


def test_success_for_different_username():
    events = [
        make_event(i + 1, i * 10)
        for i in range(5)
    ]

    events.append(
        make_event(
            6,
            50,
            event_type="LOGIN_SUCCESS",
            username="alice"
        )
    )

    assert success_after_failures(events) == []


def test_invalid_username_detection():
    events = [
        make_event(1, 0, username="guest", invalid_user=True),
        make_event(2, 10, username="test", invalid_user=True)
    ]

    alerts = detect_threshold(
        events,
        "invalid_user_attempts",
        RULES["invalid_user_attempts"]
    )

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "MEDIUM"


def test_valid_user_failures_not_invalid_user_alert():
    events = [
        make_event(1, 0),
        make_event(2, 10)
    ]

    alerts = detect_threshold(
        events,
        "invalid_user_attempts",
        RULES["invalid_user_attempts"]
    )

    assert alerts == []


def test_configurable_threshold():
    custom_rule = RULES["ssh_brute_force"].copy()
    custom_rule["threshold"] = 6

    events = [
        make_event(i + 1, i * 10)
        for i in range(5)
    ]

    alerts = detect_threshold(
        events,
        "ssh_brute_force",
        custom_rule
    )

    assert alerts == []


def test_timestamp_normalization():
    result = normalize_timestamp(
        "Dec 4 10:00:01",
        2026
    )

    assert result.isoformat() == "2026-12-04T10:00:01+00:00"