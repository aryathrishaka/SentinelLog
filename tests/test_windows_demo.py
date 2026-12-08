from collections import Counter

from src.windows_demo import get_windows_demo_events
from src.windows_detector import detect_windows_threats
from src.windows_parser import EVENT_TYPES, LOGON_TYPES


def test_demo_event_count():
    assert len(get_windows_demo_events()) == 48


def test_demo_event_schema():

    required_fields = {
        "source",
        "timestamp_utc",
        "event_id",
        "record_id",
        "hostname",
        "username",
        "subject_user",
        "logon_type",
        "logon_description",
        "source_ip",
        "process_name",
        "target_logon_id",
        "subject_logon_id",
        "event_type"
    }

    for event in get_windows_demo_events():
        assert set(event.keys()) == required_fields


def test_demo_event_types():

    for event in get_windows_demo_events():
        assert event["event_type"] == EVENT_TYPES.get(
            event["event_id"], "OTHER"
        )


def test_demo_logon_descriptions():

    for event in get_windows_demo_events():
        assert event["logon_description"] == LOGON_TYPES.get(
            event["logon_type"], "Unknown"
        )


def test_demo_event_distribution():

    counts = Counter(
        event["event_id"]
        for event in get_windows_demo_events()
    )

    assert counts == {
        4624: 31,
        4625: 5,
        4672: 10,
        4720: 1,
        1102: 1
    }


def test_demo_detection_results():

    alerts = detect_windows_threats(
        get_windows_demo_events()
    )

    assert len(alerts) == 4

    counts = Counter(
        alert["severity"]
        for alert in alerts
    )

    assert counts == {
        "HIGH": 3,
        "MEDIUM": 1
    }


def test_demo_endpoint_identity():

    events = get_windows_demo_events()

    assert all(
        event["hostname"] == "DEMO-ENDPOINT"
        for event in events
    )


def test_demo_unique_record_ids():

    events = get_windows_demo_events()

    assert len({
        event["record_id"] for event in events
    }) == len(events)
