import pytest

from src.windows_parser import parse_windows_event


@pytest.fixture
def sample_event():
    return {
        "TimestampUTC": "2026-12-06T02:00:00+00:00",
        "EventId": "4624",
        "RecordId": "1001",
        "Hostname": "TEST-PC",
        "Username": "testuser",
        "SubjectUser": "SYSTEM",
        "LogonType": "5",
        "SourceIP": "-",
        "ProcessName": r"C:\Windows\System32\services.exe",
        "TargetLogonId": "0x3e7",
        "SubjectLogonId": "0x3e7"
    }


def test_successful_logon(sample_event):
    event = parse_windows_event(sample_event)

    assert event["event_type"] == "LOGIN_SUCCESS"
    assert event["event_id"] == 4624


def test_failed_logon(sample_event):
    sample_event["EventId"] = "4625"

    event = parse_windows_event(sample_event)

    assert event["event_type"] == "LOGIN_FAILED"


def test_service_logon(sample_event):
    event = parse_windows_event(sample_event)

    assert event["logon_type"] == 5
    assert event["logon_description"] == "Service"


def test_missing_source_ip(sample_event):
    event = parse_windows_event(sample_event)

    assert event["source_ip"] is None


def test_invalid_timestamp(sample_event):
    sample_event["TimestampUTC"] = "invalid"

    assert parse_windows_event(sample_event) is None


def test_missing_timezone(sample_event):
    sample_event["TimestampUTC"] = "2026-12-06T02:00:00"

    assert parse_windows_event(sample_event) is None


def test_missing_hostname(sample_event):
    sample_event["Hostname"] = ""

    assert parse_windows_event(sample_event) is None


def test_unknown_event(sample_event):
    sample_event["EventId"] = "9999"

    event = parse_windows_event(sample_event)

    assert event["event_type"] == "OTHER"


def test_invalid_record_id(sample_event):
    sample_event["RecordId"] = "-1"

    assert parse_windows_event(sample_event) is None


def test_missing_logon_type(sample_event):
    sample_event["LogonType"] = ""

    event = parse_windows_event(sample_event)

    assert event["logon_type"] is None