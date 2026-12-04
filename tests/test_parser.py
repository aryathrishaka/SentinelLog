import pytest

from src.parser import parse_log_line, parse_log_text


def test_successful_login():
    line = (
        "Dec 4 10:00:01 ubuntu sshd[1201]: "
        "Accepted password for alice from "
        "192.0.2.20 port 51001 ssh2"
    )

    event = parse_log_line(line)

    assert event is not None
    assert event["event_type"] == "LOGIN_SUCCESS"
    assert event["username"] == "alice"
    assert event["source_ip"] == "192.0.2.20"
    assert event["invalid_user"] is False


def test_failed_login():
    line = (
        "Dec 4 10:05:01 ubuntu sshd[1202]: "
        "Failed password for admin from "
        "192.0.2.10 port 51002 ssh2"
    )

    event = parse_log_line(line)

    assert event is not None
    assert event["event_type"] == "LOGIN_FAILED"


def test_invalid_username():
    line = (
        "Dec 4 10:10:01 ubuntu sshd[1208]: "
        "Failed password for invalid user guest from "
        "198.51.100.25 port 51008 ssh2"
    )

    event = parse_log_line(line)

    assert event is not None
    assert event["invalid_user"] is True
    assert event["username"] == "guest"


@pytest.mark.parametrize("ip", [
    "999.999.999.999",
    "not-an-ip",
    "192.0.2.999"
])
def test_invalid_ip(ip):
    line = (
        "Dec 4 10:00:01 ubuntu sshd[1201]: "
        f"Failed password for admin from {ip} "
        "port 51001 ssh2"
    )

    assert parse_log_line(line) is None


@pytest.mark.parametrize("port", [0, 65536, 99999])
def test_invalid_port(port):
    line = (
        "Dec 4 10:00:01 ubuntu sshd[1201]: "
        "Failed password for admin from 192.0.2.10 "
        f"port {port} ssh2"
    )

    assert parse_log_line(line) is None


def test_invalid_timestamp():
    line = (
        "Dec 4 29:00:01 ubuntu sshd[1201]: "
        "Failed password for admin from "
        "192.0.2.10 port 51001 ssh2"
    )

    assert parse_log_line(line) is None


def test_unsupported_log():
    assert parse_log_line("Unsupported log entry") is None


def test_ipv6_address():
    line = (
        "Dec 4 10:00:01 ubuntu sshd[1201]: "
        "Accepted password for alice from "
        "2001:db8::1 port 51001 ssh2"
    )

    event = parse_log_line(line)

    assert event is not None
    assert event["source_ip"] == "2001:db8::1"


def test_mixed_log_entries():
    text = (
        "Dec 4 10:00:01 ubuntu sshd[1201]: "
        "Accepted password for alice from "
        "192.0.2.20 port 51001 ssh2\n"
        "Unsupported log entry\n"
        "\n"
    )

    events, skipped = parse_log_text(text)

    assert len(events) == 1
    assert len(skipped) == 1
    assert skipped[0]["line_number"] == 2