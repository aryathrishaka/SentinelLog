import re
import ipaddress
from datetime import datetime

SSH_PATTERN = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+"
    r"sshd\[(?P<pid>\d+)\]:\s+"
    r"(?P<status>Failed|Accepted)\s+password for\s+"
    r"(?P<invalid_user>invalid user\s+)?"
    r"(?P<username>\S+)\s+from\s+"
    r"(?P<source_ip>\S+)\s+port\s+"
    r"(?P<source_port>\d+)\s+ssh2$"
)


def parse_log_line(line):
    match = SSH_PATTERN.match(line.strip())

    if not match:
        return None

    event = match.groupdict()

    try:
        datetime.strptime(
            f"2026 {event['timestamp']}",
            "%Y %b %d %H:%M:%S"
        )

        event["source_ip"] = str(
            ipaddress.ip_address(event["source_ip"])
        )

        event["pid"] = int(event["pid"])
        event["source_port"] = int(event["source_port"])

        if not 1 <= event["source_port"] <= 65535:
            return None

        if event["pid"] <= 0:
            return None

    except ValueError:
        return None

    event["invalid_user"] = bool(event["invalid_user"])

    event["event_type"] = (
        "LOGIN_FAILED"
        if event["status"] == "Failed"
        else "LOGIN_SUCCESS"
    )

    return event


def parse_log_text(log_text):
    events = []
    skipped = []

    for line_number, line in enumerate(
        log_text.splitlines(), start=1
    ):
        if not line.strip():
            continue

        event = parse_log_line(line)

        if event is not None:
            events.append(event)
        else:
            skipped.append({
                "line_number": line_number,
                "raw_log": line
            })

    return events, skipped


def parse_log_file(file_path):
    with open(file_path, "r", encoding="utf-8") as file:
        events, _ = parse_log_text(file.read())

    return events