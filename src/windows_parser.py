import csv
from datetime import datetime, timezone


EVENT_TYPES = {
    4624: "LOGIN_SUCCESS",
    4625: "LOGIN_FAILED",
    4672: "SPECIAL_PRIVILEGES",
    4720: "ACCOUNT_CREATED",
    1102: "AUDIT_LOG_CLEARED"
}


LOGON_TYPES = {
    2: "Interactive",
    3: "Network",
    4: "Batch",
    5: "Service",
    7: "Unlock",
    8: "Network Cleartext",
    9: "New Credentials",
    10: "Remote Interactive",
    11: "Cached Interactive",
    12: "Cached Remote Interactive",
    13: "Cached Unlock"
}


def optional_value(value):
    if value is None:
        return None

    value = value.strip()

    return value if value not in ("", "-") else None


def parse_windows_event(row):
    try:
        event_id = int(row["EventId"])
        record_id = int(row["RecordId"])

        timestamp = datetime.fromisoformat(
            row["TimestampUTC"].replace("Z", "+00:00")
        )

        if timestamp.tzinfo is None:
            return None

        raw_logon_type = optional_value(
            row.get("LogonType")
        )

        logon_type = (
            int(raw_logon_type)
            if raw_logon_type is not None
            else None
        )

        hostname = optional_value(row.get("Hostname"))

        if hostname is None or record_id <= 0:
            return None

        return {
            "source": "WINDOWS_SECURITY",
            "timestamp_utc": timestamp.astimezone(
                timezone.utc
            ).isoformat(),
            "event_id": event_id,
            "record_id": record_id,
            "hostname": hostname,
            "username": optional_value(
                row.get("Username")
            ),
            "subject_user": optional_value(
                row.get("SubjectUser")
            ),
            "logon_type": logon_type,
            "logon_description": LOGON_TYPES.get(
                logon_type, "Unknown"
            ),
            "source_ip": optional_value(
                row.get("SourceIP")
            ),
            "process_name": optional_value(
                row.get("ProcessName")
            ),
            "target_logon_id": optional_value(
                row.get("TargetLogonId")
            ),
            "subject_logon_id": optional_value(
                row.get("SubjectLogonId")
            ),
            "event_type": EVENT_TYPES.get(
                event_id, "OTHER"
            )
        }

    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def parse_windows_csv(file_path):
    events = []
    skipped = []

    with open(
        file_path,
        "r",
        encoding="utf-8-sig",
        newline=""
    ) as file:

        reader = csv.DictReader(file)

        for row_number, row in enumerate(
            reader, start=2
        ):
            event = parse_windows_event(row)

            if event is None:
                skipped.append(row_number)
            else:
                events.append(event)

    return events, skipped