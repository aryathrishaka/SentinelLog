from datetime import datetime, timedelta, timezone

from src.windows_parser import parse_windows_event


def get_windows_demo_events():

    base_time = datetime(
        2026, 12, 8, 10, 0, 0,
        tzinfo=timezone.utc
    )

    events = []

    def add_event(
        event_id,
        seconds,
        username,
        source_ip=None,
        logon_type=None
    ):

        row = {
            "TimestampUTC": (
                base_time + timedelta(seconds=seconds)
            ).isoformat(),
            "EventId": str(event_id),
            "RecordId": str(len(events) + 1),
            "Hostname": "DEMO-ENDPOINT",
            "Username": username,
            "SubjectUser": "DEMO-ADMIN",
            "SourceIP": source_ip or "",
            "LogonType": (
                str(logon_type)
                if logon_type is not None
                else ""
            ),
            "ProcessName": "",
            "TargetLogonId": "",
            "SubjectLogonId": ""
        }

        event = parse_windows_event(row)

        if event is None:
            raise ValueError("Invalid synthetic Windows event.")

        events.append(event)

    # Normal interactive logons

    for i in range(20):
        add_event(
            4624, i * 5, "demo.employee", None, 2
        )

    # Routine service logons and privilege events

    for i in range(10):
        add_event(
            4624, 110 + i, "SYSTEM", None, 5
        )
        add_event(
            4672, 110 + i, "SYSTEM"
        )

    # Simulated repeated logon failures

    for i in range(5):
        add_event(
            4625,
            200 + i * 10,
            "demo.employee",
            "192.0.2.10",
            3
        )

    # Successful logon after repeated failures

    add_event(
        4624, 260, "demo.employee", "192.0.2.10", 3
    )

    # Simulated account creation

    add_event(4720, 300, "demo.newaccount")

    # Simulated audit log clearing

    add_event(1102, 360, "demo.admin")

    return events
