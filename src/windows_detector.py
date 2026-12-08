from collections import defaultdict, deque
from datetime import datetime, timedelta


FAILURE_THRESHOLD = 5
TIME_WINDOW_SECONDS = 300


def create_windows_alert(
    rule_id,
    name,
    severity,
    event,
    evidence,
    mitre_attack,
    description
):
    return {
        "source": "WINDOWS_SECURITY",
        "rule_id": rule_id,
        "alert_name": name,
        "severity": severity,
        "timestamp": event["timestamp_utc"],
        "hostname": event["hostname"],
        "username": event.get("username"),
        "source_ip": event.get("source_ip"),
        "event_count": len(evidence),
        "evidence_ids": [
            item["record_id"] for item in evidence
        ],
        "mitre_attack": mitre_attack,
        "description": description,
        "status": "OPEN"
    }


def correlation_key(event):

    hostname = event.get("hostname")
    username = event.get("username")
    source_ip = event.get("source_ip")

    if not hostname or not username:
        return None

    return (
        hostname.casefold(),
        username.casefold(),
        source_ip,
        event.get("logon_type")
    )


def detect_windows_threats(events):

    alerts = []
    histories = defaultdict(deque)
    seen = set()

    ordered_events = sorted(
        events,
        key=lambda event: (
            datetime.fromisoformat(event["timestamp_utc"]),
            event["record_id"]
        )
    )

    for event in ordered_events:

        identity = (
            event["hostname"],
            event["record_id"],
            event["timestamp_utc"]
        )

        if identity in seen:
            continue

        seen.add(identity)

        event_id = event["event_id"]

        current_time = datetime.fromisoformat(
            event["timestamp_utc"]
        )

        # Security audit log cleared

        if event_id == 1102:

            alerts.append(create_windows_alert(
                "windows_audit_log_cleared",
                "Windows Security Audit Log Cleared",
                "HIGH",
                event,
                [event],
                "T1070.001",
                "Security audit log clearing requires "
                "investigation and authorisation verification."
            ))

            continue

        # New account creation

        if event_id == 4720:

            alerts.append(create_windows_alert(
                "windows_account_created",
                "New Windows User Account",
                "MEDIUM",
                event,
                [event],
                "T1136",
                "A new user account was created. "
                "Verify whether the change was authorised."
            ))

            continue

        # Authentication correlation

        if event_id not in (4624, 4625):
            continue

        # Exclude routine service authentication
        # from these initial detection rules.

        if event.get("logon_type") == 5:
            continue

        key = correlation_key(event)

        if key is None:
            continue

        history = histories[key]

        cutoff = current_time - timedelta(
            seconds=TIME_WINDOW_SECONDS
        )

        while history and history[0][0] < cutoff:
            history.popleft()

        # Failed authentication

        if event_id == 4625:

            history.append((current_time, event))

            if len(history) == FAILURE_THRESHOLD:

                evidence = [
                    item[1] for item in history
                ]

                alerts.append(create_windows_alert(
                    "windows_repeated_failures",
                    "Repeated Windows Logon Failures",
                    "HIGH",
                    event,
                    evidence,
                    "T1110.001",
                    "Multiple failed Windows logons "
                    "were observed within five minutes."
                ))

        # Successful authentication after failures

        elif event_id == 4624:

            if len(history) >= FAILURE_THRESHOLD:

                evidence = [
                    item[1] for item in history
                ] + [event]

                alerts.append(create_windows_alert(
                    "windows_success_after_failures",
                    "Successful Logon After Failures",
                    "HIGH",
                    event,
                    evidence,
                    "T1078",
                    "A successful Windows logon followed "
                    "repeated related authentication failures. "
                    "Verify possible account compromise."
                ))

            history.clear()

    return alerts
