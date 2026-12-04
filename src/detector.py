from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from contextlib import closing

from src.database import get_connection
from src.config_loader import load_detection_rules


def normalize_timestamp(timestamp, year):
    return datetime.strptime(
        f"{year} {timestamp}",
        "%Y %b %d %H:%M:%S"
    ).replace(tzinfo=timezone.utc)


def load_events(year):
    with closing(get_connection()) as conn:
        conn.row_factory = __import__("sqlite3").Row

        rows = conn.execute("""
            SELECT *
            FROM security_events
        """).fetchall()

    events = []

    for row in rows:
        event = dict(row)

        event["event_time"] = normalize_timestamp(
            event["timestamp"], year
        )

        events.append(event)

    return sorted(
        events,
        key=lambda e: (e["event_time"], e["id"])
    )


def remove_expired(history, current_time, window_seconds):
    cutoff = current_time - timedelta(
        seconds=window_seconds
    )

    while history and history[0]["event_time"] < cutoff:
        history.popleft()


def create_alert(rule_id, rule, event, evidence):
    return {
        "rule_id": rule_id,
        "alert_name": rule["name"],
        "severity": rule["severity"],
        "timestamp": event["event_time"].isoformat(),
        "hostname": event["hostname"],
        "source_ip": event["source_ip"],
        "username": event["username"],
        "event_count": len(evidence),
        "evidence_ids": [e["id"] for e in evidence],
        "mitre_attack": rule.get("mitre_attack", "N/A"),
        "description": rule["description"]
    }


def detect_threshold(events, rule_id, rule):
    alerts = []
    histories = defaultdict(deque)

    for event in events:

        if event["event_type"] != "LOGIN_FAILED":
            continue

        if rule_id == "invalid_user_attempts":
            if not event["invalid_user"]:
                continue

        key = (
            event["hostname"],
            event["source_ip"]
        )

        history = histories[key]

        remove_expired(
            history,
            event["event_time"],
            rule["time_window_seconds"]
        )

        history.append(event)

        if len(history) == rule["threshold"]:
            alerts.append(
                create_alert(
                    rule_id,
                    rule,
                    event,
                    list(history)
                )
            )

    return alerts


def detect_success_after_failures(events, rule):
    alerts = []
    histories = defaultdict(deque)

    for event in events:

        key = (
            event["hostname"],
            event["source_ip"],
            event["username"]
        )

        history = histories[key]

        remove_expired(
            history,
            event["event_time"],
            rule["time_window_seconds"]
        )

        if event["event_type"] == "LOGIN_FAILED":
            history.append(event)

        elif event["event_type"] == "LOGIN_SUCCESS":

            if len(history) >= rule["threshold"]:

                alerts.append(
                    create_alert(
                        "success_after_failures",
                        rule,
                        event,
                        list(history) + [event]
                    )
                )

            history.clear()

    return alerts


def run_detection(year=2026):
    events = load_events(year)
    rules = load_detection_rules()
    alerts = []

    for rule_id, rule in rules.items():

        if not rule["enabled"]:
            continue

        if rule_id == "success_after_failures":
            alerts.extend(
                detect_success_after_failures(events, rule)
            )

        elif rule_id in (
            "ssh_brute_force",
            "invalid_user_attempts"
        ):
            alerts.extend(
                detect_threshold(events, rule_id, rule)
            )

    return sorted(
        alerts,
        key=lambda alert: alert["timestamp"]
    )