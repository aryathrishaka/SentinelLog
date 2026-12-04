import sqlite3

from collections import defaultdict, deque
from contextlib import closing
from datetime import timedelta

from src.database import get_connection
from src.config_loader import load_detection_rules
from src.timestamps import (
    DEFAULT_YEAR,
    normalize_timestamp,
    parse_stored_timestamp
)


# ==================================================
# EVENT LOADING
# ==================================================

def load_events(year=DEFAULT_YEAR):

    with closing(get_connection()) as conn:

        conn.row_factory = sqlite3.Row

        rows = conn.execute("""
            SELECT *
            FROM security_events
        """).fetchall()

    events = []

    for row in rows:

        event = dict(row)

        if event.get("timestamp_utc"):

            event["event_time"] = parse_stored_timestamp(
                event["timestamp_utc"]
            )

        else:

            event["event_time"] = normalize_timestamp(
                event["timestamp"],
                year
            )

        events.append(event)

    events.sort(
        key=lambda event: (
            event["event_time"],
            event["id"]
        )
    )

    return events


# ==================================================
# TIME WINDOW MANAGEMENT
# ==================================================

def remove_expired(
    history,
    current_time,
    window_seconds
):

    cutoff = current_time - timedelta(
        seconds=window_seconds
    )

    while (
        history
        and history[0]["event_time"] < cutoff
    ):
        history.popleft()


# ==================================================
# ALERT GENERATION
# ==================================================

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
        "evidence_ids": [
            item["id"]
            for item in evidence
        ],
        "mitre_attack": rule.get(
            "mitre_attack",
            "N/A"
        ),
        "description": rule["description"]
    }


# ==================================================
# THRESHOLD-BASED DETECTION
# ==================================================

def detect_threshold(events, rule_id, rule):

    alerts = []

    histories = defaultdict(deque)

    threshold = rule["threshold"]

    window_seconds = rule["time_window_seconds"]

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
            window_seconds
        )

        history.append(event)

        if len(history) == threshold:

            alerts.append(
                create_alert(
                    rule_id,
                    rule,
                    event,
                    list(history)
                )
            )

    return alerts


# ==================================================
# SUCCESS AFTER REPEATED FAILURES
# ==================================================

def detect_success_after_failures(events, rule):

    alerts = []

    histories = defaultdict(deque)

    threshold = rule["threshold"]

    window_seconds = rule["time_window_seconds"]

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
            window_seconds
        )

        if event["event_type"] == "LOGIN_FAILED":

            history.append(event)

        elif event["event_type"] == "LOGIN_SUCCESS":

            if len(history) >= threshold:

                evidence = list(history) + [event]

                alerts.append(
                    create_alert(
                        "success_after_failures",
                        rule,
                        event,
                        evidence
                    )
                )

            history.clear()

    return alerts


# ==================================================
# DETECTION ENGINE
# ==================================================

def run_detection(year=DEFAULT_YEAR):

    events = load_events(year)

    rules = load_detection_rules()

    alerts = []

    for rule_id, rule in rules.items():

        if not rule.get("enabled", False):
            continue

        if rule_id in (
            "ssh_brute_force",
            "invalid_user_attempts"
        ):

            alerts.extend(
                detect_threshold(
                    events,
                    rule_id,
                    rule
                )
            )

        elif rule_id == "success_after_failures":

            alerts.extend(
                detect_success_after_failures(
                    events,
                    rule
                )
            )

    alerts.sort(
        key=lambda alert: alert["timestamp"]
    )

    return alerts