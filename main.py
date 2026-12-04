from pathlib import Path

from src.parser import parse_log_file
from src.database import (
    initialize_database,
    store_events,
    get_event_count,
    get_failed_login_summary
)
from src.detector import run_detection
from src.alerts import (
    initialize_alert_table,
    store_alerts,
    get_alert_count,
    get_alert_summary
)

BASE_DIR = Path(__file__).resolve().parent

LOG_FILE = BASE_DIR / "data" / "sample_logs" / "auth.log"


def main():
    print("=" * 50)
    print("SentinelLog - Security Log Analysis")
    print("=" * 50)

    initialize_database()
    initialize_alert_table()

    events = parse_log_file(LOG_FILE)
    inserted = store_events(events)

    print(f"Parsed events: {len(events)}")
    print(f"New events stored: {inserted}")
    print(f"Total database events: {get_event_count()}")

    print("\nFailed Login Summary")
    print("-" * 50)

    for source_ip, count in get_failed_login_summary():
        print(f"{source_ip} | Failed attempts: {count}")

    alerts = run_detection(year=2026)
    new_alerts = store_alerts(alerts)

    print("\nThreat Detection Results")
    print("=" * 50)

    print(f"Detected alerts: {len(alerts)}")
    print(f"New alerts stored: {new_alerts}")
    print(f"Total stored alerts: {get_alert_count()}")

    print("\nSeverity Summary")
    print("-" * 50)

    for severity, count in get_alert_summary():
        print(f"{severity}: {count}")

    print("\nAlert Details")

    for alert in alerts:
        print("-" * 50)
        print(f"Alert: {alert['alert_name']}")
        print(f"Severity: {alert['severity']}")
        print(f"Source IP: {alert['source_ip']}")
        print(f"Username: {alert['username']}")
        print(f"Evidence IDs: {alert['evidence_ids']}")
        print(f"MITRE ATT&CK: {alert['mitre_attack']}")


if __name__ == "__main__":
    main()