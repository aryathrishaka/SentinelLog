import argparse

from pathlib import Path

from src.parser import parse_log_file, validate_time_context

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

from src.timestamps import (
    DEFAULT_YEAR,
    DEFAULT_UTC_OFFSET
)


BASE_DIR = Path(__file__).resolve().parent

DEFAULT_LOG_FILE = (
    BASE_DIR / "data" / "sample_logs" / "auth.log"
)


def parse_arguments():

    parser = argparse.ArgumentParser(
        description=(
            "SentinelLog - Security Log Analysis "
            "and Threat Detection System"
        )
    )

    parser.add_argument(
        "--file",
        type=Path,
        default=DEFAULT_LOG_FILE,
        help="Path to the SSH authentication log file."
    )

    parser.add_argument(
        "--year",
        type=int,
        default=DEFAULT_YEAR,
        help="Source log year."
    )

    parser.add_argument(
        "--utc-offset",
        default=DEFAULT_UTC_OFFSET,
        help="Source UTC offset, such as +05:30 or -05:00."
    )

    args = parser.parse_args()

    try:
        validate_time_context(
            args.year,
            args.utc_offset
        )

    except ValueError as error:
        parser.error(str(error))

    if not args.file.is_file():
        parser.error(
            f"Log file not found: {args.file}"
        )

    return args


def main():

    args = parse_arguments()

    print("=" * 60)
    print("SENTINELLOG - SECURITY LOG ANALYSIS")
    print("=" * 60)

    print(f"Log file: {args.file}")
    print(f"Source year: {args.year}")
    print(f"Source UTC offset: {args.utc_offset}")
    print("Storage timezone: UTC")

    events = parse_log_file(
        args.file,
        year=args.year,
        utc_offset=args.utc_offset
    )

    initialize_database()
    initialize_alert_table()

    inserted = store_events(events)

    print("\nINGESTION SUMMARY")
    print("-" * 60)

    print(f"Parsed events: {len(events)}")
    print(f"New events stored: {inserted}")
    print(f"Duplicate events: {len(events) - inserted}")
    print(f"Total stored events: {get_event_count()}")

    print("\nFAILED LOGIN SUMMARY")
    print("-" * 60)

    for source_ip, count in get_failed_login_summary():

        print(f"{source_ip}: {count} failed attempts")

    alerts = run_detection()

    new_alerts = store_alerts(alerts)

    print("\nDETECTION SUMMARY")
    print("-" * 60)

    print(f"Detected alerts: {len(alerts)}")
    print(f"New alerts stored: {new_alerts}")
    print(f"Total stored alerts: {get_alert_count()}")

    print("\nALERT SEVERITY SUMMARY")
    print("-" * 60)

    print(get_alert_summary())

    print("\nDETECTED SECURITY ALERTS")
    print("-" * 60)

    for alert in alerts:

        print(
            f"[{alert['severity']}] "
            f"{alert['alert_name']}"
        )

        print(f"  Timestamp: {alert['timestamp']}")
        print(f"  Hostname: {alert['hostname']}")
        print(f"  Source IP: {alert['source_ip']}")
        print(f"  Username: {alert['username']}")
        print(f"  Evidence IDs: {alert['evidence_ids']}")
        print(f"  MITRE ATT&CK: {alert['mitre_attack']}")
        print()

    print("=" * 60)
    print("Analysis completed.")
    print("=" * 60)


if __name__ == "__main__":
    main()