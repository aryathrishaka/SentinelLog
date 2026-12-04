from src.parser import parse_log_text
from src.database import store_events
from src.detector import run_detection
from src.alerts import store_alerts
import json
from contextlib import closing

import pandas as pd
import streamlit as st

from src.database import get_connection, initialize_database
from src.alerts import initialize_alert_table


st.set_page_config(
    page_title="SentinelLog",
    page_icon="🛡️",
    layout="wide"
)

initialize_database()
initialize_alert_table()


def load_events():
    with closing(get_connection()) as conn:
        return pd.read_sql_query(
            "SELECT * FROM security_events ORDER BY id",
            conn
        )


def load_alerts():
    with closing(get_connection()) as conn:
        return pd.read_sql_query(
            "SELECT * FROM security_alerts ORDER BY timestamp DESC",
            conn
        )


def update_alert(alert_id, status, notes):
    with closing(get_connection()) as conn:
        conn.execute("""
            UPDATE security_alerts
            SET status = ?, analyst_notes = ?
            WHERE id = ?
        """, (status, notes, int(alert_id)))

        conn.commit()


events = load_events()
alerts = load_alerts()

failed_logins = events[
    events["event_type"] == "LOGIN_FAILED"
]

successful_logins = events[
    events["event_type"] == "LOGIN_SUCCESS"
]

high_alerts = alerts[
    alerts["severity"] == "HIGH"
]

open_alerts = alerts[
    alerts["status"] == "OPEN"
]


# Sidebar

st.sidebar.title("SentinelLog")

page = st.sidebar.radio(
    "Navigation",
    [
        "Overview",
        "Log Ingestion",
        "Alert Investigation",
        "Security Events",
        "Detection Rules"
    ]
)

st.sidebar.divider()
st.sidebar.caption("Security Monitoring Prototype")
st.sidebar.info("Data source: Synthetic SSH authentication logs")
st.sidebar.caption("Mode: Batch analysis")


# Overview

if page == "Overview":

    st.title("Security Operations Overview")

    st.caption(
        "Authentication monitoring and rule-based threat detection"
    )

    c1, c2, c3, c4, c5 = st.columns(5)

    c1.metric("Total Events", len(events))
    c2.metric("Failed Logins", len(failed_logins))
    c3.metric("Total Alerts", len(alerts))
    c4.metric("High Severity", len(high_alerts))
    c5.metric("Open Alerts", len(open_alerts))

    st.divider()

    left, right = st.columns(2)

    with left:
        st.subheader("Alerts by Severity")

        severity_counts = alerts["severity"].value_counts()

        st.bar_chart(severity_counts)

    with right:
        st.subheader("Failed Logins by Source IP")

        ip_counts = failed_logins["source_ip"].value_counts()

        st.bar_chart(ip_counts)

    st.subheader("Authentication Summary")

    c1, c2 = st.columns(2)

    c1.metric("Successful Logins", len(successful_logins))
    c2.metric(
        "Unique Source IPs",
        events["source_ip"].nunique()
    )

    st.subheader("Recent Alerts")

    st.dataframe(
        alerts[
            [
                "timestamp",
                "alert_name",
                "severity",
                "source_ip",
                "status"
            ]
        ],
        use_container_width=True,
        hide_index=True
    )


# Alert Investigation

elif page == "Alert Investigation":

    st.title("Alert Investigation")

    col1, col2 = st.columns(2)

    with col1:
        severity_filter = st.multiselect(
            "Severity",
            ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            default=["HIGH", "MEDIUM"]
        )

    with col2:
        status_filter = st.multiselect(
            "Alert status",
            [
                "OPEN",
                "INVESTIGATING",
                "TRUE_POSITIVE",
                "FALSE_POSITIVE",
                "CLOSED"
            ],
            default=[
                "OPEN",
                "INVESTIGATING",
                "TRUE_POSITIVE",
                "FALSE_POSITIVE",
                "CLOSED"
            ]
        )

    filtered = alerts[
        alerts["severity"].isin(severity_filter)
        & alerts["status"].isin(status_filter)
    ]

    st.dataframe(
        filtered[
            [
                "id",
                "alert_name",
                "severity",
                "source_ip",
                "username",
                "status"
            ]
        ],
        use_container_width=True,
        hide_index=True
    )

    if filtered.empty:
        st.info("No alerts match the selected filters.")

    else:
        alert_id = st.selectbox(
            "Select an alert to investigate",
            filtered["id"].tolist()
        )

        selected = filtered[
            filtered["id"] == alert_id
        ].iloc[0]

        st.divider()
        st.subheader(selected["alert_name"])

        c1, c2, c3 = st.columns(3)

        c1.metric("Severity", selected["severity"])
        c2.metric("Source IP", selected["source_ip"])
        c3.metric("Evidence Events", selected["event_count"])

        st.write("**Hostname:**", selected["hostname"])
        st.write("**Username:**", selected["username"])
        st.write("**Timestamp:**", selected["timestamp"])
        st.write("**MITRE ATT&CK:**", selected["mitre_attack"])
        st.write("**Description:**", selected["description"])

        st.subheader("Correlated Evidence")

        evidence_ids = json.loads(selected["evidence_ids"])

        evidence = events[
            events["id"].isin(evidence_ids)
        ]

        st.dataframe(
            evidence,
            use_container_width=True,
            hide_index=True
        )

        st.subheader("Analyst Investigation")

        statuses = [
            "OPEN",
            "INVESTIGATING",
            "TRUE_POSITIVE",
            "FALSE_POSITIVE",
            "CLOSED"
        ]

        with st.form(f"investigation_{alert_id}"):

            new_status = st.selectbox(
                "Investigation status",
                statuses,
                index=statuses.index(selected["status"])
            )

            notes = st.text_area(
                "Analyst notes",
                value=selected["analyst_notes"] or ""
            )

            submitted = st.form_submit_button(
                "Save Investigation"
            )

            if submitted:
                update_alert(
                    alert_id,
                    new_status,
                    notes
                )

                st.rerun()


# Security Events

elif page == "Security Events":

    st.title("Security Event Explorer")

    event_filter = st.selectbox(
        "Event type",
        ["ALL", "LOGIN_FAILED", "LOGIN_SUCCESS"]
    )

    search_ip = st.text_input("Search source IP")

    filtered_events = events.copy()

    if event_filter != "ALL":
        filtered_events = filtered_events[
            filtered_events["event_type"] == event_filter
        ]

    if search_ip:
        filtered_events = filtered_events[
            filtered_events["source_ip"].str.contains(
                search_ip,
                regex=False,
                na=False
            )
        ]

    st.write(f"Showing {len(filtered_events)} events")

    st.dataframe(
        filtered_events,
        use_container_width=True,
        hide_index=True
    )

    st.download_button(
        "Export Events as CSV",
        filtered_events.to_csv(index=False),
        file_name="security_events.csv",
        mime="text/csv"
    )


# Detection Rules

elif page == "Detection Rules":

    st.title("Detection Rule Configuration")

    from src.config_loader import load_detection_rules

    rules = load_detection_rules()

    for rule_id, rule in rules.items():

        with st.expander(rule["name"]):

            st.write("**Rule ID:**", rule_id)
            st.write("**Enabled:**", rule["enabled"])
            st.write("**Severity:**", rule["severity"])
            st.write("**Threshold:**", rule["threshold"])

            st.write(
                "**Time window:**",
                f"{rule['time_window_seconds']} seconds"
            )

            st.write(
                "**MITRE ATT&CK:**",
                rule.get("mitre_attack", "N/A")
            )

            st.write(
                "**Description:**",
                rule["description"]
            )

    st.info(
        "Detection rules can be modified in "
        "config/detection_rules.yaml."
    )

# Log Ingestion

elif page == "Log Ingestion":

    st.title("Log Ingestion")

    st.caption(
        "Import authentication logs and run security detection"
    )

    st.info(
        "Currently supports Linux SSH password authentication "
        "logs in the supported syslog format."
    )

    uploaded_file = st.file_uploader(
        "Upload authentication log",
        type=["log", "txt"]
    )

    st.write("**Dataset year:** 2026")
    st.write("**Assumed timezone:** UTC")

    if uploaded_file is not None:

        try:
            log_text = uploaded_file.getvalue().decode("utf-8")

        except UnicodeDecodeError:
            st.error("Please upload a UTF-8 encoded log file.")
            st.stop()

        events_parsed, skipped = parse_log_text(log_text)

        st.subheader("Ingestion Preview")

        c1, c2, c3 = st.columns(3)

        c1.metric(
            "Non-empty Log Lines",
            len(events_parsed) + len(skipped)
        )

        c2.metric("Valid Events", len(events_parsed))
        c3.metric("Unsupported Lines", len(skipped))

        if events_parsed:

            st.subheader("Parsed Events")

            st.dataframe(
                pd.DataFrame(events_parsed),
                hide_index=True
            )

        if skipped:

            with st.expander("View Unsupported Log Entries"):

                st.dataframe(
                    pd.DataFrame(skipped),
                    hide_index=True
                )

        if st.button(
            "Ingest Logs & Run Detection",
            disabled=not events_parsed,
            type="primary"
        ):

            inserted = store_events(events_parsed)

            detected_alerts = run_detection(year=2026)

            new_alerts = store_alerts(detected_alerts)

            st.success("Log analysis completed.")

            c1, c2, c3 = st.columns(3)

            c1.metric("New Events Stored", inserted)

            c2.metric(
                "Duplicate Events",
                len(events_parsed) - inserted
            )

            c3.metric("New Alerts", new_alerts)

            st.write(
                f"Total alerts detected across stored data: "
                f"{len(detected_alerts)}"
            )