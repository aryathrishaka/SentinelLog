from pathlib import Path
from src.windows_parser import parse_windows_csv
from src.investigation import get_investigation_playbook
import json
from contextlib import closing

import altair as alt
import pandas as pd
import streamlit as st
from src.export_utils import safe_csv_export

from src.database import (
    get_connection,
    initialize_database,
    store_events
)
from src.alerts import (
    initialize_alert_table,
    store_alerts
)
from src.parser import parse_log_text, validate_time_context
from src.timestamps import DEFAULT_YEAR, DEFAULT_UTC_OFFSET
from src.detector import run_detection
from src.config_loader import load_detection_rules


# ==================================================
# PAGE CONFIGURATION
# ==================================================

st.set_page_config(
    page_title="SentinelLog | Security Operations",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# ==================================================
# CUSTOM STYLING
# ==================================================

st.markdown("""
<style>

.block-container {
    padding-top: 2rem;
    padding-bottom: 2rem;
    max-width: 1600px;
}

[data-testid="stMetric"] {
    background-color: #20242D;
    border: 1px solid #303640;
    border-radius: 10px;
    padding: 20px;
    transition: border-color 0.2s ease;
}

[data-testid="stMetric"]:hover {
    border-color: #E8B65D;
}

[data-testid="stMetricLabel"] {
    color: #9CA3AF;
    font-size: 13px;
}

[data-testid="stMetricValue"] {
    color: #F1F3F5;
    font-size: 36px;
    font-weight: 700;
    letter-spacing: -1px;
}

[data-testid="stSidebar"] {
    background-color: #191C23;
    border-right: 1px solid #303640;
}

[data-testid="stSidebar"] h2 {
    color: #E8B65D;
    font-size: 24px;
    font-weight: 700;
    letter-spacing: 2px;
}

h1 {
    font-weight: 650;
    letter-spacing: -1px;
}

h2, h3 {
    letter-spacing: -0.5px;
    font-weight: 600;
}

.stButton > button {
    border-radius: 8px;
    font-weight: 500;
}

[data-testid="stDataFrame"] {
    border: 1px solid #303640;
    border-radius: 8px;
}

[data-testid="stExpander"] {
    border: 1px solid #303640;
    border-radius: 8px;
}

hr {
    border-color: #303640;
}

[data-testid="stSidebar"] [role="radiogroup"] {
    gap: 5px;
}

[data-testid="stSidebar"] [role="radiogroup"] label {
    padding: 10px 12px;
    border-radius: 6px;
    transition: background-color 0.2s ease;
}

[data-testid="stSidebar"] [role="radiogroup"] label:hover {
    background-color: #252A33;
}

[data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked) {
    background-color: rgba(232, 182, 93, 0.12);
    border-left: 3px solid #E8B65D;
}
</style>
""", unsafe_allow_html=True)

# ==================================================
# CONSTANTS
# ==================================================

DATASET_YEAR = DEFAULT_YEAR

SEVERITIES = [
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW"
]

SEVERITY_COLORS = [
    "#FF4D6D",
    "#FF8A80",
    "#F5C76B",
    "#6BC9A5"
]

STATUSES = [
    "OPEN",
    "INVESTIGATING",
    "TRUE_POSITIVE",
    "FALSE_POSITIVE",
    "CLOSED"
]


# ==================================================
# DATABASE INITIALIZATION
# ==================================================

initialize_database()
initialize_alert_table()


# ==================================================
# DATABASE FUNCTIONS
# ==================================================

def load_events():
    with closing(get_connection()) as conn:
        return pd.read_sql_query(
            """
            SELECT *
            FROM security_events
            ORDER BY id
            """,
            conn
        )


def load_alerts():
    with closing(get_connection()) as conn:
        return pd.read_sql_query(
            """
            SELECT *
            FROM security_alerts
            ORDER BY timestamp DESC, id DESC
            """,
            conn
        )


def update_alert(alert_id, status, notes):
    if status not in STATUSES:
        raise ValueError("Invalid alert status")

    with closing(get_connection()) as conn:
        conn.execute(
            """
            UPDATE security_alerts
            SET status = ?, analyst_notes = ?
            WHERE id = ?
            """,
            (status, notes, int(alert_id))
        )

        conn.commit()


def severity_style(value):
    colors = {
        "CRITICAL": "#FF4D6D",
        "HIGH": "#FF8A80",
        "MEDIUM": "#F5C76B",
        "LOW": "#6BC9A5"
    }

    return (
        f"color: {colors.get(value, '#9CA3AF')};"
        "font-weight: bold;"
    )


def status_style(value):
    colors = {
        "OPEN": "#A5B4FC",
        "INVESTIGATING": "#F5C76B",
        "TRUE_POSITIVE": "#FF8A80",
        "FALSE_POSITIVE": "#6BC9A5",
        "CLOSED": "#9CA3AF"
    }

    return f"color: {colors.get(value, '#9CA3AF')};"


# ==================================================
# LOAD DATA
# ==================================================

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

investigating_alerts = alerts[
    alerts["status"] == "INVESTIGATING"
]


# ==================================================
# SIDEBAR
# ==================================================

with st.sidebar:

    st.markdown("## SENTINELLOG")

    st.caption("Security Operations Workspace")

    st.divider()

    page = st.radio(
        "Navigation",
        [
            "Overview",
            "Log Ingestion",
            "Alert Investigation",
            "Security Events",
            "Detection Rules",
            "Windows Security"
        ]
    )

    st.divider()

    st.caption("DATABASE SUMMARY")

    st.write(f"Stored SSH events: {len(events)}")
    st.write(f"SSH security alerts: {len(alerts)}")

    st.divider()

    st.caption("SYSTEM INFORMATION")

    st.info("Mode: Batch security analysis")

    st.caption(
        "Supports Linux SSH password authentication logs."
    )

    st.caption(
        "Storage timezone: UTC | Configurable source timestamps"
    )

    st.caption("SentinelLog • v1.0 Prototype")


# ==================================================
# OVERVIEW PAGE
# ==================================================

if page == "Overview":

    st.title("Security Operations Overview")

    st.caption(
        "Authentication monitoring, threat detection "
        "and security investigations."
    )

    c1, c2, c3, c4, c5 = st.columns(5)

    c1.metric("Total Events", len(events))
    c2.metric("Failed Logins", len(failed_logins))
    c3.metric("Total Alerts", len(alerts))
    c4.metric("High Severity", len(high_alerts))
    c5.metric("Open Alerts", len(open_alerts))

    st.divider()

    left, right = st.columns(2)

    # Severity chart

    with left:

        st.subheader("Alerts by Severity")

        if alerts.empty:

            st.info("No security alerts available.")

        else:

            severity_counts = (
                alerts["severity"]
                .value_counts()
                .rename_axis("Severity")
                .reset_index(name="Alerts")
            )

            severity_chart = (
                alt.Chart(severity_counts)
                .mark_bar(cornerRadiusEnd=5)
                .encode(
                    x=alt.X(
                        "Alerts:Q",
                        title="Alert count",
                        axis=alt.Axis(tickMinStep=1)
                    ),
                    y=alt.Y(
                        "Severity:N",
                        sort=SEVERITIES,
                        title=None
                    ),
                    color=alt.Color(
                        "Severity:N",
                        scale=alt.Scale(
                            domain=SEVERITIES,
                            range=SEVERITY_COLORS
                        ),
                        legend=None
                    ),
                    tooltip=[
                        "Severity",
                        "Alerts"
                    ]
                )
                .properties(height=220)
            )

            st.altair_chart(
                severity_chart,
                use_container_width=True
            )

    # Failed login chart

    with right:

        st.subheader("Failed Logins by Source IP")

        if failed_logins.empty:

            st.info("No failed authentication events.")

        else:

            ip_counts = (
                failed_logins["source_ip"]
                .value_counts()
                .head(10)
                .rename_axis("Source IP")
                .reset_index(name="Failed Attempts")
            )

            ip_chart = (
                alt.Chart(ip_counts)
                .mark_bar(
                    color="#E8B65D",
                    cornerRadiusEnd=5
                )
                .encode(
                    x=alt.X(
                        "Failed Attempts:Q",
                        title="Failed attempts",
                        axis=alt.Axis(tickMinStep=1)
                    ),
                    y=alt.Y(
                        "Source IP:N",
                        sort="-x",
                        title=None
                    ),
                    tooltip=[
                        "Source IP",
                        "Failed Attempts"
                    ]
                )
                .properties(height=220)
            )

            st.altair_chart(
                ip_chart,
                use_container_width=True
            )

    # Authentication summary

    st.subheader("Authentication Summary")

    c1, c2, c3 = st.columns(3)

    c1.metric(
        "Successful Logins",
        len(successful_logins)
    )

    c2.metric(
        "Unique Source IPs",
        events["source_ip"].nunique()
    )

    c3.metric(
        "Under Investigation",
        len(investigating_alerts)
    )

    st.divider()

    # Authentication timeline

    st.subheader("Authentication Activity Timeline")

    if events.empty:

        st.info("Upload logs to view authentication activity.")

    else:

        timeline = events.copy()

        timeline["event_time"] = pd.to_datetime(
            timeline["timestamp_utc"],
            errors="coerce",
            utc=True
        )

        timeline = timeline.dropna(
            subset=["event_time"]
        )

        if timeline.empty:

            st.warning("No valid timestamps for the timeline.")

        else:

            timeline["time_bucket"] = (
                timeline["event_time"].dt.floor("5min")
            )

            timeline_counts = (
                timeline.groupby(
                    ["time_bucket", "event_type"]
                )
                .size()
                .reset_index(name="count")
            )

            timeline_chart = (
                alt.Chart(timeline_counts)
                .mark_bar()
                .encode(
                    x=alt.X(
                        "time_bucket:T",
                        title="Event time (UTC)",
                        scale=alt.Scale(type="utc")
                    ),
                    y=alt.Y(
                        "count:Q",
                        title="Authentication events",
                        axis=alt.Axis(tickMinStep=1)
                    ),
                    color=alt.Color(
                        "event_type:N",
                        title="Event Type",
                        scale=alt.Scale(
                            domain=[
                                "LOGIN_FAILED",
                                "LOGIN_SUCCESS"
                            ],
                            range=[
                                "#FF8A80",
                                "#6BC9A5"
                            ]
                        )
                    ),
                    tooltip=[
                        alt.Tooltip(
                            "time_bucket:T",
                            title="Time (UTC)",
                            format="%H:%M"
                        ),
                        alt.Tooltip(
                            "event_type:N",
                            title="Event type"
                        ),
                        alt.Tooltip(
                            "count:Q",
                            title="Events"
                        )
                    ]
                )
                .properties(height=240)
            )

            st.altair_chart(
                timeline_chart,
                use_container_width=True
            )

            st.caption(
                "Events grouped into five-minute intervals."
            )

    st.divider()

    # Recent alerts

    st.subheader("Recent Security Alerts")

    if alerts.empty:

        st.info("No alerts have been generated.")

    else:

        recent_alerts = alerts[
            [
                "timestamp",
                "alert_name",
                "severity",
                "source_ip",
                "status"
            ]
        ].head(10).rename(
            columns={
                "timestamp": "Timestamp",
                "alert_name": "Alert",
                "severity": "Severity",
                "source_ip": "Source IP",
                "status": "Status"
            }
        )

        styled_alerts = (
            recent_alerts.style
            .map(
                severity_style,
                subset=["Severity"]
            )
            .map(
                status_style,
                subset=["Status"]
            )
        )

        st.dataframe(
            styled_alerts,
            use_container_width=True,
            hide_index=True
        )


# ==================================================
# LOG INGESTION PAGE
# ==================================================

elif page == "Log Ingestion":

    st.title("Log Ingestion")

    st.caption(
        "Import authentication logs and execute detection rules."
    )

    st.info(
        "Supported format: Linux SSH password authentication "
        "logs in syslog format. Upload only logs you are "
        "authorized to process."
    )

    c1, c2 = st.columns(2)

    with c1:

        source_year = int(st.number_input(
            "Source Log Year",
            min_value=1900,
            max_value=2100,
            value=DEFAULT_YEAR,
            step=1
        ))

    with c2:

        source_utc_offset = st.text_input(
            "Source UTC Offset",
            value=DEFAULT_UTC_OFFSET,
            help="Examples: +00:00 for UTC, +05:30 for IST, -05:00."
        ).strip()

    st.caption("All stored timestamps are normalized to UTC.")

    st.warning(
        "Legacy syslog timestamps do not contain a year "
        "or timezone. Select the correct source values. "
        "Logs spanning different years or UTC offsets "
        "must be ingested separately."
    )

    try:

        validate_time_context(
            source_year,
            source_utc_offset
        )

    except ValueError as error:

        st.error(str(error))
        st.stop()

    uploaded_file = st.file_uploader(
        "Upload authentication log",
        type=["log", "txt"]
    )

    if uploaded_file is None:

        st.info(
            "Select a supported authentication log file "
            "to begin analysis."
        )

    else:

        try:

            log_text = uploaded_file.getvalue().decode(
                "utf-8-sig"
            )

        except UnicodeDecodeError:

            st.error(
                "Please upload a UTF-8 encoded log file."
            )

            st.stop()

        parsed_events, skipped = parse_log_text(
            log_text,
            year=source_year,
            utc_offset=source_utc_offset
        )

        st.subheader("Ingestion Preview")

        c1, c2, c3 = st.columns(3)

        c1.metric(
            "Non-empty Log Lines",
            len(parsed_events) + len(skipped)
        )

        c2.metric(
            "Valid Events",
            len(parsed_events)
        )

        c3.metric(
            "Rejected Lines",
            len(skipped)
        )

        if parsed_events:

            st.subheader("Parsed Security Events")

            st.dataframe(
                pd.DataFrame(parsed_events),
                use_container_width=True,
                hide_index=True
            )

        if skipped:

            with st.expander(
                "View Invalid or Unsupported Log Entries"
            ):

                st.dataframe(
                    pd.DataFrame(skipped),
                    use_container_width=True,
                    hide_index=True
                )

        if st.button(
            "Ingest Logs & Run Detection",
            disabled=not parsed_events,
            type="primary",
            use_container_width=True
        ):

            try:

                with st.spinner("Processing security events..."):

                    inserted = store_events(parsed_events)

                    detected_alerts = run_detection()

                    new_alerts = store_alerts(
                        detected_alerts
                    )

            except Exception:

                st.error(
                    "Processing failed. Some events may have "
                    "been stored. Check the input data and "
                    "detection configuration before retrying."
                )

            else:

                st.success("Log analysis completed successfully.")

                c1, c2, c3 = st.columns(3)

                c1.metric(
                    "New Events Stored",
                    inserted
                )

                c2.metric(
                    "Duplicate Events",
                    len(parsed_events) - inserted
                )

                c3.metric(
                    "New Alerts",
                    new_alerts
                )

                st.write(
                    "Total alerts detected across stored data: "
                    f"{len(detected_alerts)}"
                )

                st.caption(
                    "Open Overview or Alert Investigation "
                    "to inspect the updated records."
                )


# ==================================================
# ALERT INVESTIGATION PAGE
# ==================================================

elif page == "Alert Investigation":

    st.title("Alert Investigation")

    st.caption(
        "Review security alerts, inspect evidence "
        "and document analyst decisions."
    )

    c1, c2, c3 = st.columns(3)

    c1.metric("Total Alerts", len(alerts))
    c2.metric("Open Alerts", len(open_alerts))
    c3.metric(
        "Investigating",
        len(investigating_alerts)
    )

    st.divider()

    col1, col2 = st.columns(2)

    with col1:

        severity_filter = st.multiselect(
            "Severity",
            SEVERITIES,
            default=SEVERITIES
        )

    with col2:

        status_filter = st.multiselect(
            "Alert Status",
            STATUSES,
            default=STATUSES
        )

    filtered = alerts[
        alerts["severity"].isin(severity_filter)
        & alerts["status"].isin(status_filter)
    ]

    st.caption(
        f"Showing {len(filtered)} of {len(alerts)} alerts"
    )

    alert_table = filtered[
        [
            "id",
            "alert_name",
            "severity",
            "source_ip",
            "username",
            "status"
        ]
    ].rename(
        columns={
            "id": "ID",
            "alert_name": "Alert",
            "severity": "Severity",
            "source_ip": "Source IP",
            "username": "Username",
            "status": "Status"
        }
    )

    st.dataframe(
        alert_table.style
        .map(
            severity_style,
            subset=["Severity"]
        )
        .map(
            status_style,
            subset=["Status"]
        ),
        use_container_width=True,
        hide_index=True
    )

    if filtered.empty:

        st.info("No alerts match the selected filters.")

    else:

        alert_labels = {
            int(row["id"]): (
                f"#{row['id']} | {row['severity']} | "
                f"{row['alert_name']} | {row['source_ip']}"
            )
            for _, row in filtered.iterrows()
        }

        alert_id = st.selectbox(
            "Select an alert to investigate",
            options=list(alert_labels.keys()),
            format_func=lambda value: alert_labels[value]
        )

        selected = filtered[
            filtered["id"] == alert_id
        ].iloc[0]

        st.divider()

        st.subheader(
            f"Alert #{alert_id} — {selected['alert_name']}"
        )

        c1, c2, c3, c4 = st.columns(4)

        c1.metric(
            "Severity",
            selected["severity"]
        )

        c2.metric(
            "Source IP",
            selected["source_ip"]
        )

        c3.metric(
            "Evidence Events",
            selected["event_count"]
        )

        c4.metric(
            "Status",
            selected["status"]
        )

        details_left, details_right = st.columns(2)

        with details_left:

            st.write(
                "**Hostname:**",
                selected["hostname"]
            )

            st.write(
                "**Username at trigger:**",
                selected["username"]
            )

            st.write(
                "**Rule ID:**",
                selected["rule_id"]
            )

        with details_right:

            st.write(
                "**Timestamp:**",
                selected["timestamp"]
            )

            st.write(
                "**MITRE ATT&CK:**",
                selected["mitre_attack"]
            )

            st.write(
                "**Created at:**",
                selected["created_at"]
            )

        st.write(
            "**Description:**",
            selected["description"]
        )

        st.warning(
            "A detection alert represents suspicious activity, "
            "not automatically a confirmed security incident."
        )

        # Correlated evidence

        st.subheader("Correlated Evidence")

        evidence_ids = json.loads(
            selected["evidence_ids"]
        )

        evidence = events[
            events["id"].isin(evidence_ids)
        ]

        evidence_table = evidence[
            [
                "id",
                "timestamp",
                "timestamp_utc",
                "source_year",
                "source_utc_offset",
                "hostname",
                "username",
                "source_ip",
                "source_port",
                "invalid_user",
                "event_type"
            ]
        ].rename(
            columns={
                "id": "Event ID",
                "timestamp": "Original Timestamp",
                "timestamp_utc": "Timestamp (UTC)",
                "source_year": "Source Year",
                "source_utc_offset": "Source UTC Offset",
                "hostname": "Hostname",
                "username": "Username",
                "source_ip": "Source IP",
                "source_port": "Port",
                "invalid_user": "Invalid User",
                "event_type": "Event Type"
            }
        )

        st.dataframe(
            evidence_table,
            use_container_width=True,
            hide_index=True
        )

        if len(evidence) != len(evidence_ids):

            st.warning(
                "Some referenced evidence events are missing."
            )

        st.download_button(
            "Export Alert Evidence",
            data=safe_csv_export(evidence_table),
            file_name=f"alert_{alert_id}_evidence.csv",
            mime="text/csv",
            key=f"export_evidence_{alert_id}"
        )

        st.divider()

                # SOC Investigation Playbook

        playbook = get_investigation_playbook(
            selected["rule_id"]
        )

        with st.expander("Investigation Playbook", expanded=False):

            if playbook is None:

                st.info(
                    "No investigation playbook is available "
                    "for this detection rule."
                )

            else:

                st.caption(
                    "Suggested investigation guidance. "
                    "Verify findings before taking action."
                )

                st.markdown("**Investigation Steps**")


                st.markdown("\n".join(
                        f"{index}. {step}"
                        for index, step in enumerate(
                                playbook["investigation"], start=1
                        )
                ))

                st.markdown("**Potential False Positives**")

                st.markdown("\n".join(
                        f"- {item}"
                        for item in playbook["false_positives"]
                ))

                st.markdown("**Recommended Response**")

                st.markdown("\n".join(
                        f"- {item}"
                        for item in playbook["response"]
                ))

                if playbook.get("mitre_url"):
                    st.markdown(
                        f"[View MITRE ATT&CK Reference]"
                        f"({playbook['mitre_url']})"
                    )

        st.divider()


        # Investigation form

        st.subheader("Analyst Investigation")

        current_status = selected["status"]

        status_index = (
            STATUSES.index(current_status)
            if current_status in STATUSES
            else 0
        )

        current_notes = selected["analyst_notes"]

        if pd.isna(current_notes):

            current_notes = ""

        with st.form(f"investigation_{alert_id}"):

            new_status = st.selectbox(
                "Investigation Status",
                STATUSES,
                index=status_index,
                key=f"status_{alert_id}"
            )

            notes = st.text_area(
                "Analyst Notes",
                value=current_notes,
                height=180,
                key=f"notes_{alert_id}",
                placeholder=(
                    "Document observations, supporting evidence "
                    "and investigation conclusions."
                )
            )

            submitted = st.form_submit_button(
                "Save Investigation",
                type="primary",
                use_container_width=True
            )

            if submitted:

                update_alert(
                    alert_id,
                    new_status,
                    notes
                )

                st.session_state["investigation_saved"] = True

                st.rerun()

        if st.session_state.pop(
            "investigation_saved",
            False
        ):

            st.success("Investigation saved successfully.")


# ==================================================
# SECURITY EVENTS PAGE
# ==================================================

elif page == "Security Events":

    st.title("Security Event Explorer")

    st.caption(
        "Search, filter and export normalized authentication events."
    )

    c1, c2, c3 = st.columns(3)

    c1.metric("Total Events", len(events))
    c2.metric("Failed Logins", len(failed_logins))
    c3.metric("Successful Logins", len(successful_logins))

    st.divider()

    col1, col2, col3 = st.columns(3)

    with col1:

        event_filter = st.selectbox(
            "Event Type",
            [
                "ALL",
                "LOGIN_FAILED",
                "LOGIN_SUCCESS"
            ]
        )

    with col2:

        search_ip = st.text_input(
            "Source IP",
            placeholder="Search IP address"
        )

    with col3:

        search_username = st.text_input(
            "Username",
            placeholder="Search username"
        )

    invalid_only = st.checkbox(
        "Show invalid username attempts only"
    )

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

    if search_username:

        filtered_events = filtered_events[
            filtered_events["username"].str.contains(
                search_username,
                case=False,
                regex=False,
                na=False
            )
        ]

    if invalid_only:

        filtered_events = filtered_events[
            filtered_events["invalid_user"] == 1
        ]

    st.caption(
        f"Showing {len(filtered_events)} "
        f"of {len(events)} security events"
    )

    st.dataframe(
        filtered_events,
        use_container_width=True,
        hide_index=True
    )

    st.download_button(
        "Export Filtered Events as CSV",
        data=safe_csv_export(filtered_events),
        file_name="sentinellog_security_events.csv",
        mime="text/csv"
    )


# ==================================================
# DETECTION RULES PAGE
# ==================================================

elif page == "Detection Rules":

    st.title("Detection Rule Configuration")

    st.caption(
        "Inspect the YAML-based detection policy "
        "used by SentinelLog."
    )

    rules = load_detection_rules()

    enabled_count = sum(
        bool(rule["enabled"])
        for rule in rules.values()
    )

    c1, c2, c3 = st.columns(3)

    c1.metric(
        "Total Rules",
        len(rules)
    )

    c2.metric(
        "Enabled Rules",
        enabled_count
    )

    c3.metric(
        "Disabled Rules",
        len(rules) - enabled_count
    )

    st.divider()

    for rule_id, rule in rules.items():

        rule_state = (
            "ENABLED"
            if rule["enabled"]
            else "DISABLED"
        )

        with st.expander(
            f"{rule['name']} | "
            f"{rule['severity']} | {rule_state}"
        ):

            col1, col2, col3 = st.columns(3)

            col1.metric(
                "Threshold",
                rule["threshold"]
            )

            col2.metric(
                "Time Window",
                f"{rule['time_window_seconds']}s"
            )

            col3.metric(
                "Severity",
                rule["severity"]
            )

            st.write(
                "**Rule ID:**",
                rule_id
            )

            st.write(
                "**Enabled:**",
                rule["enabled"]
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
        "Detection rules are maintained in "
        "config/detection_rules.yaml. "
        "Changes apply when detection is executed again. "
        "Previously stored alerts remain as historical records."
    )

    st.caption(
        "Detection thresholds are configurable demonstration "
        "values and are not universal production standards."
    )
elif page == "Windows Security":

    st.title("Windows Security")

    st.caption(
        "Review local Windows authentication "
        "and security activity."
    )

    log_path = (
        Path.home()
        / "SentinelLog-Private"
        / "windows_events.csv"
    )

    if not log_path.exists():

        st.warning(
            "No Windows security dataset found. "
            "Export your Windows events first."
        )

    else:

        windows_events, skipped = parse_windows_csv(
            log_path
        )

        if not windows_events:

            st.warning("No valid Windows events found.")

        else:

            windows_df = pd.DataFrame(windows_events)

            successful = windows_df[
                windows_df["event_id"] == 4624
            ]

            failed = windows_df[
                windows_df["event_id"] == 4625
            ]

            privileged = windows_df[
                windows_df["event_id"] == 4672
            ]

            st.caption(
                "Source: Local Windows Security Event Log"
            )

            c1, c2, c3, c4 = st.columns(4)

            c1.metric("Total Events", len(windows_df))
            c2.metric("Successful Logons", len(successful))
            c3.metric("Failed Logons", len(failed))
            c4.metric("Special Privilege Events", len(privileged))

            if skipped:
                st.warning(
                    f"{len(skipped)} invalid rows skipped."
                )

            st.divider()

            left, right = st.columns(2)

            with left:

                st.subheader("Security Event Distribution")

                event_counts = (
                    windows_df["event_type"]
                    .value_counts()
                    .rename_axis("Event Type")
                    .reset_index(name="Count")
                )

                event_counts["Event Type"] = (
                    event_counts["Event Type"].replace({
                        "LOGIN_SUCCESS": "Successful Logons",
                        "LOGIN_FAILED": "Failed Logons",
                        "SPECIAL_PRIVILEGES": "Special Privilege Events",
                        "ACCOUNT_CREATED": "Account Created",
                        "AUDIT_LOG_CLEARED": "Audit Log Cleared",
                        "OTHER": "Other Events"
                    })
                )

                chart = alt.Chart(event_counts).encode(
                    x=alt.X("Count:Q", title="Event Count",
                            scale=alt.Scale(domainMin=0,
                                domainMax=max(1, int(event_counts["Count"].max() * 1.15)))),
                    y=alt.Y("Event Type:N", sort="-x", title=None,
                            axis=alt.Axis(labelLimit=220)),
                    tooltip=["Event Type:N", "Count:Q"]
                )

                bars = chart.mark_bar(
                    color="#E8B65D",
                    cornerRadiusEnd=5,
                    size=24
                )

                labels = chart.mark_text(
                    align="left",
                    dx=6,
                    color="#F1F3F5"
                ).encode(text=alt.Text("Count:Q", format="d"))

                st.altair_chart(
                    (bars + labels).properties(
                        height=200
                    ).configure_view(stroke=None),
                    use_container_width=True
                )

            with right:

                st.subheader("Successful Logon Types")

                if successful.empty:

                    st.info("No successful logons recorded.")

                else:

                    logon_counts = (
                        successful["logon_description"]
                        .value_counts()
                        .rename_axis("Logon Type")
                        .reset_index(name="Count")
                    )

                    chart = alt.Chart(logon_counts).encode(
                        x=alt.X("Count:Q", title="Logon Count",
                                scale=alt.Scale(domainMin=0,
                                    domainMax=max(1, int(logon_counts["Count"].max() * 1.15)))),
                        y=alt.Y("Logon Type:N", sort="-x", title=None,
                                axis=alt.Axis(labelLimit=220)),
                        tooltip=["Logon Type:N", "Count:Q"]
                    )

                    bars = chart.mark_bar(
                        color="#6BC9A5",
                        cornerRadiusEnd=5,
                        size=24
                    )

                    labels = chart.mark_text(
                        align="left",
                        dx=6,
                        color="#F1F3F5"
                    ).encode(text=alt.Text("Count:Q", format="d"))

                    st.altair_chart(
                        (bars + labels).properties(
                            height=200
                        ).configure_view(stroke=None),
                        use_container_width=True
                    )

            st.divider()

            st.subheader("Windows Event Explorer")

            selected_type = st.selectbox(
                "Filter event type",
                ["ALL"] + sorted(
                    windows_df["event_type"].unique().tolist()
                )
            )

            filtered = windows_df.copy()

            if selected_type != "ALL":

                filtered = filtered[
                    filtered["event_type"] == selected_type
                ]

            st.dataframe(
                filtered[
                    [
                        "timestamp_utc",
                        "event_id",
                        "event_type",
                        "username",
                        "logon_description",
                        "source_ip",
                        "process_name"
                    ]
                ].rename(columns={
                    "timestamp_utc": "Timestamp (UTC)",
                    "event_id": "Event ID",
                    "event_type": "Event Type",
                    "username": "Username",
                    "logon_description": "Logon Type",
                    "source_ip": "Source IP",
                    "process_name": "Process"
                }),
                use_container_width=True,
                hide_index=True
            )

            st.info(
                "Privileged logons and successful logons "
                "are not inherently malicious. "
                "Review their context before drawing conclusions."
            )