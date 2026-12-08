from src.windows_collector import collect_windows_logs
from pathlib import Path
from src.windows_parser import parse_windows_csv
from src.windows_detector import detect_windows_threats
from src.windows_demo import get_windows_demo_events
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

/* APPLICATION BACKGROUND */

[data-testid="stAppViewContainer"] {
    background:
        radial-gradient(
            ellipse at 95% 0%,
            rgba(22, 128, 61, 0.13),
            transparent 40%
        ),
        #080C09;
}

[data-testid="stHeader"] {
    background: transparent;
}

.block-container {
    padding-top: 2.2rem;
    padding-bottom: 2rem;
    padding-left: 2.5rem;
    padding-right: 2.5rem;
    max-width: 1700px;
}

/* TYPOGRAPHY */

h1 {
    color: #F0FDF4;
    font-size: 2.2rem;
    font-weight: 700;
    letter-spacing: -1.2px;
}

h2, h3 {
    color: #E1F2E6;
    font-weight: 600;
    letter-spacing: -0.5px;
}

[data-testid="stCaptionContainer"] {
    color: #94A69B;
}

/* METRIC CARDS */

[data-testid="stMetric"] {
    background: linear-gradient(
        145deg,
        #15221A 0%,
        #0F1812 100%
    );
    border: 1px solid #24392B;
    border-radius: 14px;
    padding: 22px;
    min-height: 112px;
    box-shadow: 0 4px 16px rgba(0, 0, 0, 0.18);
    transition:
        border-color 0.2s ease,
        background-color 0.2s ease;
}

[data-testid="stMetric"]:hover {
    border-color: #398651;
}

[data-testid="stMetricLabel"] {
    color: #A7BBAE;
    font-size: 13px;
    font-weight: 500;
}

[data-testid="stMetricValue"] {
    color: #F0FDF4;
    font-size: 36px;
    font-weight: 700;
    letter-spacing: -1px;
}

/* SIDEBAR */

[data-testid="stSidebar"] {
    background: linear-gradient(
        180deg,
        #102017 0%,
        #0B120E 45%,
        #080E0A 100%
    );
    border-right: 1px solid #24392B;
}

[data-testid="stSidebar"] h2 {
    color: #4ADE80;
    font-size: 25px;
    font-weight: 800;
    letter-spacing: 2px;
}

[data-testid="stSidebar"] [role="radiogroup"] {
    gap: 5px;
}

[data-testid="stSidebar"] [role="radiogroup"] label {
    width: 100%;
    padding: 11px 14px;
    border-radius: 8px;
    border-left: 3px solid transparent;
    transition: background-color 0.2s ease;
}

[data-testid="stSidebar"] [role="radiogroup"] label:hover {
    background-color: #17281D;
}

[data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked) {
    background: linear-gradient(
        90deg,
        rgba(74, 222, 128, 0.16),
        rgba(74, 222, 128, 0.04)
    );
    border-left: 3px solid #4ADE80;
}

/* BUTTONS */

.stButton > button,
.stDownloadButton > button {
    border-radius: 9px;
    font-weight: 600;
    min-height: 42px;
}

[data-testid="stBaseButton-primary"] {
    background: linear-gradient(
        110deg,
        #4ADE80,
        #22C55E
    );
    color: #07130B;
    border: 1px solid #4ADE80;
    box-shadow: 0 3px 14px rgba(34, 197, 94, 0.12);
}

[data-testid="stBaseButton-primary"]:hover {
    background: #86EFAC;
    color: #07130B;
    border-color: #86EFAC;
}

/* CHART PANELS */

[data-testid="stVegaLiteChart"] {
    background-color: rgba(17, 28, 21, 0.55);
    border: 1px solid #24392B;
    border-radius: 12px;
    padding: 12px;
    box-sizing: border-box;
}

/* TABLES AND EXPANDERS */

[data-testid="stDataFrame"] {
    border: 1px solid #24392B;
    border-radius: 10px;
}

[data-testid="stExpander"] {
    background-color: #111C15;
    border: 1px solid #24392B;
    border-radius: 10px;
}

/* FORM ELEMENTS */

[data-baseweb="select"] > div {
    border-radius: 8px;
}

textarea {
    border-radius: 8px !important;
}

/* SECTION SEPARATORS */

hr {
    border-color: #24392B;
    opacity: 0.8;
}

/* SMALL SCREENS */

@media (max-width: 768px) {
    .block-container {
        padding-left: 1rem;
        padding-right: 1rem;
    }

    h1 {
        font-size: 1.7rem;
    }
}



/* PREMIUM WORKSPACE REFINEMENT */

.workspace-eyebrow {
    color: #86EFAC;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 2px;
    margin-bottom: 8px;
}

.nav-section {
    color: #94A69B;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 1.5px;
    margin-top: 14px;
    margin-bottom: 5px;
}

[data-testid="stSidebar"] .stButton button {
    text-align: left;
    justify-content: flex-start;
    border-radius: 8px;
    min-height: 38px;
    width: 100%;
    box-shadow: none;
}

[data-testid="stSidebar"] button[kind="secondary"] {
    background: transparent;
    border: 1px solid transparent;
    color: #C5D7CB;
}

[data-testid="stSidebar"] button[kind="secondary"]:hover {
    background: #17281D;
    border-color: #24392B;
}

[data-testid="stSidebar"] button[kind="primary"] {
    background: #183B25;
    color: #86EFAC;
    border: 1px solid #28593A;
    border-left: 3px solid #4ADE80;
}

[data-testid="stSidebar"] button p {
    text-align: left;
    font-size: 13px;
}

[data-testid="stMetric"] {
    position: relative;
    border-radius: 12px;
    min-height: 105px;
    padding: 19px;
}

[data-testid="stMetric"]::before {
    content: "";
    position: absolute;
    top: 0;
    left: 20px;
    width: 36px;
    height: 2px;
    background: #4ADE80;
    border-radius: 2px;
}

[data-testid="stMetricLabel"] {
    color: #B8CBBE;
}

[data-testid="stMetricValue"] {
    font-size: 36px;
    font-weight: 700;
}

[data-testid="stCaptionContainer"] {
    color: #A7BBAE;
}

[data-testid="stVegaLiteChart"] {
    padding: 0;
    border: none;
    background: transparent;
    min-width: 0;
}

[data-testid="stAlert"] {
    border: 1px solid #28543A;
    border-radius: 10px;
}

[data-testid="stAlert"] [data-baseweb="notification"] {
    background-color: #14291B;
    color: #D1FAE5;
}

h1 {
    font-size: 2.35rem;
    letter-spacing: -1.3px;
}

h2, h3 {
    font-weight: 600;
    letter-spacing: -0.45px;
}

hr {
    margin-top: 1.2rem;
    margin-bottom: 1.2rem;
}




/* FINAL REFINEMENTS */

.sentinel-brand {
    color: #F0FDF4;
    font-size: 25px;
    font-weight: 800;
    letter-spacing: 1.5px;
    text-shadow: 0 0 16px rgba(74,222,128,0.15);
}

.sentinel-brand span {
    color: #4ADE80;
}

[data-testid="stSidebar"] button {
    justify-content: flex-start !important;
    padding-left: 14px !important;
}

[data-testid="stSidebar"] button p {
    text-align: left !important;
}

[data-testid="stSidebar"] button [data-testid="stMarkdownContainer"] {
    width: 100%;
    text-align: left !important;
}

.system-panel {
    background: #11251A;
    border: 1px solid #28543A;
    border-radius: 8px;
    padding: 12px;
    color: #A7DDB6;
    font-size: 13px;
}

.system-dot {
    display: inline-block;
    width: 7px;
    height: 7px;
    background: #4ADE80;
    border-radius: 50%;
    margin-right: 8px;
}

[data-testid="stMetric"] {
    min-height: 100px;
    padding: 18px;
}

[data-testid="stMetricValue"] {
    font-size: 38px;
    font-weight: 700;
}

[data-testid="stVerticalBlock"] {
    gap: 0.85rem;
}

hr {
    margin-top: 0.8rem;
    margin-bottom: 0.8rem;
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
    "#EF4444",
    "#FB7185",
    "#FBBF24",
    "#34D399"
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
        "CRITICAL": "#EF4444",
        "HIGH": "#FB7185",
        "MEDIUM": "#FBBF24",
        "LOW": "#34D399"
    }

    return (
        f"color: {colors.get(value, '#94A69B')};"
        "font-weight: bold;"
    )


def status_style(value):
    colors = {
        "OPEN": "#93C5FD",
        "INVESTIGATING": "#FBBF24",
        "TRUE_POSITIVE": "#FB7185",
        "FALSE_POSITIVE": "#34D399",
        "CLOSED": "#94A69B"
    }

    return f"color: {colors.get(value, '#94A69B')};"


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

    st.markdown(
        '<div class="sentinel-brand">SENTINEL<span>LOG</span></div>',
        unsafe_allow_html=True
    )

    st.caption("Security Operations Workspace")

    st.divider()

    navigation_pages = [
        "Overview",
        "Windows Security",
        "Security Events",
        "Alert Investigation",
        "Detection Rules",
        "Log Ingestion"
    ]

    if "workspace_page" not in st.session_state:
        st.session_state["workspace_page"] = "Overview"

    st.markdown(
        '<div class="nav-section">MONITORING</div>',
        unsafe_allow_html=True
    )

    for item in navigation_pages[:3]:
        if st.button(
            item,
            key=f"nav_{item}",
            type="primary" if st.session_state["workspace_page"] == item else "secondary",
            use_container_width=True
        ):
            st.session_state["workspace_page"] = item
            st.rerun()

    st.markdown(
        '<div class="nav-section">INVESTIGATION</div>',
        unsafe_allow_html=True
    )

    for item in navigation_pages[3:5]:
        if st.button(
            item,
            key=f"nav_{item}",
            type="primary" if st.session_state["workspace_page"] == item else "secondary",
            use_container_width=True
        ):
            st.session_state["workspace_page"] = item
            st.rerun()

    st.markdown(
        '<div class="nav-section">DATA MANAGEMENT</div>',
        unsafe_allow_html=True
    )

    if st.button(
        "Log Ingestion",
        key="nav_ingestion",
        type="primary" if st.session_state["workspace_page"] == "Log Ingestion" else "secondary",
        use_container_width=True
    ):
        st.session_state["workspace_page"] = "Log Ingestion"
        st.rerun()

    page = st.session_state["workspace_page"]

    st.divider()

    st.caption("DATABASE SUMMARY")

    st.write(f"Stored SSH events: {len(events)}")
    st.write(f"SSH security alerts: {len(alerts)}")

    st.divider()

    st.caption("SYSTEM INFORMATION")

    st.markdown(
        '<div class="system-panel">'
        '<span class="system-dot"></span>'
        'On-demand analysis</div>',
        unsafe_allow_html=True
    )

    st.caption(
        "Linux SSH detection and Windows security analysis."
    )

    st.caption(
        "Storage timezone: UTC | Configurable source timestamps"
    )

    st.caption("SentinelLog • v2.0-dev")


# ==================================================
# OVERVIEW PAGE
# ==================================================

if page == "Overview":

    st.markdown(
        '<div class="workspace-eyebrow">MONITORING / SSH SECURITY</div>',
        unsafe_allow_html=True
    )
    st.title("Security Operations")

    st.caption(
        "Linux SSH authentication monitoring, threat detection "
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
                .mark_bar(cornerRadiusEnd=5, size=22)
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
                (severity_chart + severity_chart.mark_text(
                    align="right",
                    dx=-8,
                    color="#08120C",
                    fontSize=12,
                    fontWeight="bold"
                ).encode(
                    text=alt.Text("Alerts:Q", format="d"),
                    color=alt.value("#08120C")
                )).configure_axis(
                    labelFontSize=12,
                    titleFontSize=12,
                    labelColor="#B8CBBE",
                    titleColor="#A7BBAE",
                    gridColor="#24392B"
                ).configure_view(stroke=None),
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
                    color="#FB7185",
                    cornerRadiusEnd=5,
                    size=22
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
                (ip_chart + ip_chart.mark_text(
                    align="right",
                    dx=-8,
                    color="#08120C",
                    fontSize=12,
                    fontWeight="bold"
                ).encode(
                    text=alt.Text("Failed Attempts:Q", format="d"),
                    color=alt.value("#08120C")
                )).configure_axis(
                    labelFontSize=12,
                    titleFontSize=12,
                    labelColor="#B8CBBE",
                    titleColor="#A7BBAE",
                    gridColor="#24392B"
                ).configure_view(stroke=None),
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
                                "#FB7185",
                                "#34D399"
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

    st.markdown(
        '<div class="workspace-eyebrow">DATA MANAGEMENT / COLLECTION</div>',
        unsafe_allow_html=True
    )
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

    st.markdown(
        '<div class="workspace-eyebrow">INVESTIGATION / ALERT TRIAGE</div>',
        unsafe_allow_html=True
    )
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

    st.markdown(
        '<div class="workspace-eyebrow">MONITORING / EVENT EXPLORER</div>',
        unsafe_allow_html=True
    )
    st.title("Security Events")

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

    st.markdown(
        '<div class="workspace-eyebrow">INVESTIGATION / DETECTION ENGINE</div>',
        unsafe_allow_html=True
    )
    st.title("Detection Rules")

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

    st.markdown(
        '<div class="workspace-eyebrow">MONITORING / ENDPOINT SECURITY</div>',
        unsafe_allow_html=True
    )
    st.title("Windows Security")

    st.caption(
        "Analyse local Windows authentication, identify "
        "potential threats and investigate security findings."
    )

    log_path = (
        Path.home()
        / "SentinelLog-Private"
        / "windows_events.csv"
    )

    data_source = st.radio(
        "Windows Security Data Source",
        options=["Local Endpoint", "Demo Dataset"],
        horizontal=True,
        key="windows_data_source"
    )

    demo_mode = data_source == "Demo Dataset"

    if demo_mode:

        st.warning(
            "SIMULATED SECURITY EVENTS - Demonstration Mode"
        )

        st.caption(
            "This dataset is entirely synthetic. "
            "Your personal Windows logs are not accessed "
            "or modified in this mode."
        )

    # Windows log collection controls

    if not demo_mode:

        left_control, right_control = st.columns([1, 2])

        with left_control:

            if st.button(
                "Collect Latest Logs",
                type="primary",
                key="collect_windows_logs",
                use_container_width=True
            ):

                with st.spinner(
                    "Collecting Windows security events. "
                    "Approve the Windows permission prompt."
                ):

                    success, message = collect_windows_logs()

                if success:

                    st.session_state["windows_collection_success"] = message
                    st.rerun()

                else:

                    st.error(message)

        with right_control:

            if log_path.exists():

                from datetime import datetime

                last_updated = datetime.fromtimestamp(
                    log_path.stat().st_mtime
                )

                st.caption(
                    "Last dataset update: "
                    + last_updated.strftime("%d %b %Y, %I:%M:%S %p")
                )

            else:

                st.caption("No dataset collected yet.")

            st.caption(
                "Collection scope: Last 24 hours | Up to 500 events"
            )

        if "windows_collection_success" in st.session_state:

            st.success(
                st.session_state.pop("windows_collection_success")
            )

    st.divider()

    if not demo_mode and not log_path.exists():

        st.warning(
            "No Windows security dataset found. "
            "Export your Windows events first."
        )

    else:

        if demo_mode:

            windows_events = get_windows_demo_events()
            skipped = []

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
                "Source: Synthetic demonstration dataset"
                if demo_mode
                else "Source: Local Windows Security Event Log"
            )

            c1, c2, c3, c4 = st.columns(4)

            c1.metric("Total Events", len(windows_df))
            c2.metric("Successful Logons", len(successful))
            c3.metric("Failed Logons", len(failed))
            c4.metric("Special Privilege Events", len(privileged))

            # Windows threat detection

            windows_alerts = detect_windows_threats(windows_events)

            st.divider()

            st.subheader("Windows Threat Detection")

            st.caption(
                "Rule-based analysis of the currently collected "
                "Windows Security event dataset."
            )

            high_alerts = [
                alert for alert in windows_alerts
                if alert["severity"] == "HIGH"
            ]

            medium_alerts = [
                alert for alert in windows_alerts
                if alert["severity"] == "MEDIUM"
            ]

            a1, a2, a3 = st.columns(3)

            a1.metric("Detection Alerts", len(windows_alerts))
            a2.metric("High Severity", len(high_alerts))
            a3.metric("Medium Severity", len(medium_alerts))

            if not windows_alerts:

                st.success(
                    "No detection rules triggered in the "
                    "currently collected Windows events."
                )

                st.caption(
                    "This does not guarantee the endpoint is secure. "
                    "Detection is limited to available events "
                    "and implemented rules."
                )

            else:

                st.warning(
                    f"{len(windows_alerts)} security findings "
                    "require analyst review."
                )

                windows_alert_df = pd.DataFrame(windows_alerts)

                display_columns = {
                    "severity": "Severity",
                    "alert_name": "Detection",
                    "timestamp": "Timestamp (UTC)",
                    "hostname": "Endpoint",
                    "username": "Account",
                    "source_ip": "Source IP",
                    "event_count": "Evidence Count",
                    "mitre_attack": "MITRE ATT&CK"
                }

                st.dataframe(
                    windows_alert_df[
                        list(display_columns.keys())
                    ].rename(columns=display_columns),
                    use_container_width=True,
                    hide_index=True
                )

                st.subheader("Investigate Windows Alerts")

                selected_index = st.selectbox(
                    "Select a Windows alert",
                    options=list(range(len(windows_alerts))),
                    format_func=lambda i: (
                        f"{windows_alerts[i]['severity']} | "
                        f"{windows_alerts[i]['alert_name']} | "
                        f"{windows_alerts[i]['timestamp']}"
                    ),
                    key="windows_alert_selector"
                )

                selected_alert = windows_alerts[selected_index]

                st.write(
                    "**Detection:**",
                    selected_alert["alert_name"]
                )

                st.write(
                    "**Severity:**",
                    selected_alert["severity"]
                )

                st.write(
                    "**Endpoint:**",
                    selected_alert.get("hostname") or "Unknown"
                )

                st.write(
                    "**Account:**",
                    selected_alert.get("username") or "Unknown"
                )

                st.write(
                    "**Source IP:**",
                    selected_alert.get("source_ip") or "Unavailable"
                )

                st.info(selected_alert["description"])

                technique = selected_alert["mitre_attack"]

                technique_url = (
                    "https://attack.mitre.org/techniques/"
                    + technique.replace(".", "/")
                    + "/"
                )

                st.markdown(
                    f"**MITRE ATT&CK:** "
                    f"[{technique}]({technique_url})"
                )

                windows_playbook = get_investigation_playbook(
                    selected_alert["rule_id"]
                )

                if windows_playbook:

                    st.markdown("#### SOC Investigation Playbook")

                    st.caption(
                        "Analyst guidance only. "
                        "No response actions are executed automatically."
                    )

                    st.markdown("**Potential Security Impact**")
                    st.write(windows_playbook["impact"])

                    with st.expander(
                        "Investigation Steps",
                        expanded=True
                    ):

                        for number, step in enumerate(
                            windows_playbook["investigation"],
                            start=1
                        ):
                            st.markdown(f"{number}. {step}")

                    with st.expander("Possible False Positives"):

                        for item in windows_playbook["false_positives"]:
                            st.markdown(f"- {item}")

                    with st.expander("Recommended Response"):

                        for item in windows_playbook["response"]:
                            st.markdown(f"- {item}")

                    with st.expander("Escalation Criteria"):

                        for item in windows_playbook["escalation"]:
                            st.markdown(f"- {item}")

                st.markdown("#### Supporting Event Evidence")

                evidence_ids = selected_alert["evidence_ids"]

                evidence_df = windows_df[
                    (windows_df["record_id"].isin(evidence_ids))
                    & (
                        windows_df["hostname"].str.casefold()
                        == selected_alert["hostname"].casefold()
                    )
                ]

                st.dataframe(
                    evidence_df,
                    use_container_width=True,
                    hide_index=True
                )

            with st.expander("Active Windows Detection Rules"):

                rule_summary = pd.DataFrame([
                    {
                        "Detection Rule": "Repeated logon failures",
                        "Condition": "5 related failures within 300 seconds",
                        "Severity": "HIGH",
                        "MITRE ATT&CK": "T1110.001"
                    },
                    {
                        "Detection Rule": "Success after failures",
                        "Condition": "Successful logon after 5 related failures",
                        "Severity": "HIGH",
                        "MITRE ATT&CK": "T1078"
                    },
                    {
                        "Detection Rule": "Security audit log cleared",
                        "Condition": "Event ID 1102",
                        "Severity": "HIGH",
                        "MITRE ATT&CK": "T1070.001"
                    },
                    {
                        "Detection Rule": "New user account created",
                        "Condition": "Event ID 4720",
                        "Severity": "MEDIUM",
                        "MITRE ATT&CK": "T1136"
                    }
                ])

                st.dataframe(
                    rule_summary,
                    use_container_width=True,
                    hide_index=True
                )

                st.caption(
                    "These thresholds are initial demonstration "
                    "settings. Alerts require analyst validation."
                )

            st.divider()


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
                    color="#4ADE80",
                    cornerRadiusEnd=5,
                    size=24
                )

                labels = chart.mark_text(
                    align="left",
                    dx=6,
                    color="#F0FDF4"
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
                        color="#34D399",
                        cornerRadiusEnd=5,
                        size=24
                    )

                    labels = chart.mark_text(
                        align="left",
                        dx=6,
                        color="#F0FDF4"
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