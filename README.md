# SentinelLog

### Security Log Analysis and Threat Detection System

SentinelLog is a Python-based security monitoring and investigation
tool designed to analyse Linux SSH authentication logs, identify
suspicious activity and support SOC analyst workflows.

The project demonstrates practical concepts in security event
monitoring, detection engineering, log correlation, incident
investigation and evidence management.

## Dashboard

![Security Operations Overview](docs/screenshots/overview.png)

## Key Features

- SSH authentication log parsing and validation.
- Detection of suspicious authentication behaviour.
- Configurable YAML-based detection rules.
- MITRE ATT&CK technique mapping.
- UTC timestamp normalisation across different years and offsets.
- Persistent event and alert storage using SQLite.
- Event and alert deduplication.
- Interactive security operations dashboard.
- Alert investigation with correlated evidence.
- Analyst notes and investigation status management.
- Security event filtering and sanitized CSV exports.
- Command-line and dashboard-based log ingestion.

### SOC Investigation Playbooks

- Rule-specific investigation guidance for security alerts.
- Structured investigation steps to support alert triage.
- Potential false-positive scenarios.
- Recommended incident response and escalation actions.
- Clickable MITRE ATT&CK technique references.
- Integrated into the existing alert investigation dashboard.

Investigation playbooks provide analyst guidance and do
not perform automated remediation.
## System Architecture

```mermaid
flowchart TD
    A[SSH Authentication Logs] --> B[Log Parser]
    B --> C[Timestamp Normalisation]
    C --> D[SQLite Event Storage]
    D --> E[Detection Engine]
    F[YAML Detection Rules] --> E
    E --> G[Persistent Security Alerts]
    D --> H[SOC Dashboard]
    G --> H
    H --> I[Alert Investigation]
    H --> J[Event Analysis and CSV Export]
    I --> K[Analyst Notes and Status]
    K --> G
```

## Detection Rules

| Detection Rule | Threshold | Time Window | Severity | MITRE ATT&CK |
|---|---|---|---|---|
| Potential SSH Brute Force | 5 failures | 300 seconds | High | T1110.001 |
| Successful Login After Repeated Failures | 5 failures followed by success | 300 seconds | High | T1078 |
| Invalid Username Attempts | 2 invalid username attempts | 300 seconds | Medium | Not mapped |

Detection thresholds are configurable demonstration values.
Generated alerts represent suspicious activity rather than
automatically confirmed security incidents.

![Detection Rules](docs/screenshots/rules.png)

## Alert Investigation

The investigation interface allows analysts to review alerts,
examine correlated authentication events, document findings
and update investigation statuses.

Supported investigation statuses:

- OPEN
- INVESTIGATING
- TRUE_POSITIVE
- FALSE_POSITIVE
- CLOSED

![Alert Investigation](docs/screenshots/investigation.png)

## Log Ingestion

Authentication logs can be uploaded through the dashboard
or processed using the command-line interface.

The ingestion workflow validates log entries, normalises
timestamps, identifies duplicate events and executes detection
rules.

![Log Ingestion](docs/screenshots/ingestion.png)

## Security Event Explorer

Stored authentication events can be filtered by event type,
source IP address, username and invalid username attempts.

Filtered results can be exported as sanitized CSV files.

![Security Events](docs/screenshots/events.png)

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Backend processing and detection logic |
| SQLite | Persistent event and alert storage |
| Streamlit | Interactive security dashboard |
| Pandas | Event analysis and data processing |
| Altair | Security data visualisation |
| PyYAML | Detection rule configuration |
| Pytest | Automated testing |
| Git | Version control |

## Installation

Clone the repository and navigate to the project directory.

Create a Python virtual environment:

```powershell
python -m venv .venv
```

Activate the virtual environment on Windows:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
python -m pip install -r requirements.txt
```

## Usage

### Process the sample authentication logs

```powershell
python main.py
```

### Process an additional sample dataset

```powershell
python main.py --file data/sample_logs/test_auth.log --year 2026 --utc-offset "+00:00"
```

### Process logs with a specified source timezone

```powershell
python main.py --file path/to/auth.log --year 2026 --utc-offset "+05:30"
```

Select the actual year and UTC offset of the source logs.
All normalised event timestamps are stored in UTC.

### Launch the dashboard

```powershell
python -m streamlit run dashboard.py
```

Open the local dashboard at:

http://127.0.0.1:8501

## Demonstration Results

Processing the two primary synthetic authentication datasets
produces the following results:

| Metric | Result |
|---|---:|
| Security events | 15 |
| Failed authentication attempts | 12 |
| Successful authentication attempts | 3 |
| Unique source IP addresses | 5 |
| Generated security alerts | 4 |
| High-severity alerts | 3 |
| Medium-severity alerts | 1 |

Reprocessing the same datasets with identical timestamp
settings does not create duplicate events or alerts.

## Testing

Run the automated test suite:

```powershell
python -m pytest -q
```

Verified development result: **91 passed**

Test coverage includes:

- Authentication log parsing and validation.
- Detection rule behaviour.
- Database operations and deduplication.
- UTC timestamp conversion.
- Cross-timezone event correlation.
- Legacy database migration.
- CSV formula injection mitigation.

## Security and Privacy Controls

- Parameterised SQL queries for event insertion and analyst updates.
- Safe YAML deserialization.
- IP address, timestamp and port validation.
- Localhost-only dashboard configuration.
- File upload size restriction.
- CSV formula injection mitigation.
- Exclusion of local databases and private authentication logs.
- Synthetic datasets using reserved documentation IP addresses.

A dependency audit using pip-audit reported no known
vulnerabilities in the scanned requirements at the time of testing.

## Project Structure

```text
SentinelLog/
├── .streamlit/
│   └── config.toml
├── config/
│   └── detection_rules.yaml
├── data/
│   └── sample_logs/
├── docs/
│   └── screenshots/
├── src/
│   ├── alerts.py
│   ├── config_loader.py
│   ├── database.py
│   ├── detector.py
│   ├── export_utils.py
│   ├── parser.py
│   └── timestamps.py
├── tests/
├── dashboard.py
├── main.py
├── pytest.ini
├── requirements.txt
└── README.md
```

The local SQLite database is created automatically and is
excluded from version control.

## Limitations

- Supports Linux SSH password authentication logs in the
  implemented syslog format.
- Uses batch processing rather than continuous real-time monitoring.
- Requires explicit source year and UTC offset for legacy timestamps.
- Logs spanning different years or UTC offsets must be ingested
  separately.
- Uses rule-based detection rather than behavioural machine learning.
- Does not perform automated incident response.
- Intended as a local, single-user security monitoring prototype,
  not a production SIEM platform.

## Intended Use

SentinelLog is developed for cybersecurity education, SOC workflow
demonstration and practical security analysis using authorized logs
and controlled datasets.