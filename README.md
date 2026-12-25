# SentinelX – Mini SOC Security Monitoring System

A beginner-friendly local SOC simulator built with Python, Flask and SQLite. It analyzes uploaded authentication-event CSV files and flags possible brute-force login activity.

## Features
- Dark SOC-style dashboard with incident statistics.
- CSV authentication log upload (2 MB limit).
- Detection rule: 5 or more failed logins from the same IP within a rolling 5-minute window.
- SQLite incident history.
- CSV incident report export.
- Sample log file for demonstration.

## Requirements
- Python 3.10+
- Windows, macOS or Linux
- Internet connection for Google Fonts and Chart.js CDN (the core analysis works locally).

## Run on Windows
```powershell
py -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000 in your browser.

## Run on Linux/macOS
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python app.py
```

## Demo
1. Open the dashboard.
2. Click **Download sample authentication logs**.
3. Upload `sample_auth_logs.csv` in the Analyze Security Logs panel.
4. The app should report 9 valid events and 1 high-severity alert for `203.0.113.25`.
5. Review the incident row and export the report as CSV.

## Input CSV format
Required columns: `timestamp,ip,event`; optional: `username`.

Supported events: `login_failed`, `login_success`.

Timestamp format: `YYYY-MM-DD HH:MM:SS`.

Example:
```csv
timestamp,ip,event,username
2026-12-24 09:00:00,203.0.113.25,login_failed,admin
```

## Detection logic
For each source IP, failed login events are sorted by timestamp. A sliding five-minute window is used. If at least five failures occur within any such window, a HIGH alert is created. A successful login from the same IP is added as investigation context; it is not treated as proof of compromise.

## Project limitations
- This is a demonstration project, not a production SIEM/SOC platform.
- It analyzes uploaded authentication events; it does not continuously monitor a live network.
- It does not establish that an IP is malicious based on geography or public/private status.
- The sample IP addresses are reserved documentation examples, not real attacker systems.
- Do not upload logs containing sensitive personal data unless you have authorization and have removed unnecessary identifiers.
- For real deployment, add authentication, CSRF protection, secure secret management, audit logging, tests, and production hosting configuration. Do not run Flask's debug server on a public network.

## Suggested future improvements
- Add Windows Event Log / Linux auth.log parsers.
- Add configurable detection thresholds and time windows.
- Add analyst comments, incident status and severity filters.
- Add tests and role-based access controls.

## Version 1.1 — Incident Investigation Module

The dashboard now includes a basic incident workflow:

- **Status tracking:** set each alert to `Open`, `Investigating`, or `Resolved`.
- **Analyst notes:** save up to 2,000 characters of investigation notes per incident.
- **Search:** find incidents by source IP address.
- **Filters:** filter the queue by severity and investigation status.
- **Unresolved counter:** see how many incidents are not yet resolved.
- **Export:** the CSV report now includes incident status and analyst notes.

### Existing database compatibility
On startup, SentinelX checks the existing SQLite `incidents` table and adds the `status` and `analyst_notes` columns if they are missing. Existing incident records are preserved and receive the default status `Open`.

### How to use the investigation module
1. Start SentinelX and open the dashboard.
2. Upload a log file that triggers a detection, or use an existing alert.
3. Scroll to **Incident investigation queue**.
4. Search by IP or choose severity/status filters.
5. Select a status, enter investigation notes, and click **Save investigation**.
6. Use **Export CSV** to download the updated incident report.

### Security and project scope
This is an educational, local upload-based SOC simulator—not a live network monitor or production incident-response platform. It does not include analyst accounts, role-based access, CSRF protection, or multi-user audit trails. Use it locally with sample or authorized logs only. Before any public deployment, add authentication, CSRF protection, secure secret management, validation, tests, and a production WSGI server. Set a unique `SENTINELX_SECRET` environment variable; do not use the development fallback secret in a deployed environment.
