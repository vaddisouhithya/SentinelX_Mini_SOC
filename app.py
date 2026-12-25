from flask import Flask, render_template, request, redirect, url_for, flash, send_file
from werkzeug.utils import secure_filename
from pathlib import Path
from datetime import datetime, timedelta
from collections import defaultdict
import csv, io, sqlite3, os, ipaddress

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "sentinelx.db"
UPLOAD_DIR = BASE_DIR / "uploads"
UPLOAD_DIR.mkdir(exist_ok=True)
ALLOWED_EXTENSIONS = {".csv", ".log", ".txt"}
MAX_UPLOAD_BYTES = 2 * 1024 * 1024
INCIDENT_STATUSES = {"Open", "Investigating", "Resolved"}

app = Flask(__name__)
app.secret_key = os.environ.get("SENTINELX_SECRET", "dev-only-change-this-secret")


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create tables and safely add investigation fields to older databases."""
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                severity TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                title TEXT NOT NULL,
                details TEXT NOT NULL,
                event_count INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'Open',
                analyst_notes TEXT NOT NULL DEFAULT ''
            )
        """)
        columns = {row[1] for row in conn.execute("PRAGMA table_info(incidents)").fetchall()}
        if "status" not in columns:
            conn.execute("ALTER TABLE incidents ADD COLUMN status TEXT NOT NULL DEFAULT 'Open'")
        if "analyst_notes" not in columns:
            conn.execute("ALTER TABLE incidents ADD COLUMN analyst_notes TEXT NOT NULL DEFAULT ''")


def parse_timestamp(value):
    value = (value or "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            pass
    return None


def load_events(text):
    """Expected CSV columns: timestamp,ip,event,username."""
    events = []
    reader = csv.DictReader(io.StringIO(text))
    required = {"timestamp", "ip", "event"}
    if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
        raise ValueError("CSV must contain timestamp, ip, event columns (username is optional).")
    for row in reader:
        ts = parse_timestamp(row.get("timestamp"))
        ip = (row.get("ip") or "").strip()
        event = (row.get("event") or "").strip().lower()
        username = (row.get("username") or "unknown").strip()
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        if ts and event in {"login_failed", "login_success"}:
            events.append({"timestamp": ts, "ip": ip, "event": event, "username": username})
    return events


def analyze_events(events):
    """Detect 5+ failed logins from one IP within a rolling 5-minute window."""
    by_ip = defaultdict(list)
    for event in events:
        if event["event"] == "login_failed":
            by_ip[event["ip"]].append(event)
    findings = []
    for ip, failures in by_ip.items():
        failures.sort(key=lambda x: x["timestamp"])
        left = 0
        peak = []
        for right, item in enumerate(failures):
            while item["timestamp"] - failures[left]["timestamp"] > timedelta(minutes=5):
                left += 1
            window = failures[left:right + 1]
            if len(window) >= 5 and len(window) > len(peak):
                peak = window
        if peak:
            first, last = peak[0]["timestamp"], peak[-1]["timestamp"]
            findings.append({
                "severity": "HIGH", "source_ip": ip,
                "title": "Possible brute-force login activity",
                "details": f"{len(peak)} failed logins within five minutes ({first} to {last}).",
                "event_count": len(peak)
            })
    for finding in findings:
        ip = finding["source_ip"]
        successes = [e for e in events if e["ip"] == ip and e["event"] == "login_success"]
        if successes:
            finding["details"] += f" A successful login from this IP also appears in the uploaded log ({len(successes)} success event(s)); investigate the account."
    return findings


def save_findings(findings):
    now = datetime.now().isoformat(timespec="seconds")
    with db() as conn:
        for f in findings:
            conn.execute(
                """INSERT INTO incidents
                (created_at, severity, source_ip, title, details, event_count)
                VALUES (?, ?, ?, ?, ?, ?)""",
                (now, f["severity"], f["source_ip"], f["title"], f["details"], f["event_count"])
            )


def dashboard_data(search="", severity="", status=""):
    clauses, params = [], []
    if search:
        clauses.append("source_ip LIKE ?")
        params.append(f"%{search}%")
    if severity in {"HIGH", "MEDIUM", "LOW"}:
        clauses.append("severity = ?")
        params.append(severity)
    if status in INCIDENT_STATUSES:
        clauses.append("status = ?")
        params.append(status)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    with db() as conn:
        incidents = conn.execute("SELECT * FROM incidents" + where + " ORDER BY id DESC LIMIT 100", params).fetchall()
        total = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        high = conn.execute("SELECT COUNT(*) FROM incidents WHERE severity='HIGH'").fetchone()[0]
        unique_ips = conn.execute("SELECT COUNT(DISTINCT source_ip) FROM incidents").fetchone()[0]
        open_count = conn.execute("SELECT COUNT(*) FROM incidents WHERE status!='Resolved'").fetchone()[0]
    return incidents, total, high, unique_ips, open_count


@app.route("/")
def index():
    search = request.args.get("ip", "").strip()[:45]
    severity = request.args.get("severity", "")
    status = request.args.get("status", "")
    incidents, total, high, unique_ips, open_count = dashboard_data(search, severity, status)
    return render_template("index.html", incidents=incidents, total=total, high=high,
                           unique_ips=unique_ips, open_count=open_count,
                           search=search, selected_severity=severity,
                           selected_status=status, statuses=sorted(INCIDENT_STATUSES))


@app.route("/analyze", methods=["POST"])
def analyze():
    upload = request.files.get("logfile")
    if not upload or not upload.filename:
        flash("Choose a log file first.", "error")
        return redirect(url_for("index"))
    filename = secure_filename(upload.filename)
    if Path(filename).suffix.lower() not in ALLOWED_EXTENSIONS:
        flash("Upload a .csv, .log or .txt file.", "error")
        return redirect(url_for("index"))
    raw = upload.stream.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        flash("File is too large. Maximum size is 2 MB.", "error")
        return redirect(url_for("index"))
    try:
        content = raw.decode("utf-8-sig")
        events = load_events(content)
        findings = analyze_events(events)
        save_findings(findings)
    except (UnicodeDecodeError, csv.Error, ValueError) as exc:
        flash(f"Could not analyze file: {exc}", "error")
        return redirect(url_for("index"))
    flash(f"Analyzed {len(events)} valid login events and generated {len(findings)} alert(s).", "success")
    return redirect(url_for("index"))


@app.route("/incident/<int:incident_id>/update", methods=["POST"])
def update_incident(incident_id):
    status = request.form.get("status", "Open")
    notes = request.form.get("analyst_notes", "").strip()[:2000]
    if status not in INCIDENT_STATUSES:
        flash("Choose a valid incident status.", "error")
        return redirect(url_for("index", **request.args))
    with db() as conn:
        cur = conn.execute("UPDATE incidents SET status=?, analyst_notes=? WHERE id=?",
                           (status, notes, incident_id))
    if cur.rowcount:
        flash(f"Incident #{incident_id} investigation updated.", "success")
    else:
        flash("Incident not found.", "error")
    return redirect(url_for("index", **request.args))


@app.route("/sample")
def sample():
    sample_path = BASE_DIR / "sample_logs" / "sample_auth_logs.csv"
    with sample_path.open("rb") as f:
        return send_file(io.BytesIO(f.read()), as_attachment=True, download_name="sample_auth_logs.csv")


@app.route("/clear", methods=["POST"])
def clear():
    with db() as conn:
        conn.execute("DELETE FROM incidents")
    flash("Incident history cleared.", "success")
    return redirect(url_for("index"))


@app.route("/export")
def export():
    with db() as conn:
        rows = conn.execute("SELECT created_at,severity,source_ip,title,details,event_count,status,analyst_notes FROM incidents ORDER BY id DESC").fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["created_at", "severity", "source_ip", "title", "details", "event_count", "status", "analyst_notes"])
    writer.writerows([tuple(r) for r in rows])
    mem = io.BytesIO(output.getvalue().encode("utf-8"))
    mem.seek(0)
    return send_file(mem, mimetype="text/csv", as_attachment=True, download_name="sentinelx_incident_report.csv")


init_db()

if __name__ == "__main__":
    app.run(debug=True)
