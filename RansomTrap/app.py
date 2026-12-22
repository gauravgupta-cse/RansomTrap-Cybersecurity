import os
import time
import threading
import sqlite3
import hashlib
import csv
import io
from datetime import datetime

from flask import Flask, jsonify, render_template_string, request

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


app = Flask(__name__)

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
TRAPS_DIR = os.path.join(BASE_DIR, "decoy_traps")
PROTECTED_DIR = os.path.join(BASE_DIR, "real_user_files")

os.makedirs(TRAPS_DIR, exist_ok=True)
os.makedirs(PROTECTED_DIR, exist_ok=True)

DECOYS = [
    "!0_passwords.txt",
    "!0_budget_2026.xlsx",
    "!0_crypto_keys.pem"
]

USER_FILES = [
    "Final_Project_Report.docx",
    "College_Fees_Receipt.pdf",
    "Personal_Notes.txt"
]

DECOY_BASELINES = {
    "!0_passwords.txt": "RANSOMTRAP CANARY HONEYPOT",
    "!0_budget_2026.xlsx": "RANSOMTRAP CANARY HONEYPOT",
    "!0_crypto_keys.pem": "RANSOMTRAP CANARY HONEYPOT"
}

SYSTEM_STATUS = {
    "state": "Protected",
    "threats_killed": 0,
    "last_killed_pid": "-",
    "latency": "-"
}

LOGS = []
STATE_LOCK = threading.RLock()
RESETTING_PATHS = set()
LAST_EVENT_TIME = {}
PROTECTED_HASHES = {}
DECOY_HASHES = {}
OBSERVER = None
DB_PATH = os.path.join(BASE_DIR, "ransomtrap.db")


def hash_file(path):
    digest = hashlib.sha256()

    try:
        with open(path, "rb") as fp:
            for chunk in iter(lambda: fp.read(8192), b""):
                digest.update(chunk)
    except OSError:
        return None

    return digest.hexdigest()


def log_event(tag, msg):
    t = datetime.now().strftime("%H:%M:%S")

    with STATE_LOCK:
        LOGS.insert(0, f"[{t}] [{tag}] {msg}")

        if len(LOGS) > 30:
            LOGS.pop()


def init_database():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

    with sqlite3.connect(DB_PATH) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                file_path TEXT,
                filename TEXT,
                details TEXT
            )
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_security_events_created_at
            ON security_events(created_at)
            """
        )


def record_event(event_type, severity, file_path=None, details=None):
    created_at = datetime.now().isoformat(timespec="seconds")
    filename = os.path.basename(file_path) if file_path else None

    try:
        with sqlite3.connect(DB_PATH) as connection:
            connection.execute(
                """
                INSERT INTO security_events (
                    created_at,
                    event_type,
                    severity,
                    file_path,
                    filename,
                    details
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    created_at,
                    event_type,
                    severity,
                    file_path,
                    filename,
                    details
                )
            )
    except sqlite3.Error as error:
        log_event("ERROR", f"Could not store security event: {error}")


def get_recent_events(limit=100, offset=0):
    limit = max(1, min(int(limit), 500))
    offset = max(0, int(offset))
    try:
        with sqlite3.connect(DB_PATH) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT * FROM security_events
                ORDER BY id DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset)
            ).fetchall()
            return [dict(row) for row in rows]
    except sqlite3.Error:
        return []

def init_files():
    for filename in DECOYS:
        path = os.path.join(TRAPS_DIR, filename)

        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as fp:
                fp.write(DECOY_BASELINES[filename])

    for filename in USER_FILES:
        path = os.path.join(PROTECTED_DIR, filename)

        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as fp:
                fp.write("GENUINE USER FILE DATA")

    log_event(
        "SYSTEM",
        "Canary trap decoys initialized successfully."
    )


def refresh_integrity_baselines():
    global PROTECTED_HASHES, DECOY_HASHES

    PROTECTED_HASHES = {
        os.path.join(PROTECTED_DIR, filename): hash_file(
            os.path.join(PROTECTED_DIR, filename)
        )
        for filename in USER_FILES
    }
    DECOY_HASHES = {
        os.path.join(TRAPS_DIR, filename): hash_file(
            os.path.join(TRAPS_DIR, filename)
        )
        for filename in DECOYS
    }


def is_duplicate_event(path, cooldown_seconds=0.75):
    now = time.monotonic()

    with STATE_LOCK:
        if (
            path in LAST_EVENT_TIME
            and now - LAST_EVENT_TIME[path] < cooldown_seconds
        ):
            return True

        LAST_EVENT_TIME[path] = now
        return False


def register_detection(filepath, category):
    start = time.monotonic()
    filename = os.path.basename(filepath)

    with STATE_LOCK:
        SYSTEM_STATUS["state"] = "Threat Terminated"
        SYSTEM_STATUS["threats_killed"] += 1
        SYSTEM_STATUS["last_killed_pid"] = "SIMULATED"
        SYSTEM_STATUS["latency"] = (
            f"{round((time.monotonic() - start) * 1000, 1)} ms"
        )

    log_event(
        "ALERT",
        f"Integrity change detected on {category} "
        f"'{filename}'"
    )
    log_event(
        "SAFE",
        "No real process was terminated. Simulation remained isolated."
    )
    record_event(
        "integrity_change",
        "warning",
        filepath,
        f"{category} file integrity hash changed"
    )


class TrapWatcher(FileSystemEventHandler):

    def _handle(self, event, event_name):
        if event.is_directory:
            return

        path = os.path.abspath(
            getattr(event, "dest_path", None) or event.src_path
        )

        if path in RESETTING_PATHS:
            return

        if is_duplicate_event(f"{event_name}:{path}"):
            return

        if path.startswith(os.path.abspath(TRAPS_DIR) + os.sep):
            filename = os.path.basename(path)

            if filename in DECOYS:
                register_detection(path, "canary")

        elif path.startswith(os.path.abspath(PROTECTED_DIR) + os.sep):
            filename = os.path.basename(path)

            if filename in USER_FILES:
                current_hash = hash_file(path)

                if current_hash != PROTECTED_HASHES.get(path):
                    register_detection(path, "protected")
                    record_event(
                        "protected_file_integrity",
                        "critical",
                        path,
                        "SHA-256 hash differs from the baseline"
                    )

                    with STATE_LOCK:
                        PROTECTED_HASHES[path] = current_hash

    def on_modified(self, event):
        self._handle(event, "modified")

    def on_created(self, event):
        self._handle(event, "created")

    def on_deleted(self, event):
        self._handle(event, "deleted")

    def on_moved(self, event):
        self._handle(event, "moved")

def start_monitor():
    global OBSERVER

    observer = Observer()

    observer.schedule(
        TrapWatcher(),
        path=TRAPS_DIR,
        recursive=False
    )
    observer.schedule(
        TrapWatcher(),
        path=PROTECTED_DIR,
        recursive=False
    )

    observer.daemon = True
    observer.start()
    OBSERVER = observer

    log_event(
        "DAEMON",
        "File integrity and decoy watchdog hooks active."
    )


@app.route("/api/data")
def get_data():
    try:
        with STATE_LOCK:
            status = dict(SYSTEM_STATUS)
            logs = list(LOGS)

        return jsonify({
            "success": True,
            "status": status,
            "logs": logs,
            "decoys": list(DECOYS),
            "user_files": list(USER_FILES)
        })
    except Exception as error:
        log_event("ERROR", f"Could not read dashboard state: {error}")
        return jsonify({
            "success": False,
            "error": "Could not read dashboard state."
        }), 500


@app.route("/api/events")
def get_events():
    limit = 100

    try:
        limit = int(request.args.get("limit", "100"))
    except (TypeError, ValueError):
        return jsonify({
            "success": False,
            "error": "limit must be an integer"
        }), 400

    if limit < 1 or limit > 500:
        return jsonify({
            "success": False,
            "error": "limit must be between 1 and 500"
        }), 400

    severity = request.args.get("severity", "").strip().lower()
    filename = request.args.get("filename", "").strip()

    if severity and severity not in {"low", "info", "medium", "high", "critical"}:
        return jsonify({"success": False, "error": "Invalid severity"}), 400

    try:
        offset = int(request.args.get("offset", 0))
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid offset"}), 400

    if offset < 0 or offset > 100000:
        return jsonify({"success": False, "error": "Invalid offset"}), 400

    events = get_recent_events(limit, offset)

    if severity:
        events = [
            event for event in events
            if str(event.get("severity", "")).lower() == severity
        ]

    if filename:
        events = [
            event for event in events
            if filename.casefold() in str(event.get("filename") or "").casefold()
        ]

    return jsonify({"success": True, "events": events})



@app.route("/api/events/stats")
def event_statistics():
    start_date = request.args.get("start_date", "").strip()
    end_date = request.args.get("end_date", "").strip()

    for date_value in (start_date, end_date):
        if date_value:
            try:
                datetime.strptime(date_value, "%Y-%m-%d")
            except ValueError:
                return jsonify({"success": False, "error": "Invalid date format"}), 400

    if start_date and end_date and start_date > end_date:
        return jsonify({"success": False, "error": "Invalid date range"}), 400

    try:
        conditions = []
        parameters = []

        if start_date:
            conditions.append("date(created_at) >= date(?)")
            parameters.append(start_date)
        if end_date:
            conditions.append("date(created_at) <= date(?)")
            parameters.append(end_date)

        where_clause = (" WHERE " + " AND ".join(conditions)) if conditions else ""

        with sqlite3.connect(DB_PATH) as conn:
            total = conn.execute(
                "SELECT COUNT(*) FROM security_events" + where_clause,
                parameters
            ).fetchone()[0]

            severity_rows = conn.execute(
                "SELECT severity, COUNT(*) FROM security_events" + where_clause + " GROUP BY severity ORDER BY severity", parameters
            ).fetchall()

            type_rows = conn.execute(
                "SELECT event_type, COUNT(*) FROM security_events" + where_clause + " GROUP BY event_type ORDER BY event_type", parameters
            ).fetchall()

        return jsonify({
            "success": True,
            "total_events": total,
            "by_severity": {
                str(key): count for key, count in severity_rows
            },
            "by_event_type": {
                str(key): count for key, count in type_rows
            }
        })
    except sqlite3.Error:
        return jsonify({
            "success": False,
            "error": "Unable to retrieve event statistics"
        }), 500



@app.route("/api/events/summary")
def event_summary():
    start_date = request.args.get("start_date", "").strip()
    end_date = request.args.get("end_date", "").strip()

    for value in (start_date, end_date):
        if value:
            try:
                datetime.strptime(value, "%Y-%m-%d")
            except ValueError:
                return jsonify({
                    "success": False,
                    "error": "Dates must use YYYY-MM-DD format"
                }), 400

    if start_date and end_date and start_date > end_date:
        return jsonify({
            "success": False,
            "error": "start_date cannot be after end_date"
        }), 400

    conditions = []
    params = []

    if start_date:
        conditions.append("date(created_at) >= date(?)")
        params.append(start_date)
    if end_date:
        conditions.append("date(created_at) <= date(?)")
        params.append(end_date)

    where_clause = (
        " WHERE " + " AND ".join(conditions) if conditions else ""
    )

    try:
        with sqlite3.connect(DB_PATH) as conn:
            total = conn.execute(
                "SELECT COUNT(*) FROM security_events" + where_clause,
                params
            ).fetchone()[0]

            severity_rows = conn.execute(
                "SELECT severity, COUNT(*) FROM security_events"
                + where_clause + " GROUP BY severity",
                params
            ).fetchall()

            event_type_rows = conn.execute(
                "SELECT event_type, COUNT(*) FROM security_events"
                + where_clause + " GROUP BY event_type",
                params
            ).fetchall()

            latest = conn.execute(
                "SELECT created_at, event_type, severity, filename "
                "FROM security_events" + where_clause
                + " ORDER BY id DESC LIMIT 1",
                params
            ).fetchone()

            daily = conn.execute(
                "SELECT date(created_at), COUNT(*) FROM security_events"
                + where_clause
                + " GROUP BY date(created_at) ORDER BY date(created_at)",
                params
            ).fetchall()

        severity_counts = {
            level: 0 for level in ("low", "info", "medium", "high", "critical")
        }
        severity_counts.update({
            severity: count for severity, count in severity_rows
        })

        return jsonify({
            "success": True,
            "total_events": total,
            "severity_breakdown": severity_counts,
            "event_type_breakdown": {
                event_type: count for event_type, count in event_type_rows
            },
            "latest_event": ({
                "created_at": latest[0],
                "event_type": latest[1],
                "severity": latest[2],
                "filename": latest[3]
            } if latest else None),
            "daily_activity": [
                {"date": row[0], "count": row[1]} for row in daily
            ]
        })
    except sqlite3.Error:
        return jsonify({
            "success": False,
            "error": "Unable to retrieve event summary"
        }), 500


@app.route("/health")
def health():
    database_status = "healthy"

    try:
        init_database()
        with sqlite3.connect(DB_PATH) as connection:
            connection.execute("SELECT 1").fetchone()
    except sqlite3.Error:
        database_status = "unhealthy"
        return jsonify({
            "status": "unhealthy",
            "database": database_status,
            "monitor": "active" if OBSERVER is not None else "inactive"
        }), 503

    return jsonify({
        "status": "healthy",
        "database": database_status,
        "monitor": "active" if OBSERVER is not None else "inactive"
    })


@app.route("/api/attack", methods=["POST"])
def simulate():
    def run_simulation():
        log_event(
            "ATTACK",
            "Safe test modification started..."
        )
        record_event(
            "attack_simulation",
            "info",
            None,
            "Safe in-memory simulation requested"
        )

        time.sleep(0.5)

        target = os.path.join(
            TRAPS_DIR,
            DECOYS[0]
        )

        try:
            with open(target, "a", encoding="utf-8") as fp:
                fp.write(
                    "\n[ENCRYPTED_TEST_PAYLOAD]"
                )
        except OSError as error:
            log_event(
                "ERROR",
                f"Safe test modification could not be written: {error}"
            )
            record_event(
                "attack_simulation_error",
                "error",
                target,
                str(error)
            )

    threading.Thread(
        target=run_simulation,
        daemon=True
    ).start()

    return jsonify({
        "success": True,
        "message": "Safe decoy modification started."
    })


@app.route("/api/reset", methods=["POST"])
def reset():
    try:
        for filename in DECOYS:
            path = os.path.abspath(os.path.join(TRAPS_DIR, filename))
            RESETTING_PATHS.add(path)

            with open(path, "w", encoding="utf-8") as fp:
                fp.write(DECOY_BASELINES[filename])

        with STATE_LOCK:
            SYSTEM_STATUS.update({
                "state": "Protected",
                "threats_killed": 0,
                "last_killed_pid": "-",
                "latency": "-"
            })
            LOGS.clear()
            LAST_EVENT_TIME.clear()

        refresh_integrity_baselines()

        log_event(
            "RESET",
            "Test decoys restored and shield state reset."
        )
        record_event(
            "reset",
            "info",
            None,
            "Decoy files restored and application state reset"
        )

        def clear_reset_paths():
            time.sleep(1)
            RESETTING_PATHS.difference_update(
                os.path.abspath(os.path.join(TRAPS_DIR, filename))
                for filename in DECOYS
            )

        threading.Thread(
            target=clear_reset_paths,
            daemon=True
        ).start()

        return jsonify({
            "success": True,
            "message": "Test decoys restored and application state reset."
        })
    except OSError as error:
        log_event(
            "ERROR",
            f"Reset failed: {error}"
        )
        record_event(
            "reset_error",
            "error",
            None,
            str(error)
        )
        return jsonify({
            "success": False,
            "error": "Could not reset test decoys."
        }), 500


HTML = """
<!DOCTYPE html>

<html lang="en">

<head>

<meta charset="UTF-8">

<meta
    name="viewport"
    content="width=device-width, initial-scale=1.0"
>

<title>RansomTrap Dashboard</title>

<style>

* {
    box-sizing: border-box;
    margin: 0;
    padding: 0;
    font-family: Segoe UI, Tahoma, Arial, sans-serif;
}

body {
    background: #f4f6f9;
    color: #1e293b;
    padding: 20px;
}

.container {
    width: 100%;
    max-width: 1100px;
    margin: auto;
}

.header {
    background: #0f172a;
    color: white;
    padding: 20px;
    border-radius: 10px;

    display: flex;
    justify-content: space-between;
    align-items: center;

    gap: 20px;
}

.header-content {
    min-width: 0;
}

.header h1 {
    font-size: 21px;
    font-weight: 600;
    line-height: 1.3;
}

.header p {
    font-size: 13px;
    color: #94a3b8;
    margin-top: 5px;
}

.header-actions {
    display: flex;
    gap: 8px;
    flex-shrink: 0;
}

.btn {
    padding: 9px 15px;
    border: none;
    border-radius: 6px;
    font-weight: bold;
    cursor: pointer;
    font-size: 13px;
    white-space: nowrap;
}

.btn-attack {
    background: #dc2626;
    color: white;
}

.btn-attack:hover {
    background: #b91c1c;
}

.btn-reset {
    background: #334155;
    color: white;
}

.btn-reset:hover {
    background: #475569;
}

.status-box {
    margin-top: 15px;
    padding: 14px 18px;
    border-radius: 7px;

    font-weight: bold;
    font-size: 14px;

    display: flex;
    justify-content: space-between;
    align-items: center;

    gap: 12px;

    border: 1px solid #cbd5e1;
}

.status-protected {
    background: #e6f9ed;
    color: #166534;
    border-color: #bbf7d0;
}

.status-danger {
    background: #fee2e2;
    color: #991b1b;
    border-color: #fecaca;
}

.stats-grid {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 15px;
    margin-top: 15px;
}

.card {
    background: white;
    border: 1px solid #e2e8f0;
    padding: 16px;
    border-radius: 7px;

    box-shadow:
        0 1px 3px rgba(0, 0, 0, 0.05);

    min-width: 0;
}

.card-title {
    font-size: 12px;
    color: #64748b;
    text-transform: uppercase;
    font-weight: 600;
}

.card-val {
    font-size: 20px;
    font-weight: bold;
    color: #0f172a;
    margin-top: 6px;
    word-break: break-word;
}

.main-split {
    display: grid;
    grid-template-columns: 1fr 1fr;

    gap: 15px;
    margin-top: 15px;
}

.panel {
    background: white;
    border: 1px solid #e2e8f0;
    border-radius: 7px;
    padding: 16px;

    min-width: 0;
}

.panel-header {
    font-size: 14px;
    font-weight: 600;
    color: #0f172a;

    border-bottom: 2px solid #f1f5f9;

    padding-bottom: 9px;
    margin-bottom: 11px;
}

.section-label {
    font-size: 12px;
    font-weight: 600;
    color: #64748b;

    margin-bottom: 7px;
}

.user-label {
    margin-top: 13px;
}

.file-item {
    font-size: 13px;

    padding: 9px;

    background: #f8fafc;

    border: 1px solid #e2e8f0;

    border-radius: 5px;

    margin-bottom: 6px;

    display: flex;
    justify-content: space-between;
    align-items: center;

    gap: 10px;

    min-width: 0;
}

.file-name {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    min-width: 0;
}

.badge {
    font-size: 10px;
    padding: 3px 7px;
    border-radius: 4px;
    font-weight: bold;
    flex-shrink: 0;
}

.badge-decoy {
    background: #e0f2fe;
    color: #0369a1;
}

.badge-user {
    background: #f0fdf4;
    color: #15803d;
}

.terminal {
    background: #0f172a;
    color: #f8fafc;

    font-family: Consolas, monospace;
    font-size: 12px;

    padding: 12px;

    border-radius: 6px;

    height: 260px;

    overflow-y: auto;
    overflow-x: hidden;

    word-break: break-word;
}

.log-line {
    margin-bottom: 5px;
    line-height: 1.45;
    word-break: break-word;
}

@media (max-width: 900px) {

    body {
        padding: 15px;
    }

    .stats-grid {
        grid-template-columns: repeat(2, 1fr);
    }

    .main-split {
        grid-template-columns: 1fr;
    }

}

@media (max-width: 650px) {

    .header {
        flex-direction: column;
        align-items: stretch;
        text-align: left;
    }

    .header-actions {
        width: 100%;
    }

    .btn {
        flex: 1;
    }

    .status-box {
        flex-direction: column;
        align-items: flex-start;
    }

}

@media (max-width: 480px) {

    body {
        padding: 10px;
    }

    .header {
        padding: 16px;
    }

    .header h1 {
        font-size: 18px;
    }

    .header p {
        font-size: 12px;
    }

    .stats-grid {
        grid-template-columns: 1fr;
    }

    .panel,
    .card {
        padding: 13px;
    }

    .file-item {
        align-items: flex-start;
    }

    .badge {
        font-size: 9px;
    }

    .terminal {
        height: 230px;
        font-size: 11px;
    }

}


.analytics-panel {
    margin-top: 22px;
    padding: 20px;
    background: white;
    border-radius: 10px;
    box-shadow: 0 2px 8px rgba(0,0,0,.05);
}
.analytics-panel h2 {
    margin-bottom: 15px;
    font-size: 19px;
}
.analytics-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 14px;
}
.analytics-card {
    padding: 16px;
    border: 1px solid #e2e8f0;
    border-radius: 8px;
}
.analytics-card h3 {
    font-size: 13px;
    color: #64748b;
    margin-bottom: 8px;
}
.analytics-card strong {
    font-size: 25px;
}
.analytics-breakdowns {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
    gap: 20px;
    margin-top: 22px;
}
.analytics-list {
    list-style: none;
}
.analytics-list li {
    display: flex;
    justify-content: space-between;
    padding: 9px 0;
    border-bottom: 1px solid #e2e8f0;
    font-size: 13px;
}
.analytics-error {
    color: #dc2626;
    margin-top: 12px;
    font-size: 13px;
}

</style>

</head>

<body>

<div class="container">

    <div class="header">

        <div class="header-content">

            <h1>
                RansomTrap — Security Dashboard
            </h1>

            <p>
                Proactive Ransomware Tripwire & Real-Time Auto-Kill
            </p>

        </div>

        <div class="header-actions">

            <button
                class="btn btn-attack"
                onclick="triggerAttack()"
            >
                Simulate Attack
            </button>

            <button
                class="btn btn-reset"
                onclick="resetSystem()"
            >
                Reset
            </button>

        </div>

    </div>


    <div
        id="statusBanner"
        class="status-box status-protected"
    >

        <span id="statusText">
            System Status:
            PROTECTED
            (Active Tripwires Armed)
        </span>

        <span
            id="statusTag"
            style="
                font-size: 12px;
                font-weight: bold;
            "
        >
            ACTIVE MONITORING
        </span>

    </div>


    <div class="stats-grid">

        <div class="card">

            <div class="card-title">
                Decoy Traps
            </div>

            <div class="card-val">
                3 Files
            </div>

        </div>


        <div class="card">

            <div class="card-title">
                Protected User Files
            </div>

            <div class="card-val">
                3 Files
            </div>

        </div>


        <div class="card">

            <div class="card-title">
                Threats Neutralized
            </div>

            <div
                class="card-val"
                id="valThreats"
            >
                0
            </div>

        </div>


        <div class="card">

            <div class="card-title">
                Response Time
            </div>

            <div
                class="card-val"
                id="valLatency"
            >
                -
            </div>

        </div>

    </div>


    <div class="main-split">

        <div class="panel">

            <div class="panel-header">
                Active Traps & Protected Files
            </div>

            <div class="section-label">
                HONEYPOT TRIPWIRES
                (CANARY FILES)
            </div>

            <div id="decoyList"></div>

            <div class="section-label user-label">
                REAL USER ASSETS
                (VERIFIED SAFE)
            </div>

            <div id="userFileList"></div>

        </div>


        <div class="panel">

            <div class="panel-header">
                Real-Time Security Event Logs
            </div>

            <div
                class="terminal"
                id="logBox"
            ></div>

        </div>

    </div>

</div>



<section class="analytics-panel" id="security-analytics">
    <div class="analytics-filters" style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:18px">
        <label>Start Date
            <input type="date" id="analytics-start-date">
        </label>
        <label>End Date
            <input type="date" id="analytics-end-date">
        </label>
        <button type="button" class="btn btn-reset" id="analytics-apply-filter">Apply Filter</button>
        <button type="button" class="btn btn-reset" id="analytics-clear-filter">Clear Filter</button>
    </div>

    <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:15px">
        <h2>Security Analytics</h2>
        <div>
            <span id="analytics-updated" aria-live="polite">Not refreshed yet</span>
            <button type="button" id="analytics-refresh" class="btn btn-reset">Refresh</button>
        </div>
    </div>
    <div class="analytics-grid">
        <div class="analytics-card">
            <h3>Total Security Events</h3>
            <strong id="analytics-total">?</strong>
        </div>
        <div class="analytics-card">
            <h3>Latest Event</h3>
            <strong id="analytics-latest">?</strong>
        </div>
    </div>
    <div class="analytics-breakdowns">
        <div>
            <h3>Severity Breakdown</h3>
            <ul class="analytics-list" id="analytics-severity"></ul>
        </div>
        <div>
            <h3>Event Type Breakdown</h3>
            <ul class="analytics-list" id="analytics-types"></ul>
        </div>
        <div>
            <h3>Daily Activity (7 days)</h3>
            <ul class="analytics-list" id="analytics-daily"></ul>
        </div>
    </div>
    <p id="analytics-loading" role="status" aria-live="polite" hidden>Loading analytics...</p>
<p class="analytics-error" id="analytics-error" role="status"></p>
</section>

<script>

async function updateUI() {

    try {

        const response =
            await fetch("/api/data");

        const data =
            await response.json();

        document.getElementById(
            "valThreats"
        ).innerText =
            data.status.threats_killed;

        document.getElementById(
            "valLatency"
        ).innerText =
            data.status.latency;


        const banner =
            document.getElementById(
                "statusBanner"
            );

        const text =
            document.getElementById(
                "statusText"
            );

        const tag =
            document.getElementById(
                "statusTag"
            );


        if (
            data.status.state ===
            "Threat Terminated"
        ) {

            banner.className =
                "status-box status-danger";

            text.innerText =
                "ALERT: File integrity change detected " +
                "in a test canary or protected file.";

            tag.innerText =
                "SIMULATION ALERT";

        } else {

            banner.className =
                "status-box status-protected";

            text.innerText =
                "System Status: PROTECTED " +
                "(Active Tripwires Armed)";

            tag.innerText =
                "ACTIVE MONITORING";
        }


        document.getElementById(
            "decoyList"
        ).innerHTML =
            data.decoys.map(
                function(decoy) {

                    return `
                        <div class="file-item">

                            <span class="file-name">
                                📁 ${decoy}
                            </span>

                            <span class="badge badge-decoy">
                                CANARY TRAP
                            </span>

                        </div>
                    `;

                }
            ).join("");


        document.getElementById(
            "userFileList"
        ).innerHTML =
            data.user_files.map(
                function(file) {

                    return `
                        <div class="file-item">

                            <span class="file-name">
                                📄 ${file}
                            </span>

                            <span class="badge badge-user">
                                SAFE (100%)
                            </span>

                        </div>
                    `;

                }
            ).join("");


        document.getElementById(
            "logBox"
        ).innerHTML =
            data.logs.map(
                function(log) {

                    let color =
                        "#cbd5e1";

                    if (
                        log.includes("[ALERT]")
                    ) {
                        color = "#f87171";
                    }

                    if (
                        log.includes("[KILL]")
                    ) {
                        color = "#4ade80";
                    }

                    if (
                        log.includes("[SYSTEM]")
                    ) {
                        color = "#38bdf8";
                    }

                    return `
                        <div
                            class="log-line"
                            style="color:${color}"
                        >
                            ${log}
                        </div>
                    `;

                }
            ).join("");

    } catch (error) {
        console.error(error);
        const banner = document.getElementById("statusBanner");
        const text = document.getElementById("statusText");
        banner.className = "status-box status-danger";
        text.innerText = "Dashboard API unavailable. Check server health.";
    }

}


async function triggerAttack() {
    const button = document.querySelector(".btn-attack");
    button.disabled = true;
    button.textContent = "Starting...";

    try {
        const response = await fetch("/api/attack", { method: "POST" });
        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.error || data.message || "Attack request failed.");
        }

        button.textContent = "Simulation Started";
    } catch (error) {
        console.error(error);
        button.textContent = "Request Failed";
    } finally {
        setTimeout(updateUI, 300);
        setTimeout(function() {
            button.disabled = false;
            button.textContent = "Simulate Attack";
        }, 1500);
    }
}


async function resetSystem() {
    const button = document.querySelector(".btn-reset");
    button.disabled = true;
    button.textContent = "Resetting...";

    try {
        const response = await fetch("/api/reset", { method: "POST" });
        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.error || data.message || "Reset request failed.");
        }

        button.textContent = "Reset Complete";
    } catch (error) {
        console.error(error);
        button.textContent = "Reset Failed";
    } finally {
        setTimeout(updateUI, 300);
        setTimeout(function() {
            button.disabled = false;
            button.textContent = "Reset";
        }, 1500);
    }
}


let analyticsRequestInProgress = false;

setInterval(
    updateUI,
    1000
);

updateUI();
loadSecurityAnalytics();
setInterval(loadSecurityAnalytics, 30000);


async function loadSecurityAnalytics() {
    if (analyticsRequestInProgress) {
        return;
    }

    analyticsRequestInProgress = true;
    const errorBox = document.getElementById("analytics-error");

    document.getElementById("analytics-loading").hidden = false;
    errorBox.textContent = "";

    try {
        
        const query = new URLSearchParams();
        const startDate = document.getElementById("analytics-start-date").value;
        const endDate = document.getElementById("analytics-end-date").value;

        if (startDate) query.set("start_date", startDate);
        if (endDate) query.set("end_date", endDate);

        const response = await fetch(
            "/api/events/summary" + (query.toString() ? "?" + query.toString() : "")
        );
        if (!response.ok) {
            throw new Error("Analytics request failed.");
        }

        const data = await response.json();

        document.getElementById("analytics-total").textContent =
            Number(data.total_events || 0).toLocaleString();

        const latest = data.latest_event;
        document.getElementById("analytics-latest").textContent =
            latest ? String(latest.event_type || "Event") : "None";

        function renderBreakdown(elementId, values) {
            const list = document.getElementById(elementId);
            list.replaceChildren();

            for (const [name, count] of Object.entries(values || {})) {
                const item = document.createElement("li");
                const label = document.createElement("span");
                const value = document.createElement("strong");

                label.textContent = name;
                value.textContent = String(count);
                item.append(label, value);
                list.appendChild(item);
            }
        }

        renderBreakdown("analytics-severity", data.severity_breakdown);
        renderBreakdown("analytics-types", data.event_type_breakdown);

        const daily = document.getElementById("analytics-daily");
        daily.replaceChildren();

        for (const entry of data.daily_activity || []) {
            const item = document.createElement("li");
            const label = document.createElement("span");
            const value = document.createElement("strong");

            label.textContent = entry.date;
            value.textContent = String(entry.count);
            item.append(label, value);
            daily.appendChild(item);
        }

        errorBox.textContent = "";
        document.getElementById("analytics-updated").textContent =
            "Updated: " + new Date().toLocaleTimeString();
    } catch (error) {
        console.error("Analytics loading failed:", error);
        errorBox.textContent = "Analytics temporarily unavailable. Please retry.";
    } finally {
        document.getElementById("analytics-loading").hidden = true;
        analyticsRequestInProgress = false;
    }
}



document.getElementById("analytics-apply-filter").addEventListener("click", function () {
    const start = document.getElementById("analytics-start-date").value;
    const end = document.getElementById("analytics-end-date").value;

    if (start && end && start > end) {
        document.getElementById("analytics-error").textContent =
            "Start date cannot be after end date.";
        return;
    }

    loadSecurityAnalytics();
});

document.getElementById("analytics-clear-filter").addEventListener("click", function () {
    document.getElementById("analytics-start-date").value = "";
    document.getElementById("analytics-end-date").value = "";
    loadSecurityAnalytics();
});

document.getElementById("analytics-refresh").addEventListener("click", async function () {
    this.disabled = true;
    this.textContent = "Refreshing...";
    try {
        await loadSecurityAnalytics();
    } finally {
        this.disabled = false;
        this.textContent = "Refresh";
    }
});

</script>

</body>

</html>
"""



@app.route("/api/events/export")
def export_events():
    events = get_recent_events(500)
    severity = request.args.get("severity", "").strip().lower()
    filename = request.args.get("filename", "").strip()

    allowed = {"low", "info", "medium", "high", "critical"}
    if severity and severity not in allowed:
        return jsonify({"error": "Invalid severity"}), 400

    if severity:
        events = [
            event for event in events
            if str(event.get("severity", "")).lower() == severity
        ]

    if filename:
        events = [
            event for event in events
            if filename.casefold() in str(event.get("filename") or "").casefold()
        ]
    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "ID", "Created At", "Event Type",
        "Severity", "File Path", "Filename", "Details"
    ])

    def safe_csv_value(value):
        if value is None:
            return ""
        value = str(value)
        first = value.lstrip(" \\t\\r\\n")[:1]
        if first in ("=", "+", "-", "@") or value.startswith(("\\t", "\\r")):
            return "'" + value
        return value

    for event in events:
        writer.writerow([
            safe_csv_value(event.get("id")),
            safe_csv_value(event.get("created_at")),
            safe_csv_value(event.get("event_type")),
            safe_csv_value(event.get("severity")),
            safe_csv_value(event.get("file_path")),
            safe_csv_value(event.get("filename")),
            safe_csv_value(event.get("details"))
        ])

    from flask import Response
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition": "attachment; filename=security_events.csv",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff"
        }
    )


@app.route("/")
def home():
    return render_template_string(HTML)


@app.errorhandler(404)
def not_found(error):
    return jsonify({
        "success": False,
        "error": "Endpoint not found."
    }), 404


@app.errorhandler(500)
def internal_error(error):
    log_event("ERROR", "An internal server error occurred.")
    return jsonify({
        "success": False,
        "error": "An internal server error occurred."
    }), 500


def initialize_application():
    init_files()
    init_database()
    refresh_integrity_baselines()

    try:
        start_monitor()
    except Exception as error:
        log_event(
            "ERROR",
            f"Watchdog monitor could not start: {error}"
        )


initialize_application()


if __name__ == "__main__":

    port = int(
        os.environ.get(
            "PORT",
            5000
        )
    )

    print(
        "-----------------------------------------------------"
    )

    print(
        f" RansomTrap Running on port: {port}"
    )

    print(
        "-----------------------------------------------------"
    )

    app.run(
        host="0.0.0.0",
        port=port,
        debug=False
    )