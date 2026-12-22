# RansomTrap-Cybersecurity

RansomTrap is a local Flask dashboard for demonstrating safe canary-file integrity monitoring. It uses Watchdog to detect changes in decoy and protected test files, records security events in SQLite, and exposes a simple dashboard for manually starting a test modification or restoring clean decoys.

> [!IMPORTANT]
> This application is a simulation. It never executes ransomware, never scans for unrelated malware, and never terminates system processes.

## Features

- Responsive server-rendered security dashboard
- SHA-256 integrity baselines for protected test files
- Watchdog monitoring for file modification, creation, deletion, and movement
- SQLite security-event history
- Safe, decoy-only attack simulation
- Complete decoy restoration and application-state reset
- Duplicate file-event suppression
- JSON API error responses
- `/health` endpoint for application and database checks
- In-memory dashboard log with SQLite audit history

## Architecture

```text
Browser
  |
  | HTTP
  v
Flask routes + embedded dashboard
  |
  +-- Watchdog observers
  |     +-- decoy_traps/
  |     `-- real_user_files/
  |
  +-- SHA-256 integrity baselines
  |
  `-- SQLite (ransomtrap.db)
        `-- security_events
```

`RansomTrap/app.py` contains the Flask application and embedded dashboard. The application starts a local Watchdog observer for decoy and protected test directories, maintains in-memory dashboard state, and stores detection history in SQLite.

The protected-file directory is only used for test integrity monitoring. The application hashes files but does not print or transmit their contents.

## Project structure

```text
RansomTrap-Cybersecurity/
|-- README.md
|-- AUDIT_REPORT.md
|-- README.md
|-- tests/
|   `-- test_app.py
`-- RansomTrap/
    |-- app.py
    |-- requirements.txt
    |-- .gitignore
    |-- decoy_traps/
    `-- real_user_files/
```

Runtime SQLite and Python cache files are intentionally excluded from Git.

## Requirements

- Python 3.10 or newer
- Windows, Linux, or macOS
- Python virtual-environment support

## Setup

From the repository root:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r RansomTrap\requirements.txt
```

On Linux or macOS:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r RansomTrap/requirements.txt
```

## Run the application

```powershell
cd RansomTrap
python app.py
```

Open <http://localhost:5000>.

To choose another port:

```powershell
$env:PORT="8080"
python app.py
```

For a production-style local server:

```bash
cd RansomTrap
gunicorn --bind 0.0.0.0:8000 app:app
```

Gunicorn is intended for Unix-like environments.

## API

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/` | Render the dashboard |
| `GET` | `/api/data` | Return status, logs, and file lists |
| `POST` | `/api/attack` | Safely append test data to the first decoy |
| `POST` | `/api/reset` | Restore clean decoys and reset dashboard state |
| `GET` | `/api/events?limit=100` | Return recent SQLite security events |
| `GET` | `/api/events?limit=100&offset=0` | Paginate security events |
| `GET` | `/api/events?severity=high` | Filter events by severity |
| `GET` | `/api/events?filename=report` | Search events by filename |
| `GET` | `/api/events/export` | Download security events as CSV |
| `GET` | `/health` | Check application and SQLite database health |

### Event API parameters

- `limit`: Number of events to return (1?500).
- `offset`: Number of recent events to skip (0?100000).
- `severity`: Optional severity filter.
- `filename`: Optional case-insensitive filename search.
- CSV export supports optional `severity` and `filename` filters.

## Reset behavior

Reset restores every known decoy file to its baseline text and resets:

- System state
- Threat count
- Last process label
- Response/latency label
- In-memory dashboard logs
- Duplicate-event cooldown tracking

Reset does not rewrite existing protected test documents. Their SHA-256 hashes are refreshed as baselines after the reset.

## Testing

Run the test suite from the repository root:

```powershell
python -m pytest -q
```

The tests use temporary directories and SQLite databases. They do not modify the repository's protected or personal file content.

## Screenshots

To capture dashboard screenshots for documentation:

1. Start the application.
2. Open `http://localhost:5000`.
3. Capture the protected dashboard.
4. Use **Simulate Attack** to demonstrate detection.
5. Use **Reset** to restore the decoy and dashboard state.
6. Save approved screenshots in a `docs/screenshots/` directory.

Do not include screenshots containing personal documents or private file contents.


### Security Event Summary

`GET /api/events/summary`

Returns an overview of recorded security events.

Example response:

```json
{
  "success": true,
  "total_events": 12,
  "latest_event": {
    "created_at": "2026-12-22 10:30:00",
    "event_type": "modified",
    "severity": "high",
    "filename": "sample.txt"
  },
  "daily_activity": [
    {"date": "2026-12-22", "count": 12}
  ]
}
The `latest_event` field is `null` when no events exist.
The `daily_activity` field contains daily counts for the recent seven-day window.


### Analytics Response Fields

The `GET /api/events/summary` endpoint provides:

| Field | Description |
|---|---|
| `total_events` | Total recorded security events |
| `severity_breakdown` | Event counts grouped by severity |
| `event_type_breakdown` | Event counts grouped by event type |
| `latest_event` | Most recently recorded security event, or null |
| `daily_activity` | Daily event counts for the recent seven-day window |

The severity breakdown includes `low`, `info`, `medium`,
`high`, and `critical`, including levels with zero events.

The event-type breakdown contains the event types present
in the database.
