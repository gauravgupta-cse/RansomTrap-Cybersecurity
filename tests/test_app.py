import os
import sqlite3
import time
import builtins

import pytest

import RansomTrap.app as ransomtrap


@pytest.fixture
def isolated_app(tmp_path, monkeypatch):
    traps_dir = tmp_path / "decoy_traps"
    protected_dir = tmp_path / "real_user_files"
    traps_dir.mkdir()
    protected_dir.mkdir()

    monkeypatch.setattr(ransomtrap, "TRAPS_DIR", str(traps_dir))
    monkeypatch.setattr(ransomtrap, "PROTECTED_DIR", str(protected_dir))
    monkeypatch.setattr(
        ransomtrap,
        "DB_PATH",
        str(tmp_path / "ransomtrap-test.db")
    )

    for filename, baseline in ransomtrap.DECOY_BASELINES.items():
        (traps_dir / filename).write_text(baseline, encoding="utf-8")

    for filename in ransomtrap.USER_FILES:
        (protected_dir / filename).write_text(
            "TEST PROTECTED FILE",
            encoding="utf-8"
        )

    ransomtrap.LOGS.clear()
    ransomtrap.LAST_EVENT_TIME.clear()
    ransomtrap.RESETTING_PATHS.clear()
    ransomtrap.SYSTEM_STATUS.update({
        "state": "Protected",
        "threats_killed": 0,
        "last_killed_pid": "-",
        "latency": "-"
    })
    ransomtrap.init_database()
    ransomtrap.refresh_integrity_baselines()

    return ransomtrap.app.test_client()


def test_home_and_health_endpoints(isolated_app):
    home_response = isolated_app.get("/")
    assert home_response.status_code == 200
    assert b"RansomTrap" in home_response.data

    health_response = isolated_app.get("/health")
    assert health_response.status_code == 200
    assert health_response.get_json()["database"] == "healthy"


def test_sha256_hash_and_integrity_detection(tmp_path, monkeypatch):
    monitored_file = tmp_path / "protected.txt"
    monitored_file.write_text("baseline", encoding="utf-8")
    baseline = ransomtrap.hash_file(str(monitored_file))

    assert len(baseline) == 64

    monitored_file.write_text("changed", encoding="utf-8")
    assert ransomtrap.hash_file(str(monitored_file)) != baseline


def test_reset_restores_decoys_and_all_dashboard_state(
    isolated_app,
    tmp_path,
    monkeypatch
):
    traps_dir = ransomtrap.TRAPS_DIR
    protected_dir = ransomtrap.PROTECTED_DIR
    decoy_path = os.path.join(traps_dir, ransomtrap.DECOYS[0])

    with open(decoy_path, "a", encoding="utf-8") as fp:
        fp.write("\n[ENCRYPTED_TEST_PAYLOAD]")

    protected_path = os.path.join(
        protected_dir,
        ransomtrap.USER_FILES[0]
    )
    protected_original = open(
        protected_path,
        "r",
        encoding="utf-8"
    ).read()

    ransomtrap.SYSTEM_STATUS.update({
        "state": "Threat Terminated",
        "threats_killed": 9,
        "last_killed_pid": "SIMULATED",
        "latency": "4.2 ms"
    })
    ransomtrap.log_event("ALERT", "Test")

    response = isolated_app.post("/api/reset")
    assert response.status_code == 200
    assert response.get_json()["success"] is True

    with open(decoy_path, "r", encoding="utf-8") as fp:
        restored = fp.read()

    assert restored == ransomtrap.DECOY_BASELINES[ransomtrap.DECOYS[0]]
    assert ransomtrap.SYSTEM_STATUS == {
        "state": "Protected",
        "threats_killed": 0,
        "last_killed_pid": "-",
        "latency": "-"
    }

    with open(protected_path, "r", encoding="utf-8") as fp:
        assert fp.read() == protected_original

    connection = sqlite3.connect(ransomtrap.DB_PATH)
    reset_event = connection.execute(
        """
        SELECT event_type, severity
        FROM security_events
        WHERE event_type = 'reset'
        """
    ).fetchone()
    connection.close()
    assert reset_event == ("reset", "info")


def test_watchdog_duplicate_detection_is_suppressed(isolated_app, tmp_path):
    traps_dir = ransomtrap.TRAPS_DIR
    decoy_path = os.path.join(traps_dir, ransomtrap.DECOYS[0])

    with open(decoy_path, "a", encoding="utf-8") as fp:
        fp.write("\nchange")

    ransomtrap.LAST_EVENT_TIME.clear()
    event = ransomtrap.FileSystemEventHandler()
    watcher = ransomtrap.TrapWatcher()

    class Event:
        is_directory = False
        src_path = decoy_path
        dest_path = None

    watcher.on_modified(Event())
    watcher.on_modified(Event())

    assert ransomtrap.SYSTEM_STATUS["threats_killed"] == 1


def test_protected_file_integrity_change_is_recorded(isolated_app):
    protected_path = os.path.join(
        ransomtrap.PROTECTED_DIR,
        ransomtrap.USER_FILES[0]
    )

    with open(protected_path, "a", encoding="utf-8") as fp:
        fp.write("\nchanged")

    ransomtrap.LAST_EVENT_TIME.clear()
    watcher = ransomtrap.TrapWatcher()

    class Event:
        is_directory = False
        src_path = protected_path
        dest_path = None

    watcher.on_modified(Event())

    assert ransomtrap.SYSTEM_STATUS["state"] == "Threat Terminated"
    assert ransomtrap.SYSTEM_STATUS["threats_killed"] == 1

    connection = sqlite3.connect(ransomtrap.DB_PATH)
    rows = connection.execute(
        "SELECT event_type, severity FROM security_events"
    ).fetchall()
    connection.close()

    assert ("integrity_change", "warning") in rows


def test_safe_attack_only_modifies_decoy(isolated_app):
    protected_before = {
        filename: ransomtrap.hash_file(
            os.path.join(ransomtrap.PROTECTED_DIR, filename)
        )
        for filename in ransomtrap.USER_FILES
    }

    response = isolated_app.post("/api/attack")
    assert response.status_code == 200
    assert response.get_json()["success"] is True

    time.sleep(0.8)

    decoy_path = os.path.join(
        ransomtrap.TRAPS_DIR,
        ransomtrap.DECOYS[0]
    )
    with open(decoy_path, "r", encoding="utf-8") as fp:
        assert "[ENCRYPTED_TEST_PAYLOAD]" in fp.read()

    protected_after = {
        filename: ransomtrap.hash_file(
            os.path.join(ransomtrap.PROTECTED_DIR, filename)
        )
        for filename in ransomtrap.USER_FILES
    }
    assert protected_after == protected_before


def test_events_api_rejects_invalid_limit(isolated_app):
    response = isolated_app.get("/api/events?limit=not-a-number")
    assert response.status_code == 400
    assert response.get_json()["success"] is False


@pytest.mark.parametrize("limit", ["0", "-1", "501"])
def test_events_api_rejects_out_of_range_limit(isolated_app, limit):
    response = isolated_app.get(f"/api/events?limit={limit}")
    assert response.status_code == 400
    assert "between 1 and 500" in response.get_json()["error"]


def test_unknown_endpoint_returns_json(isolated_app):
    response = isolated_app.get("/api/does-not-exist")
    assert response.status_code == 404
    assert response.get_json()["success"] is False


def test_reset_error_does_not_expose_internal_details(
    isolated_app,
    monkeypatch
):
    original_open = builtins.open

    def failing_open(*args, **kwargs):
        if args and str(args[0]).startswith(ransomtrap.TRAPS_DIR):
            raise OSError("private filesystem path")
        return original_open(*args, **kwargs)

    monkeypatch.setattr(builtins, "open", failing_open)

    response = isolated_app.post("/api/reset")

    assert response.status_code == 500
    assert response.get_json() == {
        "success": False,
        "error": "Could not reset test decoys."
    }


def test_cross_origin_headers_are_not_enabled(isolated_app):
    response = isolated_app.get("/api/data")
    assert "Access-Control-Allow-Origin" not in response.headers


def test_health_reports_database_failure(isolated_app, monkeypatch):
    def failing_database_check():
        raise sqlite3.OperationalError("database unavailable")

    monkeypatch.setattr(ransomtrap, "init_database", failing_database_check)

    response = isolated_app.get("/health")

    assert response.status_code == 503
    assert response.get_json()["status"] == "unhealthy"
    assert response.get_json()["database"] == "unhealthy"

def test_security_events_csv_export(isolated_app):
    ransomtrap.record_event(
        "INTEGRITY_CHANGE",
        "HIGH",
        "sample.txt",
        "Test security event"
    )

    response = isolated_app.get("/api/events/export")

    assert response.status_code == 200
    assert response.mimetype == "text/csv"
    assert "attachment" in response.headers["Content-Disposition"]
    assert b"INTEGRITY_CHANGE" in response.data
    assert b"sample.txt" in response.data
    assert b"Test security event" in response.data


def test_csv_export_neutralizes_formula_injection(isolated_app):
    ransomtrap.record_event(
        "security_test",
        "high",
        "sample.txt",
        '=HYPERLINK("https://example.com","click")'
    )

    response = isolated_app.get("/api/events/export")

    assert response.status_code == 200
    assert b"'=HYPERLINK" in response.data


def test_csv_export_has_secure_download_headers(isolated_app):
    response = isolated_app.get("/api/events/export")

    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["X-Content-Type-Options"] == "nosniff"


def test_csv_export_handles_empty_event_database(isolated_app):
    response = isolated_app.get("/api/events/export")

    assert response.status_code == 200
    rows = response.get_data(as_text=True).splitlines()
    assert len(rows) == 1
    assert rows[0].startswith("ID,Created At,Event Type")


def test_events_api_filters_by_severity(isolated_app):
    ransomtrap.record_event("test_high", "high", "alpha.txt", "High event")
    ransomtrap.record_event("test_low", "low", "beta.txt", "Low event")

    response = isolated_app.get("/api/events?severity=high")

    assert response.status_code == 200
    events = response.get_json()["events"]
    assert events
    assert all(event["severity"].lower() == "high" for event in events)

def test_events_api_rejects_invalid_severity(isolated_app):
    response = isolated_app.get("/api/events?severity=unknown")
    assert response.status_code == 400


def test_events_api_searches_by_filename(isolated_app):
    ransomtrap.record_event("file_change", "high", "report_alpha.pdf", "Changed")
    ransomtrap.record_event("file_change", "low", "notes.txt", "Other")

    response = isolated_app.get("/api/events?filename=alpha")

    assert response.status_code == 200
    events = response.get_json()["events"]
    assert any(event["filename"] == "report_alpha.pdf" for event in events)
    assert all("alpha" in event["filename"].lower() for event in events)


def test_events_api_combines_severity_and_filename_filters(isolated_app):
    ransomtrap.record_event("file_change", "high", "report.pdf", "Match")
    ransomtrap.record_event("file_change", "low", "report.txt", "Wrong severity")
    ransomtrap.record_event("file_change", "high", "notes.pdf", "Wrong filename")

    response = isolated_app.get(
        "/api/events?severity=high&filename=report"
    )

    assert response.status_code == 200
    events = response.get_json()["events"]
    assert len(events) == 1
    assert events[0]["filename"] == "report.pdf"



def test_events_api_filename_search_is_case_insensitive(isolated_app):
    ransomtrap.record_event("file_change", "high", "Report.PDF", "Changed")
    response = isolated_app.get("/api/events?filename=report")
    assert response.status_code == 200
    assert any(e["filename"] == "Report.PDF" for e in response.get_json()["events"])




def test_events_api_empty_filename_filter_returns_events(isolated_app):
    ransomtrap.record_event("file_change", "high", "report.pdf", "Changed")
    response = isolated_app.get("/api/events?filename=")
    assert response.status_code == 200
    assert len(response.get_json()["events"]) >= 1




def test_events_api_severity_filter_is_case_insensitive(isolated_app):
    ransomtrap.record_event("file_change", "HIGH", "report.pdf", "Changed")
    response = isolated_app.get("/api/events?severity=high")
    assert response.status_code == 200
    assert all(e["severity"].lower() == "high" for e in response.get_json()["events"])




def test_events_api_rejects_zero_limit(isolated_app):
    response = isolated_app.get("/api/events?limit=0")
    assert response.status_code == 400




def test_events_api_rejects_limit_above_maximum(isolated_app):
    response = isolated_app.get("/api/events?limit=501")
    assert response.status_code == 400




def test_csv_export_has_download_headers(isolated_app):
    response = isolated_app.get("/api/events/export")
    assert response.status_code == 200
    assert "attachment" in response.headers.get("Content-Disposition", "")
    assert response.headers.get("X-Content-Type-Options") == "nosniff"
    assert response.headers.get("Cache-Control") == "no-store"




def test_csv_export_filters_by_severity(isolated_app):
    ransomtrap.record_event("change", "high", "alpha.pdf", "High")
    ransomtrap.record_event("change", "low", "beta.txt", "Low")
    response = isolated_app.get("/api/events/export?severity=high")
    assert response.status_code == 200
    assert "alpha.pdf" in response.get_data(as_text=True)
    assert "beta.txt" not in response.get_data(as_text=True)




def test_csv_export_rejects_invalid_severity(isolated_app):
    response = isolated_app.get("/api/events/export?severity=invalid")
    assert response.status_code == 400




def test_csv_export_filters_filename_case_insensitively(isolated_app):
    ransomtrap.record_event("change", "high", "Report.PDF", "Match")
    ransomtrap.record_event("change", "high", "notes.txt", "Other")
    response = isolated_app.get("/api/events/export?filename=report")
    data = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "Report.PDF" in data
    assert "notes.txt" not in data




def test_events_api_supports_offset(isolated_app):
    ransomtrap.record_event("one", "low", "one.txt", "One")
    ransomtrap.record_event("two", "high", "two.txt", "Two")
    first = isolated_app.get("/api/events?limit=1&offset=0").get_json()["events"]
    second = isolated_app.get("/api/events?limit=1&offset=1").get_json()["events"]
    assert len(first) == 1
    assert len(second) == 1
    assert first[0]["id"] != second[0]["id"]




def test_events_api_rejects_negative_offset(isolated_app):
    response = isolated_app.get("/api/events?offset=-1")
    assert response.status_code == 400




def test_events_api_rejects_non_numeric_offset(isolated_app):
    response = isolated_app.get("/api/events?offset=abc")
    assert response.status_code == 400




def test_events_api_rejects_excessive_offset(isolated_app):
    response = isolated_app.get("/api/events?offset=100001")
    assert response.status_code == 400




def test_events_api_returns_empty_page_beyond_available_events(isolated_app):
    ransomtrap.record_event("change", "high", "sample.txt", "Test")
    response = isolated_app.get("/api/events?limit=10&offset=100")
    assert response.status_code == 200
    assert response.get_json()["events"] == []




def test_event_statistics_returns_total_count(isolated_app):
    ransomtrap.record_event("change", "high", "a.txt", "First")
    ransomtrap.record_event("delete", "low", "b.txt", "Second")
    response = isolated_app.get("/api/events/stats")
    assert response.status_code == 200
    assert response.get_json()["total_events"] == 2




def test_event_statistics_groups_events_by_severity(isolated_app):
    ransomtrap.record_event("change", "high", "a.txt", "First")
    ransomtrap.record_event("delete", "high", "b.txt", "Second")
    ransomtrap.record_event("change", "low", "c.txt", "Third")
    response = isolated_app.get("/api/events/stats")
    data = response.get_json()
    assert data["by_severity"]["high"] == 2
    assert data["by_severity"]["low"] == 1




def test_event_statistics_groups_events_by_type(isolated_app):
    ransomtrap.record_event("change", "high", "a.txt", "First")
    ransomtrap.record_event("change", "low", "b.txt", "Second")
    ransomtrap.record_event("delete", "high", "c.txt", "Third")
    response = isolated_app.get("/api/events/stats")
    data = response.get_json()
    assert data["by_event_type"]["change"] == 2
    assert data["by_event_type"]["delete"] == 1




def test_event_statistics_rejects_invalid_date(isolated_app):
    response = isolated_app.get("/api/events/stats?start_date=invalid")
    assert response.status_code == 400




def test_event_statistics_rejects_reversed_date_range(isolated_app):
    response = isolated_app.get(
        "/api/events/stats?start_date=2026-12-22&end_date=2026-12-01"
    )
    assert response.status_code == 400




def test_event_statistics_accepts_date_range(isolated_app):
    response = isolated_app.get(
        "/api/events/stats?start_date=2020-01-01&end_date=2030-01-01"
    )
    assert response.status_code == 200
    assert response.get_json()["total_events"] == 0




def test_statistics_includes_events_inside_date_range(isolated_app):
    ransomtrap.record_event("change", "high", "inside.txt", "Test")
    response = isolated_app.get(
        "/api/events/stats?start_date=2000-01-01&end_date=2099-12-31"
    )
    assert response.status_code == 200
    assert response.get_json()["total_events"] == 1




def test_statistics_supports_start_date_only(isolated_app):
    ransomtrap.record_event("change", "high", "recent.txt", "Test")
    response = isolated_app.get(
        "/api/events/stats?start_date=2000-01-01"
    )
    assert response.status_code == 200
    assert response.get_json()["total_events"] == 1




def test_statistics_supports_end_date_only(isolated_app):
    ransomtrap.record_event("change", "high", "recent.txt", "Test")
    response = isolated_app.get(
        "/api/events/stats?end_date=2099-12-31"
    )
    assert response.status_code == 200
    assert response.get_json()["total_events"] == 1




def test_statistics_excludes_events_before_date_range(isolated_app):
    ransomtrap.record_event("change", "high", "old.txt", "Test")
    response = isolated_app.get(
        "/api/events/stats?start_date=2099-01-01"
    )
    assert response.status_code == 200
    assert response.get_json()["total_events"] == 0




def test_statistics_excludes_events_after_date_range(isolated_app):
    ransomtrap.record_event("change", "high", "recent.txt", "Test")
    response = isolated_app.get(
        "/api/events/stats?end_date=2000-01-01"
    )
    assert response.status_code == 200
    assert response.get_json()["total_events"] == 0




def test_event_summary_returns_total(isolated_app):
    ransomtrap.record_event("change", "high", "a.txt", "Test")
    response = isolated_app.get("/api/events/summary")
    assert response.status_code == 200
    assert response.get_json()["total_events"] == 1




def test_event_summary_returns_latest_event(isolated_app):
    ransomtrap.record_event("change", "high", "latest.txt", "Test")
    response = isolated_app.get("/api/events/summary")
    latest = response.get_json()["latest_event"]
    assert latest["filename"] == "latest.txt"
    assert latest["severity"] == "high"




def test_event_summary_returns_empty_latest_event(isolated_app):
    response = isolated_app.get("/api/events/summary")
    assert response.status_code == 200
    assert response.get_json()["latest_event"] is None




def test_event_summary_returns_daily_activity_list(isolated_app):
    ransomtrap.record_event("change", "high", "a.txt", "Test")
    response = isolated_app.get("/api/events/summary")
    assert response.status_code == 200
    assert isinstance(response.get_json()["daily_activity"], list)

def test_event_summary_response_schema(isolated_app):
    response = isolated_app.get("/api/events/summary")
    data = response.get_json()

    assert response.status_code == 200
    assert data["success"] is True
    assert isinstance(data["total_events"], int)
    assert "latest_event" in data
    assert isinstance(data["daily_activity"], list)

def test_event_summary_daily_activity_item_schema(isolated_app):
    ransomtrap.record_event("change", "high", "schema.txt", "Test")
    response = isolated_app.get("/api/events/summary")
    data = response.get_json()

    assert response.status_code == 200
    assert len(data["daily_activity"]) >= 1
    item = data["daily_activity"][0]
    assert set(item.keys()) == {"date", "count"}
    assert isinstance(item["date"], str)
    assert isinstance(item["count"], int)

def test_event_summary_empty_daily_activity(isolated_app):
    response = isolated_app.get("/api/events/summary")
    data = response.get_json()

    assert response.status_code == 200
    assert data["daily_activity"] == []

def test_event_summary_handles_database_error(isolated_app, tmp_path, monkeypatch):
    invalid_db = tmp_path / "missing_directory" / "events.db"
    monkeypatch.setattr(ransomtrap, "DB_PATH", str(invalid_db))

    response = isolated_app.get("/api/events/summary")

    assert response.status_code == 500
    assert response.get_json()["success"] is False


def test_event_summary_severity_breakdown(isolated_app):
    ransomtrap.record_event("change", "high", "a.txt", "Test")
    ransomtrap.record_event("change", "low", "b.txt", "Test")
    ransomtrap.record_event("change", "high", "c.txt", "Test")

    response = isolated_app.get("/api/events/summary")
    data = response.get_json()

    assert response.status_code == 200
    assert data["severity_breakdown"]["high"] == 2
    assert data["severity_breakdown"]["low"] == 1


def test_event_summary_event_type_breakdown(isolated_app):
    ransomtrap.record_event("modified", "high", "a.txt", "Test")
    ransomtrap.record_event("deleted", "critical", "b.txt", "Test")
    ransomtrap.record_event("modified", "low", "c.txt", "Test")

    response = isolated_app.get("/api/events/summary")
    data = response.get_json()

    assert response.status_code == 200
    assert data["event_type_breakdown"]["modified"] == 2
    assert data["event_type_breakdown"]["deleted"] == 1


def test_event_summary_includes_zero_count_severities(isolated_app):
    ransomtrap.record_event("modified", "high", "a.txt", "Test")

    response = isolated_app.get("/api/events/summary")
    breakdown = response.get_json()["severity_breakdown"]

    assert breakdown["high"] == 1
    assert breakdown["low"] == 0
    assert breakdown["info"] == 0
    assert breakdown["medium"] == 0
    assert breakdown["critical"] == 0


def test_event_summary_accepts_valid_date_range(isolated_app):
    ransomtrap.record_event("change", "high", "range.txt", "Test")
    response = isolated_app.get(
        "/api/events/summary?start_date=2000-01-01&end_date=2099-12-31"
    )
    assert response.status_code == 200
    assert response.get_json()["total_events"] == 1


def test_event_summary_rejects_invalid_date(isolated_app):
    response = isolated_app.get(
        "/api/events/summary?start_date=invalid"
    )
    assert response.status_code == 400
    assert response.get_json()["success"] is False


def test_event_summary_rejects_reversed_date_range(isolated_app):
    response = isolated_app.get(
        "/api/events/summary?start_date=2026-12-22&end_date=2026-12-01"
    )
    assert response.status_code == 400


def test_event_summary_supports_start_date_only(isolated_app):
    ransomtrap.record_event("change", "high", "start.txt", "Test")
    response = isolated_app.get(
        "/api/events/summary?start_date=2000-01-01"
    )
    assert response.status_code == 200
    assert response.get_json()["total_events"] == 1


def test_event_summary_supports_end_date_only(isolated_app):
    ransomtrap.record_event("change", "high", "end.txt", "Test")
    response = isolated_app.get(
        "/api/events/summary?end_date=2099-12-31"
    )
    assert response.status_code == 200
    assert response.get_json()["total_events"] == 1

