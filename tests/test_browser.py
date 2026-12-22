import threading

import pytest
from werkzeug.serving import make_server

import RansomTrap.app as ransomtrap


@pytest.fixture
def browser_page(tmp_path, monkeypatch):
    playwright_api = pytest.importorskip("playwright.sync_api")

    traps_dir = tmp_path / "decoy_traps"
    protected_dir = tmp_path / "real_user_files"
    traps_dir.mkdir()
    protected_dir.mkdir()

    monkeypatch.setattr(ransomtrap, "TRAPS_DIR", str(traps_dir))
    monkeypatch.setattr(ransomtrap, "PROTECTED_DIR", str(protected_dir))
    monkeypatch.setattr(
        ransomtrap, "DB_PATH", str(tmp_path / "browser-test.db")
    )

    for filename, baseline in ransomtrap.DECOY_BASELINES.items():
        (traps_dir / filename).write_text(baseline, encoding="utf-8")

    for filename in ransomtrap.USER_FILES:
        (protected_dir / filename).write_text(
            "TEST PROTECTED FILE", encoding="utf-8"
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

    server = make_server("127.0.0.1", 0, ransomtrap.app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with playwright_api.sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            page = browser.new_page()
            yield page, f"http://127.0.0.1:{server.server_port}"
            browser.close()
    finally:
        server.shutdown()
        thread.join(timeout=5)


def test_browser_dashboard_loads(browser_page):
    page, base_url = browser_page
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))

    response = page.goto(base_url)
    assert response.status == 200
    assert "RansomTrap" in page.locator("body").inner_text()
    assert page.locator("#analytics-total").count() == 1
    assert page.locator("#analytics-refresh").count() == 1
    assert errors == []


def test_browser_analytics_api_returns_valid_data(browser_page):
    page, base_url = browser_page
    response = page.request.get(
        f"{base_url}/api/events/summary"
    )

    assert response.status == 200
    data = response.json()
    assert data["success"] is True
    assert "total_events" in data
    assert "severity_breakdown" in data
    assert "event_type_breakdown" in data
    assert "daily_activity" in data


def test_browser_date_filter_controls_are_available(browser_page):
    page, base_url = browser_page
    page.goto(base_url)

    assert page.locator("#analytics-start-date").count() == 1
    assert page.locator("#analytics-end-date").count() == 1
    assert page.locator("#analytics-apply-filter").count() == 1
    assert page.locator("#analytics-clear-filter").count() == 1

def test_browser_date_filter_sends_selected_dates(browser_page):
    page, base_url = browser_page
    page.goto(base_url)

    with page.expect_request(
        lambda request: (
            "/api/events/summary" in request.url
            and "start_date=2026-12-01" in request.url
            and "end_date=2026-12-22" in request.url
        )
    ):
        page.locator("#analytics-start-date").fill("2026-12-01")
        page.locator("#analytics-end-date").fill("2026-12-22")
        page.locator("#analytics-apply-filter").click()


def test_browser_clear_filter_resets_dates(browser_page):
    page, base_url = browser_page
    page.goto(base_url)

    page.locator("#analytics-start-date").fill("2026-12-01")
    page.locator("#analytics-end-date").fill("2026-12-22")

    with page.expect_request(
        lambda request: (
            "/api/events/summary" in request.url
            and "start_date=" not in request.url
            and "end_date=" not in request.url
        )
    ):
        page.locator("#analytics-clear-filter").click()

    assert page.locator("#analytics-start-date").input_value() == ""
    assert page.locator("#analytics-end-date").input_value() == ""


def test_browser_refresh_triggers_analytics_request(browser_page):
    page, base_url = browser_page
    page.goto(base_url)

    with page.expect_request(
        lambda request: "/api/events/summary" in request.url
    ):
        page.locator("#analytics-refresh").click()

def test_browser_severity_breakdown(browser_page):
    page, base_url = browser_page
    response = page.request.get(f"{base_url}/api/events/summary")
    assert response.status == 200
    breakdown = response.json()["severity_breakdown"]
    assert set(breakdown) == {"low", "info", "medium", "high", "critical"}

def test_browser_invalid_analytics_date(browser_page):
    page, base_url = browser_page
    response = page.request.get(
        f"{base_url}/api/events/summary?start_date=invalid-date"
    )
    assert response.status == 400

def test_browser_reversed_analytics_date_range(browser_page):
    page, base_url = browser_page
    response = page.request.get(
        f"{base_url}/api/events/summary"
        "?start_date=2026-12-22&end_date=2026-12-01"
    )
    assert response.status == 400

def test_browser_analytics_start_date_only(browser_page):
    page, base_url = browser_page
    response = page.request.get(
        f"{base_url}/api/events/summary?start_date=2026-12-01"
    )
    assert response.status == 200
    assert response.json()["success"] is True

def test_browser_analytics_end_date_only(browser_page):
    page, base_url = browser_page
    response = page.request.get(
        f"{base_url}/api/events/summary?end_date=2026-12-22"
    )
    assert response.status == 200
    assert response.json()["success"] is True

def test_browser_analytics_loading_indicator_finishes(browser_page):
    page, base_url = browser_page
    page.goto(base_url)
    loading = page.locator("#analytics-loading")
    assert loading.count() == 1
    page.wait_for_function(
        "() => document.querySelector('#analytics-loading').hidden === true"
    )

def test_browser_analytics_last_updated_timestamp(browser_page):
    page, base_url = browser_page
    page.goto(base_url)
    page.wait_for_function(
        "() => document.querySelector('#analytics-updated').textContent.startsWith('Updated:')"
    )
    assert page.locator("#analytics-updated").inner_text().startswith("Updated:")

def test_browser_dashboard_rejects_reversed_dates(browser_page):
    page, base_url = browser_page
    page.goto(base_url)
    page.locator("#analytics-start-date").fill("2026-12-22")
    page.locator("#analytics-end-date").fill("2026-12-01")
    page.locator("#analytics-apply-filter").click()
    assert page.locator("#analytics-error").inner_text() == (
        "Start date cannot be after end date."
    )

def test_browser_refresh_button_restores_state(browser_page):
    page, base_url = browser_page
    page.goto(base_url)
    page.wait_for_function(
        "() => document.querySelector('#analytics-loading').hidden === true"
    )
    with page.expect_response(
        lambda response: "/api/events/summary" in response.url
    ):
        page.locator("#analytics-refresh").click()
    button = page.locator("#analytics-refresh")
    assert button.is_enabled()
    assert button.inner_text() == "Refresh"

def test_browser_analytics_api_failure_message(browser_page):
    page, base_url = browser_page
    page.route(
        "**/api/events/summary**",
        lambda route: route.abort()
    )
    page.goto(base_url)
    page.wait_for_function(
        "() => document.querySelector('#analytics-error').textContent.includes('Analytics temporarily unavailable')"
    )
    assert "Analytics temporarily unavailable" in (
        page.locator("#analytics-error").inner_text()
    )


def test_browser_summary_has_all_severity_levels(browser_page):
    page, base_url = browser_page
    response = page.request.get(f"{base_url}/api/events/summary")
    assert response.status == 200
    data = response.json()
    assert set(data["severity_breakdown"]) == {
        "low", "info", "medium", "high", "critical"
    }


def test_browser_invalid_date_returns_bad_request(browser_page):
    page, base_url = browser_page
    response = page.request.get(
        f"{base_url}/api/events/summary?start_date=not-a-date"
    )
    assert response.status == 400
    assert response.json()["success"] is False


def test_browser_reversed_date_range_returns_bad_request(browser_page):
    page, base_url = browser_page
    response = page.request.get(
        f"{base_url}/api/events/summary"
        "?start_date=2026-12-22&end_date=2026-12-01"
    )
    assert response.status == 400
    assert response.json()["success"] is False


def test_browser_start_date_only_filter(browser_page):
    page, base_url = browser_page
    response = page.request.get(
        f"{base_url}/api/events/summary?start_date=2026-12-01"
    )
    assert response.status == 200
    assert response.json()["success"] is True


def test_browser_end_date_only_filter(browser_page):
    page, base_url = browser_page
    response = page.request.get(
        f"{base_url}/api/events/summary?end_date=2026-12-22"
    )
    assert response.status == 200
    assert response.json()["success"] is True


def test_browser_loading_indicator_hides_after_load(browser_page):
    page, base_url = browser_page
    page.goto(base_url)
    page.locator("#analytics-loading").wait_for(
        state="hidden", timeout=10000
    )


def test_browser_updated_timestamp_appears(browser_page):
    page, base_url = browser_page
    page.goto(base_url)
    page.wait_for_function(
        """() => document.querySelector('#analytics-updated')
        ?.textContent.trim().startsWith('Updated:')""",
        timeout=10000
    )


def test_browser_invalid_date_range_shows_ui_error(browser_page):
    page, base_url = browser_page
    requests = []
    page.on(
        "request",
        lambda request: requests.append(request.url)
        if "/api/events/summary" in request.url else None
    )
    page.goto(base_url)
    page.locator("#analytics-loading").wait_for(
        state="hidden", timeout=10000
    )
    requests.clear()
    page.locator("#analytics-start-date").fill("2026-12-22")
    page.locator("#analytics-end-date").fill("2026-12-01")
    page.locator("#analytics-apply-filter").click()
    page.wait_for_function(
        """() => document.querySelector('#analytics-error')
        ?.textContent.includes('Start date cannot be after end date.')""",
        timeout=5000
    )
    assert not requests


def test_browser_refresh_button_returns_to_idle_state(browser_page):
    page, base_url = browser_page
    page.goto(base_url)
    page.locator("#analytics-loading").wait_for(
        state="hidden", timeout=10000
    )
    page.locator("#analytics-refresh").click()
    page.wait_for_function(
        """() => {
            const button = document.querySelector('#analytics-refresh');
            return button && !button.disabled;
        }""",
        timeout=10000
    )


def test_browser_analytics_api_failure_shows_error(browser_page):
    page, base_url = browser_page
    page.route(
        "**/api/events/summary**",
        lambda route: route.fulfill(
            status=500,
            content_type="application/json",
            body='{"success":false,"error":"Test failure"}'
        )
    )
    page.goto(base_url)
    page.wait_for_function(
        """() => {
            const error = document.querySelector('#analytics-error');
            return error && error.textContent.trim().length > 0
                && getComputedStyle(error).display !== 'none';
        }""",
        timeout=10000
    )


def test_summary_response_is_json(browser_page):
    page, base_url = browser_page
    response = page.request.get(f"{base_url}/api/events/summary")
    assert response.status == 200
    assert "application/json" in response.headers["content-type"]


def test_summary_total_events_is_nonnegative_integer(browser_page):
    page, base_url = browser_page
    response = page.request.get(f"{base_url}/api/events/summary")
    data = response.json()
    assert isinstance(data["total_events"], int)
    assert data["total_events"] >= 0


def test_summary_severity_counts_are_nonnegative(browser_page):
    page, base_url = browser_page
    response = page.request.get(f"{base_url}/api/events/summary")
    breakdown = response.json()["severity_breakdown"]
    assert all(isinstance(value, int) and value >= 0
               for value in breakdown.values())


def test_summary_event_type_breakdown_is_object(browser_page):
    page, base_url = browser_page
    response = page.request.get(f"{base_url}/api/events/summary")
    assert isinstance(response.json()["event_type_breakdown"], dict)


def test_summary_daily_activity_is_list(browser_page):
    page, base_url = browser_page
    response = page.request.get(f"{base_url}/api/events/summary")
    assert isinstance(response.json()["daily_activity"], list)


def test_summary_latest_event_has_valid_type(browser_page):
    page, base_url = browser_page
    response = page.request.get(f"{base_url}/api/events/summary")
    latest = response.json()["latest_event"]
    assert latest is None or isinstance(latest, dict)


def test_events_endpoint_returns_success(browser_page):
    page, base_url = browser_page
    response = page.request.get(f"{base_url}/api/events")
    assert response.status == 200


def test_events_endpoint_returns_json(browser_page):
    page, base_url = browser_page
    response = page.request.get(f"{base_url}/api/events")
    assert "application/json" in response.headers["content-type"]


def test_data_endpoint_returns_success(browser_page):
    page, base_url = browser_page
    response = page.request.get(f"{base_url}/api/data")
    assert response.status == 200


def test_health_endpoint_returns_success(browser_page):
    page, base_url = browser_page
    response = page.request.get(f"{base_url}/health")
    assert response.status == 200
