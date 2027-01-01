"""The stats page in a real browser."""

import json
import os

import pytest
from conftest import ROOT

pytestmark = pytest.mark.browser

XSS = "<img src=x onerror=\"document.title='pwned'\"><script>document.title='pwned'</script>"


@pytest.fixture(scope="module")
def browser():
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        # BROWSER_CHANNEL=chrome uses an installed Chrome instead of a download.
        browser = p.chromium.launch(channel=os.environ.get("BROWSER_CHANNEL"))
        yield browser
        browser.close()


@pytest.fixture
def stats():
    return json.loads((ROOT / "site" / "data" / "stats.json").read_text("utf-8"))


def open_page(browser, url, width=1280, height=900):
    page = browser.new_page(viewport={"width": width, "height": height})
    page.problems = []
    page.on("console", lambda m: m.type == "error" and page.problems.append(m.text))
    page.on("pageerror", lambda e: page.problems.append(str(e)))
    page.goto(url)
    page.wait_for_selector("#profile svg")
    return page


@pytest.mark.parametrize("width", [320, 390, 768, 1280])
def test_page_fits_and_has_no_errors(browser, site, width):
    page = open_page(browser, site(), width)
    assert page.problems == []
    assert page.evaluate("document.documentElement.scrollWidth") <= width
    assert page.locator(".sign").count() == 3
    assert page.locator("#route > li").count() == 6


def test_committed_stats_are_labelled_as_sample_data(browser, site, stats):
    assert stats["synthetic"] is True
    assert open_page(browser, site()).locator("#sample-banner").is_visible()


@pytest.mark.parametrize("flag", [True, None, "false", 0])
def test_banner_stays_unless_data_is_explicitly_real(browser, site, stats, flag):
    stats["synthetic"] = flag
    assert open_page(browser, site(stats)).locator("#sample-banner").is_visible()


def test_banner_goes_away_for_real_data(browser, site, stats):
    stats["synthetic"] = False
    assert not open_page(browser, site(stats)).locator("#sample-banner").is_visible()


def test_banner_stays_when_stats_fail_to_load(browser, site):
    page = browser.new_page()
    page.goto(site({"schema": 99}))
    page.wait_for_function("document.querySelector('#status').textContent.includes('did not load')")
    assert page.locator("#sample-banner").is_visible()


def test_hostile_stats_file_cannot_inject_markup(browser, site, stats):
    """Second line of defence: the exporter should never let this through."""
    for name in ("usernames", "commands", "countries"):
        stats[name]["top"] = [{"name": XSS, "count": 1}]
    for technique in stats["techniques"]:
        technique["name"] = XSS
        technique["count"] = XSS
    stats["totals"]["sessions"] = XSS
    page = open_page(browser, site(stats))
    page.wait_for_timeout(300)
    assert "pwned" not in page.title()
    assert page.locator("main img, main script").count() == 0
    assert XSS in page.locator(".sign").first.inner_text()


def test_chart_can_be_read_with_the_keyboard(browser, site, stats):
    page = open_page(browser, site())
    page.locator("#profile svg").focus()
    page.keyboard.press("Home")
    readout = page.locator(".readout").inner_text()
    assert str(stats["daily"][0]["sessions"]) in readout
    assert page.locator("#daily tbody tr").count() == len(stats["daily"])
