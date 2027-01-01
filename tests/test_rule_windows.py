"""The 2 and 10 minute rule windows, run through the real engine in real time.

Wazuh counts by the clock, so these tests wait. All scenarios run side by side and
take a little over 10 minutes together. Run them with: pytest -m slow
"""

import re

import pytest
import rule_cases as cases
from conftest import ROOT

pytestmark = pytest.mark.slow

FAILED, SUCCESS = 100101, 100102  # what the lines raise when no detection does
WINDOWS = {cases.BRUTE: 120, cases.AFTER: 600}


def at(seconds, lines):
    return [[seconds, line] for line in lines]


def evenly(step):
    """Eight failures, one every `step` seconds."""
    return [pair for n in range(8) for pair in at(n * step, cases.fail())]


# name: (log lines with their send times, index of the line judged, rule it must raise,
#        index of the oldest line the detection needs)
SCENARIOS = {
    # Brute force: 8 failures in 120 seconds.
    "brute inside": (at(0, cases.fail(7)) + at(115, cases.fail()), 7, cases.BRUTE, 0),
    "brute outside": (at(0, cases.fail(7)) + at(125, cases.fail()), 7, FAILED, 0),
    "brute spread inside": (evenly(16), 7, cases.BRUTE, 0),  # 112 seconds
    "brute spread outside": (evenly(18), 7, FAILED, 0),  # 126 seconds
    # After the old failures expire, a new burst must still be caught.
    "brute again": (at(0, cases.fail(7)) + at(125, cases.fail(8)), 14, cases.BRUTE, 7),
    # Login after 3 failures in 600 seconds.
    "login inside": (at(0, cases.fail(3)) + at(590, cases.success()), 3, cases.AFTER, 0),
    "login outside": (at(0, cases.fail(3)) + at(610, cases.success()), 3, SUCCESS, 0),
    # Only the first failure has expired, which leaves two: one too few.
    "login partly inside": (
        at(0, cases.fail()) + at(300, cases.fail(2)) + at(590, cases.success()),
        3, cases.AFTER, 0,
    ),
    "login partly outside": (
        at(0, cases.fail()) + at(300, cases.fail(2)) + at(610, cases.success()),
        3, SUCCESS, 0,
    ),
    "login again": (
        at(0, cases.fail(3)) + at(610, cases.fail(3) + cases.success()), 6, cases.AFTER, 3,
    ),
}  # fmt: skip


@pytest.fixture(scope="module")
def results(engine):
    sequences = [scenario[0] for scenario in SCENARIOS.values()]
    return dict(zip(SCENARIOS, engine(sequences, timed=True), strict=True))


def test_windows_here_match_the_rules():
    rules = (ROOT / "wazuh" / "rules" / "honeytrail_rules.xml").read_text("utf-8")
    found = re.findall(r'<rule id="(\d+)"[^>]* timeframe="(\d+)"', rules)
    assert {int(rule): int(seconds) for rule, seconds in found} == WINDOWS


@pytest.mark.parametrize("name", SCENARIOS)
def test_window(results, name):
    _, judged, expected, oldest = SCENARIOS[name]
    lines = results[name]
    fired = [int(line["rule"]["id"]) for line in lines]
    span = lines[judged]["sent"] - lines[oldest]["sent"]

    # A busy machine could send a line late. Check the timing was what the name says.
    window = WINDOWS[cases.BRUTE if name.startswith("brute") else cases.AFTER]
    assert (span < window) == (expected in WINDOWS), f"sent {span:.1f}s apart, test is invalid"

    assert fired[judged] == expected, f"{span:.1f}s apart: {fired}"
    assert not set(fired[:judged]) & set(WINDOWS), f"fired too early: {fired}"
