"""Every detection, run through the real Wazuh 4.14 rule engine in Docker."""

import pytest
import rule_cases as cases

from honeytrail.detections import DETECTIONS

pytestmark = pytest.mark.engine


@pytest.fixture(scope="module")
def results(engine):
    """Run all cases in one call and hand them out by key."""
    flat = {}
    for kind, table in (("fires", cases.FIRES), ("quiet", cases.QUIET)):
        for rule, sequences in table.items():
            for i, sequence in enumerate(sequences):
                flat[kind, rule, i] = sequence
    for i, (_, sequence) in enumerate(cases.PRIORITY):
        flat["priority", 0, i] = sequence
    for i, sequence in enumerate(cases.NOT_COMMANDS):
        flat["other", 0, i] = sequence
    return dict(zip(flat, engine(list(flat.values())), strict=True))


def test_hostile_lines_do_not_stall_the_engine(engine):
    """Timed one by one inside the container, so one slow pattern cannot hide in an average."""
    # The first line opens the session, which takes time of its own. The second is timed.
    timed = engine([cases.run("ls") + cases.run(line) for line in cases.SLOW], seconds=True)
    slowest, line = max((lines[-1], case) for lines, case in zip(timed, cases.SLOW, strict=True))
    assert slowest < 0.5, f"{slowest:.2f}s for {line[:20]!r}..."


def params(table):
    return [
        pytest.param(rule, i, id=f"{DETECTIONS[rule].name}-{i}".replace(" ", "_"))
        for rule, sequences in table.items()
        for i in range(len(sequences))
    ]


def test_every_detection_has_both_kinds_of_case():
    assert set(cases.FIRES) == set(cases.QUIET) == set(DETECTIONS)
    assert all(cases.FIRES.values()) and all(cases.QUIET.values())


@pytest.mark.parametrize(("rule", "i"), params(cases.FIRES))
def test_should_fire(results, rule, i):
    fired = results["fires", rule, i]
    assert fired[-1] == rule, fired


@pytest.mark.parametrize(("rule", "i"), params(cases.QUIET))
def test_should_not_fire(results, rule, i):
    fired = results["quiet", rule, i]
    assert rule not in fired
    assert None not in fired  # the events were recognised, so silence means something


@pytest.mark.parametrize("i", range(len(cases.PRIORITY)))
def test_highest_level_wins(results, i):
    assert results["priority", 0, i][-1] == cases.PRIORITY[i][0]


@pytest.mark.parametrize("i", range(len(cases.NOT_COMMANDS)))
def test_text_outside_commands_is_ignored(results, i):
    assert not set(results["other", 0, i]) & set(DETECTIONS)
