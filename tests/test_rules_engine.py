"""Every detection, run through the real Wazuh 4.14 rule engine in Docker."""

import json
import re
import subprocess
import time
import uuid

import pytest
import rule_cases as cases
from conftest import ROOT

from honeytrail.detections import DETECTIONS

pytestmark = pytest.mark.engine

COMPOSE = (ROOT / "stack" / "docker-compose.yml").read_text("utf-8")
IMAGE = re.search(r"image: (wazuh/wazuh-manager:\S+)", COMPOSE).group(1)
PYTHON = "/var/ossec/framework/python/bin/python3"


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], capture_output=True, text=True, **kwargs)


@pytest.fixture(scope="module")
def engine():
    """A function that feeds log sequences to one throwaway rule engine."""
    name = f"honeytrail-rules-{uuid.uuid4().hex[:8]}"
    mounts = {"wazuh/rules": "rules", "stack/config/wazuh": "conf", "tests/engine": "engine"}
    volumes = [
        arg
        for source, target in mounts.items()
        for arg in ("-v", f"{ROOT / source}:/honeytrail/{target}:ro")
    ]
    started = docker(
        "run", "-d", "--name", name, "--network", "none", *volumes,
        "--entrypoint", "bash", IMAGE, "/honeytrail/engine/start-engine.sh",
    )  # fmt: skip
    assert started.returncode == 0, started.stderr
    try:
        for _ in range(120):
            if docker("exec", name, "test", "-S", "/var/ossec/queue/sockets/logtest").returncode:
                time.sleep(0.5)
            else:
                break
        logs = docker("logs", name)
        problems = [x for x in (logs.stdout + logs.stderr).splitlines() if re.search(
            r"(ERROR|CRITICAL|WARNING).*(rule|mitre|honeytrail)", x, re.I)]  # fmt: skip
        assert not problems, problems

        def feed(sequences, seconds=False):
            result = docker(
                "exec", "-i", name, PYTHON, "/honeytrail/engine/logtest_driver.py",
                input=json.dumps(sequences),
            )  # fmt: skip
            assert result.returncode == 0, result.stderr + docker("logs", name).stderr[-2000:]
            if seconds:
                return [[x["seconds"] for x in lines] for lines in json.loads(result.stdout)]
            return [
                [int(line["rule"]["id"]) if line["rule"] else None for line in lines]
                for lines in json.loads(result.stdout)
            ]

        yield feed
    finally:
        docker("rm", "-f", name)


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
