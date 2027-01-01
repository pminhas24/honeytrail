import ipaddress
import json
from collections import defaultdict

from conftest import ROOT

from honeytrail import sample
from honeytrail.logs import read_events, schema

EVENTS = sample.generate()
RESERVED = [
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15")
]


def test_same_output_every_time(tmp_path):
    assert sample.write(tmp_path / "a") == sample.write(tmp_path / "b")


def test_every_event_is_labelled_synthetic():
    assert all(e["synthetic"] is True and e["sensor"] == "SYNTHETIC-sample" for e in EVENTS)


def test_only_reserved_addresses_are_used():
    for event in EVENTS:
        for key in ("src_ip", "dst_ip"):
            address = ipaddress.ip_address(event[key])
            assert any(address in net for net in RESERVED)


def test_format_matches_real_cowrie_output():
    """tests/fixtures/cowrie_schema.json was captured from Cowrie 3.1.14."""
    real = json.loads((ROOT / "tests" / "fixtures" / "cowrie_schema.json").read_text("utf-8"))
    for eventid, fields in schema(EVENTS).items():
        assert fields.pop("synthetic") == "bool"
        assert fields == real[eventid], eventid


def test_every_attack_is_present():
    used = {e["input"] for e in EVENTS if e["eventid"] == "cowrie.command.input"}
    for name, scripts in sample.ATTACKS.items():
        assert any(set(script) <= used for script in scripts), name


def test_noise_stays_below_the_thresholds():
    """Wazuh reads the sample in seconds, so totals per address must be unambiguous."""
    failures, intruders = defaultdict(int), set()
    for event in EVENTS:
        failures[event["src_ip"]] += event["eventid"] == "cowrie.login.failed"
        if event["eventid"] == "cowrie.login.success":
            intruders.add(event["src_ip"])
    noise = [n for ip, n in failures.items() if ip not in intruders]
    assert sum(n <= 2 for n in noise) > 100
    assert all(n <= 2 or n >= 9 for n in noise)
    assert all(failures[ip] == 0 or failures[ip] >= 3 for ip in intruders)


def test_reader_survives_broken_lines(tmp_path):
    path = tmp_path / "log"
    path.write_bytes(
        b'{"a":1}\n\xff\xfe\n{broken\n[1]\n"x"\n' + b"x" * 2_500_000 + b'\n{"b":2}\n' + b'{"half'
    )
    assert list(read_events([path])) == [{"a": 1}, {"b": 2}]
