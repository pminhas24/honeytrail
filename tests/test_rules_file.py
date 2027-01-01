"""The rules XML, the Python table and the docs must tell the same story."""

import xml.etree.ElementTree as ET

from conftest import ROOT

from honeytrail.detections import DETECTIONS, TECHNIQUES

RULES = ET.parse(ROOT / "wazuh" / "rules" / "honeytrail_rules.xml").getroot()  # noqa: S314 - own file


def detections():
    for rule in RULES.iter("rule"):
        groups = "".join(g.text for g in rule.findall("group"))
        if "honeytrail_detection" in groups:
            yield rule


def test_xml_matches_python_table():
    from_xml = {
        int(r.get("id")): (int(r.get("level")), tuple(i.text for i in r.findall("mitre/id")))
        for r in detections()
    }
    assert from_xml == {k: (d.level, d.techniques) for k, d in DETECTIONS.items()}


def test_every_technique_is_named_and_used():
    assert {t for d in DETECTIONS.values() for t in d.techniques} == set(TECHNIQUES)


def test_command_rule_levels_are_distinct():
    """Wazuh tries higher levels first; equal levels would make the winner unclear."""
    levels = [DETECTIONS[i].level for i in DETECTIONS if i >= 100130]
    assert len(set(levels)) == len(levels)


def test_rule_ids_are_in_the_custom_range():
    assert all(100000 <= int(r.get("id")) <= 120000 for r in RULES.iter("rule"))


def test_docs_cover_every_detection():
    docs = (ROOT / "docs" / "DETECTIONS.md").read_text("utf-8")
    for rule_id, detection in DETECTIONS.items():
        section = docs.split(f"## {rule_id} ", 1)[1].split("\n## ", 1)[0]
        assert f"Level {detection.level}" in section
        for word in ("Logic", "False positives", "Triage", *detection.techniques):
            assert word in section, (rule_id, word)
