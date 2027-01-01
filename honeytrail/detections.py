"""The eight detections and the ATT&CK names the public page may show.

Technique IDs, names and tactics were checked against the official MITRE STIX
bundle, Enterprise ATT&CK v20.2. Wazuh 4.14 ships an older copy of ATT&CK, so
names come from here and not from the alert. tests/test_rules_file.py fails if
this table and the rules XML ever disagree.
"""

from __future__ import annotations

from typing import NamedTuple


class Detection(NamedTuple):
    name: str
    level: int
    techniques: tuple[str, ...]


class Technique(NamedTuple):
    name: str
    tactic: str


DETECTIONS: dict[int, Detection] = {
    100110: Detection("SSH brute force", 10, ("T1110.001",)),
    100120: Detection("Login after repeated failures", 14, ("T1110.001", "T1078")),
    100130: Detection("System discovery", 6, ("T1082",)),
    100140: Detection("File download", 10, ("T1105",)),
    100150: Detection("SSH key persistence", 12, ("T1098.004",)),
    100160: Detection("Cron persistence", 11, ("T1053.003",)),
    100170: Detection("Cryptominer", 13, ("T1496",)),
    100180: Detection("Log or history clearing", 9, ("T1070.003", "T1685.006")),
}

TECHNIQUES: dict[str, Technique] = {
    "T1110.001": Technique("Password Guessing", "Credential Access"),
    "T1078": Technique("Valid Accounts", "Initial Access"),
    "T1082": Technique("System Information Discovery", "Discovery"),
    "T1105": Technique("Ingress Tool Transfer", "Command and Control"),
    "T1098.004": Technique("SSH Authorized Keys", "Persistence"),
    "T1053.003": Technique("Cron", "Persistence"),
    "T1496": Technique("Resource Hijacking", "Impact"),
    "T1070.003": Technique("Clear Command History", "Stealth"),
    "T1685.006": Technique("Clear Linux or Mac System Logs", "Defense Impairment"),
}
