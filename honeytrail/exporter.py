"""Turn Cowrie logs and Wazuh alerts into sanitized JSON for the public page.

Attackers control most of the log, so nothing is copied from it. The exporter
counts things and publishes only names from fixed lists defined in this
repository. A username or command that is not on a list is counted as "other".
That rules out leaking passwords, URLs, addresses or payloads, and also stops
visitors from using the honeypot to write graffiti on the page.
check_public() then re-checks the finished document and refuses to publish
anything that looks wrong.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter
from collections.abc import Iterable
from datetime import date, timedelta
from pathlib import Path

from .detections import DETECTIONS, TECHNIQUES
from .geo import UNKNOWN, Lookup
from .logs import text

TOP = 10
MAX_DAYS = 90
OTHER = "other"

# Account names that ship with common software. Safe to show by definition.
USERNAMES = frozenset(
    """root admin administrator user test guest ubuntu debian centos fedora ec2-user
    pi oracle postgres mysql mariadb redis mongodb elasticsearch kafka hadoop spark
    git gitlab jenkins ansible docker deploy deployer developer dev ftp ftpuser
    ftpadmin www www-data apache nginx tomcat web webmaster backup support service
    operator manager supervisor default nobody daemon bin sync mail postfix nagios
    zabbix monitor minecraft steam teamspeak ts3 vagrant sol solana validator node
    ubnt cisco student temp demo info server system sysadmin es wordpress odoo"""
    .split()
)  # fmt: skip

PROGRAMS = frozenset(
    """ls cd pwd cat echo whoami id uname ps top w who last uptime free df mount
    ifconfig ip netstat ss hostname lscpu nproc lspci dmidecode env export set
    wget curl tftp ftpget ftp scp sftp nc ncat ping chmod chown chattr lsattr mkdir
    rm rmdir cp mv ln touch dd find grep egrep awk sed head tail cut sort uniq wc tr
    xargs tee base64 tar gzip gunzip unzip crontab systemctl service history unset
    passwd chpasswd useradd usermod adduser su sudo ssh ssh-keygen kill killall
    pkill nohup screen sh bash ash perl python python3 php ruby gcc make apt apt-get
    yum dnf apk dpkg rpm iptables ufw sleep date which busybox exit logout clear
    enable system shell help free test true false printf read sync reboot shutdown"""
    .split()
)  # fmt: skip

WRAPPERS = frozenset({"sudo", "nohup", "busybox"})
SEPARATORS = re.compile(r"[;|&\n\r(){}`]+")


def programs(command_line: str) -> list[str]:
    """Known program names used in a command line; unknown ones become "other"."""
    found = []
    for part in SEPARATORS.split(command_line[:10_000]):
        words = part.split()
        while len(words) > 1 and words[0].rsplit("/", 1)[-1] in WRAPPERS:
            words.pop(0)
        if words:
            name = words[0].rsplit("/", 1)[-1]
            found.append(name if name in PROGRAMS else OTHER)
    return found


def _day(event: dict) -> date | None:
    try:
        return date.fromisoformat(text(event, "timestamp")[:10])
    except ValueError:
        return None


def _ip(event: dict) -> str | None:
    try:
        return str(ipaddress.ip_address(text(event, "src_ip")))
    except ValueError:
        return None


def _top(counter: Counter[str]) -> dict:
    """The TOP known names, plus one number for everything else."""
    known = Counter({k: v for k, v in counter.items() if k != OTHER})
    top = sorted(known.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP]
    return {
        "top": [{"name": name, "count": count} for name, count in top],
        "other": counter.total() - sum(count for _, count in top),
    }


def _is_synthetic(event: dict) -> bool:
    return event.get("synthetic") in (True, "true")


def _detection_alerts(alerts: Iterable[dict], synthetic: bool) -> Iterable[int]:
    """Rule IDs of our detections, once per log line even if logs were re-read."""
    folder = "/honeytrail/sample/" if synthetic else "/honeytrail/pulled/"
    seen = set()
    for alert in alerts:
        rule, data = alert.get("rule"), alert.get("data")
        if not isinstance(rule, dict) or not isinstance(data, dict):
            continue
        rule_id = text(rule, "id")
        if not rule_id.isdecimal() or int(rule_id) not in DETECTIONS:
            continue
        if not text(alert, "location").startswith(folder) or _is_synthetic(data) != synthetic:
            continue
        key = (rule_id, text(data, "session"), text(data, "timestamp"), text(data, "eventid"))
        if key not in seen:
            seen.add(key)
            yield int(rule_id)


def build(
    events: Iterable[dict], alerts: Iterable[dict], lookup: Lookup, *, synthetic: bool
) -> dict:
    sessions: Counter[date] = Counter()
    usernames: Counter[str] = Counter()
    commands: Counter[str] = Counter()
    sources: set[str] = set()
    failed = succeeded = command_lines = 0

    for event in events:
        # Sample and real data never mix, whichever folder a file ends up in.
        if _is_synthetic(event) != synthetic:
            continue
        kind, day, ip = text(event, "eventid"), _day(event), _ip(event)
        if day is None or ip is None:
            continue
        if kind == "cowrie.session.connect":
            sessions[day] += 1
            sources.add(ip)
        elif kind in ("cowrie.login.failed", "cowrie.login.success"):
            failed += kind.endswith("failed")
            succeeded += kind.endswith("success")
            name = text(event, "username")
            usernames[name if name in USERNAMES else OTHER] += 1
        elif kind == "cowrie.command.input":
            command_lines += 1
            commands.update(programs(text(event, "input")))

    if not sessions:
        raise ValueError("no sessions found in the logs, nothing to export")

    countries = Counter(lookup(ip) for ip in sources)
    fired = Counter(_detection_alerts(alerts, synthetic))
    techniques: Counter[str] = Counter()
    for rule_id, count in fired.items():
        for technique in DETECTIONS[rule_id].techniques:
            techniques[technique] += count

    first, last = min(sessions), max(sessions)
    shown = max(first, last - timedelta(days=MAX_DAYS - 1))
    country_top = _top(Counter({k: v for k, v in countries.items() if k != UNKNOWN}))
    country_top["other"] += countries[UNKNOWN]

    stats = {
        "schema": 1,
        "synthetic": synthetic,
        "period": {"first": first.isoformat(), "last": last.isoformat()},
        "totals": {
            "sessions": sessions.total(),
            "sources": len(sources),
            "failed_logins": failed,
            "successful_logins": succeeded,
            "command_lines": command_lines,
            "detections": fired.total(),
        },
        "daily": [
            {"date": day.isoformat(), "sessions": sessions[day]}
            for day in (shown + timedelta(days=n) for n in range((last - shown).days + 1))
        ],
        "usernames": _top(usernames),
        "commands": _top(commands),
        "countries": country_top,
        "techniques": [
            {
                "id": technique,
                "name": TECHNIQUES[technique].name,
                "tactic": TECHNIQUES[technique].tactic,
                "count": techniques[technique],
            }
            for technique in TECHNIQUES
        ],
        "detections": [
            {"rule": rule_id, "name": d.name, "level": d.level, "count": fired[rule_id]}
            for rule_id, d in DETECTIONS.items()
        ],
    }
    check_public(stats)
    return stats


SAFE_TEXT = re.compile(r"[A-Za-z0-9 ._-]{1,60}")
LOOKS_LIKE_IP = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


def check_public(value: object) -> None:
    """Last gate before publishing: fail closed on any unexpected text."""
    if isinstance(value, dict):
        for key, item in value.items():
            check_public(key)
            check_public(item)
    elif isinstance(value, list):
        for item in value:
            check_public(item)
    elif isinstance(value, str):
        if not SAFE_TEXT.fullmatch(value) or LOOKS_LIKE_IP.search(value):
            raise ValueError(f"refusing to publish unexpected text: {value[:80]!r}")
    elif not isinstance(value, (bool, int)):
        raise ValueError(f"refusing to publish a {type(value).__name__}")


def write(stats: dict, path: Path) -> None:
    check_public(stats)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(stats, indent=1) + "\n", encoding="utf-8", newline="\n")
    temporary.replace(path)
