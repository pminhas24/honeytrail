# Portfolio text

`[X]` needs a number from real data. Do not fill one in from the synthetic sample. Delete a claim you
cannot back up yet.

## Project card

**Honeytrail: SSH honeypot and detection pipeline**

A decoy server that records attackers, and the detection engineering behind it. Eight custom Wazuh
rules mapped to MITRE ATT&CK, each tested in the real rule engine on every change. Attack data is
pulled one way to an isolated analysis machine and published as safe totals only.

*Wazuh, Cowrie, Python, Docker, GitHub Actions, Linux hardening*

Once live: *Recorded [X] sessions from [X] countries in [X] days.*

## Resume bullets

- Built and tested 8 custom Wazuh detections mapped to MITRE ATT&CK, with should-fire and
  should-not-fire cases run through the real rule engine in CI; found and fixed a correlation rule
  that missed compromises until the 16th failed login.
- Deployed a hardened SSH/Telnet honeypot that captured [X] sessions from [X] source addresses over
  [X] days, isolated by one-way log collection, blocked outbound traffic and a non-executable data
  volume.
- Investigated [X] intrusions from alert to written report, and built a Python exporter that publishes
  attack trends without exposing addresses, passwords or payloads.

Use the second and third bullets only after the honeypot has run and you have written the reports.

## Questions to be ready for

- Why does the PC pull logs instead of the server pushing them?
- What happens when the honeypot is compromised?
- Why did the "login after failures" rule look right and still not work?
- What would an attacker do to get past your download rule?
- Why are usernames published from a fixed list and not just escaped?
