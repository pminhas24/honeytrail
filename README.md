# honeytrail

An SSH and Telnet honeypot with a detection pipeline that is tested like software.

A decoy server records what attackers do. Eight custom Wazuh rules, each mapped to MITRE ATT&CK,
turn those logs into alerts. An exporter publishes only safe totals to a small static page.

> **Status: not deployed.** Every number and screenshot here comes from **synthetic sample data**
> or from scripted tests on my own machine. None of it describes a real attack.

![The stats page on a desktop, showing synthetic sample data](docs/img/page-desktop.png)

<details>
<summary>More screenshots: phone layout and alerts in Wazuh (synthetic data)</summary>

<img src="docs/img/page-phone.png" alt="The top of the stats page on a phone, with the sample data banner" width="300">

![191 synthetic alerts in the Wazuh dashboard, listed by rule](docs/img/wazuh-alerts.png)

</details>

## How it fits together

```mermaid
flowchart LR
  A([Internet]) -- "ports 22, 23" --> C
  subgraph server["Cloud server (treated as disposable)"]
    C["Cowrie in Docker<br/>no way out"] --> L[("JSON logs")]
  end
  subgraph pc["My PC (127.0.0.1 only)"]
    P["honeytrail pull"] --> W["Wazuh 4.14<br/>8 custom rules"]
    P --> E["Exporter<br/>fixed lists, counts only"]
    W -- alerts --> E
  end
  P -- "PC connects out over SSH<br/>read-only key" --> L
  E -- "stats.json" --> S["Static page"]
```

The PC pulls; the server never pushes. The server holds no credentials and has no route to the PC,
so taking it over gains an attacker nothing but the server. See the
[threat model](docs/THREAT_MODEL.md).

## Quick start

You need [Docker Desktop](https://docs.docker.com/desktop/) (or Docker Engine with Compose) with
at least 6 GB of memory for containers, Python 3.12 or newer, and about 10 GB of disk. Everything
listens on `127.0.0.1` only.

**Windows (PowerShell)**

```powershell
git clone https://github.com/pminhas24/honeytrail.git
cd honeytrail
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

If PowerShell refuses to run the activate script, run
`Set-ExecutionPolicy -Scope Process RemoteSigned` and try again.

**macOS or Linux**

```bash
git clone https://github.com/pminhas24/honeytrail.git
cd honeytrail
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

On Linux, the Wazuh indexer also needs `sudo sysctl -w vm.max_map_count=262144`.

**Then, on any system**

```
python -m honeytrail start                    # secrets, certificates, Cowrie, Wazuh
python -m honeytrail sample                   # load SYNTHETIC logs, wait for all 8 alerts
python -m honeytrail export --source sample   # alerts and logs -> site/data/stats.json
python -m honeytrail serve                    # http://127.0.0.1:8900
```

The first `start` downloads about 3 GB. The Wazuh dashboard is at <https://127.0.0.1:9443>; the
user is `admin` and the password is `INDEXER_PASSWORD` in the `.env` file that `start` created.
Your browser warns about the certificate because the lab signed its own. To see the alerts, open
**Threat Hunting > Events** and filter on `rule.groups: honeytrail_detection`.

| Command | What it does |
|---|---|
| `python -m honeytrail stop` | Stop the lab and keep its data |
| `python -m honeytrail reset` | Delete lab containers, data, certificates and secrets |
| `python -m honeytrail status` | Show containers |
| `python -m honeytrail sessions` | Run scripted logins against your own Cowrie container |
| `python -m honeytrail pull` | Copy new logs from a deployed honeypot |

If a port is "not available" on Windows, Hyper-V has reserved it. Change `DASHBOARD_PORT` in `.env`,
or use `serve --port`.

## Detections

| Rule | Detects | ATT&CK | Level |
|---|---|---|---|
| 100110 | 8 failed logins in 2 minutes from one address | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | 10 |
| 100120 | Successful login after 3 or more failures | [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [T1078](https://attack.mitre.org/techniques/T1078/) | 14 |
| 100130 | System discovery commands | [T1082](https://attack.mitre.org/techniques/T1082/) | 6 |
| 100140 | Downloads with wget, curl or tftp | [T1105](https://attack.mitre.org/techniques/T1105/) | 10 |
| 100150 | SSH `authorized_keys` changes | [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | 12 |
| 100160 | Cron persistence | [T1053.003](https://attack.mitre.org/techniques/T1053/003/) | 11 |
| 100170 | Cryptominer indicators | [T1496](https://attack.mitre.org/techniques/T1496/) | 13 |
| 100180 | Clearing logs or shell history | [T1070.003](https://attack.mitre.org/techniques/T1070/003/), [T1685.006](https://attack.mitre.org/techniques/T1685/006/) | 9 |

[docs/DETECTIONS.md](docs/DETECTIONS.md) covers each rule's logic, false positives, triage steps and
known gaps.

## Tests

```
pip install -r requirements-dev.txt
pytest -m "not engine and not browser and not slow"   # unit tests, seconds
pytest -m engine       # rules in the real Wazuh engine, needs Docker
pytest -m slow         # rule time windows in real time, needs Docker, over 10 minutes
playwright install chromium
pytest -m browser      # the page in a real browser
```

- **Rules** run through `wazuh-analysisd` from the same pinned image the lab uses. Every rule has
  cases that must fire and look-alikes that must not.
- **Sample data** is checked field by field against a schema captured from real Cowrie output.
- **Hostile input**: scripts, URLs, addresses and passwords are fed to the exporter, and none may
  come out. The page gets the same treatment in a browser.
- **Server setup** has a full rehearsal, `bash tests/server/rehearse.sh`. It builds a throwaway
  Ubuntu server in Docker, moves SSH, locks the firewall, attacks it from a second container, and
  reboots it. It needs a privileged container, so it is run by hand and not in CI.

CI runs linting, unit, rule and page tests, and a secret scan of the whole git history. The slow
window tests run only when you start the CI workflow by hand.

## Limitations

- Cowrie is an emulator. Skilled attackers recognise it, so the data leans towards bots.
- The honeypot blocks all outbound traffic, so payloads are not collected. Only the attempt is.
- Wazuh raises one alert per log line and measures time windows by arrival. Both effects are
  explained in [docs/DETECTIONS.md](docs/DETECTIONS.md).
- Rules match text. Encoded or obfuscated commands can get past them.
- Country means where an address is registered, not who is behind it.
- Wazuh is pinned to 4.14 because 5.0 replaced the rule format. Moving means rewriting the rules.

## More

[Deploy it](docs/DEPLOY.md) ·
[Threat model](docs/THREAT_MODEL.md) ·
[Decisions](docs/DECISIONS.md) ·
[Investigation template](docs/investigations/TEMPLATE.md) and
[synthetic example](docs/investigations/EXAMPLE-synthetic-miner.md)

Country data: [IP Geolocation by DB-IP](https://db-ip.com), CC BY 4.0. Typeface: National Park, SIL
Open Font License. ATT&CK is a registered trademark of The MITRE Corporation.
