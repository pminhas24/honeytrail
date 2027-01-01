# Investigation: password guessing that led to a miner

> **SYNTHETIC EXAMPLE.** This session was made by `honeytrail/sample.py`. Nobody attacked anything.
> It shows how a write-up looks. The addresses are reserved for documentation.

| | |
|---|---|
| Date of activity (UTC) | 2026-01-03 (synthetic) |
| Analyst | Example |
| Alert that started it | 100120 Login after repeated failures, level 14 |
| Verdict | Malicious, high confidence |

## Summary

One address guessed nine passwords in nine seconds, then logged in as `root`. Two seconds later it
tried to start a cryptominer in the background. On a real server this would be a full compromise, and
the machine should be rebuilt.

## Timeline

Session `2823dd2118e6`, source `192.0.2.x`, SSH.

| Time (UTC) | Event | Source |
|---|---|---|
| 12:37:33 | Connection opened | `cowrie.session.connect` |
| 12:37:35 | Client says it is `OpenSSH_9.6` | `cowrie.client.version` |
| 12:37:35 to 12:37:44 | Nine failed logins as `ubuntu`, `oracle`, `git`, `admin`, `root` and `postgres` | `cowrie.login.failed` |
| 12:37:43 | Eighth failure | Alert 100110, level 10 |
| 12:37:46 | Login as `root` succeeds | Alert 100120, level 14 |
| 12:37:48 | `nohup ./xmrig -o stratum+tcp://pool.example[.]com:3333 -k >/dev/null &` | Alert 100170, level 13 |
| 12:37:50 | Connection closed | `cowrie.session.closed` |

## Analysis

**Seen:** Guesses came about once a second across six common account names. One command was entered,
two seconds after login. It ran a file called `xmrig` from the current folder, sent its output to
`/dev/null`, and used `nohup` so it would survive the logout.

**Inferred:** This is a script. The pace is steady, the names are generic, and nothing was explored
first. The client version is set by the visitor, so it proves little.

**Does not add up:** Nothing in this session put `xmrig` on the server. Either an earlier session did,
or the script assumes an upload that failed. On a real server this is the next thing to check.

## ATT&CK

| Technique | Evidence |
|---|---|
| T1110.001 Password Guessing | Nine failures in nine seconds |
| T1078 Valid Accounts | Login as `root` with a guessed password |
| T1496 Resource Hijacking | `xmrig` with a `stratum+tcp` pool address |

## Indicators

| Type | Value | Note |
|---|---|---|
| Address | `192.0.2.x` | Reserved range, synthetic |
| Mining pool | `pool.example[.]com:3333` | Reserved name, synthetic |
| File name | `xmrig` | Weak: easy to rename |

## If this were a production server

1. **Contain:** Isolate the machine on the network. Save memory and disk before shutting it down.
2. **Remove:** Rebuild from a clean image. Root access means nothing on the old system can be trusted.
3. **Recover:** Replace every credential and key that was on the machine.
4. **Prevent:** Turn off password login and root login over SSH. Alert on sustained high CPU use.

## Detection review

All three expected rules fired. Rule 100110 alerted three seconds before the login, which is too short
for a person to react, so blocking would have to be automatic. No rule looks for `nohup` or
background jobs; that would be noisy alone, and the miner rule already covers this case.

## Open questions

- How did `xmrig` get there? Search earlier sessions for uploads and the same address range.
