# Detections

Eight rules in [`wazuh/rules/honeytrail_rules.xml`](../wazuh/rules/honeytrail_rules.xml),
tested through the real Wazuh 4.14 engine by
[`tests/test_rules_engine.py`](../tests/test_rules_engine.py). The cases are in
[`tests/rule_cases.py`](../tests/rule_cases.py).

Technique IDs were checked against MITRE's official STIX data, Enterprise ATT&CK v20.2.

## How the rules work together

- **One alert per log line.** Wazuh raises the highest-level rule that matches and stops. A
  one-liner that downloads a file and clears history alerts as the download only. Levels are
  all different, so the winner is predictable. When you triage, read the whole command.
- **Time windows use arrival time.** Wazuh measures "8 failures in 2 minutes" by when it reads
  the lines, not by the timestamp in them. Logs are pulled in batches, so slow guessing that
  lands in one batch can look fast. Pulling every minute keeps the error small.
  [`tests/test_rule_windows.py`](../tests/test_rule_windows.py) checks in real time that both
  windows expire.
- **Command rules read `cowrie.command.input` only.** Text in usernames, passwords or client
  versions cannot trigger them. Files uploaded over SFTP or SCP are not covered.
- **Simple obfuscation gets past them.** `w'g'et`, base64 and variables are not decoded.
- **Padding can get past them too.** Repeats in the patterns have upper limits (300 to 500
  characters), so that a crafted line cannot stall the engine. A very long argument exceeds them.

On a honeypot every login is uninvited, so "false positive" below mostly means "what this would
catch on a normal server". That is the question to ask before reusing a rule elsewhere.

## 100110 SSH brute force

Level 10. ATT&CK [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing.

- **Logic:** 8 or more `cowrie.login.failed` events from one `src_ip` in 120 seconds. Telnet
  guesses count too, because the technique is the same. It fires again every 8 failures.
- **Severity:** Medium. Constant background noise on the internet.
- **False positives:** A script or backup job with an old password. Many users behind one NAT
  address.
- **Triage:**
  1. Did rule 100120 fire for the same address? If so, work on that alert instead.
  2. Check whether the usernames are generic (`root`, `admin`) or specific to you. Specific
     names suggest targeting or a leak.
  3. On a real server: confirm password login is off, then block or rate-limit.
- **Misses:** Guessing spread over many addresses, or slower than 8 in 2 minutes.

## 100120 Login after repeated failures

Level 14. ATT&CK [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing and
[T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts.

- **Logic:** A `cowrie.login.success` with at least 3 failures from the same `src_ip` in the
  previous 600 seconds. Wazuh counts the success itself, so the rule says `frequency="4"`.
- **Severity:** Critical. On a real server this is a probable compromise.
- **False positives:** A person who mistypes a password three times.
- **Triage:**
  1. Treat the account as compromised until shown otherwise.
  2. Pull every event for that `session` and read the commands in order.
  3. On a real server: end the session, rotate the credential, and look for keys and cron jobs
     created after the login time.
- **Misses:** A correct first guess, or guessing from one address and logging in from another.

## 100130 System discovery

Level 6. ATT&CK [T1082](https://attack.mitre.org/techniques/T1082/) System Information Discovery.

- **Logic:** `uname`, `lscpu`, `nproc`, `hostnamectl`, `lsb_release`, `dmidecode`, `free` or
  `uptime` in command position, or reading `/proc/cpuinfo`, `/etc/os-release` and similar files.
- **Severity:** Low alone. It shows somebody, or a bot, is past the login.
- **False positives:** Very common on real servers: admins, monitoring and install scripts.
- **Triage:**
  1. Look at what came next in the session. Discovery followed by a download is a pattern.
  2. CPU checks (`nproc`, `cpuinfo`) often come before a miner.
- **Misses:** `whoami` and `id` on purpose; they belong to a different technique (T1033).

## 100140 File download

Level 10. ATT&CK [T1105](https://attack.mitre.org/techniques/T1105/) Ingress Tool Transfer.

- **Logic:** `wget`, `curl` or `tftp` in command position with a URL, IPv4 address or
  `host/path` argument. `wget --help` stays quiet.
- **Severity:** Medium to high. This is how the payload arrives.
- **False positives:** Package installs, health checks and deploy scripts.
- **Triage:**
  1. Copy the URL as text. Do not open it. Search for it in a threat intelligence service.
  2. Look for `chmod +x` or `sh` after it, which means they tried to run the file.
  3. On a real server: find the file, hash it, and isolate the machine if it ran.
- **Misses:** Files pasted in with `echo` or base64, SFTP uploads, `python -c` and `ftpget`.

## 100150 SSH key persistence

Level 12. ATT&CK [T1098.004](https://attack.mitre.org/techniques/T1098/004/) SSH Authorized Keys.

- **Logic:** A command that writes to `authorized_keys` with a redirect, `tee`, `dd`, `sed -i`,
  or as the target of `cp`, `mv`, `ln` or `install`. Reading the file is quiet.
- **Severity:** High. The attacker keeps access after a password change.
- **False positives:** `ssh-copy-id`, cloud-init and configuration management.
- **Triage:**
  1. Record the key and its comment. The same key across sessions links them to one actor.
  2. On a real server: remove the key, check every user's file, and review logins that used it.
- **Misses:** Keys added with an editor or over SFTP.

## 100160 Cron persistence

Level 11. ATT&CK [T1053.003](https://attack.mitre.org/techniques/T1053/003/) Cron.

- **Logic:** `crontab` loading jobs from a file, standard input or the editor, or a write to
  `/etc/cron*` or `/var/spool/cron`. `crontab -l` and `crontab -r` are quiet.
- **Severity:** High. The job survives a reboot and often downloads the payload again.
- **False positives:** Package installs and admins scheduling jobs.
- **Triage:**
  1. Read the job. Note what it runs, how often, and any URL in it.
  2. On a real server: disable the job before deleting the file it runs, or it may return.
- **Misses:** systemd timers, `at` jobs and `rc.local`.

## 100170 Cryptominer

Level 13. ATT&CK [T1496](https://attack.mitre.org/techniques/T1496/) Resource Hijacking.

- **Logic:** Names of common miners, mining pools and algorithms, `stratum+tcp://` or
  `--donate-level` anywhere in a command.
- **Severity:** High. It states the goal of the intrusion.
- **False positives:** `pkill xmrig`. On a honeypot that is usually a bot removing a rival, so
  it stays in. On a real server it may be your own clean-up.
- **Triage:**
  1. Record the pool address and wallet, which identify the campaign.
  2. On a real server: a miner means code ran. Rebuild the machine instead of cleaning it.
- **Misses:** Renamed binaries whose command line has no known name. ATT&CK has a more exact
  sub-technique, T1496.001, but Wazuh 4.14 does not know it and would show a blank name.

## 100180 Log or history clearing

Level 9. ATT&CK [T1070.003](https://attack.mitre.org/techniques/T1070/003/) Clear Command History and
[T1685.006](https://attack.mitre.org/techniques/T1685/006/) Clear Linux or Mac System Logs.

- **Logic:** `history -c`, deleting or emptying a shell history file, linking it to `/dev/null`,
  deleting or overwriting anything in `/var/log`, or `journalctl --vacuum`. Appending is quiet.
- **Severity:** Medium here, higher on a real server, where it means local logs are unreliable.
- **False positives:** Disk clean-up and log rotation scripts.
- **Triage:**
  1. Work from the copies already sent to Wazuh, not from logs on the machine.
  2. Look at what happened just before. That is what they wanted to hide.
- **Misses:** `unset HISTFILE`, which stops history from being written in the first place. That
  is a different technique (T1690).

`T1685.006` replaced `T1070.002`, which MITRE has revoked. Wazuh 4.14 ships older ATT&CK data, so
its dashboard shows that ID without a name.
