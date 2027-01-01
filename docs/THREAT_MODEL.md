# Threat model

The honeypot invites attackers in, so the design assumes **the server will be taken over one day**.
The goal is that this costs one disposable server and nothing else.

## What is being protected

1. My PC and home network
2. Other people on the internet, who must not be attacked from my server
3. Visitors to the stats page, and my name on it
4. The honesty of the published numbers

## Who attacks

Mostly bots guessing passwords. Sometimes a person who notices the honeypot and tries to escape it,
fill it up, or use it to attack others.

## Threats and answers

| Threat | Answer | What remains |
|---|---|---|
| Escape from Cowrie to the host | Emulated shell, no real one. Container is read-only, has no capabilities, runs as a normal user, and has memory, CPU and process limits. Images are pinned by digest. | A kernel or Docker bug. Then the next rows apply. |
| Server used to attack others | The container cannot open connections: dropped by the firewall, and no address translation as a second barrier. The host may only reach DNS, NTP, HTTP and HTTPS. | Someone with root on the host can remove the firewall. Add the provider's own firewall too. |
| Server used to reach my PC | The PC always connects, never the server. No credentials are stored there, agent and port forwarding are off, and the PC checks the server's host key. | A bug in the SSH client |
| Compromised server sends hostile logs | The pull client accepts only dates as file names and caps sizes. Wazuh mounts logs read-only. Everything is parsed as data. | A parser bug in Wazuh. Rule patterns have repeat limits, tested with hostile 18 KB lines. |
| Log-pull key stolen from my PC | It runs one program that reads Cowrie logs, and only from my address | The thief can read attack logs |
| Admin locked out, or admin port attacked | Random port, keys only, one source address. The old port closes only from inside a session on the new one. | Home address changes: see the recovery steps in DEPLOY.md |
| Disk filled up | Captures and logs live on a fixed-size volume, cleaned hourly. Docker and system logs are capped. | Logging stops until the next clean-up, at most an hour |
| Captured malware runs | The volume is mounted `noexec`, downloads are blocked, and nothing in this project opens captured files | A person copying a file out by hand. Do not. |
| Malicious text reaches the page (XSS, slurs, leaked passwords) | The exporter copies nothing from logs. It counts, and publishes names from fixed lists. A final check refuses unexpected text. The page uses `textContent` and a strict Content-Security-Policy. | Counts can be inflated by anyone who wants to |
| Synthetic data mistaken for real | Labelled in every event, filtered by the exporter, and the page shows a banner unless the data explicitly says it is real | None known |
| Supply chain | Images and GitHub Actions pinned by hash. Python packages pinned by version. CI has read-only permissions and no secrets. | A bad release of a pinned version |

## Accepted risks

- Attackers' IP addresses are personal data in some places. They stay on the PC and server, are
  deleted from the server after 14 days, and are never published.
- The lab's Wazuh has one admin account and a self-signed certificate. It listens on loopback only.
- `trailadmin` has passwordless `sudo`. The account has no password at all, and its key is the
  real barrier.
