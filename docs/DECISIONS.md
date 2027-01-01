# Decisions

Short records of choices that were not obvious. Newest facts checked December 2026.

1. **Wazuh 4.14.12, not 5.0.0.** 5.0 came out on 15 December 2026 and does not load 4.x rules or
   decoders. 4.14 still gets fixes, and its XML rules and `logtest` engine are well documented.
2. **Cowrie 3.1.14 from the official image**, pinned by digest like every other image.
3. **Attack downloads are blocked, not captured.** Cowrie's `wget` really fetches files. Blocking it
   means no contact with attacker systems and no malware on disk. The cost is that payloads are not
   collected; the URL is still logged.
4. **Names come from fixed lists, not from cleaned-up log text.** Escaping alone would still let
   somebody publish a slur, a real password typed as a username, or a phone number. Unknown names
   are counted as "other".
5. **Commands are published as program names** (`wget`), never as full lines, which carry URLs and
   payloads.
6. **Telnet guesses count in the "SSH brute force" rule.** Same technique, same response.
7. **Rule 100120 matches the failure rule by ID.** With `if_matched_group` it looked right but
   stayed silent until the 16th failure. A sweep from 0 to 25 failures in the real engine showed it.
8. **One analysis thread in Wazuh.** With several, a login can be evaluated before the failures that
   came first. Volume is tiny, so order matters more than speed.
9. **Fixed feed files, no wildcards, in Wazuh.** Wazuh starts at the end of a file it discovers
   later, which silently dropped everything already in it.
10. **T1685.006 instead of T1070.002** for log clearing: MITRE revoked the old ID. **T1496 instead of
    T1496.001** for miners: both are valid, but Wazuh 4.14 cannot name the newer one.
11. **Upstream demo accounts removed.** Wazuh's sample `internal_users.yml` ships four extra accounts
    with publicly known passwords.
12. **DB-IP Lite for countries.** No account, monthly updates, CC BY 4.0. MaxMind needs an account.
13. **Synthetic addresses are reserved ranges with made-up countries**, so sample data never points
    at a real network.
14. **SSH pull through a forced command**, not rsync or SFTP. Windows has no rsync, and one small
    script that reads one folder is easier to audit than a restricted file server.
15. **A loop-mounted volume for captured data.** One step gives both a hard size limit and `noexec`.
16. **iptables directly, not ufw.** Docker's published ports bypass ufw, which makes ufw rules look
    effective when they are not.
17. **Hetzner as the worked example, not DigitalOcean.** DigitalOcean's acceptable use policy requires
    prior written consent for "security or malware research". Hetzner's terms have no such clause.
    DEPLOY.md still says to ask first.
18. **The server rehearsal is not in CI.** It needs a privileged container running systemd.
19. **No frontend framework and no dark mode.** The page is one file each of HTML, CSS and JS, and it
    is drawn as a paper map.
20. **Cloudflare Workers static assets, not Pages.** Cloudflare's docs now recommend it for new
    static sites.
21. **Rule patterns have upper limits on repeats.** Attackers write the text being matched, and an
    unlimited pattern took about two seconds on one crafted line. The price: padding an
    argument with several hundred characters can hide it.
22. **Python 3.12 or newer**, which is what Ubuntu 24.04 ships.
