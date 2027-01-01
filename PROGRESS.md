# Progress

Resume here. Decisions and their reasons are in `docs/DECISIONS.md`.

## Done

- Local lab: Cowrie 3.1.14 and single-node Wazuh 4.14.12, loopback only
- Eight detection rules, tested in the real engine and hardened against hostile input
- The 2 and 10 minute rule windows, tested in real time (`pytest -m slow`, or run the CI workflow
  by hand)
- Synthetic sample, scripted Cowrie sessions, log pull, exporter, GeoIP
- Stats page, tested in a browser at 320 to 1280 px
- Server setup kit, rehearsed end to end in Docker (`tests/server/rehearse.sh`)
- CI, docs, security review of the full diff

## Next (needs the owner)

- Go live by following `docs/DEPLOY.md`
- After real data arrives: publish it, write a real investigation, fill in `[X]` in
  `docs/PORTFOLIO.md`

## Not tested

- A real cloud server and a real Cloudflare deployment
- macOS. Linux is covered by CI for the tests, not for the full lab

## Blocked

- Nothing
