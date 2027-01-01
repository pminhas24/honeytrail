"""Command line entry point: python -m honeytrail COMMAND"""

from __future__ import annotations

import argparse
import functools
import http.server
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

from . import exporter, geo, pull, sample, sessions, stack
from .detections import DETECTIONS
from .logs import read_events

SITE = stack.ROOT / "site"
STATS = SITE / "data" / "stats.json"


def _alerts() -> list[dict]:
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder, "alerts.json")
        path.write_bytes(stack.alert_files())
        return list(read_events([path]))


def cmd_sample(_args) -> None:
    stack.load_sample()
    # Every detection is in the sample, so wait for Wazuh to report all eight
    # and for the count to settle.
    previous = -1
    for _ in range(20):
        fired = Counter(exporter._detection_alerts(_alerts(), synthetic=True))
        if len(fired) == len(DETECTIONS) and fired.total() == previous:
            for rule_id, count in sorted(fired.items()):
                print(f"  {rule_id}  {DETECTIONS[rule_id].name:<32}{count:>5} alerts")
            return
        previous = fired.total()
        time.sleep(3)
    missing = sorted(set(DETECTIONS) - set(fired))
    raise RuntimeError(f"Wazuh did not raise every expected alert. Missing: {missing}")


def cmd_sessions(_args) -> None:
    print("Scripted sessions against the local Cowrie container:")
    sessions.run()
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder, "cowrie.json")
        path.write_bytes(stack.cowrie_log())
        missing = sessions.missing(read_events([path]))
    if missing:
        raise RuntimeError(f"Cowrie did not log these commands: {missing}")
    print("Cowrie logged every scripted command.")


def cmd_export(args) -> None:
    synthetic = args.source == "sample"
    if synthetic:
        paths, lookup = [stack.SAMPLE_LOG], geo.synthetic_lookup()
    else:
        paths = sorted(stack.PULLED.glob("cowrie.json.*"))
        lookup = geo.database_lookup(geo.download(stack.GEOIP))
    if not any(p.exists() and p.stat().st_size for p in paths):
        raise RuntimeError(f"no {args.source} logs yet; run 'sample' or 'pull' first")
    stats = exporter.build(read_events(paths), _alerts(), lookup, synthetic=synthetic)
    exporter.write(stats, STATS)
    label = "SYNTHETIC sample" if synthetic else "REAL"
    print(f"Wrote {STATS.relative_to(stack.ROOT)} ({label} data): {stats['totals']}")


def cmd_pull(args) -> None:
    env = stack.read_env()
    names = ("HONEYPOT_HOST", "HONEYPOT_PORT", "HONEYPOT_KEY")
    if not all(env.get(n) for n in names):
        raise RuntimeError(f"set {', '.join(names)} in .env first (docs/DEPLOY.md)")
    remote = pull.ssh_remote(*(env[n] for n in names))
    while True:
        try:
            added = pull.pull(remote, stack.PULLED, stack.FEED)
            print(f"{time.strftime('%H:%M:%S')} pulled {sum(added.values())} new bytes {added}")
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as error:
            if not args.every:
                raise
            print(f"pull failed, will try again: {error}", file=sys.stderr)
        if not args.every:
            return
        time.sleep(args.every)


def cmd_serve(args) -> None:
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(SITE))
    print(f"Stats page: http://127.0.0.1:{args.port}  (Ctrl+C to stop)")
    http.server.ThreadingHTTPServer(("127.0.0.1", args.port), handler).serve_forever()


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m honeytrail")
    commands = parser.add_subparsers(dest="command", required=True)

    def add(name, function, text):
        item = commands.add_parser(name, help=text)
        item.set_defaults(function=function)
        return item

    add("setup", lambda _: stack.setup(), "create secrets and certificates")
    add("start", lambda _: stack.start(), "start Cowrie and Wazuh on 127.0.0.1")
    add("stop", lambda _: stack.stop(), "stop the lab and keep its data")
    add("reset", lambda _: stack.reset(), "delete all lab data and secrets")
    add("status", lambda _: stack.compose("ps"), "show containers")
    add("sample", cmd_sample, "load SYNTHETIC logs into Wazuh and wait for alerts")
    add("sessions", cmd_sessions, "run scripted sessions against local Cowrie")
    add("generate", lambda a: print(sample.write(a.path)), "write the SYNTHETIC log to a file")
    commands.choices["generate"].add_argument("path", type=Path)
    export = add("export", cmd_export, "write sanitized stats for the page")
    export.add_argument("--source", choices=("sample", "real"), required=True)
    puller = add("pull", cmd_pull, "copy new logs from the cloud honeypot")
    puller.add_argument("--every", type=int, metavar="SECONDS", help="repeat forever")
    serve = add("serve", cmd_serve, "preview the stats page on 127.0.0.1")
    serve.add_argument("--port", type=int, default=8900)

    args = parser.parse_args()
    try:
        args.function(args)
    except KeyboardInterrupt:
        return 130
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
