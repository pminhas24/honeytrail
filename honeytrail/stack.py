"""Set up and control the local Docker lab."""

from __future__ import annotations

import secrets
import string
import subprocess
import time
from pathlib import Path

from . import sample

ROOT = Path(__file__).resolve().parent.parent
STACK = ROOT / "stack"
GENERATED = STACK / "generated"
ENV = ROOT / ".env"
LOGS = ROOT / "data" / "logs"
SAMPLE_LOG = LOGS / "sample" / "cowrie.json"
PULLED = LOGS / "pulled"
FEED = PULLED / "feed.json"
GEOIP = ROOT / "geoip"

COWRIE_LOG = "/cowrie/cowrie-git/var/log/cowrie/cowrie.json"
INDEXER_IMAGE = "wazuh/wazuh-indexer:4.14.12"


def run(*command: str, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(command, check=True, **kwargs)  # noqa: S603


def compose(*args: str, **kwargs) -> subprocess.CompletedProcess:
    file = str(STACK / "docker-compose.yml")
    return run("docker", "compose", "--env-file", str(ENV), "-f", file, *args, **kwargs)


def read_env() -> dict[str, str]:
    if not ENV.exists():
        return {}
    pairs = (line.split("=", 1) for line in ENV.read_text("utf-8").splitlines() if "=" in line)
    return {k.strip(): v.strip() for k, v in pairs if not k.lstrip().startswith("#")}


def make_password() -> str:
    """Random, and with every character class the Wazuh API insists on."""
    letters = string.ascii_letters + string.digits
    return "".join(secrets.choice(letters) for _ in range(28)) + "aA1." + secrets.choice(letters)


def _password_hash(password: str) -> str:
    """bcrypt hash made by the indexer's own tool, with the password kept off argv."""
    tool = "/usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh"
    script = f'export JAVA_HOME=/usr/share/wazuh-indexer/jdk; read -r PW; bash {tool} -p "$PW"'
    result = run(
        "docker", "run", "--rm", "-i", "--network", "none", "--entrypoint", "bash",
        INDEXER_IMAGE, "-c", script,
        # Bytes, not text: on Windows text mode would send CRLF and the hash
        # would cover the carriage return too.
        input=password.encode() + b"\n", capture_output=True,
    )  # fmt: skip
    lines = [x for x in result.stdout.decode().splitlines() if x.startswith("$2")]
    if not lines:
        raise RuntimeError(f"could not hash a password: {result.stderr.decode(errors='replace')}")
    return lines[-1].strip()


def setup() -> None:
    """Create everything that is missing. Safe to run again."""
    for folder in (GENERATED, LOGS / "sample", PULLED):
        folder.mkdir(parents=True, exist_ok=True)
    # Wazuh must see these files before they have content (see ossec.conf).
    for log in (SAMPLE_LOG, FEED):
        log.touch()

    if not ENV.exists():
        text = (ROOT / ".env.example").read_text("utf-8")
        for name in ("INDEXER_PASSWORD", "DASHBOARD_PASSWORD", "API_PASSWORD"):
            text = text.replace(f"{name}=\n", f"{name}={make_password()}\n")
        ENV.write_text(text, encoding="utf-8", newline="\n")
        ENV.chmod(0o600)
        print("Created .env with random passwords.")
    env = read_env()

    if not (GENERATED / "certs" / "root-ca.pem").exists():
        print("Creating TLS certificates...")
        run("docker", "compose", "-f", str(STACK / "generate-certs.yml"), "run", "--rm",
            "generator", stdout=subprocess.DEVNULL)  # fmt: skip

    users = GENERATED / "internal_users.yml"
    if not users.exists():
        print("Hashing passwords...")
        # Only the two accounts this lab uses. The upstream file also ships
        # four demo accounts with publicly known passwords; they are left out.
        users.write_text(
            "_meta:\n  type: internalusers\n  config_version: 2\n"
            f'admin:\n  hash: "{_password_hash(env["INDEXER_PASSWORD"])}"\n'
            "  reserved: true\n  backend_roles: [admin]\n"
            f'kibanaserver:\n  hash: "{_password_hash(env["DASHBOARD_PASSWORD"])}"\n'
            "  reserved: true\n",
            encoding="utf-8",
            newline="\n",
        )

    (GENERATED / "wazuh.yml").write_text(
        "hosts:\n  - honeytrail:\n      url: https://wazuh.manager\n      port: 55000\n"
        f'      username: wazuh-wui\n      password: "{env["API_PASSWORD"]}"\n      run_as: true\n',
        encoding="utf-8",
        newline="\n",
    )


def start() -> None:
    setup()
    compose("up", "-d", "--quiet-pull")
    print("Waiting for Wazuh (first start takes a few minutes)...")
    wait_until(manager_ready, "the Wazuh manager")
    wait_until(dashboard_ready, "the Wazuh dashboard")
    print(f"\nReady. Dashboard: {dashboard_url()}  (user admin, password INDEXER_PASSWORD in .env)")
    print("Your browser warns about the certificate because this lab signed it itself.")


def wait_until(check, what: str, timeout: int = 240) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(3)
    raise RuntimeError(f"{what} did not become ready; see: python -m honeytrail status")


def manager(*command: str) -> bytes | None:
    """Output of a command in the manager container, or None if it failed."""
    try:
        return compose("exec", "-T", "wazuh.manager", *command, capture_output=True).stdout or b""
    except subprocess.CalledProcessError:
        return None


def manager_ready() -> bool:
    # The command exits non-zero while optional daemons are off, so read its text.
    status = manager("sh", "-c", "/var/ossec/bin/wazuh-control status || true") or b""
    return all(
        f"{name} is running".encode() in status
        for name in ("wazuh-analysisd", "wazuh-logcollector", "wazuh-db")
    )


def dashboard_url() -> str:
    return f"https://127.0.0.1:{read_env().get('DASHBOARD_PORT') or '9443'}"


def dashboard_ready() -> bool:
    import ssl
    import urllib.error
    import urllib.request

    # Loopback readiness probe only; no credentials are sent.
    context = ssl._create_unverified_context()  # noqa: S323
    try:
        url = f"{dashboard_url()}/app/login"
        with urllib.request.urlopen(url, timeout=5, context=context) as r:  # noqa: S310
            return r.status == 200
    except (urllib.error.HTTPError, OSError):
        return False


def stop() -> None:
    compose("down")


def reset() -> None:
    """Delete lab containers, volumes, sample log and secrets. Keeps pulled logs."""
    if ENV.exists():
        compose("down", "--volumes", "--remove-orphans")
    SAMPLE_LOG.unlink(missing_ok=True)
    if GENERATED.exists():
        # The certificate files belong to root and are read-only, so a container
        # removes them. The mount limits this to stack/generated.
        run("docker", "run", "--rm", "--network", "none", "--user", "0", "--entrypoint", "sh",
            "-v", f"{GENERATED}:/generated", INDEXER_IMAGE,
            "-c", "rm -rf /generated/*")  # fmt: skip
        GENERATED.rmdir()
    keep = {k: v for k, v in read_env().items() if k.startswith("HONEYPOT_") and v}
    ENV.unlink(missing_ok=True)
    print("Lab reset. Logs pulled from a real honeypot in data/logs/pulled were kept.")
    for name, value in keep.items():
        print(f"Add this line back to .env after the next setup: {name}={value}")


def load_sample() -> None:
    if not SAMPLE_LOG.exists():
        raise RuntimeError("run 'start' first")
    digest = None if SAMPLE_LOG.stat().st_size else sample.write(SAMPLE_LOG)
    print(f"SYNTHETIC sample log {'written, sha256 ' + digest if digest else 'already loaded'}.")


def alert_files() -> bytes:
    """Every alert the manager has kept, including rotated and compressed days."""
    find = "find /var/ossec/logs/alerts -name 'ossec-alerts-*.json*' -exec zcat -f {} +"
    output = manager("sh", "-c", find)
    if output is None:
        raise RuntimeError("could not read alerts; is the lab running?")
    return output


def cowrie_log() -> bytes:
    script = f"import sys; sys.stdout.buffer.write(open('{COWRIE_LOG}','rb').read())"
    return compose("exec", "-T", "cowrie", "python3", "-c", script, capture_output=True).stdout
