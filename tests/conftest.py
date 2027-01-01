import functools
import http.server
import json
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


class _Quiet(http.server.SimpleHTTPRequestHandler):
    stats: bytes | None = None

    def do_GET(self):
        if self.path == "/data/stats.json" and type(self).stats is not None:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(type(self).stats)
        else:
            super().do_GET()

    def log_message(self, *args):
        pass


@pytest.fixture
def site():
    """Serve site/ on a free port. site(stats) replaces stats.json."""
    servers = []

    def serve(stats=None):
        handler = type("Handler", (_Quiet,), {})
        handler.stats = None if stats is None else json.dumps(stats).encode()
        server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), functools.partial(handler, directory=str(ROOT / "site"))
        )
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_port}/"

    yield serve
    for server in servers:
        server.shutdown()
