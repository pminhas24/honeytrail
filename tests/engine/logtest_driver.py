"""Feed log sequences to wazuh-analysisd over its logtest socket.

Runs INSIDE the Wazuh container with Wazuh's own Python. Reads a JSON list of
cases from stdin (each case is a list of raw log lines) and writes, for each
case, the list of alerts the engine produced. Every case gets a fresh session,
so frequency counters never leak between tests.

A line may also be [SECONDS, line]: it is sent that long after its case began.
With the argument "timed", cases run side by side so their waits overlap.
"""

import json
import socket
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor

SOCKET = "/var/ossec/queue/sockets/logtest"


def call(command, parameters):
    body = json.dumps(
        {
            "version": 1,
            "origin": {"name": "honeytrail", "module": "tests"},
            "command": command,
            "parameters": parameters,
        }
    ).encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(SOCKET)
        s.sendall(struct.pack("<I", len(body)) + body)
        size = struct.unpack("<I", recv_exact(s, 4))[0]
        reply = json.loads(recv_exact(s, size))
    if reply.get("error"):
        raise RuntimeError(f"logtest error: {reply}")
    return reply["data"]


def recv_exact(s, n):
    data = b""
    while len(data) < n:
        chunk = s.recv(n - len(data))
        if not chunk:
            raise RuntimeError("logtest socket closed early")
        data += chunk
    return data


def run_case(lines):
    token, results = None, []
    began = time.monotonic()
    for item in lines:
        due, line = item if isinstance(item, list) else (0, item)
        time.sleep(max(0, began + due - time.monotonic()))
        params = {
            "event": line,
            "log_format": "json",
            "location": "/honeytrail/test/cowrie.json",
        }
        if token:
            params["token"] = token
        start = time.monotonic()
        data = call("log_processing", params)
        seconds = time.monotonic() - start
        if data.get("codemsg", 0) < 0:
            raise RuntimeError(f"logtest rejected event: {data.get('messages')}")
        token = data["token"]
        output = data["output"]
        results.append(
            {
                "rule": output.get("rule"),
                "seconds": seconds,
                "sent": start - began,
                "alert": data.get("alert", False),
                "decoder": output.get("decoder", {}).get("name"),
                "messages": data.get("messages", []),
            }
        )
    call("remove_session", {"token": token})
    return results


cases = json.load(sys.stdin)
workers = len(cases) if sys.argv[1:] == ["timed"] else 1
with ThreadPoolExecutor(workers) as pool:
    json.dump(list(pool.map(run_case, cases)), sys.stdout)
