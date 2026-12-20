"""Independent HTTPS receiver and ConnectRPC client for the production image check."""

import hashlib
import hmac
import http.client
import json
import signal
import ssl
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

CONNECTIONS = Path("/tmp/connections")
POSTS = Path("/tmp/posts")
PROCEDURE = "/suyori.plugin.v1.NotificationsPluginService/"


def check(condition, reason):
    if not condition:
        raise RuntimeError(reason)


class Receiver(HTTPServer):
    def __init__(self):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain("/server.pem", "/server.key")
        self.key = Path("/signing").read_bytes().strip()
        self.first_body = None
        self.accepted = 0
        CONNECTIONS.write_bytes(b"")
        POSTS.write_bytes(b"")
        super().__init__(("0.0.0.0", 8443), Handler)

    def get_request(self):
        conn, peer = super().get_request()
        with CONNECTIONS.open("ab") as out:
            out.write(b".")
        conn.settimeout(5)
        return self.context.wrap_socket(conn, server_side=True), peer


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        with POSTS.open("ab") as out:
            out.write(b".")
        body = self.rfile.read(int(self.headers["Content-Length"]))
        signature = (
            "sha256=" + hmac.new(self.server.key, body, hashlib.sha256).hexdigest()
        )
        if not hmac.compare_digest(
            self.headers.get("X-Suyori-Signature-256", ""), signature
        ):
            self.send_error(401)
            return
        data = json.loads(body)
        before_restart = self.server.accepted < 3
        event_id = "ev-1" if before_restart else "ev-2"
        channel = "default" if before_restart else "alerts"
        path = "/hooks/private" if before_restart else "/hooks/alerts"
        if not (
            self.path == path
            and data["schema_version"] == "suyori.webhook.v1"
            and self.headers["X-Suyori-Event-Id"] == data["event_id"] == event_id
            and self.headers["Idempotency-Key"] == event_id
            and self.headers["X-Suyori-Event-Type"]
            == data["event_type"]
            == "sync.conflict"
            and data["target_channel"] == channel
        ):
            self.send_error(400)
            return
        if before_restart:
            if self.server.first_body is None:
                self.server.first_body = body
            if body != self.server.first_body:
                self.send_error(409)
                return
        self.server.accepted += 1
        status = {1: 429, 2: 503, 3: 202, 4: 200}.get(self.server.accepted, 400)
        self.send_response(status)
        if status == 429:
            self.send_header("Retry-After", "1")
        if status == 202:
            self.send_header("X-Message-Id", "confirmed")
        receipt = b'{"message_id":"restarted"}' if status == 200 else b""
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(receipt)))
        self.end_headers()
        if receipt:
            self.wfile.write(receipt)


def request(path, body=None):
    conn = http.client.HTTPConnection("plugin.test", 8081, timeout=10)
    try:
        if body is None:
            conn.request("GET", path)
        else:
            headers = {
                "Content-Type": "application/json",
                "Connect-Protocol-Version": "1",
            }
            conn.request("POST", path, body=json.dumps(body), headers=headers)
        response = conn.getresponse()
        result = response.read()
        check(b"/hooks/" not in result, "response exposed a configured URL")
        return response.status, json.loads(result)
    finally:
        conn.close()


def wait_ready():
    until = time.monotonic() + 15
    while time.monotonic() < until:
        try:
            status, health = request("/healthz")
            if status == 200 and health["state"] == "healthy" and CONNECTIONS.exists():
                break
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.2)
    else:
        raise RuntimeError("standalone service did not become ready")
    status, body = request(PROCEDURE + "GetNotificationCapabilities", {})
    check(status == 200, "capability RPC failed")
    check(
        "sync.conflict" in body["capabilities"]["supportedEventTypes"], "missing event"
    )


def verify(mode):
    wait_ready()
    event = {
        "eventId": "ev-1",
        "eventType": "sync.conflict",
        "title": "Progress conflict",
        "body": "Choose the progress to keep.",
    }
    if mode == "restart":
        event.update(eventId="ev-2", targetChannel="alerts")
    started = time.monotonic()
    status, result = request(PROCEDURE + "SendNotification", event)
    elapsed = time.monotonic() - started
    posts = POSTS.stat().st_size
    if mode == "blocked":
        check(
            status == 403 and result["code"] == "permission_denied",
            "DNS policy failure",
        )
        check(
            CONNECTIONS.stat().st_size == 0, "denied address received a TCP connection"
        )
        print("Default policy refused RFC 1918 DNS before connecting")
    elif mode == "tls":
        check(
            status == 503 and result["code"] == "unavailable", "unexpected TLS result"
        )
        check(CONNECTIONS.stat().st_size > 0 and posts == 0, "untrusted TLS accepted")
        check(request("/healthz")[1]["state"] == "degraded", "missing degradation")
        print("Untrusted certificate rejected before POST, health degraded")
    elif mode == "signed":
        check(status == 200 and result["delivered"], "signed delivery failed")
        check(result["providerMessageId"] == "confirmed", "missing receipt")
        check(elapsed >= 1.2 and posts == 3, "retry timing or attempt count failed")
        print("Exact signed bytes and event ID verified across 429, 503 and 202")
    elif mode == "restart":
        check(status == 200 and result["delivered"], "delivery failed after restart")
        check(posts == 4, "unexpected POST count after restart")
        check(
            result["providerMessageId"] == "restarted", "missing receipt after restart"
        )
        print("Signed channel delivery verified after container restart")
    else:
        raise RuntimeError("unknown check")


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        with Receiver() as server:
            server.serve_forever()
    else:
        verify(sys.argv[1])
