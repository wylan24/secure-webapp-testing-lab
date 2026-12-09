"""Fake internal service used to show the impact of SSRF.

It is reachable only inside the Docker network (no published port). It imitates a
cloud metadata / internal admin endpoint. The token is fake.
"""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps(
            {
                "service": "internal-admin",
                "note": "Only reachable from inside the network.",
                "token": "FAKE-DEMO-INTERNAL-TOKEN-not-a-real-credential",
            },
            indent=2,  # multi-line, like real metadata endpoints
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
