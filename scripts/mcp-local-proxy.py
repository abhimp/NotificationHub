#!/usr/bin/env python3
"""Local proxy to Notify Hub that adds the sender key.

Every request to http://127.0.0.1:8765/<path> is forwarded to UPSTREAM/<path>
with "Authorization: Bearer BEARER_KEY", so local clients need no key, e.g.
  MCP:  http://127.0.0.1:8765/mcp
  REST: curl -X POST http://127.0.0.1:8765/api/notify -d '{"body":"hi"}'

UPSTREAM and BEARER_KEY can also come from the environment variables
NOTIFY_MCP and NOTIFY_MCP_KEY, which take precedence (a trailing /mcp on
NOTIFY_MCP is ignored).

No authentication: it listens on 127.0.0.1 by default.
Usage: python3 mcp-local-proxy.py [--listen 127.0.0.1:8765]
"""

import argparse
import http.client
import http.server
import os
import socket
import urllib.parse

UPSTREAM = "https://notify.example.com"  # your hub, without a path
BEARER_KEY = ""                           # the sender key

if os.environ.get("NOTIFY_MCP"):
    UPSTREAM = os.environ["NOTIFY_MCP"].rstrip("/")
    if UPSTREAM.endswith("/mcp"):
        UPSTREAM = UPSTREAM[: -len("/mcp")]
BEARER_KEY = os.environ.get("NOTIFY_MCP_KEY") or BEARER_KEY

# Not forwarded in either direction (connection-level, or set by the proxy).
SKIP = {"host", "authorization", "connection", "keep-alive", "proxy-connection",
        "transfer-encoding", "te", "trailer", "upgrade", "content-length"}


class Proxy(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def reply(self, status, text):
        msg = (text + "\n").encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(msg)))
        self.end_headers()
        self.wfile.write(msg)

    def forward(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        up = urllib.parse.urlsplit(UPSTREAM)
        headers = {k: v for k, v in self.headers.items() if k.lower() not in SKIP}
        headers["Authorization"] = "Bearer " + BEARER_KEY
        conn_cls = http.client.HTTPSConnection if up.scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(up.netloc, timeout=120)
        try:
            conn.request(self.command, up.path.rstrip("/") + self.path, body=body, headers=headers)
            resp = conn.getresponse()
        except OSError as e:
            conn.close()
            return self.reply(502, "upstream error: %s" % e)
        try:
            self.send_response(resp.status)
            for k, v in resp.getheaders():
                if k.lower() not in SKIP:
                    self.send_header(k, v)
            if resp.getheader("Content-Length") is not None:
                data = resp.read()
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:  # streamed reply (e.g. SSE): pass chunks on, then close
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True
                while True:
                    chunk = resp.read1(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            conn.close()

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = forward


def main():
    ap = argparse.ArgumentParser(description="Local proxy to Notify Hub that adds the sender key.")
    ap.add_argument("--listen", default="127.0.0.1:8765", help="HOST:PORT (default 127.0.0.1:8765)")
    args = ap.parse_args()
    if not BEARER_KEY or "example.com" in UPSTREAM:
        ap.error("set UPSTREAM and BEARER_KEY at the top of this file (or NOTIFY_MCP and NOTIFY_MCP_KEY)")
    host, _, port = args.listen.rpartition(":")
    host = host.strip("[]")
    server_cls = http.server.ThreadingHTTPServer
    if ":" in host:
        server_cls = type("V6", (server_cls,), {"address_family": socket.AF_INET6})
    print("forwarding http://%s/ -> %s/" % (args.listen, UPSTREAM.rstrip("/")), flush=True)
    try:
        server_cls((host, int(port)), Proxy).serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
