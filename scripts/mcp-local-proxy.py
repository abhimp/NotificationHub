#!/usr/bin/env python3
"""Local, unauthenticated MCP endpoint that forwards to Notify Hub's /mcp.

Clients connect to http://127.0.0.1:8765/mcp and send no key. The proxy
holds the sender key and adds "Authorization: Bearer <key>" to every request
it forwards to the real server.

Set UPSTREAM and BEARER_KEY below (or the environment variables NOTIFY_MCP
and NOTIFY_MCP_KEY, which take precedence), then:

    python3 mcp-local-proxy.py [--listen 127.0.0.1:8765]

    claude mcp add --transport http notifyhub http://127.0.0.1:8765/mcp

Anyone who can reach the listen address can send notifications as this
sender, so keep it on localhost. Requests whose Host or Origin isn't local
are refused, so web pages in a browser can't use the proxy.
Standard library only; Python 3.8+.
"""

import argparse
import http.client
import http.server
import os
import sys
import urllib.parse

# The real MCP server and the sender key the proxy sends to it.
UPSTREAM = "https://notify.example.com/mcp"
BEARER_KEY = ""

# Headers passed through in each direction (others are dropped).
REQUEST_HEADERS = ("content-type", "accept", "mcp-protocol-version", "mcp-session-id", "last-event-id")
RESPONSE_HEADERS = ("content-type", "mcp-session-id", "retry-after", "www-authenticate")
LOCAL_NAMES = {"localhost", "127.0.0.1", "::1"}


def hostname(value):
    """Host part of a Host header or Origin URL, lowercased, without port or brackets."""
    if "://" in value:
        value = urllib.parse.urlsplit(value).netloc
    if value.startswith("["):
        return value[1:value.find("]")].lower()
    return value.rsplit(":", 1)[0].lower() if value.count(":") == 1 else value.lower()


class Proxy(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    upstream = None   # urllib.parse.SplitResult of the real /mcp URL
    key = ""
    local_path = "/mcp"
    check_local = True

    def do_POST(self):
        self.forward()

    def do_GET(self):
        self.forward()

    def do_DELETE(self):
        self.forward()

    def reply(self, status, text):
        body = (text + "\n").encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def forward(self):
        # Read the body first, so a refused request doesn't leave it unread
        # on a kept-alive connection.
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None

        if urllib.parse.urlsplit(self.path).path != self.local_path:
            return self.reply(404, "not found; use " + self.local_path)
        if self.check_local:
            if hostname(self.headers.get("Host", "")) not in LOCAL_NAMES:
                return self.reply(403, "Host must be localhost")
            origin = self.headers.get("Origin")
            if origin and hostname(origin) not in LOCAL_NAMES:
                return self.reply(403, "Origin not allowed")

        up = self.upstream
        headers = {h: self.headers[h] for h in REQUEST_HEADERS if self.headers.get(h)}
        headers["Authorization"] = "Bearer " + self.key
        target = up.path or "/"
        if up.query:
            target += "?" + up.query
        conn_cls = http.client.HTTPSConnection if up.scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(up.netloc, timeout=120)
        try:
            conn.request(self.command, target, body=body, headers=headers)
            resp = conn.getresponse()
        except OSError as e:
            conn.close()
            return self.reply(502, "upstream error: %s" % e)

        try:
            self.send_response(resp.status)
            for h in RESPONSE_HEADERS:
                v = resp.getheader(h)
                if v:
                    self.send_header(h, v)
            size = resp.getheader("Content-Length")
            if size is not None:
                data = resp.read()
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                # Streamed reply (e.g. text/event-stream): pass chunks on as they
                # arrive, then close the connection to mark the end.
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

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.log_date_time_string(), fmt % args))


def main():
    ap = argparse.ArgumentParser(description="Local unauthenticated MCP proxy for Notify Hub.")
    ap.add_argument("--listen", default="127.0.0.1:8765", help="HOST:PORT to listen on (default 127.0.0.1:8765)")
    ap.add_argument("--upstream", default=os.environ.get("NOTIFY_MCP") or UPSTREAM,
                    help="real MCP URL (default: $NOTIFY_MCP, else UPSTREAM in this file)")
    ap.add_argument("--path", default="/mcp", help="local path (default /mcp)")
    ap.add_argument("--allow-remote", action="store_true",
                    help="skip the Host/Origin localhost check (only if you protect the port yourself)")
    args = ap.parse_args()

    key = os.environ.get("NOTIFY_MCP_KEY") or BEARER_KEY
    if not args.upstream or "example.com" in args.upstream:
        ap.error("set UPSTREAM in this file (or NOTIFY_MCP) to your hub's /mcp URL")
    if not key:
        ap.error("set BEARER_KEY in this file (or NOTIFY_MCP_KEY) to the sender key")
    up = urllib.parse.urlsplit(args.upstream)
    if up.scheme not in ("http", "https") or not up.netloc:
        ap.error("upstream must be an http(s) URL")

    host, _, port = args.listen.rpartition(":")
    host = host.strip("[]")
    if not port.isdigit():
        ap.error("--listen must be HOST:PORT")

    Proxy.upstream, Proxy.key, Proxy.local_path = up, key, args.path
    Proxy.check_local = not args.allow_remote
    server_cls = http.server.ThreadingHTTPServer
    if ":" in host:
        import socket
        server_cls = type("V6Server", (http.server.ThreadingHTTPServer,), {"address_family": socket.AF_INET6})
    server = server_cls((host, int(port)), Proxy)
    if host not in LOCAL_NAMES:
        print("warning: listening on %s; anyone who can reach it can send notifications" % host, file=sys.stderr)
    print("forwarding http://%s%s -> %s" % (args.listen, args.path, args.upstream), file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
