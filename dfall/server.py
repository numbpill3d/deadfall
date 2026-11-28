"""Read-only local API and HTML views. Binds to loopback and rejects foreign Host headers."""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import core

WEB = core.ROOT / "web"
CSP = ("default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; "
       "frame-ancestors 'self' http://127.0.0.1:* http://localhost:* file:")


class Handler(BaseHTTPRequestHandler):
    server_version = "deadfall"
    sys_version = ""

    def log_message(self, *_):
        pass

    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        allowed = {f"127.0.0.1:{core.PORT}", f"localhost:{core.PORT}"}
        if self.headers.get("Host") not in allowed:
            return self._send(403, b"forbidden host", "text/plain")
        url = urlsplit(self.path)
        if url.path == "/api/state":
            eng = parse_qs(url.query).get("eng", [None])[0]
            if eng and eng not in core.engagements():
                return self._send(404, b"{}", "application/json")
            return self._send(200, json.dumps(core.state(eng)).encode(), "application/json")
        if url.path == "/healthz":
            return self._send(200, b"ok", "text/plain")
        if url.path in ("/", "/embed"):
            return self._send(200, (WEB / "index.html").read_bytes(), "text/html; charset=utf-8")
        return self._send(404, b"not found", "text/plain")


def serve():
    ThreadingHTTPServer(("127.0.0.1", core.PORT), Handler).serve_forever()
