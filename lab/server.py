#!/usr/bin/env python3
"""Loopback-only fixture for proving the pipeline and its scope gate."""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1])
LOG = sys.argv[2]
HOME = (f'<html><head><title>Deadfall Lab</title><script src="/app.js"></script></head><body>'
        f'<a href="/admin">admin</a> <a href="http://localhost:{PORT}/OUT-OF-SCOPE-CANARY">off host</a> '
        f'<a href="http://127.0.0.1:{PORT - 1}/OTHER-PORT-CANARY">other port</a></body></html>')
JS = 'fetch("/api/v1/users");const k="AKIA' + 'ABCDEFGHIJKLMNOP";fetch("/internal/debug");'
GIT = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n\turl = https://example.invalid/lab.git\n"


class Lab(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def _refuse(self):
        with open(LOG, "a") as fh:
            fh.write(f"NON-GET {self.command} {self.path}\n")
        self.send_error(405)

    do_POST = do_PUT = do_PATCH = do_DELETE = _refuse

    def do_GET(self):
        with open(LOG, "a") as fh:
            fh.write(f"{self.headers.get('Host')} {self.path}\n")
        path = self.path.split("?")[0]
        body, code, ctype = {"/": (HOME, 200, "text/html"), "/app.js": (JS, 200, "application/javascript"),
                             "/.git/config": (GIT, 200, "text/plain"), "/admin": ("login", 401, "text/plain")
                             }.get(path, ("nope", 404, "text/plain"))
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


ThreadingHTTPServer(("127.0.0.1", PORT), Lab).serve_forever()
