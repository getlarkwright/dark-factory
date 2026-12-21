"""HTTP front end: threads, global lock, write-ahead journal (persist before responding)."""
from __future__ import annotations

import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

import core
from journal import Journal, read_lines

DATA_DIR = os.environ.get("DATA_DIR", "/data")
HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "dashboard.html"), "rb") as _f:
    DASHBOARD = _f.read()
STATUS_TEXT = {200: "OK", 201: "Created", 204: "No Content", 401: "Unauthorized",
               403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 409: "Conflict",
               422: "Unprocessable Entity", 500: "Internal Server Error"}


class App:
    def __init__(self):
        os.makedirs(DATA_DIR, exist_ok=True)
        self.lock = threading.Lock()
        self.path = os.path.join(DATA_DIR, "journal.jsonl")
        self.svc = core.Service()
        lines = read_lines(self.path)
        if lines:
            self.svc = self._restore(lines)
        self.journal = Journal(self.path)
        if not lines:
            self.journal.rewrite([self._reset_line()])

    def _reset_line(self) -> bytes:
        return core.dumps({"reset": self.svc.reset_body, "min_asof": self.svc.min_asof})

    def _restore(self, lines):
        first = json.loads(lines[0])
        svc = core.Service(core.parse_reset(first["reset"]))
        svc.min_asof = first.get("min_asof", 0)
        for line in lines[1:]:
            e = json.loads(line)
            svc.forced = e.get("u")
            svc.handle("POST", e["p"], [], "Bearer " + e["t"], e["k"],
                       json.dumps(e["b"]).encode("utf-8"),
                       e["r"].encode("utf-8") if "r" in e else None)
            svc.forced = None
        return svc

    # ---- request entry point -------------------------------------------------------------------

    def dispatch(self, method, path, query, authz, key, raw):
        """Returns (status, body bytes)."""
        try:
            if path.startswith("/_test/") or path in ("/health", "/dashboard"):
                return self._public(method, path, raw)
            with self.lock:
                try:
                    status, body, entry = self.svc.handle(method, path, query, authz, key, raw)
                except core.Refusal as r:
                    status, body, entry = r.status, core.dumps(
                        {"error": {"code": r.code, "message": r.message}}), None
                if entry is not None:
                    seq = self.journal.append(core.dumps(entry))
                else:
                    seq = self.journal.mark()
            self.journal.wait(seq)
            return status, body
        except Exception as exc:  # pylint: disable=broad-except
            print("internal error:", repr(exc), file=sys.stderr, flush=True)
            return 500, core.dumps({"error": {"code": "internal_error", "message": "internal"}})

    def _public(self, method, path, raw):
        if path == "/health" and method == "GET":
            return 200, b'{"status":"ok"}'
        if path == "/dashboard" and method == "GET":
            return 200, DASHBOARD
        if path == "/_test/reset" and method == "POST":
            try:
                doc = json.loads(raw.decode("utf-8"), parse_constant=core._no_constant)
                reset = core.parse_reset(doc)
            except (core.Refusal, ValueError, UnicodeDecodeError, RecursionError):
                return 422, self._err("validation_failed", "invalid reset body")
            with self.lock:
                self.svc = core.Service(reset)
                self.journal.rewrite([self._reset_line()])
            return 204, b""
        if path == "/_test/export" and method == "GET":
            with self.lock:
                seq = self.journal.mark()
                body = core.dumps(self.svc.export())
            self.journal.wait(seq)
            return 200, body
        if path == "/_test/import" and method == "POST":
            try:
                doc = json.loads(raw.decode("utf-8"), parse_constant=core._no_constant)
                svc = core.rebuild(doc)
            except Exception:  # pylint: disable=broad-except
                return 422, self._err("validation_failed", "not an export of this service")
            with self.lock:
                self.svc = svc
                self.journal.rewrite([self._reset_line()] + [core.dumps(e) for e in svc.log])
            return 204, b""
        return 404, self._err("not_found", "no such path")

    @staticmethod
    def _err(code, message):
        return core.dumps({"error": {"code": code, "message": message}})


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    app: App

    def log_message(self, *args):  # silence
        pass

    def serve(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        raw = self.rfile.read(n) if n > 0 else b""
        parts = urlsplit(self.path)
        query = parse_qsl(parts.query, keep_blank_values=True)
        status, body = self.app.dispatch(
            self.command, parts.path, query, self.headers.get("Authorization"),
            self.headers.get("Idempotency-Key"), raw)
        ctype = "text/html; charset=utf-8" if parts.path == "/dashboard" and status == 200 \
            else "application/json"
        head = (f"HTTP/1.1 {status} {STATUS_TEXT.get(status, 'OK')}\r\n"
                f"Content-Type: {ctype}\r\nContent-Length: {len(body)}\r\n\r\n")
        self.wfile.write(head.encode("latin-1") + body)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = serve


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 512
    allow_reuse_address = True


def main():
    port = int(os.environ.get("PORT", "8080"))
    Handler.app = App()
    srv = Server(("0.0.0.0", port), Handler)
    print(f"listening on {port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
