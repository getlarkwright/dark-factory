"""Append-only journal with group commit.

Every state-changing request is appended (as one JSON line) while the caller holds the service
lock; the response is sent only after `wait(seq)` returns, i.e. after the line is fsynced. Many
threads waiting at once share one fsync.
"""
from __future__ import annotations

import os
import threading


class Journal:
    def __init__(self, path: str):
        self.path = path
        self.cv = threading.Condition()
        self.buf: list[bytes] = []
        self.appended = 0
        self.durable = 0
        self.flushing = False
        self.f = open(path, "ab")

    # -- appending -------------------------------------------------------------------------

    def append(self, line: bytes) -> int:
        """Queue one line (without newline); returns its sequence number."""
        with self.cv:
            self.buf.append(line + b"\n")
            self.appended += 1
            return self.appended

    def mark(self) -> int:
        """The sequence number of everything queued so far."""
        with self.cv:
            return self.appended

    def wait(self, seq: int) -> None:
        """Return once everything up to `seq` is on disk."""
        with self.cv:
            while self.durable < seq:
                if self.flushing:
                    self.cv.wait()
                    continue
                self.flushing = True
                data = b"".join(self.buf)
                self.buf = []
                upto = self.appended
                self.cv.release()
                try:
                    if data:
                        self.f.write(data)
                        self.f.flush()
                        os.fsync(self.f.fileno())
                finally:
                    self.cv.acquire()
                    self.flushing = False
                self.durable = upto
                self.cv.notify_all()

    # -- replacing -------------------------------------------------------------------------

    def rewrite(self, lines: list[bytes]) -> None:
        """Atomically replace the whole journal with `lines` (made durable before returning).
        Anything queued but not yet written belongs to the state being replaced and is dropped."""
        with self.cv:
            while self.flushing:
                self.cv.wait()
            self.buf = []
            tmp = self.path + ".tmp"
            with open(tmp, "wb") as out:
                for line in lines:
                    out.write(line + b"\n")
                out.flush()
                os.fsync(out.fileno())
            self.f.close()
            os.replace(tmp, self.path)
            self._sync_dir()
            self.f = open(self.path, "ab")
            self.durable = self.appended

    def _sync_dir(self) -> None:
        try:
            fd = os.open(os.path.dirname(os.path.abspath(self.path)), os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            pass


def read_lines(path: str) -> list[bytes]:
    """Complete lines of an existing journal; a torn last line (never acknowledged) is dropped."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except FileNotFoundError:
        return []
    lines = data.split(b"\n")
    return [ln for ln in lines[:-1] if ln]
