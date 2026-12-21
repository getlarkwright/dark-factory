"""Exposures and the summary (stub for the foundation task)."""
from __future__ import annotations


class ExposureMixin:
    def init_exposures(self):
        pass

    def on_advisory(self, adv, day):
        pass

    def on_scan(self, d, day):
        pass

    def run_get_exposures(self, caller, ctx, data):
        return 200, {"exposures": [], "has_more": False}

    def run_get_summary(self, caller, ctx, data):
        return 200, {"day": self.highest, "open_exposures": 0, "overdue": 0,
                     "exploited_open": 0, "risk": 0}
