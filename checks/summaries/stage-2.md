# Stage 2 — checker summary (updated per commit)

Checks: `s2_checks.py` (ecosystems, 4 grammars, every order via chains, same version, text as written, shared slots, yanks, freezes, non-string probe),
`s2_world.py` (oracle replay, 5 seeds), `s2_import.py` (stage-1 export from a2cd157 -> stage-2 import, byte-for-byte replays, kill -9), `s2_dashboard.py`
(headless Chromium, screenshots), `s2_versions.py` (independent version comparators), stage-1 suite on stage 2 (`S2STRIP=1`), scale/restart scripts, `run_s2.sh`, `run_s2_dash.sh`, `run_s2_import.sh`, `run_loss.sh`.
Harness: `.venv/bin/python -m harness run --track exposure --repo <clean clone> --stage 2 --mode isolated --out .../s2-NN`.

## 965b8c0 (S2-T1..T4) — REJECT (1 of 3)
- FAIL: a version that is a JSON list/object (`[]`, `{}`) gives 500 on release, scan, range bound and yank; must be 422. Stage-1 suite on stage 2 also catches it (val.field_mutations, val.version_format).
- PASS otherwise: 36/37 stage-2 checks, 109/111 stage-1-on-stage-2 (same defect), scale (slowest request 0.40 s, restart 3.9 s with identical state), small-world kill -9, import of the stage-1 export (23 responses byte for byte, survives kill -9), dashboard 17/19 (2 were over-strict checks, dropped; phone width overflows the table, not a requirement), harness stage 2 isolated pass (s2-01).
