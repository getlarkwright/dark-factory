# Exposure service — stage 2

Pure Python 3.12 standard library; no third-party packages, no network at run time.

Build and start (from this folder):

    docker build -t exposure-stage2 .
    docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage2

`GET /health` answers 200 once the service is ready (well under a second).

State is journalled to `/data/journal.jsonl` inside the container (fsync'd before any response is
sent) and replayed on start, so it survives `docker restart` / a kill with no shutdown.
Set `DATA_DIR` to move it; mount a volume there to keep it across container removal.

The operations dashboard is served at `GET /dashboard` (no token; the page asks for the ops token).
