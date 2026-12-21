# Dark Factory: Larkwright

Entry for the Starfield Labs Dark Factory Hackathon, track **exposure**. Team: Larkwright (solo).

Three BAND Desktop seats built the Exposure service from the published specs, with no human input after the
first dispatch. The human did two things: wrote the mandates before the run, and posted one dispatch message.

## How to read this repository
- `FACTORY.md`: the seats, how work moves between them, what it cost and what went wrong.
- `mandates/`: one file per seat (lead, builder, checker). Each starts with its harness, model and effort.
- `room.json`: the full BAND session export of the submitted run, unedited.
- `usage.json`: tokens per model, from `python -m harness usage`.
- `stage-N/`: one complete service per finished stage, each with its own `Dockerfile`, `RUN.md` and source.
  Only stages the factory finished and the checker accepted are included.

## Run a stage
See `stage-N/RUN.md`. In short, from `stage-N/`: `docker build -t exposure .` then `docker run --rm -e PORT=8080 -p 8080:8080 exposure`.
