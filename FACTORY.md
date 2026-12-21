# The factory

## Seats
| Seat | Harness | Model | Owns |
|---|---|---|---|
| lead | Claude Code | claude-opus-5-5 (high) | Splits a stage into numbered tasks, each with a written "done means". Hands each task, with the full stage requirements pasted in, to builder and checker at the same time. Never writes product code. Calls a stage final only on the checker's written ACCEPT. |
| builder | Claude Code | claude-sonnet-5-5 (high) | Writes the code for one task at a time, commits, and posts the full commit id with what it ran. |
| checker | Claude Code | claude-sonnet-5-5 (high) | Writes its own checks from the requirements text before it sees any code, then tests the named commit from a clean clone. Answers ACCEPT or REJECT with the exact failing output. |

## Why this shape
- **The checker never trusts the builder.** It gets each task when the builder does, so its checks come from the
  spec and not from the code. A builder's "it works" never closes a task.
- **Full handoffs.** Every handoff carries the complete task and current-stage requirements, never a pointer to
  an earlier message.
- **Stages arrive in order.** The lead opens a stage's spec only when the stage before it is final, and the builder
  copies the previous folder forward before extending it.
- **Bounded retries.** Three REJECTs on one task stop it; the lead records the blocker and evidence and moves on.
- **Generic mandates.** Nothing in `mandates/` names this track's endpoints, fields or error codes. Point the same
  three seats at another spec and they work the same way.

## The submitted run
Dispatch posted 8:06 AM ET (13:06 UTC). One fresh room, one fresh result repository, no message from the human after the dispatch.

| Stage | Result | Time | Rejections | Planted faults caught | Loss vs starting policy |
|---|---|---|---|---|---|
| 1 | Final, accepted at a2cd157 | 58 min | 1 (requests up to 2.47 s and a 104 s restart at full volume; fixed with journalled plan results and indexed reads: 0.35 s, 2 to 4 s) | 10 of 10 | -53.7% (world_1 seeds 1 to 3, reproduced by the checker) |
| 2 | Final, accepted at f59eddb | 40 min | 1 (a list in a version field gave 500, not 422) | 18 of 18 (3 first slipped past; the checker strengthened its state check) | -58.7% |
| 3 | Final, accepted at 30a3979 | about 70 min | 1 (plans took 1.03 to 1.61 s at full volume; fixed by bounding planner search) | see room | -56.4% (builder's run, seeds 1 to 3) |
| 4 | Not started | | | | |

Stage 4 was not started: the dispatch set a time cutoff and stage 3 was still being checked when it passed.

What the review changed: every stage had one REJECT, each one a real defect (two speed limits, one wrong status code), and each was fixed before the stage was accepted.

Known risk, stated by the lead: the stage-3 planner caps its search by wall-clock time, so plan content can vary slightly with machine load.

## Cost and time
From `usage.json` (`python -m harness usage`): claude-opus-5-5 60,095 output tokens in 2 sessions (lead); claude-sonnet-5-5 546,279 output tokens in 4 sessions (builder and checker). Wall clock for stages 1 to 3: about 2 h 50 min.

## Setup notes
- One Linux VM (Ubuntu 24.04, 4 vCPU, 8 GB), Band Desktop 0.6.3, seats as Band-owned Claude Code runtimes on the
  host (no Docker Sandbox), permission prompts off so no approval request ever reached the room.
- Before the submitted run: two connectivity pings in separate practice rooms. The submitted run used a fresh room
  and a fresh result repository.
- The seats ran with the machine's standard Claude Code config. It holds only the stock Anthropic skills; no
  CLAUDE.md, AGENTS.md or custom skill was present.
