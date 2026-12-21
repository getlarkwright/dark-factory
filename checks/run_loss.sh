#!/bin/bash
# Usage: run_loss.sh <stage: 1|2> <commit> [seeds...]   builds stage-N of the commit and plays the world_N quarters, prints loss per seed and total
STAGE=$1; C=$2; shift 2; REPO=/home/larkwright/df/band-work/result
W=/home/larkwright/df/band-work/scratch/loss$STAGE-$C; rm -rf $W; mkdir -p $W
git clone -q $REPO $W/src && git -C $W/src checkout -q $C || exit 2
docker build -q -t lossimg-$STAGE-$C $W/src/stage-$STAGE >/dev/null || exit 3
PORT=$((20000 + RANDOM % 900))
docker run -d --name loss-$STAGE-$C -p $PORT:8080 -e PORT=8080 lossimg-$STAGE-$C >/dev/null
trap 'docker rm -f loss-$STAGE-$C >/dev/null 2>&1; docker rmi -f lossimg-$STAGE-$C >/dev/null 2>&1' EXIT
for i in $(seq 1 40); do curl -sf http://127.0.0.1:$PORT/health >/dev/null && break; sleep 1; done
SCRIPT=loss_run.py; [ "$STAGE" = 2 ] && SCRIPT=loss_run2.py; [ -n "${BASE:-}" ] && SCRIPT=loss_base2.py
/home/larkwright/df/band-work/hvenv/bin/python $REPO/checks/$SCRIPT http://127.0.0.1:$PORT "$@"
