#!/bin/bash
# Usage: run_s2_dash.sh <commit> <tag>
COMMIT=$1; TAG=$2; REPO=/home/larkwright/df/band-work/result
OUT=/home/larkwright/df/band-work/checks/chk-$TAG; WORK=/home/larkwright/df/band-work/scratch/$TAG; mkdir -p $OUT; rm -rf $WORK; mkdir -p $WORK
git clone -q $REPO $WORK/src && git -C $WORK/src checkout -q $COMMIT || exit 2
docker build -q -t dash-img-$TAG $WORK/src/stage-2 >/dev/null || exit 3
PORT=$((18200 + RANDOM % 500))
docker run -d --name dash-$TAG -p $PORT:8080 --cpus 2 --memory 3g -e PORT=8080 dash-img-$TAG >/dev/null
trap 'docker rm -f dash-$TAG >/dev/null 2>&1; docker rmi -f dash-img-$TAG >/dev/null 2>&1' EXIT
for i in $(seq 1 60); do curl -sf http://127.0.0.1:$PORT/health >/dev/null && break; sleep 1; done
/home/larkwright/df/starfield-buildathon-2026/.venv/bin/python $REPO/checks/s2_dashboard.py http://127.0.0.1:$PORT $OUT/shots 2>&1 | tee $OUT/dashboard.txt
curl -s -D- http://127.0.0.1:$PORT/dashboard -o $OUT/dashboard.html | head -8
