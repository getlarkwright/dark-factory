#!/bin/bash
# Usage: run_loss3.sh <svc|base|audit> <commit> <profile> [seeds...]  builds stage-3 of the commit (any commit that has stage-3) and plays world_3 quarters
MODE=$1; C=$2; PROFILE=$3; shift 3; REPO=/home/larkwright/df/band-work/result
W=/home/larkwright/df/band-work/scratch/loss3-$C-$MODE-$PROFILE; rm -rf $W; mkdir -p $W
git clone -q $REPO $W/src && git -C $W/src checkout -q $C || exit 2
N=l3$RANDOM
docker build -q -t $N $W/src/stage-3 >/dev/null || exit 3
PORT=$((23000 + RANDOM % 900))
docker run -d --name $N -p $PORT:8080 --cpus 2 --memory 3g -e PORT=8080 $N >/dev/null
trap 'docker rm -f $N >/dev/null 2>&1; docker rmi -f $N >/dev/null 2>&1' EXIT
for i in $(seq 1 40); do curl -sf http://127.0.0.1:$PORT/health >/dev/null && break; sleep 1; done
/home/larkwright/df/band-work/hvenv/bin/python $REPO/checks/loss_run3.py $MODE http://127.0.0.1:$PORT $PROFILE "$@"
