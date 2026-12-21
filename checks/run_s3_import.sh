#!/bin/bash
# Usage: run_s3_import.sh <stage3-commit> <tag> : stage-2 export (f59eddb) and stage-1 export (a2cd157) into stage 3; as_of floor and its durability
COMMIT=$1; TAG=$2; REPO=/home/larkwright/df/band-work/result; OUT=/home/larkwright/df/band-work/checks/chk-$TAG; WORK=/home/larkwright/df/band-work/scratch/$TAG
mkdir -p $OUT $WORK; rm -rf $WORK/s1 $WORK/s2 $WORK/s3
for pair in "s1:a2cd157d87a8f79dd50aef3078f6b99fe2b277d5:stage-1" "s2:f59eddb97884cccd5da3df96a7bd4b6bb1b857ef:stage-2" "s3:$COMMIT:stage-3"; do
  IFS=: read n c d <<< "$pair"; git clone -q $REPO $WORK/$n && git -C $WORK/$n checkout -q $c || exit 2
  docker build -q -t imp$n-$TAG $WORK/$n/$d >/dev/null || exit 3; done
P1=$((19000 + RANDOM % 300)); P2=$((19300 + RANDOM % 300)); P3=$((19600 + RANDOM % 300))
for pair in "1:$P1" "2:$P2" "3:$P3"; do IFS=: read n p <<< "$pair"; docker run -d --name imp$n-$TAG -p $p:8080 -e PORT=8080 imps$n-$TAG >/dev/null 2>&1 || docker run -d --name imp$n-$TAG -p $p:8080 -e PORT=8080 imp$n-$TAG >/dev/null; done
trap 'docker rm -f imp1-$TAG imp2-$TAG imp3-$TAG >/dev/null 2>&1; docker rmi -f imps1-$TAG imps2-$TAG imps3-$TAG imp1-$TAG imp2-$TAG imp3-$TAG >/dev/null 2>&1' EXIT
for i in $(seq 1 40); do curl -sf http://127.0.0.1:$P1/health >/dev/null && curl -sf http://127.0.0.1:$P2/health >/dev/null && curl -sf http://127.0.0.1:$P3/health >/dev/null && break; sleep 1; done
echo "== stage-2 export into stage 3"
python3 -I $REPO/checks/s3_import.py gen http://127.0.0.1:$P2 $OUT 2>&1 | tail -3
python3 -I $REPO/checks/s3_import.py check http://127.0.0.1:$P3 $OUT 2>&1 | tail -12
echo "-- kill -9 of the stage-3 service: the as_of floor survives"
docker kill imp3-$TAG >/dev/null; docker start imp3-$TAG >/dev/null; for i in $(seq 1 60); do curl -sf http://127.0.0.1:$P3/health >/dev/null && break; sleep 1; done
python3 -I $REPO/checks/s3_import.py floor http://127.0.0.1:$P3 $OUT 2>&1 | tail -6
echo "-- and the state script (yanks, freezes, replays, round trip) on the imported stage-2 document, after the restart"
python3 -I $REPO/checks/s3_import.py reimport http://127.0.0.1:$P3 $OUT 2>&1 | tail -2
python3 -I - <<PY
import sys, json, subprocess
sys.path.insert(0,"$REPO/checks")
import os; os.environ["S3STRIP"]="1"
r = subprocess.run([sys.executable,"-I","$REPO/checks/s2_state.py","http://127.0.0.1:$P3","$OUT/s2state.json","post"],capture_output=True,text=True,env=dict(os.environ,S3STRIP="1"))
print(r.stdout.strip()[-600:], r.stderr.strip()[-300:])
PY
echo "== stage-1 export into stage 3"
python3 -I $REPO/checks/s2_import.py gen http://127.0.0.1:$P1 $OUT 2>&1 | tail -2
python3 -I $REPO/checks/s2_import.py check http://127.0.0.1:$P3 $OUT 2>&1 | tail -12
