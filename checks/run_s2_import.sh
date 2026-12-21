#!/bin/bash
# Usage: run_s2_import.sh <stage2-commit> <tag>   (stage-1 side is always a2cd157)
COMMIT=$1; TAG=$2; REPO=/home/larkwright/df/band-work/result; OUT=/home/larkwright/df/band-work/checks/chk-$TAG; WORK=/home/larkwright/df/band-work/scratch/$TAG
mkdir -p $OUT $WORK; rm -rf $WORK/s1 $WORK/s2
git clone -q $REPO $WORK/s1 && git -C $WORK/s1 checkout -q a2cd157d87a8f79dd50aef3078f6b99fe2b277d5 || exit 2
git clone -q $REPO $WORK/s2 && git -C $WORK/s2 checkout -q $COMMIT || exit 2
docker build -q -t imp1-$TAG $WORK/s1/stage-1 >/dev/null; docker build -q -t imp2-$TAG $WORK/s2/stage-2 >/dev/null || exit 3
P1=$((19000 + RANDOM % 400)); P2=$((19500 + RANDOM % 400))
docker run -d --name imp1-$TAG -p $P1:8080 -e PORT=8080 imp1-$TAG >/dev/null; docker run -d --name imp2-$TAG -p $P2:8080 -e PORT=8080 imp2-$TAG >/dev/null
trap 'docker rm -f imp1-$TAG imp2-$TAG >/dev/null 2>&1; docker rmi -f imp1-$TAG imp2-$TAG >/dev/null 2>&1' EXIT
for i in $(seq 1 40); do curl -sf http://127.0.0.1:$P1/health >/dev/null && curl -sf http://127.0.0.1:$P2/health >/dev/null && break; sleep 1; done
python3 -I $REPO/checks/s2_import.py gen http://127.0.0.1:$P1 $OUT 2>&1 | tail -3
python3 -I $REPO/checks/s2_import.py check http://127.0.0.1:$P2 $OUT 2>&1 | tail -12
echo "-- and the same document right after a kill -9 of the stage-2 service (import survives restart)"
python3 -I $REPO/checks/s2_import.py gen http://127.0.0.1:$P1 $OUT >/dev/null 2>&1
python3 - <<PY
import sys; sys.path.insert(0,"$REPO/checks")
import s1lib; s1lib.BASE="http://127.0.0.1:$P2"
from s1lib import *
st(call("POST","/_test/reset",body=cfg()),204)
doc=open("$OUT/s1doc.json").read(); st(call("POST","/_test/import",raw=doc),204)
import json; json.dump({"s":summary(),"e":allexp()},open("$OUT/after_import.json","w"))
PY
docker kill imp2-$TAG >/dev/null; docker start imp2-$TAG >/dev/null; for i in $(seq 1 60); do curl -sf http://127.0.0.1:$P2/health >/dev/null && break; sleep 1; done
python3 - <<PY
import sys, json; sys.path.insert(0,"$REPO/checks")
import s1lib; s1lib.BASE="http://127.0.0.1:$P2"
from s1lib import *
want=json.load(open("$OUT/after_import.json")); got={"s":summary(),"e":allexp()}
g=json.load(open("$OUT/s1.json"))
bad=[e["key"] for e in g["log"] if (lambda r:(r.s!=e["status"] or r.t!=e["raw"]))(call("POST",e["path"],body=e["body"],tok=g["tokens"][e["role"]],key=e["key"]))]
print("RESTART-AFTER-IMPORT", "PASS" if got==want and not bad else f"FAIL state_equal={got==want} bad_replays={bad[:3]}")
PY
