#!/bin/bash
# Usage: run_t5.sh <commit> <tag>
set -u
COMMIT=$1; TAG=$2; REPO=/home/larkwright/df/band-work/result; CHK=$REPO/checks
OUT=/home/larkwright/df/band-work/checks/chk-$TAG; WORK=/home/larkwright/df/band-work/scratch/$TAG; NET=chk-internal-$TAG; SVC=svc-$TAG; IMG=chk-img-$TAG
mkdir -p $OUT; rm -rf $WORK; mkdir -p $WORK
git clone -q $REPO $WORK/src && git -C $WORK/src checkout -q $COMMIT || exit 2
echo "commit $(git -C $WORK/src rev-parse HEAD)"
docker build -q -t $IMG $WORK/src/stage-1 >/dev/null || exit 3
docker network create --internal $NET >/dev/null
trap 'docker rm -f $SVC >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1; docker rmi -f $IMG >/dev/null 2>&1' EXIT
docker run -d --name $SVC --network $NET --network-alias svc --cpus 2 --memory 3g -e PORT=8080 $IMG >/dev/null
runner() { docker run --rm --network $NET -v $CHK:/checks:ro -v $OUT:/out python:3.12-slim python -I /checks/"$@"; }
wait_health() { for i in $(seq 1 60); do docker run --rm --network $NET python:3.12-slim python -I -c "import urllib.request,sys;sys.exit(0 if urllib.request.urlopen('http://svc:8080/health',timeout=2).status==200 else 1)" 2>/dev/null && return 0; sleep 1; done; echo NOT-HEALTHY; return 1; }
wait_health || exit 4
echo "== T5 functional items 1,2,4,5,6,7,8"; runner s1_run.py http://svc:8080 /out/t5.json --only t5. 2>&1 | tee $OUT/t5.txt | cut -c1-400
echo "== item 3: kill -9 right after reset"
runner s1_t5_restart.py http://svc:8080 /out/r.json reset_pre; docker kill $SVC >/dev/null; docker start $SVC >/dev/null; wait_health; runner s1_t5_restart.py http://svc:8080 /out/r.json reset_post
echo "== item 3: kill -9 right after import"
runner s1_t5_restart.py http://svc:8080 /out/i.json import_pre; docker kill $SVC >/dev/null; docker start $SVC >/dev/null; wait_health; runner s1_t5_restart.py http://svc:8080 /out/i.json import_post
echo "== item 3 (second restart: state still there after a further kill)"
docker kill $SVC >/dev/null; docker start $SVC >/dev/null; wait_health; runner s1_t5_restart.py http://svc:8080 /out/i.json import_post_again 2>&1 | tail -2
