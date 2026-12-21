#!/bin/bash
# Usage: run_s1.sh <commit> <tag>    Clones commit into a scratch dir, builds, runs on an internal network, runs checks.
set -u
COMMIT=$1; TAG=$2
REPO=/home/larkwright/df/band-work/result
CHK=$REPO/checks
OUT=/home/larkwright/df/band-work/checks/chk-$TAG
WORK=/home/larkwright/df/band-work/scratch/$TAG
NET=chk-internal-$TAG
SVC=svc-$TAG
IMG=chk-img-$TAG
mkdir -p $OUT; rm -rf $WORK; mkdir -p $WORK
git clone -q $REPO $WORK/src && git -C $WORK/src checkout -q $COMMIT || { echo "clone/checkout failed"; exit 2; }
echo "commit $(git -C $WORK/src rev-parse HEAD)" | tee $OUT/commit.txt
docker build -q -t $IMG $WORK/src/stage-1 > $OUT/build.log 2>&1 || { echo BUILD FAILED; tail $OUT/build.log; exit 3; }
docker network create --internal $NET >/dev/null
trap 'docker rm -f $SVC >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1; docker rmi -f $IMG >/dev/null 2>&1' EXIT
VOL=chk-vol-$TAG
docker run -d --name $SVC --network $NET --network-alias svc --cpus 2 --memory 3g -e PORT=8080 $IMG > /dev/null
runner() { docker run --rm --network $NET -v $CHK:/checks:ro -v $OUT:/out python:3.12-slim python -I /checks/"$@"; }
wait_health() { for i in $(seq 1 60); do
  if docker run --rm --network $NET python:3.12-slim python -I -c "import urllib.request,sys;sys.exit(0 if urllib.request.urlopen('http://svc:8080/health',timeout=2).status==200 else 1)" 2>/dev/null; then echo "healthy after ~${i}s"; return 0; fi; sleep 1; done; echo "NOT HEALTHY in 60s"; docker logs --tail 30 $SVC; return 1; }
START=$(date +%s); wait_health || exit 4; echo "start-to-healthy wall: $(( $(date +%s)-START ))s (includes runner startup)"
echo "== outbound network check"; docker exec $SVC sh -c 'getent hosts example.com >/dev/null 2>&1 && echo DNS-RESOLVES || echo no-dns; (command -v wget >/dev/null && wget -q -T3 -O- http://1.1.1.1 >/dev/null 2>&1 && echo OUTBOUND-OK) || echo no-outbound' 2>&1 | tail -2
echo "== functional"; runner s1_run.py http://svc:8080 /out/functional.json > $OUT/functional.txt 2>&1; echo "exit $?"; tail -3 $OUT/functional.txt; grep -E '^(FAIL|WARN)' $OUT/functional.txt | head -40
echo "== scale"; runner s1_scale.py http://svc:8080 /out/scale.json > $OUT/scale.txt 2>&1; echo "exit $?"; tail -12 $OUT/scale.txt
echo "== restart at full volume (state left by the scale run), must be healthy within 60 s"
docker kill $SVC >/dev/null; S=$(date +%s.%N); docker start $SVC >/dev/null
for i in $(seq 1 300); do docker run --rm --network $NET python:3.12-slim python -I -c "import urllib.request,sys;sys.exit(0 if urllib.request.urlopen('http://svc:8080/health',timeout=2).status==200 else 1)" 2>/dev/null && break; done
echo "full-volume restart to healthy: $(echo "$(date +%s.%N) - $S" | bc) s (limit 60 s)" | tee $OUT/restart_time.txt
runner s1_verify_scale.py http://svc:8080 /out/scale.json.state | tee $OUT/verify_scale.txt
echo "== restart (kill -9, no shutdown)"
runner s1_restart.py http://svc:8080 /out/restart.json pre > $OUT/restart_pre.txt 2>&1; tail -2 $OUT/restart_pre.txt
docker kill $SVC >/dev/null; docker start $SVC >/dev/null; wait_health
runner s1_restart.py http://svc:8080 /out/restart.json post > $OUT/restart_post.txt 2>&1; tail -5 $OUT/restart_post.txt
echo "== kill during write load"
rm -f $OUT/hammer.json.ready
runner s1_restart.py http://svc:8080 /out/hammer.json hammer_pre > $OUT/hammer_pre.txt 2>&1 &
HP=$!
for i in $(seq 1 100); do [ -f $OUT/hammer.json.ready ] && break; sleep 0.1; done
docker kill $SVC >/dev/null; wait $HP; tail -2 $OUT/hammer_pre.txt
docker start $SVC >/dev/null; wait_health
runner s1_restart.py http://svc:8080 /out/hammer.json hammer_post > $OUT/hammer_post.txt 2>&1; tail -4 $OUT/hammer_post.txt
docker stats --no-stream --format 'mem {{.MemUsage}} cpu {{.CPUPerc}}' $SVC
echo "output in $OUT"
