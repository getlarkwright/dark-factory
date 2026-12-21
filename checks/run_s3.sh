#!/bin/bash
# Usage: run_s3.sh <commit> <tag> [parts]   parts: any of  new s2 s1 scale restart state   (default: new s1 scale restart)
set -u
COMMIT=$1; TAG=$2; PARTS=${3:-"new s1 scale restart"}
REPO=/home/larkwright/df/band-work/result; CHK=$REPO/checks
OUT=/home/larkwright/df/band-work/checks/chk-$TAG; WORK=/home/larkwright/df/band-work/scratch/$TAG; NET=chk-internal-$TAG; SVC=svc-$TAG; IMG=chk-img-$TAG
mkdir -p $OUT; rm -rf $WORK; mkdir -p $WORK
git clone -q $REPO $WORK/src && git -C $WORK/src checkout -q $COMMIT || { echo clone failed; exit 2; }
echo "commit $(git -C $WORK/src rev-parse HEAD)" | tee $OUT/commit.txt
docker build -q -t $IMG $WORK/src/stage-3 > $OUT/build.log 2>&1 || { echo BUILD FAILED; tail $OUT/build.log; exit 3; }
docker network create --internal $NET >/dev/null
trap 'docker rm -f $SVC >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1; docker rmi -f $IMG >/dev/null 2>&1' EXIT
docker run -d --name $SVC --network $NET --network-alias svc --cpus 2 --memory 3g -e PORT=8080 $IMG >/dev/null
runner() { docker run --rm -e S2STRIP=${S2STRIP:-} -e S3STRIP=${S3STRIP:-} --network $NET -v $CHK:/checks:ro -v $OUT:/out python:3.12-slim python -I /checks/"$@"; }
wait_health() { for i in $(seq 1 120); do docker run --rm --network $NET python:3.12-slim python -I -c "import urllib.request,sys;sys.exit(0 if urllib.request.urlopen('http://svc:8080/health',timeout=2).status==200 else 1)" 2>/dev/null && return 0; sleep 1; done; echo NOT-HEALTHY; docker logs --tail 20 $SVC; return 1; }
wait_health || exit 4
for p in $PARTS; do case $p in
 new)  echo "== stage-3 checks"; runner s3_run.py http://svc:8080 /out/s3new.json > $OUT/s3new.txt 2>&1; echo "exit $?"; grep -E '^(FAIL|WARN)' -A1 $OUT/s3new.txt | cut -c1-600 | head -80; tail -1 $OUT/s3new.txt;;
 s2)   echo "== stage-2 checks on stage 3 (via and empty requires stripped)"; S3STRIP=1 runner s2_run.py http://svc:8080 /out/s2on3.json > $OUT/s2on3.txt 2>&1; echo "exit $?"; grep -E '^(FAIL|WARN)' -A1 $OUT/s2on3.txt | cut -c1-500 | head -60; tail -1 $OUT/s2on3.txt;;
 s1)   echo "== stage-1 suite on stage 2 (ecosystem 'plain' stripped from answers)"; S2STRIP=1 S3STRIP=1 runner s1_run.py http://svc:8080 /out/s1on2.json > $OUT/s1on2.txt 2>&1; echo "exit $?"; grep -E '^(FAIL|WARN)' -A1 $OUT/s1on2.txt | cut -c1-400 | head -60; tail -1 $OUT/s1on2.txt;;
 scale) echo "== scale"; S2STRIP=1 S3STRIP=1 runner s1_scale.py http://svc:8080 /out/scale.json > $OUT/scale.txt 2>&1; echo "exit $?"; tail -14 $OUT/scale.txt | cut -c1-300
        docker kill $SVC >/dev/null; S=$(date +%s.%N); docker start $SVC >/dev/null
        for i in $(seq 1 300); do docker run --rm --network $NET python:3.12-slim python -I -c "import urllib.request,sys;sys.exit(0 if urllib.request.urlopen('http://svc:8080/health',timeout=2).status==200 else 1)" 2>/dev/null && break; done
        echo "full-volume restart to healthy: $(echo "$(date +%s.%N) - $S" | bc) s (limit 60 s)" | tee $OUT/restart_time.txt
        S2STRIP=1 S3STRIP=1 runner s1_verify_scale.py http://svc:8080 /out/scale.json.state | tee $OUT/verify_scale.txt;;
 restart) echo "== restart"; S2STRIP=1 S3STRIP=1 runner s1_restart.py http://svc:8080 /out/restart.json pre > $OUT/restart_pre.txt 2>&1; tail -1 $OUT/restart_pre.txt
        docker kill $SVC >/dev/null; docker start $SVC >/dev/null; wait_health
        S2STRIP=1 S3STRIP=1 runner s1_restart.py http://svc:8080 /out/restart.json post > $OUT/restart_post.txt 2>&1; tail -3 $OUT/restart_post.txt;;
 state) echo "== state: yanks, freezes, ecosystems across kill -9 and export/import"; runner s2_state.py http://svc:8080 /out/state.json pre > $OUT/state_pre.txt 2>&1; tail -1 $OUT/state_pre.txt
        docker kill $SVC >/dev/null; docker start $SVC >/dev/null; wait_health
        runner s2_state.py http://svc:8080 /out/state.json post > $OUT/state_post.txt 2>&1; tail -4 $OUT/state_post.txt;;
 scale3) echo "== 180-day quarter at full volume: as_of reads, kill -9, same reads"; runner s3_scale.py http://svc:8080 /out/scale3.json pre > $OUT/scale3_pre.txt 2>&1; echo "exit $?"; tail -8 $OUT/scale3_pre.txt | cut -c1-300
        docker kill $SVC >/dev/null; S=$(date +%s.%N); docker start $SVC >/dev/null
        for i in $(seq 1 300); do docker run --rm --network $NET python:3.12-slim python -I -c "import urllib.request,sys;sys.exit(0 if urllib.request.urlopen('http://svc:8080/health',timeout=2).status==200 else 1)" 2>/dev/null && break; done
        echo "restart to healthy: $(echo "$(date +%s.%N) - $S" | bc) s (limit 60 s)" | tee $OUT/restart3_time.txt
        runner s3_scale.py http://svc:8080 /out/scale3.json post | tee $OUT/scale3_post.txt;;
 esac; done
echo "output in $OUT"
