#!/bin/bash
set -eu
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
sudo mkdir /DATA
sudo mkdir /DATA/Test
sudo mkdir -p /DATA/AppData/zimashield-r52/reports
sudo chmod 0777 /DATA/AppData/zimashield-r52/reports
sudo chown "$(id -u):$(id -g)" /DATA/Test
python3 install/runtime_check.py
compose() { docker compose -f /tmp/r5-ci.yml "$@"; }
trap 'compose ps -a; compose down --timeout 8' EXIT
compose up -d
state=/DATA/AppData/zimashield-r52
for attempt in $(seq 1 60); do
  if sudo test -s "$state/app-config/native-pins.json" && sudo test -s "$state/ntfy-health/verified"; then break; fi
  sleep 3
done
for f in app-config/native-pins.json ntfy-health/verified; do
  sudo test -s "$state/$f" || { echo "Missing $f"; compose logs --tail=10 dashboard monitor docker-collector; exit 1; }
done
img=$(docker inspect --format '{{.Config.Image}}' "$(compose ps -q dashboard)")
verify_setup() {
docker run --rm --network zimashield-r5_trial -v "$state/public:/certs:ro" --entrypoint python "$img" -c '
import urllib.request,ssl
ctx=ssl.create_default_context(cafile="/certs/ZimaShield-LAN-CA.crt")
with urllib.request.urlopen("https://192.168.55.10:8443/account/setup",context=ctx,timeout=10) as r:
    assert r.status==200 and b"Owner setup code" in r.read()
print("Verified private HTTPS owner setup")'
}
verify_setup
pins="$state/app-config/native-pins.json"
before=$(sudo sha256sum "$pins")
check_sockets() {
  sudo test -S "$state/app-io/dashboard.sock" && sudo test -S "$state/ntfy-io/ntfy.sock"
}
check_sockets
# Docker needs the scanner network namespace before the dashboard can start.
scanner_id=$(compose ps -q scanner)
test -n "$scanner_id"
dashboard_id=$(compose ps -q dashboard)
test -n "$dashboard_id"
compose stop dashboard
compose stop scanner
test "$(docker inspect -f '{{.State.Status}}' "$scanner_id")" = exited
docker start "$scanner_id"
test "$(docker inspect -f '{{.State.Health.Status}}' "$scanner_id")" = starting
docker start "$dashboard_id"
compose restart --no-deps ntfy gateway
after=$(date +%s)
for attempt in $(seq 1 40); do
  if check_sockets && sudo test -s "$state/ntfy-health/verified" &&
     sudo python3 -c 'import sys,json; v=json.load(open(sys.argv[1])); sys.exit(0 if v["acl_verified"] is True and v["ts"]>int(sys.argv[2]) else 1)' "$state/ntfy-health/verified" "$after" &&
     verify_setup; then
    recovered=yes
    break
  fi
  sleep 3
done
test "${recovered:-no}" = yes
test "$before" = "$(sudo sha256sum "$pins")"
test "$(compose ps -q dashboard)" = "$dashboard_id"
netns() { sudo readlink "/proc/$(docker inspect -f '{{.State.Pid}}' "$1")/ns/net"; }
scanner_net=$(netns "$scanner_id")
test -n "$scanner_net"
test "$(netns "$dashboard_id")" = "$scanner_net"
test "$(compose ps -q scanner)" = "$scanner_id"
echo "Service restart passed with both AppData sockets, fresh ntfy checks, HTTPS and unchanged folder identities"
for attempt in $(seq 1 45); do
  if [ "$(docker inspect --format '{{.State.Health.Status}}' "$(compose ps -q scanner)")" = healthy ]; then echo 'Scanner healthy'
    test "$(sudo stat -c %a "$state/reports")" = 700
    test "$(sudo stat -c %a /DATA/Test/Downloads)" != 700
    for peer in 20 21; do
      docker run --rm --network zimashield-r5_tail --ip "100.64.1.$peer" -v "$state/public:/certs:ro" --entrypoint python "$img" -c '
import urllib.request,urllib.error,ssl,sys
ctx=ssl.create_default_context(cafile="/certs/ZimaShield-LAN-CA.crt")
try:
    with urllib.request.urlopen("https://100.64.1.10:8443/account/setup",context=ctx,timeout=10) as r:
        assert sys.argv[1]=="20" and r.status==200 and b"Owner setup code" in r.read()
except urllib.error.HTTPError as err:
    assert sys.argv[1]=="21" and err.code==403
print("Simulated Tailscale peer policy passed",sys.argv[1])' "$peer"
    done
    docker run --rm -i --network zimashield-r5_trial -v "$state/public:/certs:ro" -v /tmp/r52-claim:/claim:ro --entrypoint python "$img" -B - < install/account_check.py
     docker run --rm -i --network "container:$(compose ps -q scanner)" --entrypoint python "$img" -B - < install/scanner_check.py; exit 0; fi
  sleep 4
done
echo "Scanner health not confirmed"
exit 1
