#!/bin/bash
set -eu
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
sudo mkdir /DATA
sudo mkdir /DATA/Test
sudo chown "$(id -u):$(id -g)" /DATA/Test
python3 install/runtime_check.py
compose() { docker compose -f /tmp/r5-ci.yml "$@"; }
trap 'compose ps -a; compose down --timeout 8' EXIT
compose up -d
state=/DATA/AppData/zimashield-r5
for attempt in $(seq 1 60); do
  if sudo test -s "$state/app-config/native-pins.json" && sudo test -s "$state/ntfy-health/verified"; then break; fi
  sleep 3
done
for f in app-config/native-pins.json ntfy-health/verified; do
  sudo test -s "$state/$f" || { echo "Missing $f"; compose logs --tail=10 dashboard monitor docker-collector; exit 1; }
done
img=$(docker inspect --format '{{.Config.Image}}' "$(compose ps -q dashboard)")
docker run --rm --network zimashield-r5_trial -v "$state/public:/certs:ro" --entrypoint python "$img" -c '
import urllib.request,ssl
ctx=ssl.create_default_context(cafile="/certs/ZimaShield-LAN-CA.crt")
with urllib.request.urlopen("https://192.168.55.10:8099/account/setup",context=ctx,timeout=10) as r:
    assert r.status==200 and b"Owner setup code" in r.read()
print("Verified private HTTPS owner setup")'
for attempt in $(seq 1 45); do
  if [ "$(docker inspect --format '{{.State.Health.Status}}' "$(compose ps -q scanner)")" = healthy ]; then echo 'Scanner healthy'; docker run --rm -i --network "container:$(compose ps -q scanner)" --entrypoint python "$img" -B - < install/scanner_check.py; exit 0; fi
  sleep 4
done
echo "Scanner health not confirmed"
exit 1
