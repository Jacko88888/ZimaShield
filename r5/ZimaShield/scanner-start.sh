#!/bin/sh
set -eu
chown clamav:clamav /var/lib/clamav
chmod 0755 /var/lib/clamav
# The official freshclam daemon drops privileges; pre-create its own private log in the lab/app tmpfs.
chown clamav:clamav /var/log/clamav
chmod 0750 /var/log/clamav
touch /var/log/clamav/freshclam.log
chown clamav:clamav /var/log/clamav/freshclam.log
chmod 0640 /var/log/clamav/freshclam.log
if [ ! -s /var/lib/clamav/main.cvd ] && [ ! -s /var/lib/clamav/main.cld ]; then
    freshclam --foreground --stdout
fi
chown clamav:clamav /var/log/clamav/freshclam.log
freshclam --daemon --foreground --stdout &
freshpid=$!
clamd -c /cfg/clamd.conf &
scanpid=$!
trap 'kill "$freshpid" "$scanpid" 2>/dev/null || true; wait "$freshpid" "$scanpid" 2>/dev/null || true' TERM INT EXIT
wait "$scanpid"
