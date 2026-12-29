#!/bin/sh
set -eu
chown clamav:clamav /var/lib/clamav
chmod 0755 /var/lib/clamav
if [ ! -s /var/lib/clamav/main.cvd ] && [ ! -s /var/lib/clamav/main.cld ]; then
    freshclam --foreground --stdout
fi
freshclam --daemon --foreground --stdout &
freshpid=$!
clamd -c /cfg/clamd.conf &
scanpid=$!
trap 'kill "$freshpid" "$scanpid" 2>/dev/null || true; wait "$freshpid" "$scanpid" 2>/dev/null || true' TERM INT EXIT
wait "$scanpid"
