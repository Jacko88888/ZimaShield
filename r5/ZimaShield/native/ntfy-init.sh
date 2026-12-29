#!/bin/sh
# One-shot private init in the official ntfy image. No host socket or published listener.
set -eu
umask 077
test -s /bootstrap/ready.json
if [ -f /token/ready ]; then
 test -f /db/auth.db && test -s /token/publisher.token
 exit 0
fi
# A partial database is not automatically reset.
test ! -e /db/auth.db || { echo 'Private ntfy setup stopped: existing unverified auth database; retain for review'; exit 1; }
test -s /seed/publisher-password && test -s /seed/subscriber-password
ntfy serve --config /etc/ntfy/server.yml >/tmp/ntfy-bootstrap.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true' EXIT INT TERM
i=0; while [ "$i" -lt 60 ] && { [ ! -s /db/auth.db ] || [ ! -S /n/ntfy.sock ]; }; do sleep 1; i=$((i+1)); done
test -s /db/auth.db && test -S /n/ntfy.sock
kill "$pid"; wait "$pid" || true; trap - EXIT INT TERM
if [ -S /n/ntfy.sock ]; then rm -f /n/ntfy.sock; fi
export NTFY_CONFIG_FILE=/etc/ntfy/server.yml
# The password is supplied only to the local CLI via transient process env, never Docker args or logs.
NTFY_PASSWORD="$(cat /seed/publisher-password)" ntfy user add publisher >/tmp/ntfy-cli.log 2>&1
NTFY_PASSWORD="$(cat /seed/subscriber-password)" ntfy user add subscriber >>/tmp/ntfy-cli.log 2>&1
ntfy access publisher zimashield-alerts write-only >>/tmp/ntfy-cli.log 2>&1
ntfy access subscriber zimashield-alerts read-only >>/tmp/ntfy-cli.log 2>&1
tokenout="$(ntfy token add --label=ZimaShield-publisher publisher 2>/tmp/ntfy-token.log)"
token="$(printf '%s\n' "$tokenout" | grep -oE 'tk_[A-Za-z0-9_-]{29}' | sort -u)"
test "$(printf '%s' "$token" | wc -c | tr -d ' ')" = 32
printf '%s' "$token" >/token/publisher.token.tmp
chmod 600 /token/publisher.token.tmp; mv /token/publisher.token.tmp /token/publisher.token
printf 'private ntfy CLI configured\n' >/token/ready
chmod 600 /token/ready
# Only those one-time seeds created by bootstrap for this new instance.
rm -f /seed/publisher-password /seed/subscriber-password
echo 'Private ntfy ACL configured; live verification pending; no notification sent.'
