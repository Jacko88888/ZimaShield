#!/bin/sh
# Stage only; explicit compose start after review.
set -eu
cd "$(dirname "$0")"
python3 -B configure.py "$@"
printf '%s\n' 'Build the pinned dashboard: docker build -t zimashield:0.7.0-review dashboard'
printf '%s\n' 'Review compose.json, exact bind address, certificates and folders before starting. The one-time owner code is generated privately; enter it only in the browser setup wizard.'
