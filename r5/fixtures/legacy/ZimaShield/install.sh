#!/bin/sh
# Stage only; explicit compose start after review.
set -eu
cd "$(dirname "$0")"
python3 -B configure.py "$@"
printf '%s\n' 'Build the pinned dashboard: docker build -t zimashield:0.6.0-review dashboard'
printf '%s\n' 'Review the generated compose.json, certificates, exact bind address and approved folders before starting.'
