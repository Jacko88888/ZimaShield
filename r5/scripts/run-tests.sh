#!/bin/sh
# Run only in a disposable Linux environment. Never use a live device or live state.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
python3 "$ROOT/scripts/verify-package.py"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$ROOT/ZimaShield/native:$ROOT/ZimaShield/dashboard:$ROOT/ZimaShield/monitor:$ROOT/ZimaShield/tests:$ROOT/ZimaShield"
export ZIMASHIELD_LEGACY_PACKAGE="$ROOT/fixtures/legacy/ZimaShield"
python3 -B -m unittest discover -s "$ROOT/ZimaShield/tests" -p 'test_*.py' -v
