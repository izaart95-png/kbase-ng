#!/usr/bin/env bash
# run_tests.sh - host-only zero-risk framework test runner (used locally and in CI).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export PYTHONPATH="$PWD/framework${PYTHONPATH:+:$PYTHONPATH}"
python3 -m compileall -q framework
python3 -m unittest discover -s framework/tests -v
