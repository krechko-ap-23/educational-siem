#!/usr/bin/env bash

set -euo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"

cd "$ROOT"

echo "===== DEPLOYMENT SCRIPT SYNTAX ====="

for script in \
    install.sh \
    siemctl.sh \
    instance_backup.sh
do
    bash -n "scripts/$script"
    echo "$script: OK"
done

echo "===== DEPLOYMENT PYTHON SYNTAX ====="

python3 -m py_compile scripts/generate_config.py

echo "===== DEPLOYMENT TESTS ====="

python3 -m unittest discover \
    -s scripts/tests \
    -p 'test_*.py' -v

echo "DEPLOYMENT VERIFICATION: SUCCESS"
