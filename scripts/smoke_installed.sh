#!/usr/bin/env bash
# Smoke test of an *installed* server, run from an empty directory outside the checkout, so it
# catches files the wheel forgot to ship (for example the demo client registry).
# Usage: scripts/smoke_installed.sh   (with the wheel already installed in the active Python)
set -euo pipefail
export OPENRESOLVE_DEV_MODE=1   # the quickstart runs the demo registry and dev secrets
work=$(mktemp -d)
cd "$work"
python -m openresolve.seed > /dev/null
test -f openresolve.db || { echo "seed did not write ./openresolve.db"; exit 1; }
uvicorn openresolve.main:app --port 8765 > server.log 2>&1 &
pid=$!
trap 'kill $pid 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do curl -sf localhost:8765/healthz > /dev/null && break; sleep 0.2; done
body=$(curl -sf localhost:8765/v1/resolve \
  -H 'Authorization: Bearer dev-ci-notifier-token' -H 'Content-Type: application/json' \
  -d '{"from":"github:1001","to":"slack","purpose":"ci-failure-notification"}') \
  || { echo "resolve failed"; cat server.log; exit 1; }
echo "$body"
echo "$body" | grep -q '"ref":"slack:T0ACME:U0ALICE"' || { echo "unexpected answer"; exit 1; }
echo "$body" | grep -q '"assurance":"A3"' || { echo "expected an A3 answer (the seed trusts the demo Slack's emails)"; exit 1; }
echo "installed-package smoke test passed"
