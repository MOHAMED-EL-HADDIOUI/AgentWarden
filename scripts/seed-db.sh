#!/bin/bash
# Seed the local dev DB with a demo org, scans, findings, approvals, audit data.
set -euo pipefail

echo "Seeding demo database..."
python - <<'PY'
print("Demo seed placeholder: run against warden-api with a live Postgres.")
PY
echo "Done."
