#!/bin/bash
# Create fixture pairs (malicious + benign) for rule development.
set -euo pipefail

echo "Fixture directories already seeded in fixtures/."
echo "malicious: $(ls fixtures/malicious | wc -l) files"
echo "benign:    $(ls fixtures/benign | wc -l) files"
