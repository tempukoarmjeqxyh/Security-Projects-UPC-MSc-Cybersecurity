#!/usr/bin/env bash
# Repeat the security regression suite without exposing real passwords or log volumes.
set -euo pipefail
cd "$(dirname "$0")/.."

image_name=nordlys/dashboard-auth-tests:local
docker build -t "$image_name" ./collector
docker run --rm --network none \
  --mount "type=bind,src=$PWD/collector,dst=/repo/collector,readonly" \
  --mount "type=bind,src=$PWD/scripts,dst=/repo/scripts,readonly" \
  --mount "type=bind,src=$PWD/tests,dst=/repo/tests,readonly" \
  -w /repo "$image_name" python -m unittest discover -s tests -v
