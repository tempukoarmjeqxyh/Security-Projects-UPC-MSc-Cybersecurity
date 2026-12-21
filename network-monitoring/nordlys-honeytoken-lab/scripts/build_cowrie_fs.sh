#!/usr/bin/env bash
# Builds jumphost/fs.pickle, the jump host's fake filesystem.
# Cowrie keeps the directory tree AND the file contents in one pickle, so we take the
# stock pickle out of the Cowrie image and patch it (scripts/patch_cowrie_fs.py):
# default user "phil" removed, user "deploy" added with our bait files.
# Run from the repo root once, and again whenever you change jumphost/honeyfs.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "[1/3] building the Cowrie image (pinned commit, takes a few minutes the first time)"
docker compose build jumphost

echo "[2/3] copying the stock filesystem out of the image"
cid=$(docker create nordlys/cowrie:ce7cbcb)
docker cp "$cid:/cowrie/cowrie-git/src/cowrie/data/fs.pickle" jumphost/fs.stock.pickle
docker rm "$cid" >/dev/null

echo "[3/3] patching it with the deploy user and bait files"
docker run --rm -v "$PWD:/w" -w /w python:3.12-slim \
  python3 scripts/patch_cowrie_fs.py jumphost/fs.stock.pickle jumphost/honeyfs jumphost/fs.pickle
