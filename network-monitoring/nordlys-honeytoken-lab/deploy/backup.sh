#!/bin/sh
# Run from a laptop: backup.sh user@host [port]
# Copies the alerts, Cowrie and web logs off the server.
set -eu
TARGET=${1:?usage: backup.sh user@host [ssh-port]}
PORT=${2:-49222}
OUT=${BACKUP_DIR:-$HOME/honeylab-backups}
mkdir -p "$OUT"
chmod 700 "$OUT"
FILE="$OUT/honeylab-$(date +%Y%m%d-%H%M).tgz"

ssh -p "$PORT" "$TARGET" \
  'docker run --rm \
     -v nordlys-honeylab_alerts:/alerts:ro \
     -v nordlys-honeylab_cowrie-log:/cowrie:ro \
     -v nordlys-honeylab_weblog:/weblog:ro \
     alpine tar czf - -C / alerts cowrie weblog' > "$FILE"

chmod 600 "$FILE"
echo "$(date -Iseconds) saved $FILE ($(du -h "$FILE" | cut -f1))"
