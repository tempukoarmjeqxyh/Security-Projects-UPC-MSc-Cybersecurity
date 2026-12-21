#!/usr/bin/env bash
# Apply the private password to an existing database without deleting its data.
# Run after `docker compose up -d --build` has mounted the new secret in db.
set -euo pipefail
cd "$(dirname "$0")/.."

docker compose exec -T --user postgres db sh -eu -c '
password=$(cat /run/secrets/postgres_password)
if [ "${#password}" -lt 32 ]; then
    echo "Refusing to apply a missing or short database password secret." >&2
    exit 1
fi
attempt=0
until pg_isready -q -U postgres -d postgres; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 30 ]; then
        echo "Database did not become ready; password was not changed." >&2
        exit 1
    fi
    sleep 1
done
exec psql -U postgres -d postgres --set=ON_ERROR_STOP=1
' <<'SQL'
-- Keep the new password out of the SQL statement log. psql sends each command separately.
SET log_statement = 'none';
SET log_min_error_statement = 'panic';
\set new_password `cat /run/secrets/postgres_password`
ALTER ROLE postgres PASSWORD :'new_password';
SQL
echo "Database administrator password updated; the collector reconnects automatically."
