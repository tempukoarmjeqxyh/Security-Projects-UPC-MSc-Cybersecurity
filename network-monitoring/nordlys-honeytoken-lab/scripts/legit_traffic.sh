#!/usr/bin/env bash
# Baseline: what normal staff and the app do all day. Should produce ZERO alerts.
#   docker compose exec attacker bash /opt/scripts/legit_traffic.sh 50
N=${1:-20}
DB="postgresql://app:Nl-app-7Qx2!pg@db:5432/postgres"
for i in $(seq "$N"); do
  curl -s -o /dev/null http://www.nordlys.local/
  curl -s -o /dev/null http://www.nordlys.local/robots.txt
  curl -s -o /dev/null http://api.nordlys.local/api/v1/shipments            # no key: plain 401, no alert
  psql "$DB" -qtc "SELECT company, city FROM customers WHERE id = $(( (i % 5) + 1 ));" >/dev/null
done
echo "sent $N rounds of normal traffic"
