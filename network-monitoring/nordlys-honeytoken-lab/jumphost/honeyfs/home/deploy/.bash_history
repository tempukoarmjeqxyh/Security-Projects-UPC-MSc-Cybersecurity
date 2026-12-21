cd /opt/nordlys/deploy
git pull origin main
./deploy.sh web --env production
psql postgresql://app@db:5432/postgres -c '\dt'
aws s3 ls s3://nordlys-backups-prod --profile prod
aws s3 cp s3://nordlys-backups-prod/db/2026-11-27.sql.gz . --profile prod
curl -s -H "Authorization: Bearer $NORDLYS_API_KEY" http://api.nordlys.local/api/v1/shipments | jq '.[0]'
sudo systemctl restart nordlys-tracker
exit
