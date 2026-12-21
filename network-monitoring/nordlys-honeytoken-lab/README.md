# Nordlys honeytoken lab

**Universitat Politècnica de Catalunya (UPC) — Master in Cybersecurity**  
Group Project | Academic year 2026–2027

A honeytoken lab for a fictional freight company, Nordlys Logistics. Fake credentials, `.env` files, a database and an SSH jump host (Cowrie) are planted along an attacker's path in five levels of increasing difficulty. Any use of a honeytoken is caught by a collector service, logged with hostname and session transcript, and shown on a protected dashboard (optionally pushed to a Discord/Slack webhook). An attacker container with an attack script and a legitimate-traffic baseline shows the alerts firing with no false positives. Everything runs in Docker (Python, PostgreSQL, Caddy).

A local proof of concept: a fictional freight company (Nordlys Logistics) with honeytokens planted along an attacker's path, plus our own attacker container. Everything runs in Docker on one machine. The lab network has no internet access.

## Run it

```bash
python3 scripts/setup_secrets.py      # once: generate private operator/DB passwords
./scripts/build_cowrie_fs.sh          # once: builds Cowrie (pinned commit) + jumphost/fs.pickle
docker compose up -d --build
bash scripts/rotate_db_password.sh   # also upgrades an existing DB; preserves data
open http://127.0.0.1:8088/dashboard  # login: analyst; password: .secrets/dashboard_password
# full activity log: http://127.0.0.1:8088/activity  and  /sessions (transcripts)
docker compose exec attacker bash /opt/scripts/legit_traffic.sh 50   # baseline: expect 0 alerts
docker compose exec attacker bash /opt/scripts/attack.sh             # demo: expect ~7 alerts
docker compose logs -f collector      # alerts also stream here
```

Optional: `WEBHOOK_URL=https://discord.com/api/webhooks/... docker compose up -d` sends each alert to a chat channel. The collector needs internet access for that, which it has through the `mgmt` network.

Reset: `docker compose down -v` deletes the alerts and the Cowrie logs.

## Log access protection

Monitoring pages and exports (`/dashboard`, `/activity`, `/sessions`, `/activity.csv`,
`/activity.jsonl`) require HTTP Basic authentication. This also applies when an attacker
contacts `collector:8080` directly from the lab network. New routes are protected by
default; the bait endpoints (`/.env`, `/admin`, `/admin/`, `/api/...`, the old-env
decoy, and the extra reconnaissance endpoints) are public. The public `/admin` login
is a honeytoken, separate from the real `/dashboard` monitoring login.
Missing or empty monitoring credentials disable monitoring access (503), while bait
and log collection continue to work. Monitoring responses use `Cache-Control: no-store`.

Use the username `analyst` and the password stored in `.secrets/dashboard_password`.
The setup script generates two independent random passwords, preserves them on subsequent
runs, and sets private filesystem permissions. `.secrets/` is ignored by Git and is not
mounted into the attacker, website, or fake SSH filesystem. Compose mounts the secrets
only in the services that need them. Never put these operator secrets in the bait `.env`.

The PostgreSQL administrator password is also private: the old `lab-admin-only` password
would let an attacker bypass the read-only bait account and access database server files.
For existing databases, run `bash scripts/rotate_db_password.sh` after recreating the DB
container with the new Compose configuration. Setting `POSTGRES_PASSWORD_FILE` alone
does not change passwords in an existing volume. The rotation script preserves data and
disables statement logging for its session before changing the password.

Alerts and normalized activity remain local JSONL files in the collector's `alerts`
Docker volume, with owner-only file permissions (0600). Existing files are tightened on
collector startup. This volume is not mounted into any attacker-facing service. The
collector reads source log volumes read-only and exposes no HTTP edit/delete endpoint.
The bait DB account has SELECT access to the demo tables, not server-file access.

Quick checks after starting the lab:

```bash
# Both requests should return 401 without leaking log records:
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8088/activity.jsonl
docker compose exec attacker curl -s -o /dev/null -w '%{http_code}\n' http://collector:8080/dashboard

# This prompts for the private monitoring password and should return the activity export:
curl -u analyst http://127.0.0.1:8088/activity.jsonl

# Run the access-control/storage regression tests with collector dependencies installed:
python -m unittest discover -s tests -v
```

This protects logs against an attacker using the lab network and planted credentials.
The Docker host and Docker administrators remain trusted; these are not immutable logs
against host compromise. Services still own their raw logs. For internet deployment,
keep port 8088 bound to loopback and use an SSH tunnel to view monitoring, or provide
HTTPS and access restrictions in front of it. Basic credentials must not cross public HTTP.

## Full activity log

Besides the alerts, the collector records every attacker action in `/data/activity.jsonl`:

- **SSH (Cowrie):** connections, client software, every login attempt with username and password, every command, unknown commands, downloads/uploads, tunnel attempts, disconnects
- **Web (nginx JSON log):** every request with method, host, path, status and user agent
- **Database (Postgres JSON log):** connections, every SQL statement, SQL errors, disconnects
- **Alerts:** inline, right after the event that triggered them

Ways to view it:

| View | How |
|---|---|
| Filterable timeline | http://127.0.0.1:8088/activity (filter by source, IP, session, text) |
| Session transcripts | http://127.0.0.1:8088/sessions (every SSH/DB session, command by command) |
| Terminal | `docker compose exec collector python logview.py -f` (live), `-s ssh`, `--grep aws`, `--sessions` |
| Export | http://127.0.0.1:8088/activity.csv or `/activity.jsonl` |
| Keystroke replay of an SSH session | `docker compose exec jumphost /cowrie/cowrie-env/bin/python3 -m cowrie.scripts.playlog <ttylog path from the "recording" event>` |

## Honeytokens

| Token | Where | Alert |
|---|---|---|
| `.env` file | `http://www.nordlys.local/.env` | `web.env_file` |
| Admin login (level 1) | `/admin`, password `admin` / `admin` | `web.admin_login` |
| Internal API key | in `.env` and `.bash_history` | `api.honey_key_used` |
| SSH deploy credentials | in `.env`, used on the Cowrie jump host | `ssh.honey_credentials_used` |
| `~/.aws/credentials` | on the jump host | `ssh.bait_file_read` (+ CloudTrail, if you use a real honey IAM key) |
| `payment_cards_backup` table | Postgres | `db.honey_table_read` |
| Honey customer email | `customers` row 4 | Would fire if mail ever arrived (not demoable offline) |

## Status

- Log access protection: 12 regression tests passed in the collector image. Also checked in an isolated Docker network with nginx and Postgres 16: anonymous/bait-credential monitoring access and write attempts denied, operator views/exports available, DB server-file access denied for `app`, old admin password rejected after migration, existing DB data preserved, private log modes applied, web/DB alerts still collected, and rotated secrets absent from raw logs. SSH detection was checked with synthetic Cowrie events.
- Tested: the full activity log with a real Postgres JSON log plus Cowrie and nginx events in their real formats; the collector's bait routes and alert logic, Cowrie event handling with sample events, and the Postgres tripwire (one notification per query on the honey table, none on `customers`). Also tested: the filesystem patch, checked against Cowrie's source at commit `ce7cbcb` (default user `phil` removed, `deploy` and the bait files embedded).
- Not run end to end in Docker yet. If the jump host doesn't start, see the troubleshooting table in the project doc and `docker compose logs jumphost`.

# Internet deployment
Runs the same lab on a VPS. Public: Cowrie on port 22 and the website on 80/443 (through
Caddy, for HTTPS). Private: the dashboard (127.0.0.1:8088, SSH tunnel only), Postgres, and the
real SSH on port 49222.

Replace `203.0.113.10` with the server's IP.

## Files

| File | What it does |
|---|---|
| `docker-compose.prod.yml` | Used on top of `docker-compose.yml`. Publishes Cowrie on 22, adds Caddy on 80/443, disables the attacker container, gives `mgmt` a fixed subnet (172.31.0.0/24) and sets the public host in the leaked `.env`. |
| `Caddyfile` | Caddy gets a Let's Encrypt certificate for `SITE_ADDRESS` and proxies to nginx. |
| `.env.example` | Server settings. Copy to `.env`: `SITE_ADDRESS` (domain or `x-x-x-x.sslip.io`), `PUBLIC_HOST` (server IP), `WEBHOOK_URL` (optional, Discord). |
| `deploy/setup_server.sh` | One-time host setup, run as root: updates, admin account `opsadmin` (key login only), Docker, real sshd moved to 49222 (no root, no passwords), IPv6 off, egress filter as a systemd service. |
| `deploy/egress.sh` | Containers on `mgmt` can only open outbound connections on 53/80/443. Everything else is logged (`EGRESS-DROP`) and dropped. Uses the `DOCKER-USER` chain because UFW doesn't apply to Docker-published ports. |
| `deploy/daemon.json` | Caps container logs (3 x 50 MB) and disables Docker's userland proxy so Cowrie logs the attacker's real IP. |
| `deploy/backup.sh` | Run from a laptop. Copies the alerts, Cowrie and web log volumes off the server. |

Changes to the existing code:

- `collector/app.py`: the hosts in the fake `.env` come from `BAIT_APP_URL`, `BAIT_API_URL` and
  `BAIT_DEPLOY_HOST`. Without them it uses the lab names as before.
- `web/nginx.conf`: trusts `X-Forwarded-For` from Caddy (172.31.0.5) so logs and alerts show the
  attacker's IP, not Caddy's. No effect in the local lab.

## Steps

**Before:** run the lab locally once, and put a canarytoken (canarytokens.org, AWS keys) in
`jumphost/honeyfs/home/deploy/.aws/credentials`.

**Server:** Ubuntu 24.04, 2 vCPU / 4 GB, no IPv6, with everyone's SSH public keys. Cloud
firewall inbound: 22, 80, 443 from anywhere, 49222 from our IPs only.

```bash
scp -r deploy root@203.0.113.10:/root/deploy
ssh root@203.0.113.10 'bash /root/deploy/setup_server.sh'
ssh -p 49222 opsadmin@203.0.113.10      # test before closing the root session
```

**Deploy:**

```bash
git clone <repo url> /opt/ns-honelab && cd /opt/ns-honelab
cp .env.example .env && nano .env
python3 scripts/setup_secrets.py
./scripts/build_cowrie_fs.sh
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
bash scripts/rotate_db_password.sh
sudo systemctl restart honeylab-egress
```

Dashboard: `ssh -p 49222 -L 8088:127.0.0.1:8088 opsadmin@203.0.113.10`, then
http://127.0.0.1:8088/dashboard (`analyst`, password in `.secrets/dashboard_password`).

**Check from a laptop:**

- `nmap -Pn 203.0.113.10` shows only 22, 80, 443
- `https://<SITE_ADDRESS>/.env` raises an alert with your own IP (not 172.31.0.5)
- `ssh deploy@203.0.113.10` with the leaked password raises an alert
- On the server: `docker run --rm --network nordlys-honeylab_mgmt busybox nc -zv -w3 1.1.1.1 22`
  must fail (port 443 must work)

**While running:**

- Backup hourly from a laptop: `deploy/backup.sh opsadmin@203.0.113.10`
- Daily: `df -h`, the dashboard, `docker stats` (no container stuck at high CPU)
- If the provider sends an abuse email: stop the containers, then reply

**Teardown:**

```bash
deploy/backup.sh opsadmin@203.0.113.10
docker compose -f docker-compose.yml -f docker-compose.prod.yml down -v
```

Then delete the server and the canarytoken.


**Some notes on Endpoints in app.py**
So every endpoint accessed logs an alert so this might be a lot of noise.
Here is a list of auxiliar stuff we can filter out or things we can compare... if we feel.
- filter for/out "random_endpoint_accessed"
- how many "wp_content_uploads_accessed" vs "wp_post_vulnerability_attempted?"
- ^same but for "acme-challenge_accessed" vs "acme-challenge_bruteforce"
- filter for /api endpoint
- "web.admin_login"

we also prolly need to review if we want to distinguish between web. alerts vs others.
we can do a lil clean up there.