#!/usr/bin/env bash
# One-time setup of a fresh Ubuntu 24.04 VPS, run as root.
# Keep the root session open until ssh -p 49222 opsadmin@<ip> works.
set -euo pipefail

ADMIN_USER=${ADMIN_USER:-opsadmin}
SSH_PORT=${SSH_PORT:-49222}
KEYS_FILE=${KEYS_FILE:-/root/.ssh/authorized_keys}
REPO_DIR=${REPO_DIR:-/opt/ns-honelab}
HERE=$(cd "$(dirname "$0")" && pwd)

log() { printf '\n==> %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root"
. /etc/os-release
[ "${ID:-}" = ubuntu ] || die "written for Ubuntu (found ${ID:-unknown})"
[ -s "$KEYS_FILE" ] || die "no SSH public keys in $KEYS_FILE"
[ -f "$HERE/daemon.json" ] || die "deploy/daemon.json not found"
[ -f "$HERE/egress.sh" ] || die "deploy/egress.sh not found"

log "system update"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get -yq full-upgrade
apt-get -yq install unattended-upgrades ca-certificates curl git jq iptables
dpkg-reconfigure -f noninteractive unattended-upgrades

log "admin account $ADMIN_USER"
if ! id "$ADMIN_USER" >/dev/null 2>&1; then
    adduser --disabled-password --gecos "" "$ADMIN_USER"
fi
install -d -m 700 -o "$ADMIN_USER" -g "$ADMIN_USER" "/home/$ADMIN_USER/.ssh"
install -m 600 -o "$ADMIN_USER" -g "$ADMIN_USER" "$KEYS_FILE" "/home/$ADMIN_USER/.ssh/authorized_keys"
usermod -aG sudo "$ADMIN_USER"
echo "$ADMIN_USER ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/90-honeylab-admin
chmod 440 /etc/sudoers.d/90-honeylab-admin
visudo -cf /etc/sudoers.d/90-honeylab-admin >/dev/null

log "docker"
if ! command -v docker >/dev/null 2>&1; then
    curl -fsSL https://get.docker.com | sh
fi
install -m 644 "$HERE/daemon.json" /etc/docker/daemon.json
systemctl restart docker
usermod -aG docker "$ADMIN_USER"
docker compose version

log "sshd on port $SSH_PORT"
cat > /etc/ssh/sshd_config.d/99-honeylab.conf <<EOF
Port $SSH_PORT
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowUsers $ADMIN_USER
MaxAuthTries 3
X11Forwarding no
EOF
sshd -t || die "sshd config test failed"
systemctl daemon-reload

# Ubuntu 22.10+ (incl. 24.04) runs SSH via socket activation (ssh.socket).
# While the socket owns the listener, the Port directive in sshd_config is
# ignored and the port comes from ListenStream (22). Disable the socket and
# run sshd standalone so our Port setting takes effect. Disabling the socket
# stops new connections on 22 but does NOT kill this already-open session.
if systemctl is-enabled ssh.socket >/dev/null 2>&1; then
    systemctl disable --now ssh.socket
fi
systemctl enable ssh >/dev/null 2>&1 || true
systemctl restart ssh
sleep 1

# Verify the EFFECTIVE merged config (sshd -t only checks syntax). On AWS,
# /etc/ssh/sshd_config.d/50-cloud-init.conf sorts before ours and, with
# first-value-wins, can silently re-enable passwords. This is the real admin
# door (port 49222), not the Cowrie honeypot on 22 — it must stay keys-only.
eff=$(sshd -T 2>/dev/null)
echo "$eff" | grep -qx "passwordauthentication no" || die "password auth still enabled (check /etc/ssh/sshd_config.d/50-cloud-init.conf)"
echo "$eff" | grep -qx "permitrootlogin no"        || die "root login still permitted"
echo "$eff" | grep -q  "^port $SSH_PORT\$"          || die "effective Port is not $SSH_PORT"

ss -tlnp | grep -q ":$SSH_PORT " || die "sshd is not listening on $SSH_PORT"
if ss -tlnp | grep -E ':22 ' | grep -q sshd; then
    die "sshd still holds port 22"
fi

log "disable ipv6"
cat > /etc/sysctl.d/99-honeylab-noipv6.conf <<'EOF'
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
EOF
sysctl -q --system

log "egress filter"
install -d -m 755 "$REPO_DIR"
chown "$ADMIN_USER:$ADMIN_USER" "$REPO_DIR"
install -m 755 "$HERE/egress.sh" /usr/local/sbin/honeylab-egress.sh
cat > /etc/systemd/system/honeylab-egress.service <<'EOF'
[Unit]
Description=Honeylab egress filter
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
ExecStartPre=/bin/sleep 20
ExecStart=/usr/local/sbin/honeylab-egress.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable honeylab-egress.service >/dev/null
/usr/local/sbin/honeylab-egress.sh >/dev/null

echo
echo "Done. Test from a new terminal: ssh -p $SSH_PORT $ADMIN_USER@<server-ip>"