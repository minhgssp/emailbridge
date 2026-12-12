#!/usr/bin/env bash
# Idempotent root setup script for EmailBridge v4.3.0 on Ubuntu/Debian Linux.
# Review carefully before running with sudo. Contains zero hardcoded secrets.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_PATH="/usr/local/bin/emailbridge"
ETC_DIR="/etc/emailbridge"
DATA_DIR="/var/lib/emailbridge"
STAGE_DIR="${DATA_DIR}/.backup_stage"
UPLOADS_DIR="${DATA_DIR}/.draft_uploads"
BACKUP_DIR="/var/backups/emailbridge"
SYSTEMD_DIR="/etc/systemd/system"
SERVICE_USER="emailbridge"
SERVICE_GROUP="tailscale"

if [[ "${EUID}" -ne 0 ]]; then
  echo "error: this script must be run as root (e.g. sudo bash $0)" >&2
  exit 1
fi

if ! getent group "${SERVICE_GROUP}" >/dev/null 2>&1; then
  groupadd --system "${SERVICE_GROUP}"
fi

if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
  useradd \
    --system \
    --gid "${SERVICE_GROUP}" \
    --home-dir "${DATA_DIR}" \
    --shell /usr/sbin/nologin \
    "${SERVICE_USER}"
else
  usermod -g "${SERVICE_GROUP}" -d "${DATA_DIR}" -s /usr/sbin/nologin "${SERVICE_USER}"
fi

install -d -o root -g "${SERVICE_GROUP}" -m 0750 "${ETC_DIR}"
install -d -o "${SERVICE_USER}" -g "${SERVICE_GROUP}" -m 0700 "${DATA_DIR}"
install -d -o "${SERVICE_USER}" -g "${SERVICE_GROUP}" -m 0700 "${STAGE_DIR}"
install -d -o "${SERVICE_USER}" -g "${SERVICE_GROUP}" -m 0700 "${UPLOADS_DIR}"
install -d -o "${SERVICE_USER}" -g "${SERVICE_GROUP}" -m 0700 "${BACKUP_DIR}"

if [[ -f "${SCRIPT_DIR}/emailbridge" ]]; then
  install -o root -g root -m 0755 "${SCRIPT_DIR}/emailbridge" "${BIN_PATH}"
elif [[ ! -x "${BIN_PATH}" ]]; then
  echo "warning: ${BIN_PATH} not found; copy compiled emailbridge binary to ${BIN_PATH} (0755)" >&2
fi

install -o root -g root -m 0644 "${SCRIPT_DIR}/emailbridge.service" "${SYSTEMD_DIR}/emailbridge.service"
install -o root -g root -m 0644 "${SCRIPT_DIR}/emailbridge-backup.service" "${SYSTEMD_DIR}/emailbridge-backup.service"
install -o root -g root -m 0644 "${SCRIPT_DIR}/emailbridge-backup.timer" "${SYSTEMD_DIR}/emailbridge-backup.timer"

if [[ ! -f "${ETC_DIR}/backup.env" ]]; then
  cat <<'EOF' > "${ETC_DIR}/backup.env"
# Optional offsite encrypted backup target (*.enc only)
# EMAILBRIDGE_RSYNC_TARGET=user@backup-host.tailnet:/var/backups/emailbridge
EOF
  chown root:tailscale "${ETC_DIR}/backup.env"
  chmod 0640 "${ETC_DIR}/backup.env"
fi

if [[ -f "${ETC_DIR}/master.key" ]]; then
  chown root:root "${ETC_DIR}/master.key"
  chmod 0400 "${ETC_DIR}/master.key"
fi

systemctl daemon-reload

if [[ -f "${ETC_DIR}/master.key" && -f "${DATA_DIR}/credential_vault.enc" ]]; then
  chown -R "${SERVICE_USER}:${SERVICE_GROUP}" "${DATA_DIR}"
  chmod 0700 "${DATA_DIR}" "${DATA_DIR}/.backup_stage" "${UPLOADS_DIR}"
  chmod 0600 "${DATA_DIR}/credential_vault.enc"
  systemctl enable --now emailbridge.service emailbridge-backup.timer
  echo "ok: emailbridge.service and emailbridge-backup.timer enabled and active"
else
  cat <<'EOF'
next steps (secrets not yet initialized):
  1. Run inside interactive bash:
     IFS= read -rsp "Passphrase: " EMAILBRIDGE_CEO_PASSPHRASE; echo
     IFS= read -rp  "GOOGLE_CLIENT_ID: " GOOGLE_CLIENT_ID
     IFS= read -rsp "GOOGLE_CLIENT_SECRET: " GOOGLE_CLIENT_SECRET; echo
     export EMAILBRIDGE_CEO_PASSPHRASE GOOGLE_CLIENT_ID GOOGLE_CLIENT_SECRET
     sudo --preserve-env=EMAILBRIDGE_CEO_PASSPHRASE,GOOGLE_CLIENT_ID,GOOGLE_CLIENT_SECRET \
       /usr/local/bin/emailbridge init-vault --tailscale-user <ceo@tailnet> --allowed-origin https://<your-tailscale-host>.ts.net:7840
     unset EMAILBRIDGE_CEO_PASSPHRASE GOOGLE_CLIENT_ID GOOGLE_CLIENT_SECRET
  2. Set ownership & permissions BEFORE starting service:
     sudo chown -R emailbridge:tailscale /var/lib/emailbridge
     sudo chmod 0700 /var/lib/emailbridge /var/lib/emailbridge/.backup_stage /var/lib/emailbridge/.draft_uploads
     sudo chmod 0600 /var/lib/emailbridge/credential_vault.enc
     sudo chown root:root /etc/emailbridge/master.key && sudo chmod 0400 /etc/emailbridge/master.key
  3. Enable & start: sudo systemctl enable --now emailbridge.service emailbridge-backup.timer
  4. Proxy:          sudo bash tailscale_serve.sh
EOF
fi
