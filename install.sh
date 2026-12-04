#!/usr/bin/env bash
set -euo pipefail

# Node Specter — Installer for RHEL / AlmaLinux / Rocky Linux / Ubuntu / Debian
# Run as root: sudo bash install.sh

INSTALL_DIR="/opt/node-specter"
LOG_DIR="/var/log/node-specter"
SERVICE_NAME="nodespecter"

if [[ "${EUID}" -ne 0 ]]; then
    echo "Error: Please run this installer as root (e.g. sudo bash install.sh)." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "==> Choosing Python 3.11+ interpreter..."
PYTHON_BIN=""
for cand in python3.12 python3.11 python3; do
    if command -v "${cand}" >/dev/null 2>&1; then
        ver="$("${cand}" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
        major="${ver%%.*}"
        minor="${ver##*.}"
        if [[ "${major}" -ge 3 && "${minor}" -ge 11 ]]; then
            PYTHON_BIN="${cand}"
            break
        fi
    fi
done

if [[ -z "${PYTHON_BIN}" ]]; then
    echo "Error: Python 3.11 or higher is required." >&2
    exit 1
fi
echo "    Using: ${PYTHON_BIN} ($("${PYTHON_BIN}" --version))"

echo "==> Creating secure directories..."
install -d -m 0700 -o root -g root "${INSTALL_DIR}"
install -d -m 0700 -o root -g root "${LOG_DIR}"

echo "==> Copying Node Specter package..."
rm -rf "${INSTALL_DIR}/nodespecter"
cp -a "${SCRIPT_DIR}/nodespecter" "${INSTALL_DIR}/nodespecter"
cp -a "${SCRIPT_DIR}/requirements.txt" "${INSTALL_DIR}/requirements.txt"

if [[ ! -f "${INSTALL_DIR}/config.env" ]]; then
    cp "${SCRIPT_DIR}/config.env.example" "${INSTALL_DIR}/config.env"
    chmod 0600 "${INSTALL_DIR}/config.env"
    echo "    Created ${INSTALL_DIR}/config.env (chmod 0600) — remember to edit it!"
else
    chmod 0600 "${INSTALL_DIR}/config.env"
    echo "    Preserving existing ${INSTALL_DIR}/config.env."
fi

echo "==> Creating virtual environment and installing dependencies..."
if [[ ! -d "${INSTALL_DIR}/venv" ]]; then
    "${PYTHON_BIN}" -m venv "${INSTALL_DIR}/venv"
fi
"${INSTALL_DIR}/venv/bin/pip" install --upgrade pip >/dev/null
"${INSTALL_DIR}/venv/bin/pip" install -r "${INSTALL_DIR}/requirements.txt"

echo "==> Installing systemd unit and logrotate config..."
cp "${SCRIPT_DIR}/deploy/nodespecter.service" "/etc/systemd/system/${SERVICE_NAME}.service"
cp "${SCRIPT_DIR}/deploy/logrotate.conf" "/etc/logrotate.d/${SERVICE_NAME}"
chmod 0644 "/etc/systemd/system/${SERVICE_NAME}.service" "/etc/logrotate.d/${SERVICE_NAME}"

systemctl daemon-reload
systemctl enable "${SERVICE_NAME}.service"

if grep -q "YOUR_TELEGRAM_BOT_TOKEN_HERE" "${INSTALL_DIR}/config.env"; then
    echo ""
    echo "Installation complete!"
    echo "Next steps:"
    echo "  1. Edit ${INSTALL_DIR}/config.env with your BOT_TOKEN and ADMIN_CHAT_IDS"
    echo "  2. Start the bot: systemctl start ${SERVICE_NAME}"
    echo "  3. Check logs:    journalctl -u ${SERVICE_NAME} -f"
else
    systemctl restart "${SERVICE_NAME}.service"
    echo ""
    echo "Node Specter updated and restarted!"
    systemctl status "${SERVICE_NAME}.service" --no-pager -l | head -n 15
fi
