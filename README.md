<div align="center">

<img src="assets/nodespecter_welcome_640x360.png" alt="Node Specter Banner" width="640" />

# Node Specter

*A silent specter watching your infrastructure from the shadows.*

**NodeSpecter** monitors your servers, hunts downtime, tracks uptime, and sends instant alerts before issues turn critical — directly from a structured, glass-only Telegram Bot UI powered by Telegram Premium Custom Emojis and colored inline buttons.

> *Always watching. Always alert. Your servers never go dark alone.*

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-10B981?style=flat-square)](LICENSE)
[![Telegram Bot API](https://img.shields.io/badge/Telegram-Bot%20API%20%7C%20PTB%2021-26A5E4?style=flat-square&logo=telegram&logoColor=white)](https://python-telegram-bot.org/)
[![CI](https://github.com/ArianPashae/NodeSpecter/actions/workflows/ci.yml/badge.svg)](https://github.com/ArianPashae/NodeSpecter/actions/workflows/ci.yml)

</div>

---

## Features

### Real-Time Infrastructure Watchdogs
- **CPU Load, RAM, Swap & Disk Usage:** Hysteresis-based warning/critical evaluation with alert cooldowns (`config.env`) and automatic recovery notifications.
- **NVMe Health & Temperature:** Auto-detects `/dev/nvme*` devices and reads `smartctl` temperature and wear levels.
- **Critical Service Supervisor:** Watches Linux, LiteSpeed, MariaDB, CloudLinux DB Governor, Redis, CSF/LFD, Imunify360, Exim, Dovecot, PowerDNS, Pure-FTPd, cPHulk, OpenSSH, and more — with recovery alerts and allowlisted safe restarts.
- **SSH & WHM/cPanel Login Alerts:** Real-time detection of accepted SSH logins (`/var/log/secure`) and WHM/cPanel root sessions (`/usr/local/cpanel/logs/session_log`), complete with source IP and geolocation lookup.
- **Mail Queue & Malware Watchdogs:** Tracks Exim queue bursts and Imunify360 malware events.

### Server Telemetry & Diagnostics
- **cPanel & CloudLinux Browser:** Inspects all hosted cPanel accounts, package/disk usage, CloudLinux LVE faults, and top heavy users.
- **HTTP 500/503 Error Analyzer:** Tails web server error logs to surface recent error spikes and affected vhosts.
- **Database & Process Inspector:** Shows MariaDB `SHOW PROCESSLIST`, Redis stats, and top CPU/RAM Linux processes, plus safe targeted query kill actions.
- **Backup & SSL Audits:** Checks local DB backup directories, optional external FTPS backups (`lftp`), and local/external SSL certificate expiry.

### Firewall & Uptime Management
- **CSF / LFD Firewall Control:** Inspect IPs (GeoIP + CSF/cPHulk state), allow/unblock IPs, or ban abusive IPs — protected by strict IPv4/IPv6 validation, self-IP protection, and an SSH anti-lockout guard.
- **HTTP/HTTPS Site Uptime Monitor:** Add custom sites or import server domains from Telegram. Built-in DNS/SSRF filtering blocks private, loopback, link-local, and metadata IP ranges.

### Hardened Multi-Admin Bot UI
- **Glass-Only Navigation:** Clean structured inline menus with Telegram Bot API colored buttons (`primary`, `success`, `danger`) and Premium `<tg-emoji>` icons.
- **Role-Based Access Control (RBAC):** Three roles persisted in SQLite (`superadmin`, `operator`, `viewer`), where destructive or firewall actions require `operator` or `superadmin`, and admin management is restricted to `superadmin`.
- **Encrypted Config & WAL Audit Trail:** All admin actions are logged in SQLite (`WAL` mode, `0600` permissions); zero shell interpolation in subprocess calls (`exec_utils.run_cmd`).

---

## Architecture & Security Model

```text
nodespecter/
├── config.py       # Typed env loader, auto-detected host IPs/NVMe, allowlists
├── db.py           # SQLite WAL store: alerts, snapshots, RBAC admins, sites, audit log
├── icons.py        # Telegram Premium custom emoji map & colored InlineKeyboardButton builder
├── exec_utils.py   # Subprocess runner without shell=True + HTML-safe message splitter
├── actions.py      # Validated IP/cPanel/URL inputs, SSRF guard, anti-lockout firewall & service ops
├── collectors.py   # Linux, cPanel/WHM, CloudLinux, CSF, MariaDB, Exim, Redis & SSL telemetry
├── watchers.py     # Async background watchdogs (metrics, services, SSH/WHM logins, sites, daily report)
├── bot_ui.py       # Glass-only Telegram UI handlers, RBAC guards & interactive flows
└── main.py         # Lockfile guard, logging & python-telegram-bot v21 entrypoint
```

Key security guarantees:
- **Zero hardcoded credentials:** Tokens, chat IDs, private IPs, paths, and FTPS secrets live strictly in `config.env` (`chmod 0600`).
- **No `shell=True` execution:** All system commands run via `asyncio.create_subprocess_exec` with argument arrays and strict timeouts.
- **Strict input validation:** Public IP checks block bogons and the host's own IPs (`SERVER_OWN_IPS` + auto-detected NICs); SSH login IP anti-lockout prevents banning the operator's active IP; domain monitoring rejects internal/private targets (SSRF prevention).
- **Allowlisted service restarts:** Only pre-approved service names in `RESTARTABLE_SERVICES` can be restarted via Telegram.

---

## Quick Installation

Designed for RHEL-family servers (**AlmaLinux / Rocky Linux 8/9**, commonly with WHM/cPanel) as well as standard Ubuntu/Debian Linux servers running **Python 3.11+**.

```bash
git clone https://github.com/ArianPashae/NodeSpecter.git
cd NodeSpecter
sudo bash install.sh
```

Then configure your secrets and start the service:

```bash
sudo nano /opt/node-specter/config.env
sudo systemctl start nodespecter
sudo journalctl -u nodespecter -f
```

### Telegram Profile Setup (`@BotFather`)

Ready-to-use branding assets are included in `assets/`:
- **Avatar:** [`assets/nodespecter_avatar.jpg`](assets/nodespecter_avatar.jpg)
- **Welcome Photo (`640x360`):** [`assets/nodespecter_welcome_640x360.png`](assets/nodespecter_welcome_640x360.png)

Suggested `@BotFather` text:
- **About (Bio):**
  `Always watching. Always alert. Your servers never go dark alone.`
- **Description:**
  `A silent specter watching your infrastructure from the shadows. NodeSpecter monitors your servers, hunts downtime, tracks uptime, and sends instant alerts before issues turn critical.`

---

## Configuration Reference

See [`config.env.example`](config.env.example) for the complete template.

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `BOT_TOKEN` | Yes | — | Telegram bot token from `@BotFather` |
| `ADMIN_CHAT_IDS` | Yes | — | Comma-separated bootstrap owner Telegram numeric user IDs |
| `HOST_LABEL` | No | System hostname | Friendly host title shown in panel headers |
| `SERVER_OWN_IPS` | No | Auto-detected | Extra public/NAT IPs protected from accidental ban |
| `NVME_DEVICES` | No | Auto-detected | Comma-separated `/dev/nvme*` devices for SMART checks |
| `DB_PATH` | No | `/opt/node-specter/state.db` | SQLite database file path |
| `DBBACKUP_DIR` | No | `/backup/dbbackup` | Directory inspected by backup health checks |
| `DBBACKUP_SCRIPT` | No | Empty | Optional script triggered by the manual backup action |
| `REDIS_PASS_FILE` | No | `/root/.redis_auth_pass` | File containing Redis `AUTH` password if protected |
| `WEB_ERROR_LOG` | No | Auto-detected | Path to Apache/LiteSpeed error log |
| `FTPS_HOST` / `PORT` / `USER` / `PASS` | No | Empty | Optional remote FTPS storage check via `lftp` |
| `DAILY_REPORT_HOUR_TEHRAN` / `MINUTE` | No | `9` / `0` | Daily digest time (`Asia/Tehran`) |
| `ALERT_COOLDOWN_SEC` | No | `1800` | Seconds between repeated identical alerts |

---

## Admin Roles (RBAC)

| Role | View Telemetry & Logs | Control Services / CSF / Sites / Kills | Manage Admins |
| --- | --- | --- | --- |
| `viewer` | Yes | No | No |
| `operator` | Yes | Yes | No |
| `superadmin` | Yes | Yes | Yes |

Bootstrap users listed in `ADMIN_CHAT_IDS` are automatically recognized with the `superadmin` role on startup.

---

## Development & Tests

Run the unit test suite locally:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m compileall -q nodespecter tests
python -m unittest discover -s tests -v
```

---

## License

Released under the [MIT License](LICENSE).
