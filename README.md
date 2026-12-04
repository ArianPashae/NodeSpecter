<div align="center">

<img src="assets/nodespecter_welcome_640x360.png" alt="Node Specter" width="640" />

<h1>Node Specter</h1>

<p>
  <strong>A silent specter watching your infrastructure from the shadows.</strong><br />
  Lightweight Telegram monitoring and ops daemon for Linux and WHM/cPanel servers.
</p>

<p>
  <a href="#install">Install</a> ·
  <a href="#bot-controls">Bot Controls</a> ·
  <a href="#how-it-works">How It Works</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#security-notes">Security Notes</a>
</p>

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-10B981?style=flat-square)](LICENSE)
[![CI](https://github.com/ArianPashae/NodeSpecter/actions/workflows/ci.yml/badge.svg)](https://github.com/ArianPashae/NodeSpecter/actions/workflows/ci.yml)

</div>

---

Most server monitors either make you maintain Prometheus, Grafana, and exporters on another machine just to get a disk warning, or send noisy pings without giving you a way to check what actually broke.

I wanted a single Python process running directly on the host that watches system health, WHM/cPanel, LiteSpeed, CloudLinux LVE, Exim, MariaDB, CSF, and Imunify360, then lets me inspect and fix problems from Telegram without pulling out a laptop to SSH in at 3 AM.

> Bot interface strings and Jalali timestamps (`Asia/Tehran`) are written in Persian. Everything in the backend uses standard Linux/WHM tooling and colored Telegram Bot API inline buttons (`primary`, `success`, `danger`) with Telegram Premium `<tg-emoji>` icons.

---

## What It Watches and Controls

### Background Watchdogs
- **Resources with hysteresis:** Tracks CPU load relative to core count, RAM, swap, and root/backup mount usage. Triggers on threshold crossings, escalates from `warn` to `crit`, obeys a cooldown timer, and sends recovery alerts once usage drops back down.
- **17 Core Services:** Monitors `lshttpd`, `mariadb`, `db_governor`, `redis`, `csf`, `lfd`, `imunify360`, `exim`, `dovecot`, `spamd`, `pdns`, `pure-ftpd`, `cphulkd`, `tailwatchd`, `queueprocd`, `crond`, and `sshd` via `systemctl`.
- **SSH & WHM Login Alerts:** Tails `/var/log/secure` for accepted SSH logins and `/usr/local/cpanel/logs/session_log` for new `[whostmgrd]` sessions, enriching alerts with IP info.
- **HTTP Uptime Checks:** Polls saved domains asynchronously, tracks failure streaks, alerts when a site drops or returns 5xx/errors, and supports importing hosted domains straight from cPanel.
- **Exim, Imunify360 & Daily Digest:** Alerts on mail queue bursts and Imunify360 malware events, and pushes a scheduled daily 24h summary to admins.

### Interactive Diagnostics & Quick Actions
- **cPanel & CloudLinux LVE:** Browse hosted cPanel accounts (disk/package info) and list top `1h` / `24h` LVE fault offenders (`EP`, `PMem`, `Nproc`).
- **Web 500/503 Spike Analyzer:** Parses Apache/LiteSpeed error logs alongside current connections to highlight offending IPs and domains.
- **MariaDB & Redis:** View active queries (`SHOW PROCESSLIST`), Redis memory/hit stats, and safely kill stuck SQL query IDs from Telegram.
- **CSF Firewall & Anti-Lockout:** Inspect an IP across CSF (`csf -g`) and Imunify360 local lists, unblock/allow (`/allow`), or ban abusive IPs (`/ban`). Blocks self-IPs, loopback/private ranges, and any IP matching a recent SSH login in `/var/log/secure`.
- **Disk, NVMe SMART & Backups:** Reads `/dev/nvme*` health with `smartctl`, audits local database dump directories (`DBBACKUP_DIR`), optionally triggers a configured backup script (`DBBACKUP_SCRIPT`), and checks external FTPS backups via `lftp`.
- **SSL Audit:** Checks expiration dates on local/monitored domains and flags certs nearing expiry.

---

## Dashboard Preview

Every view stays inside an editable Telegram inline card instead of spamming chat history with reply keyboards:

```text
👑 Node Specter — مانیتورینگ و مدیریت سرور
🖥 server.example.com  •  ⏱ 1405/09/13 - 09:00
──────────────
⚙️ سرویس‌ها:  🟢 همهٔ 17 سرویس فعال
🚀 آپتایم سرور:  42 روز و 6 ساعت و 18 دقیقه

💻 پردازنده و حافظه:
  • پردازنده: 14.2%  |  Load: 1.84 / 1.62 (16 هسته)
  • حافظه RAM: 🟢 ▓▓▓▓▓░░░░░ 48.3%
    مصرف‌شده: 30.12 GB از 62.40 GB

🗂 فضا، ترافیک وب و پایش‌ها:
  • دیسک اصلی (/): 61.4%  •  420.80 GB آزاد
  • وب‌سرور LiteSpeed: 184 req/s  •  SSL: 92
  • صف ایمیل Exim: 4  |  پایش سایت‌ها: 🟢 همهٔ 12 سایت آنلاین
  • سطح دسترسی: سوپرادمین

┌──────────────────────────┬──────────────────────────┐
│ 📊 منابع و شبکه         │ ⚙️ سرویس‌ها و وب         │  [primary]
├──────────────────────────┼──────────────────────────┤
│ 🔥 پرمصرف‌ها (LVE)       │ 💻 دیتابیس و ردیس        │  [success]
├──────────────────────────┼──────────────────────────┤
│ 🌐 پایش سایت‌ها          │ 🚨 تحلیل ترافیک و خطا    │  [primary / danger]
├──────────────────────────┼──────────────────────────┤
│ 🧱 امنیت و فایروال       │ 🦠 پایش بدافزار          │  [danger]
├──────────────────────────┼──────────────────────────┤
│ 🗂 دیسک و NVMe          │ 📂 پشتیبان‌گیری           │  [primary]
├──────────────────────────┼──────────────────────────┤
│ ✉️ صف ایمیل Exim         │ 🔒 گواهی‌های SSL         │  [primary]
├──────────────────────────┼──────────────────────────┤
│ 👤 بررسی اکانت cPanel    │ ⚡ کنترل سریع            │  [primary / success]
├──────────────────────────┼──────────────────────────┤
│ 🔔 تنظیمات و دسترسی‌ها   │ 🔄 بروزرسانی             │  [primary]
└──────────────────────────┴──────────────────────────┘
```

---

## How It Works

```mermaid
flowchart LR
    T[Telegram Private Chat] <-->|PTB v21 Polling| UI[bot_ui.py + icons.py]
    UI -->|Role Check| DB[(SQLite WAL state.db)]
    UI -->|Validated Ops| ACT[actions.py]
    W[watchers.py] -->|Cooldown & Recovery| DB
    W -->|Telemetry & Logs| COL[collectors.py]
    COL -->|create_subprocess_exec| SYS[Linux / WHM / CSF / LVE / MariaDB]
    ACT -->|IP, SSRF & Allowlist Guards| SYS
    W -->|Alerts & Daily Digest| T
```

### Layout
```text
nodespecter/
├── config.py       # Env loader, local NIC & /dev/nvme* discovery, service allowlist
├── db.py           # SQLite WAL state: alerts, 7d snapshots, RBAC admins, sites, audit log
├── icons.py        # Telegram Premium custom emoji map + colored InlineKeyboardButton helper
├── exec_utils.py   # Subprocess wrapper (no shell=True), Jalali time, HTML tag-safe splitter
├── actions.py      # Public IP, SSH anti-lockout, cPanel username, SSRF URL & firewall ops
├── collectors.py   # psutil, systemctl, LVE, LiteSpeed, MySQL/Redis, SMART, SSL, log parsers
├── watchers.py     # Async watchdog loops, real-time log tailers, daily digest builder
├── bot_ui.py       # Private-chat auth, glass menus, pagination & interactive text flows
└── main.py         # Rotating logger, startup broadcast & polling lifecycle
```

---

## Install

Built and tested on **AlmaLinux / Rocky Linux 8 & 9** (with WHM/cPanel, LiteSpeed, CloudLinux, CSF, Imunify360) and works on standard Debian/Ubuntu Linux servers running **Python 3.11+**.

```bash
git clone https://github.com/ArianPashae/NodeSpecter.git
cd NodeSpecter
sudo bash install.sh
```

Edit `/opt/node-specter/config.env` (`chmod 600`), add your `BOT_TOKEN` and `ADMIN_CHAT_IDS`, then start the unit:

```bash
sudo nano /opt/node-specter/config.env
sudo systemctl start nodespecter
sudo journalctl -u nodespecter -f
```

<details>
<summary>What <code>install.sh</code> sets up</summary>

1. Finds Python `3.11+` and creates an isolated virtualenv at `/opt/node-specter/venv`.
2. Creates `/opt/node-specter` and `/var/log/node-specter` owned by `root:root` with mode `0700`.
3. Copies `nodespecter/` and initializes `/opt/node-specter/config.env` (`0600`) if missing.
4. Installs [`deploy/nodespecter.service`](deploy/nodespecter.service) (`UMask=0077`, auto-restart) and [`deploy/logrotate.conf`](deploy/logrotate.conf) (`14` daily rotations).

</details>

---

## Bot Controls

| Command | Action | Minimum Role |
| --- | --- | --- |
| `/start`, `/menu` | Open main dashboard | `viewer` |
| `/status` | CPU, RAM, swap, network & top processes | `viewer` |
| `/services` | Service health & LiteSpeed live stats | `viewer` |
| `/top` | Top CloudLinux LVE accounts (`1h` / `24h`) | `viewer` |
| `/user [username]` | List or inspect cPanel accounts | `viewer` |
| `/sites`, `/addsite <domain>` | View uptime monitor / add target | `viewer` / `operator` |
| `/analyze` | Web connection & HTTP 500/503 spike breakdown | `viewer` |
| `/db` | MariaDB processlist & Redis stats | `viewer` |
| `/disk` | Disk mounts & NVMe SMART health | `viewer` |
| `/backup`, `/ssl` | Backup health & SSL certificate expiry | `viewer` |
| `/malware` | Recent Imunify360 detections | `viewer` |
| `/report` | Trigger immediate daily digest | `viewer` |
| `/checkip <ip>` | Check IP in CSF & Imunify360 | `viewer` |
| `/allow <ip>`, `/ban <ip>`, `/unban <ip>` | Manage IP rules in CSF firewall | `operator` |
| `/mute <min>`, `/unmute` | Silence or resume non-critical alerts | `operator` |

### Access Control (RBAC)

Users listed in `ADMIN_CHAT_IDS` start as `superadmin`. Additional operators and read-only observers can be managed from the Settings menu inside Telegram and stored in SQLite:

- `viewer` can inspect telemetry, logs, reports, and IP lookups.
- `operator` adds service restarts (`RESTARTABLE_SERVICES`), CSF IP actions, Exim queue actions, site monitor changes, SQL query kills, and alert muting.
- `superadmin` has full control plus adding/removing bot admins and viewing the audit trail.

---

## Configuration

See [`config.env.example`](config.env.example) for the complete annotated template.

| Key | Required | Default | Notes |
| --- | --- | --- | --- |
| `BOT_TOKEN` | Yes | - | Token from `@BotFather` |
| `ADMIN_CHAT_IDS` | Yes | - | Comma-separated numeric Telegram user IDs |
| `HOST_LABEL` | No | `socket.gethostname()` | Label shown in dashboard headers & alerts |
| `SERVER_OWN_IPS` | No | Auto-detected NIC IPs | Extra public/NAT IPs excluded from bans |
| `NVME_DEVICES` | No | Auto-detected `/dev/nvme*` | Comma-separated paths for `smartctl` |
| `DB_PATH` | No | `/opt/node-specter/state.db` | SQLite WAL file path |
| `DBBACKUP_DIR` | No | `/backup/dbbackup` | Local DB dump folder |
| `DBBACKUP_SCRIPT` | No | Empty | Optional script called by manual backup button |
| `REDIS_PASS_FILE` | No | `/root/.redis_auth_pass` | Auth file read before querying Redis `INFO` |
| `WEB_ERROR_LOG` | No | Auto-detected | Overrides Apache/LiteSpeed error log path |
| `FTPS_HOST`, `PORT`, `USER`, `PASS` | No | Empty | Enables remote FTPS backup audit via `lftp` |
| `DAILY_REPORT_HOUR_TEHRAN`, `MINUTE` | No | `9`, `0` | Daily digest schedule (`Asia/Tehran`) |
| `ALERT_COOLDOWN_SEC` | No | `1800` | Minimum interval before repeating the same alert |

---

## `@BotFather` Branding Assets

Ready-made branding files live in [`assets/`](assets/):

<table>
  <tr>
    <td align="center"><img src="assets/nodespecter_avatar.jpg" width="96" alt="Avatar" /><br /><code>assets/nodespecter_avatar.jpg</code></td>
    <td>
      <strong>About (Bio):</strong><br />
      <code>Always watching. Always alert. Your servers never go dark alone.</code><br /><br />
      <strong>Description:</strong><br />
      <code>A silent specter watching your infrastructure from the shadows. NodeSpecter monitors your servers, hunts downtime, tracks uptime, and sends instant alerts before issues turn critical.</code>
    </td>
  </tr>
</table>

Welcome banner for `/setdescription` pic: [`assets/nodespecter_welcome_640x360.png`](assets/nodespecter_welcome_640x360.png) (`640x360`).

---

## Security Notes

Because the bot manages systemd services, `csf`, `smartctl`, and `/var/log/secure`, it runs as root under systemd (`UMask=0077`). Safeguards in code:

- **Private chats only:** Group/channel messages and unknown user IDs are ignored before dispatching handlers.
- **No shell execution:** Commands run via `asyncio.create_subprocess_exec` with argument lists and strict timeouts (`exec_utils.run_cmd`).
- **Allowlisted restarts:** Only services declared in `RESTARTABLE_SERVICES` (`nodespecter/config.py`) can be restarted remotely.
- **Anti-lockout firewall checks:** Rejects private/loopback/link-local ranges, refuses to ban `SERVER_OWN_IPS`, and verifies `/var/log/secure` before running `csf -d`.
- **SSRF filtering on uptime URLs:** Resolves DNS and rejects private/loopback/link-local targets or URLs with embedded credentials before saving a site.

More details in [`SECURITY.md`](SECURITY.md).

---

## Troubleshooting & Notes

- **Missing WHM/cPanel or CloudLinux tools:** On a plain Linux host without WHM, LVE, Exim, or Imunify360, those specific collectors return unavailable/empty sections without crashing the daemon.
- **Only run one instance per token:** Running a second copy with the same `BOT_TOKEN` will cause Telegram `Conflict: terminated by other getUpdates request` errors.
- **Timezones on minimal OS/Windows:** `tzdata` is listed in `requirements.txt` and `config.py` falls back to fixed `+03:30` if OS zoneinfo files are absent.

## Development & Tests

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m compileall -q nodespecter tests
python -m unittest discover -s tests -v
```

Licensed under the [MIT License](LICENSE).
