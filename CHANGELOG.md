# Changelog

## v2.0.0

- Async background watchdogs for CPU/RAM/Swap/Disk, 17 core Linux/WHM services, NVMe SMART health, Exim queue spikes, Imunify360 malware events, SSH logins (`/var/log/secure`), and WHM root sessions (`session_log`).
- HTTP/HTTPS site uptime monitoring with SSRF filtering and cPanel domain picker.
- CSF/LFD and cPHulk IP inspection, allow/unblock, ban/unban, and active SSH anti-lockout guard.
- MariaDB `SHOW PROCESSLIST` viewer, targeted query kill, and Redis stats.
- Three-tier RBAC (`superadmin`, `operator`, `viewer`), SQLite WAL state + audit log, Telegram Premium custom emojis, and colored inline buttons.
- Public open-source release with example env template, systemd unit, logrotate rule, installer script, and offline unit tests.
