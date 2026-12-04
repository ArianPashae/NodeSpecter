# Security Policy

## Scope & Privilege Model

Node Specter queries system tools (`csf`, `lfd`, `smartctl`, `imunify360-agent`, `lveinfo`), tails root-owned logs (`/var/log/secure`, `/usr/local/cpanel/logs/session_log`), and manages `systemd` services, so the daemon normally runs as `root` with `UMask=0077`.

Because it holds root privileges, access to the bot is locked down across several layers:

- **Private chats only:** Group, supergroup, and channel messages are dropped before role resolution.
- **Role-based access (`superadmin` / `operator` / `viewer`):** Unknown Telegram user IDs are ignored and logged; `viewer` accounts cannot restart services, kill DB queries, or touch firewall rules.
- **No shell interpolation:** External commands execute via `asyncio.create_subprocess_exec` with argument arrays and timeouts.
- **Anti-lockout & SSRF guards:** Public IP validation rejects loopback/private/link-local ranges and the server's own NIC/configured IPs before running `csf -d`, checks `/var/log/secure` so an admin does not ban their active SSH session, and resolves hostnames before adding site uptime targets to block private network probing.
- **Allowlisted restarts:** Only services explicitly listed in `RESTARTABLE_SERVICES` (`nodespecter/config.py`) can be restarted from Telegram.

## Reporting a Vulnerability

If you spot a privilege bypass, command injection vector, SSRF edge case, or secret leak:

1. Avoid opening a public GitHub issue with exploit details first.
2. Open a private GitHub Security Advisory on the repository (**Security -> Advisories -> Report a vulnerability**).
3. Include affected module/lines, steps to reproduce, and impact.
