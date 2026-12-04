"""Configuration loading and environment validation for Node Specter."""

from __future__ import annotations

import os
import socket
from dataclasses import dataclass
from datetime import timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import psutil

try:
    TEHRAN_TZ = ZoneInfo("Asia/Tehran")
except ZoneInfoNotFoundError:
    TEHRAN_TZ = timezone(timedelta(hours=3, minutes=30), name="Asia/Tehran")
BASE_DIR = Path(os.environ.get("NS_BASE_DIR", "/opt/node-specter"))
DEFAULT_ENV_PATH = BASE_DIR / "config.env"
DEFAULT_DB_PATH = BASE_DIR / "state.db"
LOG_FILE = Path(os.environ.get("NS_LOG_FILE", "/var/log/node-specter/bot.log"))

# Core Linux / WHM / cPanel / CloudLinux services monitored by default
CRITICAL_SERVICES: tuple[tuple[str, str], ...] = (
    ("lshttpd", "LiteSpeed Web Server"),
    ("mariadb", "MariaDB Database"),
    ("db_governor", "CloudLinux DB Governor"),
    ("redis", "Redis Object Cache"),
    ("csf", "CSF Firewall"),
    ("lfd", "LFD Intrusion Daemon"),
    ("imunify360", "Imunify360 Security"),
    ("exim", "Exim Mail Server"),
    ("dovecot", "Dovecot IMAP/POP3"),
    ("spamd", "SpamAssassin"),
    ("pdns", "PowerDNS"),
    ("pure-ftpd", "Pure-FTPd"),
    ("cphulkd", "cPHulk Brute Force"),
    ("tailwatchd", "cPanel TailWatch"),
    ("queueprocd", "cPanel Queue"),
    ("crond", "Cron Scheduler"),
    ("sshd", "OpenSSH Daemon"),
)

# Strictly allowlisted services safe for remote restart from Telegram
RESTARTABLE_SERVICES: frozenset[str] = frozenset({
    "lshttpd",
    "mariadb",
    "db_governor",
    "redis",
    "lfd",
    "imunify360",
    "exim",
    "dovecot",
    "spamd",
    "pdns",
    "pure-ftpd",
    "cphulkd",
    "tailwatchd",
    "queueprocd",
})


def _parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        values[k] = v
    return values


def _detect_local_ips() -> set[str]:
    ips: set[str] = set()
    try:
        for _iface, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family in (socket.AF_INET, socket.AF_INET6) and addr.address:
                    clean = addr.address.split("%")[0]
                    if clean not in ("127.0.0.1", "::1"):
                        ips.add(clean)
    except Exception:
        pass
    return ips


def _detect_nvme_devices() -> tuple[str, ...]:
    dev_dir = Path("/dev")
    if not dev_dir.is_dir():
        return ()
    found = sorted(
        str(p)
        for p in dev_dir.glob("nvme*n[0-9]")
        if p.is_char_device() or p.is_block_device()
    )
    return tuple(found)


@dataclass(frozen=True)
class Config:
    bot_token: str
    admin_chat_ids: frozenset[int]
    host_label: str = "localhost"
    server_own_ips: frozenset[str] = frozenset()
    nvme_devices: tuple[str, ...] = ()
    db_path: Path = DEFAULT_DB_PATH
    dbbackup_dir: Path = Path("/backup/dbbackup")
    dbbackup_script: str = ""
    redis_pass_file: Path = Path("/root/.redis_auth_pass")
    web_error_log: Path = Path("/usr/local/apache/logs/error_log")
    ftps_host: str = ""
    ftps_port: int = 21
    ftps_user: str = ""
    ftps_pass: str = ""
    daily_hour_tehran: int = 9
    daily_minute_tehran: int = 0
    cpu_load_warn_factor: float = 1.5
    cpu_load_crit_factor: float = 2.5
    ram_warn_pct: float = 85.0
    ram_crit_pct: float = 93.0
    swap_warn_pct: float = 55.0
    disk_warn_pct: float = 80.0
    disk_crit_pct: float = 90.0
    nvme_temp_warn: int = 65
    nvme_temp_crit: int = 72
    exim_queue_warn: int = 50
    exim_queue_crit: int = 150
    alert_cooldown_sec: int = 1800
    lfd_burst_threshold: int = 15

    @classmethod
    def load(cls, env_path: Path = DEFAULT_ENV_PATH) -> "Config":
        file_env = _parse_env_file(env_path)

        def get(key: str, default: str = "") -> str:
            val = os.environ.get(key)
            return val if val is not None and val != "" else file_env.get(key, default)

        token = get("BOT_TOKEN")
        if not token or ":" not in token:
            raise ValueError("BOT_TOKEN missing or invalid in config.env")

        raw_ids = get("ADMIN_CHAT_IDS")
        chat_ids: set[int] = set()
        for part in raw_ids.split(","):
            part = part.strip()
            if part:
                chat_ids.add(int(part))
        if not chat_ids:
            raise ValueError("ADMIN_CHAT_IDS must contain at least one Telegram numeric user ID")

        own_ips = _detect_local_ips()
        for item in get("SERVER_OWN_IPS", "").split(","):
            item = item.strip()
            if item:
                own_ips.add(item)

        nvme_raw = get("NVME_DEVICES", "")
        if nvme_raw.strip():
            nvme_devs = tuple(x.strip() for x in nvme_raw.split(",") if x.strip())
        else:
            nvme_devs = _detect_nvme_devices()

        default_web_log = "/usr/local/apache/logs/error_log"
        for cand in (
            "/usr/local/apache/logs/error_log",
            "/usr/local/lsws/logs/error.log",
            "/var/log/httpd/error_log",
            "/var/log/apache2/error.log",
        ):
            if Path(cand).is_file():
                default_web_log = cand
                break

        return cls(
            bot_token=token,
            admin_chat_ids=frozenset(chat_ids),
            host_label=get("HOST_LABEL", socket.gethostname()),
            server_own_ips=frozenset(own_ips),
            nvme_devices=nvme_devs,
            db_path=Path(get("DB_PATH", str(DEFAULT_DB_PATH))),
            dbbackup_dir=Path(get("DBBACKUP_DIR", "/backup/dbbackup")),
            dbbackup_script=get("DBBACKUP_SCRIPT", ""),
            redis_pass_file=Path(get("REDIS_PASS_FILE", "/root/.redis_auth_pass")),
            web_error_log=Path(get("WEB_ERROR_LOG", default_web_log)),
            ftps_host=get("FTPS_HOST", ""),
            ftps_port=int(get("FTPS_PORT", "21")),
            ftps_user=get("FTPS_USER", ""),
            ftps_pass=get("FTPS_PASS", ""),
            daily_hour_tehran=int(get("DAILY_REPORT_HOUR_TEHRAN", "9")),
            daily_minute_tehran=int(get("DAILY_REPORT_MINUTE_TEHRAN", "0")),
            cpu_load_warn_factor=float(get("CPU_LOAD_WARN_FACTOR", "1.5")),
            cpu_load_crit_factor=float(get("CPU_LOAD_CRIT_FACTOR", "2.5")),
            ram_warn_pct=float(get("RAM_WARN_PCT", "85")),
            ram_crit_pct=float(get("RAM_CRIT_PCT", "93")),
            swap_warn_pct=float(get("SWAP_WARN_PCT", "55")),
            disk_warn_pct=float(get("DISK_WARN_PCT", "80")),
            disk_crit_pct=float(get("DISK_CRIT_PCT", "90")),
            nvme_temp_warn=int(get("NVME_TEMP_WARN", "65")),
            nvme_temp_crit=int(get("NVME_TEMP_CRIT", "72")),
            exim_queue_warn=int(get("EXIM_QUEUE_WARN", "50")),
            exim_queue_crit=int(get("EXIM_QUEUE_CRIT", "150")),
            alert_cooldown_sec=int(get("ALERT_COOLDOWN_SEC", "1800")),
            lfd_burst_threshold=int(get("LFD_BRUTE_BURST_THRESHOLD", "15")),
        )
