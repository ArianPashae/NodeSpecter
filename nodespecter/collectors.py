"""Async server metric, SMART, Web/SSL/Malware/LVE, and log collectors for Node Specter."""

from __future__ import annotations

import asyncio
import ftplib
import ipaddress
import json
import os
import re
import socket
import time
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
import psutil
from cryptography import x509

from .config import CRITICAL_SERVICES, Config
from .exec_utils import fmt_bytes, run_cmd, tail_lines

_NET_PREV: tuple[float, int, int] | None = None
_RE_RT_VHOST = re.compile(
    r"^REQ_RATE \[(?P<vhost>[^\]]*)\]: REQ_PROCESSING: (?P<proc>\d+), REQ_PER_SEC: (?P<rps>[0-9.]+), TOT_REQS: (?P<tot>\d+)"
)
_RE_CACHE_HITS = re.compile(r"PUB_CACHE_HITS_PER_SEC: ([0-9.]+)")
_RE_CONN = re.compile(r"PLAINCONN: (\d+),.*IDLECONN: (\d+), SSLCONN: (\d+)")
_RE_LS_ERR_VHOST = re.compile(r"\[([0-9a-fA-F:.]+):\d+(?::[^\]]*)?#APVH_[^_]+_\d+_([^\]]+)\]\s+(.*)")
_RE_MODSEC_DOM = re.compile(r'\[client ([0-9a-fA-F:.]+)\].*?\[hostname "([^"]+)"\]')


@dataclass
class SystemOverview:
    hostname: str
    uptime_sec: float
    cores: int
    cpu_pct: float
    iowait_pct: float
    load1: float
    load5: float
    load15: float
    ram_total: int
    ram_used: int
    ram_avail: int
    ram_pct: float
    swap_total: int
    swap_used: int
    swap_pct: float
    disks: list[dict[str, Any]]
    net_rx_bps: float
    net_tx_bps: float
    tcp_estab: int
    tcp_tw: int
    tcp_syn: int
    top_procs: list[dict[str, Any]]


@dataclass
class ServiceStatus:
    name: str
    label: str
    active: str
    substate: str
    mem_bytes: int

    @property
    def is_ok(self) -> bool:
        return self.active == "active"


async def collect_system_overview() -> SystemOverview:
    global _NET_PREV

    def _gather_sync() -> SystemOverview:
        global _NET_PREV
        cpu_times = psutil.cpu_times_percent(interval=0.25)
        idle_pct = float(getattr(cpu_times, "idle", 0.0))
        cpu_pct = round(max(0.0, min(100.0, 100.0 - idle_pct)), 1)
        iowait = float(getattr(cpu_times, "iowait", 0.0))
        load1, load5, load15 = os.getloadavg()
        cores = os.cpu_count() or 1
        uptime_sec = time.time() - psutil.boot_time()

        vm = psutil.virtual_memory()
        sw = psutil.swap_memory()

        disks: list[dict[str, Any]] = []
        for mp in ("/", "/tmp", "/boot"):
            if os.path.exists(mp):
                try:
                    du = psutil.disk_usage(mp)
                    disks.append({"mount": mp, "total": du.total, "used": du.used, "free": du.free, "pct": du.percent})
                except OSError:
                    pass

        net = psutil.net_io_counters()
        now = time.time()
        rx_bps = 0.0
        tx_bps = 0.0
        if _NET_PREV is not None:
            prev_t, prev_rx, prev_tx = _NET_PREV
            dt = max(0.5, now - prev_t)
            rx_bps = max(0.0, (net.bytes_recv - prev_rx) / dt)
            tx_bps = max(0.0, (net.bytes_sent - prev_tx) / dt)
        _NET_PREV = (now, net.bytes_recv, net.bytes_sent)

        tcp_estab = tcp_tw = tcp_syn = 0
        try:
            for conn in psutil.net_connections(kind="tcp"):
                if conn.status == psutil.CONN_ESTABLISHED:
                    tcp_estab += 1
                elif conn.status == psutil.CONN_TIME_WAIT:
                    tcp_tw += 1
                elif conn.status == psutil.CONN_SYN_RECV:
                    tcp_syn += 1
        except Exception:
            pass

        procs: list[dict[str, Any]] = []
        for p in psutil.process_iter(["pid", "username", "name", "cpu_percent", "memory_info"]):
            try:
                info = p.info
                cpu = float(info.get("cpu_percent") or 0.0)
                mem = info["memory_info"].rss if info.get("memory_info") else 0
                procs.append({
                    "pid": info["pid"],
                    "user": info.get("username") or "?",
                    "name": info.get("name") or "?",
                    "cpu": cpu,
                    "rss": mem,
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        procs.sort(key=lambda x: (x["cpu"], x["rss"]), reverse=True)

        return SystemOverview(
            hostname=os.uname().nodename,
            uptime_sec=uptime_sec,
            cores=cores,
            cpu_pct=cpu_pct,
            iowait_pct=iowait,
            load1=load1,
            load5=load5,
            load15=load15,
            ram_total=vm.total,
            ram_used=vm.used,
            ram_avail=vm.available,
            ram_pct=vm.percent,
            swap_total=sw.total,
            swap_used=sw.used,
            swap_pct=sw.percent,
            disks=disks,
            net_rx_bps=rx_bps,
            net_tx_bps=tx_bps,
            tcp_estab=tcp_estab,
            tcp_tw=tcp_tw,
            tcp_syn=tcp_syn,
            top_procs=procs[:6],
        )

    return await asyncio.to_thread(_gather_sync)


async def collect_services() -> list[ServiceStatus]:
    names = [s[0] for s in CRITICAL_SERVICES]
    labels = dict(CRITICAL_SERVICES)
    res = await run_cmd(
        ["systemctl", "show", "--property=Id,ActiveState,SubState,MemoryCurrent", "--", *names],
        timeout=10.0,
    )
    parsed: dict[str, dict[str, str]] = {}
    cur: dict[str, str] = {}
    for line in res.stdout.splitlines():
        if not line.strip():
            if "Id" in cur:
                parsed[cur["Id"].removesuffix(".service")] = cur
            cur = {}
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            cur[k.strip()] = v.strip()
    if "Id" in cur:
        parsed[cur["Id"].removesuffix(".service")] = cur

    statuses: list[ServiceStatus] = []
    for svc_name in names:
        info = parsed.get(svc_name, {})
        mem_raw = info.get("MemoryCurrent", "")
        mem_bytes = int(mem_raw) if (mem_raw.isdigit() and int(mem_raw) < (1 << 50)) else 0
        statuses.append(
            ServiceStatus(
                name=svc_name,
                label=labels[svc_name],
                active=info.get("ActiveState", "unknown"),
                substate=info.get("SubState", "unknown"),
                mem_bytes=mem_bytes,
            )
        )
    return statuses


async def collect_nvme_smart(cfg: Config) -> list[dict[str, Any]]:
    async def _read_dev(dev: str) -> dict[str, Any]:
        res = await run_cmd(["smartctl", "-A", "-j", dev], timeout=8.0)
        if not res.stdout.strip():
            return {"device": dev, "error": res.stderr.strip() or "No output"}
        try:
            data = json.loads(res.stdout)
            smart = data.get("nvme_smart_health_information_log", {})
            units_written = int(smart.get("data_units_written", 0))
            tb_written = (units_written * 512000) / (1000**4)
            return {
                "device": dev,
                "temperature": int(smart.get("temperature", 0)),
                "percentage_used": int(smart.get("percentage_used", 0)),
                "available_spare": int(smart.get("available_spare", 100)),
                "available_spare_threshold": int(smart.get("available_spare_threshold", 10)),
                "critical_warning": int(smart.get("critical_warning", 0)),
                "media_errors": int(smart.get("media_errors", 0)),
                "power_on_hours": int(smart.get("power_on_hours", 0)),
                "unsafe_shutdowns": int(smart.get("unsafe_shutdowns", 0)),
                "tb_written": round(tb_written, 1),
            }
        except Exception as exc:
            return {"device": dev, "error": str(exc)}

    if not cfg.nvme_devices:
        return []
    return list(await asyncio.gather(*(_read_dev(d) for d in cfg.nvme_devices)))


async def collect_litespeed() -> dict[str, Any]:
    def _parse() -> dict[str, Any]:
        rt_files = sorted(Path("/tmp/lshttpd").glob(".rtreport*"))
        if not rt_files:
            return {"available": False, "error": "فایل آمار LiteSpeed یافت نشد"}
        version = "?"
        uptime = "?"
        req_proc = 0
        req_sec = 0.0
        tot_reqs = 0
        plain_conn = 0
        ssl_conn = 0
        cache_hits_sec = 0.0
        vhosts: dict[str, dict[str, Any]] = {}

        for rf in rt_files:
            try:
                content = rf.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for line in content.splitlines():
                if line.startswith("VERSION:"):
                    version = line.split(":", 1)[1].strip()
                elif line.startswith("UPTIME:"):
                    uptime = line.split(":", 1)[1].strip()
                elif line.startswith("MAXCONN:"):
                    m = _RE_CONN.search(line)
                    if m:
                        plain_conn += int(m.group(1))
                        ssl_conn += int(m.group(3))
                elif line.startswith("REQ_RATE []:"):
                    m = _RE_RT_VHOST.match(line)
                    if m:
                        req_proc += int(m.group("proc"))
                        req_sec += float(m.group("rps"))
                        tot_reqs += int(m.group("tot"))
                    cm = _RE_CACHE_HITS.search(line)
                    if cm:
                        cache_hits_sec += float(cm.group(1))
                elif line.startswith("REQ_RATE ["):
                    m = _RE_RT_VHOST.match(line)
                    if m:
                        vh = m.group("vhost")
                        domain = vh.split("_", 2)[-1] if "_" in vh else vh
                        entry = vhosts.setdefault(domain, {"domain": domain, "rps": 0.0, "tot": 0, "proc": 0})
                        entry["rps"] += float(m.group("rps"))
                        entry["tot"] += int(m.group("tot"))
                        entry["proc"] += int(m.group("proc"))

        top_vhosts = sorted(vhosts.values(), key=lambda x: (x["rps"], x["tot"]), reverse=True)[:6]
        return {
            "available": True,
            "version": version,
            "uptime": uptime,
            "req_processing": req_proc,
            "req_per_sec": round(req_sec, 1),
            "tot_reqs": tot_reqs,
            "plain_conn": plain_conn,
            "ssl_conn": ssl_conn,
            "cache_hits_sec": round(cache_hits_sec, 1),
            "top_vhosts": top_vhosts,
        }

    return await asyncio.to_thread(_parse)


async def collect_mariadb_redis(cfg: Config) -> dict[str, Any]:
    mysql_vars_sql = (
        "SHOW GLOBAL STATUS WHERE Variable_name IN ("
        "'Threads_connected','Threads_running','Max_used_connections',"
        "'Slow_queries','Questions','Uptime',"
        "'Innodb_buffer_pool_reads','Innodb_buffer_pool_read_requests')"
    )
    status_res, proc_res, dbctl_res = await asyncio.gather(
        run_cmd(["mysql", "--batch", "--raw", "-N", "-e", mysql_vars_sql], timeout=8.0),
        run_cmd(["mysql", "--batch", "--raw", "-e", "SHOW FULL PROCESSLIST"], timeout=8.0),
        run_cmd(["dbctl", "list-restricted"], timeout=8.0),
    )

    mysql_info: dict[str, Any] = {"ok": status_res.ok}
    if status_res.ok:
        kv: dict[str, int] = {}
        for line in status_res.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) == 2 and parts[1].isdigit():
                kv[parts[0]] = int(parts[1])
        req = kv.get("Innodb_buffer_pool_read_requests", 0)
        reads = kv.get("Innodb_buffer_pool_reads", 0)
        hit_pct = 100.0 * (1.0 - (reads / req)) if req > 0 else 100.0
        uptime = kv.get("Uptime", 0)
        qps = kv.get("Questions", 0) / uptime if uptime > 0 else 0.0
        mysql_info.update({
            "threads_connected": kv.get("Threads_connected", 0),
            "threads_running": kv.get("Threads_running", 0),
            "max_used_connections": kv.get("Max_used_connections", 0),
            "slow_queries": kv.get("Slow_queries", 0),
            "uptime": uptime,
            "qps": round(qps, 1),
            "innodb_hit_pct": round(hit_pct, 2),
        })
    else:
        mysql_info["error"] = status_res.stderr.strip() or "MySQL query failed"

    active_queries: list[dict[str, Any]] = []
    sleeping_count = 0
    if proc_res.ok:
        lines = proc_res.stdout.splitlines()
        for line in lines[1:]:
            cols = line.split("\t")
            if len(cols) < 8:
                continue
            qid, user, _host, db_name, cmd, qtime, state, info = cols[:8]
            if user in ("system user", "event_scheduler"):
                continue
            if cmd == "Sleep":
                sleeping_count += 1
                continue
            active_queries.append({
                "id": int(qid) if qid.isdigit() else 0,
                "user": user,
                "db": db_name,
                "cmd": cmd,
                "time": int(qtime) if qtime.isdigit() else 0,
                "state": state,
                "info": info[:100],
            })
    active_queries.sort(key=lambda x: x["time"], reverse=True)
    mysql_info["sleeping_count"] = sleeping_count
    mysql_info["active_queries"] = active_queries[:8]

    restricted: list[str] = []
    if dbctl_res.ok:
        for line in dbctl_res.stdout.splitlines()[1:]:
            if line.strip():
                restricted.append(line.strip())
    mysql_info["dbctl_restricted"] = restricted

    redis_info: dict[str, Any] = {"ok": False}
    extra_env = None
    if cfg.redis_pass_file.is_file():
        rpass = cfg.redis_pass_file.read_text(encoding="utf-8", errors="ignore").strip()
        if rpass:
            extra_env = {"REDISCLI_AUTH": rpass}
    r_res = await run_cmd(["redis-cli", "--no-auth-warning", "INFO", "all"], timeout=6.0, extra_env=extra_env)
    if r_res.ok:
        rmap: dict[str, str] = {}
        for line in r_res.stdout.splitlines():
            if ":" in line and not line.startswith("#"):
                k, v = line.split(":", 1)
                rmap[k.strip()] = v.strip()
        hits = int(rmap.get("keyspace_hits", "0") or "0")
        misses = int(rmap.get("keyspace_misses", "0") or "0")
        total_ops = hits + misses
        hit_rate = (100.0 * hits / total_ops) if total_ops > 0 else 100.0
        redis_info = {
            "ok": True,
            "used_memory_human": rmap.get("used_memory_human", "?"),
            "maxmemory_human": rmap.get("maxmemory_human", "?"),
            "connected_clients": rmap.get("connected_clients", "0"),
            "ops_per_sec": rmap.get("instantaneous_ops_per_sec", "0"),
            "hit_rate": round(hit_rate, 1),
            "evicted_keys": rmap.get("evicted_keys", "0"),
        }
    else:
        redis_info["error"] = r_res.stderr.strip() or "Redis در دسترس نیست"

    return {"mysql": mysql_info, "redis": redis_info}


async def collect_cloudlinux_top(period: str = "1h") -> dict[str, Any]:
    if period not in ("5m", "1h", "4h", "today"):
        period = "1h"
    cpu_res, fault_res = await asyncio.gather(
        run_cmd(["lveinfo", f"--period={period}", "--display-username", "--order-by=cpu", "--limit=8", "--json"], timeout=10.0),
        run_cmd(["lveinfo", f"--period={period}", "--display-username", "--by-fault=any", "--limit=8", "--json"], timeout=10.0),
    )

    def _parse_rows(res_obj) -> list[dict[str, Any]]:
        if not res_obj.ok or not res_obj.stdout.strip():
            return []
        try:
            payload = json.loads(res_obj.stdout)
            out = []
            for r in payload.get("data", []):
                lcpu = max(1, int(r.get("lCPU", 100)))
                acpu = int(r.get("aCPU", 0))
                mcpu = int(r.get("mCPU", 0))
                lmem = max(1, int(r.get("lPMem", 1)))
                amem = int(r.get("aPMem", 0))
                out.append({
                    "user": r.get("ID", "?"),
                    "acpu_pct_of_limit": round(100.0 * acpu / lcpu, 1),
                    "mcpu_pct_of_limit": round(100.0 * mcpu / lcpu, 1),
                    "amem_human": fmt_bytes(amem),
                    "lmem_human": fmt_bytes(lmem),
                    "mem_pct": round(100.0 * amem / lmem, 1),
                    "epf": int(r.get("EPf", 0)),
                    "pmemf": int(r.get("PMemF", 0)),
                    "nproc_f": int(r.get("NprocF", 0)),
                })
            return out
        except Exception:
            return []

    return {"period": period, "top_cpu": _parse_rows(cpu_res), "top_faults": _parse_rows(fault_res)}


async def collect_security_firewall() -> dict[str, Any]:
    def _count_csf_file(path_str: str) -> tuple[int, list[str]]:
        p = Path(path_str)
        if not p.is_file():
            return 0, []
        entries = [
            s for line in p.read_text(encoding="utf-8", errors="replace").splitlines()
            if (s := line.strip()) and not s.startswith("#")
        ]
        return len(entries), entries[-5:]

    deny_cnt, deny_recent = await asyncio.to_thread(_count_csf_file, "/etc/csf/csf.deny")
    allow_cnt, _ = await asyncio.to_thread(_count_csf_file, "/etc/csf/csf.allow")

    im_status, im_drop = await asyncio.gather(
        run_cmd(["imunify360-agent", "rstatus", "--json"], timeout=10.0),
        run_cmd(["imunify360-agent", "ip-list", "local", "list", "--purpose", "drop", "--limit", "5", "--json"], timeout=10.0),
    )

    imunify_ok = False
    drop_count = captcha_count = white_count = 0
    recent_drops: list[dict[str, str]] = []

    if im_status.ok and im_status.stdout.strip():
        try:
            imunify_ok = bool(json.loads(im_status.stdout).get("status"))
        except Exception:
            pass

    if im_drop.ok and im_drop.stdout.strip():
        try:
            dl = json.loads(im_drop.stdout)
            srv = dl.get("counts", {}).get("server", {})
            drop_count = int(srv.get("drop", 0))
            captcha_count = int(srv.get("captcha", 0))
            white_count = int(srv.get("white", 0))
            for item in dl.get("items", [])[:5]:
                recent_drops.append({
                    "ip": str(item.get("ip", "?")),
                    "country": str((item.get("country") or {}).get("code", "")),
                    "comment": str(item.get("comment", ""))[:60],
                })
        except Exception:
            pass

    ssh_logins = [
        line for line in await asyncio.to_thread(tail_lines, "/var/log/secure", 120, 65536)
        if "Accepted " in line and "sshd" in line
    ]
    lfd_events = [
        line for line in await asyncio.to_thread(tail_lines, "/var/log/lfd.log", 80, 65536)
        if any(tag in line for tag in ("Blocked", "*SSH login*", "cpanel", "lfd:")) and " - ignored" not in line
    ]
    whm_logins = [
        line for line in await asyncio.to_thread(tail_lines, "/usr/local/cpanel/logs/session_log", 120, 65536)
        if "[whostmgrd]" in line and " NEW " in line and "127.0.0.1 NEW" not in line
    ]

    return {
        "csf_deny_count": deny_cnt,
        "csf_allow_count": allow_cnt,
        "csf_deny_recent": deny_recent,
        "imunify_ok": imunify_ok,
        "imunify_drop_count": drop_count,
        "imunify_captcha_count": captcha_count,
        "imunify_white_count": white_count,
        "imunify_recent_drops": recent_drops,
        "recent_ssh_logins": ssh_logins[-6:],
        "recent_whm_logins": whm_logins[-6:],
        "recent_lfd_events": lfd_events[-6:],
    }


async def collect_mail_queue() -> dict[str, Any]:
    q_res, fr_res, bp_res = await asyncio.gather(
        run_cmd(["exim", "-bpc"], timeout=8.0),
        run_cmd(["exiqgrep", "-z", "-c"], timeout=8.0),
        run_cmd(["exim", "-bp"], timeout=10.0),
    )

    total_q = int(q_res.stdout.strip()) if q_res.ok and q_res.stdout.strip().isdigit() else 0
    frozen_q = 0
    if fr_res.stdout:
        m = re.search(r"(\d+)\s+matches", fr_res.stdout)
        if m:
            frozen_q = int(m.group(1))

    preview_lines: list[str] = []
    if bp_res.ok and bp_res.stdout.strip():
        for line in bp_res.stdout.splitlines():
            if line.strip():
                preview_lines.append(line.strip())
            if len(preview_lines) >= 12:
                break

    return {"total": total_q, "frozen": frozen_q, "preview": preview_lines}


async def collect_backups_health(cfg: Config) -> dict[str, Any]:
    def _scan() -> dict[str, Any]:
        now = time.time()

        cp_dir = Path("/usr/local/cpanel/logs/cpbackup")
        cp_info: dict[str, Any] = {"found": False}
        if cp_dir.is_dir():
            logs = sorted(cp_dir.glob("*.log"), key=lambda p: p.stat().st_mtime, reverse=True)
            if logs:
                latest = logs[0]
                st = latest.stat()
                tail_text = "\n".join(tail_lines(latest, max_lines=25, max_bytes=16384))
                if "Backup::Success" in tail_text:
                    state, ok = "موفق (Backup::Success)", True
                elif "Partial" in tail_text:
                    state, ok = "ناقص (Partial)", False
                elif "Completed at" in tail_text:
                    state, ok = "تکمیل‌شده", True
                else:
                    state, ok = "در حال اجرا یا نامشخص", (now - st.st_mtime) < 7200
                cp_info = {
                    "found": True,
                    "file": latest.name,
                    "mtime": st.st_mtime,
                    "age_hours": round((now - st.st_mtime) / 3600.0, 1),
                    "state": state,
                    "ok": ok,
                }

        tr_log = Path("/usr/local/cpanel/logs/cpbackup_transporter.log")
        tr_info: dict[str, Any] = {"found": False}
        if tr_log.is_file():
            st = tr_log.stat()
            tr_tail = tail_lines(tr_log, max_lines=20, max_bytes=16384)
            tr_info = {
                "found": True,
                "mtime": st.st_mtime,
                "age_hours": round((now - st.st_mtime) / 3600.0, 1),
                "has_recent_error": any("ERROR" in ln or "Unable to" in ln for ln in tr_tail),
            }

        db_root = cfg.dbbackup_dir
        db_info: dict[str, Any] = {"found": False}
        if db_root.is_dir():
            dirs = sorted(
                [d for d in db_root.iterdir() if d.is_dir() and re.match(r"^\d{4}-\d{2}-\d{2}$", d.name)],
                key=lambda p: p.name,
                reverse=True,
            )
            if dirs:
                latest_d = dirs[0]
                sql_files = list(latest_d.glob("*.sql.gz"))
                total_sz = sum(f.stat().st_size for f in sql_files if f.is_file())
                st = latest_d.stat()
                db_info = {
                    "found": True,
                    "folder": latest_d.name,
                    "dirs_count": len(dirs),
                    "db_files": len(sql_files),
                    "total_size": total_sz,
                    "mtime": st.st_mtime,
                    "age_hours": round((now - st.st_mtime) / 3600.0, 1),
                    "ok": (now - st.st_mtime) <= (30 * 3600) and len(sql_files) > 0,
                }

        return {"whm": cp_info, "transporter": tr_info, "dbdaily": db_info}

    return await asyncio.to_thread(_scan)


async def collect_ssl_certificates() -> dict[str, Any]:
    """Audit TLS certificate expiry for active domains & cPanel services in-process."""
    def _scan() -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        active_domains: set[str] = set()
        ud_file = Path("/etc/userdomains")
        if ud_file.is_file():
            for ln in ud_file.read_text(encoding="utf-8", errors="replace").splitlines():
                if ":" in ln:
                    d_name = ln.split(":", 1)[0].strip().lower()
                    if d_name:
                        active_domains.add(d_name)

        service_certs_list: list[dict[str, Any]] = []
        for label, p in (
            ("WHM/cPanel (2087)", Path("/var/cpanel/ssl/cpanel/cpanel.pem")),
            ("Exim Mail", Path("/var/cpanel/ssl/exim/exim.pem")),
            ("Dovecot IMAP/POP3", Path("/var/cpanel/ssl/dovecot/dovecot.pem")),
        ):
            if not p.is_file():
                continue
            try:
                cert = x509.load_pem_x509_certificate(p.read_bytes())
                days_left = (cert.not_valid_after_utc - now).total_seconds() / 86400.0
                service_certs_list.append({
                    "name": label,
                    "kind": "service",
                    "days_left": round(days_left, 1),
                    "expires_ts": cert.not_valid_after_utc.timestamp(),
                })
            except Exception:
                pass

        tls_root = Path("/var/cpanel/ssl/apache_tls")
        valid_domains: list[dict[str, Any]] = []
        expired_domains: list[dict[str, Any]] = []
        if tls_root.is_dir():
            for d in tls_root.iterdir():
                if active_domains and d.name.lower() not in active_domains:
                    continue
                cert_file = d / "certificates"
                if not d.is_dir() or not cert_file.is_file():
                    continue
                try:
                    certs = x509.load_pem_x509_certificates(cert_file.read_bytes())
                    if not certs:
                        continue
                    leaf = certs[0]
                    days_left = (leaf.not_valid_after_utc - now).total_seconds() / 86400.0
                    item = {
                        "name": d.name,
                        "kind": "domain",
                        "days_left": round(days_left, 1),
                        "expires_ts": leaf.not_valid_after_utc.timestamp(),
                    }
                    if days_left >= 0:
                        valid_domains.append(item)
                    else:
                        expired_domains.append(item)
                except Exception:
                    continue

        valid_domains.sort(key=lambda x: x["days_left"])
        expired_domains.sort(key=lambda x: x["days_left"], reverse=True)
        expiring_soon = [c for c in (service_certs_list + valid_domains) if c["days_left"] <= 7.0]
        return {
            "service_certs": service_certs_list,
            "total_domains": len(valid_domains) + len(expired_domains),
            "valid_count": len(valid_domains),
            "expired_count": len(expired_domains),
            "soonest_domains": valid_domains[:8],
            "expired_domains": expired_domains[:5],
            "expiring_soon": expiring_soon,
        }

    return await asyncio.to_thread(_scan)


async def collect_cpanel_account(username: str) -> dict[str, Any]:
    """Fetch cPanel account summary + 1h CloudLinux LVE stats."""
    whm_res, lve_res = await asyncio.gather(
        run_cmd(["whmapi1", "accountsummary", f"user={username}", "--output=json"], timeout=10.0),
        run_cmd(["lveinfo", "--period=1h", f"--user={username}", "--json"], timeout=8.0),
    )
    out: dict[str, Any] = {"ok": False, "username": username}
    if whm_res.ok and whm_res.stdout.strip():
        try:
            accts = json.loads(whm_res.stdout).get("data", {}).get("acct", [])
            if accts:
                a = accts[0]
                out["ok"] = True
                out["summary"] = {
                    "domain": a.get("domain", "?"),
                    "plan": a.get("plan", "?"),
                    "ip": a.get("ip", "?"),
                    "diskused": a.get("diskused", "?"),
                    "disklimit": a.get("disklimit", "?"),
                    "inodesused": a.get("inodesused", 0),
                    "suspended": bool(a.get("suspended", 0)),
                    "suspendreason": a.get("suspendreason", ""),
                    "backup": bool(a.get("backup", 0)),
                    "shell": a.get("shell", "?"),
                }
            else:
                out["error"] = "اکانتی با این نام کاربری یافت نشد."
        except Exception as exc:
            out["error"] = str(exc)
    else:
        out["error"] = whm_res.stderr.strip() or "خطا در دریافت اطلاعات از WHM"

    if lve_res.ok and lve_res.stdout.strip():
        try:
            rows = json.loads(lve_res.stdout).get("data", [])
            if rows:
                r = rows[0]
                lcpu = max(1, int(r.get("lCPU", 100)))
                lmem = max(1, int(r.get("lPMem", 1)))
                out["lve"] = {
                    "acpu_pct": round(100.0 * int(r.get("aCPU", 0)) / lcpu, 1),
                    "mcpu_pct": round(100.0 * int(r.get("mCPU", 0)) / lcpu, 1),
                    "amem_human": fmt_bytes(int(r.get("aPMem", 0))),
                    "lmem_human": fmt_bytes(lmem),
                    "faults": int(r.get("EPf", 0)) + int(r.get("PMemF", 0)) + int(r.get("NprocF", 0)),
                }
        except Exception:
            pass
    return out


async def collect_server_domains() -> list[tuple[str, str]]:
    def _read() -> list[tuple[str, str]]:
        p = Path("/etc/trueuserdomains")
        if not p.is_file():
            return []
        rows: list[tuple[str, str]] = []
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            if ":" in line:
                dom, usr = line.split(":", 1)
                dom, usr = dom.strip().lower(), usr.strip()
                if dom:
                    rows.append((dom, usr))
        rows.sort(key=lambda x: x[0])
        return rows

    return await asyncio.to_thread(_read)


async def collect_cpanel_accounts_list() -> list[dict[str, Any]]:
    res = await run_cmd(["whmapi1", "listaccts", "want=user,domain,suspended", "--output=json"], timeout=10.0)
    accts: list[dict[str, Any]] = []
    if res.ok and res.stdout.strip():
        try:
            for item in json.loads(res.stdout).get("data", {}).get("acct", []):
                usr = str(item.get("user", "")).strip()
                dom = str(item.get("domain", "")).strip().lower()
                if usr:
                    accts.append({"user": usr, "domain": dom, "suspended": bool(int(item.get("suspended", 0)))})
        except Exception:
            pass

    if not accts:
        for dom, usr in await collect_server_domains():
            accts.append({"user": usr, "domain": dom, "suspended": False})

    accts.sort(key=lambda x: x["user"])
    return accts


async def check_site_uptime(url: str, timeout: float = 10.0) -> tuple[bool, int, int, str]:
    """Check HTTP/HTTPS reachability & TTFB with SSRF-safe redirects (up to 2 hops)."""
    def _is_public_host(hostname: str) -> bool:
        try:
            for info in socket.getaddrinfo(hostname, None):
                ip_obj = ipaddress.ip_address(info[4][0].split("%")[0])
                if ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
                    return False
            return True
        except Exception:
            return False

    t0 = time.monotonic()
    cur_url = url
    try:
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            verify=True,
            headers={"User-Agent": "NodeSpecter-Monitor/2.0"},
        ) as client:
            for _hop in range(3):
                resp = await client.get(cur_url)
                if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("location"):
                    nxt = urljoin(cur_url, resp.headers["location"])
                    p = urlparse(nxt)
                    if p.scheme in ("http", "https") and p.hostname and await asyncio.to_thread(_is_public_host, p.hostname):
                        cur_url = nxt
                        continue
                break
            ms = int((time.monotonic() - t0) * 1000)
            ok = resp.status_code < 500
            err = "" if ok else f"HTTP {resp.status_code}"
            return ok, resp.status_code, ms, err
    except httpx.TimeoutException:
        return False, 0, int((time.monotonic() - t0) * 1000), "Timeout"
    except httpx.ConnectError as exc:
        return False, 0, int((time.monotonic() - t0) * 1000), f"Connect error: {str(exc)[:60]}"
    except Exception as exc:
        return False, 0, int((time.monotonic() - t0) * 1000), str(exc)[:60]


async def collect_imunify_malware() -> dict[str, Any]:
    mal_res, hist_res = await asyncio.gather(
        run_cmd(["imunify360-agent", "malware", "malicious", "list", "--limit", "10", "--json"], timeout=10.0),
        run_cmd(["imunify360-agent", "malware", "history", "list", "--limit", "8", "--json"], timeout=10.0),
    )

    out: dict[str, Any] = {"ok": False, "malicious_count": 0, "items": [], "history": []}
    if mal_res.ok and mal_res.stdout.strip():
        try:
            d = json.loads(mal_res.stdout)
            out["ok"] = True
            out["malicious_count"] = int(d.get("malicious_count", 0))
            for it in d.get("items", [])[:8]:
                out["items"].append({
                    "id": it.get("id"),
                    "user": str(it.get("username", "?")),
                    "file": str(it.get("file", "?")),
                    "type": str(it.get("type", "?")),
                    "status": str(it.get("status", "?")),
                    "malicious": bool(it.get("malicious", True)),
                    "detected": float(it.get("detected") or it.get("created") or 0),
                })
        except Exception as exc:
            out["error"] = str(exc)
    else:
        out["error"] = mal_res.stderr.strip() or "خطا در ارتباط با Imunify360"

    if hist_res.ok and hist_res.stdout.strip():
        try:
            ev_map = {
                "found": "شناسایی‌شده",
                "cleanup_done": "پاک‌سازی شده",
                "cleanup_removed": "حذف‌شده",
                "quarantined": "قرنطینه‌شده",
            }
            for it in json.loads(hist_res.stdout).get("items", [])[:6]:
                raw_ev = str(it.get("event") or "scanned")
                raw_path = str(it.get("path") or it.get("file") or "?")
                out["history"].append({
                    "user": str(it.get("file_owner") or it.get("file_user") or it.get("username") or "?"),
                    "file": raw_path[-55:],
                    "event": ev_map.get(raw_ev, raw_ev),
                    "ts": float(it.get("ctime") or it.get("created") or 0),
                })
        except Exception:
            pass

    return out


async def collect_web_spike_analysis(cfg: Config) -> dict[str, Any]:
    def _scan() -> dict[str, Any]:
        ip_counts: Counter[str] = Counter()
        total_web_conn = 0
        try:
            for c in psutil.net_connections(kind="tcp"):
                if c.laddr and c.laddr.port in (80, 443) and c.raddr and c.raddr.ip:
                    total_web_conn += 1
                    ip_counts[c.raddr.ip] += 1
        except Exception:
            pass

        lines = tail_lines(cfg.web_error_log, max_lines=600, max_bytes=262144)
        err_503 = err_500 = modsec_hits = 0
        vhost_503: Counter[str] = Counter()
        noisy_ips: Counter[str] = Counter()
        modsec_domains: Counter[str] = Counter()

        for ln in lines:
            if "oops! 503" in ln or "503 Service Unavailable" in ln:
                err_503 += 1
                m = _RE_LS_ERR_VHOST.search(ln)
                if m:
                    noisy_ips[m.group(1)] += 1
                    vhost_503[m.group(2).split(":", 1)[0]] += 1
            elif "oops! 500" in ln or "500 Internal Server Error" in ln:
                err_500 += 1
            elif "ModSecurity:" in ln or "[MODSEC]" in ln:
                modsec_hits += 1
                mm = _RE_MODSEC_DOM.search(ln)
                if mm:
                    noisy_ips[mm.group(1)] += 1
                    modsec_domains[mm.group(2)] += 1

        return {
            "total_web_conn": total_web_conn,
            "top_live_ips": ip_counts.most_common(8),
            "scanned_lines": len(lines),
            "err_503": err_503,
            "err_500": err_500,
            "modsec_hits": modsec_hits,
            "top_503_vhosts": vhost_503.most_common(6),
            "top_modsec_domains": modsec_domains.most_common(5),
            "top_err_ips": noisy_ips.most_common(6),
        }

    return await asyncio.to_thread(_scan)


async def collect_remote_ftps_audit(cfg: Config) -> dict[str, Any]:
    """Live Explicit FTPS audit of configured backup Storage Box (never leaks credentials)."""
    def _audit() -> dict[str, Any]:
        host, user, password, port = cfg.ftps_host, cfg.ftps_user, cfg.ftps_pass, cfg.ftps_port

        # Optional fallback: read HOST/USER/PASS from configured DBBACKUP_SCRIPT if FTPS_* omitted
        if not (host and user and password) and cfg.dbbackup_script:
            sp = Path(cfg.dbbackup_script)
            if sp.is_file():
                text = sp.read_text(encoding="utf-8", errors="replace")
                def _ex(name: str) -> str:
                    m = re.search(rf'^\s*{name}=(?:"([^"]*)"|\'([^\']*)\'|([^\s#]+))', text, re.M)
                    return next((g for g in m.groups() if g is not None), "") if m else ""
                host = host or _ex("HOST")
                user = user or _ex("USER")
                password = password or _ex("PASS")

        if not (host and user and password):
            return {"ok": False, "error": "تنظیمات FTPS_HOST / FTPS_USER / FTPS_PASS در config.env وارد نشده است."}

        ftps = ftplib.FTP_TLS()
        try:
            ftps.connect(host, port, timeout=15)
            ftps.login(user, password)
            ftps.prot_p()

            db_folders: list[str] = []
            latest_db_files = 0
            latest_db_bytes = 0
            try:
                ftps.cwd("/dbbackup")
                names = [n.rsplit("/", 1)[-1] for n in ftps.nlst() if re.match(r".*\d{4}-\d{2}-\d{2}$", n)]
                db_folders = sorted(names, reverse=True)
                if db_folders:
                    ftps.cwd(f"/dbbackup/{db_folders[0]}")
                    lines: list[str] = []
                    ftps.dir(lines.append)
                    for ln in lines:
                        parts = ln.split()
                        if len(parts) >= 9 and not ln.startswith("d"):
                            latest_db_files += 1
                            if parts[4].isdigit():
                                latest_db_bytes += int(parts[4])
            except Exception:
                pass

            whm_entries: list[str] = []
            try:
                ftps.cwd("/backup")
                whm_entries = sorted(
                    [n.rsplit("/", 1)[-1] for n in ftps.nlst() if n.rsplit("/", 1)[-1] not in (".", "..")],
                    reverse=True,
                )[:8]
            except Exception:
                pass

            return {
                "ok": True,
                "host": host,
                "db_folders_count": len(db_folders),
                "latest_db_folder": db_folders[0] if db_folders else "یافت نشد",
                "latest_db_files": latest_db_files,
                "latest_db_bytes": latest_db_bytes,
                "whm_entries": whm_entries,
            }
        except Exception as exc:
            return {"ok": False, "host": host, "error": str(exc)[:140]}
        finally:
            try:
                ftps.quit()
            except Exception:
                try:
                    ftps.close()
                except Exception:
                    pass

    return await asyncio.to_thread(_audit)
