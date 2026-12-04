"""Hardened administrative control actions with strict validation and audit logging."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import socket
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from .config import Config, RESTARTABLE_SERVICES
from .db import StateDB
from .exec_utils import run_cmd, tail_lines

_COMMENT_RE = re.compile(r"[^a-zA-Z0-9_.\-: ]")
_CPANEL_USER_RE = re.compile(r"^[a-z][a-z0-9]{0,15}$")
_DOMAIN_RE = re.compile(r"^(?=.{3,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}$")


@dataclass(frozen=True)
class ActionResult:
    ok: bool
    message: str
    detail: str = ""


def validate_cpanel_username(raw_user: str) -> tuple[bool, str]:
    u = raw_user.strip().lower()
    if not _CPANEL_USER_RE.match(u):
        return False, "نام کاربری cPanel معتبر نیست (حروف کوچک انگلیسی و عدد، حداکثر ۱۶ کاراکتر)."
    return True, u


async def validate_monitor_target(raw: str) -> tuple[bool, str, str]:
    """Validate a domain or http(s) URL for uptime monitoring and reject internal/SSRF targets."""
    text = raw.strip()
    if not text:
        return False, "لطفاً نام دامنه یا آدرس سایت را وارد کنید (مثلاً example.com).", ""

    url = text if "://" in text else f"https://{text}"
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False, "فقط آدرس‌های معتبر http یا https مجاز هستند.", ""
    if parsed.username or parsed.password:
        return False, "وجود نام کاربری یا رمز داخل آدرس مجاز نیست.", ""

    host = parsed.hostname.lower().rstrip(".")
    if not _DOMAIN_RE.match(host):
        return False, "فرمت نام دامنه معتبر نیست (مثال صحیح: example.com).", ""

    def _resolve_public() -> tuple[bool, str]:
        try:
            infos = socket.getaddrinfo(host, None)
        except socket.gaierror:
            return False, f"امکان تبدیل DNS برای دامنه {host} وجود ندارد."
        for info in infos:
            ip_str = info[4][0].split("%")[0]
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            if (
                ip_obj.is_loopback
                or ip_obj.is_private
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_unspecified
            ):
                return False, "پایش آی‌پی‌های داخلی یا خصوصی (SSRF) مجاز نیست."
        return True, ""

    ok_dns, err_dns = await asyncio.to_thread(_resolve_public)
    if not ok_dns:
        return False, err_dns, ""

    clean_url = f"{parsed.scheme}://{host}"
    if parsed.port:
        clean_url += f":{parsed.port}"
    clean_url += parsed.path or "/"
    if parsed.query:
        clean_url += f"?{parsed.query}"
    return True, host, clean_url


async def is_recent_ssh_login_ip(ip_str: str) -> bool:
    """Return True if this IP had a recent accepted SSH login (anti-lockout guard)."""
    def _chk() -> bool:
        for line in tail_lines("/var/log/secure", max_lines=150, max_bytes=65536):
            if "Accepted " in line and "sshd" in line and f" from {ip_str} " in line:
                return True
        return False
    return await asyncio.to_thread(_chk)


def validate_public_ip(
    raw_ip: str,
    allow_ban_check: bool = False,
    server_own_ips: frozenset[str] = frozenset(),
) -> tuple[bool, str]:
    """Validate an IPv4 or IPv6 address and block unsafe/reserved ranges."""
    candidate = raw_ip.strip()
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return False, "فرمت آی‌پی معتبر نیست. نمونه صحیح: 203.0.113.10"

    if ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_multicast or ip_obj.is_unspecified or ip_obj.is_link_local:
        return False, "آی‌پی‌های لوکال یا خصوصی مجاز نیستند."

    if allow_ban_check and str(ip_obj) in server_own_ips:
        return False, "این آی‌پی متعلق به خود سرور/گیت‌وی است و مسدود کردن آن مجاز نیست."

    return True, str(ip_obj)


async def inspect_ip(raw_ip: str) -> ActionResult:
    ok, clean_ip = validate_public_ip(raw_ip)
    if not ok:
        return ActionResult(False, clean_ip)

    csf_res, im_drop_res, im_cap_res = await asyncio.gather(
        run_cmd(["csf", "-g", clean_ip], timeout=12.0),
        run_cmd(["imunify360-agent", "ip-list", "local", "list", "--purpose", "drop", "--by-ip", clean_ip, "--json"], timeout=10.0),
        run_cmd(["imunify360-agent", "ip-list", "local", "list", "--purpose", "captcha", "--by-ip", clean_ip, "--json"], timeout=10.0),
    )

    csf_summary_lines: list[str] = []
    for line in csf_res.stdout.splitlines():
        s = line.strip()
        if any(k in s for k in ("csf.deny:", "csf.allow:", "Temporary Block:", "DENYIN", "DENYOUT", "ALLOWIN", "No matches found")):
            csf_summary_lines.append(s)

    im_notes: list[str] = []
    for label, res_obj in (("Drop", im_drop_res), ("Captcha", im_cap_res)):
        if res_obj.ok and res_obj.stdout.strip():
            try:
                items = json.loads(res_obj.stdout).get("items", [])
                if items:
                    im_notes.append(f"Imunify360 ({label}): {items[0].get('comment', 'blocked')}")
            except Exception:
                pass

    details = []
    if csf_summary_lines:
        details.extend(csf_summary_lines[:10])
    else:
        details.append("CSF: مورد خاصی ثبت نشده یا خروجی کوتاه بود.")
    if im_notes:
        details.extend(im_notes)
    else:
        details.append("Imunify360: در لیست Drop/Captcha محلی نیست.")

    return ActionResult(True, f"وضعیت آی‌پی {clean_ip}", "\n".join(details))


async def allow_and_unblock_ip(
    db: StateDB,
    chat_id: int,
    actor: str,
    raw_ip: str,
    note: str = "tg-admin",
) -> ActionResult:
    ok, clean_ip = validate_public_ip(raw_ip)
    if not ok:
        return ActionResult(False, clean_ip)

    safe_note = _COMMENT_RE.sub("", f"tg-admin:{chat_id} {note}")[:60].strip()

    dr = await run_cmd(["csf", "-dr", clean_ip], timeout=12.0)
    tr = await run_cmd(["csf", "-tr", clean_ip], timeout=12.0)
    allow_r = await run_cmd(["csf", "-a", clean_ip, safe_note], timeout=15.0)
    im_del_drop = await run_cmd(["imunify360-agent", "ip-list", "local", "delete", "--purpose", "drop", clean_ip], timeout=10.0)
    im_del_cap = await run_cmd(["imunify360-agent", "ip-list", "local", "delete", "--purpose", "captcha", clean_ip], timeout=10.0)

    detail_lines = [
        f"CSF Allow: {(allow_r.stdout or allow_r.stderr).strip()[:160]}",
        f"CSF Unban: {(dr.stdout or dr.stderr).strip()[:100]}",
        f"CSF Temp: {(tr.stdout or tr.stderr).strip()[:100]}",
        f"Imunify Drop Clear: rc={im_del_drop.rc} | Captcha Clear: rc={im_del_cap.rc}",
    ]
    success = allow_r.ok or ("already in the allow file" in (allow_r.stdout + allow_r.stderr).lower())
    db.log_audit(chat_id, actor, "allow_ip", clean_ip, "ok" if success else f"rc={allow_r.rc}")
    msg = f"آی‌پی {clean_ip} در فایروال آزاد و مجاز شد." if success else f"خطا در مجاز کردن آی‌پی {clean_ip}"
    return ActionResult(success, msg, "\n".join(detail_lines))


async def ban_ip(
    db: StateDB,
    cfg: Config,
    chat_id: int,
    actor: str,
    raw_ip: str,
    note: str = "tg-ban",
) -> ActionResult:
    ok, clean_ip = validate_public_ip(raw_ip, allow_ban_check=True, server_own_ips=cfg.server_own_ips)
    if not ok:
        return ActionResult(False, clean_ip)

    safe_note = _COMMENT_RE.sub("", f"tg-ban:{chat_id} {note}")[:60].strip()
    res = await run_cmd(["csf", "-d", clean_ip, safe_note], timeout=15.0)
    out = (res.stdout or res.stderr).strip()
    success = res.ok or ("already in the deny file" in out.lower())
    db.log_audit(chat_id, actor, "ban_ip", clean_ip, "ok" if success else f"rc={res.rc}")
    msg = f"آی‌پی {clean_ip} در فایروال مسدود شد." if success else f"خطا در مسدودسازی {clean_ip}"
    return ActionResult(success, msg, out[:300])


async def unban_only_ip(
    db: StateDB,
    chat_id: int,
    actor: str,
    raw_ip: str,
) -> ActionResult:
    ok, clean_ip = validate_public_ip(raw_ip)
    if not ok:
        return ActionResult(False, clean_ip)

    dr = await run_cmd(["csf", "-dr", clean_ip], timeout=12.0)
    tr = await run_cmd(["csf", "-tr", clean_ip], timeout=12.0)
    im_drop = await run_cmd(["imunify360-agent", "ip-list", "local", "delete", "--purpose", "drop", clean_ip], timeout=10.0)
    im_cap = await run_cmd(["imunify360-agent", "ip-list", "local", "delete", "--purpose", "captcha", clean_ip], timeout=10.0)
    db.log_audit(chat_id, actor, "unban_ip", clean_ip, f"dr={dr.rc},tr={tr.rc}")
    detail = (
        f"CSF Deny Remove: {(dr.stdout or dr.stderr).strip()[:120]}\n"
        f"CSF Temp Remove: {(tr.stdout or tr.stderr).strip()[:120]}\n"
        f"Imunify rc=({im_drop.rc}, {im_cap.rc})"
    )
    return ActionResult(True, f"رفع مسدودیت برای {clean_ip} انجام شد (بدون افزودن به لیست سفید).", detail)


async def restart_service(db: StateDB, chat_id: int, actor: str, svc: str) -> ActionResult:
    if svc not in RESTARTABLE_SERVICES:
        return ActionResult(False, f"ریستارت سرویس {svc} از راه دور مجاز نیست.")

    res = await run_cmd(["systemctl", "restart", svc], timeout=45.0)
    await asyncio.sleep(1.0)
    chk = await run_cmd(["systemctl", "is-active", svc], timeout=8.0)
    state = chk.stdout.strip() or "unknown"
    success = res.ok and state == "active"
    db.log_audit(chat_id, actor, "restart_service", svc, state)
    msg = f"سرویس {svc} ریستارت شد (وضعیت فعلی: {state})." if success else f"ریستارت {svc} با مشکل مواجه شد (وضعیت: {state})."
    return ActionResult(success, msg, (res.stderr or res.stdout).strip()[:250])


async def kill_mysql_query(db: StateDB, chat_id: int, actor: str, query_id: int) -> ActionResult:
    if not isinstance(query_id, int) or query_id <= 0:
        return ActionResult(False, "شناسهٔ کوئری معتبر نیست.")

    res = await run_cmd(["mysql", "-e", f"KILL QUERY {query_id}"], timeout=8.0)
    db.log_audit(chat_id, actor, "kill_mysql_query", str(query_id), "ok" if res.ok else res.stderr[:80])
    if res.ok:
        return ActionResult(True, f"کوئری شماره {query_id} متوقف شد.")
    return ActionResult(False, f"امکان توقف کوئری {query_id} نبود.", res.stderr.strip()[:200])


async def flush_exim_queue(db: StateDB, chat_id: int, actor: str) -> ActionResult:
    res = await run_cmd(["exim", "-qf"], timeout=35.0)
    db.log_audit(chat_id, actor, "flush_exim_queue", "exim", f"rc={res.rc}")
    msg = "صف ایمیل Exim پردازش شد." if res.ok or res.timed_out else "خطا در پردازش صف ایمیل."
    return ActionResult(res.ok or res.timed_out, msg, (res.stderr or res.stdout).strip()[:200])


async def purge_frozen_exim(db: StateDB, chat_id: int, actor: str) -> ActionResult:
    ids_res = await run_cmd(["exiqgrep", "-zi"], timeout=10.0)
    ids = [line.strip() for line in ids_res.stdout.splitlines() if re.match(r"^[a-zA-Z0-9\-]+$", line.strip())]
    if not ids:
        return ActionResult(True, "هیچ ایمیل فریز شده‌ای در صف وجود ندارد.")

    removed = 0
    for i in range(0, len(ids), 40):
        batch = ids[i : i + 40]
        rm_res = await run_cmd(["exim", "-Mrm", *batch], timeout=20.0)
        if rm_res.ok:
            removed += len(batch)
    db.log_audit(chat_id, actor, "purge_exim_frozen", str(len(ids)), f"removed={removed}")
    return ActionResult(True, f"تعداد {removed} پیام فریز شده از صف Exim پاک شد.")


async def trigger_backup_job(db: StateDB, cfg: Config, chat_id: int, actor: str, kind: str) -> ActionResult:
    ts = int(time.time())
    if kind == "dbdaily":
        script = cfg.dbbackup_script.strip()
        if not script or not (Path(script).is_file() and os.access(script, os.X_OK)):
            return ActionResult(False, "اسکریپت بکاپ روزانه دیتابیس (DBBACKUP_SCRIPT) در config.env تنظیم یا فعال نشده است.")
        unit = f"nodespecter-dbdaily-{ts}"
        cmd = ["systemd-run", "--unit", unit, "--description=Node Specter manual DB backup", script]
        label = "بکاپ روزانهٔ دیتابیس‌ها"
    elif kind == "whm":
        unit = f"nodespecter-whmbackup-{ts}"
        cmd = ["systemd-run", "--unit", unit, "--description=Node Specter manual WHM backup", "/usr/local/cpanel/bin/backup"]
        label = "بکاپ کامل WHM"
    else:
        return ActionResult(False, "نوع بکاپ نامعتبر است.")

    res = await run_cmd(cmd, timeout=12.0)
    db.log_audit(chat_id, actor, f"trigger_backup_{kind}", unit, "started" if res.ok else res.stderr[:100])
    if res.ok:
        return ActionResult(True, f"{label} در پس‌زمینه شروع شد.", f"واحد اجرا: {unit}")
    return ActionResult(False, f"خطا در شروع {label}", (res.stderr or res.stdout).strip()[:200])
