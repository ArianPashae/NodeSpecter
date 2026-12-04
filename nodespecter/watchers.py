"""Background watchdogs, realtime security/WHM log tailer, uptime monitors, and daily reporting."""

from __future__ import annotations

import asyncio
import logging
import os
import re
import time
from collections import deque
from datetime import datetime
from typing import Any

from telegram import Bot, InlineKeyboardMarkup
from telegram.constants import ParseMode
from telegram.error import RetryAfter, TelegramError

from .collectors import (
    check_site_uptime,
    collect_backups_health,
    collect_cloudlinux_top,
    collect_imunify_malware,
    collect_litespeed,
    collect_mail_queue,
    collect_mariadb_redis,
    collect_nvme_smart,
    collect_security_firewall,
    collect_services,
    collect_ssl_certificates,
    collect_system_overview,
)
from .config import Config, RESTARTABLE_SERVICES, TEHRAN_TZ
from .db import StateDB
from .exec_utils import esc, fmt_bytes, fmt_uptime, jalali_str, progress_bar, split_html_safe
from .icons import ibtn, level_pe, pe

logger = logging.getLogger("nodespecter.watchers")

_RE_SSH_ACCEPT = re.compile(r"Accepted\s+(\S+)\s+for\s+(\S+)\s+from\s+([0-9a-fA-F:.]+)\s+port\s+(\d+)")
_RE_LFD_BLOCK = re.compile(r"Blocked\s+([0-9a-fA-F:.]+).*?\(([^)]+)\)")
_RE_WHM_NEW = re.compile(r"info\s+\[whostmgrd\]\s+([0-9a-fA-F:.]+)\s+NEW\s+([^:\s]+):[^\s]+\s+(.*)")


async def broadcast_admins(
    bot: Bot,
    cfg: Config,
    db: StateDB,
    text: str,
    reply_markup: InlineKeyboardMarkup | None = None,
    superadmin_only: bool = False,
) -> None:
    chunks = split_html_safe(text)
    targets = sorted(cfg.admin_chat_ids) if superadmin_only else db.get_all_notify_chat_ids(cfg.admin_chat_ids)
    for chat_id in targets:
        for idx, chunk in enumerate(chunks):
            rm = reply_markup if idx == len(chunks) - 1 else None
            for _attempt in range(2):
                try:
                    await bot.send_message(
                        chat_id=chat_id,
                        text=chunk,
                        parse_mode=ParseMode.HTML,
                        reply_markup=rm,
                        disable_web_page_preview=True,
                    )
                    break
                except RetryAfter as ra:
                    await asyncio.sleep(float(ra.retry_after) + 1.0)
                except TelegramError as exc:
                    logger.warning("Failed sending Telegram message to %s: %s", chat_id, exc)
                    break


async def build_daily_report_text(cfg: Config, db: StateDB) -> str:
    sys_info, svcs, nvmes, lve, backups, sec, mail, ls, ssl_info, mal = await asyncio.gather(
        collect_system_overview(),
        collect_services(),
        collect_nvme_smart(cfg),
        collect_cloudlinux_top("today"),
        collect_backups_health(cfg),
        collect_security_firewall(),
        collect_mail_queue(),
        collect_litespeed(),
        collect_ssl_certificates(),
        collect_imunify_malware(),
    )
    peaks = db.get_24h_summary()
    down_svcs = [s for s in svcs if not s.is_ok]
    root_disk = next((d for d in sys_info.disks if d["mount"] == "/"), None)
    expiring_ssl = [c for c in ssl_info.get("expiring_soon", []) if c["days_left"] <= 7.0]
    sites = db.list_sites(only_enabled=True)
    down_sites = [s for s in sites if not int(s["last_ok"])]

    lines = [
        f"{pe('sun')} <b>گزارش جامع روزانه Node Specter</b>",
        f"{pe('server')} سرور: <code>{esc(cfg.host_label)}</code>  •  {pe('calendar')} <code>{esc(jalali_str())}</code>",
        "──────────────",
        f"{pe('clock')} <b>آپتایم سرور:</b> {esc(fmt_uptime(sys_info.uptime_sec))}",
        (
            f"{pe('gear')} <b>سرویس‌ها:</b> {pe('green')} همه {len(svcs)} سرویس فعال هستند"
            if not down_svcs
            else f"{pe('gear')} <b>سرویس‌ها:</b> {pe('red')} قطع‌شده: <code>{esc(', '.join(s.name for s in down_svcs))}</code>"
        ),
        "",
        f"{pe('laptop')} <b>وضعیت منابع (فعلی / اوج ۲۴ ساعت):</b>",
        f"  • پردازنده: <code>{sys_info.cpu_pct:.1f}%</code> | Load: <code>{sys_info.load1:.2f}</code>",
        f"  • حافظه RAM: <code>{sys_info.ram_pct:.1f}%</code> ({esc(fmt_bytes(sys_info.ram_used))} از {esc(fmt_bytes(sys_info.ram_total))})",
    ]
    if peaks.get("samples", 0):
        lines.append(
            f"  • اوج شبانه‌روز: CPU <code>{peaks['max_cpu']:.1f}%</code> | Load <code>{peaks['max_load1']:.2f}</code> | "
            f"RAM <code>{peaks['max_ram']:.1f}%</code> | Req/s <code>{peaks['max_req_sec']:.1f}</code>"
        )

    lines.append("")
    lines.append(f"{pe('files')} <b>دیسک و درایوهای NVMe:</b>")
    if root_disk:
        lines.append(
            f"  • پارتیشن اصلی (/): {level_pe(root_disk['pct'], cfg.disk_warn_pct, cfg.disk_crit_pct)} "
            f"<code>{root_disk['pct']:.1f}%</code> (آزاد: <code>{esc(fmt_bytes(root_disk['free']))}</code>)"
        )
    for nv in nvmes:
        if "error" not in nv:
            lines.append(
                f"  • <code>{esc(nv['device'])}</code>: دما <code>{nv['temperature']}°C</code> | "
                f"کارکرد <code>{nv['percentage_used']}%</code> | خطا <code>{nv['media_errors']}</code>"
            )

    lines.append("")
    lines.append(f"{pe('globe')} <b>وب‌سرور، ایمیل و سایت‌های تحت پایش:</b>")
    if ls.get("available"):
        lines.append(f"  • LiteSpeed: <code>{ls['req_per_sec']}</code> درخواست/ثانیه | اتصالات SSL: <code>{ls['ssl_conn']}</code>")
    lines.append(f"  • صف ایمیل Exim: <code>{mail['total']}</code> پیام (فریز شده: <code>{mail['frozen']}</code>)")
    if sites:
        lines.append(
            f"  • سایت‌های تحت پایش: {pe('green') + ' همه ' + str(len(sites)) + ' سایت آنلاین' if not down_sites else pe('red') + ' ' + str(len(down_sites)) + ' سایت دارای خطا'}"
        )

    lines.append("")
    lines.append(f"{pe('wall')} <b>امنیت، بدافزار و گواهی‌های SSL:</b>")
    lines.append(
        f"  • فایروال: CSF مسدود <code>{sec['csf_deny_count']}</code> | Imunify Drop <code>{sec['imunify_drop_count']}</code> | Captcha <code>{sec['imunify_captcha_count']}</code>"
    )
    lines.append(
        f"  • بدافزار Imunify360: {'🟢 مورد فعال ندارد' if mal['malicious_count'] == 0 else '🔴 ' + str(mal['malicious_count']) + ' فایل آلوده شناسایی شده!'}"
    )
    lines.append(
        f"  • گواهی‌های SSL: {'🟢 تمام ' + str(ssl_info['valid_count']) + ' دامنه معتبر' if not expiring_ssl else '🟡 ' + str(len(expiring_ssl)) + ' گواهی نزدیک انقضا'}"
    )

    whm_b = backups.get("whm", {})
    db_b = backups.get("dbdaily", {})
    whm_str = f"{esc(whm_b.get('state', 'نامشخص'))} ({whm_b.get('age_hours', '?')} ساعت پیش)" if whm_b.get("found") else "یافت نشد"
    db_str = (
        f"پوشه <code>{esc(db_b.get('folder', '?'))}</code> ({db_b.get('db_files', 0)} فایل، {esc(fmt_bytes(db_b.get('total_size', 0)))})"
        if db_b.get("found")
        else "یافت نشد"
    )
    lines.append("")
    lines.append(f"{pe('folder_open')} <b>پشتیبان‌گیری:</b>")
    lines.append(f"  • بکاپ WHM: {whm_str}")
    lines.append(f"  • بکاپ دیتابیس: {db_str}")

    top_cpu = lve.get("top_cpu", [])[:3]
    if top_cpu:
        lines.append("")
        lines.append(f"{pe('fire')} <b>پرمصرف‌ترین اکانت‌های امروز (LVE):</b>")
        for idx, row in enumerate(top_cpu, 1):
            lines.append(
                f"  {idx}. <code>{esc(row['user'])}</code> — CPU <code>{row['acpu_pct_of_limit']}%</code> (اوج <code>{row['mcpu_pct_of_limit']}%</code>) | RAM <code>{esc(row['amem_human'])}</code>"
            )

    return "\n".join(lines)


class _LogTailer:
    """Inode-aware file tailer that tracks byte offset cleanly."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.inode: int | None = None
        self.offset: int = 0
        self._initialized = False

    def read_new_lines(self) -> list[str]:
        try:
            st = os.stat(self.path)
        except OSError:
            return []

        if not self._initialized:
            self.inode = st.st_ino
            self.offset = st.st_size
            self._initialized = True
            return []

        if st.st_ino != self.inode or st.st_size < self.offset:
            self.inode = st.st_ino
            self.offset = 0

        if st.st_size == self.offset:
            return []

        to_read = min(262144, st.st_size - self.offset)
        try:
            with open(self.path, "rb") as f:
                f.seek(self.offset)
                chunk = f.read(to_read)
                self.offset = f.tell()
            return chunk.decode("utf-8", errors="replace").splitlines()
        except OSError:
            return []


class WatchdogManager:
    def __init__(self, bot: Bot, cfg: Config, db: StateDB) -> None:
        self.bot = bot
        self.cfg = cfg
        self.db = db
        self._tasks: list[asyncio.Task[Any]] = []
        self._stop_event = asyncio.Event()
        self._secure_tailer = _LogTailer("/var/log/secure")
        self._lfd_tailer = _LogTailer("/var/log/lfd.log")
        self._whm_tailer = _LogTailer("/usr/local/cpanel/logs/session_log")
        self._lfd_block_times: deque[tuple[float, str, str]] = deque(maxlen=200)
        self._recent_whm_notified: dict[tuple[str, str], float] = {}

    def start(self) -> None:
        self._stop_event.clear()
        self._tasks = [
            asyncio.create_task(self._service_loop(), name="ns-services"),
            asyncio.create_task(self._resource_loop(), name="ns-resources"),
            asyncio.create_task(self._security_log_loop(), name="ns-logs"),
            asyncio.create_task(self._site_monitor_loop(), name="ns-sites"),
            asyncio.create_task(self._schedule_loop(), name="ns-schedule"),
        ]
        logger.info("Node Specter watchdogs started (%d loops)", len(self._tasks))

    async def stop(self) -> None:
        self._stop_event.set()
        for t in self._tasks:
            t.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()

    def _alerts_allowed(self) -> bool:
        muted, _ = self.db.is_muted()
        return not muted

    async def _maybe_notify_alert(
        self,
        key: str,
        status: str,
        val_text: str,
        trigger_msg: str,
        recover_msg: str,
        reply_markup: InlineKeyboardMarkup | None = None,
        superadmin_only: bool = False,
    ) -> None:
        action, _ = self.db.evaluate_alert(key, status, val_text, self.cfg.alert_cooldown_sec)
        if action == "none" or not self._alerts_allowed():
            return
        if action == "recover":
            await broadcast_admins(self.bot, self.cfg, self.db, recover_msg, superadmin_only=superadmin_only)
        else:
            prefix = f"{pe('refresh')} <b>یادآوری هشدار</b>\n" if action == "repeat" else ""
            if action == "escalate":
                prefix = f"{pe('siren')} <b>تشدید به وضعیت بحرانی</b>\n"
            await broadcast_admins(
                self.bot,
                self.cfg,
                self.db,
                prefix + trigger_msg,
                reply_markup=reply_markup,
                superadmin_only=superadmin_only,
            )

    async def _service_loop(self) -> None:
        await asyncio.sleep(15)
        while not self._stop_event.is_set():
            try:
                svcs = await collect_services()
                for s in svcs:
                    status = "ok" if s.is_ok else "crit"
                    kb = None
                    if not s.is_ok and s.name in RESTARTABLE_SERVICES:
                        kb = InlineKeyboardMarkup([
                            [ibtn(f"ریستارت {s.name}", f"act:restart:{s.name}", icon="refresh", style="danger")],
                        ])
                    await self._maybe_notify_alert(
                        key=f"svc:{s.name}",
                        status=status,
                        val_text=f"{s.active}/{s.substate}",
                        trigger_msg=(
                            f"{pe('red')} <b>توقف سرویس حیاتی!</b>\n"
                            f"──────────────\n"
                            f"• سرویس: <b>{esc(s.label)}</b> (<code>{esc(s.name)}</code>)\n"
                            f"• وضعیت: <code>{esc(s.active)} / {esc(s.substate)}</code>\n"
                            f"• زمان: <code>{esc(jalali_str(with_seconds=True))}</code>"
                        ),
                        recover_msg=(
                            f"{pe('ok')} <b>سرویس بازیابی شد</b>\n"
                            f"سرویس <b>{esc(s.label)}</b> (<code>{esc(s.name)}</code>) مجدداً فعال شد."
                        ),
                        reply_markup=kb,
                    )
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Error in service watchdog loop")

            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=30.0)
            except asyncio.TimeoutError:
                pass

    async def _resource_loop(self) -> None:
        await asyncio.sleep(20)
        cycle = 0
        while not self._stop_event.is_set():
            try:
                sys_info, mail = await asyncio.gather(collect_system_overview(), collect_mail_queue())

                warn_load = sys_info.cores * self.cfg.cpu_load_warn_factor
                crit_load = sys_info.cores * self.cfg.cpu_load_crit_factor
                load_status = "crit" if sys_info.load5 >= crit_load else ("warn" if sys_info.load5 >= warn_load else "ok")
                await self._maybe_notify_alert(
                    key="res:load5",
                    status=load_status,
                    val_text=f"{sys_info.load5:.2f}",
                    trigger_msg=(
                        f"{pe('red') if load_status == 'crit' else pe('warn')} <b>فشار بالای پردازنده (Load)</b>\n"
                        f"──────────────\n"
                        f"• Load (1/5/15m): <code>{sys_info.load1:.2f} / {sys_info.load5:.2f} / {sys_info.load15:.2f}</code>\n"
                        f"• مصرف CPU: <code>{sys_info.cpu_pct:.1f}%</code> | I/O Wait: <code>{sys_info.iowait_pct:.1f}%</code>"
                    ),
                    recover_msg=f"{pe('ok')} فشار پردازنده عادی شد (Load5: <code>{sys_info.load5:.2f}</code>).",
                    reply_markup=InlineKeyboardMarkup([
                        [
                            ibtn("پرمصرف‌های LVE", "menu:top:1h", icon="fire", style="primary"),
                            ibtn("تحلیل ترافیک وب", "menu:web_analyze", icon="siren", style="danger"),
                        ]
                    ]),
                )

                ram_status = "crit" if sys_info.ram_pct >= self.cfg.ram_crit_pct else ("warn" if sys_info.ram_pct >= self.cfg.ram_warn_pct else "ok")
                await self._maybe_notify_alert(
                    key="res:ram",
                    status=ram_status,
                    val_text=f"{sys_info.ram_pct:.1f}%",
                    trigger_msg=(
                        f"{pe('red') if ram_status == 'crit' else pe('warn')} <b>مصرف بالای حافظه RAM</b>\n"
                        f"──────────────\n"
                        f"• نمودار: <code>{progress_bar(sys_info.ram_pct)} {sys_info.ram_pct:.1f}%</code>\n"
                        f"• مصرفی: <code>{esc(fmt_bytes(sys_info.ram_used))}</code> از <code>{esc(fmt_bytes(sys_info.ram_total))}</code>\n"
                        f"• آزاد واقعی: <code>{esc(fmt_bytes(sys_info.ram_avail))}</code>"
                    ),
                    recover_msg=f"{pe('ok')} مصرف RAM به سطح امن برگشت (<code>{sys_info.ram_pct:.1f}%</code>).",
                )

                swap_status = "warn" if sys_info.swap_pct >= self.cfg.swap_warn_pct else "ok"
                await self._maybe_notify_alert(
                    key="res:swap",
                    status=swap_status,
                    val_text=f"{sys_info.swap_pct:.1f}%",
                    trigger_msg=(
                        f"{pe('warn')} <b>افزایش مصرف Swap</b>\n"
                        f"مصرف فعلی: <code>{sys_info.swap_pct:.1f}%</code> ({esc(fmt_bytes(sys_info.swap_used))} از {esc(fmt_bytes(sys_info.swap_total))})"
                    ),
                    recover_msg=f"{pe('ok')} مصرف Swap کاهش یافت (<code>{sys_info.swap_pct:.1f}%</code>).",
                )

                root_pct = 0.0
                for d in sys_info.disks:
                    mp = d["mount"]
                    pct = float(d["pct"])
                    if mp == "/":
                        root_pct = pct
                    w = self.cfg.disk_warn_pct if mp == "/" else 85.0
                    c = self.cfg.disk_crit_pct if mp == "/" else 95.0
                    d_status = "crit" if pct >= c else ("warn" if pct >= w else "ok")
                    await self._maybe_notify_alert(
                        key=f"res:disk:{mp}",
                        status=d_status,
                        val_text=f"{pct:.1f}%",
                        trigger_msg=(
                            f"{pe('red') if d_status == 'crit' else pe('warn')} <b>پر شدن فضای دیسک (<code>{esc(mp)}</code>)</b>\n"
                            f"──────────────\n"
                            f"• نمودار: <code>{progress_bar(pct)} {pct:.1f}%</code>\n"
                            f"• فضای آزاد: <code>{esc(fmt_bytes(d['free']))}</code> از <code>{esc(fmt_bytes(d['total']))}</code>"
                        ),
                        recover_msg=f"{pe('ok')} فضای دیسک <code>{esc(mp)}</code> آزاد شد (<code>{pct:.1f}%</code>).",
                    )

                q_tot = int(mail["total"])
                q_status = "crit" if q_tot >= self.cfg.exim_queue_crit else ("warn" if q_tot >= self.cfg.exim_queue_warn else "ok")
                await self._maybe_notify_alert(
                    key="res:exim_q",
                    status=q_status,
                    val_text=str(q_tot),
                    trigger_msg=(
                        f"{pe('red') if q_status == 'crit' else pe('warn')} <b>تجمع ایمیل در صف Exim</b>\n"
                        f"• کل صف: <code>{q_tot}</code> پیام | فریز شده: <code>{mail['frozen']}</code>"
                    ),
                    recover_msg=f"{pe('ok')} صف ایمیل Exim تخلیه شد (فعلی: <code>{q_tot}</code>).",
                    reply_markup=InlineKeyboardMarkup([
                        [ibtn("مدیریت صف ایمیل", "menu:mail", icon="mail_in", style="primary")]
                    ]),
                )

                if cycle % 5 == 0:
                    nvmes, ls, db_info, mal = await asyncio.gather(
                        collect_nvme_smart(self.cfg),
                        collect_litespeed(),
                        collect_mariadb_redis(self.cfg),
                        collect_imunify_malware(),
                    )
                    self.db.record_snapshot(
                        cpu_pct=sys_info.cpu_pct,
                        load1=sys_info.load1,
                        ram_pct=sys_info.ram_pct,
                        swap_pct=sys_info.swap_pct,
                        disk_pct=root_pct,
                        exim_q=q_tot,
                        ls_req_sec=float(ls.get("req_per_sec", 0.0)) if ls.get("available") else 0.0,
                        db_threads=int(db_info.get("mysql", {}).get("threads_running", 0)),
                    )

                    if mal.get("ok"):
                        mal_cnt = int(mal["malicious_count"])
                        first_item = mal["items"][0] if mal["items"] else {}
                        await self._maybe_notify_alert(
                            key="sec:imunify_malware",
                            status="crit" if mal_cnt > 0 else "ok",
                            val_text=str(mal_cnt),
                            trigger_msg=(
                                f"{pe('malware')} <b>شناسایی بدافزار جدید توسط Imunify360!</b>\n"
                                f"──────────────\n"
                                f"• تعداد فایل‌های فعال آلوده: <code>{mal_cnt}</code>\n"
                                f"• نمونه: کاربر <code>{esc(first_item.get('user', '?'))}</code> — <code>{esc(first_item.get('type', '?'))}</code>"
                            ),
                            recover_msg=f"{pe('ok')} تمام موارد بدافزار در Imunify360 پاک‌سازی شدند.",
                            reply_markup=InlineKeyboardMarkup([
                                [ibtn("مشاهده گزارش بدافزار", "menu:malware", icon="malware", style="danger")]
                            ]),
                        )

                    for nv in nvmes:
                        if "error" in nv:
                            continue
                        dev = nv["device"]
                        temp = nv["temperature"]
                        t_status = "crit" if temp >= self.cfg.nvme_temp_crit else ("warn" if temp >= self.cfg.nvme_temp_warn else "ok")
                        await self._maybe_notify_alert(
                            key=f"nvme:temp:{dev}",
                            status=t_status,
                            val_text=f"{temp}C",
                            trigger_msg=f"{pe('temp')} <b>دمای بالای درایو {esc(dev)}:</b> <code>{temp}°C</code>",
                            recover_msg=f"{pe('ok')} دمای {esc(dev)} عادی شد (<code>{temp}°C</code>).",
                        )

                        hw_bad = nv["critical_warning"] > 0 or nv["media_errors"] > 0 or nv["available_spare"] <= nv["available_spare_threshold"]
                        await self._maybe_notify_alert(
                            key=f"nvme:hw:{dev}",
                            status="crit" if hw_bad else "ok",
                            val_text=f"warn={nv['critical_warning']},err={nv['media_errors']},spare={nv['available_spare']}",
                            trigger_msg=(
                                f"{pe('siren')} <b>خطای سخت‌افزاری یا افت Spare در {esc(dev)}!</b>\n"
                                f"Warning: <code>{nv['critical_warning']}</code> | Media Errors: <code>{nv['media_errors']}</code> | "
                                f"Spare: <code>{nv['available_spare']}%</code>"
                            ),
                            recover_msg=f"{pe('ok')} وضعیت SMART درایو {esc(dev)} پاک شد.",
                        )

                        wear_key = f"nvme_last_wear_{dev}"
                        prev_wear_raw = self.db.get_setting(wear_key, "")
                        cur_wear = int(nv["percentage_used"])
                        if not prev_wear_raw:
                            self.db.set_setting(wear_key, str(cur_wear))
                        else:
                            prev_wear = int(prev_wear_raw)
                            if cur_wear >= prev_wear + 2:
                                self.db.set_setting(wear_key, str(cur_wear))
                                if self._alerts_allowed():
                                    await broadcast_admins(
                                        self.bot,
                                        self.cfg,
                                        self.db,
                                        f"{pe('files')} <b>افزایش فرسودگی SSD ({esc(dev)})</b>\n"
                                        f"میزان مصرف‌شده از <code>{prev_wear}%</code> به <code>{cur_wear}%</code> رسید.\n"
                                        f"خطای مدیا: <code>{nv['media_errors']}</code> | Spare: <code>{nv['available_spare']}%</code>",
                                    )

                cycle += 1
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Error in resource watchdog loop")

            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=60.0)
            except asyncio.TimeoutError:
                pass

    async def _site_monitor_loop(self) -> None:
        await asyncio.sleep(25)
        sem = asyncio.Semaphore(5)

        async def _probe_one(row) -> None:
            domain = str(row["domain"])
            url = str(row["url"])
            prev_streak = int(row["fail_streak"] or 0)
            async with sem:
                ok, code, ms, err = await check_site_uptime(url, timeout=10.0)

            streak = 0 if ok else (prev_streak + 1)
            self.db.update_site_result(domain, ok, code, ms, err, streak)

            if ok:
                await self._maybe_notify_alert(
                    key=f"site:{domain}",
                    status="ok",
                    val_text=f"{code} ({ms}ms)",
                    trigger_msg="",
                    recover_msg=(
                        f"{pe('ok')} <b>سایت مجدداً در دسترس قرار گرفت</b>\n"
                        f"• دامنه: <code>{esc(domain)}</code>\n"
                        f"• کد وضعیت: <code>{code}</code> | زمان پاسخ: <code>{ms}ms</code>"
                    ),
                )
            elif streak >= 2:
                await self._maybe_notify_alert(
                    key=f"site:{domain}",
                    status="crit",
                    val_text=err or f"HTTP {code}",
                    trigger_msg=(
                        f"{pe('red')} <b>اختلال در دسترسی سایت!</b>\n"
                        f"──────────────\n"
                        f"• دامنه: <code>{esc(domain)}</code>\n"
                        f"• آدرس: <code>{esc(url)}</code>\n"
                        f"• خطا: <code>{esc(err or f'HTTP {code}')}</code>\n"
                        f"• زمان: <code>{esc(jalali_str(with_seconds=True))}</code>"
                    ),
                    recover_msg="",
                    reply_markup=InlineKeyboardMarkup([
                        [
                            ibtn("پایش سایت‌ها", "menu:sites", icon="globe", style="primary"),
                            ibtn("تحلیل ترافیک وب", "menu:web_analyze", icon="siren", style="danger"),
                        ]
                    ]),
                )

        while not self._stop_event.is_set():
            try:
                sites = self.db.list_sites(only_enabled=True)
                if sites:
                    await asyncio.gather(*(_probe_one(s) for s in sites))
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Error in site uptime watchdog loop")

            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=120.0)
            except asyncio.TimeoutError:
                pass

    async def _security_log_loop(self) -> None:
        await asyncio.to_thread(self._secure_tailer.read_new_lines)
        await asyncio.to_thread(self._lfd_tailer.read_new_lines)
        await asyncio.to_thread(self._whm_tailer.read_new_lines)

        while not self._stop_event.is_set():
            try:
                sec_lines, lfd_lines, whm_lines = await asyncio.gather(
                    asyncio.to_thread(self._secure_tailer.read_new_lines),
                    asyncio.to_thread(self._lfd_tailer.read_new_lines),
                    asyncio.to_thread(self._whm_tailer.read_new_lines),
                )

                ssh_alerts_on = self.db.get_setting("ssh_login_alerts", "1") == "1"
                if ssh_alerts_on and self._alerts_allowed():
                    for line in sec_lines:
                        if "sshd" not in line or "Accepted " not in line:
                            continue
                        m = _RE_SSH_ACCEPT.search(line)
                        if m:
                            method, user, ip, port = m.groups()
                            if user == "root":
                                kb = InlineKeyboardMarkup([
                                    [
                                        ibtn("بررسی IP", f"act:inspectip:{ip}", icon="search", style="primary"),
                                        ibtn("مسدود کردن IP", f"act:banip_confirm:{ip}", icon="ban", style="danger"),
                                    ]
                                ])
                                await broadcast_admins(
                                    self.bot,
                                    self.cfg,
                                    self.db,
                                    f"{pe('lock_key')} <b>ورود موفق SSH به کاربر root</b>\n"
                                    f"──────────────\n"
                                    f"• آی‌پی: <code>{esc(ip)}</code> (پورت <code>{esc(port)}</code>)\n"
                                    f"• روش احراز: <code>{esc(method)}</code>\n"
                                    f"• زمان: <code>{esc(jalali_str(with_seconds=True))}</code>",
                                    reply_markup=kb,
                                    superadmin_only=True,
                                )

                whm_alerts_on = self.db.get_setting("whm_login_alerts", "1") == "1"
                if whm_alerts_on and self._alerts_allowed():
                    now_ts = time.time()
                    for line in whm_lines:
                        if "[whostmgrd]" not in line or " NEW " not in line:
                            continue
                        wm = _RE_WHM_NEW.search(line)
                        if not wm:
                            continue
                        ip, user, meta = wm.groups()
                        if ip in ("127.0.0.1", "::1"):
                            continue
                        last_ts = self._recent_whm_notified.get((user, ip), 0.0)
                        if (now_ts - last_ts) < 5.0:
                            continue
                        self._recent_whm_notified[(user, ip)] = now_ts
                        mm = re.search(r"method=([^,\s]+)", meta)
                        method = mm.group(1) if mm else "whm"
                        kb = InlineKeyboardMarkup([
                            [
                                ibtn("بررسی IP", f"act:inspectip:{ip}", icon="search", style="primary"),
                                ibtn("مسدود کردن IP", f"act:banip_confirm:{ip}", icon="ban", style="danger"),
                            ]
                        ])
                        await broadcast_admins(
                            self.bot,
                            self.cfg,
                            self.db,
                            f"{pe('lock_key')} <b>ورود موفق به پنل WHM</b>\n"
                            f"──────────────\n"
                            f"• کاربر: <code>{esc(user)}</code>\n"
                            f"• آی‌پی: <code>{esc(ip)}</code>\n"
                            f"• روش احراز: <code>{esc(method)}</code>\n"
                            f"• زمان: <code>{esc(jalali_str(with_seconds=True))}</code>",
                            reply_markup=kb,
                            superadmin_only=True,
                        )

                now = time.time()
                lfd_alerts_on = self.db.get_setting("lfd_alerts", "1") == "1"
                new_blocks = 0
                for line in lfd_lines:
                    bm = _RE_LFD_BLOCK.search(line)
                    if bm:
                        ip, reason = bm.groups()
                        self._lfd_block_times.append((now, ip, reason[:50]))
                        new_blocks += 1

                if new_blocks and lfd_alerts_on and self._alerts_allowed():
                    recent = [item for item in self._lfd_block_times if (now - item[0]) <= 300]
                    if len(recent) >= self.cfg.lfd_burst_threshold:
                        action, _ = self.db.evaluate_alert("sec:lfd_burst", "warn", str(len(recent)), 900)
                        if action in ("trigger", "repeat"):
                            sample_ips = ", ".join(x[1] for x in recent[-5:])
                            await broadcast_admins(
                                self.bot,
                                self.cfg,
                                self.db,
                                f"{pe('wall')} <b>افزایش ناگهانی حملات و بلاک‌های LFD</b>\n"
                                f"در ۵ دقیقهٔ اخیر <code>{len(recent)}</code> آی‌پی مسدود شدند.\n"
                                f"نمونه: <code>{esc(sample_ips)}</code>",
                            )
                    else:
                        self.db.evaluate_alert("sec:lfd_burst", "ok", "normal", 900)

            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Error in security log watchdog loop")

            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=15.0)
            except asyncio.TimeoutError:
                pass

    async def _schedule_loop(self) -> None:
        await asyncio.sleep(10)
        while not self._stop_event.is_set():
            try:
                now_ir = datetime.now(TEHRAN_TZ)
                today_key = now_ir.strftime("%Y-%m-%d")

                daily_on = self.db.get_setting("daily_enabled", "1") == "1"
                target_h = int(self.db.get_setting("daily_hour_tehran", str(self.cfg.daily_hour_tehran)))
                target_m = int(self.db.get_setting("daily_minute_tehran", str(self.cfg.daily_minute_tehran)))
                if daily_on and self.db.get_setting("daily_last_sent", "") != today_key:
                    if (now_ir.hour, now_ir.minute) >= (target_h, target_m) and now_ir.hour == target_h:
                        self.db.set_setting("daily_last_sent", today_key)
                        report = await build_daily_report_text(self.cfg, self.db)
                        await broadcast_admins(self.bot, self.cfg, self.db, report)

                if self.db.get_setting("backup_chk_last", "") != today_key and now_ir.hour == 7 and now_ir.minute >= 30:
                    self.db.set_setting("backup_chk_last", today_key)
                    bk, ssl_info = await asyncio.gather(collect_backups_health(self.cfg), collect_ssl_certificates())
                    problems: list[str] = []
                    db_b = bk.get("dbdaily", {})
                    if self.cfg.dbbackup_dir.is_dir() and (not db_b.get("found") or not db_b.get("ok")):
                        problems.append(
                            f"بکاپ روزانه دیتابیس جدید یا سالم نیست (آخرین پوشه: {db_b.get('folder', 'نامشخص')}، {db_b.get('age_hours', '?')} ساعت پیش)."
                        )
                    whm_b = bk.get("whm", {})
                    if whm_b.get("found") and whm_b.get("age_hours", 999) < 24 and not whm_b.get("ok"):
                        problems.append(f"بکاپ WHM امروز وضعیت کامل نداشت: {whm_b.get('state', 'نامشخص')}")
                    for c in ssl_info.get("expiring_soon", []):
                        if c["days_left"] <= 7.0:
                            problems.append(f"گواهی SSL دامنه/سرویس {c['name']} تا {c['days_left']} روز دیگر منقضی می‌شود.")
                    if problems and self._alerts_allowed():
                        await broadcast_admins(
                            self.bot,
                            self.cfg,
                            self.db,
                            f"{pe('warn')} <b>گزارش بررسی شبانه بکاپ و SSL</b>\n──────────────\n• " + "\n• ".join(esc(p) for p in problems),
                            reply_markup=InlineKeyboardMarkup([
                                [
                                    ibtn("پشتیبان‌گیری", "menu:backups", icon="folder_open", style="primary"),
                                    ibtn("گواهی‌های SSL", "menu:ssl", icon="lock"),
                                ]
                            ]),
                        )
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Error in schedule loop")

            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=30.0)
            except asyncio.TimeoutError:
                pass
