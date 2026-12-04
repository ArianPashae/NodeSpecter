"""Telegram UI, RBAC access control, and interactive management flows for Node Specter."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from telegram import InlineKeyboardMarkup, Update
from telegram.constants import ParseMode
from telegram.error import BadRequest
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

from . import actions
from .collectors import (
    check_site_uptime,
    collect_backups_health,
    collect_cloudlinux_top,
    collect_cpanel_account,
    collect_cpanel_accounts_list,
    collect_imunify_malware,
    collect_litespeed,
    collect_mail_queue,
    collect_mariadb_redis,
    collect_nvme_smart,
    collect_remote_ftps_audit,
    collect_security_firewall,
    collect_server_domains,
    collect_services,
    collect_ssl_certificates,
    collect_system_overview,
    collect_web_spike_analysis,
)
from .config import Config, RESTARTABLE_SERVICES
from .db import StateDB
from .exec_utils import esc, fmt_bytes, fmt_rate, fmt_uptime, jalali_str, progress_bar, split_html_safe
from .icons import ibtn, level_pe, pe
from .watchers import build_daily_report_text

logger = logging.getLogger("nodespecter.ui")

_DIVIDER = "──────────────"
_SITES_PER_PAGE = 10


class NodeSpecterUI:
    def __init__(self, cfg: Config, db: StateDB) -> None:
        self.cfg = cfg
        self.db = db
        self._pending_input: dict[int, dict[str, Any]] = {}

    def _get_role(self, update: Update) -> str | None:
        """Strictly require private chat and known admin role (superadmin | operator | viewer)."""
        user = update.effective_user
        chat = update.effective_chat
        if not user or not chat:
            return None
        if chat.type != "private" or user.id != chat.id:
            logger.warning("Ignored non-private interaction: chat_id=%s type=%s uid=%s", chat.id, chat.type, user.id)
            return None
        role = self.db.get_admin_role(user.id, self.cfg.admin_chat_ids)
        if role is None:
            logger.warning("Unauthorized access attempt from uid=%s", user.id)
        return role

    def _actor_name(self, update: Update) -> str:
        user = update.effective_user
        if not user:
            return "unknown"
        return f"@{user.username}" if user.username else str(user.id)

    async def _deny_permission(self, update: Update, required: str = "سوپرادمین") -> None:
        msg = f"سطح دسترسی شما برای این عملیات کافی نیست (نیاز به سطح {required})."
        if update.callback_query:
            await update.callback_query.answer(msg, show_alert=True)
        elif update.effective_message:
            await update.effective_message.reply_text(f"{pe('lock')} {esc(msg)}", parse_mode=ParseMode.HTML)

    async def _send_or_edit(
        self,
        update: Update,
        text: str,
        reply_markup: InlineKeyboardMarkup | None = None,
        force_new: bool = False,
    ) -> None:
        chunks = split_html_safe(text)
        query = update.callback_query
        if query and not force_new and len(chunks) == 1:
            try:
                await query.edit_message_text(
                    text=chunks[0],
                    parse_mode=ParseMode.HTML,
                    reply_markup=reply_markup,
                    disable_web_page_preview=True,
                )
                return
            except BadRequest as exc:
                if "Message is not modified" in str(exc):
                    await query.answer("اطلاعات به‌روز است.", show_alert=False)
                    return
        msg = update.effective_message
        if not msg:
            return
        for idx, chunk in enumerate(chunks):
            rm = reply_markup if idx == len(chunks) - 1 else None
            await msg.reply_text(
                text=chunk,
                parse_mode=ParseMode.HTML,
                reply_markup=rm,
                disable_web_page_preview=True,
            )

    # ---------- View Renderers ----------

    async def _render_home(self, role: str = "superadmin") -> tuple[str, InlineKeyboardMarkup]:
        sys_info, svcs, mail, ls = await asyncio.gather(
            collect_system_overview(),
            collect_services(),
            collect_mail_queue(),
            collect_litespeed(),
        )
        down = [s for s in svcs if not s.is_ok]
        up_cnt = len(svcs) - len(down)
        root_disk = next((d for d in sys_info.disks if d["mount"] == "/"), None)
        muted, mute_sec = self.db.is_muted()
        sites = self.db.list_sites(only_enabled=True)
        down_sites = [s for s in sites if not int(s["last_ok"])]

        role_badge = {"superadmin": "سوپرادمین", "operator": "اپراتور پشتیبانی", "viewer": "ناظر (فقط مشاهده)"}.get(role, role)
        svc_line = (
            f"{pe('green')} همهٔ {len(svcs)} سرویس فعال"
            if not down
            else f"{pe('red')} {up_cnt}/{len(svcs)} فعال  (قطع: <code>{esc(', '.join(s.name for s in down))}</code>)"
        )
        disk_str = f"{root_disk['pct']:.1f}%  •  {fmt_bytes(root_disk['free'])} آزاد" if root_disk else "?"
        ls_str = f"{ls['req_per_sec']} req/s  •  SSL: {ls['ssl_conn']}" if ls.get("available") else "غیرفعال"
        if not sites:
            sites_line = "سایتی ثبت نشده است"
        elif not down_sites:
            sites_line = f"{pe('green')} همهٔ {len(sites)} سایت آنلاین"
        else:
            sites_line = f"{pe('red')} {len(down_sites)} از {len(sites)} سایت دارای خطا"

        lines = [
            f"{pe('crown')} <b>Node Specter — مانیتورینگ و مدیریت سرور</b>",
            f"{pe('server')} <code>{esc(self.cfg.host_label)}</code>  •  {pe('clock')} <code>{esc(jalali_str())}</code>",
            _DIVIDER,
            f"{pe('gear')} <b>سرویس‌ها:</b>  {svc_line}",
            f"{pe('rocket')} <b>آپتایم سرور:</b>  {esc(fmt_uptime(sys_info.uptime_sec))}",
            "",
            f"{pe('laptop')} <b>پردازنده و حافظه:</b>",
            f"  • پردازنده: <code>{sys_info.cpu_pct:.1f}%</code>  |  Load: <code>{sys_info.load1:.2f} / {sys_info.load5:.2f}</code> ({sys_info.cores} هسته)",
            f"  • حافظه RAM: {level_pe(sys_info.ram_pct, self.cfg.ram_warn_pct, self.cfg.ram_crit_pct)} <code>{progress_bar(sys_info.ram_pct)} {sys_info.ram_pct:.1f}%</code>",
            f"    مصرف‌شده: <code>{esc(fmt_bytes(sys_info.ram_used))}</code> از <code>{esc(fmt_bytes(sys_info.ram_total))}</code>",
            "",
            f"{pe('files')} <b>فضا، ترافیک وب و پایش‌ها:</b>",
            f"  • دیسک اصلی (/): <code>{esc(disk_str)}</code>",
            f"  • وب‌سرور LiteSpeed: <code>{esc(ls_str)}</code>",
            f"  • صف ایمیل Exim: <code>{mail['total']}</code>  |  پایش سایت‌ها: {sites_line}",
            f"  • سطح دسترسی: <code>{esc(role_badge)}</code>",
        ]
        if muted:
            lines.append(f"\n{pe('mute')} <i>هشدارها تا {mute_sec // 60} دقیقهٔ دیگر غیرفعال هستند.</i>")

        rows = [
            [
                ibtn("منابع و شبکه", "menu:status", icon="chart", style="primary"),
                ibtn("سرویس‌ها و وب", "menu:services", icon="gear", style="primary"),
            ],
            [
                ibtn("پرمصرف‌ها (LVE)", "menu:top:1h", icon="fire", style="success"),
                ibtn("دیتابیس و ردیس", "menu:db", icon="laptop", style="success"),
            ],
            [
                ibtn("پایش سایت‌ها", "menu:sites", icon="globe", style="primary"),
                ibtn("تحلیل ترافیک و خطای وب", "menu:web_analyze", icon="siren", style="danger"),
            ],
            [
                ibtn("امنیت و فایروال", "menu:sec", icon="wall", style="danger"),
                ibtn("پایش بدافزار", "menu:malware", icon="malware", style="danger"),
            ],
            [
                ibtn("دیسک و NVMe", "menu:disk", icon="files", style="primary"),
                ibtn("پشتیبان‌گیری", "menu:backups", icon="folder_open", style="primary"),
            ],
            [
                ibtn("صف ایمیل Exim", "menu:mail", icon="mail", style="primary"),
                ibtn("گواهی‌های SSL", "menu:ssl", icon="lock", style="primary"),
            ],
            [
                ibtn("بررسی اکانت cPanel", "menu:cpanel_list:0", icon="user", style="primary"),
                ibtn("کنترل سریع", "menu:controls", icon="bolt", style="success")
                if role in ("superadmin", "operator")
                else ibtn("گزارش جامع", "act:daily_now", icon="sun", style="success"),
            ],
            [
                ibtn("تنظیمات و دسترسی‌ها", "menu:settings", icon="bell", style="primary")
                if role == "superadmin"
                else ibtn("بروزرسانی", "menu:home", icon="refresh", style="primary"),
                ibtn("بروزرسانی", "menu:home", icon="refresh", style="primary"),
            ],
        ]
        if role != "superadmin":
            rows[-1] = [ibtn("بروزرسانی", "menu:home", icon="refresh", style="primary")]
        return "\n".join(lines), InlineKeyboardMarkup(rows)

    async def _render_status(self) -> tuple[str, InlineKeyboardMarkup]:
        s = await collect_system_overview()
        peaks = self.db.get_24h_summary()

        lines = [
            f"{pe('chart')} <b>جزئیات کامل منابع و شبکه</b>",
            f"{pe('clock')} <code>{esc(jalali_str(with_seconds=True))}</code>",
            _DIVIDER,
            f"{pe('laptop')} <b>پردازنده ({s.cores} هسته):</b>",
            f"  • مصرف کل: <code>{s.cpu_pct:.1f}%</code>  |  I/O Wait: <code>{s.iowait_pct:.1f}%</code>",
            f"  • میانگین بار (Load): <code>{s.load1:.2f}</code> (۱د)  •  <code>{s.load5:.2f}</code> (۵د)  •  <code>{s.load15:.2f}</code> (۱۵د)",
            "",
            f"{pe('brain')} <b>حافظه RAM و Swap:</b>",
            f"  • RAM: <code>{progress_bar(s.ram_pct)} {s.ram_pct:.1f}%</code>",
            f"    مصرف‌شده: <code>{esc(fmt_bytes(s.ram_used))}</code>  |  آزاد واقعی: <code>{esc(fmt_bytes(s.ram_avail))}</code> از <code>{esc(fmt_bytes(s.ram_total))}</code>",
            f"  • Swap: <code>{s.swap_pct:.1f}%</code> ({esc(fmt_bytes(s.swap_used))} از {esc(fmt_bytes(s.swap_total))})",
            "",
            f"{pe('globe')} <b>ترافیک و اتصالات شبکه:</b>",
            f"  • نرخ انتقال: {pe('down')} <code>{esc(fmt_rate(s.net_rx_bps))}</code>  |  {pe('up')} <code>{esc(fmt_rate(s.net_tx_bps))}</code>",
            f"  • TCP فعال: <code>{s.tcp_estab}</code>  |  TimeWait: <code>{s.tcp_tw}</code>  |  SynRecv: <code>{s.tcp_syn}</code>",
        ]
        if peaks.get("samples", 0):
            lines.extend([
                "",
                f"{pe('trend_up')} <b>اوج ۲۴ ساعت اخیر ({peaks['samples']} نمونه):</b>",
                f"  • CPU: <code>{peaks['max_cpu']:.1f}%</code>  |  Load: <code>{peaks['max_load1']:.2f}</code>  |  RAM: <code>{peaks['max_ram']:.1f}%</code>",
            ])

        if s.top_procs:
            lines.extend(["", f"{pe('fire')} <b>پروسه‌های پرمصرف لحظه‌ای (Top 6):</b>"])
            for p in s.top_procs:
                lines.append(
                    f"  • <code>{esc(p['name'])}</code> (<code>{esc(p['user'])}</code>): CPU <code>{p['cpu']:.1f}%</code> | RAM <code>{esc(fmt_bytes(p['rss']))}</code>"
                )

        kb = InlineKeyboardMarkup([
            [
                ibtn("بروزرسانی", "menu:status", icon="refresh", style="primary"),
                ibtn("پرمصرف‌های LVE", "menu:top:1h", icon="fire", style="success"),
            ],
            [ibtn("بازگشت به داشبورد", "menu:home", icon="home")],
        ])
        return "\n".join(lines), kb

    async def _render_services(self, role: str) -> tuple[str, InlineKeyboardMarkup]:
        svcs, ls = await asyncio.gather(collect_services(), collect_litespeed())
        lines = [
            f"{pe('gear')} <b>وضعیت سرویس‌ها و LiteSpeed Enterprise</b>",
            f"{pe('clock')} <code>{esc(jalali_str(with_seconds=True))}</code>",
            _DIVIDER,
        ]
        for s in svcs:
            icon = pe("green") if s.is_ok else pe("red")
            mem_txt = f"  •  <code>{fmt_bytes(s.mem_bytes)}</code>" if s.mem_bytes > 0 else ""
            lines.append(f"{icon} <b>{esc(s.label)}</b> (<code>{esc(s.name)}</code>){mem_txt}")

        if ls.get("available"):
            lines.extend([
                "",
                f"{pe('bolt')} <b>آمار زنده وب‌سرور LiteSpeed:</b>",
                f"  • نسخه: <code>{esc(ls['version'])}</code>  |  آپتایم: <code>{esc(ls['uptime'])}</code>",
                f"  • ترافیک: <code>{ls['req_per_sec']}</code> req/s  |  در حال پردازش: <code>{ls['req_processing']}</code>  |  کل: <code>{ls['tot_reqs']:,}</code>",
                f"  • اتصالات: SSL <code>{ls['ssl_conn']}</code>  |  Plain <code>{ls['plain_conn']}</code>  |  Cache Hits/s <code>{ls['cache_hits_sec']}</code>",
            ])
            if ls.get("top_vhosts"):
                lines.append("  • پربازدیدترین دامنه‌ها در این لحظه:")
                for v in ls["top_vhosts"][:5]:
                    lines.append(f"    - <code>{esc(v['domain'])}</code> ({v['rps']:.1f} req/s)")

        btn_row = [ibtn("بروزرسانی", "menu:services", icon="refresh", style="primary")]
        if role == "superadmin":
            btn_row.insert(0, ibtn("ریستارت سرویس", "menu:restart_list", icon="wrench", style="danger"))
        kb = InlineKeyboardMarkup([btn_row, [ibtn("بازگشت به داشبورد", "menu:home", icon="home")]])
        return "\n".join(lines), kb

    def _render_restart_list(self) -> tuple[str, InlineKeyboardMarkup]:
        text = (
            f"{pe('wrench')} <b>ریستارت کنترل‌شده سرویس‌ها</b>\n"
            f"{_DIVIDER}\n"
            "برای حفظ پایداری دسترسی، سرویس‌های حیاتی مثل <code>sshd</code> و <code>crond</code> در این لیست قرار ندارند.\n\n"
            "سرویس مورد نظر برای ریستارت را انتخاب کنید:"
        )
        ordered = sorted(RESTARTABLE_SERVICES)
        rows = []
        for i in range(0, len(ordered), 2):
            pair = ordered[i : i + 2]
            rows.append([ibtn(name, f"act:restart_ask:{name}", icon="refresh", style="danger") for name in pair])
        rows.append([ibtn("بازگشت به سرویس‌ها", "menu:services", icon="gear"), ibtn("داشبورد", "menu:home", icon="home")])
        return text, InlineKeyboardMarkup(rows)

    async def _render_top_lve(self, period: str = "1h") -> tuple[str, InlineKeyboardMarkup]:
        if period not in ("5m", "1h", "4h", "today"):
            period = "1h"
        data = await collect_cloudlinux_top(period)
        p_label = {"5m": "۵ دقیقه اخیر", "1h": "۱ ساعت اخیر", "4h": "۴ ساعت اخیر", "today": "امروز"}.get(data["period"], data["period"])
        lines = [
            f"{pe('fire')} <b>پرمصرف‌ترین اکانت‌های هاست (LVE — {esc(p_label)})</b>",
            _DIVIDER,
        ]
        if data["top_cpu"]:
            lines.append("<b>رده‌بندی مصرف CPU و حافظه:</b>")
            for idx, r in enumerate(data["top_cpu"], 1):
                faults = r["epf"] + r["pmemf"] + r["nproc_f"]
                f_txt = f"\n    {pe('warn')} برخورد به سقف منابع: <code>{faults}</code> بار" if faults else ""
                lines.append(
                    f"  {idx}. <code>{esc(r['user'])}</code>\n"
                    f"    CPU میانگین: <code>{r['acpu_pct_of_limit']}%</code> (اوج <code>{r['mcpu_pct_of_limit']}%</code>)  |  RAM: <code>{esc(r['amem_human'])}/{esc(r['lmem_human'])}</code> ({r['mem_pct']}%){f_txt}"
                )
        else:
            lines.append("داده‌ای برای این بازه ثبت نشده است.")

        if data["top_faults"]:
            lines.extend(["", f"{pe('warn')} <b>اکانت‌های دارای خطای محدودیت (Faults):</b>"])
            for r in data["top_faults"][:5]:
                lines.append(
                    f"  • <code>{esc(r['user'])}</code> — EP: <code>{r['epf']}</code> | PMem: <code>{r['pmemf']}</code> | Nproc: <code>{r['nproc_f']}</code>"
                )

        kb = InlineKeyboardMarkup([
            [
                ibtn("۵ دقیقه", "menu:top:5m", style="success" if period == "5m" else "primary"),
                ibtn("۱ ساعت", "menu:top:1h", style="success" if period == "1h" else "primary"),
                ibtn("۴ ساعت", "menu:top:4h", style="success" if period == "4h" else "primary"),
                ibtn("امروز", "menu:top:today", style="success" if period == "today" else "primary"),
            ],
            [
                ibtn("بررسی اکانت cPanel", "menu:cpanel_list:0", icon="user", style="success"),
                ibtn("بروزرسانی", f"menu:top:{data['period']}", icon="refresh", style="primary"),
            ],
            [ibtn("بازگشت به داشبورد", "menu:home", icon="home")],
        ])
        return "\n".join(lines), kb

    async def _render_db(self, role: str) -> tuple[str, InlineKeyboardMarkup]:
        info = await collect_mariadb_redis(self.cfg)
        m = info["mysql"]
        r = info["redis"]

        lines = [
            f"{pe('laptop')} <b>وضعیت دیتابیس MariaDB و کش Redis</b>",
            f"{pe('clock')} <code>{esc(jalali_str(with_seconds=True))}</code>",
            _DIVIDER,
        ]
        if m.get("ok"):
            lines.extend([
                "<b>پایگاه‌داده MariaDB:</b>",
                f"  • آپتایم: {esc(fmt_uptime(m['uptime']))}",
                f"  • اتصالات: متصل <code>{m['threads_connected']}</code> | فعال <code>{m['threads_running']}</code> | خوابیده <code>{m['sleeping_count']}</code> | اوج <code>{m['max_used_connections']}</code>",
                f"  • کارایی: <code>{m['qps']}</code> کوئری/ثانیه | بافر Hit: <code>{m['innodb_hit_pct']}%</code> | کوئری کند: <code>{m['slow_queries']}</code>",
            ])
        else:
            lines.append(f"{pe('red')} خطای MariaDB: <code>{esc(m.get('error', '?'))}</code>")

        restricted = m.get("dbctl_restricted", [])
        lines.append(
            f"  • محدودشده‌های DB Governor: {pe('ok') + ' هیچ‌کدام' if not restricted else esc(', '.join(restricted))}"
        )

        kill_buttons = []
        active_q = m.get("active_queries", [])
        if active_q:
            lines.extend(["", f"{pe('fire')} <b>کوئری‌های در حال اجرا:</b>"])
            for q in active_q[:6]:
                lines.append(
                    f"  • ID <code>{q['id']}</code> | کاربر <code>{esc(q['user'])}</code> | زمان <code>{q['time']}s</code>\n    <code>{esc(q['info'])}</code>"
                )
                if role == "superadmin" and q["time"] >= 3 and q["id"] > 0:
                    kill_buttons.append([
                        ibtn(f"توقف کوئری {q['id']} ({q['user']} - {q['time']}s)", f"act:killq_ask:{q['id']}", icon="sword", style="danger")
                    ])
        else:
            lines.append(f"\n{pe('ok')} در این لحظه کوئری سنگین یا فعالی وجود ندارد.")

        lines.extend(["", f"{pe('bolt')} <b>حافظه کش Redis:</b>"])
        if r.get("ok"):
            lines.extend([
                f"  • رم مصرفی: <code>{esc(r['used_memory_human'])}</code> از <code>{esc(r['maxmemory_human'])}</code> | کلاینت‌ها: <code>{r['connected_clients']}</code>",
                f"  • عملیات: <code>{r['ops_per_sec']}</code> ops/s | نرخ Hit: <code>{r['hit_rate']}%</code> | حذف‌شده: <code>{r['evicted_keys']}</code>",
            ])
        else:
            lines.append(f"{pe('red')} خطای Redis: <code>{esc(r.get('error', '?'))}</code>")

        buttons = kill_buttons + [
            [
                ibtn("بروزرسانی", "menu:db", icon="refresh", style="primary"),
                ibtn("بازگشت به داشبورد", "menu:home", icon="home"),
            ]
        ]
        return "\n".join(lines), InlineKeyboardMarkup(buttons)

    async def _render_sites(self, role: str) -> tuple[str, InlineKeyboardMarkup]:
        sites = self.db.list_sites(only_enabled=False)
        lines = [
            f"{pe('globe')} <b>پایش وضعیت سایت‌ها</b>",
            f"{pe('clock')} بررسی خودکار هر ۲ دقیقه  •  <code>{esc(jalali_str())}</code>",
            _DIVIDER,
        ]
        if not sites:
            lines.extend([
                "در حال حاضر سایتی برای پایش ثبت نشده است.",
                "",
                "از گزینه‌های زیر برای انتخاب از دامنه‌های سرور یا ثبت آدرس جدید استفاده کنید.",
            ])
        else:
            for s in sites:
                en = bool(int(s["enabled"]))
                st_code = int(s["last_status"] or 0)
                if not en:
                    lines.append(f"{pe('mute')} <code>{esc(s['domain'])}</code> — غیرفعال")
                elif int(s["last_checked"] or 0) == 0:
                    lines.append(f"{pe('clock')} <code>{esc(s['domain'])}</code> — در انتظار اولین بررسی")
                elif int(s["last_ok"]):
                    ic = pe("warn") if st_code >= 400 else pe("green")
                    lines.append(f"{ic} <code>{esc(s['domain'])}</code> — کد <code>{st_code}</code>  •  پاسخ <code>{s['last_ms']}ms</code>")
                else:
                    lines.append(f"{pe('red')} <code>{esc(s['domain'])}</code> — <code>{esc(s['last_err'] or 'خطا')}</code>  ({s['last_ms']}ms)")

        rows = []
        if role in ("superadmin", "operator"):
            rows.append([
                ibtn("انتخاب از دامنه‌های سرور", "menu:sites_pick:0", icon="files", style="primary"),
                ibtn("افزودن آدرس دستی", "prompt:add_site", icon="plus", style="success"),
            ])
            rows.append([
                ibtn("بررسی مجدد سایت‌ها", "act:sites_check_now", icon="rocket", style="primary"),
                ibtn("حذف از لیست", "menu:sites_remove", icon="trash", style="danger"),
            ])
        else:
            rows.append([ibtn("بروزرسانی", "menu:sites", icon="refresh", style="primary")])
        rows.append([ibtn("بازگشت به داشبورد", "menu:home", icon="home")])
        return "\n".join(lines), InlineKeyboardMarkup(rows)

    async def _render_sites_picker(self, page: int = 0) -> tuple[str, InlineKeyboardMarkup]:
        domains = await collect_server_domains()
        monitored = {str(r["domain"]): bool(int(r["enabled"])) for r in self.db.list_sites()}
        total = len(domains)
        max_page = max(0, (total - 1) // _SITES_PER_PAGE)
        page = max(0, min(page, max_page))
        start = page * _SITES_PER_PAGE
        slice_rows = domains[start : start + _SITES_PER_PAGE]

        lines = [
            f"{pe('globe')} <b>انتخاب سایت‌ها برای پایش (صفحه {page + 1} از {max_page + 1})</b>",
            _DIVIDER,
            "روی هر دامنه بزنید تا به لیست پایش اضافه یا از آن حذف شود.",
            f"کل دامنه‌های اصلی سرور: <code>{total}</code>  |  انتخاب‌شده: <code>{sum(1 for v in monitored.values() if v)}</code>",
        ]

        rows = []
        for i in range(0, len(slice_rows), 2):
            pair_btns = []
            for offset in (0, 1):
                if i + offset >= len(slice_rows):
                    continue
                idx = start + i + offset
                dom, _usr = slice_rows[i + offset]
                active = monitored.get(dom, False)
                pair_btns.append(
                    ibtn(
                        dom[:26],
                        f"act:sp:{page}:{idx}",
                        icon="ok" if active else "globe",
                        style="success" if active else "primary",
                    )
                )
            rows.append(pair_btns)

        nav = []
        if page > 0:
            nav.append(ibtn("صفحه قبلی", f"menu:sites_pick:{page - 1}", style="primary"))
        if page < max_page:
            nav.append(ibtn("صفحه بعدی", f"menu:sites_pick:{page + 1}", style="primary"))
        if nav:
            rows.append(nav)
        rows.append([
            ibtn("افزودن دستی", "prompt:add_site", icon="plus", style="success"),
            ibtn("بازگشت به لیست سایت‌ها", "menu:sites", icon="home"),
        ])
        return "\n".join(lines), InlineKeyboardMarkup(rows)

    def _render_sites_remove(self) -> tuple[str, InlineKeyboardMarkup]:
        sites = self.db.list_sites()
        lines = [
            f"{pe('trash')} <b>حذف سایت از پایش</b>",
            _DIVIDER,
            "سایت مورد نظر برای حذف را انتخاب کنید:" if sites else "لیست سایت‌های تحت پایش خالی است.",
        ]
        rows = [[ibtn(f"حذف {s['domain']}", f"act:sr:{idx}", icon="trash", style="danger")] for idx, s in enumerate(sites)]
        rows.append([ibtn("بازگشت", "menu:sites", icon="globe", style="primary")])
        return "\n".join(lines), InlineKeyboardMarkup(rows)

    async def _render_web_analyze(self, role: str) -> tuple[str, InlineKeyboardMarkup]:
        wa = await collect_web_spike_analysis(self.cfg)
        lines = [
            f"{pe('siren')} <b>تحلیل ترافیک و خطاهای وب</b>",
            f"{pe('clock')} بررسی {wa['scanned_lines']} خط آخر لاگ خطا  •  <code>{esc(jalali_str())}</code>",
            _DIVIDER,
            f"{pe('globe')} <b>وضعیت اتصالات و خطاهای اخیر:</b>",
            f"  • اتصالات زنده به پورت‌های 80/443: <code>{wa['total_web_conn']}</code>",
            f"  • خطای ۵۰۳ (Service Unavailable): <code>{wa['err_503']}</code>  |  خطای ۵۰۰: <code>{wa['err_500']}</code>",
            f"  • بلاک‌های فایروال وب (ModSecurity): <code>{wa['modsec_hits']}</code>",
        ]

        if wa["top_live_ips"]:
            lines.extend(["", f"{pe('fire')} <b>بیشترین اتصالات هم‌زمان از IPها (لحظه‌ای):</b>"])
            for ip, cnt in wa["top_live_ips"][:6]:
                lines.append(f"  • <code>{esc(ip)}</code> — <code>{cnt}</code> اتصال هم‌زمان")

        if wa["top_503_vhosts"]:
            lines.extend(["", f"{pe('warn')} <b>دامنه‌های دارای بیشترین خطای ۵۰۳ اخیر:</b>"])
            for dom, cnt in wa["top_503_vhosts"][:5]:
                lines.append(f"  • <code>{esc(dom)}</code> — <code>{cnt}</code> خطا")

        if wa["top_modsec_domains"]:
            lines.extend(["", f"{pe('wall')} <b>حملات ModSecurity روی دامنه‌ها:</b>"])
            for dom, cnt in wa["top_modsec_domains"][:5]:
                lines.append(f"  • <code>{esc(dom)}</code> — <code>{cnt}</code> مورد")

        rows = []
        if role in ("superadmin", "operator"):
            inspect_target = wa["top_err_ips"][0][0] if wa["top_err_ips"] else (wa["top_live_ips"][0][0] if wa["top_live_ips"] else "")
            if inspect_target:
                rows.append([ibtn(f"بررسی IP پرتکرار ({inspect_target})", f"act:inspectip:{inspect_target}", icon="search", style="danger")])
        rows.append([
            ibtn("بروزرسانی", "menu:web_analyze", icon="refresh", style="primary"),
            ibtn("بازگشت به داشبورد", "menu:home", icon="home"),
        ])
        return "\n".join(lines), InlineKeyboardMarkup(rows)

    async def _render_malware(self) -> tuple[str, InlineKeyboardMarkup]:
        mal = await collect_imunify_malware()
        lines = [
            f"{pe('malware')} <b>گزارش پایش بدافزار Imunify360</b>",
            f"{pe('clock')} <code>{esc(jalali_str(with_seconds=True))}</code>",
            _DIVIDER,
        ]
        if not mal.get("ok"):
            lines.append(f"{pe('red')} خطا: <code>{esc(mal.get('error', '?'))}</code>")
        else:
            cnt = mal["malicious_count"]
            lines.append(
                f"• وضعیت فعلی: {pe('green') + ' کاملاً پاک (۰ فایل آلوده فعال)' if cnt == 0 else pe('red') + f' {cnt} فایل آلوده نیازمند بررسی'}"
            )
            if mal["items"]:
                lines.extend(["", "<b>آخرین فایل‌های شناسایی‌شده:</b>"])
                for it in mal["items"][:6]:
                    lines.append(
                        f"  • کاربر <code>{esc(it['user'])}</code> ({esc(it['status'])})\n"
                        f"    نوع: <code>{esc(it['type'][:42])}</code>\n"
                        f"    مسیر: <code>{esc(it['file'][-60:])}</code>"
                    )
            if mal["history"]:
                lines.extend(["", f"{pe('news')} <b>تاریخچهٔ اخیر پاک‌سازی:</b>"])
                for h in mal["history"][:5]:
                    lines.append(f"  • <code>{esc(h['user'])}</code> — {esc(h['event'])} | <code>{esc(h['file'])}</code>")

        kb = InlineKeyboardMarkup([
            [
                ibtn("بروزرسانی", "menu:malware", icon="refresh", style="primary"),
                ibtn("امنیت و فایروال", "menu:sec", icon="wall", style="danger"),
            ],
            [ibtn("بازگشت به داشبورد", "menu:home", icon="home")],
        ])
        return "\n".join(lines), kb

    async def _render_security(self, role: str) -> tuple[str, InlineKeyboardMarkup]:
        sec = await collect_security_firewall()
        lines = [
            f"{pe('wall')} <b>امنیت، فایروال CSF و Imunify360</b>",
            f"{pe('clock')} <code>{esc(jalali_str(with_seconds=True))}</code>",
            _DIVIDER,
            f"{pe('ban')} <b>فایروال CSF:</b>  مسدود (Deny): <code>{sec['csf_deny_count']}</code>  |  مجاز (Allow): <code>{sec['csf_allow_count']}</code>",
            f"{pe('shield')} <b>Imunify360:</b>  {pe('green') + ' فعال' if sec['imunify_ok'] else pe('red') + ' خطا'}  |  Drop: <code>{sec['imunify_drop_count']}</code>  |  Captcha: <code>{sec['imunify_captcha_count']}</code>",
        ]
        if sec["imunify_recent_drops"]:
            lines.extend(["", "<b>آخرین IPهای مسدودشده در Imunify360:</b>"])
            for item in sec["imunify_recent_drops"]:
                lines.append(f"  • <code>{esc(item['ip'])}</code> [{esc(item['country'])}] — {esc(item['comment'])}")

        if sec["recent_ssh_logins"]:
            lines.extend(["", f"{pe('lock_key')} <b>آخرین ورودهای موفق SSH:</b>"])
            for ln in sec["recent_ssh_logins"][-4:]:
                lines.append(f"  • <code>{esc(ln[-100:])}</code>")

        if sec.get("recent_whm_logins"):
            lines.extend(["", f"{pe('crown')} <b>آخرین ورودهای موفق WHM:</b>"])
            for ln in sec["recent_whm_logins"][-4:]:
                lines.append(f"  • <code>{esc(ln[:105])}</code>")

        rows = []
        if role in ("superadmin", "operator"):
            rows.append([
                ibtn("آزادسازی + Whitelist IP", "prompt:allowip", icon="key", style="success"),
                ibtn("استعلام IP", "prompt:inspectip", icon="search", style="primary"),
            ])
        if role == "superadmin":
            rows.append([
                ibtn("رفع بن (بدون Whitelist)", "prompt:unbanip", icon="sponge"),
                ibtn("مسدود کردن IP", "prompt:banip", icon="ban", style="danger"),
            ])
        elif role == "operator":
            rows.append([ibtn("رفع بن (بدون Whitelist)", "prompt:unbanip", icon="sponge")])
        rows.append([
            ibtn("پایش بدافزار", "menu:malware", icon="malware", style="danger"),
            ibtn("گزارش عملیات (Audit)", "menu:audit", icon="news"),
        ])
        rows.append([
            ibtn("بروزرسانی", "menu:sec", icon="refresh", style="primary"),
            ibtn("بازگشت به داشبورد", "menu:home", icon="home"),
        ])
        return "\n".join(lines), InlineKeyboardMarkup(rows)

    async def _render_mail(self, role: str) -> tuple[str, InlineKeyboardMarkup]:
        mail = await collect_mail_queue()
        lines = [
            f"{pe('mail_in')} <b>وضعیت صف ایمیل Exim</b>",
            f"{pe('clock')} <code>{esc(jalali_str(with_seconds=True))}</code>",
            _DIVIDER,
            f"  • کل ایمیل‌های در صف: <code>{mail['total']}</code>",
            f"  • ایمیل‌های فریز شده (Frozen): <code>{mail['frozen']}</code>",
        ]
        if mail["preview"]:
            lines.extend(["", "<b>نمونهٔ پیام‌های فعلی صف:</b>", "<pre>" + esc("\n".join(mail["preview"][:10])) + "</pre>"])
        else:
            lines.extend(["", f"{pe('ok')} صف ایمیل کاملاً تمیز و روان است."])

        rows = []
        if role == "superadmin":
            rows.append([
                ibtn("پردازش صف (Flush)", "act:exim_flush", icon="rocket", style="primary"),
                ibtn("حذف ایمیل‌های فریز", "act:exim_purge_ask", icon="trash", style="danger"),
            ])
        rows.append([
            ibtn("بروزرسانی", "menu:mail", icon="refresh", style="primary"),
            ibtn("بازگشت به داشبورد", "menu:home", icon="home"),
        ])
        return "\n".join(lines), InlineKeyboardMarkup(rows)

    async def _render_disk_nvme(self) -> tuple[str, InlineKeyboardMarkup]:
        sys_info, nvmes = await asyncio.gather(collect_system_overview(), collect_nvme_smart(self.cfg))
        lines = [
            f"{pe('files')} <b>فضای دیسک و سلامت درایوهای NVMe</b>",
            f"{pe('clock')} <code>{esc(jalali_str(with_seconds=True))}</code>",
            _DIVIDER,
        ]
        for d in sys_info.disks:
            icon = level_pe(d["pct"], self.cfg.disk_warn_pct, self.cfg.disk_crit_pct)
            lines.append(
                f"{icon} <b>پارتیشن <code>{esc(d['mount'])}</code>:</b>  <code>{progress_bar(d['pct'])} {d['pct']:.1f}%</code>\n"
                f"   مصرف‌شده: <code>{esc(fmt_bytes(d['used']))}</code>  |  آزاد: <code>{esc(fmt_bytes(d['free']))}</code> از <code>{esc(fmt_bytes(d['total']))}</code>"
            )

        if nvmes:
            lines.extend(["", f"{pe('laptop')} <b>گزارش سخت‌افزاری SMART:</b>"])
            for nv in nvmes:
                if "error" in nv:
                    lines.append(f"{pe('warn')} <code>{esc(nv['device'])}</code>: {esc(nv['error'])}")
                    continue
                hw_ok = nv["critical_warning"] == 0 and nv["media_errors"] == 0
                lines.append(
                    f"{pe('green') if hw_ok else pe('red')} <b>{esc(nv['device'])}:</b>\n"
                    f"   • دما: <code>{nv['temperature']}°C</code>  |  کارکرد: <code>{nv['power_on_hours']:,}h</code>  |  خاموشی ناگهانی: <code>{nv['unsafe_shutdowns']}</code>\n"
                    f"   • فرسودگی: <code>{nv['percentage_used']}%</code>  |  Spare: <code>{nv['available_spare']}%</code>  |  خطای مدیا: <code>{nv['media_errors']}</code>  |  نوشتن کل: <code>{nv['tb_written']} TB</code>"
                )

        kb = InlineKeyboardMarkup([
            [
                ibtn("پشتیبان‌گیری", "menu:backups", icon="folder_open"),
                ibtn("بروزرسانی", "menu:disk", icon="refresh", style="primary"),
            ],
            [ibtn("بازگشت به داشبورد", "menu:home", icon="home")],
        ])
        return "\n".join(lines), kb

    async def _render_backups(self, role: str) -> tuple[str, InlineKeyboardMarkup]:
        bk = await collect_backups_health(self.cfg)
        whm = bk.get("whm", {})
        tr = bk.get("transporter", {})
        db_b = bk.get("dbdaily", {})

        lines = [
            f"{pe('folder_open')} <b>وضعیت سیستم پشتیبان‌گیری</b>",
            f"{pe('clock')} <code>{esc(jalali_str(with_seconds=True))}</code>",
            _DIVIDER,
        ]
        if whm.get("found"):
            lines.extend([
                f"{pe('green') if whm['ok'] else pe('warn')} <b>بکاپ کامل WHM:</b>",
                f"  • آخرین وضعیت: <code>{esc(whm['state'])}</code>",
                f"  • زمان اجرا: <code>{esc(jalali_str(whm['mtime']))}</code> ({whm['age_hours']} ساعت پیش)",
            ])
        else:
            lines.append(f"{pe('warn')} لاگ بکاپ WHM یافت نشد.")

        if tr.get("found"):
            lines.extend([
                "",
                f"{pe('red') if tr['has_recent_error'] else pe('green')} <b>انتقال به سرور ریموت (FTPS):</b>",
                f"  • آخرین فعالیت: <code>{esc(jalali_str(tr['mtime']))}</code>  |  وضعیت: {pe('warn') + ' دارای خطا' if tr['has_recent_error'] else pe('ok') + ' بدون خطا'}",
            ])

        if db_b.get("found"):
            lines.extend([
                "",
                f"{pe('green') if db_b['ok'] else pe('warn')} <b>بکاپ روزانه دیتابیس‌ها:</b>",
                f"  • آخرین پوشه: <code>{esc(db_b['folder'])}</code> ({db_b['age_hours']} ساعت پیش)",
                f"  • تعداد فایل: <code>{db_b['db_files']}</code>  |  حجم کل: <code>{esc(fmt_bytes(db_b['total_size']))}</code>",
            ])

        rows = []
        if role in ("superadmin", "operator"):
            rows.append([ibtn("بررسی وضعیت Storage Box (FTPS)", "act:hetzner_audit", icon="globe", style="primary")])
        if role == "superadmin":
            btn_list = [ibtn("اجرای بکاپ کامل WHM", "act:bk_ask:whm", icon="play", style="success")]
            if self.cfg.dbbackup_script:
                btn_list.insert(0, ibtn("اجرای بکاپ دیتابیس", "act:bk_ask:dbdaily", icon="play", style="success"))
            rows.append(btn_list)
        rows.append([
            ibtn("گواهی‌های SSL", "menu:ssl", icon="lock"),
            ibtn("بروزرسانی", "menu:backups", icon="refresh"),
        ])
        rows.append([ibtn("بازگشت به داشبورد", "menu:home", icon="home")])
        return "\n".join(lines), InlineKeyboardMarkup(rows)

    async def _render_ssl(self) -> tuple[str, InlineKeyboardMarkup]:
        ssl_info = await collect_ssl_certificates()
        lines = [
            f"{pe('lock')} <b>ممیزی گواهی‌های SSL سرور و دامنه‌ها</b>",
            f"{pe('info')} دامنه‌های فعال دارای TLS: <code>{ssl_info['total_domains']}</code>  (معتبر: <code>{ssl_info['valid_count']}</code> | منقضی: <code>{ssl_info['expired_count']}</code>)",
            _DIVIDER,
            "<b>گواهی سرویس‌های اصلی:</b>",
        ]
        for c in ssl_info["service_certs"]:
            icon = pe("green") if c["days_left"] > 14 else (pe("warn") if c["days_left"] > 7 else pe("red"))
            lines.append(f"  {icon} <b>{esc(c['name'])}:</b> <code>{c['days_left']}</code> روز مانده (تا <code>{esc(jalali_str(c['expires_ts']))}</code>)")

        if ssl_info["soonest_domains"]:
            lines.extend(["", "<b>نزدیک‌ترین دامنه‌های معتبر به تمدید:</b>"])
            for d in ssl_info["soonest_domains"]:
                icon = pe("green") if d["days_left"] > 14 else (pe("warn") if d["days_left"] > 7 else pe("red"))
                lines.append(f"  {icon} <code>{esc(d['name'])}</code> — <code>{d['days_left']}</code> روز باقیمانده")

        if ssl_info["expired_domains"]:
            lines.extend(["", f"{pe('warn')} <b>دامنه‌های دارای گواهی منقضی روی دیسک (احتمالاً پشت CDN/غیرفعال):</b>"])
            for d in ssl_info["expired_domains"]:
                lines.append(f"  {pe('red')} <code>{esc(d['name'])}</code> — منقضی‌شده <code>{abs(d['days_left']):.0f}</code> روز پیش")

        kb = InlineKeyboardMarkup([
            [
                ibtn("بروزرسانی", "menu:ssl", icon="refresh", style="primary"),
                ibtn("پشتیبان‌گیری", "menu:backups", icon="folder_open"),
            ],
            [ibtn("بازگشت به داشبورد", "menu:home", icon="home")],
        ])
        return "\n".join(lines), kb

    def _render_controls(self, role: str) -> tuple[str, InlineKeyboardMarkup]:
        text = (
            f"{pe('bolt')} <b>پنل کنترل سریع Node Specter</b>\n"
            f"{_DIVIDER}\n"
            "از دکمه‌های زیر برای مدیریت فایروال، بررسی اکانت‌ها یا کنترل سرویس‌ها استفاده کنید.\n\n"
            "دستورات متنی سریع نیز فعال هستند:\n"
            "<code>/allow IP</code>  •  <code>/checkip IP</code>  •  <code>/user username</code>  •  <code>/addsite domain</code>"
        )
        rows = [
            [
                ibtn("آزادسازی + Whitelist IP", "prompt:allowip", icon="key", style="success"),
                ibtn("استعلام IP", "prompt:inspectip", icon="search", style="primary"),
            ],
            [
                ibtn("فقط رفع بن IP", "prompt:unbanip", icon="sponge"),
                ibtn("بررسی اکانت cPanel", "menu:cpanel_list:0", icon="user", style="primary"),
            ],
        ]
        if role == "superadmin":
            rows.append([
                ibtn("مسدود کردن IP", "prompt:banip", icon="ban", style="danger"),
                ibtn("ریستارت سرویس", "menu:restart_list", icon="wrench", style="danger"),
            ])
        rows.append([
            ibtn("مدیریت سایت‌ها", "menu:sites", icon="globe"),
            ibtn("بازگشت به داشبورد", "menu:home", icon="home"),
        ])
        return text, InlineKeyboardMarkup(rows)

    def _render_settings(self) -> tuple[str, InlineKeyboardMarkup]:
        muted, mute_sec = self.db.is_muted()
        daily_on = self.db.get_setting("daily_enabled", "1") == "1"
        ssh_on = self.db.get_setting("ssh_login_alerts", "1") == "1"
        whm_on = self.db.get_setting("whm_login_alerts", "1") == "1"
        lfd_on = self.db.get_setting("lfd_alerts", "1") == "1"
        dh = int(self.db.get_setting("daily_hour_tehran", str(self.cfg.daily_hour_tehran)))
        dm = int(self.db.get_setting("daily_minute_tehran", str(self.cfg.daily_minute_tehran)))
        team_cnt = len(self.db.list_admins())

        lines = [
            f"{pe('bell')} <b>تنظیمات هشدارها، گزارش روزانه و تیم ادمین</b>",
            _DIVIDER,
            f"  • {pe('sun')} گزارش روزانه ({dh:02d}:{dm:02d} تهران): {pe('green') + ' روشن' if daily_on else 'خاموش'}",
            f"  • {pe('lock_key')} هشدار ورود SSH: {pe('green') + ' روشن' if ssh_on else 'خاموش'}  |  WHM: {pe('green') + ' روشن' if whm_on else 'خاموش'}",
            f"  • {pe('wall')} هشدار حملات ناگهانی LFD: {pe('green') + ' روشن' if lfd_on else 'خاموش'}",
            f"  • {pe('users')} ادمین‌های تیم پشتیبانی (ثبت‌شده): <code>{team_cnt}</code> نفر",
            f"  • {pe('mute') if muted else pe('bell')} وضعیت سکوت: {'بی‌صدا (' + str(mute_sec // 60) + ' دقیقه مانده)' if muted else 'فعال (ارسال همهٔ هشدارها)'}",
        ]
        kb = InlineKeyboardMarkup([
            [ibtn("دریافت گزارش روزانه", "act:daily_now", icon="sun", style="primary")],
            [
                ibtn(f"گزارش روزانه: {'روشن' if daily_on else 'خاموش'}", "act:toggle:daily_enabled", icon="ok" if daily_on else "cross", style="success" if daily_on else "danger"),
                ibtn(f"هشدار حمله LFD: {'روشن' if lfd_on else 'خاموش'}", "act:toggle:lfd_alerts", icon="ok" if lfd_on else "cross", style="success" if lfd_on else "danger"),
            ],
            [
                ibtn(f"هشدار SSH: {'روشن' if ssh_on else 'خاموش'}", "act:toggle:ssh_login_alerts", icon="ok" if ssh_on else "cross", style="success" if ssh_on else "danger"),
                ibtn(f"هشدار WHM: {'روشن' if whm_on else 'خاموش'}", "act:toggle:whm_login_alerts", icon="ok" if whm_on else "cross", style="success" if whm_on else "danger"),
            ],
            [ibtn("مدیریت ادمین‌ها", "menu:admins", icon="users", style="primary")],
            [
                ibtn("سکوت ۱ ساعته", "act:mute:60", icon="mute", style="danger"),
                ibtn("سکوت ۶ ساعته", "act:mute:360", icon="mute", style="danger"),
                ibtn("لغو سکوت", "act:mute:0", icon="bell", style="success"),
            ],
            [ibtn("بازگشت به داشبورد", "menu:home", icon="home", style="primary")],
        ])
        return "\n".join(lines), kb

    def _render_admins(self) -> tuple[str, InlineKeyboardMarkup]:
        rows_db = self.db.list_admins()
        lines = [
            f"{pe('users')} <b>مدیریت دسترسی تیم و پشتیبان‌ها (RBAC)</b>",
            _DIVIDER,
            f"• <b>سوپرادمین اصلی:</b> <code>{', '.join(str(x) for x in sorted(self.cfg.admin_chat_ids))}</code>",
            "",
            "<b>سطوح دسترسی تیم:</b>",
            "  • <b>ناظر (Viewer):</b> فقط مشاهدهٔ آمار، مانیتورینگ و دریافت هشدارها",
            "  • <b>اپراتور (Operator):</b> مشاهده، مدیریت فایروال (IP) و پایش سایت‌ها",
            "",
        ]
        buttons = []
        if not rows_db:
            lines.append("هیچ ادمین دومی ثبت نشده است.")
        else:
            lines.append("<b>ادمین‌های ثبت‌شده:</b>")
            for idx, r in enumerate(rows_db):
                r_lbl = "اپراتور (پشتیبانی و IP)" if r["role"] == "operator" else "ناظر (فقط مشاهده)"
                lines.append(f"  {idx + 1}. <b>{esc(r['label'])}</b> — <code>{r['chat_id']}</code> ({r_lbl})")
                buttons.append([
                    ibtn(f"تغییر نقش {r['label']}", f"act:adm_flip:{r['chat_id']}", icon="refresh", style="primary"),
                    ibtn(f"حذف {r['label']}", f"act:adm_rm:{r['chat_id']}", icon="trash", style="danger"),
                ])

        buttons.append([
            ibtn("افزودن ادمین جدید", "prompt:add_admin", icon="plus", style="success"),
            ibtn("تنظیمات", "menu:settings", icon="bell"),
        ])
        buttons.append([ibtn("بازگشت به داشبورد", "menu:home", icon="home")])
        return "\n".join(lines), InlineKeyboardMarkup(buttons)

    def _render_audit(self) -> tuple[str, InlineKeyboardMarkup]:
        rows = self.db.get_recent_audits(12)
        lines = [f"{pe('news')} <b>گزارش عملیات مدیریتی (Audit Log)</b>", _DIVIDER]
        if not rows:
            lines.append("هنوز هیچ عملیات مدیریتی ثبت نشده است.")
        else:
            for r in rows:
                lines.append(
                    f"• <code>{esc(jalali_str(r['ts']))}</code> | <b>{esc(r['action'])}</b> روی <code>{esc(r['target'])}</code> "
                    f"توسط {esc(r['actor'])} ({esc(r['outcome'])})"
                )
        kb = InlineKeyboardMarkup([[ibtn("بازگشت به امنیت", "menu:sec", icon="wall"), ibtn("داشبورد", "menu:home", icon="home")]])
        return "\n".join(lines), kb

    async def _render_cpanel_list(self, page: int = 0) -> tuple[str, InlineKeyboardMarkup]:
        accts = await collect_cpanel_accounts_list()
        per_page = 12
        total = len(accts)
        max_page = max(0, (total - 1) // per_page)
        page = max(0, min(page, max_page))
        start = page * per_page
        slice_rows = accts[start : start + per_page]
        susp_cnt = sum(1 for a in accts if a["suspended"])

        lines = [
            f"{pe('user')} <b>فهرست اکانت‌های cPanel (صفحه {page + 1} از {max_page + 1})</b>",
            _DIVIDER,
            f"• تعداد کل اکانت‌ها: <code>{total}</code>  |  فعال: <code>{total - susp_cnt}</code>  |  ساسپند: <code>{susp_cnt}</code>",
            "",
            "روی هر اکانت بزنید تا مشخصات کامل، مصرف دیسک و منابع LVE آن نمایش داده شود:",
        ]

        rows = []
        for i in range(0, len(slice_rows), 2):
            pair_btns = []
            for offset in (0, 1):
                if i + offset >= len(slice_rows):
                    continue
                acc = slice_rows[i + offset]
                lbl = f"{acc['user']} ({acc['domain']})"[:28] if acc["domain"] else acc["user"]
                pair_btns.append(
                    ibtn(
                        lbl,
                        f"act:cpu:{acc['user']}",
                        icon="red" if acc["suspended"] else "user",
                        style="danger" if acc["suspended"] else "success",
                    )
                )
            rows.append(pair_btns)

        nav = []
        if page > 0:
            nav.append(ibtn("صفحه قبلی", f"menu:cpanel_list:{page - 1}", style="primary"))
        if page < max_page:
            nav.append(ibtn("صفحه بعدی", f"menu:cpanel_list:{page + 1}", style="primary"))
        if nav:
            rows.append(nav)
        rows.append([
            ibtn("جستجوی نام کاربری", "prompt:cpanel_user", icon="search", style="primary"),
            ibtn("بازگشت به داشبورد", "menu:home", icon="home", style="primary"),
        ])
        return "\n".join(lines), InlineKeyboardMarkup(rows)

    # ---------- Handlers ----------

    async def cmd_start(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        role = self._get_role(update)
        if not role:
            return
        cid = update.effective_chat.id
        self._pending_input.pop(cid, None)
        text, kb = await self._render_home(role)
        await self._send_or_edit(update, text, kb, force_new=True)

    async def cmd_help(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        role = self._get_role(update)
        if not role:
            return
        text = (
            f"{pe('info')} <b>راهنمای دستورات سریع Node Specter</b>\n"
            f"{_DIVIDER}\n"
            "• <code>/start</code> یا <code>/menu</code> — داشبورد اصلی سرور\n"
            "• <code>/status</code> — وضعیت لحظه‌ای پردازنده، رم، شبکه و پروسه‌ها\n"
            "• <code>/services</code> — وضعیت سرویس‌ها و آمار زنده LiteSpeed\n"
            "• <code>/top</code> — اکانت‌های پرمصرف هاست (CloudLinux LVE)\n"
            "• <code>/user [نام‌کاربری]</code> — فهرست یا استعلام مشخصات اکانت cPanel\n"
            "• <code>/sites</code> و <code>/addsite دامنه</code> — پایش آنلاین بودن سایت‌ها\n"
            "• <code>/analyze</code> — تحلیل ترافیک و خطاهای وب\n"
            "• <code>/db</code> — وضعیت MariaDB، Redis و کوئری‌های فعال\n"
            "• <code>/disk</code> — فضای دیسک و سلامت سخت‌افزاری NVMe\n"
            "• <code>/backup</code> — پشتیبان‌گیری | <code>/ssl</code> — گواهی‌های SSL\n"
            "• <code>/malware</code> — گزارش بدافزار Imunify360\n"
            "• <code>/report</code> — دریافت گزارش روزانه سرور\n"
            "• <code>/allow IP</code> • <code>/checkip IP</code> • <code>/ban IP</code> — مدیریت فایروال\n"
            "• <code>/mute دقیقه</code> و <code>/unmute</code> — مدیریت سکوت هشدارها"
        )
        await self._send_or_edit(update, text, InlineKeyboardMarkup([[ibtn("داشبورد اصلی", "menu:home", icon="home", style="primary")]]), force_new=True)

    async def cmd_quick_section(self, update: Update, context: ContextTypes.DEFAULT_TYPE, section: str) -> None:
        role = self._get_role(update)
        if not role:
            return
        if section == "status":
            text, kb = await self._render_status()
        elif section == "services":
            text, kb = await self._render_services(role)
        elif section == "top":
            text, kb = await self._render_top_lve("1h")
        elif section == "db":
            text, kb = await self._render_db(role)
        elif section == "disk":
            text, kb = await self._render_disk_nvme()
        elif section == "backup":
            text, kb = await self._render_backups(role)
        elif section == "ssl":
            text, kb = await self._render_ssl()
        elif section == "sites":
            text, kb = await self._render_sites(role)
        elif section == "malware":
            text, kb = await self._render_malware()
        elif section == "analyze":
            text, kb = await self._render_web_analyze(role)
        elif section == "report":
            text = await build_daily_report_text(self.cfg, self.db)
            kb = InlineKeyboardMarkup([[ibtn("داشبورد اصلی", "menu:home", icon="home", style="primary")]])
        else:
            text, kb = await self._render_home(role)
        await self._send_or_edit(update, text, kb, force_new=True)

    async def cmd_addsite(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        role = self._get_role(update)
        if not role:
            return
        if role not in ("superadmin", "operator"):
            await self._deny_permission(update, "اپراتور یا سوپرادمین")
            return
        args = context.args or []
        if not args:
            cid = update.effective_chat.id
            self._pending_input[cid] = {"mode": "add_site", "expires": time.time() + 180}
            await self._send_or_edit(
                update,
                f"{pe('globe')} نام دامنه یا آدرس سایت را ارسال کنید (مثلاً <code>example.com</code>):",
                InlineKeyboardMarkup([[ibtn("انصراف", "act:cancel_input", icon="cross")]]),
                force_new=True,
            )
            return
        await self._execute_add_site(update, args[0])

    async def _execute_add_site(self, update: Update, raw_target: str) -> None:
        ok, dom_or_err, full_url = await actions.validate_monitor_target(raw_target)
        if not ok:
            await self._send_or_edit(
                update,
                f"{pe('red')} <b>{esc(dom_or_err)}</b>",
                InlineKeyboardMarkup([[ibtn("بازگشت به سایت‌ها", "menu:sites", icon="globe")]]),
                force_new=True,
            )
            return
        self.db.upsert_site(dom_or_err, full_url, enabled=True)
        site_ok, code, ms, err = await check_site_uptime(full_url, timeout=10.0)
        self.db.update_site_result(dom_or_err, site_ok, code, ms, err, 0 if site_ok else 1)
        self.db.log_audit(update.effective_chat.id, self._actor_name(update), "add_site", dom_or_err, f"http={code}")
        status_txt = f"{pe('green')} آنلاین (کد <code>{code}</code> • <code>{ms}ms</code>)" if site_ok else f"{pe('warn')} ثبت شد ولی در اولین تست خطا داد: <code>{esc(err or str(code))}</code>"
        await self._send_or_edit(
            update,
            f"{pe('ok')} <b>سایت <code>{esc(dom_or_err)}</code> به پایش اضافه شد.</b>\n• وضعیت بررسی اولیه: {status_txt}",
            InlineKeyboardMarkup([
                [ibtn("لیست سایت‌ها", "menu:sites", icon="globe", style="primary")],
                [ibtn("داشبورد اصلی", "menu:home", icon="home")],
            ]),
            force_new=True,
        )

    async def cmd_cpanel_user(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        role = self._get_role(update)
        if not role:
            return
        args = context.args or []
        if not args:
            text, kb = await self._render_cpanel_list(0)
            await self._send_or_edit(update, text, kb, force_new=True)
            return
        await self._execute_cpanel_lookup(update, args[0], force_new=True)

    async def _execute_cpanel_lookup(self, update: Update, raw_user: str, force_new: bool = True) -> None:
        ok, user_or_err = actions.validate_cpanel_username(raw_user)
        if not ok:
            await self._send_or_edit(
                update,
                f"{pe('red')} <b>{esc(user_or_err)}</b>",
                InlineKeyboardMarkup([[ibtn("فهرست اکانت‌ها", "menu:cpanel_list:0", icon="user", style="primary"), ibtn("داشبورد", "menu:home", icon="home")]]),
                force_new=force_new,
            )
            return

        info = await collect_cpanel_account(user_or_err)
        if not info.get("ok"):
            await self._send_or_edit(
                update,
                f"{pe('warn')} <b>{esc(info.get('error', 'خطا در استعلام اکانت'))}</b>",
                InlineKeyboardMarkup([[ibtn("فهرست اکانت‌ها", "menu:cpanel_list:0", icon="user", style="primary"), ibtn("داشبورد", "menu:home", icon="home")]]),
                force_new=force_new,
            )
            return

        s = info["summary"]
        lines = [
            f"{pe('user')} <b>مشخصات اکانت cPanel: <code>{esc(user_or_err)}</code></b>",
            _DIVIDER,
            f"  • دامنه اصلی: <code>{esc(s['domain'])}</code>  (پکیج: <code>{esc(s['plan'])}</code>)",
            f"  • فضای دیسک: <code>{esc(str(s['diskused']))} / {esc(str(s['disklimit']))}</code>  |  Inodes: <code>{s['inodesused']:,}</code>",
            f"  • وضعیت اکانت: {'🔴 ساسپند (' + esc(s['suspendreason']) + ')' if s['suspended'] else '🟢 فعال'}",
            f"  • بکاپ WHM: {'🟢 فعال' if s['backup'] else '⚪ غیرفعال'}  |  IP: <code>{esc(s['ip'])}</code>",
            f"  • دسترسی Shell: <code>{esc(s['shell'])}</code>",
        ]
        if "lve" in info:
            lv = info["lve"]
            lines.append(
                f"  • مصرف LVE (۱س اخیر): CPU <code>{lv['acpu_pct']}%</code> (اوج <code>{lv['mcpu_pct']}%</code>) | "
                f"RAM <code>{esc(lv['amem_human'])}/{esc(lv['lmem_human'])}</code> | خطا: <code>{lv['faults']}</code>"
            )
        kb = InlineKeyboardMarkup([
            [
                ibtn("فهرست اکانت‌ها", "menu:cpanel_list:0", icon="user", style="primary"),
                ibtn("جستجوی دستی", "prompt:cpanel_user", icon="search", style="success"),
            ],
            [ibtn("بازگشت به داشبورد", "menu:home", icon="home", style="primary")],
        ])
        await self._send_or_edit(update, "\n".join(lines), kb, force_new=force_new)

    async def cmd_ip_action(self, update: Update, context: ContextTypes.DEFAULT_TYPE, mode: str) -> None:
        role = self._get_role(update)
        if not role:
            return
        if role == "viewer":
            await self._deny_permission(update, "اپراتور یا سوپرادمین")
            return
        if mode == "banip" and role != "superadmin":
            await self._deny_permission(update, "سوپرادمین")
            return

        args = context.args or []
        if not args:
            cid = update.effective_chat.id
            self._pending_input[cid] = {"mode": mode, "expires": time.time() + 180}
            prompts = {
                "allowip": f"{pe('key')} آی‌پی مورد نظر برای <b>رفع بلاک و Whitelist</b> را بفرستید:",
                "inspectip": f"{pe('search')} آی‌پی مورد نظر برای <b>استعلام وضعیت</b> را بفرستید:",
                "banip": f"{pe('ban')} آی‌پی مورد نظر برای <b>مسدودسازی</b> را بفرستید:",
                "unbanip": f"{pe('sponge')} آی‌پی مورد نظر برای <b>فقط رفع بن</b> را بفرستید:",
            }
            await self._send_or_edit(
                update,
                prompts.get(mode, "آی‌پی را بفرستید:"),
                InlineKeyboardMarkup([[ibtn("انصراف", "act:cancel_input", icon="cross")]]),
                force_new=True,
            )
            return

        ip_str = args[0]
        note = " ".join(args[1:]) if len(args) > 1 else ""
        if mode == "banip":
            ok, clean_ip = actions.validate_public_ip(ip_str, allow_ban_check=True, server_own_ips=self.cfg.server_own_ips)
            if not ok:
                await self._send_or_edit(update, f"{pe('red')} <b>{esc(clean_ip)}</b>", force_new=True)
                return
            recent_ssh = await actions.is_recent_ssh_login_ip(clean_ip)
            warn_line = f"\n{pe('siren')} <b>هشدار مهم: این IP اخیراً با SSH وارد سرور شده است!</b>" if recent_ssh else ""
            await self._send_or_edit(
                update,
                f"{pe('warn')} آیا از مسدود کردن آی‌پی <code>{esc(clean_ip)}</code> در CSF مطمئن هستید؟{warn_line}",
                InlineKeyboardMarkup([
                    [
                        ibtn("بله، مسدود کن", f"act:banip_do:{clean_ip}", icon="ban", style="danger"),
                        ibtn("انصراف", "menu:sec", icon="cross"),
                    ]
                ]),
                force_new=True,
            )
            return

        await self._execute_ip_mode(update, mode, ip_str, note)

    async def _execute_ip_mode(self, update: Update, mode: str, ip_str: str, note: str = "") -> None:
        role = self._get_role(update) or "viewer"
        cid = update.effective_chat.id
        actor = self._actor_name(update)
        if mode == "allowip":
            res = await actions.allow_and_unblock_ip(self.db, cid, actor, ip_str, note or "manual")
        elif mode == "banip":
            res = await actions.ban_ip(self.db, self.cfg, cid, actor, ip_str, note or "manual")
        elif mode == "unbanip":
            res = await actions.unban_only_ip(self.db, cid, actor, ip_str)
        else:
            res = await actions.inspect_ip(ip_str)

        icon = pe("ok") if res.ok else pe("red")
        msg_lines = [f"{icon} <b>{esc(res.message)}</b>"]
        if res.detail:
            msg_lines.append(f"<pre>{esc(res.detail)}</pre>")

        kb_rows = []
        if mode == "inspectip" and res.ok:
            ok, clean = actions.validate_public_ip(ip_str)
            if ok and role in ("superadmin", "operator"):
                row = [ibtn("آزاد + Whitelist", f"act:allowip:{clean}", icon="key", style="success")]
                if role == "superadmin":
                    row.append(ibtn("مسدود کردن", f"act:banip_confirm:{clean}", icon="ban", style="danger"))
                kb_rows.append(row)
        kb_rows.append([ibtn("منوی امنیت", "menu:sec", icon="wall"), ibtn("داشبورد", "menu:home", icon="home")])
        await self._send_or_edit(update, "\n".join(msg_lines), InlineKeyboardMarkup(kb_rows), force_new=True)

    async def cmd_mute(self, update: Update, context: ContextTypes.DEFAULT_TYPE, unmute: bool = False) -> None:
        role = self._get_role(update)
        if role != "superadmin":
            if role:
                await self._deny_permission(update, "سوپرادمین")
            return
        if unmute:
            self.db.set_setting("muted_until", "0")
            await self._send_or_edit(update, f"{pe('bell')} هشدارهای Node Specter مجدداً فعال شدند.", force_new=True)
            return
        mins = 60
        if context.args and context.args[0].isdigit():
            mins = max(1, min(1440, int(context.args[0])))
        self.db.set_setting("muted_until", str(int(time.time()) + mins * 60))
        await self._send_or_edit(update, f"{pe('mute')} هشدارها برای <b>{mins} دقیقه</b> بی‌صدا شدند.", force_new=True)

    async def on_text_message(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        role = self._get_role(update)
        if not role or not update.effective_message:
            return
        txt = (update.effective_message.text or "").strip()
        cid = update.effective_chat.id

        pending = self._pending_input.get(cid)
        if pending and time.time() <= pending["expires"]:
            mode = pending["mode"]
            self._pending_input.pop(cid, None)

            if mode == "cpanel_user":
                await self._execute_cpanel_lookup(update, txt.split()[0], force_new=True)
                return

            if mode == "add_site":
                if role not in ("superadmin", "operator"):
                    await self._deny_permission(update, "اپراتور یا سوپرادمین")
                    return
                await self._execute_add_site(update, txt.split()[0])
                return

            if mode == "add_admin":
                if role != "superadmin":
                    await self._deny_permission(update, "سوپرادمین")
                    return
                parts = txt.split(maxsplit=1)
                if not parts[0].isdigit():
                    await self._send_or_edit(update, f"{pe('red')} شناسه عددی تلگرام باید فقط شامل رقم باشد.", force_new=True)
                    return
                target_uid = int(parts[0])
                if target_uid in self.cfg.admin_chat_ids:
                    await self._send_or_edit(update, f"{pe('warn')} این شناسه از قبل سوپرادمین اصلی است.", force_new=True)
                    return
                label = parts[1].strip()[:32] if len(parts) > 1 else f"Admin-{target_uid}"
                self._pending_input[cid] = {
                    "mode": "add_admin_role",
                    "expires": time.time() + 180,
                    "target_uid": target_uid,
                    "label": label,
                }
                await self._send_or_edit(
                    update,
                    f"{pe('users')} سطح دسترسی برای <b>{esc(label)}</b> (<code>{target_uid}</code>) را انتخاب کنید:",
                    InlineKeyboardMarkup([
                        [ibtn("ناظر (فقط مشاهده)", "act:adm_save:viewer", icon="user", style="primary")],
                        [ibtn("اپراتور (پشتیبانی، فایروال و سایت‌ها)", "act:adm_save:operator", icon="key", style="success")],
                        [ibtn("انصراف", "act:cancel_input", icon="cross")],
                    ]),
                    force_new=True,
                )
                return

            parts = txt.split(maxsplit=1)
            ip_part = parts[0]
            note_part = parts[1] if len(parts) > 1 else ""
            if mode == "banip":
                if role != "superadmin":
                    await self._deny_permission(update, "سوپرادمین")
                    return
                ok, clean_ip = actions.validate_public_ip(ip_part, allow_ban_check=True, server_own_ips=self.cfg.server_own_ips)
                if not ok:
                    await self._send_or_edit(update, f"{pe('red')} <b>{esc(clean_ip)}</b>", force_new=True)
                    return
                recent_ssh = await actions.is_recent_ssh_login_ip(clean_ip)
                warn_line = f"\n{pe('siren')} <b>هشدار مهم: این IP اخیراً با SSH وارد سرور شده است!</b>" if recent_ssh else ""
                await self._send_or_edit(
                    update,
                    f"{pe('warn')} آیا از مسدود کردن آی‌پی <code>{esc(clean_ip)}</code> در CSF مطمئن هستید؟{warn_line}",
                    InlineKeyboardMarkup([
                        [
                            ibtn("بله، مسدود کن", f"act:banip_do:{clean_ip}", icon="ban", style="danger"),
                            ibtn("انصراف", "menu:sec", icon="cross"),
                        ]
                    ]),
                    force_new=True,
                )
                return
            await self._execute_ip_mode(update, mode, ip_part, note_part)

    async def on_callback(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        role = self._get_role(update)
        if not role:
            return
        query = update.callback_query
        if not query or not query.data:
            return
        data = query.data
        cid = update.effective_chat.id
        actor = self._actor_name(update)

        if data.startswith("prompt:"):
            mode = data.split(":", 1)[1]
            if mode not in ("allowip", "inspectip", "banip", "unbanip", "cpanel_user", "add_site", "add_admin"):
                await query.answer("درخواست نامعتبر", show_alert=True)
                return
            if mode in ("banip", "unbanip", "add_admin") and role != "superadmin":
                await self._deny_permission(update, "سوپرادمین")
                return
            if mode in ("allowip", "inspectip", "add_site") and role == "viewer":
                await self._deny_permission(update, "اپراتور یا سوپرادمین")
                return
            self._pending_input[cid] = {"mode": mode, "expires": time.time() + 180}
            prompts = {
                "allowip": f"{pe('key')} آی‌پی مورد نظر برای <b>رفع بلاک و Whitelist</b> را بفرستید:",
                "inspectip": f"{pe('search')} آی‌پی مورد نظر برای <b>استعلام در CSF و Imunify360</b> را بفرستید:",
                "banip": f"{pe('ban')} آی‌پی مورد نظر برای <b>مسدودسازی در CSF</b> را بفرستید:",
                "unbanip": f"{pe('sponge')} آی‌پی مورد نظر برای <b>رفع بن بدون Whitelist</b> را بفرستید:",
                "cpanel_user": f"{pe('user')} نام کاربری اکانت cPanel را ارسال کنید (مثلاً <code>myaccount</code>):",
                "add_site": f"{pe('globe')} نام دامنه یا آدرس سایت را ارسال کنید (مثلاً <code>example.com</code>):",
                "add_admin": f"{pe('users')} شناسهٔ عددی تلگرام و نام مستعار ادمین جدید را بفرستید:\nمثال: <code>123456789 Support-Admin</code>",
            }
            await query.answer()
            await self._send_or_edit(update, prompts[mode], InlineKeyboardMarkup([[ibtn("انصراف", "act:cancel_input", icon="cross")]]))
            return

        if data == "act:cancel_input":
            self._pending_input.pop(cid, None)
            await query.answer("لغو شد")
            text, kb = await self._render_home(role)
            await self._send_or_edit(update, text, kb)
            return

        if data == "menu:home":
            await query.answer()
            text, kb = await self._render_home(role)
            await self._send_or_edit(update, text, kb)
            return
        if data == "menu:status":
            await query.answer()
            text, kb = await self._render_status()
            await self._send_or_edit(update, text, kb)
            return
        if data == "menu:services":
            await query.answer()
            text, kb = await self._render_services(role)
            await self._send_or_edit(update, text, kb)
            return
        if data.startswith("menu:top:"):
            period = data.split(":", 2)[2]
            await query.answer()
            text, kb = await self._render_top_lve(period)
            await self._send_or_edit(update, text, kb)
            return
        if data == "menu:db":
            await query.answer()
            text, kb = await self._render_db(role)
            await self._send_or_edit(update, text, kb)
            return
        if data == "menu:sites":
            await query.answer()
            text, kb = await self._render_sites(role)
            await self._send_or_edit(update, text, kb)
            return
        if data.startswith("menu:sites_pick:"):
            if role not in ("superadmin", "operator"):
                await self._deny_permission(update, "اپراتور یا سوپرادمین")
                return
            p_raw = data.split(":", 2)[2]
            page = int(p_raw) if p_raw.isdigit() else 0
            await query.answer()
            text, kb = await self._render_sites_picker(page)
            await self._send_or_edit(update, text, kb)
            return
        if data == "menu:sites_remove":
            if role not in ("superadmin", "operator"):
                await self._deny_permission(update, "اپراتور یا سوپرادمین")
                return
            await query.answer()
            text, kb = self._render_sites_remove()
            await self._send_or_edit(update, text, kb)
            return
        if data == "menu:web_analyze":
            await query.answer()
            text, kb = await self._render_web_analyze(role)
            await self._send_or_edit(update, text, kb)
            return
        if data == "menu:malware":
            await query.answer()
            text, kb = await self._render_malware()
            await self._send_or_edit(update, text, kb)
            return
        if data == "menu:sec":
            await query.answer()
            text, kb = await self._render_security(role)
            await self._send_or_edit(update, text, kb)
            return
        if data == "menu:mail":
            await query.answer()
            text, kb = await self._render_mail(role)
            await self._send_or_edit(update, text, kb)
            return
        if data == "menu:disk":
            await query.answer()
            text, kb = await self._render_disk_nvme()
            await self._send_or_edit(update, text, kb)
            return
        if data == "menu:backups":
            await query.answer()
            text, kb = await self._render_backups(role)
            await self._send_or_edit(update, text, kb)
            return
        if data == "menu:ssl":
            await query.answer()
            text, kb = await self._render_ssl()
            await self._send_or_edit(update, text, kb)
            return
        if data.startswith("menu:cpanel_list:"):
            p_raw = data.split(":", 2)[2]
            page = int(p_raw) if p_raw.isdigit() else 0
            await query.answer()
            text, kb = await self._render_cpanel_list(page)
            await self._send_or_edit(update, text, kb)
            return
        if data.startswith("act:cpu:"):
            usr = data.split(":", 2)[2]
            await query.answer()
            await self._execute_cpanel_lookup(update, usr, force_new=False)
            return
        if data == "menu:audit":
            await query.answer()
            text, kb = self._render_audit()
            await self._send_or_edit(update, text, kb)
            return

        if data == "menu:controls":
            if role not in ("superadmin", "operator"):
                await self._deny_permission(update, "اپراتور یا سوپرادمین")
                return
            await query.answer()
            text, kb = self._render_controls(role)
            await self._send_or_edit(update, text, kb)
            return
        if data == "menu:restart_list":
            if role != "superadmin":
                await self._deny_permission(update, "سوپرادمین")
                return
            await query.answer()
            text, kb = self._render_restart_list()
            await self._send_or_edit(update, text, kb)
            return
        if data == "menu:settings":
            if role != "superadmin":
                await self._deny_permission(update, "سوپرادمین")
                return
            await query.answer()
            text, kb = self._render_settings()
            await self._send_or_edit(update, text, kb)
            return
        if data == "menu:admins":
            if role != "superadmin":
                await self._deny_permission(update, "سوپرادمین")
                return
            await query.answer()
            text, kb = self._render_admins()
            await self._send_or_edit(update, text, kb)
            return

        if data.startswith("act:sp:"):
            if role not in ("superadmin", "operator"):
                await self._deny_permission(update, "اپراتور یا سوپرادمین")
                return
            parts = data.split(":")
            if len(parts) == 4 and parts[2].isdigit() and parts[3].isdigit():
                page, idx = int(parts[2]), int(parts[3])
                domains = await collect_server_domains()
                if 0 <= idx < len(domains):
                    dom, _ = domains[idx]
                    enabled_now = self.db.toggle_site(dom, f"https://{dom}/")
                    self.db.log_audit(cid, actor, "toggle_site", dom, "on" if enabled_now else "off")
                    await query.answer(f"{dom}: {'فعال شد' if enabled_now else 'غیرفعال شد'}")
                else:
                    await query.answer("دامنه یافت نشد", show_alert=True)
                text, kb = await self._render_sites_picker(page)
                await self._send_or_edit(update, text, kb)
                return

        if data.startswith("act:sr:"):
            if role not in ("superadmin", "operator"):
                await self._deny_permission(update, "اپراتور یا سوپرادمین")
                return
            idx_raw = data.split(":", 2)[2]
            if idx_raw.isdigit():
                idx = int(idx_raw)
                sites = self.db.list_sites()
                if 0 <= idx < len(sites):
                    dom = str(sites[idx]["domain"])
                    self.db.remove_site(dom)
                    self.db.log_audit(cid, actor, "remove_site", dom, "deleted")
                    await query.answer(f"{dom} حذف شد")
            text, kb = self._render_sites_remove()
            await self._send_or_edit(update, text, kb)
            return

        if data == "act:sites_check_now":
            if role not in ("superadmin", "operator"):
                await self._deny_permission(update, "اپراتور یا سوپرادمین")
                return
            await query.answer("در حال بررسی سایت‌ها...")
            sites = self.db.list_sites(only_enabled=True)
            for s in sites:
                dom, url = str(s["domain"]), str(s["url"])
                ok, code, ms, err = await check_site_uptime(url, timeout=10.0)
                self.db.update_site_result(dom, ok, code, ms, err, 0 if ok else int(s["fail_streak"] or 0) + 1)
            text, kb = await self._render_sites(role)
            await self._send_or_edit(update, text, kb)
            return

        if data == "act:hetzner_audit":
            if role not in ("superadmin", "operator"):
                await self._deny_permission(update, "اپراتور یا سوپرادمین")
                return
            await query.answer("در حال بررسی Storage Box...")
            res = await collect_remote_ftps_audit(self.cfg)
            if not res.get("ok"):
                body = f"{pe('red')} <b>خطا در بررسی Storage Box</b>\n<code>{esc(res.get('error', '?'))}</code>"
            else:
                whm_list = "\n".join(f"    • <code>{esc(x)}</code>" for x in res["whm_entries"]) or "    • موردی یافت نشد"
                body = (
                    f"{pe('ok')} <b>گزارش وضعیت Storage Box (FTPS)</b>\n"
                    f"{_DIVIDER}\n"
                    f"  • میزبان ریموت: <code>{esc(res['host'])}</code>\n"
                    f"  • تعداد روزهای بکاپ دیتابیس: <code>{res['db_folders_count']}</code> روز\n"
                    f"  • آخرین پوشه دیتابیس: <code>{esc(res['latest_db_folder'])}</code> ({res['latest_db_files']} فایل • <code>{esc(fmt_bytes(res['latest_db_bytes']))}</code>)\n\n"
                    f"  • محتویات پوشه <code>/backup</code>:\n{whm_list}"
                )
            await self._send_or_edit(
                update,
                body,
                InlineKeyboardMarkup([[ibtn("بازگشت به پشتیبان‌گیری", "menu:backups", icon="folder_open", style="primary")]]),
            )
            return

        if data.startswith("act:inspectip:"):
            if role not in ("superadmin", "operator"):
                await self._deny_permission(update, "اپراتور یا سوپرادمین")
                return
            ip = data.split(":", 2)[2]
            await query.answer()
            await self._execute_ip_mode(update, "inspectip", ip)
            return

        if data.startswith("act:allowip:"):
            if role not in ("superadmin", "operator"):
                await self._deny_permission(update, "اپراتور یا سوپرادمین")
                return
            ip = data.split(":", 2)[2]
            await query.answer("در حال آزادسازی آی‌پی...")
            await self._execute_ip_mode(update, "allowip", ip, "inline")
            return

        if data.startswith("act:banip_confirm:"):
            if role != "superadmin":
                await self._deny_permission(update, "سوپرادمین")
                return
            ip = data.split(":", 2)[2]
            ok, clean_ip = actions.validate_public_ip(ip, allow_ban_check=True, server_own_ips=self.cfg.server_own_ips)
            if not ok:
                await query.answer(clean_ip, show_alert=True)
                return
            recent_ssh = await actions.is_recent_ssh_login_ip(clean_ip)
            warn_line = f"\n{pe('siren')} <b>هشدار مهم: این IP اخیراً با SSH وارد سرور شده است!</b>" if recent_ssh else ""
            await query.answer()
            await self._send_or_edit(
                update,
                f"{pe('warn')} آیا از مسدود کردن آی‌پی <code>{esc(clean_ip)}</code> در CSF مطمئن هستید؟{warn_line}",
                InlineKeyboardMarkup([
                    [
                        ibtn("بله، مسدود کن", f"act:banip_do:{clean_ip}", icon="ban", style="danger"),
                        ibtn("خیر", "menu:sec", icon="cross"),
                    ]
                ]),
            )
            return

        if data.startswith("act:banip_do:"):
            if role != "superadmin":
                await self._deny_permission(update, "سوپرادمین")
                return
            ip = data.split(":", 2)[2]
            await query.answer("در حال مسدودسازی...")
            await self._execute_ip_mode(update, "banip", ip, "confirmed")
            return

        if data.startswith("act:restart_ask:"):
            if role != "superadmin":
                await self._deny_permission(update, "سوپرادمین")
                return
            svc = data.split(":", 2)[2]
            if svc not in RESTARTABLE_SERVICES:
                await query.answer("سرویس غیرمجاز است", show_alert=True)
                return
            await query.answer()
            await self._send_or_edit(
                update,
                f"{pe('warn')} آیا مطمئن هستید که می‌خواهید سرویس <code>{esc(svc)}</code> را ریستارت کنید؟",
                InlineKeyboardMarkup([
                    [
                        ibtn(f"بله، ریستارت {svc}", f"act:restart:{svc}", icon="refresh", style="danger"),
                        ibtn("انصراف", "menu:restart_list", icon="cross"),
                    ]
                ]),
            )
            return

        if data.startswith("act:restart:"):
            if role != "superadmin":
                await self._deny_permission(update, "سوپرادمین")
                return
            svc = data.split(":", 2)[2]
            if svc not in RESTARTABLE_SERVICES:
                await query.answer("سرویس غیرمجاز است", show_alert=True)
                return
            await query.answer("در حال ریستارت سرویس...")
            res = await actions.restart_service(self.db, cid, actor, svc)
            body = f"{pe('ok') if res.ok else pe('red')} <b>{esc(res.message)}</b>"
            if res.detail:
                body += f"\n<pre>{esc(res.detail)}</pre>"
            await self._send_or_edit(update, body, InlineKeyboardMarkup([[ibtn("وضعیت سرویس‌ها", "menu:services", icon="gear", style="primary")]]))
            return

        if data.startswith("act:killq_ask:"):
            if role != "superadmin":
                await self._deny_permission(update, "سوپرادمین")
                return
            qid_str = data.split(":", 2)[2]
            if not qid_str.isdigit():
                await query.answer("شناسه نامعتبر", show_alert=True)
                return
            await query.answer()
            await self._send_or_edit(
                update,
                f"{pe('warn')} آیا از متوقف کردن کوئری MySQL شماره <code>{esc(qid_str)}</code> مطمئن هستید؟",
                InlineKeyboardMarkup([
                    [
                        ibtn("بله، متوقف کن", f"act:killq_do:{qid_str}", icon="sword", style="danger"),
                        ibtn("انصراف", "menu:db", icon="cross"),
                    ]
                ]),
            )
            return

        if data.startswith("act:killq_do:"):
            if role != "superadmin":
                await self._deny_permission(update, "سوپرادمین")
                return
            qid_str = data.split(":", 2)[2]
            if not qid_str.isdigit():
                await query.answer("شناسه نامعتبر", show_alert=True)
                return
            await query.answer("در حال توقف کوئری...")
            res = await actions.kill_mysql_query(self.db, cid, actor, int(qid_str))
            await self._send_or_edit(
                update,
                f"{pe('ok') if res.ok else pe('red')} <b>{esc(res.message)}</b>",
                InlineKeyboardMarkup([[ibtn("بازگشت به دیتابیس", "menu:db", icon="laptop", style="primary")]]),
            )
            return

        if data == "act:exim_flush":
            if role != "superadmin":
                await self._deny_permission(update, "سوپرادمین")
                return
            await query.answer("در حال پردازش صف Exim...")
            res = await actions.flush_exim_queue(self.db, cid, actor)
            await self._send_or_edit(
                update,
                f"{pe('ok') if res.ok else pe('red')} <b>{esc(res.message)}</b>",
                InlineKeyboardMarkup([[ibtn("بازگشت به صف ایمیل", "menu:mail", icon="mail_in", style="primary")]]),
            )
            return

        if data == "act:exim_purge_ask":
            if role != "superadmin":
                await self._deny_permission(update, "سوپرادمین")
                return
            await query.answer()
            await self._send_or_edit(
                update,
                f"{pe('warn')} آیا مطمئن هستید که تمام ایمیل‌های فریز شده در صف Exim حذف شوند؟",
                InlineKeyboardMarkup([
                    [
                        ibtn("بله، پاک کن", "act:exim_purge_do", icon="trash", style="danger"),
                        ibtn("انصراف", "menu:mail", icon="cross"),
                    ]
                ]),
            )
            return

        if data == "act:exim_purge_do":
            if role != "superadmin":
                await self._deny_permission(update, "سوپرادمین")
                return
            await query.answer("در حال پاک‌سازی ایمیل‌های فریز...")
            res = await actions.purge_frozen_exim(self.db, cid, actor)
            await self._send_or_edit(
                update,
                f"{pe('ok')} <b>{esc(res.message)}</b>",
                InlineKeyboardMarkup([[ibtn("بازگشت به صف ایمیل", "menu:mail", icon="mail_in", style="primary")]]),
            )
            return

        if data.startswith("act:bk_ask:"):
            if role != "superadmin":
                await self._deny_permission(update, "سوپرادمین")
                return
            kind = data.split(":", 2)[2]
            if kind not in ("dbdaily", "whm"):
                await query.answer("نامعتبر", show_alert=True)
                return
            label = "بکاپ روزانه دیتابیس‌ها" if kind == "dbdaily" else "بکاپ کامل WHM"
            await query.answer()
            await self._send_or_edit(
                update,
                f"{pe('warn')} آیا مطمئن هستید که <b>{label}</b> در پس‌زمینه اجرا شود؟",
                InlineKeyboardMarkup([
                    [
                        ibtn("بله، اجرا کن", f"act:bk_do:{kind}", icon="play", style="success"),
                        ibtn("انصراف", "menu:backups", icon="cross"),
                    ]
                ]),
            )
            return

        if data.startswith("act:bk_do:"):
            if role != "superadmin":
                await self._deny_permission(update, "سوپرادمین")
                return
            kind = data.split(":", 2)[2]
            if kind not in ("dbdaily", "whm"):
                await query.answer("نامعتبر", show_alert=True)
                return
            await query.answer("در حال شروع عملیات...")
            res = await actions.trigger_backup_job(self.db, self.cfg, cid, actor, kind)
            body = f"{pe('ok') if res.ok else pe('red')} <b>{esc(res.message)}</b>"
            if res.detail:
                body += f"\n<code>{esc(res.detail)}</code>"
            await self._send_or_edit(update, body, InlineKeyboardMarkup([[ibtn("پشتیبان‌گیری", "menu:backups", icon="folder_open", style="primary")]]))
            return

        if data == "act:daily_now":
            await query.answer("در حال دریافت گزارش...")
            report = await build_daily_report_text(self.cfg, self.db)
            await self._send_or_edit(update, report, InlineKeyboardMarkup([[ibtn("داشبورد اصلی", "menu:home", icon="home", style="primary")]]))
            return

        if data.startswith("act:toggle:"):
            if role != "superadmin":
                await self._deny_permission(update, "سوپرادمین")
                return
            key = data.split(":", 2)[2]
            if key in ("daily_enabled", "ssh_login_alerts", "whm_login_alerts", "lfd_alerts"):
                cur = self.db.get_setting(key, "1")
                nxt = "0" if cur == "1" else "1"
                self.db.set_setting(key, nxt)
                self.db.log_audit(cid, actor, "toggle_setting", key, nxt)
            await query.answer("ذخیره شد")
            text, kb = self._render_settings()
            await self._send_or_edit(update, text, kb)
            return

        if data.startswith("act:mute:"):
            if role != "superadmin":
                await self._deny_permission(update, "سوپرادمین")
                return
            raw_m = data.split(":", 2)[2]
            if not raw_m.isdigit():
                await query.answer("نامعتبر", show_alert=True)
                return
            mins = max(0, min(1440, int(raw_m)))
            if mins == 0:
                self.db.set_setting("muted_until", "0")
                await query.answer("هشدارها فعال شدند")
            else:
                self.db.set_setting("muted_until", str(int(time.time()) + mins * 60))
                await query.answer(f"سکوت به مدت {mins} دقیقه")
            text, kb = self._render_settings()
            await self._send_or_edit(update, text, kb)
            return

        if data.startswith("act:adm_save:"):
            if role != "superadmin":
                await self._deny_permission(update, "سوپرادمین")
                return
            chosen_role = data.split(":", 2)[2]
            pending = self._pending_input.get(cid)
            if not pending or pending.get("mode") != "add_admin_role" or chosen_role not in ("viewer", "operator"):
                await query.answer("درخواست منقضی شده، دوباره تلاش کنید.", show_alert=True)
                return
            target_uid = int(pending["target_uid"])
            label = str(pending["label"])
            self._pending_input.pop(cid, None)
            self.db.upsert_admin(target_uid, label, chosen_role)
            self.db.log_audit(cid, actor, "add_admin", str(target_uid), chosen_role)
            await query.answer("ادمین جدید اضافه شد")
            text, kb = self._render_admins()
            await self._send_or_edit(update, text, kb)
            return

        if data.startswith("act:adm_flip:"):
            if role != "superadmin":
                await self._deny_permission(update, "سوپرادمین")
                return
            uid_s = data.split(":", 2)[2]
            if uid_s.isdigit():
                target_uid = int(uid_s)
                cur_row = next((r for r in self.db.list_admins() if int(r["chat_id"]) == target_uid), None)
                if cur_row:
                    nxt = "viewer" if cur_row["role"] == "operator" else "operator"
                    self.db.upsert_admin(target_uid, str(cur_row["label"]), nxt)
                    self.db.log_audit(cid, actor, "change_admin_role", uid_s, nxt)
                    await query.answer(f"نقش به {nxt} تغییر یافت")
            text, kb = self._render_admins()
            await self._send_or_edit(update, text, kb)
            return

        if data.startswith("act:adm_rm:"):
            if role != "superadmin":
                await self._deny_permission(update, "سوپرادمین")
                return
            uid_s = data.split(":", 2)[2]
            if uid_s.isdigit():
                self.db.remove_admin(int(uid_s))
                self.db.log_audit(cid, actor, "remove_admin", uid_s, "removed")
                await query.answer("دسترسی ادمین حذف شد")
            text, kb = self._render_admins()
            await self._send_or_edit(update, text, kb)
            return

    async def on_error(self, update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
        logger.warning("Telegram update error: %s", context.error)


def build_application(cfg: Config, db: StateDB, post_init, post_shutdown) -> Application:
    ui = NodeSpecterUI(cfg, db)
    app = (
        Application.builder()
        .token(cfg.bot_token)
        .concurrent_updates(True)
        .post_init(post_init)
        .post_shutdown(post_shutdown)
        .build()
    )

    app.add_error_handler(ui.on_error)
    app.add_handler(CommandHandler(["start", "menu"], ui.cmd_start))
    app.add_handler(CommandHandler("help", ui.cmd_help))
    app.add_handler(CommandHandler("status", lambda u, c: ui.cmd_quick_section(u, c, "status")))
    app.add_handler(CommandHandler("services", lambda u, c: ui.cmd_quick_section(u, c, "services")))
    app.add_handler(CommandHandler("top", lambda u, c: ui.cmd_quick_section(u, c, "top")))
    app.add_handler(CommandHandler("user", ui.cmd_cpanel_user))
    app.add_handler(CommandHandler("sites", lambda u, c: ui.cmd_quick_section(u, c, "sites")))
    app.add_handler(CommandHandler("addsite", ui.cmd_addsite))
    app.add_handler(CommandHandler("analyze", lambda u, c: ui.cmd_quick_section(u, c, "analyze")))
    app.add_handler(CommandHandler("malware", lambda u, c: ui.cmd_quick_section(u, c, "malware")))
    app.add_handler(CommandHandler("db", lambda u, c: ui.cmd_quick_section(u, c, "db")))
    app.add_handler(CommandHandler("disk", lambda u, c: ui.cmd_quick_section(u, c, "disk")))
    app.add_handler(CommandHandler("backup", lambda u, c: ui.cmd_quick_section(u, c, "backup")))
    app.add_handler(CommandHandler("ssl", lambda u, c: ui.cmd_quick_section(u, c, "ssl")))
    app.add_handler(CommandHandler("report", lambda u, c: ui.cmd_quick_section(u, c, "report")))
    app.add_handler(CommandHandler("allow", lambda u, c: ui.cmd_ip_action(u, c, "allowip")))
    app.add_handler(CommandHandler("checkip", lambda u, c: ui.cmd_ip_action(u, c, "inspectip")))
    app.add_handler(CommandHandler("ban", lambda u, c: ui.cmd_ip_action(u, c, "banip")))
    app.add_handler(CommandHandler("unban", lambda u, c: ui.cmd_ip_action(u, c, "unbanip")))
    app.add_handler(CommandHandler("mute", lambda u, c: ui.cmd_mute(u, c, unmute=False)))
    app.add_handler(CommandHandler("unmute", lambda u, c: ui.cmd_mute(u, c, unmute=True)))
    app.add_handler(CallbackQueryHandler(ui.on_callback))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, ui.on_text_message))

    return app
