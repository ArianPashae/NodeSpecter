"""Entrypoint for Node Specter Telegram server monitoring daemon."""

from __future__ import annotations

import logging
import os
import sys
from logging.handlers import RotatingFileHandler

from telegram import BotCommand

from .bot_ui import build_application
from .config import Config, LOG_FILE
from .db import StateDB
from .exec_utils import esc, jalali_str
from .icons import pe
from .watchers import WatchdogManager, broadcast_admins

_WATCHDOG: WatchdogManager | None = None
_DB: StateDB | None = None


def _setup_logging() -> None:
    os.umask(0o077)
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    file_handler = RotatingFileHandler(
        LOG_FILE,
        maxBytes=5 * 1024 * 1024,
        backupCount=4,
        encoding="utf-8",
    )
    file_handler.setFormatter(fmt)

    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(fmt)

    root = logging.getLogger()
    root.setLevel(logging.INFO)
    root.handlers.clear()
    root.addHandler(file_handler)
    root.addHandler(stream_handler)

    logging.getLogger("httpx").setLevel(logging.WARNING)


def main() -> int:
    global _DB
    _setup_logging()
    logger = logging.getLogger("nodespecter.main")

    cfg = Config.load()
    _DB = StateDB(cfg.db_path)

    async def post_init(app) -> None:
        global _WATCHDOG
        await app.bot.set_my_commands([
            BotCommand("start", "داشبورد اصلی Node Specter"),
            BotCommand("status", "وضعیت منابع و شبکه"),
            BotCommand("services", "وضعیت سرویس‌ها و LiteSpeed"),
            BotCommand("sites", "پایش آنلاین بودن سایت‌ها"),
            BotCommand("analyze", "تحلیل ترافیک و خطاهای وب"),
            BotCommand("top", "پرمصرف‌های CloudLinux LVE"),
            BotCommand("user", "فهرست و بررسی اکانت‌های cPanel"),
            BotCommand("db", "وضعیت MariaDB و Redis"),
            BotCommand("malware", "گزارش بدافزار Imunify360"),
            BotCommand("backup", "پشتیبان‌گیری و Storage Box"),
            BotCommand("ssl", "ممیزی گواهی‌های SSL"),
            BotCommand("allow", "آزادسازی و مجاز کردن IP"),
            BotCommand("report", "دریافت گزارش روزانه"),
            BotCommand("help", "راهنمای دستورات"),
        ])
        _WATCHDOG = WatchdogManager(app.bot, cfg, _DB)
        _WATCHDOG.start()
        logger.info("Node Specter initialized for host=%s", cfg.host_label)
        await broadcast_admins(
            app.bot,
            cfg,
            _DB,
            f"{pe('crown')} <b>Node Specter راه‌اندازی شد</b>\n"
            f"──────────────\n"
            f"• سرور: <code>{esc(cfg.host_label)}</code>\n"
            f"• زمان: <code>{esc(jalali_str(with_seconds=True))}</code>",
            superadmin_only=True,
        )

    async def post_shutdown(app) -> None:
        global _WATCHDOG, _DB
        if _WATCHDOG is not None:
            await _WATCHDOG.stop()
            _WATCHDOG = None
        if _DB is not None:
            _DB.close()
            _DB = None

    app = build_application(cfg, _DB, post_init, post_shutdown)
    app.run_polling(drop_pending_updates=True, allowed_updates=["message", "callback_query"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
