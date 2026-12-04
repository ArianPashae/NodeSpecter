"""Telegram Premium Custom Emoji IDs and colored button builders for Node Specter."""

from __future__ import annotations

from typing import Any

from telegram import InlineKeyboardButton

# Official Telegram custom_emoji sticker set IDs (TopicIcons, NewsEmoji, RestrictedEmoji)
PREMIUM_ICONS: dict[str, tuple[str, str]] = {
    "crown": ("5467406098367521267", "👑"),
    "server": ("5282843764451195532", "🖥"),
    "laptop": ("5431376038628171216", "💻"),
    "gear": ("5341715473882955310", "⚙️"),
    "wrench": ("5348239232852836489", "🔧"),
    "fire": ("5420315771991497307", "🔥"),
    "bolt": ("5431449001532594346", "⚡"),
    "brain": ("5237799019329105246", "🧠"),
    "chart": ("5431577498364158238", "📊"),
    "trend_up": ("5373001317042101552", "📈"),
    "trend_down": ("5361748661640372834", "📉"),
    "globe": ("5447410659077661506", "🌐"),
    "files": ("5431736674147114227", "🗂"),
    "folder": ("5433653135799228968", "📁"),
    "folder_open": ("5431721976769027887", "📂"),
    "calendar": ("5413879192267805083", "🗓"),
    "clock": ("5350438526691326210", "⏱"),
    "sun": ("5469947168523558652", "☀️"),
    "bell": ("5242628160297641831", "🔔"),
    "mute": ("5244807637157029775", "🔕"),
    "ok": ("5427009714745517609", "✅"),
    "check": ("5188216731453103384", "✔"),
    "green": ("5416081784641168838", "🟢"),
    "red": ("5411225014148014586", "🔴"),
    "warn": ("5447644880824181073", "⚠️"),
    "bang": ("5467928559664242360", "❗"),
    "cross": ("5465665476971471368", "❌"),
    "ban": ("5240241223632954241", "🚫"),
    "siren": ("5395695537687123235", "🚨"),
    "shield": ("5361948635317680832", "🛡"),
    "wall": ("5436275698664759373", "🧱"),
    "malware": ("5348045843360397392", "🦠"),
    "lock_key": ("5472308992514464048", "🔐"),
    "lock": ("5296369303661067030", "🔒"),
    "key": ("5330115548900501467", "🔑"),
    "search": ("5188311512791393083", "🔎"),
    "mail": ("5253742260054409879", "✉️"),
    "mail_in": ("5406631276042002796", "📨"),
    "refresh": ("5264727218734524899", "🔄"),
    "rocket": ("5445284980978621387", "🚀"),
    "home": ("5465226866321268133", "🏠"),
    "trash": ("5445267414562389170", "🗑"),
    "play": ("5348125953090403204", "▶️"),
    "temp": ("5470049770997292425", "🌡"),
    "info": ("5334544901428229844", "ℹ️"),
    "sponge": ("5355158442346561617", "🧹"),
    "down": ("5406745015365943482", "⬇️"),
    "up": ("5449683594425410231", "🔼"),
    "sparkle": ("5325547803936572038", "✨"),
    "sword": ("5436102448273965193", "🔪"),
    "news": ("5361740436778009413", "📜"),
    "user": ("5373012449597335010", "👤"),
    "users": ("5372926953978341366", "👥"),
    "plus": ("5397916757333654639", "➕"),
}


def pe(name: str) -> str:
    """Return a Telegram HTML custom emoji tag for message text."""
    cid, fallback = PREMIUM_ICONS.get(name, ("", "•"))
    if not cid:
        return fallback
    return f'<tg-emoji emoji-id="{cid}">{fallback}</tg-emoji>'


def level_pe(value: float, warn: float, crit: float) -> str:
    if value >= crit:
        return pe("red")
    if value >= warn:
        return pe("warn")
    return pe("green")


def ibtn(
    text: str,
    callback_data: str,
    icon: str | None = None,
    style: str = "primary",
) -> InlineKeyboardButton:
    """Create a colored InlineKeyboardButton enhanced with a Telegram Premium icon."""
    resolved_style = style if style in ("primary", "success", "danger") else "primary"
    kwargs: dict[str, Any] = {"style": resolved_style}
    if icon and icon in PREMIUM_ICONS:
        kwargs["icon_custom_emoji_id"] = PREMIUM_ICONS[icon][0]
    return InlineKeyboardButton(text=text, callback_data=callback_data, api_kwargs=kwargs)
