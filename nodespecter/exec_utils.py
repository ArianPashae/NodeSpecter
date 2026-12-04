"""Safe async subprocess helpers, formatting, and Telegram HTML utilities."""

from __future__ import annotations

import asyncio
import html
import os
import re
import time
from dataclasses import dataclass
from datetime import datetime

import jdatetime

from .config import TEHRAN_TZ

_CMD_SEMAPHORE = asyncio.Semaphore(12)
MAX_OUTPUT_CHARS = 32768
SAFE_TG_LIMIT = 3900
_HTML_TAG_RE = re.compile(r"<(/?)(b|i|u|s|code|pre|tg-emoji)(?:\s+[^>]*)?>")


@dataclass(frozen=True)
class CmdResult:
    rc: int
    stdout: str
    stderr: str
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.rc == 0 and not self.timed_out


async def run_cmd(
    args: list[str],
    timeout: float = 15.0,
    extra_env: dict[str, str] | None = None,
) -> CmdResult:
    """Execute a command without shell=True and guarantee process/FD cleanup."""
    env = None
    if extra_env:
        env = os.environ.copy()
        env.update(extra_env)

    async with _CMD_SEMAPHORE:
        proc: asyncio.subprocess.Process | None = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
            out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            return CmdResult(
                rc=proc.returncode if proc.returncode is not None else -1,
                stdout=out_b.decode("utf-8", errors="replace")[:MAX_OUTPUT_CHARS],
                stderr=err_b.decode("utf-8", errors="replace")[:MAX_OUTPUT_CHARS],
                timed_out=False,
            )
        except asyncio.TimeoutError:
            if proc is not None and proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                try:
                    await asyncio.wait_for(proc.wait(), timeout=2.0)
                except Exception:
                    pass
            return CmdResult(rc=-1, stdout="", stderr=f"Command timed out after {timeout}s", timed_out=True)
        except asyncio.CancelledError:
            if proc is not None and proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                try:
                    await asyncio.wait_for(proc.wait(), timeout=2.0)
                except Exception:
                    pass
            raise
        except FileNotFoundError:
            return CmdResult(rc=127, stdout="", stderr=f"Binary not found: {args[0]}")
        except Exception as exc:
            if proc is not None and proc.returncode is None:
                try:
                    proc.kill()
                    await asyncio.wait_for(proc.wait(), timeout=1.0)
                except Exception:
                    pass
            return CmdResult(rc=-1, stdout="", stderr=str(exc))


def esc(val: object) -> str:
    return html.escape(str(val), quote=False)


def fmt_bytes(num: float | int) -> str:
    val = float(max(0, num))
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if val < 1024.0 or unit == "PB":
            if unit in ("B", "KB"):
                return f"{val:.0f} {unit}"
            return f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{val:.2f} PB"


def fmt_rate(bytes_per_sec: float) -> str:
    return f"{fmt_bytes(bytes_per_sec)}/s"


def fmt_uptime(seconds: float | int) -> str:
    sec = max(0, int(seconds))
    days, rem = divmod(sec, 86400)
    hours, rem = divmod(rem, 3600)
    mins, _ = divmod(rem, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days} روز")
    if hours or days:
        parts.append(f"{hours} ساعت")
    parts.append(f"{mins} دقیقه")
    return " و ".join(parts)


def progress_bar(pct: float, width: int = 10) -> str:
    clamped = max(0.0, min(100.0, pct))
    filled = round((clamped / 100.0) * width)
    return ("▓" * filled) + ("░" * (width - filled))


def jalali_str(ts: float | int | None = None, with_seconds: bool = False) -> str:
    dt_ts = time.time() if ts is None else float(ts)
    dt = datetime.fromtimestamp(dt_ts, tz=TEHRAN_TZ)
    jdt = jdatetime.datetime.fromgregorian(datetime=dt)
    fmt = "%Y/%m/%d - %H:%M:%S" if with_seconds else "%Y/%m/%d - %H:%M"
    return jdt.strftime(fmt)


def split_html_safe(text: str, limit: int = SAFE_TG_LIMIT) -> list[str]:
    """Split long Telegram HTML messages safely on line boundaries while keeping tags balanced."""
    if len(text) <= limit:
        return [text]

    lines = text.splitlines(keepends=True)
    chunks: list[str] = []
    current = ""
    open_stack: list[tuple[str, str]] = []

    for line in lines:
        if len(line) > limit:
            line = esc(re.sub(r"<[^>]+>", "", line)[: limit - 40]) + "...\n"

        close_suffix = "".join(f"</{tag}>" for tag, _ in reversed(open_stack))
        if current and (len(current) + len(line) + len(close_suffix) > limit):
            chunks.append(current + close_suffix)
            current = "".join(full_open for _, full_open in open_stack)

        current += line
        for m in _HTML_TAG_RE.finditer(line):
            is_close = m.group(1) == "/"
            tag_name = m.group(2)
            full_tag = m.group(0)
            if not is_close:
                open_stack.append((tag_name, full_tag))
            else:
                for idx in range(len(open_stack) - 1, -1, -1):
                    if open_stack[idx][0] == tag_name:
                        open_stack.pop(idx)
                        break

    if current:
        close_suffix = "".join(f"</{tag}>" for tag, _ in reversed(open_stack))
        chunks.append(current + close_suffix)
    return chunks or [esc(text[:limit])]


def tail_lines(path: str | os.PathLike[str], max_lines: int = 40, max_bytes: int = 65536) -> list[str]:
    """Read the last N lines of a file without loading large logs into memory."""
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            offset = max(0, size - max_bytes)
            f.seek(offset)
            data = f.read().decode("utf-8", errors="replace")
        return data.splitlines()[-max_lines:]
    except Exception:
        return []
