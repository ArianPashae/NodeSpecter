"""SQLite state store for alert deduplication, audit log, RBAC, VIP sites, and 24h metrics."""

from __future__ import annotations

import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class AlertRecord:
    key: str
    status: str  # ok | warn | crit
    value_text: str
    first_seen: int
    last_notified: int
    updated_at: int


class StateDB:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False, timeout=10.0)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._init_schema()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS alerts_state (
                key TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                value_text TEXT NOT NULL,
                first_seen INTEGER NOT NULL,
                last_notified INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                chat_id INTEGER NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                outcome TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS metrics_snapshots (
                ts INTEGER PRIMARY KEY,
                cpu_pct REAL NOT NULL,
                load1 REAL NOT NULL,
                ram_pct REAL NOT NULL,
                swap_pct REAL NOT NULL,
                disk_pct REAL NOT NULL,
                exim_q INTEGER NOT NULL,
                ls_req_sec REAL NOT NULL,
                db_threads INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS bot_admins (
                chat_id INTEGER PRIMARY KEY,
                label TEXT NOT NULL,
                role TEXT NOT NULL,
                added_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS monitored_sites (
                domain TEXT PRIMARY KEY,
                url TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                last_status INTEGER NOT NULL DEFAULT 0,
                last_ms INTEGER NOT NULL DEFAULT 0,
                last_ok INTEGER NOT NULL DEFAULT 1,
                last_err TEXT NOT NULL DEFAULT '',
                fail_streak INTEGER NOT NULL DEFAULT 0,
                last_checked INTEGER NOT NULL DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_metrics_ts ON metrics_snapshots(ts DESC);
            """
        )
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def get_setting(self, key: str, default: str = "") -> str:
        with self._lock:
            row = self._conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO settings(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, str(value)),
            )
            self._conn.commit()

    def is_muted(self) -> tuple[bool, int]:
        until = int(self.get_setting("muted_until", "0") or "0")
        now = int(time.time())
        return (until > now), max(0, until - now)

    def get_alert(self, key: str) -> AlertRecord | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM alerts_state WHERE key = ?", (key,)).fetchone()
            if not row:
                return None
            return AlertRecord(
                key=row["key"],
                status=row["status"],
                value_text=row["value_text"],
                first_seen=row["first_seen"],
                last_notified=row["last_notified"],
                updated_at=row["updated_at"],
            )

    def evaluate_alert(
        self,
        key: str,
        new_status: str,
        value_text: str,
        cooldown_sec: int,
    ) -> tuple[str, AlertRecord | None]:
        now = int(time.time())
        with self._lock:
            prev = self.get_alert(key)
            if prev is None:
                if new_status == "ok":
                    return "none", None
                self._conn.execute(
                    "INSERT INTO alerts_state(key, status, value_text, first_seen, last_notified, updated_at) "
                    "VALUES(?, ?, ?, ?, ?, ?)",
                    (key, new_status, value_text, now, now, now),
                )
                self._conn.commit()
                return "trigger", None

            if new_status == "ok":
                if prev.status != "ok":
                    self._conn.execute(
                        "UPDATE alerts_state SET status='ok', value_text=?, updated_at=? WHERE key=?",
                        (value_text, now, key),
                    )
                    self._conn.commit()
                    return "recover", prev
                return "none", prev

            action = "none"
            last_notified = prev.last_notified
            first_seen = prev.first_seen if prev.status != "ok" else now

            if prev.status == "ok":
                action = "trigger"
                last_notified = now
            elif prev.status == "warn" and new_status == "crit":
                action = "escalate"
                last_notified = now
            elif (now - prev.last_notified) >= cooldown_sec:
                action = "repeat"
                last_notified = now

            self._conn.execute(
                "UPDATE alerts_state SET status=?, value_text=?, first_seen=?, last_notified=?, updated_at=? WHERE key=?",
                (new_status, value_text, first_seen, last_notified, now, key),
            )
            self._conn.commit()
            return action, prev

    def log_audit(self, chat_id: int, actor: str, action: str, target: str, outcome: str) -> None:
        now = int(time.time())
        with self._lock:
            self._conn.execute(
                "INSERT INTO audit_log(ts, chat_id, actor, action, target, outcome) VALUES(?, ?, ?, ?, ?, ?)",
                (now, chat_id, actor[:64], action[:64], target[:128], outcome[:256]),
            )
            self._conn.commit()

    def get_recent_audits(self, limit: int = 12) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(
                "SELECT ts, chat_id, actor, action, target, outcome FROM audit_log ORDER BY ts DESC LIMIT ?",
                (limit,),
            ).fetchall()

    def record_snapshot(
        self,
        cpu_pct: float,
        load1: float,
        ram_pct: float,
        swap_pct: float,
        disk_pct: float,
        exim_q: int,
        ls_req_sec: float,
        db_threads: int,
    ) -> None:
        now = int(time.time())
        cutoff = now - (7 * 86400)
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO metrics_snapshots "
                "(ts, cpu_pct, load1, ram_pct, swap_pct, disk_pct, exim_q, ls_req_sec, db_threads) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (now, cpu_pct, load1, ram_pct, swap_pct, disk_pct, exim_q, ls_req_sec, db_threads),
            )
            self._conn.execute("DELETE FROM metrics_snapshots WHERE ts < ?", (cutoff,))
            self._conn.commit()

    def get_24h_summary(self) -> dict[str, float | int]:
        since = int(time.time()) - 86400
        with self._lock:
            row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS samples,
                    COALESCE(MAX(cpu_pct), 0) AS max_cpu,
                    COALESCE(AVG(cpu_pct), 0) AS avg_cpu,
                    COALESCE(MAX(load1), 0) AS max_load1,
                    COALESCE(MAX(ram_pct), 0) AS max_ram,
                    COALESCE(MAX(exim_q), 0) AS max_exim_q,
                    COALESCE(MAX(ls_req_sec), 0) AS max_req_sec,
                    COALESCE(MAX(db_threads), 0) AS max_db_threads
                FROM metrics_snapshots
                WHERE ts >= ?
                """,
                (since,),
            ).fetchone()
            return dict(row) if row else {"samples": 0}

    # ---- Multi-Admin RBAC ----

    def get_admin_role(self, chat_id: int, superadmin_ids: frozenset[int]) -> str | None:
        if chat_id in superadmin_ids:
            return "superadmin"
        with self._lock:
            row = self._conn.execute("SELECT role FROM bot_admins WHERE chat_id = ?", (chat_id,)).fetchone()
            if not row:
                return None
            role = str(row["role"])
            return role if role in ("viewer", "operator") else None

    def list_admins(self) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(
                "SELECT chat_id, label, role, added_at FROM bot_admins ORDER BY added_at ASC"
            ).fetchall()

    def get_all_notify_chat_ids(self, superadmin_ids: frozenset[int]) -> list[int]:
        ids = set(superadmin_ids)
        with self._lock:
            for row in self._conn.execute("SELECT chat_id FROM bot_admins").fetchall():
                ids.add(int(row["chat_id"]))
        return sorted(ids)

    def upsert_admin(self, chat_id: int, label: str, role: str) -> None:
        if role not in ("viewer", "operator"):
            raise ValueError("Invalid role")
        with self._lock:
            self._conn.execute(
                "INSERT INTO bot_admins(chat_id, label, role, added_at) VALUES(?, ?, ?, ?) "
                "ON CONFLICT(chat_id) DO UPDATE SET label=excluded.label, role=excluded.role",
                (chat_id, label[:48], role, int(time.time())),
            )
            self._conn.commit()

    def remove_admin(self, chat_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM bot_admins WHERE chat_id = ?", (chat_id,))
            self._conn.commit()
            return cur.rowcount > 0

    # ---- Monitored Sites ----

    def list_sites(self, only_enabled: bool = False) -> list[sqlite3.Row]:
        sql = "SELECT * FROM monitored_sites"
        if only_enabled:
            sql += " WHERE enabled = 1"
        sql += " ORDER BY domain ASC"
        with self._lock:
            return self._conn.execute(sql).fetchall()

    def get_site(self, domain: str) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute("SELECT * FROM monitored_sites WHERE domain = ?", (domain,)).fetchone()

    def upsert_site(self, domain: str, url: str, enabled: bool = True) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO monitored_sites(domain, url, enabled) VALUES(?, ?, ?) "
                "ON CONFLICT(domain) DO UPDATE SET url=excluded.url, enabled=excluded.enabled",
                (domain.lower(), url, 1 if enabled else 0),
            )
            self._conn.commit()

    def toggle_site(self, domain: str, url_if_new: str = "") -> bool:
        clean = domain.lower()
        with self._lock:
            row = self._conn.execute("SELECT enabled FROM monitored_sites WHERE domain = ?", (clean,)).fetchone()
            if row is None:
                target_url = url_if_new or f"https://{clean}/"
                self._conn.execute(
                    "INSERT INTO monitored_sites(domain, url, enabled) VALUES(?, ?, 1)",
                    (clean, target_url),
                )
                self._conn.commit()
                return True
            nxt = 0 if int(row["enabled"]) == 1 else 1
            self._conn.execute("UPDATE monitored_sites SET enabled=? WHERE domain=?", (nxt, clean))
            self._conn.commit()
            return nxt == 1

    def remove_site(self, domain: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM monitored_sites WHERE domain = ?", (domain.lower(),))
            self._conn.commit()
            return cur.rowcount > 0

    def update_site_result(
        self,
        domain: str,
        ok: bool,
        status_code: int,
        ms: int,
        err: str,
        fail_streak: int,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                UPDATE monitored_sites
                SET last_ok=?, last_status=?, last_ms=?, last_err=?, fail_streak=?, last_checked=?
                WHERE domain=?
                """,
                (1 if ok else 0, status_code, ms, err[:160], fail_streak, int(time.time()), domain.lower()),
            )
            self._conn.commit()
