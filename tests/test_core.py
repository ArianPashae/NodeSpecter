"""Offline unit tests for Node Specter core logic, security validators, and state DB."""

from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from nodespecter.actions import validate_cpanel_username, validate_monitor_target, validate_public_ip
from nodespecter.config import Config
from nodespecter.db import StateDB
from nodespecter.exec_utils import esc, fmt_bytes, fmt_uptime, progress_bar, split_html_safe
from nodespecter.icons import ibtn, pe


class ConfigTests(unittest.TestCase):
    def test_load_valid_config_and_reject_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / "config.env"
            env_path.write_text(
                "BOT_TOKEN=123456:ABCDEF_dummy_token\n"
                "ADMIN_CHAT_IDS=1001,1002\n"
                "HOST_LABEL=test-node.example.com\n"
                "SERVER_OWN_IPS=93.184.216.10\n",
                encoding="utf-8",
            )
            cfg = Config.load(env_path)
            self.assertEqual(cfg.host_label, "test-node.example.com")
            self.assertEqual(cfg.admin_chat_ids, frozenset({1001, 1002}))
            self.assertIn("93.184.216.10", cfg.server_own_ips)

            bad_env = Path(tmp) / "bad.env"
            bad_env.write_text("BOT_TOKEN=invalid\nADMIN_CHAT_IDS=1001\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                Config.load(bad_env)


class SecurityValidatorTests(unittest.TestCase):
    def test_validate_cpanel_username(self) -> None:
        ok, user = validate_cpanel_username("DemoUser1")
        self.assertTrue(ok)
        self.assertEqual(user, "demouser1")

        for bad in ("root-admin", "1bad", "too_long_cpanel_username_123", "../etc", ""):
            ok_bad, _ = validate_cpanel_username(bad)
            self.assertFalse(ok_bad, msg=f"Expected rejection for {bad!r}")

    def test_validate_public_ip_blocks_private_and_own_ips(self) -> None:
        own = frozenset({"93.184.216.10"})
        ok, normalized = validate_public_ip("93.184.216.34", allow_ban_check=True, server_own_ips=own)
        self.assertTrue(ok)
        self.assertEqual(normalized, "93.184.216.34")

        for blocked in (
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.1",
            "169.254.169.254",
            "198.51.100.42",
            "93.184.216.10",
            "not-an-ip",
        ):
            ok_bad, _ = validate_public_ip(blocked, allow_ban_check=True, server_own_ips=own)
            self.assertFalse(ok_bad, msg=f"Expected IP rejection for {blocked!r}")

    def test_validate_monitor_target_blocks_ssrf(self) -> None:
        async def _check() -> None:
            # Mock getaddrinfo to return loopback -> must be rejected as SSRF
            with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("127.0.0.1", 0))]):
                ok_ssrf, err_ssrf, _ = await validate_monitor_target("https://internal.example.com/health")
                self.assertFalse(ok_ssrf)
                self.assertIn("SSRF", err_ssrf)

            # Embedded credentials in URL must be rejected before DNS
            ok_cred, _, _ = await validate_monitor_target("https://user:pass@example.com")
            self.assertFalse(ok_cred)

            # Public IP resolution -> accepted cleanly
            with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]):
                ok_pub, host, clean_url = await validate_monitor_target("example.com/status?ok=1")
                self.assertTrue(ok_pub)
                self.assertEqual(host, "example.com")
                self.assertEqual(clean_url, "https://example.com/status?ok=1")

        asyncio.run(_check())


class StateDBTests(unittest.TestCase):
    def test_alerts_rbac_and_sites_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = StateDB(Path(tmp) / "state.db")
            try:
                # Hysteresis & cooldown alerts
                act1, _ = db.evaluate_alert("cpu", "warn", "load 8.5", cooldown_sec=600)
                self.assertEqual(act1, "trigger")
                act2, _ = db.evaluate_alert("cpu", "warn", "load 8.6", cooldown_sec=600)
                self.assertEqual(act2, "none")
                act3, _ = db.evaluate_alert("cpu", "crit", "load 15.0", cooldown_sec=600)
                self.assertEqual(act3, "escalate")
                act4, _ = db.evaluate_alert("cpu", "ok", "load 1.2", cooldown_sec=600)
                self.assertEqual(act4, "recover")
                act5, _ = db.evaluate_alert("cpu", "ok", "load 1.1", cooldown_sec=600)
                self.assertEqual(act5, "none")

                # RBAC admin CRUD
                supers = frozenset({1001})
                self.assertEqual(db.get_admin_role(1001, supers), "superadmin")
                db.upsert_admin(9001, "Observer", "viewer")
                self.assertEqual(db.get_admin_role(9001, supers), "viewer")
                self.assertEqual(db.get_all_notify_chat_ids(supers), [1001, 9001])
                self.assertTrue(db.remove_admin(9001))
                self.assertIsNone(db.get_admin_role(9001, supers))

                # Sites CRUD & status update
                db.upsert_site("example.com", "https://example.com/", enabled=True)
                site = db.get_site("example.com")
                self.assertIsNotNone(site)
                assert site is not None
                self.assertEqual(site["enabled"], 1)

                db.update_site_result("example.com", False, 503, 120, "HTTP 503", 1)
                site2 = db.get_site("example.com")
                assert site2 is not None
                self.assertEqual(site2["last_status"], 503)
                self.assertEqual(site2["last_ok"], 0)
                self.assertEqual(site2["fail_streak"], 1)

                now_enabled = db.toggle_site("example.com")
                self.assertFalse(now_enabled)
                site3 = db.get_site("example.com")
                assert site3 is not None
                self.assertEqual(site3["enabled"], 0)
                self.assertTrue(db.remove_site("example.com"))
                self.assertIsNone(db.get_site("example.com"))

                # Audit log
                db.log_audit(1001, "superadmin", "test_action", "example.com", "ok")
                audits = db.get_recent_audits(limit=5)
                self.assertEqual(len(audits), 1)
                self.assertEqual(audits[0]["action"], "test_action")
            finally:
                db.close()


class FormattingAndUITests(unittest.TestCase):
    def test_split_html_safe_balances_tags(self) -> None:
        html = "\n".join(f"<b>Line {i}</b> <code>val_{i}</code>" for i in range(60))
        chunks = split_html_safe(html, limit=250)
        self.assertGreater(len(chunks), 1)
        for chunk in chunks:
            self.assertLessEqual(len(chunk), 270)
            self.assertEqual(chunk.count("<b>"), chunk.count("</b>"))
            self.assertEqual(chunk.count("<code>"), chunk.count("</code>"))

    def test_helpers_and_icons(self) -> None:
        self.assertIn("<tg-emoji", pe("shield"))
        btn = ibtn("Status", "nav:home", icon="server", style="primary")
        self.assertEqual(btn.text, "Status")
        self.assertEqual(btn.callback_data, "nav:home")
        self.assertEqual(esc("<b>x</b>"), "&lt;b&gt;x&lt;/b&gt;")
        self.assertTrue(fmt_bytes(1024 ** 3).endswith("GB"))
        self.assertEqual(fmt_uptime(90061), "1 روز و 1 ساعت و 1 دقیقه")
        self.assertEqual(len(progress_bar(50.0, width=10)), 10)


if __name__ == "__main__":
    unittest.main()
