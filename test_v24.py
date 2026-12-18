#!/usr/bin/env python3
"""Offline unit tests for v2.4.0 history store, dark settings, URI unwrapping, and native host."""

from __future__ import annotations

import io
import json
from pathlib import Path
import struct
import tempfile
import unittest

import history_store as hs
import native_host as nh
import urlcheck_gui as gui
import website_safety_checker as wsc


class TestV24Features(unittest.TestCase):
    def test_history_store_crud_and_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = hs.HistoryStore(Path(tmp) / "history.db")
            r1 = wsc.analyze_url("https://example.com", offline=True)
            r2 = wsc.analyze_url("http://xn--pypal-4ve.tk/login/verify-account", offline=True)
            id1 = db.save_result(r1, source="browser")
            id2 = db.save_result(r2, source="browser-auto")
            self.assertEqual(db.count(), 2)

            high = db.list_scans(verdict="HIGH RISK")
            self.assertEqual(len(high), 1)
            self.assertEqual(high[0]["id"], id2)

            loaded = db.get_check_result(id1)
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded.domain, "example.com")

            jpath = Path(tmp) / "out.json"
            cpath = Path(tmp) / "out.csv"
            self.assertEqual(db.export_json(jpath), 2)
            self.assertEqual(db.export_csv(cpath), 2)
            data = json.loads(jpath.read_text(encoding="utf-8"))
            self.assertEqual(len(data), 2)
            self.assertIn("report", data[0])

            db.delete_scan(id1)
            self.assertEqual(db.count(), 1)
            db.clear_all()
            self.assertEqual(db.count(), 0)

    def test_settings_persistence_dark_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "settings.json"
            s = hs.load_settings(cfg_path)
            self.assertFalse(s["dark_mode"])
            s["dark_mode"] = True
            s["save_history"] = False
            hs.save_settings(s, cfg_path)
            reloaded = hs.load_settings(cfg_path)
            self.assertTrue(reloaded["dark_mode"])
            self.assertFalse(reloaded["save_history"])

    def test_unwrap_custom_scheme(self) -> None:
        self.assertEqual(
            gui.unwrap_incoming_url("urlcheck://scan?url=https%3A%2F%2Fexample.com%2Fa"),
            "https://example.com/a",
        )
        with self.assertRaises(ValueError):
            gui.unwrap_incoming_url("urlcheck://scan?url=javascript%3Aalert(1)")

    def test_native_host_framing_and_scan_history(self) -> None:
        buf = io.BytesIO()
        nh.send_message({"action": "ping"}, stream=buf)
        buf.seek(0)
        msg = nh.read_message(stream=buf)
        self.assertEqual(msg, {"action": "ping"})

        with tempfile.TemporaryDirectory() as tmp:
            db = hs.HistoryStore(Path(tmp) / "nh.db")
            resp = nh.handle_request(
                {
                    "action": "scan",
                    "url": "http://xn--pypal-4ve.tk/login",
                    "offline": True,
                    "source": "browser-menu",
                    "open_gui": False,
                    "open_on_risk": False,
                },
                store=db,
            )
            self.assertTrue(resp["ok"])
            self.assertEqual(resp["verdict"], "HIGH RISK")
            self.assertEqual(resp["brand_impersonation"], "paypal")
            self.assertEqual(db.count(), 1)

            hist = nh.handle_request({"action": "history", "limit": 5}, store=db)
            self.assertTrue(hist["ok"])
            self.assertEqual(len(hist["items"]), 1)

        bad_stream = io.BytesIO(struct.pack("=I", 2_000_000))
        with self.assertRaises(ValueError):
            nh.read_message(stream=bad_stream)


if __name__ == "__main__":
    unittest.main(verbosity=2)
