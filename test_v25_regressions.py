#!/usr/bin/env python3
"""Offline regression tests locking in v2.4.1 - v2.5.0 edge-case fixes."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import socket
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import history_store as hs
import website_safety_checker as wsc


class WhoisDomainNotFoundError(Exception):
    """Test double matching python-whois exception class name."""


def _unreachable_http_info(url: str, error_msg: str) -> dict:
    return {
        "final_url": url,
        "redirects": [],
        "redirect_error": None,
        "status_code": None,
        "reason": None,
        "http_error": error_msg,
        "http_error_is_ssl": False,
        "http_header_method": None,
        "content_type": None,
        "html_bytes": b"",
        "security_headers": {},
        "ssrf_blocked": False,
        "ssrf_reason": None,
    }


class TestV25Regressions(unittest.TestCase):
    def test_tor_unreachable_is_not_broken_ssl_or_high_risk(self) -> None:
        http_info = _unreachable_http_info(
            "https://unreachable-site.example/",
            "Connection failed (OSError): Tor SOCKS5 connection failed: host unreachable.",
        )
        reg_info = {
            "source": None,
            "creation_date": None,
            "expiration_date": None,
            "registrar": None,
            "age_days": None,
            "note": "Domain not found in registry RDAP (HTTP 404 — may be unregistered, expired, or not listed). WHOIS skipped in Tor mode to prevent leaks.",
            "not_found": False,
        }
        with mock.patch.object(wsc, "probe_tor_proxy", return_value=("127.0.0.1", 9050)), \
             mock.patch.object(wsc, "fetch_redirects_and_headers", return_value=http_info), \
             mock.patch.object(wsc, "lookup_domain_registration", return_value=reg_info), \
             mock.patch.object(wsc, "check_dns_trust", return_value={"available": False, "note": "Skipped in Tor mode to prevent direct DNS leaks."}):
            res = wsc.analyze_url("https://unreachable-site.example/", tor_enabled=True)

        self.assertIsNone(res.ssl_valid)
        self.assertEqual(res.ssl_status, "unreachable")
        self.assertEqual(res.verdict, "MODERATE RISK")
        self.assertEqual(res.score, 75)
        html_doc = wsc.render_html_report([(None, res)])
        self.assertNotIn("Already clicked it?", html_doc)

    def test_nxdomain_returns_not_found_and_json_null_score(self) -> None:
        bootstrap = {"com": "https://rdap.verisign.com/com/v1"}
        noisy_whois = SimpleNamespace(
            whois=mock.Mock(side_effect=WhoisDomainNotFoundError("No match for domain"))
        )
        buf = io.StringIO()
        with mock.patch.object(wsc.socket, "getaddrinfo", side_effect=socket.gaierror(-2, "Name or service not known")), \
             mock.patch.object(wsc, "_load_rdap_bootstrap", return_value=bootstrap), \
             mock.patch.object(wsc, "_fetch_rdap_json", return_value=(None, "Domain not found in registry RDAP (HTTP 404 — may be unregistered, expired, or not listed).")), \
             mock.patch.object(wsc, "python_whois", noisy_whois), \
             contextlib.redirect_stdout(buf):
            rc = wsc.main(["--json", "https://example-missing-xyz.com/"])

        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertFalse(data["ssrf_blocked"])
        self.assertTrue(data["domain_not_found"])
        self.assertEqual(data["verdict"], "NOT FOUND")
        self.assertIsNone(data["score"])
        self.assertFalse(data["dns_checks"]["available"])
        self.assertIn("Skipped", data["dns_checks"]["note"])

    def test_nxdomain_with_phishing_lookalike_stays_high_risk(self) -> None:
        reg_info = {
            "source": None,
            "creation_date": None,
            "expiration_date": None,
            "registrar": None,
            "age_days": None,
            "note": "Domain not found in registry RDAP (HTTP 404 — may be unregistered, expired, or not listed).",
            "not_found": True,
        }
        with mock.patch.object(wsc.socket, "getaddrinfo", side_effect=socket.gaierror(-2, "Name or service not known")), \
             mock.patch.object(wsc, "lookup_domain_registration", return_value=reg_info):
            res = wsc.analyze_url("https://xn--pypal-4ve.tk/login")

        self.assertEqual(res.brand_impersonation, "paypal")
        self.assertEqual(res.verdict, "HIGH RISK")
        self.assertGreaterEqual(res.score, 0)
        self.assertLess(res.score, 50)

    def test_history_and_html_support_not_found(self) -> None:
        nf = wsc.CheckResult(
            input_url="https://example-missing-xyz.com/",
            normalized_url="https://example-missing-xyz.com/",
            scheme_defaulted=False,
            final_url="https://example-missing-xyz.com/",
            domain="example-missing-xyz.com",
            base_domain="example-missing-xyz.com",
            domain_not_found=True,
            ssl_valid=None,
            ssl_status="unreachable",
            score=-1,
            verdict="NOT FOUND",
            recommendation="This domain does not appear to be registered or active right now.",
            reasons=["Domain was not found in DNS (no active address record)."],
            dns_checks={"available": False, "note": "Skipped (domain did not resolve in DNS)."},
        )
        with tempfile.TemporaryDirectory() as tmp:
            db = hs.HistoryStore(Path(tmp) / "history.db")
            scan_id = db.save_result(nf, source="gui")
            rows = db.list_scans(verdict="NOT FOUND")
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["id"], scan_id)
            self.assertEqual(rows[0]["score"], -1)
            reloaded = db.get_check_result(scan_id)
            self.assertIsNotNone(reloaded)
            self.assertTrue(reloaded.domain_not_found)

        html_doc = wsc.render_html_report([(None, nf)])
        self.assertIn("badge unk", html_doc)
        self.assertIn("N/A", html_doc)
        self.assertNotIn("Already clicked it?", html_doc)

    def test_genuine_ssrf_still_blocked(self) -> None:
        blocked = wsc.analyze_url("http://127.0.0.1/admin")
        self.assertTrue(blocked.ssrf_blocked)
        self.assertEqual(blocked.score, 0)
        self.assertEqual(blocked.verdict, "HIGH RISK")


if __name__ == "__main__":
    unittest.main(verbosity=2)
