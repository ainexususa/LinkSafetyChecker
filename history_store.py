#!/usr/bin/env python3
"""
Local SQLite scan history store for Website Safety Checker (v2.4.0).

Stores complete CheckResult payloads alongside indexed metadata so both the
desktop side-panel GUI and the browser Native Messaging host share one
privacy-friendly, offline database (WAL mode, zero external dependencies).
"""

from __future__ import annotations

import csv
from dataclasses import asdict
import json
import os
from pathlib import Path
import sqlite3
import sys
from typing import Any, Dict, List, Optional

import website_safety_checker as wsc


def get_default_data_dir() -> Path:
    """Return an OS-appropriate user data directory for history & settings."""
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "urlcheck"
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "urlcheck"


def get_default_db_path() -> Path:
    return get_default_data_dir() / "history.db"


def get_settings_path() -> Path:
    return get_default_data_dir() / "settings.json"


DEFAULT_SETTINGS: Dict[str, Any] = {
    "dark_mode": False,
    "pin_on_top": True,
    "tor_mode": False,
    "offline_mode": False,
    "save_history": True,
}


def load_settings(path: Optional[Path] = None) -> Dict[str, Any]:
    target = path or get_settings_path()
    cfg = dict(DEFAULT_SETTINGS)
    if target.exists():
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for key in DEFAULT_SETTINGS:
                    if key in raw:
                        cfg[key] = bool(raw[key])
        except Exception:
            pass
    return cfg


def save_settings(settings: Dict[str, Any], path: Optional[Path] = None) -> None:
    target = path or get_settings_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    clean = {k: bool(settings.get(k, v)) for k, v in DEFAULT_SETTINGS.items()}
    tmp = target.with_suffix(".tmp")
    tmp.write_text(json.dumps(clean, indent=2), encoding="utf-8")
    tmp.replace(target)


class HistoryStore:
    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else get_default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    checked_at_utc TEXT NOT NULL,
                    source TEXT NOT NULL,
                    input_url TEXT NOT NULL,
                    normalized_url TEXT NOT NULL,
                    final_url TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    base_domain TEXT NOT NULL,
                    is_shared_hosting INTEGER NOT NULL,
                    score INTEGER NOT NULL,
                    verdict TEXT NOT NULL,
                    brand_impersonation TEXT,
                    ssl_status TEXT,
                    domain_age_days INTEGER,
                    offline_mode INTEGER NOT NULL,
                    tor_used INTEGER NOT NULL,
                    recommendation TEXT NOT NULL,
                    full_json TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_time ON scans(checked_at_utc DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_domain ON scans(domain)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_verdict ON scans(verdict)")

    def save_result(self, result: wsc.CheckResult, source: str = "gui") -> int:
        payload_json = json.dumps(asdict(result), ensure_ascii=False)
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO scans (
                    checked_at_utc, source, input_url, normalized_url, final_url,
                    domain, base_domain, is_shared_hosting, score, verdict,
                    brand_impersonation, ssl_status, domain_age_days,
                    offline_mode, tor_used, recommendation, full_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.checked_at_utc or wsc.utc_now().isoformat(),
                    source,
                    result.input_url,
                    result.normalized_url,
                    result.final_url or result.normalized_url,
                    result.domain,
                    result.base_domain,
                    1 if result.is_shared_hosting else 0,
                    int(result.score),
                    result.verdict,
                    result.brand_impersonation,
                    result.ssl_status,
                    result.domain_age_days,
                    1 if result.offline_mode else 0,
                    1 if result.tor_used else 0,
                    result.recommendation,
                    payload_json,
                ),
            )
            return int(cur.lastrowid)

    def list_scans(
        self,
        limit: int = 200,
        search: str = "",
        verdict: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if search.strip():
            like = f"%{search.strip()}%"
            clauses.append("(domain LIKE ? OR input_url LIKE ? OR final_url LIKE ?)")
            params.extend([like, like, like])
        if verdict and verdict.upper() != "ALL":
            clauses.append("verdict = ?")
            params.append(verdict.upper())

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            "SELECT id, checked_at_utc, source, input_url, final_url, domain, "
            "base_domain, is_shared_hosting, score, verdict, brand_impersonation, "
            "ssl_status, domain_age_days, offline_mode, tor_used, recommendation "
            f"FROM scans {where} ORDER BY id DESC LIMIT ?"
        )
        params.append(max(1, min(2000, int(limit))))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def get_scan(self, scan_id: int) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (int(scan_id),)).fetchone()
        return dict(row) if row else None

    def get_check_result(self, scan_id: int) -> Optional[wsc.CheckResult]:
        row = self.get_scan(scan_id)
        if not row:
            return None
        try:
            data = json.loads(row["full_json"])
            if not isinstance(data, dict):
                return None
            valid_fields = {f for f in wsc.CheckResult.__dataclass_fields__}
            filtered = {k: v for k, v in data.items() if k in valid_fields}
            return wsc.CheckResult(**filtered)
        except Exception:
            return None

    def count(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) FROM scans").fetchone()
        return int(row[0]) if row else 0

    def delete_scan(self, scan_id: int) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM scans WHERE id = ?", (int(scan_id),))

    def clear_all(self) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM scans")
        # Run VACUUM outside transaction so disk space is actually reclaimed
        conn = self._connect()
        try:
            conn.isolation_level = None
            conn.execute("VACUUM")
        finally:
            conn.close()

    def export_json(self, dest: Path) -> int:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()
        records: List[Dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            try:
                item["report"] = json.loads(item.pop("full_json"))
            except Exception:
                item["report"] = {}
            records.append(item)
        Path(dest).write_text(json.dumps(records, indent=2, ensure_ascii=False), encoding="utf-8")
        return len(records)

    def export_csv(self, dest: Path) -> int:
        rows = self.list_scans(limit=2000)
        cols = [
            "id", "checked_at_utc", "source", "verdict", "score", "domain",
            "base_domain", "is_shared_hosting", "brand_impersonation",
            "ssl_status", "domain_age_days", "offline_mode", "tor_used",
            "input_url", "final_url", "recommendation",
        ]
        with Path(dest).open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=cols)
            writer.writeheader()
            for row in rows:
                writer.writerow({c: row.get(c, "") for c in cols})
        return len(rows)
