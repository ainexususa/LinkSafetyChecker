#!/usr/bin/env python3
"""
Native Messaging host for Link Safety Checker (Chrome, Brave, Edge, Chromium, Firefox).

Communicates strictly over stdin/stdout using 4-byte native-endian length-prefixed
JSON messages (max 1 MiB) — zero open network ports. Stores complete scan results
in local SQLite history and can optionally open the desktop side panel on risky links.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from typing import Any, Dict, Optional

import history_store as hs
import website_safety_checker as wsc

MAX_MSG_BYTES = 1_048_576  # 1 MiB Native Messaging limit

if sys.platform == "win32":
    import msvcrt
    msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
    msvcrt.setmode(sys.stdout.fileno(), os.O_BINARY)


def _read_exact(stream, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = stream.read(count - len(buf))
        if not chunk:
            return b""
        buf.extend(chunk)
    return bytes(buf)


def read_message(stream=None) -> Optional[Dict[str, Any]]:
    in_stream = stream if stream is not None else sys.stdin.buffer
    raw_len = _read_exact(in_stream, 4)
    if not raw_len or len(raw_len) < 4:
        return None
    msg_len = struct.unpack("=I", raw_len)[0]
    if msg_len == 0 or msg_len > MAX_MSG_BYTES:
        raise ValueError(f"Invalid native message length: {msg_len}")
    payload = _read_exact(in_stream, msg_len)
    if len(payload) < msg_len:
        return None
    obj = json.loads(payload.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("Expected JSON object payload.")
    return obj


def send_message(obj: Dict[str, Any], stream=None) -> None:
    out_stream = stream if stream is not None else sys.stdout.buffer
    encoded = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    if len(encoded) > MAX_MSG_BYTES:
        encoded = json.dumps({"ok": False, "error": "Response exceeded 1 MiB limit."}).encode("utf-8")
    out_stream.write(struct.pack("=I", len(encoded)))
    out_stream.write(encoded)
    out_stream.flush()


def _launch_gui(scan_id: Optional[int] = None, raw_url: Optional[str] = None) -> bool:
    gui_script = Path(__file__).resolve().parent / "urlcheck_gui.py"
    if not gui_script.exists():
        return False
    cmd = [sys.executable, str(gui_script)]
    if scan_id is not None:
        cmd.extend(["--load-scan-id", str(int(scan_id))])
    elif raw_url:
        cmd.extend(["--url", raw_url])

    kwargs: Dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = 0x00000008 | 0x00000200  # DETACHED_PROCESS | NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    try:
        subprocess.Popen(cmd, **kwargs)
        return True
    except OSError:
        return False


def handle_request(msg: Dict[str, Any], store: Optional[hs.HistoryStore] = None) -> Dict[str, Any]:
    action = str(msg.get("action") or "scan").lower()
    db = store if store is not None else hs.HistoryStore()

    if action == "ping":
        return {"ok": True, "version": wsc.VERSION, "history_count": db.count()}

    if action == "history":
        limit = int(msg.get("limit") or 10)
        return {"ok": True, "items": db.list_scans(limit=limit), "total": db.count()}

    if action == "open_gui":
        scan_id = msg.get("scan_id")
        raw_url = msg.get("url")
        opened = _launch_gui(
            scan_id=int(scan_id) if isinstance(scan_id, int) else None,
            raw_url=str(raw_url) if raw_url else None,
        )
        return {"ok": opened, "error": None if opened else "Could not locate urlcheck_gui.py"}

    if action == "scan":
        raw_url = str(msg.get("url") or "").strip()
        if not raw_url:
            return {"ok": False, "error": "Missing URL."}
        source = str(msg.get("source") or "browser")
        offline = bool(msg.get("offline", False))
        tor_enabled = bool(msg.get("tor", False))
        save_history = bool(msg.get("save_history", True))
        open_gui = bool(msg.get("open_gui", False))
        open_on_risk = bool(msg.get("open_on_risk", False))

        try:
            res = wsc.analyze_url(
                raw_url,
                offline=offline,
                tor_enabled=tor_enabled,
                extract_text=True,
            )
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

        scan_id: Optional[int] = None
        if save_history:
            try:
                scan_id = db.save_result(res, source=source)
            except Exception as exc:
                sys.stderr.write(f"History save failed: {exc}\n")

        if open_gui or (open_on_risk and res.verdict in ("MODERATE RISK", "HIGH RISK")):
            _launch_gui(scan_id=scan_id, raw_url=None if scan_id else res.input_url)

        return {
            "ok": True,
            "scan_id": scan_id,
            "score": res.score,
            "verdict": res.verdict,
            "domain": res.domain,
            "final_url": res.final_url,
            "recommendation": res.recommendation,
            "brand_impersonation": res.brand_impersonation,
            "is_shared_hosting": res.is_shared_hosting,
            "ssl_status": res.ssl_status,
            "reasons": res.reasons[:6],
            "tor_used": res.tor_used,
            "offline_mode": res.offline_mode,
        }

    return {"ok": False, "error": f"Unknown action: {action}"}


def main() -> int:
    store = hs.HistoryStore()
    while True:
        try:
            msg = read_message()
            if msg is None:
                break
            resp = handle_request(msg, store=store)
            send_message(resp)
        except Exception as exc:
            sys.stderr.write(f"native_host error: {exc}\n")
            try:
                send_message({"ok": False, "error": str(exc)})
            except Exception:
                break
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
