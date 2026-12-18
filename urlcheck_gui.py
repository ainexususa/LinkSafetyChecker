#!/usr/bin/env python3
"""
Website Safety Checker — Side-Panel Desktop GUI v2.5.0 (Windows & Linux)

Features:
  - Light / Dark mode toggle (persisted in settings.json)
  - Local SQLite History browser (search, filter incl. NOT FOUND, reload, JSON/CSV export, delete/clear)
  - Neutral slate-gray card + N/A score display for unregistered/inactive domains
  - Accepts --url (incl. urlcheck:// scheme) and --load-scan-id from browser Native Messaging
  - Always-on-top side panel, Paste & Check, Tor proxy (9050/9150 remote DNS), Offline mode
  - Plain-English green/amber/red/gray verdict banner + "Already clicked it?" recovery tips
  - Copy Report, Copy Defanged, Save HTML, collapsible Technical Details & "? Tour" dialog
  - Clearly labeled bottom Sponsor/Ad Slot driven locally by sponsor_config.json
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import queue
import sys
import threading
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, unquote, urlparse
import webbrowser

import history_store as hs
import website_safety_checker as wsc

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
except ImportError as exc:  # pragma: no cover
    tk = None  # type: ignore[assignment]
    _TK_IMPORT_ERR = exc
else:
    _TK_IMPORT_ERR = None


GUI_VERSION = "2.5.0"

DEFAULT_SPONSOR: Dict[str, Any] = {
    "enabled": True,
    "badge": "AD",
    "headline": "Sponsor this space — keeps this tool free",
    "subtext": "Configure locally in sponsor_config.json (no tracking)",
    "url": "",
    "image_path": "",
}

THEMES: Dict[str, Dict[str, str]] = {
    "light": {
        "bg": "#f4f6f9",
        "card": "#ffffff",
        "input_bg": "#ffffff",
        "border": "#d6dde6",
        "text": "#17202e",
        "muted": "#5a6677",
        "accent": "#2563eb",
        "primary_btn": "#0f172a",
        "primary_fg": "#ffffff",
        "low_bg": "#dcfce7",
        "low_fg": "#166534",
        "low_bar": "#16a34a",
        "mod_bg": "#fef3c7",
        "mod_fg": "#92400e",
        "mod_bar": "#d97706",
        "high_bg": "#fee2e2",
        "high_fg": "#991b1b",
        "high_bar": "#dc2626",
        "unk_bg": "#e2e8f0",
        "unk_fg": "#334155",
        "unk_bar": "#94a3b8",
        "idle_bg": "#e9eef5",
        "idle_fg": "#334155",
        "ad_bg": "#eef2f6",
        "ad_badge_bg": "#cbd5e1",
        "ad_badge_fg": "#1e293b",
        "sel_bg": "#dbeafe",
    },
    "dark": {
        "bg": "#0f141c",
        "card": "#171f2b",
        "input_bg": "#0c1118",
        "border": "#2a3647",
        "text": "#e8edf4",
        "muted": "#9aa7b8",
        "accent": "#60a5fa",
        "primary_btn": "#2563eb",
        "primary_fg": "#ffffff",
        "low_bg": "#113322",
        "low_fg": "#86efac",
        "low_bar": "#22c55e",
        "mod_bg": "#3a2a10",
        "mod_fg": "#fcd34d",
        "mod_bar": "#f59e0b",
        "high_bg": "#3b151a",
        "high_fg": "#fca5a5",
        "high_bar": "#ef4444",
        "unk_bg": "#243040",
        "unk_fg": "#cbd5e1",
        "unk_bar": "#64748b",
        "idle_bg": "#1f2937",
        "idle_fg": "#cbd5e1",
        "ad_bg": "#141b26",
        "ad_badge_bg": "#334155",
        "ad_badge_fg": "#e2e8f0",
        "sel_bg": "#1e3a5f",
    },
}


def load_sponsor_config(config_path: Optional[Path] = None) -> Dict[str, Any]:
    """Load local sponsor_config.json and sanitize click-through URL (http/https only)."""
    candidates = []
    if config_path is not None:
        candidates.append(config_path)
    else:
        if getattr(sys, "frozen", False):
            candidates.append(Path(sys.executable).resolve().parent / "sponsor_config.json")
        candidates.append(Path(__file__).resolve().parent / "sponsor_config.json")
        candidates.append(hs.get_default_data_dir() / "sponsor_config.json")
        candidates.append(wsc.get_default_cache_dir().parent / "urlcheck" / "sponsor_config.json")

    cfg = dict(DEFAULT_SPONSOR)
    for path in candidates:
        if path.exists():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    cfg.update({k: v for k, v in loaded.items() if k in DEFAULT_SPONSOR})
                    break
            except Exception:
                continue

    raw_url = str(cfg.get("url") or "").strip()
    if raw_url:
        parsed = urlparse(raw_url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            cfg["url"] = ""
    return cfg


def unwrap_incoming_url(raw: str) -> str:
    """Handle plain URLs as well as urlcheck:// custom-protocol invocations."""
    text = raw.strip()
    if text.lower().startswith("urlcheck://"):
        parsed = urlparse(text)
        qs = parse_qs(parsed.query)
        candidate = (qs.get("url") or qs.get("target") or [""])[0]
        if not candidate:
            candidate = unquote(text[len("urlcheck://"):].lstrip("/"))
        text = unquote(candidate).strip()
        if text and not text.lower().startswith(("http://", "https://")):
            raise ValueError("Custom urlcheck:// link must target an http:// or https:// URL.")
    return text


class HistoryWindow:
    def __init__(self, parent_app: "UrlCheckSidePanel") -> None:
        self.app = parent_app
        self.win = tk.Toplevel(parent_app.root)
        self.win.title("Scan History — Link Safety Checker")
        self.win.geometry("760x480")
        self.win.minsize(560, 340)
        self.var_search = tk.StringVar()
        self.var_verdict = tk.StringVar(value="ALL")
        self.var_info = tk.StringVar(value="")
        self._build()
        self.apply_theme()
        self.refresh()

    def _build(self) -> None:
        self.top_bar = tk.Frame(self.win, padx=10, pady=8)
        self.top_bar.pack(fill="x")

        self.lbl_search = tk.Label(self.top_bar, text="Search:")
        self.lbl_search.pack(side="left")
        self.ent_search = tk.Entry(self.top_bar, textvariable=self.var_search, width=26)
        self.ent_search.pack(side="left", padx=(4, 10))
        self.ent_search.bind("<Return>", lambda _e: self.refresh())

        self.lbl_filter = tk.Label(self.top_bar, text="Verdict:")
        self.lbl_filter.pack(side="left")
        self.cmb_verdict = ttk.Combobox(
            self.top_bar,
            textvariable=self.var_verdict,
            values=("ALL", "HIGH RISK", "MODERATE RISK", "LOW RISK", "NOT FOUND"),
            state="readonly",
            width=14,
        )
        self.cmb_verdict.pack(side="left", padx=(4, 10))
        self.cmb_verdict.bind("<<ComboboxSelected>>", lambda _e: self.refresh())

        self.btn_refresh = tk.Button(self.top_bar, text="Refresh", command=self.refresh, relief="flat", padx=8, pady=3, cursor="hand2")
        self.btn_refresh.pack(side="left")

        self.lbl_info = tk.Label(self.top_bar, textvariable=self.var_info, font=("TkDefaultFont", 8))
        self.lbl_info.pack(side="right")

        self.table_frame = tk.Frame(self.win, padx=10)
        self.table_frame.pack(fill="both", expand=True)

        cols = ("id", "time", "source", "verdict", "score", "domain", "mode")
        self.tree = ttk.Treeview(self.table_frame, columns=cols, show="headings", selectmode="browse")
        self.tree.heading("id", text="#")
        self.tree.heading("time", text="Checked (UTC)")
        self.tree.heading("source", text="Source")
        self.tree.heading("verdict", text="Verdict")
        self.tree.heading("score", text="Score")
        self.tree.heading("domain", text="Domain")
        self.tree.heading("mode", text="Mode")

        self.tree.column("id", width=44, anchor="center", stretch=False)
        self.tree.column("time", width=136, stretch=False)
        self.tree.column("source", width=86, anchor="center", stretch=False)
        self.tree.column("verdict", width=106, anchor="center", stretch=False)
        self.tree.column("score", width=52, anchor="center", stretch=False)
        self.tree.column("domain", width=220, stretch=True)
        self.tree.column("mode", width=70, anchor="center", stretch=False)

        vsb = ttk.Scrollbar(self.table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)
        self.tree.bind("<Double-1>", lambda _e: self._open_selected())

        self.bot_bar = tk.Frame(self.win, padx=10, pady=8)
        self.bot_bar.pack(fill="x")

        self.btn_open = tk.Button(self.bot_bar, text="Open in Panel", command=self._open_selected, relief="flat", padx=10, pady=4, cursor="hand2")
        self.btn_open.pack(side="left", padx=(0, 6))
        self.btn_exp_json = tk.Button(self.bot_bar, text="Export JSON", command=self._export_json, relief="flat", padx=8, pady=4, cursor="hand2")
        self.btn_exp_json.pack(side="left", padx=(0, 6))
        self.btn_exp_csv = tk.Button(self.bot_bar, text="Export CSV", command=self._export_csv, relief="flat", padx=8, pady=4, cursor="hand2")
        self.btn_exp_csv.pack(side="left", padx=(0, 6))

        self.btn_clear = tk.Button(self.bot_bar, text="Clear All", command=self._clear_all, relief="flat", padx=8, pady=4, cursor="hand2")
        self.btn_clear.pack(side="right")
        self.btn_del = tk.Button(self.bot_bar, text="Delete Selected", command=self._delete_selected, relief="flat", padx=8, pady=4, cursor="hand2")
        self.btn_del.pack(side="right", padx=(0, 6))

    def apply_theme(self) -> None:
        c = self.app._colors
        self.win.configure(bg=c["bg"])
        self.top_bar.configure(bg=c["bg"])
        self.table_frame.configure(bg=c["bg"])
        self.bot_bar.configure(bg=c["bg"])
        for lbl in (self.lbl_search, self.lbl_filter):
            lbl.configure(bg=c["bg"], fg=c["text"])
        self.lbl_info.configure(bg=c["bg"], fg=c["muted"])
        self.ent_search.configure(bg=c["input_bg"], fg=c["text"], insertbackground=c["text"], relief="solid", bd=1)
        for btn in (self.btn_refresh, self.btn_exp_json, self.btn_exp_csv, self.btn_del):
            btn.configure(bg=c["idle_bg"], fg=c["text"], activebackground=c["border"], activeforeground=c["text"])
        self.btn_open.configure(bg=c["accent"], fg="#ffffff", activebackground=c["accent"], activeforeground="#ffffff")
        self.btn_clear.configure(bg=c["high_bg"], fg=c["high_fg"], activebackground=c["high_bg"], activeforeground=c["high_fg"])

    def refresh(self) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)
        rows = self.app.store.list_scans(
            limit=300,
            search=self.var_search.get(),
            verdict=self.var_verdict.get(),
        )
        for r in rows:
            ts = str(r.get("checked_at_utc") or "")[:19].replace("T", " ")
            mode = "Offline" if r.get("offline_mode") else ("Tor" if r.get("tor_used") else "Direct")
            score_val = r.get("score")
            score_disp = "N/A" if (score_val is None or int(score_val) < 0) else score_val
            self.tree.insert(
                "",
                "end",
                iid=str(r["id"]),
                values=(r["id"], ts, r["source"], r["verdict"], score_disp, r["domain"], mode),
            )
        self.var_info.set(f"{len(rows)} shown / {self.app.store.count()} saved")
        self.app._update_history_btn()

    def _selected_id(self) -> Optional[int]:
        sel = self.tree.selection()
        return int(sel[0]) if sel else None

    def _open_selected(self) -> None:
        scan_id = self._selected_id()
        if scan_id is None:
            return
        res = self.app.store.get_check_result(scan_id)
        if res is not None:
            self.app.display_saved_result(res, source_label=f"history #{scan_id}")
            self.app.root.lift()

    def _delete_selected(self) -> None:
        scan_id = self._selected_id()
        if scan_id is None:
            return
        self.app.store.delete_scan(scan_id)
        self.refresh()

    def _clear_all(self) -> None:
        if not messagebox.askyesno(
            "Clear History",
            "Permanently delete ALL saved scan records from your local database?",
            parent=self.win,
        ):
            return
        self.app.store.clear_all()
        self.refresh()

    def _export_json(self) -> None:
        path = filedialog.asksaveasfilename(
            parent=self.win,
            defaultextension=".json",
            filetypes=[("JSON Files", "*.json"), ("All Files", "*.*")],
            initialfile="urlcheck_history.json",
        )
        if not path:
            return
        n = self.app.store.export_json(Path(path))
        self.var_info.set(f"Exported {n} JSON records.")

    def _export_csv(self) -> None:
        path = filedialog.asksaveasfilename(
            parent=self.win,
            defaultextension=".csv",
            filetypes=[("CSV Files", "*.csv"), ("All Files", "*.*")],
            initialfile="urlcheck_history.csv",
        )
        if not path:
            return
        n = self.app.store.export_csv(Path(path))
        self.var_info.set(f"Exported {n} CSV records.")


class UrlCheckSidePanel:
    def __init__(
        self,
        root: "tk.Tk",
        initial_url: Optional[str] = None,
        load_scan_id: Optional[int] = None,
        force_dark: Optional[bool] = None,
        no_history: bool = False,
    ) -> None:
        self.root = root
        self.root.title(f"Link Safety Checker v{GUI_VERSION}")
        self.store = hs.HistoryStore()
        self.settings = hs.load_settings()
        if force_dark is not None:
            self.settings["dark_mode"] = force_dark
        if no_history:
            self.settings["save_history"] = False

        self._last_result: Optional[wsc.CheckResult] = None
        self._events: "queue.Queue[tuple[str, Any]]" = queue.Queue()
        self._busy = False
        self._details_open = False
        self._sponsor_img = None
        self._history_win: Optional[HistoryWindow] = None
        self.sponsor_cfg = load_sponsor_config()
        self._colors = THEMES["dark" if self.settings["dark_mode"] else "light"]

        width, height = 445, 760
        screen_w = self.root.winfo_screenwidth()
        screen_h = self.root.winfo_screenheight()
        height = min(height, max(540, screen_h - 90))
        x_pos = max(0, screen_w - width - 16)
        y_pos = 36
        self.root.geometry(f"{width}x{height}+{x_pos}+{y_pos}")
        self.root.minsize(400, 540)

        self._style = ttk.Style(self.root)
        try:
            self._style.theme_use("clam")
        except tk.TclError:
            pass

        self.var_ontop = tk.BooleanVar(value=self.settings["pin_on_top"])
        self.var_tor = tk.BooleanVar(value=self.settings["tor_mode"])
        self.var_offline = tk.BooleanVar(value=self.settings["offline_mode"])
        self.var_save_hist = tk.BooleanVar(value=self.settings["save_history"])
        self.var_status = tk.StringVar(value="Ready — paste a link or entire suspicious message.")
        self.var_tor_status = tk.StringVar(value="")

        self.root.attributes("-topmost", bool(self.var_ontop.get()))
        self._build_layout()
        self._apply_theme()
        self._update_history_btn()
        self._poll_events()

        if self.var_tor.get():
            self._on_tor_toggled()

        if load_scan_id is not None:
            saved = self.store.get_check_result(load_scan_id)
            if saved is not None:
                self.root.after(120, lambda: self.display_saved_result(saved, f"browser #{load_scan_id}"))
        elif initial_url:
            try:
                unwrapped = unwrap_incoming_url(initial_url)
                self.input_text.insert("1.0", unwrapped)
                self.root.after(150, self._start_check)
            except ValueError as exc:
                self.var_status.set(f"Rejected incoming URL: {exc}")

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------

    def _build_layout(self) -> None:
        if self.sponsor_cfg.get("enabled", True):
            self._build_sponsor_footer()

        self.main = tk.Frame(self.root, padx=12, pady=10)
        self.main.pack(side="top", fill="both", expand=True)

        # Header
        self.hdr = tk.Frame(self.main)
        self.hdr.pack(fill="x", pady=(0, 8))
        title_font = ("Segoe UI", 13, "bold") if sys.platform == "win32" else ("TkDefaultFont", 13, "bold")
        self.lbl_title = tk.Label(self.hdr, text="Link Safety Checker", font=title_font)
        self.lbl_title.pack(side="left")

        self.btn_tour = tk.Button(self.hdr, text="? Tour", command=self._show_quick_tour, relief="flat", padx=7, pady=2, cursor="hand2")
        self.btn_tour.pack(side="right")

        self.btn_theme = tk.Button(self.hdr, text="Dark", command=self._toggle_theme, relief="flat", padx=8, pady=2, cursor="hand2")
        self.btn_theme.pack(side="right", padx=(0, 5))

        self.btn_history = tk.Button(self.hdr, text="History (0)", command=self._open_history, relief="flat", padx=8, pady=2, cursor="hand2")
        self.btn_history.pack(side="right", padx=(0, 5))

        # Input Card
        self.in_card = tk.Frame(self.main, highlightthickness=1, padx=10, pady=8)
        self.in_card.pack(fill="x", pady=(0, 8))

        self.lbl_prompt = tk.Label(self.in_card, text="Paste a link, domain, or entire suspicious text/email:", anchor="w")
        self.lbl_prompt.pack(fill="x", pady=(0, 4))

        self.input_text = tk.Text(self.in_card, height=3, wrap="word", relief="solid", bd=1, font=("TkDefaultFont", 10))
        self.input_text.pack(fill="x")
        self.input_text.bind("<Return>", self._on_enter_pressed)

        self.btn_row = tk.Frame(self.in_card)
        self.btn_row.pack(fill="x", pady=(8, 4))

        self.btn_paste = tk.Button(self.btn_row, text="Paste & Check", command=self._paste_and_check, relief="flat", padx=10, pady=5, cursor="hand2")
        self.btn_paste.pack(side="left", padx=(0, 6))

        self.btn_check = tk.Button(self.btn_row, text="Check", command=self._start_check, relief="flat", padx=12, pady=5, cursor="hand2")
        self.btn_check.pack(side="left", padx=(0, 6))

        self.btn_clear = tk.Button(self.btn_row, text="Clear", command=self._clear_all, relief="flat", padx=10, pady=5, cursor="hand2")
        self.btn_clear.pack(side="right")

        self.opt_row = tk.Frame(self.in_card)
        self.opt_row.pack(fill="x", pady=(4, 0))

        self.chk_ontop = tk.Checkbutton(self.opt_row, text="Pin on top", variable=self.var_ontop, command=self._on_pref_changed)
        self.chk_ontop.pack(side="left")
        self.chk_tor = tk.Checkbutton(self.opt_row, text="Tor", variable=self.var_tor, command=self._on_tor_toggled)
        self.chk_tor.pack(side="left", padx=(6, 0))
        self.chk_offline = tk.Checkbutton(self.opt_row, text="Offline", variable=self.var_offline, command=self._on_pref_changed)
        self.chk_offline.pack(side="left", padx=(6, 0))
        self.chk_hist = tk.Checkbutton(self.opt_row, text="Save history", variable=self.var_save_hist, command=self._on_pref_changed)
        self.chk_hist.pack(side="left", padx=(6, 0))

        self.lbl_tor = tk.Label(self.in_card, textvariable=self.var_tor_status, anchor="w", font=("TkDefaultFont", 8))
        self.lbl_tor.pack(fill="x", pady=(2, 0))

        self.lbl_status = tk.Label(self.main, textvariable=self.var_status, anchor="w", font=("TkDefaultFont", 9))
        self.lbl_status.pack(fill="x", pady=(0, 6))

        # Verdict Card
        self.verdict_card = tk.Frame(self.main, highlightthickness=1, padx=12, pady=10)
        self.verdict_card.pack(fill="x", pady=(0, 8))

        self.top_v = tk.Frame(self.verdict_card)
        self.top_v.pack(fill="x")
        self.lbl_verdict = tk.Label(self.top_v, text="WAITING FOR LINK", font=("TkDefaultFont", 12, "bold"))
        self.lbl_verdict.pack(side="left")
        self.lbl_score = tk.Label(self.top_v, text="--/100", font=("TkDefaultFont", 11, "bold"))
        self.lbl_score.pack(side="right")

        self.bar_canvas = tk.Canvas(self.verdict_card, height=8, highlightthickness=0)
        self.bar_canvas.pack(fill="x", pady=(6, 6))

        self.lbl_advice = tk.Label(
            self.verdict_card,
            text="Paste a link above to check for phishing lookalikes, bad certificates, risky forms, and domain age.",
            justify="left",
            anchor="w",
            wraplength=385,
        )
        self.lbl_advice.pack(fill="x")

        # Findings Card
        self.findings_frame = tk.Frame(self.main, highlightthickness=1)
        self.findings_frame.pack(fill="both", expand=True)

        self.f_hdr = tk.Frame(self.findings_frame, padx=10, pady=6)
        self.f_hdr.pack(fill="x")
        self.lbl_findings_hdr = tk.Label(self.f_hdr, text="Key Findings", font=("TkDefaultFont", 9, "bold"))
        self.lbl_findings_hdr.pack(side="left")

        self.btn_details = tk.Button(
            self.f_hdr,
            text="Show technical details",
            command=self._toggle_details,
            relief="flat",
            cursor="hand2",
            font=("TkDefaultFont", 8, "underline"),
        )
        self.btn_details.pack(side="right")

        self.text_wrap = tk.Frame(self.findings_frame)
        self.text_wrap.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        self.findings_text = tk.Text(self.text_wrap, wrap="word", relief="flat", font=("TkDefaultFont", 9), state="disabled")
        self.scrollbar = ttk.Scrollbar(self.text_wrap, orient="vertical", command=self.findings_text.yview)
        self.findings_text.configure(yscrollcommand=self.scrollbar.set)
        self.scrollbar.pack(side="right", fill="y")
        self.findings_text.pack(side="left", fill="both", expand=True)

        # Export Bar
        self.export_row = tk.Frame(self.main)
        self.export_row.pack(fill="x", pady=(8, 0))

        self.btn_copy_report = tk.Button(self.export_row, text="Copy Report", command=self._copy_report, relief="flat", padx=8, pady=4, state="disabled", cursor="hand2")
        self.btn_copy_report.pack(side="left", padx=(0, 5))
        self.btn_copy_defanged = tk.Button(self.export_row, text="Copy Defanged", command=self._copy_defanged, relief="flat", padx=8, pady=4, state="disabled", cursor="hand2")
        self.btn_copy_defanged.pack(side="left", padx=(0, 5))
        self.btn_save_html = tk.Button(self.export_row, text="Save HTML", command=self._save_html, relief="flat", padx=8, pady=4, state="disabled", cursor="hand2")
        self.btn_save_html.pack(side="right")

        self.root.bind("<Configure>", self._on_resize)

    def _build_sponsor_footer(self) -> None:
        self.footer = tk.Frame(self.root, highlightthickness=1, padx=10, pady=7)
        self.footer.pack(side="bottom", fill="x")

        badge_text = str(self.sponsor_cfg.get("badge") or "AD").strip().upper()[:12]
        self.ad_badge = tk.Label(self.footer, text=badge_text, font=("TkDefaultFont", 7, "bold"), padx=5, pady=2)
        self.ad_badge.pack(side="left", padx=(0, 8))

        img_path_str = str(self.sponsor_cfg.get("image_path") or "").strip()
        if img_path_str and Path(img_path_str).exists():
            try:
                self._sponsor_img = tk.PhotoImage(file=img_path_str)
                self.ad_img_lbl = tk.Label(self.footer, image=self._sponsor_img)
                self.ad_img_lbl.pack(side="left", padx=(0, 8))
            except tk.TclError:
                self._sponsor_img = None
                self.ad_img_lbl = None
        else:
            self.ad_img_lbl = None

        self.ad_text_box = tk.Frame(self.footer)
        self.ad_text_box.pack(side="left", fill="x", expand=True)

        headline = str(self.sponsor_cfg.get("headline") or DEFAULT_SPONSOR["headline"])
        subtext = str(self.sponsor_cfg.get("subtext") or "")
        target_url = str(self.sponsor_cfg.get("url") or "")
        self._sponsor_url = target_url

        self.lbl_ad_head = tk.Label(
            self.ad_text_box,
            text=headline,
            font=("TkDefaultFont", 9, "bold"),
            anchor="w",
            justify="left",
            cursor="hand2" if target_url else "",
        )
        self.lbl_ad_head.pack(fill="x")
        if target_url:
            self.lbl_ad_head.bind("<Button-1>", lambda _e, u=target_url: webbrowser.open(u))

        self.lbl_ad_sub = None
        if subtext:
            self.lbl_ad_sub = tk.Label(
                self.ad_text_box,
                text=subtext,
                font=("TkDefaultFont", 8),
                anchor="w",
                justify="left",
                cursor="hand2" if target_url else "",
            )
            self.lbl_ad_sub.pack(fill="x")
            if target_url:
                self.lbl_ad_sub.bind("<Button-1>", lambda _e, u=target_url: webbrowser.open(u))

    # ------------------------------------------------------------------
    # Dynamic Light / Dark Theme
    # ------------------------------------------------------------------

    def _toggle_theme(self) -> None:
        self.settings["dark_mode"] = not self.settings["dark_mode"]
        self._colors = THEMES["dark" if self.settings["dark_mode"] else "light"]
        hs.save_settings(self.settings)
        self._apply_theme()
        if self._history_win is not None and self._history_win.win.winfo_exists():
            self._history_win.apply_theme()

    def _apply_theme(self) -> None:
        c = self._colors
        is_dark = bool(self.settings["dark_mode"])
        self.btn_theme.configure(text="Light" if is_dark else "Dark")

        self._style.configure("Vertical.TScrollbar", background=c["idle_bg"], troughcolor=c["bg"], bordercolor=c["border"], arrowcolor=c["text"])
        self._style.configure("Treeview", background=c["card"], fieldbackground=c["card"], foreground=c["text"], bordercolor=c["border"])
        self._style.configure("Treeview.Heading", background=c["idle_bg"], foreground=c["text"], relief="flat")
        self._style.map("Treeview", background=[("selected", c["sel_bg"])], foreground=[("selected", c["text"])])
        self._style.configure("TCombobox", fieldbackground=c["input_bg"], background=c["idle_bg"], foreground=c["text"])

        self.root.configure(bg=c["bg"])
        self.main.configure(bg=c["bg"])
        self.hdr.configure(bg=c["bg"])
        self.export_row.configure(bg=c["bg"])
        self.lbl_title.configure(bg=c["bg"], fg=c["text"])
        self.lbl_status.configure(bg=c["bg"], fg=c["muted"])

        self.in_card.configure(bg=c["card"], highlightbackground=c["border"])
        self.btn_row.configure(bg=c["card"])
        self.opt_row.configure(bg=c["card"])
        self.lbl_prompt.configure(bg=c["card"], fg=c["muted"])
        self.lbl_tor.configure(bg=c["card"], fg=c["muted"])
        self.input_text.configure(bg=c["input_bg"], fg=c["text"], insertbackground=c["text"])

        for chk in (self.chk_ontop, self.chk_tor, self.chk_offline, self.chk_hist):
            chk.configure(
                bg=c["card"], fg=c["text"],
                activebackground=c["card"], activeforeground=c["text"],
                selectcolor=c["card"],
            )

        self.btn_paste.configure(bg=c["accent"], fg="#ffffff", activebackground=c["accent"], activeforeground="#ffffff")
        self.btn_check.configure(bg=c["primary_btn"], fg=c["primary_fg"], activebackground=c["primary_btn"], activeforeground=c["primary_fg"])

        for btn in (self.btn_tour, self.btn_theme, self.btn_history, self.btn_clear, self.btn_copy_report, self.btn_copy_defanged, self.btn_save_html):
            btn.configure(bg=c["idle_bg"], fg=c["text"], activebackground=c["border"], activeforeground=c["text"])

        self.findings_frame.configure(bg=c["card"], highlightbackground=c["border"])
        self.f_hdr.configure(bg=c["card"])
        self.text_wrap.configure(bg=c["card"])
        self.lbl_findings_hdr.configure(bg=c["card"], fg=c["muted"])
        self.btn_details.configure(bg=c["card"], fg=c["accent"], activebackground=c["card"], activeforeground=c["accent"])
        self.findings_text.configure(bg=c["card"], fg=c["text"], insertbackground=c["text"])
        self.bar_canvas.configure(bg=c["border"])

        if hasattr(self, "footer"):
            self.footer.configure(bg=c["ad_bg"], highlightbackground=c["border"])
            self.ad_badge.configure(bg=c["ad_badge_bg"], fg=c["ad_badge_fg"])
            self.ad_text_box.configure(bg=c["ad_bg"])
            self.lbl_ad_head.configure(bg=c["ad_bg"], fg=c["accent"] if self._sponsor_url else c["text"])
            if self.lbl_ad_sub is not None:
                self.lbl_ad_sub.configure(bg=c["ad_bg"], fg=c["muted"])
            if self.ad_img_lbl is not None:
                self.ad_img_lbl.configure(bg=c["ad_bg"])

        if self._last_result is not None:
            self._render_verdict_banner(self._last_result)
        else:
            self._set_verdict_style(c["idle_bg"], c["idle_fg"], "WAITING FOR LINK", "--/100", 0, c["border"])

    # ------------------------------------------------------------------
    # Handlers & Worker Thread
    # ------------------------------------------------------------------

    def _on_pref_changed(self) -> None:
        self.settings["pin_on_top"] = bool(self.var_ontop.get())
        self.settings["tor_mode"] = bool(self.var_tor.get())
        self.settings["offline_mode"] = bool(self.var_offline.get())
        self.settings["save_history"] = bool(self.var_save_hist.get())
        self.root.attributes("-topmost", self.settings["pin_on_top"])
        hs.save_settings(self.settings)

    def _on_resize(self, _event: Any) -> None:
        w = max(240, self.root.winfo_width() - 60)
        self.lbl_advice.configure(wraplength=w)
        if self._last_result is not None:
            self._draw_bar(self._last_result.score, self._bar_color(self._last_result.verdict))

    def _on_enter_pressed(self, event: Any) -> str:
        if event.state & 0x0001:
            return ""
        self._start_check()
        return "break"

    def _on_tor_toggled(self) -> None:
        self._on_pref_changed()
        if not self.var_tor.get():
            self.var_tor_status.set("")
            return
        self.var_tor_status.set("Checking local Tor SOCKS5 proxy (9050 / 9150)...")
        threading.Thread(target=lambda: self._events.put(("tor_probe", wsc.probe_tor_proxy())), daemon=True).start()

    def _paste_and_check(self) -> None:
        try:
            clip = self.root.clipboard_get()
        except tk.TclError:
            self.var_status.set("Clipboard is empty or has no text.")
            return
        self.input_text.delete("1.0", "end")
        self.input_text.insert("1.0", clip.strip())
        self._start_check()

    def _clear_all(self) -> None:
        c = self._colors
        self.input_text.delete("1.0", "end")
        self._last_result = None
        self.var_status.set("Ready — paste a link or entire suspicious message.")
        self._set_verdict_style(c["idle_bg"], c["idle_fg"], "WAITING FOR LINK", "--/100", 0, c["border"])
        self.lbl_advice.configure(
            text="Paste a link above to check for phishing lookalikes, bad certificates, risky forms, and domain age."
        )
        self._set_findings_text("")
        for btn in (self.btn_copy_report, self.btn_copy_defanged, self.btn_save_html):
            btn.configure(state="disabled")

    def _start_check(self) -> None:
        if self._busy:
            return
        raw = self.input_text.get("1.0", "end").strip()
        if not raw:
            self.var_status.set("Paste a URL or message first.")
            return

        offline = bool(self.var_offline.get())
        tor_on = bool(self.var_tor.get()) and not offline
        save_hist = bool(self.var_save_hist.get())
        self._busy = True
        self.btn_check.configure(state="disabled")
        self.btn_paste.configure(state="disabled")
        self.var_status.set("Starting check...")

        def _worker() -> None:
            try:
                res = wsc.analyze_url(
                    raw,
                    offline=offline,
                    extract_text=True,
                    tor_enabled=tor_on,
                    status_callback=lambda msg: self._events.put(("status", msg)),
                )
                saved_id = self.store.save_result(res, source="gui") if save_hist else None
                self._events.put(("result", (res, saved_id)))
            except Exception as exc:
                self._events.put(("error", str(exc)))

        threading.Thread(target=_worker, daemon=True).start()

    def _poll_events(self) -> None:
        try:
            while True:
                kind, payload = self._events.get_nowait()
                if kind == "status":
                    self.var_status.set(str(payload))
                elif kind == "tor_probe":
                    if payload is None:
                        self.var_tor_status.set("Tor proxy not detected on 127.0.0.1:9050/9150 (fails closed).")
                    else:
                        self.var_tor_status.set(f"Tor SOCKS5 ready at {payload[0]}:{payload[1]} (remote DNS active).")
                elif kind == "error":
                    self._busy = False
                    self.btn_check.configure(state="normal")
                    self.btn_paste.configure(state="normal")
                    self.var_status.set(f"Error: {payload}")
                elif kind == "result":
                    res, saved_id = payload
                    self._busy = False
                    self.btn_check.configure(state="normal")
                    self.btn_paste.configure(state="normal")
                    self._render_result(res, status_note=f"Saved #{saved_id}" if saved_id else "Not saved")
                    self._update_history_btn()
                    if self._history_win is not None and self._history_win.win.winfo_exists():
                        self._history_win.refresh()
        except queue.Empty:
            pass
        self.root.after(80, self._poll_events)

    # ------------------------------------------------------------------
    # Rendering & History Actions
    # ------------------------------------------------------------------

    def _update_history_btn(self) -> None:
        try:
            n = self.store.count()
        except Exception:
            n = 0
        self.btn_history.configure(text=f"History ({n})")

    def _open_history(self) -> None:
        if self._history_win is not None and self._history_win.win.winfo_exists():
            self._history_win.refresh()
            self._history_win.win.lift()
            return
        self._history_win = HistoryWindow(self)

    def display_saved_result(self, res: wsc.CheckResult, source_label: str = "saved") -> None:
        self.input_text.delete("1.0", "end")
        self.input_text.insert("1.0", res.input_url)
        self._render_result(res, status_note=source_label)

    def _bar_color(self, verdict: str) -> str:
        c = self._colors
        if verdict == "LOW RISK":
            return c["low_bar"]
        if verdict == "MODERATE RISK":
            return c["mod_bar"]
        if verdict == "HIGH RISK":
            return c["high_bar"]
        return c["unk_bar"]

    def _set_verdict_style(self, bg: str, fg: str, title: str, score_txt: str, score: int, bar_fg: str) -> None:
        self.verdict_card.configure(bg=bg, highlightbackground=self._colors["border"])
        self.top_v.configure(bg=bg)
        self.lbl_verdict.configure(text=title, bg=bg, fg=fg)
        self.lbl_score.configure(text=score_txt, bg=bg, fg=fg)
        self.lbl_advice.configure(bg=bg, fg=fg)
        self._draw_bar(score, bar_fg)

    def _render_verdict_banner(self, res: wsc.CheckResult) -> None:
        c = self._colors
        if res.verdict == "LOW RISK":
            bg, fg, bar_fg = c["low_bg"], c["low_fg"], c["low_bar"]
        elif res.verdict == "MODERATE RISK":
            bg, fg, bar_fg = c["mod_bg"], c["mod_fg"], c["mod_bar"]
        elif res.verdict == "HIGH RISK":
            bg, fg, bar_fg = c["high_bg"], c["high_fg"], c["high_bar"]
        else:
            bg, fg, bar_fg = c["unk_bg"], c["unk_fg"], c["unk_bar"]
        score_txt = "N/A" if res.score < 0 else f"{res.score}/100"
        self._set_verdict_style(bg, fg, res.verdict, score_txt, max(0, res.score), bar_fg)
        self.lbl_advice.configure(text=res.recommendation)

    def _draw_bar(self, score: int, fill_color: str) -> None:
        self.bar_canvas.update_idletasks()
        w = max(10, self.bar_canvas.winfo_width())
        self.bar_canvas.delete("all")
        if score <= 0:
            return
        fill_w = int(w * (max(0, min(100, score)) / 100.0))
        self.bar_canvas.create_rectangle(0, 0, fill_w, 8, fill=fill_color, width=0)

    def _render_result(self, res: wsc.CheckResult, status_note: str = "") -> None:
        self._last_result = res
        self._render_verdict_banner(res)
        mode_tag = "Offline" if res.offline_mode else (f"Tor {res.tor_proxy}" if res.tor_used else "Direct")
        extra = f" · {status_note}" if status_note else ""
        self.var_status.set(f"Checked {res.domain or res.input_url} ({mode_tag}{extra}).")
        self._refresh_findings_pane()
        for btn in (self.btn_copy_report, self.btn_copy_defanged, self.btn_save_html):
            btn.configure(state="normal")

    def _refresh_findings_pane(self) -> None:
        res = self._last_result
        if res is None:
            return
        lines = []
        if res.verdict == "HIGH RISK" and not res.ssrf_blocked:
            lines.append("ALREADY CLICKED IT?")
            lines.append("  Close the tab, change your password on the official site, sign out of other sessions, and call your bank if payment info was entered.\n")
        for r in res.reasons:
            lines.append(f"• {r}")
        if self._details_open and not res.offline_mode and not res.ssrf_blocked:
            lines.append("\n--- Technical Details ---")
            lines.append(f"Normalized : {res.normalized_url}")
            if res.redirects:
                lines.append(f"Redirects  : {len(res.redirects)} hop(s) -> {res.final_url}")
            if res.http_status is not None:
                lines.append(f"HTTP       : {res.http_status} {res.http_reason or ''} ({res.http_header_method or 'GET'})")
            elif res.http_error_is_ssl and res.ssl_valid is False:
                lines.append("HTTP       : Not fetched (TLS handshake failed)")
            elif res.http_error:
                lines.append(f"HTTP Error : {res.http_error}")
            lines.append(f"SSL / TLS  : {res.ssl_message}")
            if res.creation_date:
                lines.append(f"Domain Age : {res.creation_date} ({res.domain_age_days} days) via {res.domain_source}")
            elif res.domain_age_note:
                lines.append(f"Domain Age : {res.domain_age_note}")
            if res.registrar:
                lines.append(f"Registrar  : {res.registrar}")
            if res.dns_checks.get("available"):
                lines.append(f"DNS Trust  : {wsc._format_dns_summary(res.dns_checks)}")
            elif res.dns_checks.get("note"):
                lines.append(f"DNS Trust  : {res.dns_checks['note']}")
        self._set_findings_text("\n".join(lines))

    def _set_findings_text(self, content: str) -> None:
        self.findings_text.configure(state="normal")
        self.findings_text.delete("1.0", "end")
        self.findings_text.insert("1.0", content)
        self.findings_text.configure(state="disabled")

    def _toggle_details(self) -> None:
        self._details_open = not self._details_open
        self.btn_details.configure(text="Hide technical details" if self._details_open else "Show technical details")
        self._refresh_findings_pane()

    def _copy_report(self) -> None:
        if not self._last_result:
            return
        txt = wsc.format_report(self._last_result, defang=False, use_color=False, verbose=True)
        self.root.clipboard_clear()
        self.root.clipboard_append(txt)
        self.var_status.set("Copied full report to clipboard.")

    def _copy_defanged(self) -> None:
        if not self._last_result:
            return
        txt = wsc.format_report(self._last_result, defang=True, use_color=False, verbose=False)
        self.root.clipboard_clear()
        self.root.clipboard_append(txt)
        self.var_status.set("Copied defanged (safe-to-share) report.")

    def _save_html(self) -> None:
        if not self._last_result:
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".html",
            filetypes=[("HTML Report", "*.html"), ("All Files", "*.*")],
            initialfile="safety_report.html",
        )
        if not path:
            return
        doc = wsc.render_html_report([(None, self._last_result)], defang=True)
        Path(path).write_text(doc, encoding="utf-8")
        self.var_status.set(f"Saved HTML report to {Path(path).name}.")

    def _show_quick_tour(self) -> None:
        messagebox.showinfo(
            "Quick Tour — Link Safety Checker",
            "1. Copy any suspicious link, text message, or email — then press 'Paste & Check'. "
            "It pulls out the link and fixes defanged URLs like hxxps://...[.]com.\n\n"
            "2. Full local history:\n"
            "   • Every scan saves locally to SQLite (click 'History' to search, reload, export JSON/CSV, or clear).\n"
            "   • Uncheck 'Save history' anytime for private one-off checks.\n\n"
            "3. Privacy & Tor:\n"
            "   • Check 'Offline' for zero network requests.\n"
            "   • Check 'Tor' (ports 9050/9150) to probe live links without exposing your IP or DNS.\n\n"
            "4. Gray 'NOT FOUND' cards mean the domain appears unregistered or inactive.\n"
            "   Click 'Dark' / 'Light' in the top bar to switch themes anytime.",
            parent=self.root,
        )


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="urlcheck-gui", description="Side-panel desktop GUI for Link Safety Checker.")
    p.add_argument("--url", help="Optional URL or urlcheck:// URI to scan immediately on launch.")
    p.add_argument("--load-scan-id", type=int, help="Load an existing scan record ID from local SQLite history.")
    p.add_argument("--dark", action="store_true", help="Launch in Dark Mode.")
    p.add_argument("--no-history", action="store_true", help="Do not save scans during this session.")
    return p


def main(argv: Optional[list[str]] = None) -> int:
    if tk is None:
        print(
            f"Tkinter is not installed ({_TK_IMPORT_ERR}). "
            "On Ubuntu/Debian Linux, install it with: sudo apt install python3-tk",
            file=sys.stderr,
        )
        return 1

    args = _build_parser().parse_args(argv)
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

    root = tk.Tk()
    UrlCheckSidePanel(
        root,
        initial_url=args.url,
        load_scan_id=args.load_scan_id,
        force_dark=True if args.dark else None,
        no_history=args.no_history,
    )
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
