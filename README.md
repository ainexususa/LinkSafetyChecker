# Link Safety Checker (`urlcheck`) v2.5.0

A free, local-first, SSRF-guarded link safety checker with both a **command-line tool (`urlcheck`)** and a **side-panel desktop app (`LinkSafetyChecker` / `urlcheck-gui`)** for Linux and Windows.

No account or API keys are required, and core scanning runs with zero external dependencies on Python 3.9+ (optional packages improve public-suffix parsing, WHOIS fallback, and DNS trust checks).

## What It Checks
- **Phishing & lookalike signals:** Punycode/Unicode homographs, `@` userinfo tricks, raw IP URLs, URL shorteners, high-risk TLDs, excessive subdomains, and brand-impersonation lookalikes across the entire redirect chain.
- **Zero-browser static HTML inspection:** Reads up to 64 KiB over a pinned connection to flag password boxes over HTTP, cross-domain credential forms, `<title>` brand mismatches, meta-refresh/JS redirects, and executable downloads on shared hosts.
- **Shared-hosting awareness:** Uses the Public Suffix List (`include_psl_private_domains=True`) so multi-tenant subdomains (such as `*.netlify.app` or `*.github.io`) do not inherit the provider's TLS/header/DNS score as `100/100`.
- **TLS/SSL & domain age:** Validates certificates directly against the pinned IP (preventing DNS rebinding), separates `NOT FOUND` / unreachable hosts from broken TLS, caches IANA's RDAP bootstrap (`dns.json`), and falls back cleanly to `rdap.org` and silenced `python-whois`.
- **Email-trust DNS checks (optional):** MX (including RFC 7505 Null MX), SPF (split TXT + duplicate warnings), DMARC, and CAA via `dnspython`.
- **Privacy & Tor mode:** Pure-stdlib SOCKS5 routing (`--tor` / GUI toggle) on `127.0.0.1:9050` or `9150` using remote DNS (`ATYP=0x03`); skips direct DNS/WHOIS lookups in Tor mode and fails closed if Tor is not running.
- **Everyday usability:** Plain-English `LOW RISK` / `MODERATE RISK` / `HIGH RISK` / `NOT FOUND` cards, dark/light mode, local SQLite scan history with JSON/CSV export, pasted-message link extraction & refanging, defanged copy-out, and shareable single-file HTML reports.

## Quick Start

### Standalone Desktop App
Run the packaged `LinkSafetyChecker` binary (`LinkSafetyChecker.exe` on Windows) to open the always-on-top side panel. Copy any suspicious link, SMS, or email and click **Paste & Check**.

### From Source (CLI + GUI)
```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[full]"
urlcheck --demo
urlcheck-gui
```

*(On minimal Ubuntu/Debian installs, install Tkinter once with `sudo apt install python3-tk`.)*

### Common CLI Commands
```bash
urlcheck [https://example.com](https://example.com)
urlcheck --tor [https://example.com](https://example.com)
urlcheck --offline --defang --extract "Alert: verify at hxxps://xn--pypal-4ve[.]tk/login"
urlcheck --batch links.txt --html safety_report.html
urlcheck [https://example.com](https://example.com) --json
```

## Optional Sponsor / Ad Footer
Copy `sponsor_config.example.json` to `sponsor_config.json` right next to the `LinkSafetyChecker` binary (or in `~/.local/share/urlcheck/` on Linux / `%LOCALAPPDATA%\urlcheck\` on Windows). Only `http://` and `https://` click-through URLs are accepted, and zero remote ad scripts or trackers are loaded. Keep disclosure labels clear (for example, `"badge": "AD"` with a short affiliate/paid-ad note).

## Building Executables
PyInstaller must run on the target OS:
```bash
pip install pyinstaller
pyinstaller --clean --onefile --windowed --name LinkSafetyChecker --collect-data tldextract --collect-data whois --hidden-import history_store --exclude-module pytest urlcheck_gui.py
```

## Running Tests
```bash
pytest -v
```

## Privacy & Limitations
- Automated signals catch common phishing patterns and misconfigurations, but a `LOW RISK` score or valid HTTPS certificate never proves a site is legitimate.
- History is stored strictly locally in SQLite (`~/.local/share/urlcheck/history.db` on Linux, `%LOCALAPPDATA%\urlcheck\history.db` on Windows) and can be paused or cleared anytime from the **History** window.

## License
MIT — see `LICENSE`.
