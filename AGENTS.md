# wifipilot — Agent Skill

You are working inside `wifipilot`, a Linux-first WiFi auditing toolkit
(AI-piloted wifite alternative). This file teaches coding agents (Cursor,
Windsurf, Cline, Aider, Codex, Claude Code, etc.) how to work in this repo.

## What this project is

- **Audience:** authorised pentesters running their own gear. wifipilot ships
  with a strict authorisation gate (`-y` / `--i-am-authorized` / the GUI
  checkbox). *Never* weaken or bypass that gate; it's the safety that lets
  the tool sit in public repos.
- **Stack:** Python ≥ 3.9, zero hard dep on aircrack-ng anymore (v0.3.0+ has
  pure-Python AF_PACKET / nl80211 "native engines" under `wifipilot/native/`).
  Optional extras:
  - `web` — FastAPI + Uvicorn browser UI (served on port 8787)
  - `gui` — CustomTkinter desktop GUI (launched via `wifipilot gui`)
  - `native` — `cryptography` for the PBKDF2/Pixie-Dust/handshake crypto
- **UIs shipped:**
  - CLI (`wifipilot/cli.py`, Rich console) — primary interface
  - Web UI (`wifipilot/web/`) — FastAPI single-page app
  - Desktop GUI (`wifipilot/gui/`) — CustomTkinter (Linux + Windows; no web)
  - Mobile GUI (`wifipilot/gui_android/`) — Kivy source for rooted Android /
    Kali NetHunter (compiled via buildozer; the web UI is *not* shipped on
    Android per user request)
- **Platforms:** live attacks (monitor mode, deauth, PMKID, WPS, evil-twin)
  are Linux-only; on Windows the GUI degrades to pcap analysis + offline
  cracking. On Android the recommended path is Kali NetHunter chroot.

## Repository layout

```
wifipilot/
  __init__.py        # public API re-exports (wp.attack/wp.scan/wp.crack/...)
  api.py             # stable public API (use this from scripts/GUIs/tests)
  cli.py             # argparse CLI; all subcommands live here
  engine.py          # campaign engine (threading, event bus, attack planner)
  events.py          # EventBus + EK event-kind constants + Subscription
  models.py          # AccessPoint, Capture, Attempt, Session dataclasses
  attacks/           # one module per attack; self-register via Attack.__init_subclass__
  native/            # pure-Python replacements for aircrack/hcx/reaver/wash (12 modules)
  crack.py           # offline cracker (parallel PBKDF2 + PMK cache + rule engine)
  synth.py           # synthetic capture generator (tests + demo radio)
  crypto.py          # PBKDF2, PMKID, MIC, Pixie-Dust verifiers
  pcapy/             # (legacy) pcap parser; new code uses native/
  deps.py            # external-tool registry (relaxed in v0.3.1 to allow native fallbacks)
  web/               # FastAPI app + static single-page UI
  gui/               # CustomTkinter desktop GUI (Linux + Windows)
  gui_android/       # Kivy mobile GUI source
  data/              # OUI DB, default wordlists, vendor defaults
windows/             # Windows-native code (import only on sys.platform=="win32")
  lib/               # ctypes bindings: wlanapi, Npcap/wpcap, bthprops
  attacks/           # WinScanner, WinDeauth, WinHandshake (drives wifipilot.native frames)
  gui/               # adapter_dialog.py: first-run WiFi/BT adapter picker
docs/                # OPTIMIZATIONS.md (480-entry catalogue), etc.
tests/               # pytest; use pytest-xdist for full runs
scripts/             # bench_campaign.py, bench.py (micro-bench)
.github/workflows/   # ci.yml, release.yml, release-gui.yml (all Nuitka, not PyInstaller)
buildozer/           # buildozer.spec for Android APK
pyproject.toml       # version, deps, entry points
```

## Commands you'll run a lot

```bash
# install (editable, all extras except kivy)
python -m pip install -e '.[web,native,gui,dev]'

# lint
ruff check wifipilot/

# quick tests (no xdist, ~1 minute)
python -m pytest tests/test_crack.py tests/test_crypto.py tests/test_cli.py \
                 tests/test_api.py tests/test_platform.py -q

# full suite (xdist, ~5 minutes)
python -m pytest -n 2 --dist loadfile -q

# benchmark end-to-end (must be deterministic-ish on seed 42)
PYTHONPATH=. python scripts/bench_campaign.py blitz
#   target: seed42 blitz: ~35-40s wall, 12 pw, 27 attempts, 14 APs, 11 cracked

# CLI smoke
wifipilot --version
wifipilot attacks --json | head
wifipilot gui --help        # no display needed for --help/--version
wifipilot web --help
```

## How to add or change things

**Add a new attack** → create `wifipilot/attacks/your_attack.py` subclassing
`Attack` from `wifipilot/attacks/base.py`; the `__init_subclass__` hook
auto-registers it. Set `requires`, `applies()`, `available()`, `tool`,
`label`, `description`, `run()`. Native-engine fallbacks go in
`wifipilot/native/` and get wired in your attack's `run()` method
(see `wifipilot/attacks/pmkid.py` for the pattern).

**Add a native engine** → drop a module in `wifipilot/native/`, add it to
`wifipilot/native/__init__.py`'s `__all__`. Keep files well under 7,000
lines (the user's explicit rule). Use `radiotap.with_header()` and
`ieee80211.*` frame builders; use Sniffer from `wifipilot/native/sniff.py`
for passive capture.

**Change event kinds** → add constants to `EK` in `wifipilot/events.py`;
the web UI and GUI bridge use these. Don't change existing kind names —
external tools and the web static JS rely on them.

**Add a GUI tab** → in `wifipilot/gui/app.py` add a `self.tabs.add("Name")`
in `_build()` and a `_make_X_tab(self, parent)` method. Poll the
EventBridge from `_handle_event`; never touch Tk widgets from background
threads — always route updates through `self._after(0, fn, *args)`. Read
preset/switch values on the main thread *before* dispatching a worker.

**Release a new version**
1. Bump `version =` in `pyproject.toml` and `__version__ =` in
   `wifipilot/__init__.py` (must match).
2. Update `CHANGELOG.md` with a `## vX.Y.Z — …` section.
3. If the optimization catalogue grew, update the count in
   `docs/OPTIMIZATIONS.md` and the two assertions in `tests/test_web.py`.
4. Commit, tag `vX.Y.Z` (annotated), `git push --follow-tags`.
5. Three workflows fire on tag push:
   - `ci.yml` — matrix tests on Py 3.9/3.11/3.12/3.13
   - `release.yml` — builds wheel + CLI one-file binary, creates GitHub Release
   - `release-gui.yml` — builds Linux GUI binary, Windows exe, aarch64
     installer, Android source tarball; attaches them to the same Release
6. If you move the tag after a fix, use `git tag -f vX.Y.Z && git push --force origin vX.Y.Z`.

## Rules the user has enforced (don't break these)

- **Authorisation gate is non-negotiable.** Don't bypass `-y`.
- **The web UI is preserved.** It's still the default on desktop; new GUIs
  (desktop CustomTkinter, mobile Kivy) are *additive*. The web UI is NOT
  shipped on Android — the Android build step removes `wifipilot/web/`.
- **No single native-module file over 7,000 lines.** (All are currently
  ≤ ~550 lines; don't let them creep up.)
- **All Linux-only deps must be optional.** `available()` / capability
  flags in `wifipilot/deps.py` should return True when running as root so
  native engines can satisfy them (PMKID/WPS/deauth/wash/monitor all
  already do).
- **Python ≥ 3.9 support is required** for the wheel; `from __future__
  import annotations` is required at the top of any module that uses PEP
  604 (`X | Y`) or PEP 585 lower-case generics.
- **Nuitka bundles must NOT import tkinter at module import time.**
  The lazy import in `wifipilot/gui/app.py._import_tk()` exists for this
  reason — `import wifipilot.gui` must work on a headless server without
  python3-tk installed. Binaries are built with Nuitka (`--onefile
  --standalone`), not PyInstaller; add `--include-package=` flags in
  `.github/workflows/release*.yml` if a new package isn't being picked up.

## Quick reference for the public API

```python
import wifipilot as wp

wp.demo(True)                 # simulation mode (safe for tests)
wp.authorize("testing", confirmed=True)
wp.configure(preset="blitz")  # or "deep"/"stealth"/"audit"

run = wp.attack(target="all", preset="blitz", demo=True, background=True)
run.wait(timeout=600)
print(run.passwords)          # dict[bssid] = psk

eng = wp.engine()             # None until a run has started
eng.bus                       # EventBus — subscribe(kind_list) returns Subscription
sub = eng.bus.subscribe([wp.EK.AP, wp.EK.PASSWORD])
for event in sub.drain():
    print(event.kind, event.data)

wp.crack("handshake.pcap", wordlist="rockyou.txt")
info = wp.analyze("capture.pcap")
wp.export("capture.pcap", "out.22000", fmt="22000")
```

## Troubleshooting

- **CI fails on Py 3.9 with Platform guard error**: you used a 3.10+ feature
  (PEP 604/585) without `from __future__ import annotations`, or introduced
  a new non-Linux reference outside the GUI layer.
- **GUI tests crash on headless CI**: Tk needs `xvfb-run`; `--help` /
  `--version` exit without opening a window and are safe to run without
  xvfb.
- **Nuitka binary can't find a module**: add a `--include-package=` (or
  `--include-module=`) flag in the workflow file (CLI binary is built in
  `release.yml`; GUI binary in
  `release-gui.yml`). Lazy imports in `wifipilot.native.*` are
  intentional and already collected by `--collect-all wifipilot`.
- **Don't run `sudo wifipilot ...` in tests**: the demo mode works
  unprivileged; real tests never touch the radio.
