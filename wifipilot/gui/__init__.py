# SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
"""Native desktop GUI for wifipilot (Linux + Windows).

Run with::

    python -m wifipilot.gui
    wifipilot gui

This drives :mod:`wifipilot.api` directly — no web server, no browser.
"""
from __future__ import annotations

import sys

# Platform flags are available without importing the GUI toolkit so CLI
# commands can probe capability even on headless servers.
IS_LINUX = sys.platform.startswith("linux")
IS_WINDOWS = sys.platform.startswith("win")
IS_MAC = sys.platform == "darwin"
LIVE_SUPPORTED = IS_LINUX  # monitor mode + nl80211 + AF_PACKET


def main(argv=None):
    """Launch the GUI (imports tkinter/CustomTkinter on demand)."""
    from .app import main as _main
    return _main(argv)


__all__ = ["main", "PilotGui", "LIVE_SUPPORTED", "IS_LINUX", "IS_WINDOWS"]

