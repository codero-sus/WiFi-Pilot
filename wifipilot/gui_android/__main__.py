# SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
"""Entry point for ``python -m wifipilot.gui_android``."""
import sys
from . import main

if __name__ == "__main__":
    sys.exit(main() or 0)
