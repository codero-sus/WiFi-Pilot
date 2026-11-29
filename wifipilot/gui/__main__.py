# SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
"""``python -m wifipilot.gui`` entry point."""
import sys
from .app import main

if __name__ == "__main__":
    sys.exit(main())
