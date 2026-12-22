"""Entry point for ``python -m dnsexfil``."""

import sys

from dnsexfil.cli import main

if __name__ == "__main__":
    sys.exit(main())
