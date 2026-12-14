"""Frozen CLI and desktop entry points, sharing the bundled libraries."""

import ctypes
import os
from pathlib import Path
import sys


def main():
    if getattr(sys, "frozen", False) and os.name == "nt":
        # Load our extension modules from the bundle without forcing system
        # OpenSSH and Node subprocesses to look here for their own libraries.
        dlls = os.add_dll_directory(sys._MEIPASS)
        if not ctypes.windll.kernel32.SetDllDirectoryW(None):
            raise ctypes.WinError()
    if getattr(sys, "frozen", False) and sys.platform == "darwin":
        import certifi

        os.environ.setdefault("SSL_CERT_FILE", certifi.where())
    if Path(sys.executable).stem.casefold() == "aidefender-cli":
        from aidefender.cli import main as run
    else:
        from aidefender.desktop import main as run
    return run()


if __name__ == "__main__":
    raise SystemExit(main())
