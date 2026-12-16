"""Frozen CLI and desktop entry points, sharing the bundled libraries."""

import ctypes
import os
from pathlib import Path
import ssl
import sys


def main():
    if getattr(sys, "frozen", False) and os.name == "nt":
        # Load our extension modules from the bundle without forcing system
        # OpenSSH and Node subprocesses to look here for their own libraries.
        dlls = os.add_dll_directory(sys._MEIPASS)
        if not ctypes.windll.kernel32.SetDllDirectoryW(None):
            raise ctypes.WinError()
    if getattr(sys, "frozen", False) and sys.platform in {"darwin", "linux"}:
        trust = ssl.get_default_verify_paths()
        if sys.platform == "darwin" or not (trust.cafile or trust.capath):
            import certifi

            os.environ.setdefault("SSL_CERT_FILE", certifi.where())
    console = Path(sys.executable).stem.casefold() == "aidefender-cli"
    if sys.platform == "win32" and console and len(sys.argv) == 2 and sys.argv[1] in {
        "--enable-cli-path", "--refresh-cli-path", "--remove-cli-path",
    }:
        from aidefender.cli_path import configure_windows_cli_path

        try:
            configure_windows_cli_path(str(Path(sys.executable).parent), remove=sys.argv[1] == "--remove-cli-path",
                                       refresh=sys.argv[1] == "--refresh-cli-path")
        except (OSError, ValueError):
            return 1
        return 0
    mac_cli = sys.platform == "darwin" and sys.argv[1:2] == ["--cli"]
    if mac_cli:
        del sys.argv[1]
    if console or mac_cli:
        from aidefender.cli import main as run
    else:
        from aidefender.desktop import main as run
    return run()


if __name__ == "__main__":
    raise SystemExit(main())
