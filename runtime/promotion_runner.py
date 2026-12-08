"""Start the installed gate in Python isolated mode, using only trusted tooling."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aidefender.cli import main

raise SystemExit(main(["promotion", *sys.argv[1:]]))
