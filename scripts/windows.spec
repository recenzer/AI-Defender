# -*- mode: python ; coding: utf-8 -*-
"""Build two Windows launchers with shared CPython, Tcl/Tk, and collector files."""

from pathlib import Path
import sys

project = Path(SPECPATH).parent
sys.path.insert(0, str(project))
from aidefender.app_icon import windows_icon

icon = Path(workpath) / "shield.ico"
icon.write_bytes(windows_icon())
analysis = Analysis(
    [str(project / "scripts" / "windows_main.py")],
    pathex=[str(project)],
    datas=[(str(project / "runtime" / "*.mjs"), "aidefender/runtime")],
    excludes=["pip", "setuptools", "PyInstaller", "unittest"],
)
pyz = PYZ(analysis.pure)
common = dict(exclude_binaries=True, upx=False, icon=str(icon))
desktop = EXE(pyz, analysis.scripts, [], name="AI-Defender", console=False, **common)
command = EXE(pyz, analysis.scripts, [], name="aidefender-cli", console=True, **common)
bundle = COLLECT(desktop, command, analysis.binaries, analysis.datas, name="AI-Defender", upx=False)
