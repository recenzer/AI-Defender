# -*- mode: python ; coding: utf-8 -*-
"""Build the x86-64 Linux launchers with shared CPython and Tcl/Tk."""

from pathlib import Path

project = Path(SPECPATH).parent
analysis = Analysis(
    [str(project / "scripts" / "frozen_main.py")],
    pathex=[str(project)],
    datas=[(str(project / "runtime" / "*.mjs"), "aidefender/runtime")],
    excludes=["pip", "setuptools", "PyInstaller", "unittest"],
)
pyz = PYZ(analysis.pure)
common = dict(exclude_binaries=True, upx=False, console=True)
desktop = EXE(pyz, analysis.scripts, [], name="AI-Defender", **common)
command = EXE(pyz, analysis.scripts, [], name="aidefender-cli", **common)
bundle = COLLECT(desktop, command, analysis.binaries, analysis.datas, name="AI-Defender", upx=False)
