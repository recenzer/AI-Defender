# -*- mode: python ; coding: utf-8 -*-
"""Build a native Finder application with bundled CPython and Tcl/Tk."""
import os
import platform
from pathlib import Path
import subprocess
import sys
from PyInstaller.utils.hooks import collect_data_files, copy_metadata

project = Path(SPECPATH).parent
sys.path.insert(0, str(project))
from aidefender import __version__
from aidefender.app_icon import shield_png

iconset = Path(workpath) / "AI-Defender.iconset"
iconset.mkdir(exist_ok=True)
for size in (16, 32, 128, 256, 512):
    for scale in (1, 2):
        suffix = "@2x" if scale == 2 else ""
        (iconset / f"icon_{size}x{size}{suffix}.png").write_bytes(shield_png(size * scale))
icon = iconset.with_suffix(".icns")
subprocess.run(["/usr/bin/iconutil", "-c", "icns", str(iconset), "-o", str(icon)], check=True)

analysis = Analysis(
    [str(project / "scripts" / "frozen_main.py")],
    pathex=[str(project)],
    datas=[(str(project / "runtime" / "*.mjs"), "aidefender/runtime"), *collect_data_files("certifi"),
           *copy_metadata("certifi")],
    excludes=["pip", "setuptools", "PyInstaller", "unittest"],
)
app = EXE(PYZ(analysis.pure), analysis.scripts, [], exclude_binaries=True, name="AI-Defender",
          console=False, argv_emulation=False, target_arch=platform.machine(),
          codesign_identity=os.environ.get("AIDEFENDER_MAC_SIGN_IDENTITY"))
bundle = COLLECT(app, analysis.binaries, analysis.datas, name="AI-Defender")
BUNDLE(bundle, name="AI-Defender.app", icon=str(icon), bundle_identifier="io.github.recenzer.ai-defender",
       version=__version__, info_plist={"CFBundleShortVersionString": __version__,
                                       "NSHighResolutionCapable": True})
