"""Prepare the reviewed native macOS analyzers for the standalone setup command."""

from .analyzer_downloads import prepare_tools
from .macos_tools import ASSETS


def prepare(arch, keys, output, source=None, *, progress=None):
    assets = {key: ASSETS[arch, key] for key in keys}
    prepare_tools("darwin", assets, output, source, progress=progress)
