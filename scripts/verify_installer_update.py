"""Exercise the native update path with a real installer from the current build."""
from contextlib import contextmanager
import json
from io import BytesIO
from pathlib import Path
import shutil
import sys
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aidefender import __version__, updates


@contextmanager
def verified_update(installer):
    filename = installer.name
    digest, recorded = installer.with_name(filename + ".sha256").read_text(encoding="ascii").strip().split("  ")
    assert recorded == filename
    release = updates.Release(__version__, filename, f"sha256:{digest}", installer.stat().st_size)
    metadata = dict(tag_name=f"v{release.version}", draft=False, prerelease=False, assets=[
        dict(name=filename, size=release.size, digest=release.digest, state="uploaded",
             browser_download_url=release.download_url),
    ])
    with patch.object(updates, "_open", side_effect=[BytesIO(json.dumps(metadata).encode()), installer.open("rb")]):
        detected = updates.latest_release("0.0.0")
        assert detected == release
        staged = updates.install_release(detected, Path(sys.executable), installed="0.0.0")
    try:
        yield detected, staged
    finally:
        shutil.rmtree(staged.parent, ignore_errors=True)
