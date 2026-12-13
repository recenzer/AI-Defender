import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from aidefender.fileio import read_regular


class FileReadTests(unittest.TestCase):
    def test_stale_metadata_is_rejected_even_when_size_stays_the_same(self):
        with TemporaryDirectory() as temporary:
            path = Path(temporary, "input.txt")
            path.write_bytes(b"first")
            observed = path.lstat()
            self.assertEqual(read_regular(path, 20, observed), b"first")
            path.write_bytes(b"other")
            os.utime(path, ns=(observed.st_atime_ns, observed.st_mtime_ns + 2_000_000_000))
            with self.assertRaisesRegex(ValueError, "changed while opening"):
                read_regular(path, 20, observed)

    def test_metadata_change_during_read_rejects_the_buffer(self):
        with TemporaryDirectory() as temporary:
            path = Path(temporary, "input.txt")
            path.write_bytes(b"first")
            opened = path.lstat()
            os.utime(path, ns=(opened.st_atime_ns, opened.st_mtime_ns + 2_000_000_000))
            completed = path.lstat()
            with patch("aidefender.fileio.os.fstat", side_effect=[opened, completed]):
                with self.assertRaisesRegex(ValueError, "changed while reading"):
                    read_regular(path, 20, opened)
