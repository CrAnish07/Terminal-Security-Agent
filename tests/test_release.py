"""Exercise release packaging without invoking the Go compiler."""

import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.build_linux_release import build_release, sha256


class ReleaseTests(unittest.TestCase):
    def test_archives_and_reproducibility(self):
        def fake_build(args, **kwargs):
            self.assertEqual(kwargs["env"]["CGO_ENABLED"], "0")
            Path(args[args.index("-o") + 1]).write_bytes(b"test binary")
            return subprocess.CompletedProcess(args, 0)

        with tempfile.TemporaryDirectory() as temp, patch(
            "scripts.build_linux_release.subprocess.run", side_effect=fake_build
        ):
            output = Path(temp)
            paths = build_release("1.2.3", ("amd64", "arm64"), output, 0)
            hashes = [sha256(path) for path in paths]
            manifest = (output / "SHA256SUMS").read_text()
            for path in paths[:-1]:
                self.assertIn(f"{sha256(path)}  {path.name}", manifest)
                with tarfile.open(path) as archive:
                    members = archive.getmembers()
                    self.assertEqual(len(members), 4)
                    binary = next(m for m in members if m.name.endswith("/bin/secagent"))
                    self.assertEqual(binary.mode, 0o755)
                    self.assertEqual(binary.mtime, 0)
                    self.assertEqual(archive.extractfile(binary).read(), b"test binary")
            self.assertEqual(hashes, [sha256(path) for path in build_release(
                "1.2.3", ("amd64", "arm64"), output, 0
            )])

    def test_rejects_invalid_inputs(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp)
            for version, arches, epoch in (
                ("../bad", ("amd64",), 0),
                ("1.0.0", ("amd64", "amd64"), 0),
                ("1.0.0", ("unknown",), 0),
                ("1.0.0", ("amd64",), -1),
            ):
                with self.assertRaises(ValueError):
                    build_release(version, arches, output, epoch)

    @patch("scripts.build_linux_release.subprocess.run")
    def test_failed_build_does_not_publish(self, run):
        run.side_effect = subprocess.CalledProcessError(1, "go")
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp)
            manifest = output / "SHA256SUMS"
            manifest.write_text("previous")
            with self.assertRaises(subprocess.CalledProcessError):
                build_release("1.0.0", ("amd64",), output, 0)
            self.assertEqual(manifest.read_text(), "previous")
            self.assertEqual(list(output.iterdir()), [manifest])


if __name__ == "__main__":
    unittest.main()
