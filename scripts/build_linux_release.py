#!/usr/bin/env python3
"""Build versioned Linux tarballs and a SHA256SUMS manifest."""

import argparse
import gzip
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parent.parent
ARCHES = ("amd64", "arm64")
VERSION_PATTERN = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?")
VERSION_SYMBOL = "github.com/CrAnish07/Terminal-Security-Agent/internal/cli.version"


def add_file(archive: tarfile.TarFile, source: Path, name: str, mode: int, epoch: int) -> None:
    info = tarfile.TarInfo(name)
    info.size = source.stat().st_size
    info.mode = mode
    info.mtime = epoch
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    with source.open("rb") as stream:
        archive.addfile(info, stream)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def build_release(version: str, arches: tuple[str, ...], output: Path, epoch: int) -> list[Path]:
    if not VERSION_PATTERN.fullmatch(version):
        raise ValueError("version must look like 1.2.3 or 1.2.3-rc.1")
    if not arches or any(arch not in ARCHES for arch in arches) or len(set(arches)) != len(arches):
        raise ValueError("select distinct supported architectures")
    if not 0 <= epoch <= 0xFFFFFFFF:
        raise ValueError("SOURCE_DATE_EPOCH must fit an unsigned 32-bit timestamp")
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".release-", dir=output) as temp:
        staging = Path(temp)
        archives = []
        for arch in arches:
            name = f"secagent_{version}_linux_{arch}"
            binary = staging / f"secagent-{arch}"
            env = {
                **os.environ,
                "GOOS": "linux",
                "GOARCH": arch,
                "CGO_ENABLED": "0",
                "GOTOOLCHAIN": "local",
                "GOPROXY": "off",
                "GOFLAGS": "",
            }
            subprocess.run(
                ["go", "build", "-trimpath", "-buildvcs=false", "-ldflags",
                 f"-s -w -X {VERSION_SYMBOL}={version}", "-o", str(binary), "./cmd/secagent"],
                cwd=ROOT, env=env, check=True,
            )
            path = staging / f"{name}.tar.gz"
            with path.open("wb") as raw:
                with gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=epoch) as gz:
                    with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as archive:
                        for source, relative, mode in (
                            (binary, "bin/secagent", 0o755),
                            (ROOT / "man/secagent.1", "share/man/man1/secagent.1", 0o644),
                            (ROOT / "skills/linux-security-audit/SKILL.md",
                             "share/skills/linux-security-audit/SKILL.md", 0o644),
                            (ROOT / "packaging/linux/README.md", "README.md", 0o644),
                        ):
                            add_file(archive, source, f"{name}/{relative}", mode, epoch)
            archives.append(path)
        manifest = staging / "SHA256SUMS"
        manifest.write_text(
            "".join(f"{sha256(path)}  {path.name}\n" for path in sorted(archives)),
            encoding="ascii",
        )
        # Publish only after all builds and archive creation succeed.
        for path in [*archives, manifest]:
            os.replace(path, output / path.name)
        return [output / path.name for path in [*archives, manifest]]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="Release version, such as 0.1.0")
    parser.add_argument("--arch", action="append", choices=ARCHES, help="Repeat to select architectures")
    parser.add_argument("--output", type=Path, default=ROOT / "dist", help="Output directory")
    args = parser.parse_args()
    try:
        epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
        paths = build_release(args.version, tuple(args.arch or ARCHES), args.output.resolve(), epoch)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Release build failed: {exc}\n")
    for path in paths:
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
