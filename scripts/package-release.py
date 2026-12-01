#!/usr/bin/env python3
"""Package a native CLI with the notices from its source commit."""

import argparse
import gzip
import io
from pathlib import Path
import subprocess
import tarfile


def git(*args):
    return subprocess.check_output(["git", *args])


def add_file(archive, name, contents, timestamp, mode):
    info = tarfile.TarInfo(name)
    info.size = len(contents)
    info.mtime = timestamp
    info.mode = mode
    archive.addfile(info, io.BytesIO(contents))


def package(binary, output):
    timestamp = int(git("show", "-s", "--format=%ct", "HEAD"))
    notices = git("ls-tree", "-r", "--name-only", "-z", "HEAD", "--",
                  "LICENSE", "THIRD_PARTY_NOTICES.md", "licenses")
    with output.open("wb") as file, gzip.GzipFile(
        filename="", fileobj=file, mode="wb", mtime=timestamp
    ) as compressed, tarfile.open(fileobj=compressed, mode="w") as archive:
        add_file(archive, binary.name, binary.read_bytes(), timestamp, 0o755)
        for notice in notices.decode().split("\0"):
            if notice:
                add_file(archive, notice, git("show", f"HEAD:{notice}"), timestamp, 0o644)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    options = parser.parse_args()
    package(options.binary, options.output)
