"""Check release file digests before uploading or resuming publication."""

import hashlib
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

from review import REVIEW_FILES


def distributions(version: str) -> list[Path]:
    """Require exactly the checked wheel and source distribution."""
    files = sorted(Path("dist").iterdir())
    expected = {f"treage-{version}-py3-none-any.whl", f"treage-{version}.tar.gz"}
    if {file.name for file in files} != expected:
        sys.exit("Expected one wheel and one sdist for the release version")
    return files


def missing(files: list[Path], published: dict[str, str]) -> list[Path]:
    """Refuse conflicts and unexpected files before staging any upload."""
    local = {file.name: hashlib.sha256(file.read_bytes()).hexdigest() for file in files}
    for name, digest in published.items():
        if name not in local or local[name] != digest:
            sys.exit(f"Unexpected file or digest mismatch: {name}")
    return [file for file in files if file.name not in published]


def stage_files(files: list[Path]) -> None:
    """Stage only missing assets and signal the upload step in GitHub Actions."""
    if files:
        directory = Path("to-publish")
        directory.mkdir()
        for file in files:
            shutil.copyfile(file, directory / file.name)
        print("publish=yes")


def github_missing(version: str, assets: list[dict[str, Any]]) -> list[Path]:
    """Check GitHub attachments, including the owner's security review."""
    files = distributions(version)
    files.extend(Path("codex-security-" + name) for name in REVIEW_FILES)
    digests = {item["name"]: item["digest"].removeprefix("sha256:") for item in assets}
    if len(digests) != len(assets):
        sys.exit("Duplicate GitHub release attachment")
    return missing(files, digests)


if __name__ == "__main__":
    release = json.load(sys.stdin)
    if release["isPrerelease"]:
        sys.exit("Expected a stable GitHub release")
    pending = github_missing(os.environ["VERSION"], release["assets"])
    if sys.argv[1] == "stage" and release["isDraft"]:
        stage_files(pending)
        print("draft=yes")
    elif pending:
        sys.exit("GitHub release is missing checked attachments")
