"""Choose a release tag from GitHub's matching refs without changing them."""

import json
import os
import re
import sys
from http.client import HTTPException

from pypi import lookup


def select(version: str, sha: str, tags: dict[str, str], *, candidate: bool) -> str:
    """Return a new tag or reuse one pinned to the same commit."""
    stable = f"v{version}"
    if stable in tags:
        if candidate or tags[stable] != sha:
            sys.exit(f"{stable} is already tagged at {tags[stable]}")
        return stable
    try:
        published = lookup(version)
    except (HTTPException, OSError, ValueError) as exc:
        raise SystemExit(
            f"Cannot check Treage {version} on PyPI ({exc}). Retry the workflow."
        ) from exc
    if published is not None:
        sys.exit(f"Treage {version} already exists on PyPI")
    if not candidate:
        return stable

    highest = 0
    for name, commit in tags.items():
        match = re.fullmatch(re.escape(stable) + r"rc([1-9][0-9]*)", name)
        if match:
            if commit == sha:
                return name
            highest = max(highest, int(match[1]))
    return f"{stable}rc{highest + 1}"


if __name__ == "__main__":
    if sys.argv[1] not in ("candidate", "stable"):
        sys.exit("Expected candidate or stable")
    version = os.environ["VERSION"]
    refs = {
        item["ref"].removeprefix("refs/tags/"): item["object"]["sha"]
        for item in json.load(sys.stdin)
    }
    candidate = sys.argv[1] == "candidate"
    tag = select(version, os.environ["SHA"], refs, candidate=candidate)
    print(f"tag={tag}")
    if tag not in refs:
        print("create=yes")
