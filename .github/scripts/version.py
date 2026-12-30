"""Read the version without importing Treage and prepare a conditional patch bump."""

import ast
import base64
import json
import re
import sys
from pathlib import Path


def read_version(source: bytes) -> tuple[str, int]:
    """Return the literal version and its line index. Ignore examples in docstrings."""
    assignments = [
        node
        for node in ast.parse(source).body
        if isinstance(node, ast.Assign)
        and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id == "__version__"
    ]
    if len(assignments) != 1:
        sys.exit("Expected one top-level __version__ assignment")
    lines = source.splitlines(keepends=True)
    index = assignments[0].lineno - 1
    line = lines[index].decode()
    number = r"(?:0|[1-9][0-9]*)"
    match = re.fullmatch(
        rf'__version__ = "({number}\.{number}\.{number})"', line.rstrip("\r\n")
    )
    if not match:
        sys.exit('Expected __version__ = "X.Y.Z"')
    return match[1], index


def bump(blob: dict[str, str], released: str) -> dict[str, str] | None:
    """Build a GitHub Contents update only if main still has the released version."""
    if blob["type"] != "file":
        sys.exit("Expected a regular module on main")
    source = base64.b64decode(blob["content"])
    current, index = read_version(source)
    if current != released:
        return None
    base, patch = current.rsplit(".", 1)
    updated = f"{base}.{int(patch) + 1}"
    lines = source.splitlines(keepends=True)
    lines[index] = lines[index].replace(current.encode(), updated.encode())
    return {
        "branch": "main",
        "sha": blob["sha"],
        "content": base64.b64encode(b"".join(lines)).decode(),
        "message": f"[skip ci] bump version to {updated}",
    }


if __name__ == "__main__":
    if sys.argv[1] == "bump":
        if change := bump(json.load(sys.stdin), sys.argv[2]):
            json.dump(change, sys.stdout)
    else:
        print(read_version(Path(sys.argv[1]).read_bytes())[0])
