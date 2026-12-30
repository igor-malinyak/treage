"""Stage verified packages for PyPI or check their public metadata after upload."""

import json
import os
import sys
import time
from http.client import HTTPException, HTTPSConnection
from typing import Any

from assets import distributions, missing, stage_files


def lookup(version: str) -> dict[str, Any] | None:
    """Only a 404 means the version is unpublished."""
    connection = HTTPSConnection("pypi.org", timeout=30)
    try:
        connection.request("GET", f"/pypi/treage/{version}/json")
        response = connection.getresponse()
        if response.status == 404:
            return None
        if response.status == 429 or response.status >= 500:
            raise OSError(f"PyPI HTTP {response.status}")
        if response.status != 200:
            sys.exit(f"PyPI HTTP {response.status}")
        return json.load(response)
    finally:
        connection.close()


def stage_or_verify_files(version: str, *, stage: bool) -> None:
    """Stage missing files once or wait for PyPI to list both matching files."""
    files = distributions(version)
    attempts = 31  # Check immediately, then retry every 10 seconds for 5 minutes.
    for attempt in range(attempts):
        if attempt:
            time.sleep(10)
        try:
            data = lookup(version)
        except (HTTPException, OSError, ValueError) as exc:
            if stage or attempt == attempts - 1:
                raise SystemExit(
                    f"Cannot verify PyPI ({exc}). Retry the release."
                ) from exc
            continue
        uploads = data["urls"] if data is not None else []
        if any(item["yanked"] for item in uploads):
            sys.exit("Release has been yanked")
        pending = missing(
            files, {item["filename"]: item["digests"]["sha256"] for item in uploads}
        )
        if stage:
            stage_files(pending)
            return
        if data and not pending:
            info = data["info"]
            if (
                info["version"] != version
                or not info["description"].strip()
                or not info["description_content_type"].startswith("text/markdown")
            ):
                sys.exit("Incorrect PyPI version or description")
            return
    sys.exit("PyPI does not yet list both verified files. Retry verification.")


if __name__ == "__main__":
    stage_or_verify_files(os.environ["VERSION"], stage=sys.argv[1] == "stage")
