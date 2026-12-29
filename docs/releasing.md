# Releasing Treage

## Update runtime dependencies

Edit direct requirements in `requirements.in`. From the repository root,
regenerate `requirements.txt` using the
[uv](https://docs.astral.sh/uv/getting-started/installation/) version
specified in [Commit checks](../.github/workflows/commit-checks.yml).

```sh
uv pip compile requirements.in --universal --python-version 3.11 --no-strip-extras -o requirements.txt
```

The command keeps compatible pins. Append `--upgrade-package trezor`
to update one package or `--upgrade` to refresh all packages. Review the
versions and platform markers in `requirements.txt` and commit the changes
together. Setuptools reads this file into the package metadata.

**Commit checks** repeat the command without upgrades and reject changes
to the generated file. Both candidate and stable builds require this check.
