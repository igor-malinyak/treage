# Releasing Treage

**Create release candidate** and **Release** run manually from `main` and
share one queue. Contributors with write access can create candidates.
Only the owner can run **Release**.

## Repository settings

- Protect `v*` from updates and deletion. Enable immutable releases.
- Require a PR and successful **Commit checks** on Python 3.11 and the
  latest stable Python 3 before merging into `main`. Require owner review
  through [CODEOWNERS](../.github/CODEOWNERS) with a PR-only review bypass
  for the owner. Protect against force pushes and deletion separately.
- Restrict `release.yml` to the owner and the `release` environment to `main`.
- Install the private **Treage release app** only on this repository with
  Contents read and write access. Allow it to bypass the PR, review and
  check rules for version bumps. Keep its client ID in `RELEASE_APP_CLIENT_ID`
  and PEM key in the `RELEASE_APP_PRIVATE_KEY` secret in `release`.
  Anyone with that key could write to `main`.
- Register a [Trusted Publisher](https://docs.pypi.org/trusted-publishers/)
  on PyPI for `treage`, repository `igor-malinyak/treage`, workflow
  `release.yml` and environment `release`. Use a pending publisher for
  the first upload.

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

## Create and review a release candidate

1. Check the commit and version in `src/treage.py`. Run **Create release
   candidate**. It selects the next RC tag and prepares a draft prerelease.
2. Review the Actions summary, package checks, dependency audits and CodeQL
   findings. Candidate packages stay in Actions.
3. Run Codex Security in the cloud or locally on that exact SHA using the
   [threat model](security/threat-model.md). The owner reviews the scope,
   commit and findings and decides whether to release the candidate.
4. If rejected, leave the draft without attachments. Merge fixes through
   a PR, create a new candidate and repeat the review for its SHA.
5. If approved, the owner checks that the three files below are safe to
   publish and attaches only these original, unmodified files to the draft.
   Keep the full bundle private.
   - `report.md`
   - `scan-manifest.json`
   - `findings.json`
6. Keep the generated first line and publish as a **pre-release**.
   Attachments become immutable. You can still edit the description.

## Release

Add release notes to the prerelease description before running **Release**.
Describe user-visible changes, prerequisites and verified compatibility.

Select the reviewed RC tag in **Release** and run it to approve publication.
Before tagging, the workflow verifies the candidate run and immutable
prerelease. It checks the owner uploaded all three nonempty files and
verifies their SHA-256 digests. The manifest must show a completed scan of
the candidate SHA and list the SHA-256 digest of `findings.json`. The owner
assesses the number and severity of findings.

The workflow tags the reviewed commit, repeats release checks, publishes
to PyPI and verifies installs with pip, pipx and uv. The GitHub Release
includes both packages and the same three files with `codex-security-`
prefixed to each filename. The **Security review** section links to all
three under OpenAI Codex Security. The workflow then increments the patch
version on `main` if still current.

## Resume a failed release

Fix the reported problem and choose **Re-run all jobs**. The workflow
reuses matching tags and files and uploads missing files. Investigate
digest conflicts before retrying. Never move a tag or overwrite a published
file. If the description changed, review it again before restarting.
