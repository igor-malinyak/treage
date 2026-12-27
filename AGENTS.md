## Agent skills

### Issue tracker

Issues and specifications are tracked in GitHub Issues.
See `docs/agents/issue-tracker.md`.

### Triage labels

Use the standard triage labels.
See `docs/agents/triage-labels.md`.

### Domain docs

This is a single-context project with a root `CONTEXT.md`
and architecture decision records in `docs/adr/`.
See `docs/agents/domain.md`.

### Python

Before writing or reviewing Python, read [Python conventions](docs/agents/python.md).

## Commits

- Start the subject with the GitHub issue number, as in `#42 add device detection`.
  Technical changes without an issue may omit the prefix.
- Use the English imperative with a lowercase verb and no final period.
- Keep the subject within 72 characters, including the prefix.
- Make one logical change per commit. Add a body when useful.
- When a commit completes an issue, put `Closes #42` in the body.
