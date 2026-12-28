# Issue tracker

Issues and specifications live in GitHub Issues.
Use the `gh` CLI for all operations.

Infer the repository from the Git remote.

## Operations

- Create issues with `gh issue create`.
- Read issues with `gh issue view <number> --comments`.
- List issues with `gh issue list`.
- Comment with `gh issue comment`.
- Manage labels with `gh issue edit`.
- Close issues with `gh issue close`.

Before closing an implementation issue, verify each acceptance
criterion against the implementation and update the checklist in
the issue body with `gh issue edit`. Check only the criteria you
have verified.

When a skill requests publishing to the issue tracker,
create a GitHub issue.

When a skill requests fetching a ticket, read the issue
including its comments and labels.

## Parent references

Use GitHub sub-issues to link each child to its parent. Start the
child issue body with a `Parent` section as shown below. Put only
the parent reference in a list item so GitHub shows its current
title and status automatically.

```markdown
## Parent

- #1
```

## Pull requests

PRs as a request surface: no.

## Wayfinding

Use a GitHub issue labelled `wayfinder:map` as the map.
Link child tickets using GitHub sub-issues.

Use native GitHub issue dependencies for blocking
relationships. Fall back to a `Blocked by:` line
when native dependencies are unavailable.

Select the first open, unblocked, unassigned child
in map order. Assign it before starting work.

Record the answer in a comment, close the issue,
and update the map with a summary and a link.
