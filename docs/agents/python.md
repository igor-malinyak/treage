# Python conventions

Keep Treage small enough to review in one sitting. Preserve readability,
error handling and safety checks even when they take a few more lines.

## Code

- Follow [PEP 8](https://peps.python.org/pep-0008/) and let Ruff format
  the code. Use four spaces, double quotes and an 88-character line target.
- Use names from `CONTEXT.md`. Use `snake_case` for functions and variables,
  `UPPER_CASE` for constants and `camelCase` for JSON fields.
- Annotate function parameters and return types, including `-> None`.
  Leave implicit `self` and `cls` unannotated.
- Prefer one parameter per line in multiline function signatures.
  Closely related parameters may share a line.
- Prefer small functions and straightforward control flow. Introduce a class,
  abstraction or dependency only when it simplifies a concrete use case.
- Make the flow of secret data easy to trace. Keep secrets out of command
  arguments, environment variables, temporary files and diagnostics.
- Catch specific exceptions. Explain which operation failed and what the
  user can do next. Preserve the original error without exposing secrets.

## Documentation

- Use [PEP 257](https://peps.python.org/pep-0257/) docstrings for public API
  contracts. Describe inputs, results, side effects, failure modes and
  preconditions where relevant. Include details the signature cannot express,
  such as whether a value is raw bytes or hexadecimal text.
- Keep decision history in project documentation. Add an inline comment
  only when a non-obvious constraint or piece of logic needs explanation.
  Explain the reason only if a reader cannot infer it from the code.
  Never narrate routine steps.

## Checks

Ruff checks formatting, imports and annotation coverage.
[ty](https://docs.astral.sh/ty/) checks type compatibility.
Both tools are development dependencies only.

Run these checks from the repository root before committing Python changes.

```sh
ruff check .
ruff format --check .
ty check .
```
