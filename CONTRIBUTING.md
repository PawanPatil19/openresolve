# Contributing

`main` is a protected branch: nobody pushes to it directly. Every feature or bug fix lands through a pull request.

## Workflow

1. **Branch** from an up-to-date `main` (`feat/...`, `fix/...`, `docs/...`, `ci/...`).
2. **Open a PR** against `main` and fill in the template (summary, changes, testing, review notes).
3. **Review**: at least one approving review is required before merging.
4. **CI green**: the `CI` workflow must pass. It runs `ruff check .` (lint), `mypy` (typecheck) and
   `pytest` on Python 3.11, 3.12 and 3.13; branch protection requires the aggregate `ci-ok` check.
5. **Merge** once approved and green. Keep the branch up to date with `main` if asked.

## Local checks

```sh
pip install -e ".[server,dev]"
make check   # ruff check . && mypy && python -m pytest -q
```

Run these before pushing; they are exactly what CI runs.
