# Releasing

Releases go to PyPI from GitHub Actions (`.github/workflows/release.yml`) with
[trusted publishing](https://docs.pypi.org/trusted-publishers/): no PyPI token is stored in the repository.

## One-time setup (a maintainer, about 5 minutes)

1. Sign in at https://pypi.org (create an account and turn on two-factor authentication if needed).
2. Open https://pypi.org/manage/account/publishing/ and, under **Add a new pending publisher**, choose
   **GitHub** and enter:
   - PyPI Project Name: `openresolve`
   - Owner: `PawanPatil19`
   - Repository name: `openresolve`
   - Workflow name: `release.yml`
   - Environment name: `pypi`
3. In GitHub, open the repository's **Settings → Environments → New environment**, name it `pypi`, and
   (recommended) add yourself as a required reviewer so every publish waits for your approval.

A pending publisher does not reserve the name; the first successful publish does. Publish soon after setup.

## Each release

1. Set `__version__` in `openresolve/_version.py` (for example `0.1.0a1`) in a PR, and merge it.
2. Create a GitHub release with tag `v<version>` (for example `v0.1.0a1`) from `main` and publish it.
3. The `release` workflow checks the tag matches the version, builds the sdist and wheel, smoke-tests the
   installed wheel, and publishes to PyPI.
