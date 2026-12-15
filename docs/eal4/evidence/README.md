# Test Evidence

This directory archives the developer test evidence of each release of MISP Guard ([ATE.md](../ATE.md) Section 4), one directory per release:

```
docs/eal4/evidence/<version>/
    pytest.txt      complete output of `python -m pytest -v -p no:cacheprovider`, run from `src/`
    coverage.txt    output of `python -m pytest -p no:cacheprovider --cov`, run from `src/`
    runs.md         commit tested, platform, and identifiers of the GitHub Actions runs of the
                    workflows `test` and `lint` on that commit
```

## Procedure

1. On the release candidate, with a clean working tree, install the locked tools and run the suite from `src/`:
   ```
   $ python3.12 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
   $ .venv/bin/python -m pytest -v -p no:cacheprovider > ../docs/eal4/evidence/<version>/pytest.txt
   $ .venv/bin/python -m pytest -p no:cacheprovider --cov > ../docs/eal4/evidence/<version>/coverage.txt
   ```
   Replace the local paths of the output by a neutral path (e.g. `/home/user/misp-guard`).
2. Record in `runs.md` the commit tested (`git rev-parse HEAD`), the platform, and the identifiers of the `test` and `lint` workflow runs of that commit.
3. Commit the evidence. The commit only adds files under `docs/`, so the TSF files of the tagged commit are identical to the ones tested; check it before tagging:
   ```
   $ git diff --exit-code <tested commit> HEAD -- src/
   ```
4. Tag that commit (signed tag, [ALC.md](../ALC.md) Section 3).
