# Test Evidence

This directory archives the developer test evidence of each release of MISP Guard ([ATE.md](../ATE.md) Section 4), one directory per release:

```
docs/eal4/evidence/<version>/
    pytest.txt      complete output of `python -m pytest -v -p no:cacheprovider`, run from `src/`
    coverage.txt    output of `python -m pytest -p no:cacheprovider --cov`, run from `src/`
    runs.md         commit tested, tree of `src/`, platform, and identifiers of the GitHub
                    Actions runs of the workflows `test` and `lint` on that commit
    ate_ind/        results of the independent testing of the evaluation facility (ATE_IND.2),
                    among them the TLS interception and certificate handling, when available
```

## Procedure

1. On the release candidate, with a clean working tree, install the locked tools and run the suite from `src/`:
   ```
   $ python3.12 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
   $ .venv/bin/python -m pytest -v -p no:cacheprovider > ../docs/eal4/evidence/<version>/pytest.txt
   $ .venv/bin/python -m pytest -p no:cacheprovider --cov > ../docs/eal4/evidence/<version>/coverage.txt
   ```
   Replace the local paths of the output by a neutral path (e.g. `/home/user/misp-guard`).
2. Record in `runs.md` the commit tested (`git rev-parse HEAD`), the tree of `src/` (`git rev-parse HEAD:src`), the platform, and the identifiers of the `test` and `lint` workflow runs of that commit. The tree must be the one identified in [ST.md](../ST.md) Section 1.2 and [ALC.md](../ALC.md) Section 1.7: the evidence then corresponds to the release candidate evaluated.
3. Commit the evidence. The commit only adds files under `docs/`, so the TSF files of the tagged commit are identical to the ones tested; check it before tagging:
   ```
   $ git diff --exit-code <tested commit> HEAD -- src/
   ```
4. Tag that commit (signed tag, [ALC.md](../ALC.md) Section 3).
