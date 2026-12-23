# MISP Guard - Life-Cycle Support (ALC_CMC.2, ALC_CMS.2, ALC_DEL.1)

| | |
|-|-|
| **Document** | Life-Cycle Support (ALC_CMC.2, ALC_CMS.2, ALC_DEL.1) |
| **Evaluation** | [Common Criteria EAL 2 Evaluation](README.md), document version 2.0 |
| **Target of Evaluation** | MISP Guard v2.0 |
| **Date** | 2026-12-23 |
| **Author** | CIRCL - Computer Incident Response Center Luxembourg (developer of the TOE) |

## 1. Configuration Management Capabilities (ALC_CMC.2)
- The TOE is developed in the Git repository https://github.com/MISP/misp-guard. Every change is a commit, and changes are integrated through pull requests in the `main` branch.
- Each release is uniquely identified by a signed annotated tag (`vX.Y` or `vX.Y.Z`) and the corresponding commit. The TOE of this evaluation is identified by the tag `v2.0`.
- The version of the evaluation documents and the TOE version they cover are stated in their header, and the document is part of the tagged revision.
- The automated tests are executed by the continuous integration on every push and pull request, on Python 3.12 and 3.13, with the dependencies and test tools locked in `src/requirements-dev.txt`, and a coverage job that fails when the coverage of `src/mispguard.py`, lines and branches together, is below 85 %. The repository rules require reviewed pull requests and signed commits.

## 2. Configuration Management Scope (ALC_CMS.2)

| Configuration item | Location |
|-|-|
| TOE implementation | `src/mispguard.py`, `src/config.schema.json`, `src/logging.yaml`, `src/config.json.dist` |
| Dependencies list | `src/requirements.in` and the lock file with hashes `src/requirements.txt`, evaluated versions in [ST.md](ST.md) Section 3.1 |
| Tests | `src/test/` |
| Continuous integration | `.github/workflows/test.yml` |
| Guidance | `README.md`, [AGD_PRE.md](AGD_PRE.md), [AGD_OPE.md](AGD_OPE.md) |
| Security flaw reporting policy | `SECURITY.md` |
| Evaluation evidence | `docs/eal2/`, `docs/eal4/`, `docs/img/` |

The dependencies are maintained by third parties and are not under the configuration management of the TOE; their exact versions and the hashes of their distribution files are under configuration management in `src/requirements.txt`.

## 3. Delivery (ALC_DEL.1)
- The TOE is delivered from the GitHub repository over HTTPS. The release is the content of the repository at the tag `v2.0`.
- The release tags are signed with OpenPGP. The tag `v2.0` must be verified before installation:
  ```
  $ git clone https://github.com/MISP/misp-guard.git
  $ cd misp-guard
  $ git tag -v v2.0
  $ git checkout v2.0
  ```
  `git tag -v` must report a good signature from the key with the fingerprint `3404 0B06 55C2 EE04 2E28 2B80 DE5C 0DBA 3814 F9B1`, obtained from a trusted source, otherwise the delivery must not be used.
- Container images published by other projects are not part of the delivery of the TOE.

## 4. Security Flaw Reporting
Security vulnerabilities are reported to CIRCL, encrypted with the key published in `SECURITY.md`, and not through public issues. Confirmed vulnerabilities are fixed in a new release, a CVE is requested even for minor issues, and the fixes are listed in the release notes and in [AVA.md](AVA.md) Section 2. This is not a claim of ALC_FLR, which is not part of EAL 2.
