# MISP Guard - Life-Cycle Support (ALC_CMC.4, ALC_CMS.4, ALC_DEL.1, ALC_DVS.1, ALC_LCD.1, ALC_TAT.1, ALC_FLR.2)

| | |
|-|-|
| **Document** | Life-Cycle Support (ALC_CMC.4, ALC_CMS.4, ALC_DEL.1, ALC_DVS.1, ALC_LCD.1, ALC_TAT.1, ALC_FLR.2) |
| **Evaluation** | [Common Criteria EAL 4 developer evidence](README.md), document version 1.0 (draft) |
| **Target of Evaluation** | MISP Guard v2.0 |
| **Date** | 2026-12-23 |
| **Author** | CIRCL - Computer Incident Response Center Luxembourg (developer of the TOE) |

This document describes the life-cycle of MISP Guard: configuration management (ALC_CMC.4, ALC_CMS.4), delivery (ALC_DEL.1), development security (ALC_DVS.1), life-cycle model (ALC_LCD.1), tools and techniques (ALC_TAT.1) and flaw remediation (ALC_FLR.2). It distinguishes the procedures **in place**, verifiable in the repository, from the procedures **to be put in place** before the evaluation; the latter are marked as such and summarised in Section 8. Statements that only the developer organisation can confirm are marked `[TO CONFIRM: ...]`.

## 1. Configuration Management Capabilities (ALC_CMC.4)

### 1.1. Configuration Management System
The configuration management (CM) system is Git, with the repository https://github.com/MISP/misp-guard hosted on GitHub as the reference repository. GitHub also provides the pull requests (change review records), the continuous integration (GitHub Actions) and the code scanning (CodeQL). Security flaws are tracked in the internal issue tracker of CIRCL (Section 7).

### 1.2. Unique Identification
- **TOE**: each release is identified by a signed annotated tag `vX.Y` or `vX.Y.Z` and the commit it points to. The evaluated TOE is MISP Guard v2.0, tag `v2.0`, whose `src/` tree is `a430f4dec6415e4319e186de87cee0c653f1083d` ([TO CONFIRM: commit of tag `v2.0`], recorded after the tag, Section 1.7).
- **Configuration items**: each configuration item (Section 2) is identified by its path in the repository and the commit of the tag; Git identifies the content of every file by its hash, so two different contents cannot have the same identification.
- **Evidence**: each document of `docs/eal4/` states its version and date in its header and is identified, like the TOE, by its path and the commit.
- **Dependencies**: each third party package is identified by its name, version and the SHA-256 hashes of its distribution files in `src/requirements.txt`.

### 1.3. Configuration Management Plan
1. All changes to configuration items are made in a branch and integrated in `main` through a pull request; direct pushes to `main` are not allowed (see Section 1.5 for the enforcement).
2. The pull request states the purpose of the change and references the issue or the flaw it addresses.
3. The pull request is accepted according to the acceptance procedure of Section 1.4.
4. A release is prepared by updating the version references (documents, release notes), running the acceptance procedure on the release commit, and creating a tag signed with the release key (Sections 1.7 and 3).
5. The dependencies are only changed by editing `src/requirements.in` and regenerating `src/requirements.txt` with the command recorded in its header; the change of a dependency is a change of a configuration item and follows the same procedure.
6. The evaluation evidence is updated in the same pull request as the change of the TSF that affects it.

### 1.4. Acceptance Procedures
A change is accepted in `main` only when:
- the automated tests pass in the continuous integration on every supported Python version (`.github/workflows/test.yml`);
- the change has been reviewed and approved by a maintainer **other than its author**; for a change of `src/mispguard.py`, `src/config.schema.json`, `src/requirements.*` or `.github/`, the review covers its impact on the security functions and on the evidence of `docs/eal4/`;
- the evidence affected by the change is updated.

A release is accepted when, in addition, the test evidence is regenerated on the release candidate and archived under `docs/eal4/evidence/<version>/` ([ATE.md](ATE.md) Section 4), and the tag is signed.

### 1.5. Authorisation of Changes and Automation
Write access to the repository is limited to the maintainers of the MISP project and is only granted through the team `misp-guard-maintainers` of the `MISP` GitHub organisation, which is also the code owner of the repository (`.github/CODEOWNERS`): the project lead at CIRCL approves every addition to and removal from the team, the membership is reviewed yearly, and a member's access is removed when they leave the project. The list of the accounts with write access at the date of the evaluation is provided to the evaluation facility. Two-factor authentication is enforced for all the members of the `MISP` GitHub organisation.

**Repository rules**: the ruleset `protected-main` of the repository is active on the default branch (`main`) and enforces:

| Control | Rule |
|-|-|
| No deletion of the branch, no force push | `deletion`, `non_fast_forward` |
| Changes only through pull requests, with at least one approving review, approval of the code owners, approval of the most recent push by a person other than its author, dismissal of the approvals when new commits are pushed, and resolution of the review threads | `pull_request` |
| Signed commits | `required_signatures` |
| No CodeQL alert of severity error, nor security alert of severity high or higher (CodeQL default setup, Python and GitHub Actions) | `code_scanning` |
| No code quality finding of severity error | `code_quality` |
| The tests on every supported Python version, the coverage of the TSF and the lint checks pass, on a branch up to date with `main` | `required_status_checks` with the checks `tests (3.12)`, `tests (3.13)` and `coverage` of `.github/workflows/test.yml` and `ruff` of `.github/workflows/lint.yml` |
| Line coverage of at least 85 %, dropping by at most 1 point | `code_coverage` |

The coverage check fails when the coverage of `src/mispguard.py` by the test suite, lines and branches together, is below the threshold of `src/.coveragerc` (85 %; 99.6 % on 2026-12-23). Nobody can bypass the ruleset (no bypass actor).

**Release tags**: the ruleset `release-tags` is active on all the tags of the repository and restricts their creation, update, deletion and force push (`creation`, `update`, `deletion`, `non_fast_forward`). Only the release managers, the GitHub users `adulau` and `righel`, members of `misp-guard-maintainers`, are bypass actors: no other account, including the administrators of the repository, can create, move or delete a release tag. GitHub does not verify tag signatures; the signature of a release tag is verified as part of the delivery procedure (Section 3), and the tagged commit is a signed commit of `main` (`protected-main`).

**Remaining settings**:

| Control | State on 2026-12-15 | Required before the evaluation |
|-|-|-|
| Code owners | `.github/CODEOWNERS` assigns every file, and explicitly the TSF, its configuration, the CI and quality gates, the EAL 4 evidence and `SECURITY.md`, to the team `misp-guard-maintainers` (4 members, write access to the repository); the file is not yet on `main` | `.github/CODEOWNERS` merged into the default branch. |
| Access through the team | The 7 collaborators of the repository have the admin role | Write access only through `misp-guard-maintainers`; admin role limited to the persons administering the repository settings. |

The automated measures (branch rules, required reviews and checks) ensure that only reviewed and tested changes reach `main`; the CM records of Section 1.6 show that they were applied.

### 1.6. Configuration Management Records
- The Git history records, for every change, its author, date and content.
- The pull requests record the review, the approvals and the results of the continuous integration.
- The signed tags record the releases and their approval by the release manager.
- These records are kept for the lifetime of the repository. The Git history is mirrored to CIRCL's internal Forgejo instance and backed up on CIRCL infrastructure; the pull requests, reviews and comments are only kept by GitHub, and a scheduled export of them (e.g. a GitHub migration archive) is to be added to the backup (Section 8).

### 1.7. Identification of a Release in the Evidence
A commit cannot contain its own hash: the commit of a release tag is therefore never written in the tagged revision. A release is identified in the evidence as follows:
1. Before the tag, the evidence records the Git tree of `src/` (`git rev-parse HEAD:src`) and the SHA-256 hashes of the TSF files ([ADV_IMP.md](ADV_IMP.md) Section 3.2). They depend only on the content of the files, not on the commit nor on `docs/`, so they stay valid when the pull request is squash-merged, as long as `src/` is unchanged. For v2.0: `a430f4dec6415e4319e186de87cee0c653f1083d`.
2. After the merge into `main`, `git rev-parse main:src` must give the recorded tree. The acceptance procedure of a release (Section 1.4) runs on that commit: tests on every supported Python version, coverage, and the test evidence archived under `docs/eal4/evidence/<version>/`, which refers to the tree.
3. The tag is created on that commit and signed with the release key (`git tag -s v2.0 -m "MISP Guard v2.0"`); the `release-tags` ruleset prevents it from being moved or deleted (Section 1.5).
4. A follow-up commit on `main` records the commit of the tag in the evidence (this document Section 1.2, [ST.md](ST.md) Section 1.2, [ADV_IMP.md](ADV_IMP.md) Section 3.2) and the links to the continuous integration runs of that commit, and replaces the `[TO CONFIRM]` markers that depend on the tag ([ATE.md](ATE.md) Sections 2.3 and 4) by the results obtained on it. After it, the only marker left in the evidence delivered to the ITSEF is the evaluation scheme of [ST.md](ST.md), until it is selected. It does not change the guidance (README, AGD), whose delivered version is the one of the tag.
5. That commit may be tagged with a signed tag `v2.0-eval-<n>`, identifying the version of the evaluation documents delivered to the ITSEF independently of the TOE tag; each later revision of the documents gets the next `<n>`.

In the revision of the tag, the documents therefore still mark the commit of the tag as `[TO CONFIRM: ...]`; the TOE is identified there by its tag, the tree of `src/` and the hashes.

## 2. Configuration Management Scope (ALC_CMS.4)

| ID | Configuration item | Location | Category |
|-|-|-|-|
| CI-1 | TSF implementation | `src/mispguard.py` | TOE implementation representation |
| CI-2 | Configuration schema | `src/config.schema.json` | TOE implementation representation |
| CI-3 | Logging configuration | `src/logging.yaml` | TOE implementation representation |
| CI-4 | Sample configuration | `src/config.json.dist` | Part of the TOE |
| CI-5 | Direct dependencies | `src/requirements.in` | Part of the TOE |
| CI-6 | Locked dependencies with hashes | `src/requirements.txt` | Part of the TOE, development tool input |
| CI-7 | Tests and fixtures | `src/test/` | Evaluation evidence (ATE) |
| CI-8 | Continuous integration | `.github/workflows/test.yml`, `.github/workflows/lint.yml` | Development tool configuration |
| CI-21 | Test tools, locked with hashes | `src/requirements-dev.in`, `src/requirements-dev.txt` | Development tool configuration |
| CI-22 | Coverage configuration | `src/.coveragerc` | Development tool configuration |
| CI-23 | Formatter and linter configuration | `ruff.toml` | Development tool configuration |
| CI-24 | Code owners | `.github/CODEOWNERS` | Development tool configuration |
| CI-9 | Installation guidance | `README.md` | Guidance |
| CI-10 | Preparative procedures | `docs/eal4/AGD_PRE.md` | Guidance, evaluation evidence |
| CI-11 | Operational guidance | `docs/eal4/AGD_OPE.md` | Guidance, evaluation evidence |
| CI-12 | Security Target | `docs/eal4/ST.md` | Evaluation evidence |
| CI-13 | Development evidence | `docs/eal4/ADV_ARC.md`, `ADV_FSP.md`, `ADV_TDS.md`, `ADV_IMP.md` | Evaluation evidence |
| CI-14 | Life-cycle evidence | `docs/eal4/ALC.md` | Evaluation evidence |
| CI-15 | Test evidence | `docs/eal4/ATE.md` | Evaluation evidence |
| CI-16 | Vulnerability analysis input | `docs/eal4/AVA.md` | Evaluation evidence |
| CI-17 | Security flaw reporting policy | `SECURITY.md` | Flaw remediation |
| CI-18 | Security flaw reports | Internal issue tracker of CIRCL (Section 7) | Security flaw reports |
| CI-19 | Figures | `docs/img/` | Evaluation evidence |
| CI-20 | License | `LICENSE.md` | Part of the TOE |

The third party dependencies (mitmproxy, jsonschema, PyYAML, watchdog and their own dependencies) are developed outside the TOE's configuration management. Their exact versions and the hashes of their distribution files are configuration items (CI-6), so a different distribution file cannot be installed without a change of a configuration item.

The development tools are identified in Section 6.

## 3. Delivery (ALC_DEL.1)
- The TOE is delivered from the GitHub repository over HTTPS. The release is the content of the repository at the tag `v2.0`.
- The release tags are signed with OpenPGP. The tag `v2.0` must be verified before installation:
  ```
  $ git clone https://github.com/MISP/misp-guard.git
  $ cd misp-guard
  $ git tag -v v2.0
  $ git checkout v2.0
  ```
  `git tag -v` must report a good signature from the key with the fingerprint `3404 0B06 55C2 EE04 2E28 2B80 DE5C 0DBA 3814 F9B1`, obtained from a trusted source, otherwise the delivery must not be used. The same key signed `v1.4` and signs `v2.0`. The fingerprint is to be published on the CIRCL website, independently of the repository (Section 8).
- The dependencies are delivered by the Python Package Index; their integrity is verified by `pip` against the hashes of `src/requirements.txt`, which is itself part of the verified tag.
- Container images published by other projects are not part of the delivery of the TOE.

## 4. Development Security (ALC_DVS.1)

The development environment consists of the workstations of the developers, the GitHub repository and organisation, and the GitHub Actions runners. The TOE is open source: its confidentiality is not a security objective; the integrity of the configuration items and of the release key is.

| Measure | Description |
|-|-|
| Physical | Development is performed at the premises of CIRCL and from the workstations of the developers. Access to the premises is controlled (badges or keys) and visitors are escorted. The workstations use full disk encryption and an automatic screen lock protected by a password after inactivity. |
| Procedural | Changes only through reviewed pull requests (Section 1); release tags only by the release managers (`adulau`, `righel`; enforced by the ruleset `release-tags`, Section 1.5); the release key is kept in the GnuPG keyring of the release manager's workstation and only used to sign the tags. Moving it to a hardware token (smartcard) is recommended, so that the private key cannot be copied from the workstation. |
| Personnel | Write access is granted to maintainers of the MISP project employed by or contracted with CIRCL, who are bound by the confidentiality clauses of their employment contract or by a non-disclosure agreement. Access is revoked when a person leaves the project. |
| Logical | Two-factor authentication enforced for the members of the `MISP` GitHub organisation; signed commits, reviewed pull requests and required checks (Section 1.5); the continuous integration has no secret and only reads the repository (`permissions: contents: read`). |
| Third party code | Dependencies only installed from the locked hashes; dependency updates reviewed as changes of CI-5/CI-6. |
| Flaw reports | Confidential handling of unpublished vulnerabilities (Section 7). |

The evaluator can verify these measures during a site visit or through evidence provided by CIRCL.

## 5. Life-Cycle Definition (ALC_LCD.1)

MISP Guard follows a continuous open source development model, with the following phases:

| Phase | Activities | Controls |
|-|-|-|
| Requirements | Requests and issues from the users and the MISP community, security requirements from the Security Target. | Issues on GitHub; security relevant requests assessed against the ST. |
| Design and implementation | Changes in branches, design changes reflected in `docs/eal4/ADV_*.md`. | CM plan (Section 1.3). |
| Review and testing | Code review, automated tests, update of the test evidence. | Acceptance procedure (Section 1.4). |
| Release | Version update, release notes, signed tag. | Section 1.3 step 4, Section 3. |
| Delivery and installation | Verification of the tag and installation of the locked dependencies by the user. | Section 3, [AGD_PRE.md](AGD_PRE.md). |
| Maintenance | Bug fixes and flaw remediation on the latest release. | Section 7. |
| End of support | A release is no longer supported once a newer release is published (`SECURITY.md`). | Users upgrade to the latest release. |

The model is adequate for the TOE because each change, whatever its origin, passes through the same reviewed and tested integration path before it can be part of a signed release, and every release can be verified by its users.

## 6. Tools and Techniques (ALC_TAT.1)

| Tool | Version | Use | Definition of its options and conventions |
|-|-|-|-|
| Python | 3.12 (3.13 tested by the continuous integration) | Implementation language and runtime of the TSF | The Python Language Reference of the version; no implementation dependent options are used. |
| mitmproxy addon API | 12.1.1 | Hooks invoked by mitmproxy | mitmproxy documentation of the version. |
| JSON Schema | Draft 2020-12, through jsonschema 4.24.0 | Definition and validation of the configuration | JSON Schema specification, Draft 2020-12. |
| pip-tools (`pip-compile`) | 7.7.0 | Generation of `src/requirements.txt` | Command recorded in the header of `src/requirements.txt`. |
| pip | as provided with Python 3.12 | Installation of the dependencies, hash verification | Hash checking mode, enabled by the hashes of the lock file. |
| pytest, pytest-asyncio | 8.4.1, 1.0.0 | Execution of the tests | [ATE.md](ATE.md). |
| pytest-cov, coverage | 7.1.0, 7.18.0 | Measurement and enforcement of the test coverage | `src/.coveragerc`. |
| Ruff | 0.17.7 | Formatting and static checks (`ruff format`, `ruff check`) | `ruff.toml`; Ruff documentation. |
| CodeQL | as provided by GitHub code scanning | Static analysis of the code, required by the repository rules | GitHub documentation. |
| Git, GnuPG | 2.43.0, 2.4.4 (release manager's workstation, Ubuntu 24.04 packages) | Configuration management, signature of the commits and tags | Git and GnuPG documentation. |

The TSF is written in Python without generated code. Coding conventions: the code is formatted with the Ruff formatter (PEP 8 compatible) and checked with the Ruff linter, with the rules of `ruff.toml`: `E4`, `E7`, `E9` (pycodestyle errors), `F` (pyflakes), `I` (import order), `W` (warnings) and `S` (flake8-bandit security checks; `S101`, `assert`, allowed in the tests). The `lint` workflow fails on any finding or formatting difference ([ADV_IMP.md](ADV_IMP.md) Section 4.2). The test tools are pinned, with the runtime dependencies, in `src/requirements-dev.txt` (generated from `src/requirements-dev.in`, with hashes); the continuous integration installs that file. The GitHub Actions used by the workflows are pinned to commit SHAs, with the release tag in a comment.

## 7. Flaw Remediation (ALC_FLR.2)

### 7.1. Reporting by the Users
The users report security flaws as described in `SECURITY.md`: to CIRCL, encrypted with the published key, not through public issues. `SECURITY.md` is part of the delivered TOE and is referenced by the guidance.

### 7.2. Handling of the Reports
1. **Registration**: every report is acknowledged to the reporter and registered in the internal issue tracker of CIRCL, which records its description, its status, the corrective action and its history, and restricts access to the persons handling it. The tracker and the retention of its records are presented to the evaluation facility directly; they are not described in this public document.
2. **Analysis**: the maintainers reproduce the flaw, assess its impact on the security functions of the ST, and determine the affected releases.
3. **Correction**: the correction is developed without disclosing the flaw before the release (e.g. in a private fork or a GitHub private security advisory), reviewed and tested according to Section 1.4, and released as a new signed release. CIRCL usually fixes confirmed security vulnerabilities in less than 48 hours, followed by a release within the following days (`SECURITY.md`).
4. **CVE**: a CVE is requested for every flaw with a suspected security impact, even minor.
5. **Publication**: the advisory is published with the release, describing the flaw, the affected and fixed releases, the corrective action for the users (upgrade, configuration change, workaround), and the credit to the reporter if they wish to be acknowledged.
6. **Closure**: the advisory is closed when the release is published; the record is kept.

Every registered flaw is therefore tracked until a corrective action is published, and its status is known at any time.

### 7.3. Information of the Users
The users are informed of the corrective actions through the security advisories and the release notes published on GitHub, the news of the CIRCL and MISP project websites, and the MISP project blog and social media. Users can register to receive them by watching the releases and the security advisories of the repository on GitHub ("Watch" > "Custom" > "Releases" and "Security alerts"), or through the RSS feeds of the releases and of the MISP project blog.

## 8. Items to Put in Place Before the Evaluation

| Item | Section |
|-|-|
| `.github/CODEOWNERS` merged into `main`. | 1.5 |
| Write access only through the team `misp-guard-maintainers`, admin role limited; list of its members for the ITSEF. | 1.5 |
| Scheduled export of the pull requests, reviews and comments into the CIRCL backup. | 1.6 |
| Commit of the tag `v2.0` recorded by the follow-up commit after the tag; publication of the release key fingerprint on the CIRCL website. | 1.2, 1.7, 3 |
| Evidence of the development security measures for the ITSEF; release key on a hardware token (recommended). | 4 |
