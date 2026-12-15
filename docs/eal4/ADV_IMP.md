# MISP Guard - Implementation Representation (ADV_IMP.1)

| | |
|-|-|
| **Document name** | Implementation Representation (ADV_IMP.1 Implementation representation of the TSF) |
| **TOE** | MISP Guard v1.5 |
| **Document version** | 1.0 (draft) |
| **Date** | 2026-12-15 |
| **Author** | CIRCL |

## 1. Introduction

This document is the developer evidence for the assurance component ADV_IMP.1 "Implementation representation of the TSF" of CC:2022 Part 3, evaluated according to the CEM:2022. It:

- identifies the implementation representation of the TSF and distinguishes it from the other files of the repository (Section 2);
- describes how the evaluator obtains it and verifies that it corresponds to the evaluated version (Section 3);
- states the implementation language, the coding conventions and the boundary with third-party code (Sections 4 and 5);
- maps the modules of the TOE design (ADV_TDS.md) to their location in the source code (Section 6);
- suggests a sample of the implementation for the evaluator's examination (Section 7).

The TSF is implemented in Python source code, which is directly the implementation representation: it is the form in which the developer writes the TSF and the form in which it is executed by the Python interpreter. There is no compilation step, no generated code and no intermediate representation under the control of the developer.

## 2. Identification of the Implementation Representation

### 2.1. TSF Implementation Files

The implementation representation of the TSF consists of the following files of the repository at the tag `v1.5`. The line counts are those of the current HEAD of the development branch and must be confirmed at the tag.

| File | Lines | Role |
|-|-|-|
| `src/mispguard.py` | 1644 | The whole TSF: the mitmproxy addon `MispGuard` and the helpers `sanitize_log_input`, `SafeFormatter`, `ForbiddenException`, `ConfigWatcher`, `fail_closed` and `MISPHTTPFlow`. All the 90 modules of ADV_TDS.md are in this file. |
| `src/config.schema.json` | 320 | JSON schema (declared draft-07) against which the configuration file (TSFI-2) is validated by `configure` before use. It defines the structure, the types, the required elements (including `allowlist.urls`, `allowlist.domains` and `compartments_rules.can_reach`), the identifier patterns (`^[a-z0-9_]+$`) of the instances, feeds and compartments, with `additionalProperties: false` so that no other identifier is accepted, the formats (`uri` for the allowlisted urls and the feed urls, `hostname` for the allowlisted domains and the instance hosts, `ipv4`/`ipv6` for the instance addresses), the allowed distribution levels (`"0"` to `"5"`), the `allowed_tags` map (any taxonomy name as key) and the `false` default of the optional settings. It is data interpreted by the TSF and determines which configurations are accepted (FMT_SMF.1, FMT_MSA.3, FPT_FLS.1). |
| `src/logging.yaml` | 29 | Logging configuration loaded at import (module `logger`): handlers, levels, record format, log file path and rotation of the audit trail (FAU_GEN.1, TSFI-4). |

`config.schema.json` and `logging.yaml` are read from the working directory, which must be `src/` (ADV_FSP.md, TSFI-3). They are part of the implementation representation because they determine the behaviour of the TSF; their content can be modified by the administrator only for the retention settings of `logging.yaml` as described in AGD_PRE.md.

### 2.2. Other Files of the TOE (not TSF Implementation)

| File | Role | Reason it is not TSF implementation |
|-|-|-|
| `src/config.json.dist` | Sample configuration, starting point of the administrator's configuration. | Not read by the TSF; it is an example of the input of TSFI-2 (guidance). |
| `src/requirements.in` | Direct dependencies, pinned to the evaluated versions (`mitmproxy==12.1.1`, `jsonschema[format]==4.24.0`, `pyyaml==6.0.2`, `watchdog==6.0.0`). | Identifies the environment; not executed. |
| `src/requirements.txt` | Lock file of all the dependencies with their SHA-256 hashes, generated from `requirements.in` with `pip-compile --allow-unsafe --generate-hashes --no-emit-index-url --strip-extras` on Python 3.12. | Identifies the environment; not executed. It is a generated file, but it is not code. |
| `src/__init__.py` | Empty file marking `src/` as a Python package (used by the tests). | Contains no code. |
| `src/logs/.gitkeep` | Keeps the log directory in the repository. | Empty. |
| `src/.gitignore` | Files excluded from version control. | Development tooling. |
| `README.md` | Installation and usage instructions. | Guidance. |
| `SECURITY.md` | Security flaw reporting policy. | Life-cycle documentation (ALC.md). |
| `LICENSE.md` | Licence. | Legal. |
| `docs/` | Evaluation evidence (`docs/eal2/`, `docs/eal4/`, `docs/EAL4_REPORT.md`) and images (`docs/img/`). | Documentation. |
| `MISP-guard-hori-color.png` | Logo. | Not functional. |

### 2.3. Files outside the TOE

| File or directory | Role |
|-|-|
| `src/test/` (`test_misp_guard.py`, `test_config.json`, `test_push_scenarios.json`, `test_pull_scenarios.json`, `fixtures/*.json`, `__init__.py`) | Automated tests and their data (ATE.md). Not delivered as part of the TSF and not executed in operation. |
| `.github/workflows/test.yml` | Continuous integration: runs the tests with `pytest` on Python 3.12 and 3.13 with the dependencies of `src/requirements.txt`. |
| `.gitchangelog.rc` | Configuration of the changelog generation tool. |

Files present in a working copy but not under version control (e.g. `src/config.json`, `src/venv/`, `src/htmlcov/`, `src/logs/*.log`, `__pycache__/`) are not part of the implementation representation. The evaluator must only consider the files listed by `git ls-files` at the tag.

## 3. Obtaining and Verifying the Implementation Representation

### 3.1. Obtaining

The implementation representation is the content of the public Git repository https://github.com/MISP/misp-guard at the signed annotated tag `v1.5`. The evaluator obtains and verifies it as follows:

```
$ git clone https://github.com/MISP/misp-guard.git
$ cd misp-guard
$ git tag -v v1.5
$ git checkout v1.5
```

`git tag -v v1.5` must report a good OpenPGP signature from the release key, whose fingerprint is given in ALC.md (at the date of this document: `3404 0B06 55C2 EE04 2E28 2B80 DE5C 0DBA 3814 F9B1`). The key must be obtained from a trusted source. If the signature is not good, the copy must not be used.

### 3.2. Verifying the Correspondence with the Evaluated Version

1. The tag must designate the evaluated commit:
   ```
   $ git rev-parse v1.5^{commit}
   ```
   Expected value: `[TO CONFIRM: commit of tag v1.5]`.
2. The working tree must be clean and identical to the tag:
   ```
   $ git status --porcelain --untracked-files=no
   $ git diff --exit-code v1.5
   ```
   Both commands must produce no output and the second must return the exit status `0`.
3. The TSF files must be identical to the ones examined; their hashes are recorded for reference:
   ```
   $ sha256sum src/mispguard.py src/config.schema.json src/logging.yaml
   ```
   Expected values: `[TO CONFIRM: SHA-256 of the three TSF files at the tag v1.5]`.
4. The list of the files of the TOE is obtained with `git ls-files`; it must match the classification of Section 2. Any file not listed in Section 2 must be reported to the developer.

The line numbers of Section 6 are given for the current working tree of the development branch (commit `82e4603` plus the uncommitted `fail_closed` change, before the tag). They must be refreshed at the tag `v1.5` (Section 6.3) before the document is finalised.

## 4. Language and Coding Conventions

### 4.1. Implementation Language

| Item | Value |
|-|-|
| Language | Python 3 (CPython), as defined by the Python Language Reference of the version in use. |
| Evaluated version | Python 3.12 (evaluated configuration, ST.md). The continuous integration also runs the tests on Python 3.13, which is not part of the evaluated configuration. |
| Source encoding | UTF-8 (Python default). |
| Execution | The file `src/mispguard.py` is loaded by mitmproxy as an addon script (`mitmdump -s mispguard.py`); it is compiled to byte code by the interpreter at load time. The byte code (`__pycache__`) is not part of the implementation representation. |
| Generated code | None. All the code of `src/mispguard.py` is written by the developer. No code generator, template or transpiler is used. |
| Configuration languages | JSON (`config.schema.json`, JSON Schema draft-07 as declared by its `$schema`), YAML (`logging.yaml`, in the `logging.config.dictConfig` schema version 1). |

The language is unambiguous at the level required by ADV_IMP.1: the semantics of each statement is defined by the Python Language Reference and the documentation of the standard library.

### 4.2. Coding Conventions

The developer applies the following conventions, which can be verified on the source:

- [TO CONFIRM: the formatter mandated by the project, if any.] The layout of `src/mispguard.py` is consistent with the Black formatter (88 columns, double quotes, trailing commas). The lines longer than 88 columns are long string literals, which Black does not split, except line 1287 (a list comprehension in `check_blocked_event_sharing_groups_uuids`), which has not been formatted.
- Naming: classes in `CapWords`, methods and functions in `snake_case`; the rule functions are prefixed with `check_`, the content processing functions with `process_`, the parsers with `get_..._from_message`.
- Policy violations are signalled with `ForbiddenException` and handled by the hooks; the hooks catch every other exception and reject the flow (fail secure).
- Records are written through the module `logger` with `%` formatted messages; untrusted values are sanitized by `SafeFormatter`.
- Type hints are used on the method signatures; they are not enforced at run time.
- The code uses only the standard library and the dependencies of Section 5; no dynamic code execution (`eval`, `exec`, `pickle`, `subprocess`) is used.

Observations made while preparing this document, without effect on the TSF behaviour:
- `re` is imported twice (lines 11 and 17) and `connection` is imported from mitmproxy but not used (line 7).
- `check_blocked_analyst_data_sharing_groups_uuids` (lines 1475-1485) is not invoked; its calls are commented out (lines 1112-1115 and 1154-1157), as is the sharing group check of the event reports (lines 1312-1315). It is classified as SFR-non-interfering in ADV_TDS.md.
- `reload_if_changed` opens the configuration file without a context manager (line 65).
- In `logging.yaml`, the `watchdog` key is at the top level of the document rather than under `loggers`; `logging.config.dictConfig` ignores unknown top-level keys, so the level of the `watchdog` logger is not set by this entry [TO CONFIRM: intended configuration].
- `config.schema.json` declares draft-07 while `configure` passes the format checker of `Draft202012Validator`; `jsonschema.validate` selects the validator class from the `$schema` of the schema and applies the given format checker. The formats used (`uri`, `hostname`, `ipv4`, `ipv6`) are standard formats; `uri` is only checked when the optional dependency of the `format` extra that implements it is installed, which is the case with `src/requirements.txt` [TO CONFIRM: that the `uri` and `hostname` checks are effective in the evaluated configuration, e.g. by a test with an invalid value].

## 5. Boundary with Third-Party Code

The TSF relies on the following components, which are part of the operational environment and **not** part of the TSF (ST.md, ADV_ARC.md). Their source code is not part of the implementation representation; their versions are fixed by `src/requirements.txt` and identified in ST.md.

| Component | Version | Used by the TSF for | Interfaces used |
|-|-|-|-|
| Python standard library | 3.12 | JSON parsing, regular expressions, logging, URL parsing, path handling, caching | `json`, `re`, `logging`, `logging.config`, `urllib.parse.urlparse`, `os.path` (`exists`, `abspath`, `dirname`), `functools.lru_cache` |
| mitmproxy | 12.1.1 | Interception, TLS, HTTP parsing, hook invocation, options, generation of the `403` response | `mitmproxy.http` (`HTTPFlow`, `Response.make`, `Message.json`), `mitmproxy.tcp`, `mitmproxy.udp`, `mitmproxy.ctx` (`ctx.options`), `mitmproxy.proxy.server_hooks.ServerConnectionHookData`, the addon hooks `load`, `configure`, `server_connect`, `request`, `response`, `tcp_start`, `tcp_message`, `udp_start`, `udp_message`, `websocket_start`, `websocket_message`, `done` |
| jsonschema (with the `format` extra) | 4.24.0 | Validation of the configuration | `validate`, `Draft202012Validator.FORMAT_CHECKER`, `ValidationError` |
| PyYAML | 6.0.2 | Parsing of `logging.yaml` | `yaml.safe_load` |
| watchdog | 6.0.0 | Monitoring of the configuration directory | `watchdog.observers.Observer`, `watchdog.events.FileSystemEventHandler` |

The indirect dependencies (e.g. those of mitmproxy) are listed with their hashes in `src/requirements.txt`. The boundary is the call interface listed above: the TSF code starts at the hook methods of `MispGuard`, at the `ConfigWatcher` callbacks and at the module-level statements of `src/mispguard.py`.

## 6. Mapping of the TOE Design Modules to the Source Code

### 6.1. Conventions

- All modules are in `src/mispguard.py`; the line ranges refer to that file.
- A range starts at the `class` or `def` line (or at the decorator) and ends at the last line of the body, including the trailing comment lines that belong to it.
- The constructors (`__init__`) are part of the module of their class; the module `MispGuard` spans the whole class, which contains the methods listed separately.
- The module-level imports (lines 1-20) are not a module; they identify the third-party interfaces of Section 5.
- Line numbers at the current working tree (commit `82e4603` plus the uncommitted `fail_closed` change); to be refreshed at the tag `v1.5` (Section 6.3).

### 6.2. Module Table

| Module | Subsystem | Kind | Lines |
|-|-|-|-|
| `MispGuard` | SS-1 | class (constructor 118-221, `ENFORCED_PROXY_OPTIONS` 223-232 with its comment) | 117-1641 |
| `addons` | SS-1 | module-level statement | 1644 |
| `fail_closed` | SS-1 | function (module level, decorator; includes the inner function `wrapper`) | 70-88 |
| `reject_after_error` | SS-1 | method of `MispGuard` | 419-436 |
| `load` | SS-1 | method of `MispGuard` | 355-356 |
| `server_connect` | SS-1 | method of `MispGuard` (decorator `@fail_closed` at 364) | 364-387 |
| `request` | SS-1 | method of `MispGuard` (decorator `@fail_closed` at 449) | 449-502 |
| `response` | SS-1 | method of `MispGuard` (decorator `@fail_closed` at 504) | 504-550 |
| `tcp_start` | SS-1 | method of `MispGuard` (decorator `@fail_closed` at 389) | 389-397 |
| `tcp_message` | SS-1 | method of `MispGuard` (decorator `@fail_closed` at 399) | 399-401 |
| `udp_start` | SS-1 | method of `MispGuard` (decorator `@fail_closed` at 403) | 403-405 |
| `udp_message` | SS-1 | method of `MispGuard` (decorator `@fail_closed` at 407) | 407-409 |
| `websocket_start` | SS-1 | method of `MispGuard` (decorator `@fail_closed` at 411) | 411-413 |
| `websocket_message` | SS-1 | method of `MispGuard` (decorator `@fail_closed` at 415) | 415-417 |
| `done` | SS-1 | method of `MispGuard` | 358-362 |
| `configure` | SS-2 | method of `MispGuard` | 258-346 |
| `enforce_proxy_options` | SS-2 | method of `MispGuard` | 234-256 |
| `watch_config_dir` | SS-2 | method of `MispGuard` | 348-353 |
| `ConfigWatcher` | SS-2 | class (constructor 52-53) | 51-67 |
| `on_modified` | SS-2 | method of `ConfigWatcher` | 55-56 |
| `on_moved` | SS-2 | method of `ConfigWatcher` | 58-60 |
| `reload_if_changed` | SS-2 | method of `ConfigWatcher` | 62-67 |
| `MISPHTTPFlow` | SS-3 | class | 91-114 |
| `get_feed` | SS-3 | method of `MispGuard` | 566-579 |
| `enrich_feed_flow` | SS-3 | method of `MispGuard` | 581-600 |
| `enrich_flow` | SS-3 | method of `MispGuard` | 618-694 |
| `url_is_allowed` | SS-4 | method of `MispGuard` | 552-557 |
| `domain_is_allowed` | SS-4 | method of `MispGuard` | 559-564 |
| `src_instance_is_allowed` | SS-4 | method of `MispGuard` | 1529-1536 |
| `get_src_instance_id` | SS-4 | method of `MispGuard` | 1520-1527 |
| `get_dst_instance_id` | SS-4 | method of `MispGuard` | 1538-1545 |
| `can_reach_compartment` | SS-4 | method of `MispGuard` | 1560-1572 |
| `can_reach_dst_host_port` | SS-4 | method of `MispGuard` (preceded by a comment, 1547-1548) | 1549-1558 |
| `is_allowed_endpoint` | SS-4 | method of `MispGuard` (decorator `@lru_cache` at 1574) | 1574-1580 |
| `is_allowed_conditional_endpoint` | SS-4 | method of `MispGuard` | 1582-1603 |
| `is_allowed_feed_endpoint` | SS-4 | method of `MispGuard` | 602-616 |
| `process_request` | SS-5 | method of `MispGuard` | 696-766 |
| `process_response` | SS-5 | method of `MispGuard` | 860-933 |
| `process_feed_request` | SS-5 | method of `MispGuard` | 768-776 |
| `process_feed_response` | SS-5 | method of `MispGuard` | 778-827 |
| `process_feed_manifest` | SS-5 | method of `MispGuard` | 829-858 |
| `process_event` | SS-5 | method of `MispGuard` | 952-964 |
| `process_shadow_attributes` | SS-5 | method of `MispGuard` | 966-974 |
| `process_galaxy_clusters` | SS-5 | method of `MispGuard` | 976-987 |
| `process_sightings` | SS-5 | method of `MispGuard` | 989-999 |
| `process_analyst_data` | SS-5 | method of `MispGuard` | 1001-1019 |
| `get_rules` | SS-5 | method of `MispGuard` | 935-945 |
| `get_feed_rules` | SS-5 | method of `MispGuard` | 947-950 |
| `get_event_from_message` | SS-5 | method of `MispGuard` | 1605-1614 |
| `get_feed_manifest_from_message` | SS-5 | method of `MispGuard` | 1616-1625 |
| `get_shadow_attributes_from_message` | SS-5 | method of `MispGuard` | 1627-1633 |
| `get_galaxy_cluster_from_message` | SS-5 | method of `MispGuard` | 1635-1641 |
| `ForbiddenException` | SS-6 | class | 47-48 |
| `check_event_level_rules` | SS-6 | method of `MispGuard` | 1021-1043 |
| `check_attribute_level_rules` | SS-6 | method of `MispGuard` | 1045-1080 |
| `check_object_level_rules` | SS-6 | method of `MispGuard` | 1082-1106 |
| `check_analyst_data_rules` | SS-6 | method of `MispGuard` | 1108-1115 |
| `check_analyst_relationship_rules` | SS-6 | method of `MispGuard` | 1117-1157 |
| `check_event_required_taxonomies` | SS-6 | method of `MispGuard` | 1159-1181 |
| `check_attribute_required_taxonomies` | SS-6 | method of `MispGuard` | 1183-1216 |
| `check_required_taxonomy_exists` | SS-6 | method of `MispGuard` | 1218-1236 |
| `check_required_taxonomy_tags_allowed` | SS-6 | method of `MispGuard` | 1238-1260 |
| `check_blocked_event_tags` | SS-6 | method of `MispGuard` | 1262-1269 |
| `check_blocked_event_distribution_levels` | SS-6 | method of `MispGuard` | 1271-1281 |
| `check_blocked_event_sharing_groups_uuids` | SS-6 | method of `MispGuard` | 1283-1291 |
| `check_blocked_event_report_distribution_levels` | SS-6 | method of `MispGuard` | 1293-1303 |
| `check_blocked_event_report_rules` | SS-6 | method of `MispGuard` | 1305-1315 |
| `check_blocked_attribute_tags` | SS-6 | method of `MispGuard` | 1317-1328 |
| `check_blocked_attribute_distribution_levels` | SS-6 | method of `MispGuard` | 1330-1340 |
| `check_blocked_attribute_sharing_groups_uuids` | SS-6 | method of `MispGuard` | 1342-1353 |
| `check_blocked_attribute_types` | SS-6 | method of `MispGuard` | 1355-1364 |
| `check_blocked_attribute_categories` | SS-6 | method of `MispGuard` | 1366-1375 |
| `check_blocked_object_distribution_levels` | SS-6 | method of `MispGuard` | 1377-1386 |
| `check_blocked_object_sharing_groups_uuids` | SS-6 | method of `MispGuard` | 1388-1399 |
| `check_sharing_group_user_org_uuid` | SS-6 | method of `MispGuard` | 1401-1416 |
| `check_event_sharing_groups_rules` | SS-6 | method of `MispGuard` | 1418-1425 |
| `check_object_sharing_groups_rules` | SS-6 | method of `MispGuard` | 1427-1432 |
| `check_attribute_sharing_groups_rules` | SS-6 | method of `MispGuard` | 1434-1441 |
| `check_blocked_object_types` | SS-6 | method of `MispGuard` | 1443-1449 |
| `check_blocked_galaxy_distribution_levels` | SS-6 | method of `MispGuard` | 1451-1461 |
| `check_blocked_analyst_data_distribution_levels` | SS-6 | method of `MispGuard` | 1463-1473 |
| `check_blocked_analyst_data_sharing_groups_uuids` | SS-6 | method of `MispGuard` | 1475-1485 |
| `logger` | SS-7 | module-level statements (logging.yaml load 22-24, SafeFormatter installation 39-42, logger creation 44) | 22-44 |
| `sanitize_log_input` | SS-7 | function (module level) | 27-28 |
| `SafeFormatter` | SS-7 | class | 31-36 |
| `format` | SS-7 | method of `SafeFormatter` | 32-36 |
| `forbidden` | SS-7 | method of `MispGuard` | 1487-1497 |
| `forbidden_connection` | SS-7 | method of `MispGuard` | 438-447 |
| `allowed` | SS-7 | method of `MispGuard` | 1499-1510 |
| `get_source` | SS-7 | method of `MispGuard` | 1512-1518 |

### 6.3. Refreshing the Line Ranges

The table of Section 6.2 can be regenerated at the tag with the following command, run from the root of the repository (it prints the first and last line of every class and function; trailing comment lines are not included by the Python parser and must be added manually for `check_analyst_data_rules`, `check_analyst_relationship_rules` and `check_blocked_event_report_rules`; the inner function `wrapper` is part of `fail_closed`):

```
$ python3 -c "
import ast
t = ast.parse(open('src/mispguard.py').read())
for n in ast.walk(t):
    if isinstance(n, (ast.ClassDef, ast.FunctionDef)):
        s = min([d.lineno for d in n.decorator_list] + [n.lineno])
        print(n.name, s, n.end_lineno)
"
```

Every class and function printed, except `__init__` and `wrapper`, must appear in the table, and the table must not contain any other module apart from `logger` and `addons`.

## 7. Sampling Suggestion for the Evaluator

ADV_IMP.1 allows the evaluator to examine a subset of the implementation representation. Given the size of the TSF (one file of about 1600 lines), the developer suggests examining the whole of `src/mispguard.py`; if a sample is used, the following modules are the most security relevant, in decreasing order of priority.

| Priority | Modules | Rationale |
|-|-|-|
| 1 | `request`, `response`, `fail_closed`, `reject_after_error` | Single decision points of all HTTP flows: dispatch between the feed, allowlist and instance branches, deny by default, exception handling. Verify in particular that every exception escaping a hook (e.g. from `get_feed`, `url_is_allowed` and `domain_is_allowed`, called outside the `try` blocks) is handled by `fail_closed` and results in the fail-secure action of `reject_after_error`, since mitmproxy only logs an exception raised by a hook and lets the flow continue ([ADV_TDS.md](ADV_TDS.md) Sections 6.1.5, 6.1.14 and 6.1.15). |
| 1 | `enrich_flow`, `is_allowed_endpoint`, `is_allowed_conditional_endpoint`, `MispGuard` (endpoint tables) | The classification uses substring tests on the path, while R4 uses anchored regular expressions; their combination determines which content rules are applied to a request. |
| 1 | `get_src_instance_id`, `get_dst_instance_id`, `can_reach_compartment`, `can_reach_dst_host_port`, `src_instance_is_allowed` | R1 and R3: the identity of the source is the TCP peer address; the destination is the HTTP host. |
| 1 | `server_connect`, `enforce_proxy_options`, `tcp_start`, `tcp_message`, `udp_start`, `udp_message`, `websocket_start`, `websocket_message` | Non-bypassability: upstream connections and non HTTP traffic. |
| 2 | `process_request`, `process_response`, `get_rules` | Selection of the rule set (source for a push, destination for a pull), the cases evaluated and those passed through, the per-flow copy of the rules for `X-UserOrgUUID`. |
| 2 | `get_feed`, `enrich_feed_flow`, `is_allowed_feed_endpoint`, `process_feed_response`, `process_feed_manifest` | Feed branch: base path matching, status code handling, manifest sanitization. |
| 2 | `check_event_level_rules`, `check_attribute_level_rules`, `check_object_level_rules`, `check_analyst_relationship_rules`, `check_attribute_required_taxonomies`, `check_required_taxonomy_exists`, `check_required_taxonomy_tags_allowed`, `check_sharing_group_user_org_uuid` | Composition and recursion of the content rules, inheritance of the event taxonomies, case handling of the comparisons. |
| 3 | `configure`, `reload_if_changed` | Fail secure loading and reloading; replacement of the configuration from the watchdog thread while flows are being evaluated in the event loop (ADV_ARC.md, domain separation, finding N13 of `docs/EAL4_REPORT.md`). |
| 3 | `forbidden`, `allowed`, `get_source`, `SafeFormatter`, `format`, `sanitize_log_input`, `logger` | Content and integrity of the audit records. |
| 4 | Remaining `check_blocked_*` modules, parsers `get_*_from_message` | Simple comparisons and parsing, similar in structure to the modules of priority 2. |

The evaluator should also examine `config.schema.json` together with the modules that access the configuration, to verify that every element accessed directly by the code is required by the schema or that its absence leads to a secure state (e.g. the keys of `taxonomies_rules`, which the schema does not mark as required).
