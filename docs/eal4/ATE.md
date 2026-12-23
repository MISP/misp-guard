# MISP Guard - Test Documentation

| | |
|-|-|
| **Document** | Test Documentation (ATE_FUN.1, ATE_COV.2, ATE_DPT.1) |
| **TOE** | MISP Guard v2.0 |
| **Document version** | 1.0 (draft) |
| **Date** | 2026-12-23 |
| **Author** | CIRCL |

## Table of Contents

1. [Introduction](#1-introduction)
2. [Test Plan (ATE_FUN.1)](#2-test-plan-ate_fun1)
3. [Test Procedures (ATE_FUN.1)](#3-test-procedures-ate_fun1)
4. [Actual Results (ATE_FUN.1)](#4-actual-results-ate_fun1)
5. [Analysis of Coverage (ATE_COV.2)](#5-analysis-of-coverage-ate_cov2)
6. [Analysis of Depth (ATE_DPT.1)](#6-analysis-of-depth-ate_dpt1)
7. [Recommendations](#7-recommendations)
8. [Appendix A. Data Driven Scenarios](#appendix-a-data-driven-scenarios)

## 1. Introduction

### 1.1. Purpose

This document is the developer test evidence of MISP Guard v2.0 for the Common Criteria CC:2022 EAL 4 assurance components:

- **ATE_FUN.1** Functional testing: the test plan, the test procedures, and the expected and actual results (Sections 2 to 4).
- **ATE_COV.2** Analysis of coverage: the correspondence between the tests and every TSF interface (TSFI), at the level of the parameters, actions and error messages described in the functional specification (Section 5).
- **ATE_DPT.1** Testing: basic design: the correspondence between the tests and the subsystems of the TOE design (Section 6).

The document is deliberately conservative: a behaviour is only reported as covered when a test **asserts** its outcome (response status code, forwarded content, configuration state or audit record). A behaviour that a test merely executes without checking it is reported as partially covered, and a behaviour that no test executes is reported as a gap. The gaps found by the first analysis are consolidated in Sections 5.9 and 6.8, with the tests that close them; no gap remains.

### 1.2. Related Documents

| Document | Content used here |
|-|-|
| ADV_FSP.md | The TSF interfaces TSFI-1.1 to TSFI-4, their parameters and actions, the error messages and the audit records. |
| ADV_TDS.md | The subsystems SS-1 to SS-7 and their interactions. |
| AGD_PRE.md | The installation of the evaluated configuration, from which the test environment of Section 2.3 is derived. |

### 1.3. TSF Interfaces and Subsystems

| TSFI | Interface |
|-|-|
| **TSFI-1.1** | Instance HTTP flows: the `request` and `response` hooks for the flows between declared MISP instances, including the allowlists. |
| **TSFI-1.2** | Feed HTTP flows: the `request` and `response` hooks for the flows towards a declared feed. |
| **TSFI-1.3** | Upstream connections: the `server_connect` hook. |
| **TSFI-1.4** | Non-HTTP traffic: the `tcp_*`, `udp_*` and `websocket_*` hooks and `enforce_proxy_options`. |
| **TSFI-2** | Configuration file: validation, load and reload. |
| **TSFI-3** | Start-up: command line, working-directory files, exit on a missing or invalid configuration. |
| **TSFI-4** | Audit records. |

| Subsystem | Implementation (in `src/mispguard.py`) |
|-|-|
| **SS-1** Interception | Hooks `load`, `configure` (entry), `server_connect`, `request`, `response`, `tcp_start`, `tcp_message`, `udp_start`, `udp_message`, `websocket_start`, `websocket_message`, `done`; the `fail_closed` decorator of the hooks and its fail-secure action `reject_after_error`. |
| **SS-2** Configuration Manager | `configure`, `enforce_proxy_options`, `watch_config_dir`, `ConfigWatcher`. |
| **SS-3** Flow Classification | `get_feed`, `enrich_feed_flow`, `enrich_flow`, `MISPHTTPFlow`, endpoint tables `allowed_endpoints`, `conditional_endpoints`, `misp_feed_endpoints`. |
| **SS-4** Authorization | `url_is_allowed`, `domain_is_allowed`, `src_instance_is_allowed`, `get_src_instance_id`, `get_dst_instance_id`, `can_reach_compartment`, `can_reach_dst_host_port`, `is_allowed_endpoint`, `is_allowed_conditional_endpoint`, `is_allowed_feed_endpoint`. |
| **SS-5** Message Processing | `process_*`, `get_rules`, `get_feed_rules`, `get_*_from_message`. |
| **SS-6** Rule Engine | `check_*`. |
| **SS-7** Audit | Logging set-up, `sanitize_log_input`, `SafeFormatter`, `forbidden`, `forbidden_connection`, `allowed`, `get_source`. |

### 1.4. Conventions

- Tests are identified as `T-nn` (one identifier per test function of `src/test/test_misp_guard.py`, in file order). A test function parametrized by pytest produces several **test cases**; the test case identifiers are the pytest ids (e.g. `test_rules_pull[pull_event_non-blocked]`).
- The data driven scenario families are identified as `PL-n` (`test_rules_pull`) and `PS-n` (`test_rules_push`); every scenario is listed in Appendix A.
- Gaps are identified as `G-nn`, observations on the test suite itself as `O-nn`, recommended tests as `R-nn`.
- `[TO CONFIRM: ...]` marks a statement that could not be established from the evidence available to the author.

## 2. Test Plan (ATE_FUN.1)

### 2.1. Test Approach

The developer tests are automated tests written with `pytest` and `pytest-asyncio`, in the single module `src/test/test_misp_guard.py` (class `TestMispGuard`). They are of two kinds:

- **Integration tests**: T-97 to T-99, T-112 and T-113 run the TOE in a separate process. T-97 imports the module with a TSF file missing; T-98, T-99, T-112 and T-113 start the real command line `mitmdump -s mispguard.py --set config=...`. T-99, T-112 and T-113 send HTTP traffic through it over loopback connections; T-112 and T-113 relay it to a local destination server on `127.0.0.2`. T-113 adds the TLS interception, configured as in AGD_PRE.md: the interception certificate is passed with `--certs`, and the certificate authority of the destination is added to the trust store of mitmproxy (`ssl_verify_upstream_trusted_ca`). The certificates are generated by the test. These tests observe the HTTP status codes received by the client, every request the destination server receives (method, path and body), the exit status of the process and the audit records written to `logs/misp-guard.log`.
- **Unit tests**: all the other tests. They run in the process of pytest, without network access.

The unit tests exercise the **real** TSF: each test instantiates the `MispGuard` addon class of `src/mispguard.py` and drives it through the mitmproxy test API:

- `mitmproxy.test.taddons.context` provides the mitmproxy context (`ctx.options`, the addon loader and the `configure` mechanism). `load_mispguard()` instantiates the addon, enters the context and calls `tctx.configure(mg, config="./test/test_config.json")`, which runs the `load` and `configure` hooks exactly as mitmproxy does at start-up.
- `mitmproxy.test.tutils.treq` / `tutils.tresp` build HTTP requests and responses in memory (method, host, port, path, headers, body); `mitmproxy.test.tflow.tflow`, `ttcpflow`, `tudpflow` and `twebsocketflow` build HTTP, TCP, UDP and WebSocket flows. The client address (`flow.client_conn.peername`) is set to simulate the source MISP instance.
- The test invokes the hooks directly (`request(flow)`, then `response(flow)` for the flows that carry a response; `server_connect(data)`; `tcp_start`/`tcp_message`, etc.) and asserts the observable outcome:
  - the response status code: `403` for a rejection (the TSF replaces the response), the original code otherwise; for a request accepted at the `request` stage without a prepared response, `flow.response is None`;
  - the forwarded content where the TSF modifies or must preserve it (feed manifest sanitisation, `Content-Length` consistency, signature and cache passthrough, TCP/UDP content dropped, WebSocket message dropped);
  - the audit records, captured with pytest's `caplog` fixture at level `INFO` (or `DEBUG` for T-49) and matched as substrings;
  - the configuration state of the addon (`mg.config`, `mg.watched_dir`, `ctx.options`).
- The fail-secure handling of unexpected errors is tested by fault injection: T-21 replaces `get_feed` on the addon instance by a function raising `KeyError`, and T-22 empties the loaded configuration (`mg.config = {}`), so that an exception escapes the evaluation inside the hook and the `fail_closed` decorator has to reject the flow. T-114 replaces in turn `enrich_feed_flow`, `enrich_flow` and `src_instance_is_allowed` by a function raising, so that each `except` clause inside the `request` and `response` hooks has to reject the flow. T-120 makes `src_instance_is_allowed` and `can_reach_compartment` answer `False`, and `enrich_feed_flow` produce a feed flow of no known kind, so that the hooks have to reject a flow that no check allowed.
- The PULL and PUSH content rules are tested by two data driven tests (`test_rules_pull`, `test_rules_push`) parametrized from `src/test/test_pull_scenarios.json` (39 scenarios) and `src/test/test_push_scenarios.json` (68 scenarios). Each scenario gives `name`, `method`, `host`, `port`, `url`, `client` (`ip`, `port`), `fixture_file`, `expected_status_code` and `expected_logs`. For PULL the fixture is the response body; for PUSH it is the request body. The MISP messages used as fixtures are in `src/test/fixtures/` (68 files, all referenced by at least one test).
- The unit tests use no network access, MISP instance, database or TLS interception: they test the logic of the TSF. The integration tests use only local processes and loopback connections, without MISP instance or database. The behaviour of mitmproxy itself (TLS, HTTP parsing, invocation of the hooks) is outside the TOE: the integration tests show the TOE working with it on the real command line, but they do not test mitmproxy; see Section 7.3 for the integration tests recommended for ATE_IND.2 with MISP instances.

### 2.2. Configuration under Test

All the flow tests use `src/test/test_config.json`, which is valid against `src/config.schema.json`. T-23, T-57 and T-61 use a copy of it, modified as needed, written to a temporary directory; T-56 uses `src/test/fixtures/test_invalid_config.json` (the empty object `{}`).

**Instances** (all on port `443`, `affiliation` empty):

| Instance | IP | Host | Compartment | `allow_sync_auth_key_refresh` | `allow_sightings` | Rule set |
|-|-|-|-|-|-|-|
| `instance_1_1` | 10.0.0.1 | instance1-comp1.com | compartment_1 | `true` | not set (disabled) | Default rule set (below) |
| `instance_1_2` | 10.0.0.2 | instance2-comp1.com | compartment_1 | `false` | not set (disabled) | Default rule set |
| `instance_2_1` | 20.0.0.1 | instance1-comp2.com | compartment_2 | `false` | not set (disabled) | Default rule set |
| `instance_2_2` | 20.0.0.2 | instance2-comp2.com | compartment_2 | `false` | not set (disabled) | Default rule set |
| `instance_1_3` | 30.0.0.1 | instance1-comp3.com | compartment_3 | `false` | not set (disabled) | Default rule set |
| `instance_1_4` | 40.0.0.1 | instance1-comp4.com | compartment_4 | `false` | `true` | Default rule set, plus `required_taxonomies: ["tlp"]`, `allowed_tags: {"tlp": ["tlp:clear", "tlp:white", "tlp:green"]}`, `blocked_tags: ["tlp:rainbow", "tlp:red"]` |

**Default rule set**: `required_taxonomies: []`, `allowed_tags: {}`, `blocked_tags: ["tlp:red"]`, `blocked_distribution_levels: ["0"]`, `blocked_sharing_groups_uuids: ["b9e656ba-b9c0-4506-83ed-7b54b43a57cb"]`, `blocked_attribute_types: ["passport-number", "email"]`, `blocked_attribute_categories: ["Person"]`, `blocked_object_types: ["person"]`.

**Compartments** (`compartments_rules.can_reach`):

| Source compartment | Can reach |
|-|-|
| compartment_1 | compartment_1, compartment_2, compartment_4 |
| compartment_2 | compartment_1, compartment_2 |
| compartment_3 | compartment_1, compartment_3 |
| compartment_4 | compartment_1, compartment_2, compartment_3, compartment_4 |

**Feeds** (both of type `misp`):

| Feed | URL | `allow_caching` | Rule set |
|-|-|-|-|
| `feed_1` | `https://feed1.com/doc/misp/feed-osint` | `false` | Default rule set |
| `feed_2` | `https://feed2.com/feeds/misp` | `true` | `required_taxonomies: ["tlp"]`, `allowed_tags: {"tlp": ["tlp:clear", "tlp:white"]}`, every other list empty |

**Allowlist**: `urls: ["http://www.dan.me.uk:443/torlist/?exit"]`, `domains: ["snort-org-site.s3.amazonaws.com"]`.

Hosts and addresses used as undeclared stimuli: source addresses `90.0.0.1`, `99.99.99.99`, `123.123.123.123`; destination host `instance99-comp1.com`; destination port `4444`.

### 2.3. Test Environment and Reproduction

| Item | Value |
|-|-|
| Operating system | Ubuntu 24.04.5 LTS (x86_64) for the developer run of Section 4; the continuous integration runs on `ubuntu-latest` |
| Python | 3.12.3 (local run); CI matrix Python 3.12 and 3.13 (`.github/workflows/test.yml`) |
| mitmproxy | 12.1.1 (locked in `src/requirements.txt`) |
| Other TOE dependencies | As locked with hashes in `src/requirements.txt` (generated with `pip-compile --generate-hashes` from `src/requirements.in`), e.g. `jsonschema` 4.24.0, `watchdog` 6.0.0 |
| Test tools | `pytest` 8.4.1, `pytest-asyncio` 1.0.0 (asyncio mode `STRICT`), `pytest-cov` 7.1.0, `coverage` 7.18.0, locked with hashes, together with the TOE dependencies, in `src/requirements-dev.txt` (generated from `src/requirements-dev.in`). T-113 generates its certificates with `cryptography` 44.0.3, a dependency of mitmproxy locked in `src/requirements.txt`. |
| Working directory | `src/` of the repository: `mispguard.py` reads `logging.yaml` and `config.schema.json` from the working directory at import and configure time, and the tests open `./test/...` relative paths. |
| Processes, network and file system | T-97 starts a Python process, T-98, T-99, T-112 and T-113 start `mitmdump` from the environment of the run (the directory of the Python interpreter, else the `PATH`), in temporary directories, T-99, T-112 and T-113 on a free port of `127.0.0.1`. T-112 and T-113 start a destination server on a free port of `127.0.0.2` (a loopback address on Linux; on other systems it has to be configured as one). T-93 relies on the file system events of the platform (inotify on Linux) and waits at most 5 s for each. |

Procedure (from a clean checkout of the evaluated revision, the installation of AGD_PRE.md with the test tools added):

```
$ cd /home/user/misp-guard/src
$ python3.12 -m venv .venv
$ .venv/bin/pip install -r requirements-dev.txt  # pip verifies every locked hash
$ .venv/bin/python -m pytest -v -p no:cacheprovider
$ .venv/bin/python -m pytest -p no:cacheprovider --cov   # coverage, see src/.coveragerc
```

`-p no:cacheprovider` prevents pytest from writing its cache into the source tree; it does not alter the tests. The test run also writes the audit records to `src/logs/misp-guard.log` through the file handler of `logging.yaml`.

The continuous integration workflow `.github/workflows/test.yml` runs the same suite on every push and pull request, on `ubuntu-latest` with Python 3.12 and 3.13: the jobs `tests (3.12)` and `tests (3.13)` install `src/requirements-dev.txt` and run `pytest -v` from `src/`; the job `coverage` runs the suite with `pytest --cov` on Python 3.12 and fails when the coverage of `src/mispguard.py`, lines and branches together, is below the threshold of `src/.coveragerc` (85 %). The three checks are required by the repository rules ([ALC.md](ALC.md) Section 1.5). For the `src/` tree `caa089703702aaa6b83dfc08c4b0c19f925261aa` of the release candidate ([ALC.md](ALC.md) Section 1.7), the continuous integration run on commit `44f68a1` passed on both versions: `tests (3.12)` on Python 3.12.16, 347 passed, 3 warnings; `tests (3.13)` on Python 3.13.18, 347 passed, 2 warnings (the `crypt` deprecation warning of `passlib` does not occur on Python 3.13); `coverage` 99.59 % (https://github.com/MISP/misp-guard/actions/runs/51345794827). No local run was performed on Python 3.13. [TO CONFIRM: the CI results for the commit tagged `v2.0`.]

### 2.4. Ordering Dependencies

There are none. Every test creates its own `MispGuard` instance and loads the configuration itself (`load_mispguard()` or an explicit `taddons.context`); no state is shared between tests. The autouse fixture `mispguard_addons` stops and joins the configuration file watcher of every addon created through the fixture after each test (otherwise the watchers would accumulate for the whole session and exhaust the inotify instances of the user). The scenario tests call `caplog.clear()` before loading the addon. The tests that write files (T-23, T-57, T-61, T-90 to T-99, T-112, T-113, T-119) write only to the pytest `tmp_path` directory; the fault injection of T-21, T-22, T-94, T-104 to T-107, T-114 and T-120 only alters the addon instance, the flow or the event loop created by the test; T-100 adds a handler to the logger of the TSF and removes it. The tests can therefore be run in any order, individually or in parallel processes.

The only state shared by the session is created when the TOE module is first imported: importing `mispguard.py` configures logging from `logging.yaml` and instantiates the module-level `addons = [MispGuard()]`, whose (unscheduled) watcher thread is not stopped by the fixture. No test reads or modifies that instance, so it has no effect on the results.

### 2.5. Pass/Fail Criteria

A test case passes when every assertion holds and no unexpected exception is raised. The suite passes when every collected test case passes. Deprecation warnings raised by third party packages (`pyasn1`, `passlib`) are not failures.

## 3. Test Procedures (ATE_FUN.1)

### 3.1. Common Helpers

| Helper | Behaviour |
|-|-|
| `load_mispguard()` | Instantiates `MispGuard`, registers it for clean-up, enters `taddons.context(mg)` and configures it with `config="./test/test_config.json"`. |
| `feed_flow(path, fixture_file=None, status_code=200, host="feed1.com", port=443, method=b"GET", client_ip="10.0.0.1")` | Builds a feed fetch flow whose response body is read from `fixture_file` (empty if none), with `Content-Type: application/json`. |
| `feed_event_with_tagged_attribute_flow(host, path, attribute_tag)` | Feed event tagged `tlp:clear` holding one `domain` attribute tagged `attribute_tag`. |
| `feed_event_with_object_flow(object_name, attribute_type)` | Feed event tagged `tlp:clear` holding one object (with one attribute), one event report and one note, none of them carrying a distribution level. |
| `mispguard_server_hooks_data(host, port)` | Builds the `server_connect` hook data for the given destination. |
| `load_pull_scenarios()` / `load_push_scenarios()` | Load the scenario files for the parametrization of T-50 and T-51. |
| `assert_scenario_records(scenario, caplog)` | T-50, T-51: for an allowed scenario, asserts the `request allowed` and `response allowed` records with the source and the absence of `request blocked`; for a blocked one, the absence of `response allowed`. |
| `fixture(name)` | Loads a JSON fixture of `src/test/fixtures/`. |
| `http_flow(host, path, method="GET", src="20.0.0.2", port=443, request=None, response=None, status_code=200, response_headers=None)` | Builds an HTTP flow; bytes bodies are sent as they are, other values serialised as JSON. |
| `load_mispguard_with(tmp_path, mutate)` | As `load_mispguard()`, with a copy of the test configuration modified by `mutate`. |
| `evaluate(mg, flow)` | Calls the `request` then the `response` hook. |
| `assert_blocked(flow, caplog, reason, source=None)` | Asserts the record `request blocked: [METHOD]PATH - <reason>` (with ` - source: <source>` when given), the status `403`, the body `Forbidden` and the `Content-Type: text/plain` header. |
| `assert_allowed(flow, caplog, source)` | Asserts the `request allowed` and `response allowed` records with the source, the absence of `request blocked` and the status `200`. |
| `run_event_loop(tctx, until, timeout=5.0)` | Runs the event loop of the test master until a condition holds. |
| `FlakyMessage` | Message whose first change raises `RuntimeError('injected')` (fault injection for T-104, T-105). |

Unless stated otherwise, every flow test asserts that the record `MispGuard initialized` was produced (the configuration was loaded).

### 3.2. Test Functions

In the column *Expected result* the quoted strings are audit records asserted as substrings of the captured log; `403`/`200` is the asserted status code. Abbreviations: `RB` = `request blocked: `, `EV` = `/events/view/385283a1-b5e0-4e10-a532-dce11c365a56/deleted[]:0/deleted[]:1/excludeGalaxy:1/includeEventCorrelations:0/includeFeedCorrelations:0/includeWarninglistHits:0/excludeLocalTags:1`.

| Id | Test function | Cases | TSFI | Purpose | Stimulus | Expected result |
|-|-|-|-|-|-|-|
| T-01 | `test_reject_non_minimal_events_index` | 1 | 1.1 | `/events/index` searches must be `minimal` and `published`. | `[POST]instance1-comp1.com:443/events/index`, body `{"minimal":0, "published":1}`, source 20.0.0.2. | `403`; `{'minimal': 1, 'published': 1} is required for /events/index requests`; `RB[POST]/events/index - {'minimal': 1, ...} is required for /events/index requests`. |
| T-02 | `test_reject_non_minimal_galaxy_clusters_rest_search` | 1 | 1.1 | Same for `/galaxy_clusters/restSearch`. | `[POST]/galaxy_clusters/restSearch`, same body and source. | `403`; the corresponding records for `/galaxy_clusters/restSearch`. |
| T-03 | `test_non_allowed_endpoint_is_blocked` | 1 | 1.1 | A non mediated endpoint is rejected. | `[GET]instance1-comp1.com/users`, source 20.0.0.2. | `403`; `rejecting non allowed request to /users`; `RB[GET]/users - endpoint not allowed`. |
| T-04 | `test_sync_auth_key_refresh_is_allowed_if_enabled` | 1 | 1.1 | Conditional endpoint allowed when the destination enables it. | `[POST]instance1-comp1.com/users/resetauthkey/me` (instance_1_1, `allow_sync_auth_key_refresh: true`), source 20.0.0.2. | `received request - [POST]/users/resetauthkey/me`; `flow.response is None` (not rejected). |
| T-05 | `test_sync_auth_key_refresh_is_blocked_if_not_enabled` | 1 | 1.1 | Conditional endpoint rejected when the destination does not enable it. | Same request towards instance2-comp1.com (instance_1_2, `false`). | `403`; `` endpoint /users/resetauthkey/me is not enabled for instance instance_1_2, set `allow_sync_auth_key_refresh: true` to allow it ``; `RB[POST]/users/resetauthkey/me - endpoint not allowed`. |
| T-06 | `test_sync_auth_key_refresh_other_user_is_blocked` | 1 | 1.1 | Only the key of `me` can be renewed. | `[POST]instance1-comp1.com/users/resetauthkey/1`. | `403`; `rejecting non allowed request to /users/resetauthkey/1`; `RB... - endpoint not allowed`. |
| T-07 | `test_sightings_are_blocked_if_not_enabled` | 3 | 1.1 | Sightings endpoints rejected when `allow_sightings` is not enabled. | `[POST]instance2-comp1.com<path>`, body `[]`, source 10.0.0.1, for `<path>` = `/sightings/bulkSaveSightings/[UUID]`, `/sightings/restSearch/event`, `/sightings/filterSightingUuidsForPush/[UUID]`. | `403`; `` endpoint <path> is not enabled for instance instance_1_2, set `allow_sightings: true` to allow it ``; `RB[POST]<path> - endpoint not allowed`. |
| T-08 | `test_allowed_domain_from_unknown_src_is_blocked` | 1 | 1.1 | Allowlisted domain does not exempt from source verification. | `[GET]snort-org-site.s3.amazonaws.com:443/torlist/?exit`, source 123.123.123.123. | `403`; `RB[GET]/torlist/?exit - source host 123.123.123.123 does not exist in instances hosts mapping`. |
| T-09 | `test_allowed_domain_from_known_src_is_allowed` | 1 | 1.1 | Allowlisted domain from a declared source is forwarded unprocessed. | `[GET]snort-org-site.s3.amazonaws.com:443/test.txt`, source 20.0.0.2, response `200`; `request` then `response`. | `200`; `domain snort-org-site.s3.amazonaws.com was allowed by the allowlist`; `request from allowed url - skipping further processing`; `response from allowed url - skipping further processing`; `request allowed: [GET]/test.txt - source: 20.0.0.2 (instance_2_2)` and `response allowed: [GET]/test.txt - source: 20.0.0.2 (instance_2_2)`. |
| T-10 | `test_allowed_url_from_unknown_src_is_blocked` | 1 | 1.1 | Allowlisted url does not exempt from source verification. | `[GET]www.dan.me.uk:443/torlist/?exit`, source 123.123.123.123. | `403`; `RB[GET]/torlist/?exit - source host 123.123.123.123 does not exist in instances hosts mapping`. |
| T-11 | `test_allowed_url_from_known_src_is_allowed` | 1 | 1.1 | Allowlisted url from a declared source is forwarded unprocessed. | Same url, source 20.0.0.2, response `200`. | `200`; `url http://www.dan.me.uk:443/torlist/?exit was allowed by the allowlist`; both `... from allowed url - skipping further processing` records. |
| T-12 | `test_pull_event_head_passthrough` | 1 | 1.1 | `[HEAD]/events/view/[UUID]` is mediated and its response passed through. | `[HEAD]instance1-comp1.com/events/view/[UUID]`, source 20.0.0.2, response `200`. | `200` (no log assertion). |
| T-13 | `test_pull_event_empty_response_invalid_json` | 1 | 1.1 | A pulled event that is not JSON is rejected. | `[GET]instance1-comp1.com` + EV, source 20.0.0.2, response `200` with the non JSON default body of `tutils.tresp`. | `403`; `RB[GET]EV - invalid JSON body`. |
| T-14 | `test_pull_unknown_src_host` | 1 | 1.1 | Undeclared source rejected. | `[GET]instance1-comp1.com` + EV, source 90.0.0.1. | `403`; `RB[GET]EV - source host 90.0.0.1 does not exist in instances hosts mapping`. |
| T-15 | `test_pull_unknown_dst_host` | 1 | 1.1 | Undeclared destination rejected. | `[GET]instance99-comp1.com` + EV, source 10.0.0.1. | `403`; `RB[GET]EV - destination host instance99-comp1.com does not exist in instances hosts mapping`. |
| T-16 | `test_dst_port_not_allowed` | 1 | 1.1, 4 | Destination port must be the declared one; one record per rejection with its source. | `[GET]instance1-comp1.com:4444/users/view/me.json`, source 20.0.0.2. | `403`; `RB[GET]/users/view/me.json - destination port is not allowed - source: 20.0.0.2 (instance_2_2)`; exactly one `request blocked` record. |
| T-17 | `test_compartment_not_reachable` | 1 | 1.1, 4 | Compartment rule; one record per rejection with its source. | `[GET]instance1-comp2.com/users/view/me.json`, source 30.0.0.1 (compartment_3, cannot reach compartment_2). | `403`; `RB[GET]/users/view/me.json - cannot reach compartment - source: 30.0.0.1 (instance_1_3)`; exactly one `request blocked` record. |
| T-18 | `test_non_http_proxy_options_are_enforced` | 1 | 1.4, 4 | The mitmproxy options relaying non HTTP traffic are forced, including when changed later. | Load the addon; then `options.update(rawtcp=True, tcp_hosts=["instance1-comp1.com"])`. | After load, each of `rawtcp`, `websocket`, `tcp_hosts`, `udp_hosts`, `ignore_hosts`, `allow_hosts`, `stream_large_bodies` equals its enforced value; after the update `rawtcp is False`, `tcp_hosts == []`; `mitmproxy option rawtcp set to False, non HTTP traffic is not allowed`. |
| T-19 | `test_non_http_flow_is_blocked` | 2 | 1.4, 4 | Raw TCP and UDP flows are recorded and their content is not relayed. | `ttcpflow()` / `tudpflow()`; `tcp_start`/`udp_start`, then `*_message` for each message. | `RB[TCP]<host>:<port> - non HTTP traffic not allowed` (resp. `[UDP]`); content of the last message is `b""`. |
| T-20 | `test_websocket_flow_is_blocked` | 1 | 1.4, 4 | WebSocket flows are recorded and their messages dropped. | `twebsocketflow()`; `websocket_start`, `websocket_message`. | `RB[WebSocket]` present; last WebSocket message `dropped`. |
| T-21 | `test_unexpected_hook_error_rejects_the_flow` | 2 | 1.1, 1.2, 4 | An exception escaping the `request` or `response` hook rejects the flow instead of letting mitmproxy forward it (`fail_closed`). | Fault injection: `mg.get_feed` replaced by a function raising `KeyError("urls")`; `tflow.tflow(resp=True)` passed to `request` (case `request`) or `response` (case `response`). | `unexpected error in the <hook> hook, rejecting: KeyError('urls')`; `request blocked: [GET]/path - unexpected error, rejecting <hook>`; `403`. |
| T-22 | `test_unexpected_server_connect_error_refuses_the_connection` | 1 | 1.3, 4 | An exception escaping `server_connect` refuses the upstream connection. | Fault injection: `mg.config = {}` after load; `server_connect` for `instance1-comp1.com:443`. | `unexpected error in the server_connect hook` (substring); `data.server.error == "connection not allowed."`. |
| T-23 | `test_schema_rejects_incomplete_config` | 7 | 2, 3, 4 | The schema requires the keys the TSF relies on and rejects identifiers, host names and URLs that do not match their format. | Copy of the test configuration with: `allowlist.urls` removed; `compartments_rules.can_reach` removed; instance `instance_1_1` renamed `Instance-1`; `"not a domain!"` added to `allowlist.domains`; `"not a uri"` added to `allowlist.urls`; `taxonomies_rules.blocked_tags` removed from `instance_1_1`; `taxonomies_rules.allowed_tags` removed from the first feed. | `SystemExit` raised in each case; the record contains respectively `'urls' is a required property`, `'can_reach' is a required property`, `'Instance-1' does not match any of the regexes`, `is not a 'hostname'`, `is not a 'uri'`, `'blocked_tags' is a required property`, `'allowed_tags' is a required property`. |
| T-24 | `test_flow_checks_do_not_keep_flows_in_memory` | 1 | — | The flow based checks are not memoised (a cache keyed by the flow would retain flows and bodies). | Static inspection of `MispGuard.can_reach_compartment` and `can_reach_dst_host_port`. | Neither has a `cache_info` attribute (not wrapped by `lru_cache`). |
| T-25 | `test_feed_manifest_blocked_events_are_removed` | 1 | 1.2, 4 | Manifest entries matching a block rule are removed; the rewritten body is consistent. | `[GET]feed1.com/doc/misp/feed-osint/manifest.json`, response `test_feed_manifest.json` (3 events, one tagged `tlp:red`), source 10.0.0.1. | `200`; `received feed request - [GET]/doc/misp/feed-osint/manifest.json`; `` event 1cc7...a002 removed from the `feed_1` feed manifest - event has blocked tag: tlp:red ``; `` 1 of 3 events removed from the `feed_1` feed manifest ``; `Content-Length` equals the new body length; remaining keys `...a001`, `...a003`. |
| T-26 | `test_feed_manifest_non_blocked_events_are_untouched` | 1 | 1.2 | A manifest without blocked entries is forwarded unmodified. | `[GET]feed2.com/feeds/misp/manifest.json`, the fixture manifest without the `tlp:red` entry. | `200`; no `` removed from the `feed_2` feed manifest `` record; body equal to the original manifest. |
| T-27 | `test_feed_manifest_required_taxonomies` | 1 | 1.2, 4 | Required taxonomy evaluated on manifest entries. | feed_2 manifest with one entry tagged `type:OSINT` only. | `200`; `` event 1cc7...a004 removed from the `feed_2` feed manifest - event is missing required taxonomy: tlp ``; body `{}`. |
| T-28 | `test_feed_manifest_required_taxonomy_non_allowed_tag` | 1 | 1.2 | An entry holding an allowed **and** a non-allowed tag of a required taxonomy is removed. | feed_2 manifest entry tagged `tlp:clear` and `tlp:red`. | `200`; `` event 1cc7...a005 removed from the `feed_2` feed manifest - event has a non-allowed tag of required taxonomy tlp: tlp:red ``; body `{}`. |
| T-29 | `test_feed_event_required_taxonomy_untagged_attribute` | 1 | 1.2 | Attributes inherit the required taxonomy of their event. | `[GET]feed2.com/feeds/misp/[UUID].json`, event tagged `tlp:clear`, one untagged attribute. | `200`; no `request blocked` record. |
| T-30 | `test_feed_manifest_required_taxonomy_letter_case` | 2 | 1.2 | Required taxonomy tags matched regardless of letter case. | feed_2 manifest entry tagged `["TLP:CLEAR"]` (case `tags0-True`) or `["tlp:clear", "TLP:AMBER"]` (case `tags1-False`). | `200`; body unchanged (case 1) or `{}` (case 2). |
| T-31 | `test_feed_event_blocked_attribute_category_letter_case` | 1 | 1.2 | Blocked categories matched regardless of letter case. | feed_1 event with an attribute of category `person` (rule: `Person`). | `403`; `RB[GET]/doc/misp/feed-osint/[UUID].json - attribute with a blocked category: person`. |
| T-32 | `test_feed_event_attribute_blocked_tag` | 1 | 1.2 | Attribute blocked tag in a feed event. | feed_1 event (`tlp:clear`) with an attribute tagged `tlp:red`. | `403`; `RB... - attribute with a blocked tag: tlp:red`. |
| T-33 | `test_feed_event_attribute_required_taxonomy_non_allowed_tag` | 1 | 1.2 | Attribute holding a non-allowed tag of a required taxonomy. | feed_2 event (`tlp:clear`) with an attribute tagged `tlp:amber`. | `403`; `RB... - attribute has a non-allowed tag of required taxonomy tlp: tlp:amber`. |
| T-34 | `test_feed_event_non_blocked` | 1 | 1.2 | Compliant feed event forwarded. | feed_1 event `test_feed_event_non-blocked.json`. | `200`; no `request blocked` record. |
| T-35 | `test_feed_event_blocked_attribute_type` | 1 | 1.2 | Blocked attribute type in a feed event. | feed_1 event `test_feed_event_blocked_attribute_type.json`. | `403`; `RB... - attribute with a blocked type: email`. |
| T-36 | `test_feed_event_with_object_non_blocked` | 1 | 1.2 | Entities without distribution level are not rejected by the distribution rules. | `feed_event_with_object_flow("domain-ip", "domain")`. | `200`; no `request blocked` record. |
| T-37 | `test_feed_event_with_object_blocked` | 2 | 1.2 | Object rules still evaluated on feed objects. | Object `person` with a `domain` attribute; object `domain-ip` with an `email` attribute. | `403`; `RB... - object with a blocked type: person` / `RB... - attribute with a blocked type: email`. |
| T-38 | `test_feed_event_signature_passthrough` | 1 | 1.2, 4 | Event signature forwarded unaltered. | `[GET]feed1.com/doc/misp/feed-osint/[UUID].asc`, PGP signature body. | `200`; `received feed request - [GET]/...asc`; `` `feed_1` feed event signature response, passthrough``; no `request blocked`; body unchanged. |
| T-39 | `test_feed_signature_of_non_event_is_blocked` | 1 | 1.2 | Only event signatures are mediated. | `[GET]feed1.com/doc/misp/feed-osint/manifest.asc`. | `403`; `rejecting non allowed feed request to /doc/misp/feed-osint/manifest.asc`. |
| T-40 | `test_feed_cache_is_blocked_if_not_enabled` | 1 | 1.2 | Feed cache rejected without `allow_caching`. | `[GET]feed1.com/doc/misp/feed-osint/hashes.csv`. | `403`; `` endpoint /doc/misp/feed-osint/hashes.csv is not enabled for the `feed_1` feed, set `allow_caching: true` to allow it ``; `RB[GET]... - endpoint not allowed`. |
| T-41 | `test_feed_cache_is_allowed_if_enabled` | 1 | 1.2, 4 | Feed cache forwarded unaltered with `allow_caching`. | `[GET]feed2.com/feeds/misp/hashes.csv`, CSV body. | `200`; `received feed request - [GET]/feeds/misp/hashes.csv`; `` `feed_2` feed cache response, passthrough``; no `request blocked`; body unchanged. |
| T-42 | `test_feed_cache_wrong_method_is_blocked` | 1 | 1.2 | Feed endpoints only accept `GET`. | `[POST]feed2.com/feeds/misp/hashes.csv`. | `403`; `rejecting non allowed feed request to /feeds/misp/hashes.csv`. |
| T-43 | `test_feed_non_allowed_endpoint_is_blocked` | 1 | 1.2 | Any other file of the feed is rejected. | `[GET]feed1.com/doc/misp/feed-osint/hashes.txt`. | `403`; `rejecting non allowed feed request to ...hashes.txt`; `RB[GET]... - endpoint not allowed`. |
| T-44 | `test_feed_request_from_unknown_src_host_is_blocked` | 1 | 1.2 | Only declared instances can fetch a feed. | feed_1 manifest request from 99.99.99.99. | `403`; `RB[GET]/doc/misp/feed-osint/manifest.json - source host 99.99.99.99 does not exist in instances hosts mapping`. |
| T-45 | `test_feed_request_to_non_feed_path_is_blocked` | 1 | 1.1, 1.2 | A path of a feed host outside the feed url is processed as an instance flow. | `[GET]feed1.com/doc/misp/other-feed/manifest.json`, source 10.0.0.1. | `403`; `destination host feed1.com does not exist in instances hosts mapping`. |
| T-46 | `test_feed_non_200_response_passthrough` | 5 | 1.2 | Redirection / not modified responses carry no feed data and are forwarded. | feed_1 manifest request, empty response with status 301, 302, 304, 307, 308. | Original status code; no `request blocked` record. |
| T-47 | `test_feed_non_200_success_response_is_blocked` | 3 | 1.2 | A successful status other than `200` is rejected. | feed_1 event request, response `test_feed_event_blocked_attribute_type.json` with status 201, 203, 206. | `403`; `RB... - unexpected feed response status code <code>`. |
| T-48 | `test_feed_invalid_manifest_is_blocked` | 1 | 1.2 | A manifest that is not JSON is rejected. | feed_1 manifest, response `text/html` `<html>not a manifest</html>`. | `403`; `RB[GET]/doc/misp/feed-osint/manifest.json - invalid JSON body`. |
| T-49 | `test_feed_host_connection_is_allowed` | 1 | 1.3 | Upstream connections to a feed host only at its declared port. | `server_connect` for `feed1.com:443`, then `feed1.com:4444`. | `data.server.error is None`, then `data.server.error == "connection not allowed."`. |
| T-50 | `test_rules_pull` | 39 | 1.1 | PULL content, compartment and endpoint rules (data driven). | Scenario request with the fixture as `200` response body; `request` then `response`. | `expected_status_code`; every `expected_logs` entry; the allowed records (`assert_scenario_records`). See Section 3.3 and Appendix A.1. |
| T-51 | `test_rules_push` | 68 | 1.1 | PUSH content, compartment and endpoint rules (data driven). | Scenario request with the fixture as request body, `200` response; `request` then `response`. | As T-50. See Section 3.3 and Appendix A.2. |
| T-52 | `test_pull_XUserOrgUUID_mismatch` | 3 | 1.1 | Requesting organisation not member of the sharing group of the event, of an attribute, of an object. | `[GET]instance1-comp1.com` + EV, source 20.0.0.2; response fixture `test_event_xuserorguuid-blocked_sharing_group.json` (sharing group on the event), `...-attribute_blocked_sharing_group.json` (on an attribute), `...-object-attribute_blocked_sharing_group.json` (on an object); header `X-UserOrgUUID: 8b9661a3-...`. | `403`; `RB[GET]EV - user with organisation uuid: 8b9661a3-8544-4f8d-94be-cd7ebe87e922 (X-UserOrgUUID) not in sharing group`. |
| T-53 | `test_pull_XUserOrgUUID_all_orgs_server_skips_check` | 1 | 1.1, 4 | A sharing group server with `all_orgs` skips the membership check. | As T-52 (event variant) with `SharingGroupServer: [{"all_orgs": true, ...}]`. | `200`; `` sharing group server with `all_orgs` flag found, skip X-UserOrgUUID check ``; no `not in sharing group` record. |
| T-54 | `test_pull_XUserOrgUUID_does_not_persist_across_flows` | 1 | 1.1 | The header value only applies to its own flow. | Two successive pulls of the event variant: with a non member header, then without header. | First `403`; second `200` without `not in sharing group`; no `X-UserOrgUUID` key in any `mg.config["instances"][*]`. |
| T-55 | `test_no_config_file` | 2 | 2, 3 | Start-up without configuration file, or with the `config` option unset. | `configure` with `config="./test/not-found.json"`, then with `config=""`. | `SystemExit` with code `1`; `` failed to load config file, use: `--set config=config.json` ``; no configuration loaded. |
| T-56 | `test_invalid_config_file` | 1 | 2, 3 | Start-up with an invalid configuration. | `configure` with `test_invalid_config.json` (`{}`). | `SystemExit` with code `1`; `failed to load config file: `; no configuration loaded. |
| T-57 | `test_schema_validation_error_does_not_log_schema` | 1 | 2, 3, 4 | Schema violation is logged with its location only, and terminates. | Copy of the test configuration with `instances.instance_1_1.port = "not a port"`. | `SystemExit` raised; `failed to load config file: invalid configuration: 'not a port' is not of type 'integer' (at: instances/instance_1_1/port)`; neither `$schema` nor `description` in the log. |
| T-58 | `test_allowed_flow_is_logged_with_source` | 1 | 4 | Allowed request and response are recorded with their source. | feed_1 event `test_feed_event_non-blocked.json` from 10.0.0.1. | `200`; `request allowed: [GET]<path> - source: 10.0.0.1 (instance_1_1)`; `response allowed: [GET]<path> - source: 10.0.0.1 (instance_1_1)`. |
| T-59 | `test_blocked_flow_is_logged_with_source` | 1 | 4 | Blocked flow recorded with its source and not as allowed. | feed_1 event `test_feed_event_blocked_attribute_type.json` from 10.0.0.1. | `403`; `RB[GET]<path> - attribute with a blocked type: email - source: 10.0.0.1 (instance_1_1)`; no `response allowed` record. |
| T-60 | `test_shutdown_is_logged` | 1 | 3, 4 | Shutdown recorded; a normal exit does not trigger the unload protection. | `done()` in a mitmproxy test context whose `should_exit` is set. | `MispGuard shutting down`; no `MispGuard unloaded while mitmproxy is running` record. |
| T-61 | `test_config_reload` | 1 | 2, 4 | Reload of a modified configuration; invalid modification rejected while the previous one stays enforced; the directory of the file is watched. | Configure from a temporary copy; set `feeds.feed_1.allow_caching` to `true` and call `config_watcher.reload_if_changed(path)`; then write `{"instances": {}}` and call it again; then delete the file and call it again. | `mg.watched_dir` is the temporary directory; `allow_caching` is `false`, then `true`; after the invalid write `failed to reload config file, keeping the previous configuration`, `allow_caching` still `true` and `instance_1_1` still in `instances_host_mapping`; after the deletion no exception, `failed to read config file <path>, keeping the previous configuration` and `allow_caching` still `true`. |
| T-62 | `test_unloading_the_addon_stops_mitmproxy` | 2 | 3, 4 | When mitmproxy unloads the addon without exiting (modified `mispguard.py`), the addon stops mitmproxy; not when mitmproxy is exiting. | `stop_proxy_if_unloaded()` in a mitmproxy test context, `master.shutdown` replaced by a recorder; `should_exit` not set, then set. | Not set: `shutdown` called once and record `MispGuard unloaded while mitmproxy is running`; set: no call, no record. |
| T-63 | `test_response_to_a_rejected_request_is_not_evaluated` | 1 | 1.1, 4 | The `403` set by the TSF when it rejects a request is not evaluated again by the `response` hook; the rejection is recorded once, with the declared source instance although the flow was not classified. | `[GET]unknown.example:443/events/view/1` from 10.0.0.1; `request` then `response`. | `403`; a single `request blocked:` record, `request blocked: [GET]/events/view/1 - destination host unknown.example does not exist in instances hosts mapping - source: 10.0.0.1 (instance_1_1)`; no `response allowed`. |
| T-64 | `test_watchdog_logger_level` | 1 | 4 | `logging.yaml` sets the level of the `watchdog` logger. | Level of `logging.getLogger("watchdog")` after the import of the addon. | `WARNING`. |
| T-65 | `test_instances_are_recognised_by_host_name_and_ip_address` | 1 | 1.1, 4 | A source given by its host name and a destination given by its IP address are recognised. | `[GET]10.0.0.1` + EV from the peer `instance1-comp2.com`, compliant event response. | `200`; `request allowed` and `response allowed` with `source: instance1-comp2.com (instance_2_1)`; flow classified `instance_2_1` to `instance_1_1`. |
| T-66 | `test_method_mismatch_on_a_mediated_path_is_blocked` | 5 | 1.1, 4 | A mediated path requested with another method is rejected. | `[GET]/events/add/metadata:1`, `[PUT]/events/edit/[UUID]`, `[POST]/events/view/[UUID]`, `[GET]/servers/postTest`, `[POST]/galaxy_clusters/view/[UUID]` from 20.0.0.2. | `403`, body `Forbidden`, `Content-Type: text/plain`; `rejecting non allowed request to <path>`; `RB[<METHOD>]<path> - endpoint not allowed - source: 20.0.0.2 (instance_2_2)`. |
| T-67 | `test_mediated_endpoint_is_forwarded` | 8 | 1.1, 4 | The mediated endpoints without content inspection are forwarded. | `[GET]/servers/getVersion`, `[POST]/servers/postTest`, `[GET]/users/view/me.json`, `[GET]/servers/getAvailableSyncFilteringRules`, `[POST]/events/filterEventIdsForPush`, `[POST]/events/index` and `[POST]/galaxy_clusters/restSearch` with `{"minimal": 1, "published": 1}`, `[HEAD]/events/view/[UUID]`, from 20.0.0.2 to instance1-comp1.com. | `200`; `request allowed` and `response allowed` records with the source; no `request blocked` record. |
| T-68 | `test_index_requests_require_minimal_and_published` | 8 | 1.1 | `/events/index` and `/galaxy_clusters/restSearch` require `minimal: 1` and `published: 1`. | Both paths with `{"minimal": 1}`, `{"minimal": 1, "published": 0}`, `{"published": 1}` and a non JSON body. | `403`; `RB[POST]<path> - {'minimal': 1, 'published': 1} is required for <path> requests`, or `unexpected error, rejecting request` for the non JSON body. |
| T-69 | `test_sightings_are_allowed_if_enabled` | 3 | 1.1, 4 | The sighting endpoints are allowed towards an instance with `allow_sightings`. | `[POST]instance1-comp4.com` + `/sightings/filterSightingUuidsForPush/[UUID]`, `/sightings/restSearch/event`, `/sightings/bulkSaveSightings/[UUID]` from 10.0.0.1. | `200`; `request allowed` and `response allowed` records. |
| T-70 | `test_untagged_event_is_blocked_if_taxonomies_are_required` | 1 | 1.1 | An event without `Tag` property is rejected under required taxonomies. | PUSH of `test_event_non-blocked.json` (no `Tag`) from 40.0.0.1 (instance_1_4, `required_taxonomies: [tlp]`). | `403`; `RB[POST]/events/add/metadata:1 - event is missing required taxonomies - source: 40.0.0.1 (instance_1_4)`. |
| T-71 | `test_shadow_attributes_required_taxonomies` | 5 | 1.1 | Required taxonomies of the shadow attributes (no inheritance from an event). | PULL of shadow attributes from instance1-comp4.com, the shadow attribute without `Tag`, tagged `pap:white`, `tlp:amber`, `tlp:green` and `tlp:amber`, or `tlp:green`. | `403` with `attribute is missing required taxonomies`, `attribute is missing required taxonomy: tlp` (twice), `attribute has a non-allowed tag of required taxonomy tlp: tlp:amber`; `200` for `tlp:green`. |
| T-72 | `test_event_with_a_non_allowed_tag_of_a_required_taxonomy` | 1 | 1.1 | Reason of a non-allowed tag of a required taxonomy on an instance flow. | PUSH from 40.0.0.1 of an event tagged `tlp:green` and `TLP:Amber`. | `403`; `RB... - event has a non-allowed tag of required taxonomy tlp: TLP:Amber`. |
| T-73 | `test_analyst_relationship_related_object_rules` | 8 | 1.1 | Relationship related to a galaxy cluster, a note, an opinion or another relationship (recursive). | `[POST]/analyst_data/pushAnalystData` from 20.0.0.2 with the related entity at distribution `0` or `1`. | `403` with `galaxy cluster has blocked distribution level: 0` or `analyst data has blocked distribution level: 0` for `0`; `200` with the allowed records for `1`. |
| T-74 | `test_pull_XUserOrgUUID_member_organisation_is_allowed` | 1 | 1.1 | `X-UserOrgUUID` naming a member organisation of the sharing group. | As T-52 (event variant) with `X-UserOrgUUID: 87c33ffe-f83c-4eb1-be09-51f767f6fd5a`. | `200`; `request allowed` and `response allowed` records. |
| T-75 | `test_pull_XUserOrgUUID_object_attribute_sharing_group` | 2 | 1.1 | `X-UserOrgUUID` checked against the sharing group of an object attribute. | T-52 object fixture with the sharing group moved to the object's attribute; member, then non member header. | `200`; then `403` with `user with organisation uuid: 8b9661a3-... (X-UserOrgUUID) not in sharing group`. |
| T-76 | `test_unparsable_request_body_is_blocked` | 6 | 1.1 | Request bodies that cannot be parsed are rejected. | PUSH `/events/add` with `{"event": {}}` and a non JSON body; `/events/edit/[UUID]` with an empty body; non JSON body to `/galaxies/pushCluster`, `/sightings/bulkSaveSightings/[UUID]`, `/analyst_data/pushAnalystData`. | `403` with `` no `Event` property in request body ``, `invalid JSON body` (twice), or the JSON decoder error `Expecting value: line 1 column 1 (char 0)`. |
| T-77 | `test_unparsable_response_body_is_blocked` | 5 | 1.1 | Response bodies that cannot be parsed are rejected. | PULL of an event (non JSON, `{"event": {}}`), of shadow attributes, of a galaxy cluster and of a note, with an unparsable body. | `request allowed`; then `403` with `invalid JSON body`, `` no `Event` property in request body `` or the JSON decoder error. |
| T-78 | `test_empty_message_bodies_are_blocked` | 1 | 1.1 | Absent message bodies. | PUSH with `request.content = None`; PULL with `response.content = None`; PULL whose request content is `None` at the response stage. | `403` with `empty message body` (twice) and `empty request body`. |
| T-79 | `test_invalid_feed_manifest_body_is_blocked` | 1 | 1.2 | A feed manifest that is JSON but not an object. | feed_1 manifest with body `[]`. | `403`; `RB[GET]/doc/misp/feed-osint/manifest.json - invalid feed manifest body`. |
| T-80 | `test_malformed_message_is_rejected` | 10 | 1.1, 4 | A malformed message raises an error in the rule engine; the inner catch of the hook rejects it. | PUSH (request) and PULL (response) of an event whose attribute has no `type` or no `category`, whose object has no `name` or no `Attribute`, or with a relationship without `related_object_type`. | `403`; `RB... - unexpected error, rejecting request` (resp. `response`) with the source; no `unexpected error in the ... hook` record (`fail_closed` not reached). |
| T-81 | `test_malformed_galaxy_cluster_push_is_rejected` | 3 | 1.1 | Malformed galaxy cluster pushes. | `[POST]/galaxies/pushCluster` with `[{"GalaxyCluster": {}}]`, `[{}]`, and an object instead of a list. | `403`; `unexpected error, rejecting request`. |
| T-82 | `test_allowlisted_flow_from_undeclared_source_response` | 1 | 1.1, 4 | The `response` hook of an allowlisted flow verifies the source. | `response` for `snort-org-site.s3.amazonaws.com/rules.tar.gz` from 99.9.9.9. | `403`; `RB[GET]/rules.tar.gz - source host 99.9.9.9 does not exist in instances hosts mapping - source: 99.9.9.9`; no `response allowed`. |
| T-83 | `test_allowlisted_domain_on_another_port_and_path` | 1 | 1.1 | The domain allowlist applies to any port and path. | `[GET]snort-org-site.s3.amazonaws.com:8080/other/path?x=1` from 20.0.0.2. | `200`; allowed records; body unaltered. |
| T-84 | `test_feed_url_port_scheme_and_overlapping_paths` | 3 | 1.2 | Feed url with an explicit port and the `http` scheme; most specific feed path first. | Configuration with `feed_3` = `http://feed3.com:8080/misp` and `feed_4` = `https://feed1.com/doc/misp/feed-osint/sub`; manifest requests to `feed3.com:8080/misp`, `feed1.com/doc/misp/feed-osint` and `feed1.com/doc/misp/feed-osint/sub`. | `200`; flow attributed to `feed_3`, `feed_1` and `feed_4` respectively; allowed records. |
| T-85 | `test_feed_port_is_part_of_the_feed_url` | 1 | 1.2 | The default port of the scheme does not match a feed declared with an explicit port. | `[GET]feed3.com:80/misp/manifest.json` with the configuration of T-84. | `403`; processed as an instance flow: `destination host feed3.com does not exist in instances hosts mapping`. |
| T-86 | `test_non_allowed_feed_response_is_blocked` | 1 | 1.2 | `response` hook for a non mediated feed endpoint. | `response` for `[GET]feed1.com/doc/misp/feed-osint/other.txt`. | `rejecting non allowed feed response from /doc/misp/feed-osint/other.txt`; `403` with `endpoint not allowed`. |
| T-87 | `test_feed_error_response_is_forwarded_unaltered` | 2 | 1.2 | Feed error responses are forwarded. | feed_1 manifest, response `404` or `500` with body `error page`. | Status and body unchanged; no `request blocked` record. |
| T-88 | `test_server_connect_decisions` | 9 | 1.3, 4 | Decisions of `server_connect`. | Instance by host name and by IP at its port, at another port; allowlisted domain at 443 and 8080; feed host at its port and at another port; undeclared host. | `error is None` when allowed; otherwise `connection not allowed.` with `destination port <port> for host <host> is not allowed` for the instance cases; no `unexpected error` record. |
| T-89 | `test_proxy_option_is_reverted_after_start_up` | 7 | 1.4, 4 | Every enforced option is reverted when changed at run time. | `options.update` of `rawtcp=True`, `websocket=True`, `tcp_hosts`, `udp_hosts`, `ignore_hosts` = `[".*"]`, `allow_hosts` = `["instance1-comp1.com"]`, `stream_large_bodies="1k"` after load. | Option back to its enforced value; `mitmproxy option <name> set to <value>, <reason>` (`streamed bodies are not inspected` for `stream_large_bodies`, otherwise `non HTTP traffic is not allowed`). |
| T-90 | `test_schema_constraints` | 9 | 2, 3, 4 | Schema constraints not exercised by T-23 and T-57. | Feed identifier `Feed-1`; `can_reach` key `Compartment-1` and value `Compartment-2`; feed url `not a uri`; feed type `csv`; `allowlist.domains` removed; `blocked_attribute_types` removed from an instance, `blocked_object_types` from a feed, `required_taxonomies` from a rule set. | `SystemExit(1)`; `failed to load config file: invalid configuration: ` with the corresponding message. |
| T-91 | `test_non_json_config_file_at_start_up` | 1 | 2, 3, 4 | A configuration file that is not JSON stops the start-up. | `configure` with a file containing `{`. | `SystemExit(1)`; `failed to load config file: Expecting property name ...`; no `MispGuard initialized`. |
| T-92 | `test_config_reload_is_applied_in_the_event_loop` | 1 | 2, 4 | A change detected by the watchdog thread is applied by the event loop of mitmproxy, never by the watchdog thread. | Modify the file; dispatch a `FileModifiedEvent` from another thread; then run the event loop. | Configuration unchanged after the dispatch; replaced once the loop has run; `<file> modified, reloading addon...`. |
| T-93 | `test_config_reload_on_real_file_system_events` | 1 | 2 | Real watchdog events: modification of the file, and replacement by a renamed temporary copy. | Write the file in place; then `os.replace` a temporary copy over it; run the event loop. | Each change applied within 5 s. |
| T-94 | `test_failure_to_schedule_a_reload_is_logged` | 1 | 2, 4 | The watcher thread does not raise when the reload cannot be scheduled. | `call_soon_threadsafe` failing with `Event loop is closed` for the reload; `on_modified`. | `failed to schedule the reload of the config file, keeping the previous configuration: Event loop is closed`. |
| T-95 | `test_config_reload_edge_cases` | 1 | 2, 4 | Reload edge cases and configuration records. | Load; reload with unchanged content and for another file; non JSON content; deletion of the file and `configure`. | `configuration loaded`, the dumped configuration and `MispGuard initialized`; no record and no reload for the unchanged content or another file; `<file> modified, reloading addon...` and `failed to reload config file, keeping the previous configuration: Expecting property name ...`; `config file <file> not found, keeping the previous configuration`; configuration unchanged. |
| T-96 | `test_config_option_change_and_flow_after_reload` | 1 | 2, 1.1 | A change of the `config` option loads and watches the new file; the next flows use the new rules. | Compliant event pull; `config` set to a file in another directory adding `ip-src` to the blocked types of instance_1_1; the same pull. | `200`, then `watched_dir` is the new directory and `403` with `attribute with a blocked type: ip-src`. |
| T-97 | `test_start_up_without_a_tsf_file` | 2 | 3, 4 | The TOE does not start without `config.schema.json` or `logging.yaml` in its working directory. | Separate Python process loading the addon from a directory without one of the files. | Exit status `1`; `No such file or directory: 'logging.yaml'`, or the record `failed to load config file: [Errno 2] No such file or directory: 'config.schema.json'` in `logs/misp-guard.log`. |
| T-98 | `test_command_line_exit_status_on_invalid_configuration` | 1 | 3, 4 | The real command line stops with exit status `1` on an invalid configuration. | `mitmdump -q -s mispguard.py --set config=config.json` with `{}`. | Exit status `1`; `failed to load config file: invalid configuration: ` in `logs/misp-guard.log`. |
| T-99 | `test_command_line_mediates_the_traffic` | 1 | 1.1, 3, 4 | The TOE started with the real command line mediates a flow and stops cleanly. | `mitmdump -s mispguard.py --set config=config.json` on a free local port; HTTP request through the proxy to `unknown.example`; `SIGINT`. | Response `403` `Forbidden`; record `RB[GET]/events/view/1 - source host 127.0.0.1 does not exist in instances hosts mapping - source: 127.0.0.1`; exit status `0`; `MispGuard shutting down`; no `MispGuard unloaded while mitmproxy is running`. |
| T-100 | `test_control_characters_are_removed_from_the_records` | 2 | 4 | The records of a flow carrying control characters stay one line each with the formatter of the TOE. | PUSH from 40.0.0.1 whose path, or whose second `tlp` tag, carries `\r\nINFO - request allowed: forged\x00\x1b[2J\t\x7f`; records formatted by `SafeFormatter`. | Every line starts with its level; no forged `INFO - request allowed` line; the `request blocked` record holds the sanitised text on a single line. |
| T-101 | `test_sanitize_log_input` | 1 | 4 | `sanitize_log_input` removes every control character. | All characters `0x00` to `0x1f` and `0x7f`, with non ASCII letters. | Only the non control characters remain. |
| T-102 | `test_logging_configuration` | 1 | 4 | The handlers configured by `logging.yaml`. | Root handlers after the import of the addon; one record formatted by the file handler. | One file handler (`TimedRotatingFileHandler`, level INFO, `when` `D`, 365 backups, `logs/misp-guard.log`) and one console handler, both with `SafeFormatter`; record `<date> <time>,<ms> - mispguard - ERROR - request blocked: ab`. |
| T-103 | `test_source_of_undeclared_and_non_http_flows` | 1 | 1.4, 4 | The source suffix of an undeclared source and of non HTTP flows. | Blocked HTTP flow from 99.9.9.9; TCP, UDP and WebSocket flows from 10.0.0.1 and 99.9.9.9; TCP flow without a server address. | Records ending with `source: 99.9.9.9`, `source: 10.0.0.1 (instance_1_1)`, `source: 99.9.9.9`; `RB[TCP]unknown - non HTTP traffic not allowed`. |
| T-104 | `test_fail_closed_on_non_http_message_hooks` | 2 | 1.4, 4 | A failing `tcp_message` / `udp_message` still drops the content. | Fault injection: a message whose first change raises `RuntimeError('injected')`. | `unexpected error in the <hook> hook, rejecting: RuntimeError('injected')`; content `b""`. |
| T-105 | `test_fail_closed_on_websocket_message_hook` | 1 | 1.4, 4 | A failing `websocket_message` still drops the message. | As T-104 for a WebSocket message. | `unexpected error in the websocket_message hook, rejecting: RuntimeError('injected')`; message dropped. |
| T-106 | `test_fail_closed_on_non_http_start_hooks` | 3 | 1.4, 4 | A failing `tcp_start`, `udp_start` or `websocket_start` is recorded. | Fault injection: `forbidden_connection` raising. | `unexpected error in the <hook> hook, rejecting: RuntimeError('injected')`; no exception escapes. |
| T-107 | `test_failure_of_the_fail_secure_action_is_logged` | 1 | 1.4, 4 | Failure of the fail-secure action itself. | `tcp_message` on a flow without messages. | `failed to reject after an error in tcp_message: IndexError('list index out of range')`. |
| T-108 | `test_letter_case_insensitive_matching_on_instance_flows` | 4 | 1.1 | Letter case insensitive matching on instance flows. | PUSH from 20.0.0.2 of an event tagged `TLP:RED`, with an attribute of type `EMAIL`, with an object `Person`, with the sharing group `B9E656BA-...` in upper case. | `403` with `event has blocked tag: TLP:RED`, `attribute with a blocked type: EMAIL`, `object with a blocked type: Person`, `event has blocked sharing group uuid: B9E656BA-...`. |
| T-109 | `test_record_levels` | 1 | 4 | Level of the records. | Allowed pull with the `all_orgs` sharing group server and a non member header; rejected `[GET]/users`. | INFO for `configuration loaded`, `MispGuard initialized`, `request allowed`, `response allowed`; WARNING for `` sharing group server with `all_orgs` flag found ``; ERROR for `rejecting non allowed request` and `request blocked`. |
| T-110 | `test_invalid_feed_event_body_is_blocked` | 2 | 1.2 | A feed event without `Event` property or with an empty body. | feed_1 event request, response `{"event": {}}` or empty. | `403` with `` no `Event` property in request body `` or `invalid JSON body`, with the source. |
| T-111 | `test_scenario_names_are_unique` | 2 | — | The scenario names of T-50 and T-51 are unique (a duplicated name hides a duplicated or mislabelled scenario). | Names of the pull and push scenario files. | No duplicated name. |
| T-112 | `test_command_line_does_not_stream_bodies` | 1 | 1.1, 1.4, 3, 4 | With `stream_large_bodies` on the real command line, large bodies are still buffered and evaluated in both directions. | `mitmdump -s mispguard.py --set config=config.json --set stream_large_bodies=1k`; a local upstream at `127.0.0.2`; source and destination instances blocking `tlp:red`; a PUSH `[POST]/events/add` and a PULL `[GET]/events/view/[UUID]` of a 5 KB event tagged `tlp:red`. | Both `403`; the upstream receives only the PULL request `[GET]/events/view/[UUID]`, whose response is rejected, and not the PUSH; records `mitmproxy option stream_large_bodies set to None, streamed bodies are not inspected`, `RB[POST]/events/add - event has blocked tag: tlp:red`, `RB[GET]/events/view/[UUID] - event has blocked tag: tlp:red`; no `empty message body`. |

| T-113 | `test_command_line_intercepts_tls` | 2 | 1.1, 3, 4 | The TOE with TLS interception, configured as in AGD_PRE.md: the source is presented the interception certificate, the messages are evaluated after decryption, and nothing is relayed to a destination whose certificate cannot be verified. | `mitmdump -s mispguard.py --set config=config.json --certs *=cert.pem`, with (`True`) or without (`False`) `--set ssl_verify_upstream_trusted_ca=` the certificate authority of the destination; a TLS destination server at `127.0.0.2`; a source trusting only the certificate authority of the interception certificate, connecting through `CONNECT`; a PUSH of an event tagged `tlp:red`, a PUSH of an event tagged `tlp:green` and a PULL of an event tagged `tlp:red`. | The certificate presented to the source is the interception certificate. Destination trusted: `403`, `200`, `403`; the destination receives exactly the compliant PUSH and the PULL request, whose response is rejected; both `RB... - event has blocked tag: tlp:red` records. Destination not trusted: `403`, `502`, `502`; the destination receives no HTTP request. |
| T-114 | `test_error_in_the_evaluation_rejects_the_flow` | 6 | 1.1, 1.2, 4 | Each `except` clause inside the `request` and `response` hooks rejects the flow. | Fault injection: `enrich_feed_flow` (feed flow, `request` and `response`), `src_instance_is_allowed` (allowlisted URL from 10.0.0.1, `request` and `response`) raising `RuntimeError`; `enrich_feed_flow` and `enrich_flow` (instance flow, `response`) raising `ForbiddenException('injected')`. | `403`, `Forbidden`, `text/plain`; `RB<path> - unexpected error, rejecting request` / `... rejecting response`, or `RB<path> - injected`; no `unexpected error in the <hook> hook` record (the error does not reach `fail_closed`). |
| T-115 | `test_compliant_analyst_data_at_every_level_is_allowed` | 1 | 1.1 | Compliant analyst data attached to the event, to an attribute and to an object does not block the event. | PULL from 20.0.0.2 of a compliant event with a note, an opinion and a relationship of distribution `1` on the event, on its attribute and on an object. | `200`; `request allowed` and `response allowed` records. |
| T-116 | `test_pull_XUserOrgUUID_servers_without_all_orgs` | 2 | 1.1 | A sharing group server without the `all_orgs` flag does not include the organisation; the next servers are still examined. | PULL of an event whose sharing group has the servers `[all_orgs: false]` or `[all_orgs: false, all_orgs: true]`, with an `X-UserOrgUUID` of a non member organisation. | `403` with `user with organisation uuid: 8b9661a3-... (X-UserOrgUUID) not in sharing group`; `200` with the allowed records. |
| T-117 | `test_pull_sightings_with_invalid_body_is_blocked` | 1 | 1.1 | A PULL of sightings whose response is not JSON. | `[POST]instance1-comp4.com/sightings/restSearch/event` from 10.0.0.1, response `not json`. | `403` with `Expecting value: line 1 column 1 (char 0)`. |
| T-118 | `test_streamed_message_body_is_rejected` | 3 | 1.2, 1.4 | A message without content (streamed body) cannot be parsed. | `get_feed_manifest_from_message`, `get_shadow_attributes_from_message`, `get_galaxy_cluster_from_message` on a message whose content is `None`. | Exception `empty message body`. |
| T-119 | `test_required_taxonomy_without_allowed_tags` | 2 | 1.1 | A required taxonomy without `allowed_tags` entry accepts every tag of the taxonomy, but the event needs one. | Every instance requiring `tlp` with `allowed_tags: {}`; PULL of an event tagged `tlp:amber`, or `type:osint`. | `200` with the allowed records; `403` with `event is missing required taxonomy: tlp`. |

| T-120 | `test_flow_not_allowed_by_any_check_is_rejected` | 4 | 1.1, 1.2, 4 | Fail closed: a flow that no check allowed or rejected is rejected instead of being forwarded. | Fault injection: `src_instance_is_allowed` returning `False` (allowlisted URL from 10.0.0.1, `request` and `response`); `can_reach_compartment` returning `False` (instance flow, `response`); `enrich_feed_flow` producing a feed flow that is neither a manifest, an event, a signature nor a cache file (`200` manifest response). | `403`, `Forbidden`, `text/plain`; `RB<path> - not allowed, rejecting request` / `... rejecting response`, or `RB<path> - unexpected feed response, rejecting response`; no `allowed` record. |

Total: 120 test functions, 347 test cases.

### 3.3. Data Driven Scenario Families

All PULL scenarios set the fixture as the `200` response body; all PUSH scenarios set it as the request body with a `200` response. The client port is `22` in every scenario. Each scenario asserts the status code and the `RB<path> - <reason>` record (for the blocked ones); the allowed scenarios (empty `expected_logs` list) assert the `200` status code and the `request allowed` and `response allowed` records with their source, and the blocked ones the absence of a `response allowed` record. The scenario names are unique (T-111).

| Family | Test | Count | Stimulus | Behaviour demonstrated | Allowed / blocked |
|-|-|-|-|-|-|
| PL-1 Event content | `test_rules_pull` | 19 | `[GET]instance1-comp1.com` + EV from 10.0.0.2 (rules of the **destination** instance_1_1). | Event, attribute and object-attribute blocked tags; event, attribute, object and object-attribute distribution levels; event, attribute, object and object-attribute blocked sharing groups; attribute and object-attribute types and categories; object type; shadow attribute type inside an event; event report distribution level; a compliant event. | 1 / 18 |
| PL-2 Compartment | `test_rules_pull` | 1 | `[GET]instance1-comp2.com` + EV from 30.0.0.1. | `cannot reach compartment`. | 0 / 1 |
| PL-3 Required taxonomies | `test_rules_pull` | 4 | `[GET]instance1-comp4.com` + EV from 10.0.0.1 (rules of instance_1_4). | Event without a `tlp` tag; event holding only a non-allowed `tlp` tag (`tlp:amber`); event holding a blocked tag (`tlp:rainbow`); event holding an allowed `tlp` tag. | 1 / 3 |
| PL-4 Shadow attributes | `test_rules_pull` | 5 | `[GET]instance1-comp1.com/shadow_attributes/index/...` from 10.0.0.2. | Shadow attribute blocked tag, distribution level, sharing group, type, category. | 0 / 5 |
| PL-5 Galaxy clusters | `test_rules_pull` | 2 | `[GET]instance1-comp4.com/galaxy_clusters/view/[UUID]` from 10.0.0.1. | Galaxy cluster distribution level, blocked and compliant. | 1 / 1 |
| PL-6 Sightings | `test_rules_pull` | 1 | `[POST]instance1-comp4.com/sightings/restSearch/event` from 10.0.0.1 (`allow_sightings: true`). | Conditional endpoint enabled; content forwarded. | 1 / 0 |
| PL-7 Analyst data | `test_rules_pull` | 7 | `[GET].../analyst_data/index/{Note,Opinion,Relationship}/uuid[]:[UUID].json` and `[POST]/analyst_data/indexMinimal`. | Note, opinion and relationship distribution level blocked; opinion, note and relationship compliant; `indexMinimal` forwarded. | 4 / 3 |
| PS-1 Event content | `test_rules_push` | 36 | `[POST]instance1-comp2.com/events/add/metadata:1` and `/events/edit/[UUID]/metadata:1` from 20.0.0.2 (rules of the **source** instance_2_2). | The PL-1 behaviours for both `add` and `edit`; compliant event added and edited. | 2 / 34 |
| PS-2 Compartment | `test_rules_push` | 2 | `add` / `edit` to instance1-comp2.com from 30.0.0.1. | `cannot reach compartment`. | 0 / 2 |
| PS-3 Required taxonomies | `test_rules_push` | 8 | `add` / `edit` to instance1-comp1.com from 40.0.0.1 (rules of the source instance_1_4, demonstrating the origin of the rules for PUSH). | The PL-3 behaviours for `add` and `edit`. | 2 / 6 |
| PS-4 Galaxy clusters | `test_rules_push` | 2 | `[POST]instance1-comp1.com/galaxies/pushCluster` from 40.0.0.1. | Galaxy cluster distribution level, blocked and compliant. | 1 / 1 |
| PS-5 Sightings | `test_rules_push` | 1 | `[POST]instance1-comp4.com/sightings/bulkSaveSightings/[UUID]` from 10.0.0.1. | Conditional endpoint enabled; content forwarded. | 1 / 0 |
| PS-6 Analyst data in events | `test_rules_push` | 9 | `add` to instance1-comp2.com from 20.0.0.2. | Note, opinion and relationship with a blocked distribution level attached to the event, to an attribute and to an object. | 0 / 9 |
| PS-7 Standalone analyst data | `test_rules_push` | 10 | `[POST]instance2-comp1.com/analyst_data/pushAnalystData` and `/analyst_data/filterAnalystDataForPush` from 10.0.0.1. | Note, opinion and relationship distribution level blocked and compliant; relationship whose related event, attribute or object has a blocked distribution level; `filterAnalystDataForPush` forwarded. | 4 / 6 |
| **Total** | | **107** | | | **18 / 89** |

### 3.4. Observations on the Test Suite

The observations made on the test suite during the analysis are resolved; they are kept for the traceability of the changes of the suite.

| Id | Observation | Resolution |
|-|-|-|
| O-01 | T-55 and T-56 asserted the record only inside an `except SystemExit:` branch: they would have passed without any assertion if the TSF had not terminated. | Resolved: both tests use `pytest.raises(SystemExit)` and assert the exit code `1`, the record, and that no configuration is loaded; T-55 also covers an unset `config` option. |
| O-02 | `test_push_scenarios.json` contained two identical scenarios named `push_edit_event_blocked_attribute_tags`; `push_edit_event_blocked_object_attribute_tags` used the attribute fixture; `push_new_event_blocked_distribution` duplicated `push_new_event_blocked_event_distribution`. | Resolved: duplicates removed, the object attribute fixture used; T-111 rejects duplicated scenario names. |
| O-03 | `push_new_event_blocked_object_attribute_type` used the attribute fixture; there was no `push_new_event_blocked_attribute_type` scenario. | Resolved: the object attribute scenario uses `test_event_blocked_object_attribute_type.json`; `push_new_event_blocked_attribute_type` and `push_edit_event_blocked_object_attribute_type` added. |
| O-04 | `pull_analyst_note_non-blocked` requested the `Opinion` endpoint with a note fixture; `pull_galaxy_blocked_distribution_evel` contained a typographical error. | Resolved: the scenario requests `/analyst_data/index/Note/...`; renamed `pull_galaxy_blocked_distribution_level`. |
| O-05 | The allowed scenarios asserted only the status code; the `request allowed` / `response allowed` records were only asserted on a feed flow and an allowlisted flow. | Resolved: T-50 and T-51 assert the allowed records of every allowed scenario (`assert_scenario_records`), as do T-65 to T-75 and the other new allowed flow tests. |
| O-06 | The records captured with `caplog` are not formatted by the `SafeFormatter` of the TSF, no test observed the removal of the control characters. | Resolved: T-100 formats the records of a flow with the `SafeFormatter`, T-101 tests `sanitize_log_input`, T-102 asserts that the handlers of `logging.yaml` use the `SafeFormatter`. |
| O-07 | The line coverage was not measured. | Resolved: `pytest-cov` is part of the locked test tools and the `coverage` job of the continuous integration enforces a minimum coverage of 85 %. The code coverage is a complement to, not a substitute for, the coverage analysis of Section 5. |
| O-08 | The branch coverage was not measured. Measured, it showed `except` clauses of the `request` and `response` hooks that no test reached, and branches of the rules that were only taken with blocked content (analyst data, sharing group servers, required taxonomies without allowed tags). | Resolved: `branch = true` in `src/.coveragerc`, the threshold applies to the lines and branches together; T-114 to T-119 added. The branch coverage also showed four places where a hook could return without a decision, which mitmproxy treats as forwarding the flow, if a check answered false instead of raising or a feed response was of no known kind: they were not reachable, but the TSF now rejects the flow there (RSN-14 to RSN-16 of ADV_FSP.md), tested by T-120. On 2026-12-23 the suite covers 99.6 % of `src/mispguard.py` (858 of 862 statements, 363 of 364 branches). The remaining ones are analysed below. |

The statements and branches of `src/mispguard.py` not executed by the suite (`coverage report` of Section 4), none of which is reachable from a flow:

| Lines | Code | Analysis |
|-|-|-|
| 39->38 | Module level set-up of the formatters of the root handlers | The branch skipping a handler without a `logging.Formatter`; `logging.yaml` gives a formatter to every handler (T-102). |
| 406-407 | `stop_proxy_if_unloaded`: `ctx.master` not available | Only without a running mitmproxy master; in `mitmdump` the master exists while the addon is loaded. |
| 1068-1069 | `process_sightings`: `except ForbiddenException` | The `try` block only returns `None`, no exception can be raised in it. |

## 4. Actual Results (ATE_FUN.1)

| Item | Value |
|-|-|
| Date of execution | 2026-12-23 |
| Revision | Branch `docs/cc-evaluation-v1.5`, commit `44f68a1` (clean working tree for `src/`), `src/` tree `caa089703702aaa6b83dfc08c4b0c19f925261aa`, the tree of the release candidate ([ALC.md](ALC.md) Section 1.7) [TO CONFIRM: re-run on the commit tagged `v2.0` before release] |
| Platform | Linux, Python 3.12.3, pytest 8.4.1, pluggy 1.6.0, pytest-asyncio 1.0.0 (mode `STRICT`), pytest-cov 7.1.0, mitmproxy 12.1.1; test tools installed from `src/requirements-dev.txt` |
| Command | `cd /home/user/misp-guard/src && .venv/bin/python -m pytest -v -p no:cacheprovider` |
| Collected | 347 test cases (120 test functions) |
| Passed | 347 |
| Failed / errors / skipped | 0 / 0 / 0 |
| Warnings | 3 `DeprecationWarning` from third party packages (`pyasn1` `tagMap`/`typeMap`; `passlib` use of the `crypt` module), unrelated to the TSF |
| Duration | 13.63 s |

Summary line of the run:

```
======================= 347 passed, 3 warnings in 13.63s =======================
```

Actual results per test:

| Tests | Cases | Expected | Actual |
|-|-|-|-|
| T-01 to T-49 | 67 | As in Section 3.2 | All PASSED |
| T-50 `test_rules_pull` | 39 | As in Appendix A.1 | All PASSED |
| T-51 `test_rules_push` | 68 | As in Appendix A.2 | All PASSED |
| T-52 to T-120 | 173 | As in Section 3.2 | All PASSED |

Since every assertion holds, the actual result of each test case is identical to its expected result. For each release, the complete verbose output of the run (one line per test case) and the coverage report are archived in the repository under `docs/eal4/evidence/<version>/` ([evidence/README.md](evidence/README.md)), together with the identifiers of the GitHub Actions runs of the workflows `test` and `lint` on the same commit (Python 3.12 and 3.13). The output for `v2.0` is produced on the release candidate.

## 5. Analysis of Coverage (ATE_COV.2)

### 5.1. Method

For each TSFI, the parameters, actions, results and error messages described in ADV_FSP.md are listed, and each is mapped to the tests whose assertions demonstrate it. The column *Status* is:

- **Covered**: an assertion of the test checks the outcome (status code, content, state or record text);
- **Partial**: the behaviour is executed but only part of its outcome is asserted (e.g. the status code but not the reason, or one value out of several);
- **Gap**: no test executes the behaviour, or no assertion observes it. Each gap carries an identifier `G-nn` (Section 5.9).

### 5.2. Summary

| TSFI | Tests | Behaviours analysed | Covered | Partial | Gap |
|-|-|-|-|-|-|
| TSFI-1.1 Instance HTTP flows | T-01 to T-17, T-21, T-45, T-50 to T-54, T-63, T-65 to T-78, T-80 to T-83, T-96, T-99, T-108, T-113 to T-117, T-119, T-120 | 57 | 57 | 0 | 0 |
| TSFI-1.2 Feed HTTP flows | T-21, T-25 to T-48, T-58, T-59, T-79, T-84 to T-87, T-110, T-114, T-118, T-120 | 27 | 27 | 0 | 0 |
| TSFI-1.3 Upstream connections | T-22, T-49, T-88 | 7 | 7 | 0 | 0 |
| TSFI-1.4 Non-HTTP traffic | T-18 to T-20, T-89, T-103 to T-107, T-112, T-118 | 9 | 9 | 0 | 0 |
| TSFI-2 Configuration file | T-23, T-55 to T-57, T-61, T-90 to T-96 | 16 | 16 | 0 | 0 |
| TSFI-3 Start-up | T-23, T-55 to T-57, T-60, T-62, T-97 to T-99, T-112, T-113, every test through `load_mispguard()` | 9 | 9 | 0 | 0 |
| TSFI-4 Audit records | all; in particular T-58, T-59, T-64, T-94, T-95, T-100 to T-103, T-109 | 36 | 36 | 0 | 0 |

The counts are those of the rows of Sections 5.3 to 5.8. Every TSFI is tested and every behaviour of every TSFI described in ADV_FSP.md is demonstrated by an assertion of at least one test: the TSFIs are completely tested as required by ATE_COV.2. The gaps found by the first analysis, and the tests that close them, are listed in Section 5.9.

### 5.3. TSFI-1.1 Instance HTTP Flows

**Flow parameters and authorization**

| # | Parameter / action / result (ADV_FSP.md) | Tests | Status |
|-|-|-|-|
| 1 | Source (`client_conn.peername`) must be a declared instance `ip`; otherwise `source host <ip> does not exist in instances hosts mapping` | T-14 | Covered |
| 2 | Destination host must be a declared instance `host`; otherwise `destination host <host> does not exist in instances hosts mapping` | T-15, T-45 | Covered |
| 3 | A source or destination is recognised by its `ip` **or** its `host` | T-65 (source by host name, destination by IP address); the other tests (source by IP, destination by host name) | Covered |
| 4 | Destination port must be the declared port; otherwise `destination port is not allowed` | T-16 | Covered |
| 5 | Destination compartment must be reachable from the source compartment; otherwise `cannot reach compartment` | T-17, PL-2, PS-2 | Covered |
| 6 | Compartment reachable (positive) | Every allowed scenario (e.g. compartment_2 to compartment_1, compartment_1 to compartment_4, compartment_1 to compartment_1) | Covered |
| 7 | Rejection replaces the response by `403 Forbidden` | All rejection tests (status `403`); body `Forbidden` and `Content-Type: text/plain` asserted by `assert_blocked` (T-66, T-68, T-70 to T-82, T-85, T-86, T-96, T-108, T-110) | Covered |
| 8 | A flow failing an authorization check is rejected once, with one reason (checks evaluated in the order compartment, port, endpoint; the order itself is not asserted) | T-16, T-17 (single `request blocked` record) | Covered |

**Mediated endpoints** (`allowed_endpoints`, 20 entries; method and path must both match)

| # | Endpoint | Tests | Status |
|-|-|-|-|
| 9 | Any other endpoint rejected: `rejecting non allowed request to <path>` and `endpoint not allowed` | T-03, T-06 | Covered |
| 10 | Method mismatch on a mediated path (e.g. `[GET]/events/add`) rejected | T-66 | Covered |
| 11 | `[GET]/events/view` (prefix) forwarded after inspection | PL-1, PL-3, T-52 to T-54 | Covered |
| 12 | `[HEAD]/events/view/[UUID]` forwarded without inspection | T-12, T-67 (allowed records) | Covered |
| 13 | `[POST]/events/add` (prefix) and `[POST]/events/edit/[UUID]` (prefix) inspected | PS-1, PS-3, PS-6 | Covered |
| 14 | `[GET]/shadow_attributes/index` (prefix) inspected | PL-4 | Covered |
| 15 | `[POST]/galaxies/pushCluster`, `[GET]/galaxy_clusters/view/[UUID]` inspected | PS-4, PL-5 | Covered |
| 16 | `[POST]/analyst_data/pushAnalystData`, `[GET]/analyst_data/index/{Note,Opinion,Relationship}/uuid[]:[UUID].json` inspected | PS-7, PL-7 | Covered |
| 17 | `[POST]/analyst_data/indexMinimal`, `[POST]/analyst_data/filterAnalystDataForPush` forwarded | PL-7, PS-7 (status only) | Covered |
| 18 | `[GET]/servers/getVersion`, `[POST]/servers/postTest`, `[GET]/users/view/me.json`, `[GET]/servers/getAvailableSyncFilteringRules`, `[POST]/events/filterEventIdsForPush` forwarded | T-67 | Covered |
| 19 | `[POST]/events/index` and `[POST]/galaxy_clusters/restSearch` rejected unless `minimal` and `published` are both `1`: `{'minimal': 1, 'published': 1} is required for ... requests` | T-01, T-02 (`minimal: 0` only) | Covered |
| 20 | Same endpoints forwarded with `{"minimal": 1, "published": 1}`; rejected when `published` is missing or not `1` | T-67 (forwarded), T-68 (rejected) | Covered |

**Conditional endpoints**

| # | Behaviour | Tests | Status |
|-|-|-|-|
| 21 | `[POST]/users/resetauthkey/me` allowed when the destination has `allow_sync_auth_key_refresh: true` | T-04 | Covered |
| 22 | Same rejected otherwise: `` endpoint <path> is not enabled for instance <id>, set `<setting>: true` to allow it `` and `endpoint not allowed` | T-05 | Covered |
| 23 | Key of any other user (`/users/resetauthkey/1`) rejected even when enabled | T-06 | Covered |
| 24 | Sightings endpoints rejected when `allow_sightings` is not enabled (3 endpoints) | T-07 | Covered |
| 25 | `[POST]/sightings/restSearch/event` and `[POST]/sightings/bulkSaveSightings/[UUID]` allowed when enabled, content forwarded | PL-6, PS-5 (status only) | Covered |
| 26 | `[POST]/sightings/filterSightingUuidsForPush/[UUID]` allowed when enabled | T-69 | Covered |

**Origin of the rules**

| # | Behaviour | Tests | Status |
|-|-|-|-|
| 27 | PUSH: rules of the source instance | PS-3 (source instance_1_4 requires `tlp`; destination instance_1_1 does not) | Covered |
| 28 | PULL: rules of the destination instance | PL-3, PL-5 (destination instance_1_4) | Covered |

**Content rules** (rule engine through the instance flows)

| # | Rule and reason message | Tests | Status |
|-|-|-|-|
| 29 | Event blocked tag: `event has blocked tag: <tag>` | PL-1, PS-1, PL-3, PS-3 | Covered |
| 30 | Attribute blocked tag (event attribute, object attribute, shadow attribute): `attribute with a blocked tag: <tag>` | PL-1, PS-1, PL-4 | Covered |
| 31 | Required taxonomy missing on an event: `event is missing required taxonomy: <taxonomy>` | PL-3, PS-3; T-119 (required taxonomy without `allowed_tags` entry: every tag of the taxonomy accepted, an event without one rejected) | Covered |
| 32 | Event without any `Tag` property: `event is missing required taxonomies` | T-70 | Covered |
| 33 | Event holding an allowed and a non-allowed tag of a required taxonomy: `event has a non-allowed tag of required taxonomy <taxonomy>: <tag>` | T-72 (instance flow, reason asserted); feed manifest T-28 | Covered |
| 34 | Shadow attribute (outside an event) without a tag of a required taxonomy: `attribute is missing required taxonomy: <taxonomy>` / without `Tag`: `attribute is missing required taxonomies` | T-71 | Covered |
| 35 | Distribution levels of events, attributes, objects, object attributes, shadow attributes, event reports | PL-1, PS-1, PL-4 | Covered |
| 36 | Distribution level of galaxy clusters: `galaxy cluster has blocked distribution level: <level>` | PL-5, PS-4 | Covered |
| 37 | Distribution level of analyst data, standalone and attached to an event, attribute or object: `analyst data has blocked distribution level: <level>` | PL-7, PS-6, PS-7; T-115 (compliant analyst data on the event, an attribute and an object forwarded) | Covered |
| 38 | Relationship: rules of the related entity (event, attribute, object) | PS-7 | Covered |
| 39 | Relationship related to a galaxy cluster, note, opinion or relationship | T-73 | Covered |
| 40 | Blocked sharing group UUID of events, attributes, objects, object attributes, shadow attributes | PL-1, PS-1, PL-4 | Covered |
| 41 | Blocked attribute type and category (attribute, object attribute, shadow attribute, shadow attribute in an event) | PL-1, PS-1, PL-4 | Covered |
| 42 | Blocked object type: `object with a blocked type: <name>` | PL-1, PS-1 | Covered |
| 43 | `X-UserOrgUUID` not member of the sharing group of an event, attribute or object: `user with organisation uuid: <uuid> (X-UserOrgUUID) not in sharing group` | T-52; T-116 (sharing group server without `all_orgs`) | Covered |
| 44 | `X-UserOrgUUID` member of the sharing group: forwarded | T-74, T-75 (sharing group of an object attribute) | Covered |
| 45 | `all_orgs` server: check skipped, warning | T-53; T-116 (the servers after one without `all_orgs` are still examined) | Covered |
| 46 | Header scoped to its flow | T-54 | Covered |
| 47 | Letter-case insensitive matching of tags, types, object types and sharing group UUIDs on instance flows | T-108; feed flows T-30, T-31 | Covered |

**Message parsing and unexpected errors** (FPT_FLS.1)

| # | Reason message | Tests | Status |
|-|-|-|-|
| 48 | `invalid JSON body` (pulled event that is not JSON) | T-13 | Covered |
| 49 | `empty message body`, `empty request body`, `` no `Event` property in request body ``; non JSON body on the PUSH, galaxy, sightings and analyst data endpoints | T-76 to T-78, T-117 (sightings PULL) | Covered |
| 50 | Inner catch of the processing (`request`/`response` bodies): `unexpected error, rejecting request` / `unexpected error, rejecting response` for a malformed message (the same reason text is asserted by T-21, but produced by `reject_after_error`, not by this path) (e.g. attribute without `type`, galaxy cluster without `distribution`, non JSON `/events/index` body) | T-80, T-81, T-68 (non JSON index body); T-114 (each `except` clause of the `request` and `response` hooks, by fault injection, `ForbiddenException` and other exceptions); no decision made by the checks: `not allowed, rejecting request` / `... rejecting response` (T-120) | Covered |
| 55 | Exception escaping the `request` or `response` hook (`fail_closed`): `unexpected error in the <hook> hook, rejecting: <repr>`, then `request blocked: [METHOD]PATH - unexpected error, rejecting request\|response - source: <source>` (`reject_after_error` calls `forbidden`), flow rejected with `403` | T-21 (fault injection; source suffix not asserted) | Covered |

**Allowlists**

| # | Behaviour | Tests | Status |
|-|-|-|-|
| 51 | Exact url in `allowlist.urls` exempted from the compartment, endpoint and content rules: `url <url> was allowed by the allowlist` | T-11 | Covered |
| 52 | Host in `allowlist.domains` exempted for any path and any port: `domain <host> was allowed by the allowlist` | T-09 (port 443), T-83 (port 8080, another path) | Covered |
| 53 | Allowlisted request from an undeclared source rejected | T-08, T-10 (`request` hook) | Covered |
| 54 | Allowlisted **response** towards an undeclared source rejected | T-82 | Covered |
| 56 | Allowlisted flows recorded as allowed: `request allowed` / `response allowed` with the method, the path and the declared source instance | T-09 | Covered |
| 57 | Response to a request rejected by the TSF (its own `403`) not evaluated again; a single rejection record | T-63 | Covered |

### 5.4. TSFI-1.2 Feed HTTP Flows

| # | Parameter / action / result | Tests | Status |
|-|-|-|-|
| 1 | Feed matched on host, port and path prefix of the configured url | T-25 to T-48 | Covered |
| 2 | Path of a feed host outside the feed url processed as an instance flow | T-45 | Covered |
| 3 | Feed with an explicit port in its url, or with the `http` scheme (default port 80) | T-84, T-85 | Covered |
| 4 | Most specific feed path matched first when two feeds share a host | T-84 | Covered |
| 5 | Undeclared source rejected | T-44 | Covered |
| 6 | `[GET]<url>/manifest.json` mediated and sanitised: `event <uuid> removed from the <feed> feed manifest - <reason>`, `<n> of <m> events removed ...` | T-25, T-27 | Covered |
| 7 | Rewritten manifest consistent with `Content-Length` | T-25 | Covered |
| 8 | Manifest without blocked entries forwarded unmodified | T-26, T-30 | Covered |
| 9 | Required taxonomies and allowed tags on manifest entries, letter case | T-27, T-28, T-30 | Covered |
| 10 | Blocked tags on manifest entries | T-25 | Covered |
| 11 | `[GET]<url>/[UUID].json` evaluated with the complete rule set | T-29, T-31 to T-37 | Covered |
| 12 | Attributes inherit the required taxonomy of the event | T-29 | Covered |
| 13 | Entities without distribution level not rejected by distribution rules | T-36 | Covered |
| 14 | `[GET]<url>/[UUID].asc` forwarded unaltered | T-38 | Covered |
| 15 | Signature of a non-event (`manifest.asc`) rejected | T-39 | Covered |
| 16 | `[GET]<url>/hashes.csv` forwarded unaltered if `allow_caching`; otherwise `` endpoint <path> is not enabled for the <feed> feed, set `allow_caching: true` to allow it `` | T-40, T-41 | Covered |
| 17 | Other feed files and methods rejected: `rejecting non allowed feed request to <path>`, `endpoint not allowed` | T-39, T-42, T-43 | Covered |
| 18 | Response hook on a non mediated feed endpoint: `rejecting non allowed feed response from <path>` | T-86 | Covered |
| 19 | Status `200` evaluated | T-25 to T-37 | Covered |
| 20 | Other successful status (`201` to `299`) rejected: `unexpected feed response status code <code>` | T-47 (201, 203, 206) | Covered |
| 21 | Redirection / not modified forwarded | T-46 (301, 302, 304, 307, 308) | Covered |
| 22 | Error status (`4xx`, `5xx`) forwarded | T-87 | Covered |
| 23 | Non JSON manifest rejected: `invalid JSON body` | T-48 | Covered |
| 24 | JSON manifest that is not an object rejected: `invalid feed manifest body` | T-79 | Covered |
| 25 | Feed event without `Event` property or empty body rejected | T-110 | Covered |
| 26 | Feed rule set distinct from the instance rule sets | T-30, T-33 (feed_2 rules applied, not those of instance_1_1), T-84 (feed selected by its url) | Covered |
| 27 | Exception escaping the hook rejects the flow (`fail_closed`); the fault of T-21 is injected in `get_feed`, the first step of both the feed and the instance processing; an error inside the feed processing is rejected by the `except` clauses of the hooks (`unexpected error, rejecting request` / `... rejecting response`, or the reason of a `ForbiddenException`); a `200` response of no known kind is rejected with `unexpected feed response, rejecting response` | T-21; T-114; T-120 | Covered |

### 5.5. TSFI-1.3 Upstream Connections

| # | Behaviour | Tests | Status |
|-|-|-|-|
| 1 | Connection to a declared feed host at its port accepted | T-49 | Covered |
| 2 | Connection to a declared feed host at another port refused (`connection not allowed.`) | T-49 | Covered |
| 3 | Connection to a declared instance at its declared port accepted | T-88 (by host name and by IP address) | Covered |
| 4 | Connection to a declared instance at another port refused, `destination port <port> for host <host> is not allowed` | T-88 | Covered |
| 5 | Connection to an allowlisted domain accepted (any port) | T-88 (ports 443 and 8080) | Covered |
| 6 | Connection to any other host refused | T-49, T-88 | Covered |
| 7 | Exception escaping `server_connect`: connection refused (`connection not allowed.`), `unexpected error in the server_connect hook, rejecting: <repr>` | T-22 (fault injection) | Covered |

### 5.6. TSFI-1.4 Non-HTTP Traffic

| # | Behaviour | Tests | Status |
|-|-|-|-|
| 1 | `rawtcp`, `websocket`, `tcp_hosts`, `udp_hosts`, `ignore_hosts`, `allow_hosts`, `stream_large_bodies` hold their enforced values after start-up | T-18 | Covered |
| 2 | A later change of an option is reverted, with `mitmproxy option <name> set to <value>, <reason>` | T-18, T-89 (every option, with its record) | Covered |
| 3 | Reverting `websocket`, `udp_hosts`, `ignore_hosts`, `allow_hosts`, `stream_large_bodies` after start-up | T-89 | Covered |
| 4 | TCP flow recorded `request blocked: [TCP]<host>:<port> - non HTTP traffic not allowed`, content dropped | T-19 | Covered |
| 5 | UDP flow recorded and content dropped | T-19 | Covered |
| 6 | WebSocket flow recorded and messages dropped | T-20 | Covered |
| 7 | Record suffix `- source: <source>`, and `unknown` when the server address is not known | T-103 | Covered |
| 8 | Exception escaping a `tcp_*`, `udp_*` or `websocket_*` hook: recorded, message content dropped by `reject_after_error` | T-104 to T-106 | Covered |
| 9 | `stream_large_bodies` set on the command line is reset: a PUSH request body and a PULL response body above the threshold are evaluated before they are forwarded, and, when they are rejected, the PUSH does not reach the destination and the PULL response does not reach the source; a message without content is rejected by the parsers (`empty message body`) | T-112, T-118 | Covered |

### 5.7. TSFI-2 Configuration File and TSFI-3 Start-up

**TSFI-2**

| # | Behaviour | Tests | Status |
|-|-|-|-|
| 1 | Valid configuration loaded and enforced | Every flow test (through `MispGuard initialized` and the outcomes) | Covered |
| 2 | Schema violation rejected at start-up, logged as `invalid configuration: <message> (at: <path>)` without the schema | T-57 | Covered |
| 3 | Missing required element rejected at start-up (`allowlist.urls`, `compartments_rules.can_reach`; `{}`) | T-23 (`SystemExit` and message asserted); T-56 (`{}`) | Covered |
| 4 | Non JSON file rejected at start-up (`failed to load config file: <error>` from the generic branch) | T-91 | Covered |
| 5 | Other schema constraints: identifier pattern of the instances (`additionalProperties: false`), `hostname` format of `allowlist.domains`, `uri` format of `allowlist.urls` and the required members of `taxonomies_rules` are tested; the identifier pattern of feeds and of `can_reach`, the `uri` format of the feed urls, the feed `type` enumeration, `allowlist.domains` required and the other required rule set keys are not | T-23, T-57, T-90 | Covered |
| 6 | Instance and feed lookup tables built (`instances_host_mapping`, parsed feeds) | Implicitly by every flow test; T-61 asserts `instance_1_1` in the mapping | Covered |
| 7 | Modified file reloaded | T-61 (via `reload_if_changed` called directly) | Covered |
| 8 | Invalid modification rejected, previous configuration kept: `failed to reload config file, keeping the previous configuration: <error>` | T-61 (schema violation), T-95 (non JSON) | Covered |
| 9 | Non JSON modification rejected, previous configuration kept | T-95 | Covered |
| 10 | Deleted file: `config file <file> not found, keeping the previous configuration` | T-95 | Covered |
| 11 | Unchanged content (same checksum) not reloaded | T-95 | Covered |
| 12 | Watcher events `on_modified` / `on_moved` (editor rename) and the watched directory changing when the path changes | T-61, T-92, T-93, T-96 | Covered |
| 13 | Changing the `config` option at run time re-runs `configure` | T-96 | Covered |
| 14 | `allow_caching` setting change takes effect | T-61 (state), T-96 (flow evaluated with the reloaded rules) | Covered |
| 15 | File unreadable after a change notification: `failed to read config file <file>, keeping the previous configuration: <error>`, previous configuration kept, no exception in the watcher thread | T-61 | Covered |
| 16 | Reload applied in the event loop of mitmproxy, never in the thread of the watchdog observer; when it cannot be scheduled, `failed to schedule the reload of the config file, keeping the previous configuration: <error>` and the previous configuration kept | T-92, T-94 | Covered |

**TSFI-3**

| # | Behaviour | Tests | Status |
|-|-|-|-|
| 1 | `config` option registered by `load` and used | Every test through `load_mispguard()` | Covered |
| 2 | Start-up without a usable configuration terminates: `` failed to load config file, use: `--set config=config.json` `` | T-55, T-56, T-91 | Covered |
| 3 | Start-up with an invalid configuration terminates (exit code 1) | T-23, T-57, T-56 (`SystemExit` asserted) | Covered |
| 4 | Start-up with `config` unset (empty string) | T-55 | Covered |
| 5 | `logging.yaml` and `config.schema.json` read from the working directory | T-97, T-98, T-99 (TOE started from another directory) | Covered |
| 6 | Missing `config.schema.json` or `logging.yaml` | T-97 | Covered |
| 7 | Command line of the real `mitmdump -s mispguard.py --set config=...` | T-98, T-99, T-112; T-113 with TLS interception and `--certs` as in AGD_PRE.md (the destination certificate verified by mitmproxy) | Covered |
| 8 | `MispGuard initialized` produced after a successful load | Every flow test | Covered |
| 9 | Addon unloaded while mitmproxy runs (modified `mispguard.py`): mitmproxy stopped | T-62 (unit level, `shutdown` recorded); verified manually with mitmdump 12.1.1 by appending a syntax error to the running script (connections refused afterwards) | Covered |

### 5.8. TSFI-4 Audit Records

| # | Record (ADV_FSP.md) | Tests | Status |
|-|-|-|-|
| 1 | `configuration loaded` followed by the loaded configuration | T-95 | Covered |
| 2 | `MispGuard initialized` | All flow tests | Covered |
| 3 | `<file> modified, reloading addon...` | T-92, T-95 | Covered |
| 4 | `failed to load config file: <error>` | T-56, T-57 | Covered |
| 5 | `` failed to load config file, use: `--set config=config.json` `` | T-55 | Covered |
| 6 | `failed to reload config file, keeping the previous configuration: <error>` | T-61 | Covered |
| 7 | `config file <file> not found, keeping the previous configuration` | T-95 | Covered |
| 8 | `MispGuard shutting down` | T-60 | Covered |
| 9 | `request allowed: [METHOD]PATH - source: <source>` / `response allowed: ...` | T-50, T-51 (every allowed scenario), T-58, T-09, T-65, T-67, T-69, T-74 | Covered |
| 10 | `received request - [METHOD]PATH` | T-04 | Covered |
| 11 | `received feed request - [METHOD]PATH` | T-25, T-38, T-41 | Covered |
| 12 | `url <url> was allowed by the allowlist`, `domain <host> was allowed by the allowlist` | T-11, T-09 | Covered |
| 13 | `request from allowed url - skipping further processing`, `response from allowed url - skipping further processing` | T-09, T-11 | Covered |
| 14 | `request blocked: [METHOD]PATH - <reason>` | Most rejection tests | Covered |
| 15 | `- source: <ip> (<instance>)` suffix | T-16, T-17, T-59 | Covered |
| 16 | `- source: <ip>` suffix for an undeclared source (no instance identifier) | T-82, T-99, T-103 | Covered |
| 17 | A single record per rejection | T-16, T-17 | Covered |
| 18 | Blocked flow not recorded as allowed | T-59 | Covered |
| 19 | Manifest entry removal records | T-25, T-27 | Covered |
| 20 | `<feed> feed event signature response, passthrough`, `<feed> feed cache response, passthrough` | T-38, T-41 | Covered |
| 21 | Non HTTP traffic record | T-19, T-20, T-103 (source suffix, `unknown` server address) | Covered |
| 22 | `mitmproxy option <name> set to <value>, <reason>` (`non HTTP traffic is not allowed`, `streamed bodies are not inspected`) | T-18, T-89, T-112 | Covered |
| 23 | `` sharing group server with `all_orgs` flag found, skip X-UserOrgUUID check `` (WARNING) | T-53 | Covered |
| 24 | `destination port <port> for host <host> is not allowed` (upstream connection) | T-88 | Covered |
| 25 | Control characters removed from every record (`sanitize_log_input`, `SafeFormatter`) | T-100, T-101, T-102 | Covered |
| 26 | Record format `<date> <time>,<ms> - <logger> - <level> - <message>`, file `logs/misp-guard.log`, daily rotation, DEBUG records not written to the file | T-102 (format, file, rotation settings; the rotation itself is performed by the Python library), T-98, T-99 (records written to the file) | Covered |
| 27 | Levels of the records (INFO, WARNING, ERROR) | T-109, T-100 | Covered |
| 28 | `unexpected error in the <hook> hook, rejecting: <repr>` | T-21 (full record for `request` and `response`), T-22 (prefix for `server_connect`) | Covered |
| 31 | `request blocked: [METHOD]PATH - unexpected error, rejecting request` / `... rejecting response` | T-21 (`fail_closed` path, both hooks), T-80, T-81, T-68 (inner catch, with the source suffix), T-114 (every inner catch) | Covered |
| 29 | `failed to reject after an error in <hook>: <repr>` (failure of the fail-secure action itself) | T-107 | Covered |
| 30 | `invalid configuration: <message> (at: <path>)` for the required keys, identifier pattern, host name and URI formats | T-23 | Covered |
| 32 | `MispGuard unloaded while mitmproxy is running, stopping mitmproxy; restart MISP Guard to resume the traffic` | T-62 (and its absence at a normal exit, T-60) | Covered |
| 33 | `failed to read config file <file>, keeping the previous configuration: <error>` | T-61 | Covered |
| 34 | `- source: <ip> (<instance>)` suffix for flows that were not classified (allowlisted, or rejected before the classification) from a declared source | T-09, T-63 | Covered |
| 35 | Level of the `watchdog` logger (WARNING) | T-64 | Covered |
| 36 | `failed to schedule the reload of the config file, keeping the previous configuration: <error>` | T-94 | Covered |

### 5.9. Coverage Gaps

No coverage gap remains. The gaps found by the first analysis of the test suite are closed by the following tests.

| Id | TSFI | Behaviour that had no demonstrating test | Closed by |
|-|-|-|-|
| G-01 | 1.1 | Source recognised by host name, destination recognised by IP address. | T-65 |
| G-02 | 1.1 | Method mismatch on a mediated path. | T-66 |
| G-03 | 1.1 | Forwarding of `[GET]/servers/getVersion`, `[POST]/servers/postTest`, `[GET]/users/view/me.json`, `[GET]/servers/getAvailableSyncFilteringRules`, `[POST]/events/filterEventIdsForPush`. | T-67 |
| G-04 | 1.1 | `/events/index` and `/galaxy_clusters/restSearch` accepted with `minimal: 1, published: 1`, rejected otherwise or with a non JSON body. | T-67, T-68 |
| G-05 | 1.1 | `[POST]/sightings/filterSightingUuidsForPush/[UUID]` allowed when `allow_sightings` is enabled. | T-69 |
| G-06 | 1.1 | `event is missing required taxonomies` (event without `Tag` property). | T-70 |
| G-07 | 1.1 | Required taxonomies of shadow attributes; reason of a non-allowed tag on an instance flow. | T-71, T-72 |
| G-08 | 1.1 | Analyst relationship related to a galaxy cluster, note, opinion or another relationship. | T-73 |
| G-09 | 1.1 | `X-UserOrgUUID` naming a member organisation; the header on an object attribute's own sharing group. | T-74, T-75 |
| G-10 | 1.1, 1.2 | Parsing errors (`empty message body`, `empty request body`, `` no `Event` property in request body ``, `invalid feed manifest body`, non JSON bodies). | T-76 to T-79, T-110 |
| G-11 | 1.1 | Inner catch of the processing with real malformed messages. | T-80, T-81 |
| G-12 | 1.1 | Allowlisted flow: `response` hook with an undeclared source; allowlisted domain on another port and path. | T-82, T-83 |
| G-13 | 1.2 | Feed url with an explicit port or the `http` scheme; overlapping feed paths on one host. | T-84, T-85 |
| G-14 | 1.2 | `rejecting non allowed feed response from <path>`. | T-86 |
| G-15 | 1.2 | Feed error responses forwarded unaltered. | T-87 |
| G-16 | 1.3 | Decisions of `server_connect` for instances, allowlisted domains and undeclared hosts. | T-88 |
| G-17 | 1.4 | Reversion of every enforced option after start-up, with its record. | T-89 |
| G-18 | 2 | Non JSON configuration at start-up; schema constraints not exercised by T-23 and T-57. | T-90, T-91 |
| G-19 | 2, 4 | Reload of a non JSON or deleted file; unchanged checksum; real watchdog events; change of the `config` option at run time; flow evaluated after a reload; reload applied in the event loop. | T-92 to T-96 |
| G-20 | 3 | Start-up with `config.schema.json` or `logging.yaml` missing. | T-97 |
| G-21 | 3 | The real command line and the process exit status; TLS interception. | T-98, T-99, T-113 |
| G-22 | 4 | Removal of control characters from the records. | T-100, T-101 |
| G-23 | 4 | `configuration loaded`, the dump of the configuration, `<file> modified, reloading addon...`. | T-92, T-95 |
| G-24 | 4 | Source suffix for an undeclared source and for non HTTP flows. | T-82, T-103 |
| G-25 | 4 | Record format, levels, file destination, rotation settings, `SafeFormatter` on the handlers of `logging.yaml`. | T-102, T-109 |
| G-26 | 1.4, 4 | `fail_closed` on the `tcp_*`, `udp_*` and `websocket_*` hooks; failure of the fail-secure action itself. | T-104 to T-107 |
| G-27 | 1.1, 1.2, 1.4 | Branches found by the branch coverage (O-08): the `except` clauses inside the `request` and `response` hooks; the rejection of a flow that no check allowed; compliant analyst data attached to an attribute or an object; a sharing group server without `all_orgs`; a non JSON sightings PULL; a message without content for the manifest, shadow attribute and galaxy cluster parsers; a required taxonomy without `allowed_tags` entry. | T-114 to T-120 |

The partially covered behaviours of the first analysis are covered by stronger assertions: body and `Content-Type` of the `403` response (`assert_blocked`), `HEAD` passthrough with its allowed records (T-67), reason of T-28, letter case on instance flows (T-108), option records (T-89), start-up failures (T-55, T-56) and allowed records of the scenarios (T-50, T-51).

## 6. Analysis of Depth (ATE_DPT.1)

### 6.1. Method

For each subsystem of ADV_TDS.md, the SFR-enforcing behaviour and the interactions with the other subsystems are listed with the tests that exercise them. Because the tests drive the subsystems only through the TSFI (the hooks), a subsystem behaviour is considered tested when the test stimulus necessarily traverses it **and** the asserted outcome depends on it.

### 6.2. SS-1 Interception

| Behaviour / interaction | Tests | Status |
|-|-|-|
| `load` registers the `config` option | All tests using `taddons.context` | Covered |
| `configure` entry invoked at start-up and on option change | All; T-18, T-89 (option change), T-96 (`config` option) | Covered |
| `request` dispatch: feed, then allowlist, then instance processing | T-25 to T-48 (feed), T-08 to T-11 (allowlist), T-01 to T-17, T-50, T-51 (instance); T-45 (feed host, non-feed path falls to instance processing) | Covered |
| `response` dispatch, same order | T-09, T-11, T-13, T-25 to T-38, T-46 to T-48, T-50 to T-54 | Covered |
| `response` skips the `403` set by the TSF on a rejected request | T-63 | Covered |
| Default deny: a flow not matching any allowed path is rejected (`rejecting non allowed ...`) | T-03, T-06, T-39, T-42, T-43 | Covered |
| Fail closed when no check made a decision (`not allowed, rejecting ...`, `unexpected feed response, rejecting response`) | T-120 | Covered |
| `fail_closed` on `request` and `response`: an exception escaping the hook is recorded and the flow rejected with `403` and a `request blocked` record (`reject_after_error` calling `forbidden` of SS-7) | T-21 | Covered |
| `fail_closed` on `server_connect`: connection refused | T-22 | Covered |
| `fail_closed` on `tcp_*`, `udp_*`, `websocket_*`; failure of `reject_after_error` itself | T-104 to T-107 | Covered |
| Inner catch of the processing converting an error into a rejection (`unexpected error, rejecting request/response`) | T-80, T-81, T-68, T-114 (every `except` clause) | Covered |
| `server_connect` decisions | T-49, T-88 | Covered |
| `tcp_*`, `udp_*`, `websocket_*` | T-19, T-20 | Covered |
| `done` stops the watcher and records the shutdown | T-60 | Covered |
| `stop_proxy_if_unloaded`: mitmproxy stopped when the addon is unloaded while running, not at a normal exit (interaction with the mitmproxy master) | T-62, T-60 | Covered |

### 6.3. SS-2 Configuration Manager

| Behaviour / interaction | Tests | Status |
|-|-|-|
| `configure`: validation against the schema before use | T-23, T-56, T-57, T-61, T-90, T-91 | Covered |
| `configure`: construction of `instances_host_mapping` and of the parsed feeds (host, port, base path, ordering) | All flow tests (mapping, feeds on default `https` port); T-61, T-65 (host name and IP keys); T-84, T-85 (explicit port, `http`, ordering) | Covered |
| `configure`: keeps the last valid configuration on a failed reload (FPT_FLS.1) | T-61, T-95 | Covered |
| `configure`: exits at start-up on a failure | T-55 to T-57, T-90, T-91, T-97, T-98 | Covered |
| `enforce_proxy_options` (interaction with SS-1: an option change triggers a new `configure`) | T-18, T-89, T-112 | Covered |
| `watch_config_dir` schedules the directory of the file | T-61, T-96 (directory changed with the `config` option) | Covered |
| `ConfigWatcher.reload_if_changed`: path match, read error handled, checksum comparison, `configure(True)` | T-61, T-95 | Covered |
| `ConfigWatcher.on_modified` / `on_moved` (interaction with the watchdog observer thread) | T-93 (real events), T-92 | Covered |
| `ConfigWatcher.schedule_reload`: the reload is run in the event loop of mitmproxy (interaction with the mitmproxy master); failure to schedule recorded | T-92, T-94 | Covered |

### 6.4. SS-3 Flow Classification

| Behaviour / interaction | Tests | Status |
|-|-|-|
| `get_feed`: host, port and path prefix | T-25 to T-48, T-45, T-84, T-85 | Covered |
| `enrich_feed_flow`: feed endpoint flags `is_feed_manifest`, `is_feed_event`, `is_feed_event_signature`, `is_feed_cache` | T-25, T-34, T-38, T-41 | Covered |
| `enrich_flow`: source/destination instance and compartment | T-14 to T-17, PL-2, PS-2 | Covered |
| `enrich_flow`: PULL/PUSH and kind of message for `/events/view`, `/events/add`, `/events/edit`, `/events/index`, `/shadow_attributes/index`, `/galaxies/pushCluster`, `/galaxy_clusters/view`, `/galaxy_clusters/restSearch`, `/sightings/restSearch/event`, `/sightings/bulkSaveSightings`, `/analyst_data/*` | T-01, T-02, T-50, T-51 | Covered |
| Endpoint table `allowed_endpoints` | See Section 5.3 rows 9 to 20; T-66 to T-68 | Covered |
| Endpoint table `conditional_endpoints` | T-04 to T-07, PL-6, PS-5, T-69 | Covered |
| Endpoint table `misp_feed_endpoints` | T-25, T-34, T-38 to T-43 | Covered |
| `/sightings/filterSightingUuidsForPush` is classified neither as PUSH nor as sighting by `enrich_flow` (no content processing; the request is forwarded once the conditional endpoint is allowed) | T-69 | Covered |

### 6.5. SS-4 Authorization

| Function | Tests | Status |
|-|-|-|
| `url_is_allowed` | T-10, T-11 | Covered |
| `domain_is_allowed` | T-08, T-09 | Covered |
| `src_instance_is_allowed` | T-08, T-10 (request); T-09, T-11 (response, positive); T-82 (response, negative) | Covered |
| `get_src_instance_id` | T-14, T-44 (negative); all allowed tests (positive); T-65 (host name form) | Covered |
| `get_dst_instance_id` | T-15, T-45 (negative); all instance flow tests (positive); T-65 (IP form) | Covered |
| `can_reach_compartment` | T-17, PL-2, PS-2; positive in all allowed instance flows | Covered |
| `can_reach_dst_host_port` | T-16; positive in all instance flows | Covered |
| `is_allowed_endpoint` (memoised on method and path, not on the flow) | T-03, T-06, T-66, T-67, all instance flow tests; T-24 checks the flow based checks are **not** memoised | Covered |
| `is_allowed_conditional_endpoint` | T-04 to T-07, PL-6, PS-5, T-69 | Covered |
| `is_allowed_feed_endpoint` | T-39 to T-43 | Covered |

### 6.6. SS-5 Message Processing and SS-6 Rule Engine

**SS-5 Message Processing**

| Function | Tests | Status |
|-|-|-|
| `process_request` (PUSH event, `/events/index`, galaxy, `/galaxy_clusters/restSearch`, sightings, analyst data) | T-01, T-02, PS-1 to PS-7, T-68, T-76, T-78 | Covered |
| `process_response` (HEAD passthrough, PULL event with `X-UserOrgUUID`, shadow attributes, galaxy cluster, sightings, analyst data) | T-12, T-13, PL-1 to PL-7, T-52 to T-54, T-77, T-78 | Covered |
| `process_feed_request` | T-25, T-38, T-41 | Covered |
| `process_feed_response` (status handling, signature, cache, manifest, event) | T-25 to T-38, T-46 to T-48, T-87, T-110 | Covered |
| `process_feed_manifest` (per entry evaluation, rewrite only when an entry is removed) | T-25 to T-28, T-30 | Covered |
| `process_event`, `process_shadow_attributes`, `process_galaxy_clusters`, `process_analyst_data` | PL-*, PS-*, T-29 to T-37 | Covered |
| `process_sightings` (no rule, forwarded; non JSON PULL rejected) | PL-6, PS-5, T-117 | Covered |
| `get_rules`: source rules for PUSH, destination rules for PULL; per-flow copy | PS-3, PL-3, PL-5; T-54 (copy) | Covered |
| `get_feed_rules` | T-27 to T-33 (feed_2 rules) | Covered |
| `get_event_from_message`, `get_feed_manifest_from_message`, `get_shadow_attributes_from_message`, `get_galaxy_cluster_from_message` | T-13, T-48 (`invalid JSON body`); T-76 to T-79, T-110, T-118 (`empty message body`); positive in all content tests | Covered |

**SS-6 Rule Engine**

| Function | Tests | Status |
|-|-|-|
| `check_event_level_rules` | PL-1, PS-1, PL-3, PS-3, T-25, T-27 | Covered |
| `check_attribute_level_rules` (including nested shadow attributes and analyst data) | PL-1, PS-1, PL-4, PS-6, T-29, T-31 to T-37, T-115 | Covered |
| `check_object_level_rules` | PL-1, PS-1, PS-6, T-36, T-37 | Covered |
| `check_analyst_data_rules`, `check_blocked_analyst_data_distribution_levels` | PL-7, PS-6, PS-7, T-115 | Covered |
| `check_analyst_relationship_rules` (Event, Object, Attribute related types) | PS-7 | Covered |
| `check_analyst_relationship_rules` (GalaxyCluster, Note, Opinion, Relationship related types) | T-73 | Covered |
| `check_event_required_taxonomies` | PL-3, PS-3, T-27, T-28, T-30, T-70, T-72 | Covered |
| `check_attribute_required_taxonomies` with inheritance | T-29, T-33 | Covered |
| `check_attribute_required_taxonomies` without inheritance (shadow attributes) | T-71 | Covered |
| `check_required_taxonomy_exists`, `check_required_taxonomy_tags_allowed` | PL-3, PS-3, T-27, T-28, T-30, T-33, T-119 | Covered |
| `check_blocked_event_tags`, `check_blocked_attribute_tags` | PL-1, PS-1, PL-4, T-25, T-32 | Covered |
| `check_blocked_*_distribution_levels` (event, attribute, object, event report, galaxy, analyst data) | PL-1, PS-1, PL-4, PL-5, PS-4, PL-7, PS-6, PS-7 | Covered |
| `check_blocked_*_sharing_groups_uuids` (event, attribute, object) | PL-1, PS-1, PL-4, T-108 (letter case) | Covered |
| `check_sharing_group_user_org_uuid`, `check_*_sharing_groups_rules` | T-52 to T-54, T-74, T-75, T-116 | Covered |
| `check_blocked_attribute_types`, `check_blocked_attribute_categories`, `check_blocked_object_types` | PL-1, PS-1, PL-4, T-31, T-35, T-37 | Covered |

### 6.7. SS-7 Audit

| Behaviour | Tests | Status |
|-|-|-|
| Module level logging set-up from `logging.yaml`, file handler | T-102, T-64; T-98, T-99 (records written to the file) | Covered |
| `sanitize_log_input`, `SafeFormatter` | T-100, T-101, T-102 | Covered |
| `forbidden`: record and `403` response; `mispguard_blocked` metadata preventing an `allowed` record | All rejection tests; T-59 | Covered |
| `forbidden_connection` | T-19, T-20 | Covered |
| `allowed` | T-58, T-09, T-50, T-51 (allowed scenarios), T-65 to T-75 | Covered |
| `get_source` with an instance identifier (classified flow, or declared source of a flow not classified) | T-16, T-17, T-58, T-59, T-09, T-63 | Covered |
| `get_source` without an instance identifier | T-82, T-99, T-103 | Covered |

### 6.8. Depth Gaps per Subsystem

No depth gap remains: every SFR-enforcing behaviour and interaction of the subsystems listed in Sections 6.2 to 6.7 is exercised by a test whose asserted outcome depends on it. The interactions with mitmproxy itself (actual invocation of the hooks on real connections, TLS interception) are exercised at the command-line level by the integration tests T-99, T-112 and T-113 (T-98 for the start-up of the command line), and are left for the rest to the integration tests of Section 7.3.

## 7. Recommendations

### 7.1. Tests Added

The tests recommended by the first analysis (R-01 to R-24) are part of the suite:

| Id | Closes | Tests |
|-|-|-|
| R-01 | O-01 | T-55, T-56 |
| R-02 | O-02, O-03, O-04 | Corrected scenario files (Appendix A), T-111 |
| R-03 | G-01 | T-65 |
| R-04 | G-02 | T-66 |
| R-05 | G-03 | T-67 |
| R-06 | G-04 | T-67, T-68 |
| R-07 | G-05 | T-69 |
| R-08 | G-06, G-07 | T-70 to T-72, T-28 (reason asserted) |
| R-09 | G-08 | T-73 |
| R-10 | G-09 | T-74, T-75 |
| R-11 | G-10 | T-76 to T-79, T-110 |
| R-12 | G-11 | T-80, T-81 |
| R-13 | G-12 | T-82, T-83 |
| R-14 | G-13, G-14, G-15 | T-84 to T-87 |
| R-15 | G-16, O-05 | T-88; T-50, T-51 (`assert_scenario_records`) |
| R-16 | G-22, O-06 | T-100, T-101 |
| R-17 | G-17 | T-89 |
| R-18 | G-18 | T-90, T-91 |
| R-19 | G-19, G-23 | T-92 to T-96 |
| R-20 | G-20 | T-97 |
| R-21 | G-24 | T-103 |
| R-22 | G-25 | T-102, T-109 |
| R-23 | Partial rows | `assert_blocked` (body and `Content-Type`), T-67 (`HEAD`), T-108 (letter case) |
| R-24 | G-26 | T-104 to T-107 |
| R-25 | G-27, O-08 | T-114 to T-120; branch coverage measured |

The line and branch coverage is measured and enforced (O-07, O-08); the statements and branches not executed are analysed in Section 3.4.

### 7.2. Process

- Run the suite on the commit tagged `v2.0` and archive the verbose output with this document; record the CI run identifiers for Python 3.12 and 3.13.
- Keep this document in step with the test module: every new test function receives a `T-nn` identifier and is added to Sections 3, 5 and 6.

### 7.3. Integration Tests for ATE_IND.2

The unit tests do not exercise mitmproxy itself. The integration tests T-98, T-99, T-112 and T-113 start the TOE with its real command line (Section 2.1): T-98 checks that it stops on an invalid configuration, without traffic; T-99, T-112 and T-113 send traffic through it over loopback connections, T-113 with TLS interception. They exercise the TOE with a local server, not with MISP: the real behaviour of MISP, the effect of `data.server.error` on a real connection and the effect of the enforced options on real TCP/UDP/WebSocket traffic remain untested by the developer. For the independent testing of ATE_IND.2, an integration test bed is recommended:

- A `docker compose` set-up with at least three MISP instances in two or more compartments, MISP Guard started as in AGD_PRE.md (`mitmdump -s mispguard.py --set config=config.json --certs ...` from `src/`), an HTTP(S) server serving a `misp` format feed, and a host outside the configuration. The MISP instances use MISP Guard as their proxy and trust its certificate authority.
- Test cases: PUSH and PULL of compliant and non compliant events between instances (the MISP side must show the event not created or not updated); a PULL across a compartment boundary; fetch of a feed with entries removed from the manifest; sightings and analyst data synchronisation with and without `allow_sightings`; renewal of the synchronisation key with and without `allow_sync_auth_key_refresh`; a direct TCP connection, a WebSocket upgrade and a CONNECT to an undeclared host through the proxy (all refused); a configuration change during a synchronisation; termination of `mitmdump` with an invalid configuration (exit status); verification of `logs/misp-guard.log` (format, rotation, absence of event content and of control characters).
- TLS interception and certificate handling, with the certificates generated as in AGD_PRE.md: the MISP instances are presented the interception certificate and accept it; an instance that does not trust it refuses the connection; mitmproxy verifies the certificate of the destination instance, and nothing is relayed when the destination presents an untrusted, expired or mismatching certificate. T-113 gives the developer's results for the untrusted certificate with a local server: the destination receives no HTTP request.
- The expected results are derived from ADV_FSP.md and the observed results are recorded both on the MISP side (events present or absent, synchronisation logs) and in the TOE audit records. The results of the independent testing, among them those of the TLS interception and certificate handling, are archived with the evidence of the release they were obtained on, under `docs/eal4/evidence/<version>/` ([evidence/README.md](evidence/README.md)), when the evaluation facility makes them available.
- The test bed is built by the evaluation facility from the guidance (AGD_PRE.md, AGD_OPE.md), with MISP versions of its choice among those supported by MISP Guard; the developer supports it on request and is not delivering a test bed with the TOE.

## Appendix A. Data Driven Scenarios

Every scenario of `test_rules_pull` (T-50) and `test_rules_push` (T-51), in file order. *Request* abbreviates the long `/events/view` and `/shadow_attributes/index` paths. *Expected outcome* is the `expected_status_code` and, for the blocked scenarios, the reason asserted in the `request blocked: [METHOD]PATH - <reason>` record; the actual result of every scenario in the run of Section 4 is PASSED.

### A.1. `test_rules_pull` scenarios (`src/test/test_pull_scenarios.json`, 39 scenarios)

| # | Family | Scenario (pytest id) | Request | Source | Fixture | Expected and actual outcome |
|-|-|-|-|-|-|-|
| 1 | PL-1 | `pull_event_blocked_event_tags` | `[GET]instance1-comp1.com/events/view/[UUID]/…` | 10.0.0.2 | `test_event_blocked_tags.json` | Blocked (`403`): `event has blocked tag: tlp:red`, PASSED |
| 2 | PL-1 | `pull_event_blocked_event_attribute_tags` | `[GET]instance1-comp1.com/events/view/[UUID]/…` | 10.0.0.2 | `test_event_blocked_attribute_tags.json` | Blocked (`403`): `attribute with a blocked tag: tlp:red`, PASSED |
| 3 | PL-1 | `pull_event_blocked_object_attribute_tags` | `[GET]instance1-comp1.com/events/view/[UUID]/…` | 10.0.0.2 | `test_event_blocked_object_attribute_tags.json` | Blocked (`403`): `attribute with a blocked tag: tlp:red`, PASSED |
| 4 | PL-1 | `pull_event_blocked_event_distribution` | `[GET]instance1-comp1.com/events/view/[UUID]/…` | 10.0.0.2 | `test_event_blocked_event_distribution.json` | Blocked (`403`): `event has blocked distribution level: 0`, PASSED |
| 5 | PL-1 | `pull_event_blocked_attribute_distribution` | `[GET]instance1-comp1.com/events/view/[UUID]/…` | 10.0.0.2 | `test_event_blocked_attribute_distribution.json` | Blocked (`403`): `attribute with a blocked distribution level: 0`, PASSED |
| 6 | PL-1 | `pull_event_blocked_object_distribution` | `[GET]instance1-comp1.com/events/view/[UUID]/…` | 10.0.0.2 | `test_event_blocked_object_distribution.json` | Blocked (`403`): `object with a blocked distribution level: 0`, PASSED |
| 7 | PL-1 | `pull_event_blocked_object_attribute_distribution` | `[GET]instance1-comp1.com/events/view/[UUID]/…` | 10.0.0.2 | `test_event_blocked_object_attribute_distribution.json` | Blocked (`403`): `attribute with a blocked distribution level: 0`, PASSED |
| 8 | PL-1 | `pull_event_blocked_event_sharing_group` | `[GET]instance1-comp1.com/events/view/[UUID]/…` | 10.0.0.2 | `test_event_blocked_sharing_group.json` | Blocked (`403`): `event has blocked sharing group uuid: b9e656ba-b9c0-4506-83ed-7b54b43a57cb`, PASSED |
| 9 | PL-1 | `pull_event_blocked_attribute_sharing_group` | `[GET]instance1-comp1.com/events/view/[UUID]/…` | 10.0.0.2 | `test_event_blocked_attribute_sharing_group.json` | Blocked (`403`): `attribute with a blocked sharing group uuid: b9e656ba-b9c0-4506-83ed-7b54b43a57cb`, PASSED |
| 10 | PL-1 | `pull_event_blocked_object_sharing_group` | `[GET]instance1-comp1.com/events/view/[UUID]/…` | 10.0.0.2 | `test_event_blocked_object_sharing_group.json` | Blocked (`403`): `object with a blocked sharing group uuid: b9e656ba-b9c0-4506-83ed-7b54b43a57cb`, PASSED |
| 11 | PL-1 | `pull_event_blocked_object_attribute_sharing_group` | `[GET]instance1-comp1.com/events/view/[UUID]/…` | 10.0.0.2 | `test_event_blocked_object_attribute_sharing_group.json` | Blocked (`403`): `attribute with a blocked sharing group uuid: b9e656ba-b9c0-4506-83ed-7b54b43a57cb`, PASSED |
| 12 | PL-1 | `pull_event_blocked_attribute_type` | `[GET]instance1-comp1.com/events/view/[UUID]/…` | 10.0.0.2 | `test_event_blocked_attribute_type.json` | Blocked (`403`): `attribute with a blocked type: passport-number`, PASSED |
| 13 | PL-1 | `pull_event_blocked_object_attribute_type` | `[GET]instance1-comp1.com/events/view/[UUID]/…` | 10.0.0.2 | `test_event_blocked_object_attribute_type.json` | Blocked (`403`): `attribute with a blocked type: passport-number`, PASSED |
| 14 | PL-1 | `pull_event_blocked_attribute_category` | `[GET]instance1-comp1.com/events/view/[UUID]/…` | 10.0.0.2 | `test_event_blocked_attribute_category.json` | Blocked (`403`): `attribute with a blocked category: Person`, PASSED |
| 15 | PL-1 | `pull_event_blocked_object_attribute_category` | `[GET]instance1-comp1.com/events/view/[UUID]/…` | 10.0.0.2 | `test_event_blocked_object_attribute_category.json` | Blocked (`403`): `attribute with a blocked category: Person`, PASSED |
| 16 | PL-1 | `pull_event_blocked_object_type` | `[GET]instance1-comp1.com/events/view/[UUID]/…` | 10.0.0.2 | `test_event_blocked_object_type.json` | Blocked (`403`): `object with a blocked type: person`, PASSED |
| 17 | PL-4 | `pull_shadow_attributes_blocked_tag` | `[GET]instance1-comp1.com/shadow_attributes/index/…` | 10.0.0.2 | `test_shadow_attributes_blocked_tag.json` | Blocked (`403`): `attribute with a blocked tag: tlp:red`, PASSED |
| 18 | PL-4 | `pull_shadow_attributes_blocked_distribution` | `[GET]instance1-comp1.com/shadow_attributes/index/…` | 10.0.0.2 | `test_shadow_attributes_blocked_distribution.json` | Blocked (`403`): `attribute with a blocked distribution level: 0`, PASSED |
| 19 | PL-4 | `pull_shadow_attributes_blocked_sharing_group` | `[GET]instance1-comp1.com/shadow_attributes/index/…` | 10.0.0.2 | `test_shadow_attributes_blocked_sharing_group.json` | Blocked (`403`): `attribute with a blocked sharing group uuid: b9e656ba-b9c0-4506-83ed-7b54b43a57cb`, PASSED |
| 20 | PL-4 | `pull_shadow_attributes_blocked_type` | `[GET]instance1-comp1.com/shadow_attributes/index/…` | 10.0.0.2 | `test_shadow_attributes_blocked_type.json` | Blocked (`403`): `attribute with a blocked type: passport-number`, PASSED |
| 21 | PL-4 | `pull_shadow_attributes_blocked_category` | `[GET]instance1-comp1.com/shadow_attributes/index/…` | 10.0.0.2 | `test_shadow_attributes_blocked_category.json` | Blocked (`403`): `attribute with a blocked category: Person`, PASSED |
| 22 | PL-1 | `pull_event_shadow_attributes_blocked_type` | `[GET]instance1-comp1.com/events/view/[UUID]/…` | 10.0.0.2 | `test_event_blocked_object_shadow_attribute_type.json` | Blocked (`403`): `attribute with a blocked type: passport-number`, PASSED |
| 23 | PL-1 | `pull_event_non-blocked` | `[GET]instance1-comp1.com/events/view/[UUID]/…` | 10.0.0.2 | `test_event_non-blocked.json` | Allowed (`200`), PASSED |
| 24 | PL-2 | `pull_event_not_allowed_compartment` | `[GET]instance1-comp2.com/events/view/[UUID]/…` | 30.0.0.1 | `test_event_non-blocked.json` | Blocked (`403`): `cannot reach compartment`, PASSED |
| 25 | PL-3 | `pull_event_missing_required_taxonomy` | `[GET]instance1-comp4.com/events/view/[UUID]/…` | 10.0.0.1 | `test_event_blocked_required_tag.json` | Blocked (`403`): `event is missing required taxonomy: tlp`, PASSED |
| 26 | PL-3 | `pull_event_missing_required_allowed_tag` | `[GET]instance1-comp4.com/events/view/[UUID]/…` | 10.0.0.1 | `test_event_blocked_required_allowed_tag.json` | Blocked (`403`): `event is missing required taxonomy: tlp`, PASSED |
| 27 | PL-3 | `pull_event_required_taxonomy_blocked_tag` | `[GET]instance1-comp4.com/events/view/[UUID]/…` | 10.0.0.1 | `test_event_blocked_required_blocked_tag.json` | Blocked (`403`): `event has blocked tag: tlp:rainbow`, PASSED |
| 28 | PL-3 | `pull_event_required_taxonomy_allowed_tag` | `[GET]instance1-comp4.com/events/view/[UUID]/…` | 10.0.0.1 | `test_event_non-blocked_required_allowed_tag.json` | Allowed (`200`), PASSED |
| 29 | PL-5 | `pull_galaxy_blocked_distribution_level` | `[GET]instance1-comp4.com/galaxy_clusters/view/8faab056-4212-4e80-8b54-b7eadec6b739` | 10.0.0.1 | `test_galaxy_cluster_blocked_distribution.json` | Blocked (`403`): `galaxy cluster has blocked distribution level: 0`, PASSED |
| 30 | PL-5 | `pull_galaxy_non-blocked_distribution_level` | `[GET]instance1-comp4.com/galaxy_clusters/view/8faab056-4212-4e80-8b54-b7eadec6b739` | 10.0.0.1 | `test_galaxy_cluster_non-blocked_distribution.json` | Allowed (`200`), PASSED |
| 31 | PL-6 | `pull_sightings_non-blocked` | `[POST]instance1-comp4.com/sightings/restSearch/event` | 10.0.0.1 | `empty.json` | Allowed (`200`), PASSED |
| 32 | PL-7 | `pull_analyst_note_blocked_distribution_level` | `[GET]instance1-comp4.com/analyst_data/index/Note/uuid[]:6f847552-aaab-4378-aa5f-369c416822d1.json` | 10.0.0.1 | `test_analyst_note_blocked_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 33 | PL-7 | `pull_analyst_opinion_blocked_distribution_level` | `[GET]instance1-comp4.com/analyst_data/index/Opinion/uuid[]:9d9170c4-b9b8-4457-8f44-e5bbacc94367.json` | 10.0.0.1 | `test_analyst_opinion_blocked_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 34 | PL-7 | `pull_analyst_relationship_blocked_distribution_level` | `[GET]instance1-comp1.com/analyst_data/index/Relationship/uuid[]:8d96fbd5-2364-42e9-acca-4701bf794bfb.json` | 10.0.0.1 | `test_analyst_relationship_blocked_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 35 | PL-7 | `pull_analyst_opinion_non-blocked` | `[GET]instance1-comp1.com/analyst_data/index/Opinion/uuid[]:f43b2e9c-93c3-4d1e-a99a-e0996ced962c.json` | 10.0.0.1 | `test_analyst_opinion_non-blocked.json` | Allowed (`200`), PASSED |
| 36 | PL-7 | `pull_analyst_note_non-blocked` | `[GET]instance1-comp1.com/analyst_data/index/Note/uuid[]:9c0e3e20-b1ea-4473-81d2-845c4399c36d.json` | 10.0.0.1 | `test_analyst_note_non-blocked.json` | Allowed (`200`), PASSED |
| 37 | PL-7 | `pull_analyst_relationship_non-blocked` | `[GET]instance1-comp1.com/analyst_data/index/Relationship/uuid[]:41146bcb-2869-4cf0-8abb-015e8d1350c9.json` | 10.0.0.1 | `test_analyst_relationship_non-blocked.json` | Allowed (`200`), PASSED |
| 38 | PL-7 | `analyst_data_index_minimal_non-blocked` | `[POST]instance2-comp1.com/analyst_data/indexMinimal` | 10.0.0.1 | `test_analyst_data_index_minimal_non-blocked.json` | Allowed (`200`), PASSED |
| 39 | PL-1 | `pull_event_blocked_event_report_distribution` | `[GET]instance1-comp1.com/events/view/[UUID]/…` | 10.0.0.2 | `test_event_blocked_event_report_distribution.json` | Blocked (`403`): `event report has blocked distribution level: 0`, PASSED |

### A.2. `test_rules_push` scenarios (`src/test/test_push_scenarios.json`, 68 scenarios)

| # | Family | Scenario (pytest id) | Request | Source | Fixture | Expected and actual outcome |
|-|-|-|-|-|-|-|
| 1 | PS-1 | `push_new_event_blocked_event_tags` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_tags.json` | Blocked (`403`): `event has blocked tag: tlp:red`, PASSED |
| 2 | PS-1 | `push_edit_event_blocked_event_tags` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_tags.json` | Blocked (`403`): `event has blocked tag: tlp:red`, PASSED |
| 3 | PS-1 | `push_new_event_blocked_attribute_tags` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_tags.json` | Blocked (`403`): `attribute with a blocked tag: tlp:red`, PASSED |
| 4 | PS-1 | `push_edit_event_blocked_attribute_tags` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_tags.json` | Blocked (`403`): `attribute with a blocked tag: tlp:red`, PASSED |
| 5 | PS-1 | `push_new_event_blocked_object_attribute_tags` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_attribute_tags.json` | Blocked (`403`): `attribute with a blocked tag: tlp:red`, PASSED |
| 6 | PS-1 | `push_new_event_blocked_event_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_event_distribution.json` | Blocked (`403`): `event has blocked distribution level: 0`, PASSED |
| 7 | PS-1 | `push_edit_event_blocked_object_attribute_tags` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_object_attribute_tags.json` | Blocked (`403`): `attribute with a blocked tag: tlp:red`, PASSED |
| 8 | PS-1 | `push_new_event_blocked_attribute_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_distribution.json` | Blocked (`403`): `attribute with a blocked distribution level: 0`, PASSED |
| 9 | PS-1 | `push_edit_event_blocked_event_distribution` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_event_distribution.json` | Blocked (`403`): `event has blocked distribution level: 0`, PASSED |
| 10 | PS-1 | `push_new_event_blocked_object_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_distribution.json` | Blocked (`403`): `object with a blocked distribution level: 0`, PASSED |
| 11 | PS-1 | `push_edit_event_blocked_attribute_distribution` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_distribution.json` | Blocked (`403`): `attribute with a blocked distribution level: 0`, PASSED |
| 12 | PS-1 | `push_new_event_blocked_object_attribute_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_attribute_distribution.json` | Blocked (`403`): `attribute with a blocked distribution level: 0`, PASSED |
| 13 | PS-1 | `push_edit_event_blocked_object_distribution` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_object_distribution.json` | Blocked (`403`): `object with a blocked distribution level: 0`, PASSED |
| 14 | PS-1 | `push_new_event_blocked_event_sharing_group` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_sharing_group.json` | Blocked (`403`): `event has blocked sharing group uuid: b9e656ba-b9c0-4506-83ed-7b54b43a57cb`, PASSED |
| 15 | PS-1 | `push_edit_event_blocked_object_attribute_distribution` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_object_attribute_distribution.json` | Blocked (`403`): `attribute with a blocked distribution level: 0`, PASSED |
| 16 | PS-1 | `push_new_event_blocked_attribute_sharing_group` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_sharing_group.json` | Blocked (`403`): `attribute with a blocked sharing group uuid: b9e656ba-b9c0-4506-83ed-7b54b43a57cb`, PASSED |
| 17 | PS-1 | `push_edit_event_blocked_event_sharing_group` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_sharing_group.json` | Blocked (`403`): `event has blocked sharing group uuid: b9e656ba-b9c0-4506-83ed-7b54b43a57cb`, PASSED |
| 18 | PS-1 | `push_new_event_blocked_object_sharing_group` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_sharing_group.json` | Blocked (`403`): `object with a blocked sharing group uuid: b9e656ba-b9c0-4506-83ed-7b54b43a57cb`, PASSED |
| 19 | PS-1 | `push_edit_event_blocked_attribute_sharing_group` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_sharing_group.json` | Blocked (`403`): `attribute with a blocked sharing group uuid: b9e656ba-b9c0-4506-83ed-7b54b43a57cb`, PASSED |
| 20 | PS-1 | `push_new_event_blocked_object_attribute_sharing_group` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_attribute_sharing_group.json` | Blocked (`403`): `attribute with a blocked sharing group uuid: b9e656ba-b9c0-4506-83ed-7b54b43a57cb`, PASSED |
| 21 | PS-1 | `push_edit_event_blocked_object_sharing_group` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_object_sharing_group.json` | Blocked (`403`): `object with a blocked sharing group uuid: b9e656ba-b9c0-4506-83ed-7b54b43a57cb`, PASSED |
| 22 | PS-1 | `push_new_event_blocked_attribute_category` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_category.json` | Blocked (`403`): `attribute with a blocked category: Person`, PASSED |
| 23 | PS-1 | `push_edit_event_blocked_object_attribute_sharing_group` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_object_attribute_sharing_group.json` | Blocked (`403`): `attribute with a blocked sharing group uuid: b9e656ba-b9c0-4506-83ed-7b54b43a57cb`, PASSED |
| 24 | PS-1 | `push_new_event_blocked_attribute_type` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_type.json` | Blocked (`403`): `attribute with a blocked type: passport-number`, PASSED |
| 25 | PS-1 | `push_new_event_blocked_object_attribute_type` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_attribute_type.json` | Blocked (`403`): `attribute with a blocked type: passport-number`, PASSED |
| 26 | PS-1 | `push_edit_event_blocked_attribute_type` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_type.json` | Blocked (`403`): `attribute with a blocked type: passport-number`, PASSED |
| 27 | PS-1 | `push_edit_event_blocked_object_attribute_type` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_object_attribute_type.json` | Blocked (`403`): `attribute with a blocked type: passport-number`, PASSED |
| 28 | PS-1 | `push_new_event_blocked_object_attribute_category` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_attribute_category.json` | Blocked (`403`): `attribute with a blocked category: Person`, PASSED |
| 29 | PS-1 | `push_edit_event_blocked_attribute_category` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_category.json` | Blocked (`403`): `attribute with a blocked category: Person`, PASSED |
| 30 | PS-1 | `push_new_event_blocked_object_type` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_type.json` | Blocked (`403`): `object with a blocked type: person`, PASSED |
| 31 | PS-1 | `push_edit_event_blocked_object_type` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_object_type.json` | Blocked (`403`): `object with a blocked type: person`, PASSED |
| 32 | PS-1 | `push_new_event_shadow_attributes_blocked_type` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_shadow_attribute_type.json` | Blocked (`403`): `attribute with a blocked type: passport-number`, PASSED |
| 33 | PS-1 | `push_edit_event_shadow_attributes_blocked_type` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_object_shadow_attribute_type.json` | Blocked (`403`): `attribute with a blocked type: passport-number`, PASSED |
| 34 | PS-1 | `push_new_event_non-blocked` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_non-blocked.json` | Allowed (`200`), PASSED |
| 35 | PS-1 | `push_edit_event_non-blocked` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_non-blocked.json` | Allowed (`200`), PASSED |
| 36 | PS-2 | `push_new_event_not_allowed_compartment` | `[POST]instance1-comp2.com/events/add/metadata:1` | 30.0.0.1 | `test_event_non-blocked.json` | Blocked (`403`): `cannot reach compartment`, PASSED |
| 37 | PS-2 | `push_edit_event_not_allowed_compartment` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 30.0.0.1 | `test_event_non-blocked.json` | Blocked (`403`): `cannot reach compartment`, PASSED |
| 38 | PS-3 | `push_new_event_missing_required_tag` | `[POST]instance1-comp1.com/events/add/metadata:1` | 40.0.0.1 | `test_event_blocked_required_tag.json` | Blocked (`403`): `event is missing required taxonomy: tlp`, PASSED |
| 39 | PS-3 | `push_edit_event_missing_required_tag` | `[POST]instance1-comp1.com/events/edit/[UUID]/metadata:1` | 40.0.0.1 | `test_event_blocked_required_tag.json` | Blocked (`403`): `event is missing required taxonomy: tlp`, PASSED |
| 40 | PS-3 | `push_new_event_missing_required_allowed_tag` | `[POST]instance1-comp1.com/events/add/metadata:1` | 40.0.0.1 | `test_event_blocked_required_allowed_tag.json` | Blocked (`403`): `event is missing required taxonomy: tlp`, PASSED |
| 41 | PS-3 | `push_edit_event_missing_required_allowed_tag` | `[POST]instance1-comp1.com/events/edit/[UUID]/metadata:1` | 40.0.0.1 | `test_event_blocked_required_allowed_tag.json` | Blocked (`403`): `event is missing required taxonomy: tlp`, PASSED |
| 42 | PS-3 | `push_new_event_required_taxonomy_blocked_tag` | `[POST]instance1-comp1.com/events/add/metadata:1` | 40.0.0.1 | `test_event_blocked_required_blocked_tag.json` | Blocked (`403`): `event has blocked tag: tlp:rainbow`, PASSED |
| 43 | PS-3 | `push_edit_event_required_taxonomy_blocked_tag` | `[POST]instance1-comp1.com/events/edit/[UUID]/metadata:1` | 40.0.0.1 | `test_event_blocked_required_blocked_tag.json` | Blocked (`403`): `event has blocked tag: tlp:rainbow`, PASSED |
| 44 | PS-3 | `push_new_event_required_taxonomy_allowed_tag` | `[POST]instance1-comp1.com/events/add/metadata:1` | 40.0.0.1 | `test_event_non-blocked_required_allowed_tag.json` | Allowed (`200`), PASSED |
| 45 | PS-3 | `push_edit_event_required_taxonomy_allowed_tag` | `[POST]instance1-comp1.com/events/edit/[UUID]/metadata:1` | 40.0.0.1 | `test_event_non-blocked_required_allowed_tag.json` | Allowed (`200`), PASSED |
| 46 | PS-4 | `push_galaxy_cluster_blocked_distribution` | `[POST]instance1-comp1.com/galaxies/pushCluster` | 40.0.0.1 | `test_galaxy_clusters_blocked_distribution.json` | Blocked (`403`): `galaxy cluster has blocked distribution level: 0`, PASSED |
| 47 | PS-4 | `push_galaxy_cluster_non-blocked_distribution` | `[POST]instance1-comp1.com/galaxies/pushCluster` | 40.0.0.1 | `test_galaxy_clusters_non-blocked_distribution.json` | Allowed (`200`), PASSED |
| 48 | PS-5 | `push_sightings_non-blocked` | `[POST]instance1-comp4.com/sightings/bulkSaveSightings/5e168365-4391-44bd-851a-b48a14c30d77` | 10.0.0.1 | `empty.json` | Allowed (`200`), PASSED |
| 49 | PS-6 | `push_new_event_blocked_note_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_note_blocked_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 50 | PS-6 | `push_new_event_blocked_opinion_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_opinion_blocked_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 51 | PS-6 | `push_new_event_blocked_relationship_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_relationship_blocked_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 52 | PS-6 | `push_new_event_blocked_attribute_note_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_note_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 53 | PS-6 | `push_new_event_blocked_attribute_opinion_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_opinion_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 54 | PS-6 | `push_new_event_blocked_attribute_analyst_relationship_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_analyst_relationship_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 55 | PS-6 | `push_new_event_blocked_object_note_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_note_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 56 | PS-6 | `push_new_event_blocked_object_opinion_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_opinion_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 57 | PS-6 | `push_new_event_blocked_object_analyst_relationship_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_analyst_relationship_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 58 | PS-7 | `push_analyst_notes_non-blocked` | `[POST]instance2-comp1.com/analyst_data/pushAnalystData` | 10.0.0.1 | `test_push_analyst_note_non-blocked.json` | Allowed (`200`), PASSED |
| 59 | PS-7 | `push_analyst_notes_blocked_distribution` | `[POST]instance2-comp1.com/analyst_data/pushAnalystData` | 10.0.0.1 | `test_push_analyst_note_blocked_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 60 | PS-7 | `push_analyst_opinion_non-blocked` | `[POST]instance2-comp1.com/analyst_data/pushAnalystData` | 10.0.0.1 | `test_push_analyst_opinion_non-blocked.json` | Allowed (`200`), PASSED |
| 61 | PS-7 | `push_analyst_opinion_blocked_distribution` | `[POST]instance2-comp1.com/analyst_data/pushAnalystData` | 10.0.0.1 | `test_push_analyst_opinion_blocked_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 62 | PS-7 | `push_analyst_relationship_non-blocked` | `[POST]instance2-comp1.com/analyst_data/pushAnalystData` | 10.0.0.1 | `test_push_analyst_relationship_non-blocked.json` | Allowed (`200`), PASSED |
| 63 | PS-7 | `push_analyst_relationship_blocked_distribution` | `[POST]instance2-comp1.com/analyst_data/pushAnalystData` | 10.0.0.1 | `test_push_analyst_relationship_blocked_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 64 | PS-7 | `push_analyst_relationship_blocked_related_event_distribution` | `[POST]instance2-comp1.com/analyst_data/pushAnalystData` | 10.0.0.1 | `test_push_analyst_relationship_blocked_related_event_distribution.json` | Blocked (`403`): `event has blocked distribution level: 0`, PASSED |
| 65 | PS-7 | `push_analyst_relationship_blocked_related_attribute_distribution` | `[POST]instance2-comp1.com/analyst_data/pushAnalystData` | 10.0.0.1 | `test_push_analyst_relationship_blocked_related_attribute_distribution.json` | Blocked (`403`): `attribute with a blocked distribution level: 0`, PASSED |
| 66 | PS-7 | `push_analyst_relationship_blocked_related_object_distribution` | `[POST]instance2-comp1.com/analyst_data/pushAnalystData` | 10.0.0.1 | `test_push_analyst_relationship_blocked_related_object_distribution.json` | Blocked (`403`): `object with a blocked distribution level: 0`, PASSED |
| 67 | PS-7 | `filter_analyst_data_for_push_non-blocked` | `[POST]instance2-comp1.com/analyst_data/filterAnalystDataForPush` | 10.0.0.1 | `test_filter_analyst_data_for_push_non-blocked.json` | Allowed (`200`), PASSED |
| 68 | PS-1 | `push_new_event_report_blocked_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_event_report_distribution.json` | Blocked (`403`): `event report has blocked distribution level: 0`, PASSED |
