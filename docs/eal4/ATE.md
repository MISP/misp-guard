# MISP Guard - Test Documentation

| | |
|-|-|
| **Document** | Test Documentation (ATE_FUN.1, ATE_COV.2, ATE_DPT.1) |
| **TOE** | MISP Guard v1.5 |
| **Document version** | 1.0 (draft) |
| **Date** | 2026-12-15 |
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

This document is the developer test evidence of MISP Guard v1.5 for the Common Criteria CC:2022 EAL 4 assurance components:

- **ATE_FUN.1** Functional testing: the test plan, the test procedures, and the expected and actual results (Sections 2 to 4).
- **ATE_COV.2** Analysis of coverage: the correspondence between the tests and every TSF interface (TSFI), at the level of the parameters, actions and error messages described in the functional specification (Section 5).
- **ATE_DPT.1** Testing: basic design: the correspondence between the tests and the subsystems of the TOE design (Section 6).

The document is deliberately conservative: a behaviour is only reported as covered when a test **asserts** its outcome (response status code, forwarded content, configuration state or audit record). A behaviour that a test merely executes without checking it is reported as partially covered, and a behaviour that no test executes is reported as a gap. The gaps are consolidated in Sections 5.9 and 6.8 and the tests that would close them are listed in Section 7.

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

The developer tests are automated unit tests written with `pytest` and `pytest-asyncio`, in the single module `src/test/test_misp_guard.py` (class `TestMispGuard`). They exercise the **real** TSF: each test instantiates the `MispGuard` addon class of `src/mispguard.py` and drives it through the mitmproxy test API:

- `mitmproxy.test.taddons.context` provides the mitmproxy context (`ctx.options`, the addon loader and the `configure` mechanism). `load_mispguard()` instantiates the addon, enters the context and calls `tctx.configure(mg, config="./test/test_config.json")`, which runs the `load` and `configure` hooks exactly as mitmproxy does at start-up.
- `mitmproxy.test.tutils.treq` / `tutils.tresp` build HTTP requests and responses in memory (method, host, port, path, headers, body); `mitmproxy.test.tflow.tflow`, `ttcpflow`, `tudpflow` and `twebsocketflow` build HTTP, TCP, UDP and WebSocket flows. The client address (`flow.client_conn.peername`) is set to simulate the source MISP instance.
- The test invokes the hooks directly (`request(flow)`, then `response(flow)` for the flows that carry a response; `server_connect(data)`; `tcp_start`/`tcp_message`, etc.) and asserts the observable outcome:
  - the response status code: `403` for a rejection (the TSF replaces the response), the original code otherwise; for a request accepted at the `request` stage without a prepared response, `flow.response is None`;
  - the forwarded content where the TSF modifies or must preserve it (feed manifest sanitisation, `Content-Length` consistency, signature and cache passthrough, TCP/UDP content dropped, WebSocket message dropped);
  - the audit records, captured with pytest's `caplog` fixture at level `INFO` (or `DEBUG` for T-49) and matched as substrings;
  - the configuration state of the addon (`mg.config`, `mg.watched_dir`, `ctx.options`).
- The fail-secure handling of unexpected errors is tested by fault injection: T-21 replaces `get_feed` on the addon instance by a function raising `KeyError`, and T-22 empties the loaded configuration (`mg.config = {}`), so that an exception escapes the evaluation inside the hook and the `fail_closed` decorator has to reject the flow.
- The PULL and PUSH content rules are tested by two data driven tests (`test_rules_pull`, `test_rules_push`) parametrized from `src/test/test_pull_scenarios.json` (39 scenarios) and `src/test/test_push_scenarios.json` (68 scenarios). Each scenario gives `name`, `method`, `host`, `port`, `url`, `client` (`ip`, `port`), `fixture_file`, `expected_status_code` and `expected_logs`. For PULL the fixture is the response body; for PUSH it is the request body. The MISP messages used as fixtures are in `src/test/fixtures/` (68 files, all referenced by at least one test).
- No network access, MISP instance, database or TLS interception takes place: the tests are pure unit tests of the TSF logic. The behaviour of mitmproxy itself (TLS, HTTP parsing, invocation of the hooks) is outside the TOE and is not tested here; see Section 7.3 for the integration tests recommended for ATE_IND.2.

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
| Test tools | `pytest` 8.4.1, `pytest-asyncio` 1.0.0 (asyncio mode `STRICT`), `pytest-cov` 7.1.0, `coverage` 7.18.0, locked with hashes, together with the TOE dependencies, in `src/requirements-dev.txt` (generated from `src/requirements-dev.in`). |
| Working directory | `src/` of the repository: `mispguard.py` reads `logging.yaml` and `config.schema.json` from the working directory at import and configure time, and the tests open `./test/...` relative paths. |

Procedure (from a clean checkout of the evaluated revision, the installation of AGD_PRE.md with the test tools added):

```
$ cd /home/user/misp-guard/src
$ python3.12 -m venv .venv
$ .venv/bin/pip install -r requirements-dev.txt  # pip verifies every locked hash
$ .venv/bin/python -m pytest -v -p no:cacheprovider
$ .venv/bin/python -m pytest -p no:cacheprovider --cov   # coverage, see src/.coveragerc
```

`-p no:cacheprovider` prevents pytest from writing its cache into the source tree; it does not alter the tests. The test run also writes the audit records to `src/logs/misp-guard.log` through the file handler of `logging.yaml`.

The continuous integration workflow `.github/workflows/test.yml` runs the same suite on every push and pull request, on `ubuntu-latest` with Python 3.12 and 3.13: the jobs `tests (3.12)` and `tests (3.13)` install `src/requirements-dev.txt` and run `pytest -v` from `src/`; the job `coverage` runs the suite with `pytest --cov` on Python 3.12 and fails when the line coverage of `src/mispguard.py` is below the threshold of `src/.coveragerc` (85 %). The three checks are required by the repository rules ([ALC.md](ALC.md) Section 1.5). [TO CONFIRM: the CI results for the commit tagged `v1.5`, in particular on Python 3.13, for which no local run was performed for this document.]

### 2.4. Ordering Dependencies

There are none. Every test creates its own `MispGuard` instance and loads the configuration itself (`load_mispguard()` or an explicit `taddons.context`); no state is shared between tests. The autouse fixture `mispguard_addons` calls `done()` on every addon created through the fixture after each test, which stops its configuration file watcher (otherwise the watchers would accumulate for the whole session and exhaust the inotify instances of the user). The scenario tests call `caplog.clear()` before loading the addon. T-23, T-57 and T-61 write only to the pytest `tmp_path` directory; the fault injection of T-21 and T-22 only alters the addon instance created by the test. The tests can therefore be run in any order, individually or in parallel processes.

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
| T-18 | `test_non_http_proxy_options_are_enforced` | 1 | 1.4, 4 | The mitmproxy options relaying non HTTP traffic are forced, including when changed later. | Load the addon; then `options.update(rawtcp=True, tcp_hosts=["instance1-comp1.com"])`. | After load, each of `rawtcp`, `websocket`, `tcp_hosts`, `udp_hosts`, `ignore_hosts`, `allow_hosts` equals its enforced value; after the update `rawtcp is False`, `tcp_hosts == []`; `mitmproxy option rawtcp set to False, non HTTP traffic is not allowed`. |
| T-19 | `test_non_http_flow_is_blocked` | 2 | 1.4, 4 | Raw TCP and UDP flows are recorded and their content is not relayed. | `ttcpflow()` / `tudpflow()`; `tcp_start`/`udp_start`, then `*_message` for each message. | `RB[TCP]<host>:<port> - non HTTP traffic not allowed` (resp. `[UDP]`); content of the last message is `b""`. |
| T-20 | `test_websocket_flow_is_blocked` | 1 | 1.4, 4 | WebSocket flows are recorded and their messages dropped. | `twebsocketflow()`; `websocket_start`, `websocket_message`. | `RB[WebSocket]` present; last WebSocket message `dropped`. |
| T-21 | `test_unexpected_hook_error_rejects_the_flow` | 2 | 1.1, 1.2, 4 | An exception escaping the `request` or `response` hook rejects the flow instead of letting mitmproxy forward it (`fail_closed`). | Fault injection: `mg.get_feed` replaced by a function raising `KeyError("urls")`; `tflow.tflow(resp=True)` passed to `request` (case `request`) or `response` (case `response`). | `unexpected error in the <hook> hook, rejecting: KeyError('urls')`; `request blocked: [GET]/path - unexpected error, rejecting <hook>`; `403`. |
| T-22 | `test_unexpected_server_connect_error_refuses_the_connection` | 1 | 1.3, 4 | An exception escaping `server_connect` refuses the upstream connection. | Fault injection: `mg.config = {}` after load; `server_connect` for `instance1-comp1.com:443`. | `unexpected error in the server_connect hook` (substring); `data.server.error == "connection not allowed."`. |
| T-23 | `test_schema_rejects_incomplete_config` | 7 | 2, 3, 4 | The schema requires the keys the TSF relies on and rejects identifiers, host names and URLs that do not match their format. | Copy of the test configuration with: `allowlist.urls` removed; `compartments_rules.can_reach` removed; instance `instance_1_1` renamed `Instance-1`; `"not a domain!"` added to `allowlist.domains`; `"not a uri"` added to `allowlist.urls`; `taxonomies_rules.blocked_tags` removed from `instance_1_1`; `taxonomies_rules.allowed_tags` removed from the first feed. | `SystemExit` raised in each case; the record contains respectively `'urls' is a required property`, `'can_reach' is a required property`, `'Instance-1' does not match any of the regexes`, `is not a 'hostname'`, `is not a 'uri'`, `'blocked_tags' is a required property`, `'allowed_tags' is a required property`. |
| T-24 | `test_flow_checks_do_not_keep_flows_in_memory` | 1 | — | The flow based checks are not memoised (a cache keyed by the flow would retain flows and bodies). | Static inspection of `MispGuard.can_reach_compartment` and `can_reach_dst_host_port`. | Neither has a `cache_info` attribute (not wrapped by `lru_cache`). |
| T-25 | `test_feed_manifest_blocked_events_are_removed` | 1 | 1.2, 4 | Manifest entries matching a block rule are removed; the rewritten body is consistent. | `[GET]feed1.com/doc/misp/feed-osint/manifest.json`, response `test_feed_manifest.json` (3 events, one tagged `tlp:red`), source 10.0.0.1. | `200`; `received feed request - [GET]/doc/misp/feed-osint/manifest.json`; `` event 1cc7...a002 removed from the `feed_1` feed manifest - event has blocked tag: tlp:red ``; `` 1 of 3 events removed from the `feed_1` feed manifest ``; `Content-Length` equals the new body length; remaining keys `...a001`, `...a003`. |
| T-26 | `test_feed_manifest_non_blocked_events_are_untouched` | 1 | 1.2 | A manifest without blocked entries is forwarded unmodified. | `[GET]feed2.com/feeds/misp/manifest.json`, the fixture manifest without the `tlp:red` entry. | `200`; no `` removed from the `feed_2` feed manifest `` record; body equal to the original manifest. |
| T-27 | `test_feed_manifest_required_taxonomies` | 1 | 1.2, 4 | Required taxonomy evaluated on manifest entries. | feed_2 manifest with one entry tagged `type:OSINT` only. | `200`; `` event 1cc7...a004 removed from the `feed_2` feed manifest - event is missing required taxonomy: tlp ``; body `{}`. |
| T-28 | `test_feed_manifest_required_taxonomy_non_allowed_tag` | 1 | 1.2 | An entry holding an allowed **and** a non-allowed tag of a required taxonomy is removed. | feed_2 manifest entry tagged `tlp:clear` and `tlp:red`. | `200`; `` event 1cc7...a005 removed from the `feed_2` feed manifest `` (reason not asserted); body `{}`. |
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
| T-50 | `test_rules_pull` | 39 | 1.1 | PULL content, compartment and endpoint rules (data driven). | Scenario request with the fixture as `200` response body; `request` then `response`. | `expected_status_code`; every `expected_logs` entry. See Section 3.3 and Appendix A.1. |
| T-51 | `test_rules_push` | 68 | 1.1 | PUSH content, compartment and endpoint rules (data driven). | Scenario request with the fixture as request body, `200` response; `request` then `response`. | As T-50. See Section 3.3 and Appendix A.2. |
| T-52 | `test_pull_XUserOrgUUID_mismatch` | 3 | 1.1 | Requesting organisation not member of the sharing group of the event, of an attribute, of an object. | `[GET]instance1-comp1.com` + EV, source 20.0.0.2; response fixture `test_event_xuserorguuid-blocked_sharing_group.json` (sharing group on the event), `...-attribute_blocked_sharing_group.json` (on an attribute), `...-object-attribute_blocked_sharing_group.json` (on an object); header `X-UserOrgUUID: 8b9661a3-...`. | `403`; `RB[GET]EV - user with organisation uuid: 8b9661a3-8544-4f8d-94be-cd7ebe87e922 (X-UserOrgUUID) not in sharing group`. |
| T-53 | `test_pull_XUserOrgUUID_all_orgs_server_skips_check` | 1 | 1.1, 4 | A sharing group server with `all_orgs` skips the membership check. | As T-52 (event variant) with `SharingGroupServer: [{"all_orgs": true, ...}]`. | `200`; `` sharing group server with `all_orgs` flag found, skip X-UserOrgUUID check ``; no `not in sharing group` record. |
| T-54 | `test_pull_XUserOrgUUID_does_not_persist_across_flows` | 1 | 1.1 | The header value only applies to its own flow. | Two successive pulls of the event variant: with a non member header, then without header. | First `403`; second `200` without `not in sharing group`; no `X-UserOrgUUID` key in any `mg.config["instances"][*]`. |
| T-55 | `test_no_config_file` | 1 | 2, 3 | Start-up without configuration file. | `configure` with `config="./test/not-found.json"`. | If `SystemExit` is raised: `` failed to load config file, use: `--set config=config.json` ``. See observation O-01. |
| T-56 | `test_invalid_config_file` | 1 | 2, 3 | Start-up with an invalid configuration. | `configure` with `test_invalid_config.json` (`{}`). | If `SystemExit` is raised: `failed to load config file: `. See observation O-01. |
| T-57 | `test_schema_validation_error_does_not_log_schema` | 1 | 2, 3, 4 | Schema violation is logged with its location only, and terminates. | Copy of the test configuration with `instances.instance_1_1.port = "not a port"`. | `SystemExit` raised; `failed to load config file: invalid configuration: 'not a port' is not of type 'integer' (at: instances/instance_1_1/port)`; neither `$schema` nor `description` in the log. |
| T-58 | `test_allowed_flow_is_logged_with_source` | 1 | 4 | Allowed request and response are recorded with their source. | feed_1 event `test_feed_event_non-blocked.json` from 10.0.0.1. | `200`; `request allowed: [GET]<path> - source: 10.0.0.1 (instance_1_1)`; `response allowed: [GET]<path> - source: 10.0.0.1 (instance_1_1)`. |
| T-59 | `test_blocked_flow_is_logged_with_source` | 1 | 4 | Blocked flow recorded with its source and not as allowed. | feed_1 event `test_feed_event_blocked_attribute_type.json` from 10.0.0.1. | `403`; `RB[GET]<path> - attribute with a blocked type: email - source: 10.0.0.1 (instance_1_1)`; no `response allowed` record. |
| T-60 | `test_shutdown_is_logged` | 1 | 3, 4 | Shutdown recorded; a normal exit does not trigger the unload protection. | `done()` in a mitmproxy test context whose `should_exit` is set. | `MispGuard shutting down`; no `MispGuard unloaded while mitmproxy is running` record. |
| T-61 | `test_config_reload` | 1 | 2, 4 | Reload of a modified configuration; invalid modification rejected while the previous one stays enforced; the directory of the file is watched. | Configure from a temporary copy; set `feeds.feed_1.allow_caching` to `true` and call `config_watcher.reload_if_changed(path)`; then write `{"instances": {}}` and call it again; then delete the file and call it again. | `mg.watched_dir` is the temporary directory; `allow_caching` is `false`, then `true`; after the invalid write `failed to reload config file, keeping the previous configuration`, `allow_caching` still `true` and `instance_1_1` still in `instances_host_mapping`; after the deletion no exception, `failed to read config file <path>, keeping the previous configuration` and `allow_caching` still `true`. |
| T-62 | `test_unloading_the_addon_stops_mitmproxy` | 2 | 3, 4 | When mitmproxy unloads the addon without exiting (modified `mispguard.py`), the addon stops mitmproxy; not when mitmproxy is exiting. | `stop_proxy_if_unloaded()` in a mitmproxy test context, `master.shutdown` replaced by a recorder; `should_exit` not set, then set. | Not set: `shutdown` called once and record `MispGuard unloaded while mitmproxy is running`; set: no call, no record. |
| T-63 | `test_response_to_a_rejected_request_is_not_evaluated` | 1 | 1.1, 4 | The `403` set by the TSF when it rejects a request is not evaluated again by the `response` hook; the rejection is recorded once, with the declared source instance although the flow was not classified. | `[GET]unknown.example:443/events/view/1` from 10.0.0.1; `request` then `response`. | `403`; a single `request blocked:` record, `request blocked: [GET]/events/view/1 - destination host unknown.example does not exist in instances hosts mapping - source: 10.0.0.1 (instance_1_1)`; no `response allowed`. |
| T-64 | `test_watchdog_logger_level` | 1 | 4 | `logging.yaml` sets the level of the `watchdog` logger. | Level of `logging.getLogger("watchdog")` after the import of the addon. | `WARNING`. |

Total: 64 test functions, 190 test cases.

### 3.3. Data Driven Scenario Families

All PULL scenarios set the fixture as the `200` response body; all PUSH scenarios set it as the request body with a `200` response. The client port is `22` in every scenario. Each scenario asserts the status code and the `RB<path> - <reason>` record (for the blocked ones); the allowed scenarios assert only the `200` status code and `MispGuard initialized` (their `expected_logs` list is empty).

| Family | Test | Count | Stimulus | Behaviour demonstrated | Allowed / blocked |
|-|-|-|-|-|-|
| PL-1 Event content | `test_rules_pull` | 19 | `[GET]instance1-comp1.com` + EV from 10.0.0.2 (rules of the **destination** instance_1_1). | Event, attribute and object-attribute blocked tags; event, attribute, object and object-attribute distribution levels; event, attribute, object and object-attribute blocked sharing groups; attribute and object-attribute types and categories; object type; shadow attribute type inside an event; event report distribution level; a compliant event. | 1 / 18 |
| PL-2 Compartment | `test_rules_pull` | 1 | `[GET]instance1-comp2.com` + EV from 30.0.0.1. | `cannot reach compartment`. | 0 / 1 |
| PL-3 Required taxonomies | `test_rules_pull` | 4 | `[GET]instance1-comp4.com` + EV from 10.0.0.1 (rules of instance_1_4). | Event without a `tlp` tag; event holding only a non-allowed `tlp` tag (`tlp:amber`); event holding a blocked tag (`tlp:rainbow`); event holding an allowed `tlp` tag. | 1 / 3 |
| PL-4 Shadow attributes | `test_rules_pull` | 5 | `[GET]instance1-comp1.com/shadow_attributes/index/...` from 10.0.0.2. | Shadow attribute blocked tag, distribution level, sharing group, type, category. | 0 / 5 |
| PL-5 Galaxy clusters | `test_rules_pull` | 2 | `[GET]instance1-comp4.com/galaxy_clusters/view/[UUID]` from 10.0.0.1. | Galaxy cluster distribution level, blocked and compliant. | 1 / 1 |
| PL-6 Sightings | `test_rules_pull` | 1 | `[POST]instance1-comp4.com/sightings/restSearch/event` from 10.0.0.1 (`allow_sightings: true`). | Conditional endpoint enabled; content forwarded. | 1 / 0 |
| PL-7 Analyst data | `test_rules_pull` | 7 | `[GET].../analyst_data/index/{Note,Opinion,Relationship}/uuid[]:[UUID].json` and `[POST]/analyst_data/indexMinimal`. | Note, opinion and relationship distribution level blocked; opinion, note (see O-04) and relationship compliant; `indexMinimal` forwarded. | 4 / 3 |
| PS-1 Event content | `test_rules_push` | 36 | `[POST]instance1-comp2.com/events/add/metadata:1` and `/events/edit/[UUID]/metadata:1` from 20.0.0.2 (rules of the **source** instance_2_2). | The PL-1 behaviours for both `add` and `edit` (except as noted in O-02 and O-03); compliant event added and edited. | 2 / 34 |
| PS-2 Compartment | `test_rules_push` | 2 | `add` / `edit` to instance1-comp2.com from 30.0.0.1. | `cannot reach compartment`. | 0 / 2 |
| PS-3 Required taxonomies | `test_rules_push` | 8 | `add` / `edit` to instance1-comp1.com from 40.0.0.1 (rules of the source instance_1_4, demonstrating the origin of the rules for PUSH). | The PL-3 behaviours for `add` and `edit`. | 2 / 6 |
| PS-4 Galaxy clusters | `test_rules_push` | 2 | `[POST]instance1-comp1.com/galaxies/pushCluster` from 40.0.0.1. | Galaxy cluster distribution level, blocked and compliant. | 1 / 1 |
| PS-5 Sightings | `test_rules_push` | 1 | `[POST]instance1-comp4.com/sightings/bulkSaveSightings/[UUID]` from 10.0.0.1. | Conditional endpoint enabled; content forwarded. | 1 / 0 |
| PS-6 Analyst data in events | `test_rules_push` | 9 | `add` to instance1-comp2.com from 20.0.0.2. | Note, opinion and relationship with a blocked distribution level attached to the event, to an attribute and to an object. | 0 / 9 |
| PS-7 Standalone analyst data | `test_rules_push` | 10 | `[POST]instance2-comp1.com/analyst_data/pushAnalystData` and `/analyst_data/filterAnalystDataForPush` from 10.0.0.1. | Note, opinion and relationship distribution level blocked and compliant; relationship whose related event, attribute or object has a blocked distribution level; `filterAnalystDataForPush` forwarded. | 4 / 6 |
| **Total** | | **107** | | | **18 / 89** |

### 3.4. Observations on the Test Suite

These observations do not invalidate any result; they qualify the coverage claimed in Section 5.

| Id | Observation | Consequence |
|-|-|-|
| O-01 | T-55 and T-56 wrap `configure` in `try: ... except SystemExit:` and assert the record only inside the `except` branch. If the TSF did not terminate, the tests would still pass without any assertion. A manual check performed for this document (calling `configure` with the same two files) confirmed that `SystemExit` with code `1` is raised and that the records are produced, but the tests themselves do not assert it. T-57 uses `pytest.raises(SystemExit)` correctly. | Termination on an invalid configuration is demonstrated by T-23 and T-57 (`pytest.raises`); termination on a missing file or on `{}` is not asserted. See R-01. |
| O-02 | `test_push_scenarios.json` contains two identical scenarios named `push_edit_event_blocked_attribute_tags` (pytest ids `...tags0` and `...tags1`), and `push_edit_event_blocked_object_attribute_tags` uses the fixture `test_event_blocked_attribute_tags.json` (an attribute, not an object attribute). `push_new_event_blocked_distribution` duplicates `push_new_event_blocked_event_distribution`. | The edit of an event with a blocked object-attribute tag is not exercised. See R-02. |
| O-03 | `push_new_event_blocked_object_attribute_type` uses `test_event_blocked_attribute_type.json` (attribute, not object attribute); there is no `push_new_event_blocked_attribute_type` scenario. | The PUSH of an event with a blocked object-attribute type is not exercised (it is for PULL). See R-02. |
| O-04 | `pull_analyst_note_non-blocked` requests `/analyst_data/index/Opinion/...` with a note fixture. The content is evaluated (the TSF selects the rule by the message content), but the compliant `Note` endpoint itself is only exercised by the blocked scenario. The scenario name `pull_galaxy_blocked_distribution_evel` contains a typographical error. | Minor; see R-02. |
| O-05 | The allowed scenarios (empty `expected_logs`) assert only the status code. A rejection at the `request` stage also produces `403`, so the status code alone does demonstrate that the flow was not rejected; but the `request allowed` / `response allowed` records are only asserted on a feed flow (T-58) and an allowlisted flow (T-09). | Allowed records of instance flows not asserted; see R-15. |
| O-06 | The test logs are captured with `caplog`, whose handler does not use the `SafeFormatter` installed by the TSF on the handlers of `logging.yaml`. | No test can currently observe the control character removal; see G-22 and R-16. |
| O-07 | Resolved: `pytest-cov` is part of the locked test tools and the `coverage` job of the continuous integration enforces a minimum line coverage of 85 %. On 2026-12-15 the suite covers 89.5 % of the lines of `src/mispguard.py` (832 statements, 87 not executed). Branch coverage is not measured. | Line coverage is a complement to, not a substitute for, the coverage analysis of Section 5. |

## 4. Actual Results (ATE_FUN.1)

| Item | Value |
|-|-|
| Date of execution | 2026-12-15 |
| Revision | Branch `docs/cc-evaluation-v1.5`, commit `c0e03d4` (clean working tree for `src/`) [TO CONFIRM: re-run on the commit tagged `v1.5` before release] |
| Platform | Linux, Python 3.12.3, pytest 8.4.1, pluggy 1.6.0, pytest-asyncio 1.0.0 (mode `STRICT`), mitmproxy 12.1.1 |
| Command | `cd /home/user/misp-guard/src && .venv/bin/python -m pytest -v -p no:cacheprovider` |
| Collected | 190 test cases (64 test functions) |
| Passed | 190 |
| Failed / errors / skipped | 0 / 0 / 0 |
| Warnings | 3 `DeprecationWarning` from third party packages (`pyasn1` `tagMap`/`typeMap`; `passlib` use of the `crypt` module), unrelated to the TSF |
| Duration | 3.57 s |

Summary line of the run:

```
======================= 190 passed, 3 warnings in 3.57s ========================
```

Actual results per test:

| Tests | Cases | Expected | Actual |
|-|-|-|-|
| T-01 to T-49 | 67 | As in Section 3.2 | All PASSED |
| T-50 `test_rules_pull` | 39 | As in Appendix A.1 | All PASSED |
| T-51 `test_rules_push` | 68 | As in Appendix A.2 | All PASSED |
| T-52 to T-64 | 16 | As in Section 3.2 | All PASSED |

Since every assertion holds, the actual result of each test case is identical to its expected result. For each release, the complete verbose output of the run (one line per test case) and the coverage report are archived in the repository under `docs/eal4/evidence/<version>/` ([evidence/README.md](evidence/README.md)), together with the identifiers of the GitHub Actions runs of the workflows `test` and `lint` on the same commit (Python 3.12 and 3.13). The output for `v1.5` is produced on the release candidate.

## 5. Analysis of Coverage (ATE_COV.2)

### 5.1. Method

For each TSFI, the parameters, actions, results and error messages described in ADV_FSP.md are listed, and each is mapped to the tests whose assertions demonstrate it. The column *Status* is:

- **Covered**: an assertion of the test checks the outcome (status code, content, state or record text);
- **Partial**: the behaviour is executed but only part of its outcome is asserted (e.g. the status code but not the reason, or one value out of several);
- **Gap**: no test executes the behaviour, or no assertion observes it. Each gap carries an identifier `G-nn` (Section 5.9).

### 5.2. Summary

| TSFI | Tests | Behaviours analysed | Covered | Partial | Gap |
|-|-|-|-|-|-|
| TSFI-1.1 Instance HTTP flows | T-01 to T-17, T-21, T-45, T-50 to T-54, T-63 | 57 | 40 | 5 | 12 |
| TSFI-1.2 Feed HTTP flows | T-21, T-25 to T-48, T-58, T-59 | 27 | 20 | 1 | 6 |
| TSFI-1.3 Upstream connections | T-22, T-49 | 7 | 3 | 0 | 4 |
| TSFI-1.4 Non-HTTP traffic | T-18 to T-20 | 8 | 4 | 2 | 2 |
| TSFI-2 Configuration file | T-23, T-55 to T-57, T-61 | 15 | 6 | 4 | 5 |
| TSFI-3 Start-up | T-23, T-55 to T-57, T-60, T-62, every test through `load_mispguard()` | 9 | 4 | 3 | 2 |
| TSFI-4 Audit records | all | 35 | 23 | 3 | 9 |

The counts are those of the rows of Sections 5.3 to 5.8. Every TSFI is tested, but **not every TSFI is fully tested**: the requirement of ATE_COV.2 that all TSFIs be completely tested is not yet met, the remaining gaps are listed in Section 5.9 and the tests to close them in Section 7.

### 5.3. TSFI-1.1 Instance HTTP Flows

**Flow parameters and authorization**

| # | Parameter / action / result (ADV_FSP.md) | Tests | Status |
|-|-|-|-|
| 1 | Source (`client_conn.peername`) must be a declared instance `ip`; otherwise `source host <ip> does not exist in instances hosts mapping` | T-14 | Covered |
| 2 | Destination host must be a declared instance `host`; otherwise `destination host <host> does not exist in instances hosts mapping` | T-15, T-45 | Covered |
| 3 | A source or destination is recognised by its `ip` **or** its `host` | Sources are always given as IP, destinations always as host name | Gap G-01 |
| 4 | Destination port must be the declared port; otherwise `destination port is not allowed` | T-16 | Covered |
| 5 | Destination compartment must be reachable from the source compartment; otherwise `cannot reach compartment` | T-17, PL-2, PS-2 | Covered |
| 6 | Compartment reachable (positive) | Every allowed scenario (e.g. compartment_2 to compartment_1, compartment_1 to compartment_4, compartment_1 to compartment_1) | Covered |
| 7 | Rejection replaces the response by `403 Forbidden` | All rejection tests (status `403`); body `Forbidden` and `Content-Type: text/plain` not asserted | Partial |
| 8 | A flow failing an authorization check is rejected once, with one reason (checks evaluated in the order compartment, port, endpoint; the order itself is not asserted) | T-16, T-17 (single `request blocked` record) | Covered |

**Mediated endpoints** (`allowed_endpoints`, 20 entries; method and path must both match)

| # | Endpoint | Tests | Status |
|-|-|-|-|
| 9 | Any other endpoint rejected: `rejecting non allowed request to <path>` and `endpoint not allowed` | T-03, T-06 | Covered |
| 10 | Method mismatch on a mediated path (e.g. `[GET]/events/add`) rejected | — | Gap G-02 |
| 11 | `[GET]/events/view` (prefix) forwarded after inspection | PL-1, PL-3, T-52 to T-54 | Covered |
| 12 | `[HEAD]/events/view/[UUID]` forwarded without inspection | T-12 (status only) | Partial |
| 13 | `[POST]/events/add` (prefix) and `[POST]/events/edit/[UUID]` (prefix) inspected | PS-1, PS-3, PS-6 | Covered |
| 14 | `[GET]/shadow_attributes/index` (prefix) inspected | PL-4 | Covered |
| 15 | `[POST]/galaxies/pushCluster`, `[GET]/galaxy_clusters/view/[UUID]` inspected | PS-4, PL-5 | Covered |
| 16 | `[POST]/analyst_data/pushAnalystData`, `[GET]/analyst_data/index/{Note,Opinion,Relationship}/uuid[]:[UUID].json` inspected | PS-7, PL-7 | Covered |
| 17 | `[POST]/analyst_data/indexMinimal`, `[POST]/analyst_data/filterAnalystDataForPush` forwarded | PL-7, PS-7 (status only) | Covered |
| 18 | `[GET]/servers/getVersion`, `[POST]/servers/postTest`, `[GET]/users/view/me.json`, `[GET]/servers/getAvailableSyncFilteringRules`, `[POST]/events/filterEventIdsForPush` forwarded | `/users/view/me.json` only appears in T-16 and T-17, where it is rejected before the endpoint check | Gap G-03 |
| 19 | `[POST]/events/index` and `[POST]/galaxy_clusters/restSearch` rejected unless `minimal` and `published` are both `1`: `{'minimal': 1, 'published': 1} is required for ... requests` | T-01, T-02 (`minimal: 0` only) | Covered |
| 20 | Same endpoints forwarded with `{"minimal": 1, "published": 1}`; rejected when `published` is missing or not `1` | — | Gap G-04 |

**Conditional endpoints**

| # | Behaviour | Tests | Status |
|-|-|-|-|
| 21 | `[POST]/users/resetauthkey/me` allowed when the destination has `allow_sync_auth_key_refresh: true` | T-04 | Covered |
| 22 | Same rejected otherwise: `` endpoint <path> is not enabled for instance <id>, set `<setting>: true` to allow it `` and `endpoint not allowed` | T-05 | Covered |
| 23 | Key of any other user (`/users/resetauthkey/1`) rejected even when enabled | T-06 | Covered |
| 24 | Sightings endpoints rejected when `allow_sightings` is not enabled (3 endpoints) | T-07 | Covered |
| 25 | `[POST]/sightings/restSearch/event` and `[POST]/sightings/bulkSaveSightings/[UUID]` allowed when enabled, content forwarded | PL-6, PS-5 (status only) | Covered |
| 26 | `[POST]/sightings/filterSightingUuidsForPush/[UUID]` allowed when enabled | — | Gap G-05 |

**Origin of the rules**

| # | Behaviour | Tests | Status |
|-|-|-|-|
| 27 | PUSH: rules of the source instance | PS-3 (source instance_1_4 requires `tlp`; destination instance_1_1 does not) | Covered |
| 28 | PULL: rules of the destination instance | PL-3, PL-5 (destination instance_1_4) | Covered |

**Content rules** (rule engine through the instance flows)

| # | Rule and reason message | Tests | Status |
|-|-|-|-|
| 29 | Event blocked tag: `event has blocked tag: <tag>` | PL-1, PS-1, PL-3, PS-3 | Covered |
| 30 | Attribute blocked tag (event attribute, object attribute, shadow attribute): `attribute with a blocked tag: <tag>` | PL-1, PS-1, PL-4 | Covered (object attribute on PUSH `add` only, O-02) |
| 31 | Required taxonomy missing on an event: `event is missing required taxonomy: <taxonomy>` | PL-3, PS-3 | Covered |
| 32 | Event without any `Tag` property: `event is missing required taxonomies` | — (the fixture holds `Tag: []`) | Gap G-06 |
| 33 | Event holding an allowed and a non-allowed tag of a required taxonomy: `event has a non-allowed tag of required taxonomy <taxonomy>: <tag>` | Instance flows: none; feed manifest T-28 (reason not asserted) | Partial |
| 34 | Shadow attribute (outside an event) without a tag of a required taxonomy: `attribute is missing required taxonomy: <taxonomy>` / without `Tag`: `attribute is missing required taxonomies` | — | Gap G-07 |
| 35 | Distribution levels of events, attributes, objects, object attributes, shadow attributes, event reports | PL-1, PS-1, PL-4 | Covered |
| 36 | Distribution level of galaxy clusters: `galaxy cluster has blocked distribution level: <level>` | PL-5, PS-4 | Covered |
| 37 | Distribution level of analyst data, standalone and attached to an event, attribute or object: `analyst data has blocked distribution level: <level>` | PL-7, PS-6, PS-7 | Covered |
| 38 | Relationship: rules of the related entity (event, attribute, object) | PS-7 | Covered |
| 39 | Relationship related to a galaxy cluster, note, opinion or relationship | — | Gap G-08 |
| 40 | Blocked sharing group UUID of events, attributes, objects, object attributes, shadow attributes | PL-1, PS-1, PL-4 | Covered |
| 41 | Blocked attribute type and category (attribute, object attribute, shadow attribute, shadow attribute in an event) | PL-1, PS-1, PL-4 | Covered (object attribute type on PUSH not exercised, O-03) |
| 42 | Blocked object type: `object with a blocked type: <name>` | PL-1, PS-1 | Covered |
| 43 | `X-UserOrgUUID` not member of the sharing group of an event, attribute or object: `user with organisation uuid: <uuid> (X-UserOrgUUID) not in sharing group` | T-52 | Covered |
| 44 | `X-UserOrgUUID` member of the sharing group: forwarded | — | Gap G-09 |
| 45 | `all_orgs` server: check skipped, warning | T-53 | Covered |
| 46 | Header scoped to its flow | T-54 | Covered |
| 47 | Letter-case insensitive matching of tags, types, object types and sharing group UUIDs on instance flows | Only categories and required taxonomy tags, on feed flows (T-30, T-31) | Partial |

**Message parsing and unexpected errors** (FPT_FLS.1)

| # | Reason message | Tests | Status |
|-|-|-|-|
| 48 | `invalid JSON body` (pulled event that is not JSON) | T-13 | Covered |
| 49 | `empty message body`, `empty request body`, `` no `Event` property in request body ``; non JSON body on the PUSH, galaxy, sightings and analyst data endpoints | — | Gap G-10 |
| 50 | Inner catch of the processing (`request`/`response` bodies): `unexpected error, rejecting request` / `unexpected error, rejecting response` for a malformed message (the same reason text is asserted by T-21, but produced by `reject_after_error`, not by this path) (e.g. attribute without `type`, galaxy cluster without `distribution`, non JSON `/events/index` body) | — | Gap G-11 |
| 55 | Exception escaping the `request` or `response` hook (`fail_closed`): `unexpected error in the <hook> hook, rejecting: <repr>`, then `request blocked: [METHOD]PATH - unexpected error, rejecting request\|response - source: <source>` (`reject_after_error` calls `forbidden`), flow rejected with `403` | T-21 (fault injection; source suffix not asserted) | Covered |

**Allowlists**

| # | Behaviour | Tests | Status |
|-|-|-|-|
| 51 | Exact url in `allowlist.urls` exempted from the compartment, endpoint and content rules: `url <url> was allowed by the allowlist` | T-11 | Covered |
| 52 | Host in `allowlist.domains` exempted for any path and any port: `domain <host> was allowed by the allowlist` | T-09 (one path, port 443) | Partial |
| 53 | Allowlisted request from an undeclared source rejected | T-08, T-10 (`request` hook) | Covered |
| 54 | Allowlisted **response** towards an undeclared source rejected | — | Gap G-12 |
| 56 | Allowlisted flows recorded as allowed: `request allowed` / `response allowed` with the method, the path and the declared source instance | T-09 | Covered |
| 57 | Response to a request rejected by the TSF (its own `403`) not evaluated again; a single rejection record | T-63 | Covered |

### 5.4. TSFI-1.2 Feed HTTP Flows

| # | Parameter / action / result | Tests | Status |
|-|-|-|-|
| 1 | Feed matched on host, port and path prefix of the configured url | T-25 to T-48 | Covered |
| 2 | Path of a feed host outside the feed url processed as an instance flow | T-45 | Covered |
| 3 | Feed with an explicit port in its url, or with the `http` scheme (default port 80) | — | Gap G-13 |
| 4 | Most specific feed path matched first when two feeds share a host | — | Gap G-13 |
| 5 | Undeclared source rejected | T-44 | Covered |
| 6 | `[GET]<url>/manifest.json` mediated and sanitised: `event <uuid> removed from the <feed> feed manifest - <reason>`, `<n> of <m> events removed ...` | T-25, T-27 | Covered |
| 7 | Rewritten manifest consistent with `Content-Length` | T-25 | Covered |
| 8 | Manifest without blocked entries forwarded unmodified | T-26, T-30 | Covered |
| 9 | Required taxonomies and allowed tags on manifest entries, letter case | T-27, T-28, T-30 | Covered (T-28 reason not asserted) |
| 10 | Blocked tags on manifest entries | T-25 | Covered |
| 11 | `[GET]<url>/[UUID].json` evaluated with the complete rule set | T-29, T-31 to T-37 | Covered |
| 12 | Attributes inherit the required taxonomy of the event | T-29 | Covered |
| 13 | Entities without distribution level not rejected by distribution rules | T-36 | Covered |
| 14 | `[GET]<url>/[UUID].asc` forwarded unaltered | T-38 | Covered |
| 15 | Signature of a non-event (`manifest.asc`) rejected | T-39 | Covered |
| 16 | `[GET]<url>/hashes.csv` forwarded unaltered if `allow_caching`; otherwise `` endpoint <path> is not enabled for the <feed> feed, set `allow_caching: true` to allow it `` | T-40, T-41 | Covered |
| 17 | Other feed files and methods rejected: `rejecting non allowed feed request to <path>`, `endpoint not allowed` | T-39, T-42, T-43 | Covered |
| 18 | Response hook on a non mediated feed endpoint: `rejecting non allowed feed response from <path>` | — | Gap G-14 |
| 19 | Status `200` evaluated | T-25 to T-37 | Covered |
| 20 | Other successful status (`201` to `299`) rejected: `unexpected feed response status code <code>` | T-47 (201, 203, 206) | Covered |
| 21 | Redirection / not modified forwarded | T-46 (301, 302, 304, 307, 308) | Covered |
| 22 | Error status (`4xx`, `5xx`) forwarded | — | Gap G-15 |
| 23 | Non JSON manifest rejected: `invalid JSON body` | T-48 | Covered |
| 24 | JSON manifest that is not an object rejected: `invalid feed manifest body` | — | Gap G-10 |
| 25 | Feed event without `Event` property or empty body rejected | — | Gap G-10 |
| 26 | Feed rule set distinct from the instance rule sets | T-30, T-33 (feed_2 rules applied, not those of instance_1_1) | Partial |
| 27 | Exception escaping the hook rejects the flow (`fail_closed`); the fault of T-21 is injected in `get_feed`, the first step of both the feed and the instance processing | T-21 | Covered |

### 5.5. TSFI-1.3 Upstream Connections

| # | Behaviour | Tests | Status |
|-|-|-|-|
| 1 | Connection to a declared feed host at its port accepted | T-49 | Covered |
| 2 | Connection to a declared feed host at another port refused (`connection not allowed.`) | T-49 | Covered |
| 3 | Connection to a declared instance at its declared port accepted | — | Gap G-16 |
| 4 | Connection to a declared instance at another port refused, `destination port <port> for host <host> is not allowed` | — | Gap G-16 |
| 5 | Connection to an allowlisted domain accepted (any port) | — | Gap G-16 |
| 6 | Connection to any other host refused | — (only the feed host case) | Gap G-16 |
| 7 | Exception escaping `server_connect`: connection refused (`connection not allowed.`), `unexpected error in the server_connect hook, rejecting: <repr>` | T-22 (fault injection) | Covered |

### 5.6. TSFI-1.4 Non-HTTP Traffic

| # | Behaviour | Tests | Status |
|-|-|-|-|
| 1 | `rawtcp`, `websocket`, `tcp_hosts`, `udp_hosts`, `ignore_hosts`, `allow_hosts` hold their enforced values after start-up | T-18 | Covered |
| 2 | A later change of an option is reverted, with `mitmproxy option <name> set to <value>, non HTTP traffic is not allowed` | T-18 (`rawtcp`, `tcp_hosts`; record asserted for `rawtcp` only) | Partial |
| 3 | Reverting `websocket`, `udp_hosts`, `ignore_hosts`, `allow_hosts` after start-up | — | Gap G-17 |
| 4 | TCP flow recorded `request blocked: [TCP]<host>:<port> - non HTTP traffic not allowed`, content dropped | T-19 | Covered |
| 5 | UDP flow recorded and content dropped | T-19 | Covered |
| 6 | WebSocket flow recorded and messages dropped | T-20 | Covered |
| 7 | Record suffix `- source: <source>`, and `unknown` when the server address is not known | Not asserted | Partial |
| 8 | Exception escaping a `tcp_*`, `udp_*` or `websocket_*` hook: recorded, message content dropped by `reject_after_error` | — | Gap G-26 |

### 5.7. TSFI-2 Configuration File and TSFI-3 Start-up

**TSFI-2**

| # | Behaviour | Tests | Status |
|-|-|-|-|
| 1 | Valid configuration loaded and enforced | Every flow test (through `MispGuard initialized` and the outcomes) | Covered |
| 2 | Schema violation rejected at start-up, logged as `invalid configuration: <message> (at: <path>)` without the schema | T-57 | Covered |
| 3 | Missing required element rejected at start-up (`allowlist.urls`, `compartments_rules.can_reach`; `{}`) | T-23 (`SystemExit` and message asserted); T-56 (`{}`, O-01) | Covered |
| 4 | Non JSON file rejected at start-up (`failed to load config file: <error>` from the generic branch) | — | Gap G-18 |
| 5 | Other schema constraints: identifier pattern of the instances (`additionalProperties: false`), `hostname` format of `allowlist.domains`, `uri` format of `allowlist.urls` and the required members of `taxonomies_rules` are tested; the identifier pattern of feeds and of `can_reach`, the `uri` format of the feed urls, the feed `type` enumeration, `allowlist.domains` required and the other required rule set keys are not | T-23 (5 of the constraints), T-57 (port type) | Partial (G-18) |
| 6 | Instance and feed lookup tables built (`instances_host_mapping`, parsed feeds) | Implicitly by every flow test; T-61 asserts `instance_1_1` in the mapping | Covered |
| 7 | Modified file reloaded | T-61 (via `reload_if_changed` called directly) | Covered |
| 8 | Invalid modification rejected, previous configuration kept: `failed to reload config file, keeping the previous configuration: <error>` | T-61 (schema violation only) | Partial |
| 9 | Non JSON modification rejected, previous configuration kept | — | Gap G-19 |
| 10 | Deleted file: `config file <file> not found, keeping the previous configuration` | — | Gap G-19 |
| 11 | Unchanged content (same checksum) not reloaded | — | Gap G-19 |
| 12 | Watcher events `on_modified` / `on_moved` (editor rename) and the watched directory changing when the path changes | T-61 asserts only `watched_dir` | Partial |
| 13 | Changing the `config` option at run time re-runs `configure` | — | Gap G-19 |
| 14 | `allow_caching` setting change takes effect | T-61 | Partial (state asserted, flow behaviour after reload not exercised) |
| 15 | File unreadable after a change notification: `failed to read config file <file>, keeping the previous configuration: <error>`, previous configuration kept, no exception in the watcher thread | T-61 | Covered |

**TSFI-3**

| # | Behaviour | Tests | Status |
|-|-|-|-|
| 1 | `config` option registered by `load` and used | Every test through `load_mispguard()` | Covered |
| 2 | Start-up without a usable configuration terminates: `` failed to load config file, use: `--set config=config.json` `` | T-55 (O-01) | Partial |
| 3 | Start-up with an invalid configuration terminates (exit code 1) | T-23, T-57 (`SystemExit` asserted); T-56 (O-01) | Covered |
| 4 | Start-up with `config` unset (empty string) | — (T-55 uses a non-existent path) | Partial |
| 5 | `logging.yaml` and `config.schema.json` read from the working directory | Implicit: the suite only runs from `src/` | Partial |
| 6 | Missing `config.schema.json` or `logging.yaml` | — | Gap G-20 |
| 7 | Command line of the real `mitmdump -s mispguard.py --set config=...` | — (unit tests only) | Gap G-21 |
| 8 | `MispGuard initialized` produced after a successful load | Every flow test | Covered |
| 9 | Addon unloaded while mitmproxy runs (modified `mispguard.py`): mitmproxy stopped | T-62 (unit level, `shutdown` recorded); verified manually with mitmdump 12.1.1 by appending a syntax error to the running script (connections refused afterwards) | Covered |

### 5.8. TSFI-4 Audit Records

| # | Record (ADV_FSP.md) | Tests | Status |
|-|-|-|-|
| 1 | `configuration loaded` followed by the loaded configuration | — | Gap G-23 |
| 2 | `MispGuard initialized` | All flow tests | Covered |
| 3 | `<file> modified, reloading addon...` | — (executed by T-61, not asserted) | Gap G-23 |
| 4 | `failed to load config file: <error>` | T-56, T-57 | Covered |
| 5 | `` failed to load config file, use: `--set config=config.json` `` | T-55 (O-01) | Partial |
| 6 | `failed to reload config file, keeping the previous configuration: <error>` | T-61 | Covered |
| 7 | `config file <file> not found, keeping the previous configuration` | — | Gap G-19 |
| 8 | `MispGuard shutting down` | T-60 | Covered |
| 9 | `request allowed: [METHOD]PATH - source: <source>` / `response allowed: ...` | T-58 (feed flow), T-09 (allowlisted flow) | Partial (O-05: instance flows) |
| 10 | `received request - [METHOD]PATH` | T-04 | Covered |
| 11 | `received feed request - [METHOD]PATH` | T-25, T-38, T-41 | Covered |
| 12 | `url <url> was allowed by the allowlist`, `domain <host> was allowed by the allowlist` | T-11, T-09 | Covered |
| 13 | `request from allowed url - skipping further processing`, `response from allowed url - skipping further processing` | T-09, T-11 | Covered |
| 14 | `request blocked: [METHOD]PATH - <reason>` | Most rejection tests | Covered |
| 15 | `- source: <ip> (<instance>)` suffix | T-16, T-17, T-59 | Covered |
| 16 | `- source: <ip>` suffix for an undeclared source (no instance identifier) | — | Gap G-24 |
| 17 | A single record per rejection | T-16, T-17 | Covered |
| 18 | Blocked flow not recorded as allowed | T-59 | Covered |
| 19 | Manifest entry removal records | T-25, T-27 | Covered |
| 20 | `<feed> feed event signature response, passthrough`, `<feed> feed cache response, passthrough` | T-38, T-41 | Covered |
| 21 | Non HTTP traffic record | T-19, T-20 | Covered (without the source suffix) |
| 22 | `mitmproxy option <name> set to <value>, non HTTP traffic is not allowed` | T-18 (`rawtcp`) | Partial |
| 23 | `` sharing group server with `all_orgs` flag found, skip X-UserOrgUUID check `` (WARNING) | T-53 | Covered |
| 24 | `destination port <port> for host <host> is not allowed` (upstream connection) | — | Gap G-16 |
| 25 | Control characters removed from every record (`sanitize_log_input`, `SafeFormatter`) | — | Gap G-22 |
| 26 | Record format `<date> <time>,<ms> - <logger> - <level> - <message>`, file `logs/misp-guard.log`, daily rotation, DEBUG records not written to the file | — | Gap G-25 |
| 27 | Levels of the records (INFO, WARNING, ERROR) | — (substring matching only) | Gap G-25 |
| 28 | `unexpected error in the <hook> hook, rejecting: <repr>` | T-21 (full record for `request` and `response`), T-22 (prefix for `server_connect`) | Covered |
| 31 | `request blocked: [METHOD]PATH - unexpected error, rejecting request` / `... rejecting response` | T-21 (fail_closed path, both hooks; source suffix not asserted) | Covered |
| 29 | `failed to reject after an error in <hook>: <repr>` (failure of the fail-secure action itself) | — | Gap G-26 |
| 30 | `invalid configuration: <message> (at: <path>)` for the required keys, identifier pattern, host name and URI formats | T-23 | Covered |
| 32 | `MispGuard unloaded while mitmproxy is running, stopping mitmproxy; restart MISP Guard to resume the traffic` | T-62 (and its absence at a normal exit, T-60) | Covered |
| 33 | `failed to read config file <file>, keeping the previous configuration: <error>` | T-61 | Covered |
| 34 | `- source: <ip> (<instance>)` suffix for flows that were not classified (allowlisted, or rejected before the classification) from a declared source | T-09, T-63 | Covered |
| 35 | Level of the `watchdog` logger (WARNING) | T-64 | Covered |

### 5.9. Coverage Gaps

| Id | TSFI | Behaviour or message without a demonstrating test | Risk if defective |
|-|-|-|-|
| G-01 | 1.1 | Source recognised by host name, destination recognised by IP address (both are keys of `instances_host_mapping`). | Medium: an instance addressed by IP could be misclassified. |
| G-02 | 1.1 | Method mismatch on a mediated path (e.g. `[GET]/events/add`, `[POST]/events/view/...`). | Medium: a method confusion would bypass the content inspection, which depends on the method. |
| G-03 | 1.1 | Positive forwarding of `[GET]/servers/getVersion`, `[POST]/servers/postTest`, `[GET]/users/view/me.json`, `[GET]/servers/getAvailableSyncFilteringRules`, `[POST]/events/filterEventIdsForPush`. | Low (availability): a regression would break synchronisation, not confidentiality. |
| G-04 | 1.1 | `/events/index` and `/galaxy_clusters/restSearch` accepted with `minimal: 1, published: 1`; rejected with `published` missing or `0`; non JSON body. | Medium. |
| G-05 | 1.1 | `[POST]/sightings/filterSightingUuidsForPush/[UUID]` allowed when `allow_sightings` is enabled. | Low. |
| G-06 | 1.1 | `event is missing required taxonomies` (event without `Tag` property). | Medium: an untagged event must be rejected when taxonomies are required. |
| G-07 | 1.1 | `attribute is missing required taxonomy: <taxonomy>` and `attribute is missing required taxonomies` for shadow attributes under required taxonomies; `event has a non-allowed tag of required taxonomy` on an instance flow (reason asserted). | Medium. |
| G-08 | 1.1 | Analyst relationship related to a galaxy cluster, note, opinion or another relationship (recursive). | Medium. |
| G-09 | 1.1 | `X-UserOrgUUID` header naming a member organisation: event forwarded. Also the header on an object attribute's own sharing group. | Low (availability) / Medium. |
| G-10 | 1.1, 1.2 | Parsing errors `empty message body`, `empty request body`, `` no `Event` property in request body ``, `invalid feed manifest body`; non JSON body on PUSH, galaxy, sightings and analyst data endpoints. | Medium (FPT_FLS.1). |
| G-11 | 1.1, 1.2 | The inner catch of the processing, `unexpected error, rejecting request` and `unexpected error, rejecting response`, exercised with real malformed messages (attribute without `type`/`category`, object without `name`, galaxy cluster without `distribution`, relationship without `related_object_type`). The hook level fail-secure behaviour (`fail_closed`) and the `request blocked: ... - unexpected error, rejecting request\|response` record it produces through `reject_after_error` are now covered by T-21 with an injected fault. | Medium: a defect here is caught by `fail_closed` (second line, T-21), but the reason recorded and the rejection of real malformed messages are not demonstrated. |
| G-12 | 1.1 | Allowlisted flow: `response` hook with an undeclared source; allowlisted domain on a non-443 port and another path. | Low. |
| G-13 | 1.2 | Feed url with an explicit port or the `http` scheme; overlapping feed paths on one host (most specific first). | Medium: a mismatch would route a feed flow to the instance processing (rejected) or to the wrong feed rule set. |
| G-14 | 1.2 | `rejecting non allowed feed response from <path>` (response hook for a non mediated feed endpoint). | Low (the request is already rejected). |
| G-15 | 1.2 | Feed error responses (`404`, `500`) forwarded unaltered. | Low. |
| G-16 | 1.3 | The allow and deny decisions of `server_connect` for a declared instance (correct and wrong port, with `destination port <port> for host <host> is not allowed`), for an allowlisted domain, and for an undeclared host. Only the feed host decisions (T-49) and the error path (T-22) are tested. | High: TSFI-1.3 is the last control on the upstream connections (FDP_IFF.1.5). |
| G-17 | 1.4 | Reversion of `websocket`, `udp_hosts`, `ignore_hosts`, `allow_hosts` after start-up, with their records. | Medium: `ignore_hosts` / `allow_hosts` would let TLS flows bypass the HTTP hooks. |
| G-18 | 2 | Non JSON configuration at start-up; schema constraints not exercised by T-23 and T-57: identifier pattern of feeds and of the `can_reach` keys and values, `uri` format of `allowlist.urls` and of feed urls, feed `type` enumeration, `allowlist.domains` required, missing rule set keys. | Medium (reduced: the required keys `urls` and `can_reach`, the instance identifier pattern and the `hostname` format are covered by T-23). |
| G-19 | 2, 4 | Reload of a non JSON or deleted file (`config file <file> not found, keeping the previous configuration`); unchanged checksum not reloaded; real watchdog events (`on_modified`, `on_moved`); change of the `config` option at run time; behaviour of a flow after a reload. | Medium (FPT_FLS.1, FMT_SMF.1). |
| G-20 | 3 | Start-up with `config.schema.json` or `logging.yaml` missing from the working directory. | Low (the TOE does not start). |
| G-21 | 3 | The real command line (`mitmdump -s mispguard.py --set config=...`, `--certs`, `-p`) and the process exit status. | Medium; requires integration testing (Section 7.3). |
| G-22 | 4 | Removal of control characters from the records (`sanitize_log_input`, `SafeFormatter`): no test injects `\r`, `\n` or other control characters in a path, header or tag. | High: log injection would compromise the integrity of the audit trail (FAU_GEN.1). |
| G-23 | 4 | `configuration loaded` and the dump of the loaded configuration; `<file> modified, reloading addon...`. | Medium: these records are the only trace of the configuration in force (FMT_SMF.1 accountability). |
| G-24 | 4 | Source suffix for an undeclared source (IP only) and for non-HTTP flows. | Low. |
| G-25 | 4 | Record format, levels, file destination, daily rotation and exclusion of DEBUG records from the file (`logging.yaml`). | Medium; partly an environment concern. |
| G-26 | 1.4, 4 | `fail_closed` on the `tcp_*`, `udp_*` and `websocket_*` hooks: content dropped or message dropped by `reject_after_error` after an exception; the record `failed to reject after an error in <hook>: <repr>` when the fail-secure action itself fails. | Low to medium: the enforced proxy options remain the first line of defence for non-HTTP traffic. |

Additional partial coverage to be strengthened (no new behaviour, only stronger assertions): rows 5.3-7 (body `Forbidden`), 5.3-12 (`HEAD` record), 5.3-33 and 5.4-9 (T-28 reason), 5.3-47 (letter case on instance flows), 5.6-2 and 5.8-22 (option records), 5.7-3 and 5.8-5 (O-01), 5.8-9 (O-05).

## 6. Analysis of Depth (ATE_DPT.1)

### 6.1. Method

For each subsystem of ADV_TDS.md, the SFR-enforcing behaviour and the interactions with the other subsystems are listed with the tests that exercise them. Because the tests drive the subsystems only through the TSFI (the hooks), a subsystem behaviour is considered tested when the test stimulus necessarily traverses it **and** the asserted outcome depends on it.

### 6.2. SS-1 Interception

| Behaviour / interaction | Tests | Status |
|-|-|-|
| `load` registers the `config` option | All tests using `taddons.context` | Covered |
| `configure` entry invoked at start-up and on option change | All; T-18 (option change) | Covered |
| `request` dispatch: feed, then allowlist, then instance processing | T-25 to T-48 (feed), T-08 to T-11 (allowlist), T-01 to T-17, T-50, T-51 (instance); T-45 (feed host, non-feed path falls to instance processing) | Covered |
| `response` dispatch, same order | T-09, T-11, T-13, T-25 to T-38, T-46 to T-48, T-50 to T-54 | Covered |
| `response` skips the `403` set by the TSF on a rejected request | T-63 | Covered |
| Default deny: a flow not matching any allowed path is rejected (`rejecting non allowed ...`) | T-03, T-06, T-39, T-42, T-43 | Covered |
| `fail_closed` on `request` and `response`: an exception escaping the hook is recorded and the flow rejected with `403` and a `request blocked` record (`reject_after_error` calling `forbidden` of SS-7) | T-21 | Covered |
| `fail_closed` on `server_connect`: connection refused | T-22 | Covered |
| `fail_closed` on `tcp_*`, `udp_*`, `websocket_*`; failure of `reject_after_error` itself | — | Gap (G-26) |
| Inner catch of the processing converting an error into a rejection (`unexpected error, rejecting request/response`) | — | Gap (G-11) |
| `server_connect` decisions | T-49 (feed host only) | Partial (G-16) |
| `tcp_*`, `udp_*`, `websocket_*` | T-19, T-20 | Covered |
| `done` stops the watcher and records the shutdown | T-60 | Covered |
| `stop_proxy_if_unloaded`: mitmproxy stopped when the addon is unloaded while running, not at a normal exit (interaction with the mitmproxy master) | T-62, T-60 | Covered |

### 6.3. SS-2 Configuration Manager

| Behaviour / interaction | Tests | Status |
|-|-|-|
| `configure`: validation against the schema before use | T-23, T-56, T-57, T-61 | Covered (G-18 for the remaining constraints) |
| `configure`: construction of `instances_host_mapping` and of the parsed feeds (host, port, base path, ordering) | All flow tests (mapping, feeds on default `https` port); T-61 | Partial (G-13: explicit port, `http`, ordering) |
| `configure`: keeps the last valid configuration on a failed reload (FPT_FLS.1) | T-61 | Partial (G-19: non JSON, missing file) |
| `configure`: exits at start-up on a failure | T-57; T-55, T-56 (O-01) | Partial |
| `enforce_proxy_options` (interaction with SS-1: an option change triggers a new `configure`) | T-18 | Partial (G-17) |
| `watch_config_dir` schedules the directory of the file | T-61 | Covered |
| `ConfigWatcher.reload_if_changed`: path match, read error handled, checksum comparison, `configure(True)` | T-61 | Partial (G-19: unchanged checksum, unrelated path) |
| `ConfigWatcher.on_modified` / `on_moved` (interaction with the watchdog observer thread) | — | Gap (G-19) |

### 6.4. SS-3 Flow Classification

| Behaviour / interaction | Tests | Status |
|-|-|-|
| `get_feed`: host, port and path prefix | T-25 to T-48, T-45 | Covered (G-13 for port/scheme/ordering) |
| `enrich_feed_flow`: feed endpoint flags `is_feed_manifest`, `is_feed_event`, `is_feed_event_signature`, `is_feed_cache` | T-25, T-34, T-38, T-41 | Covered |
| `enrich_flow`: source/destination instance and compartment | T-14 to T-17, PL-2, PS-2 | Covered |
| `enrich_flow`: PULL/PUSH and kind of message for `/events/view`, `/events/add`, `/events/edit`, `/events/index`, `/shadow_attributes/index`, `/galaxies/pushCluster`, `/galaxy_clusters/view`, `/galaxy_clusters/restSearch`, `/sightings/restSearch/event`, `/sightings/bulkSaveSightings`, `/analyst_data/*` | T-01, T-02, T-50, T-51 | Covered |
| Endpoint table `allowed_endpoints` | See Section 5.3 rows 9 to 20 | Partial (G-02, G-03, G-04) |
| Endpoint table `conditional_endpoints` | T-04 to T-07, PL-6, PS-5 | Partial (G-05) |
| Endpoint table `misp_feed_endpoints` | T-25, T-34, T-38 to T-43 | Covered |
| `/sightings/filterSightingUuidsForPush` is classified neither as PUSH nor as sighting by `enrich_flow` (no content processing; the request is forwarded once the conditional endpoint is allowed) | — | Gap (G-05) |

### 6.5. SS-4 Authorization

| Function | Tests | Status |
|-|-|-|
| `url_is_allowed` | T-10, T-11 | Covered |
| `domain_is_allowed` | T-08, T-09 | Covered |
| `src_instance_is_allowed` | T-08, T-10 (request); T-09, T-11 (response, positive) | Partial (G-12) |
| `get_src_instance_id` | T-14, T-44 (negative); all allowed tests (positive) | Covered (G-01: host name form) |
| `get_dst_instance_id` | T-15, T-45 (negative); all instance flow tests (positive) | Covered (G-01: IP form) |
| `can_reach_compartment` | T-17, PL-2, PS-2; positive in all allowed instance flows | Covered |
| `can_reach_dst_host_port` | T-16; positive in all instance flows | Covered |
| `is_allowed_endpoint` (memoised on method and path, not on the flow) | T-03, T-06, all instance flow tests; T-24 checks the flow based checks are **not** memoised | Partial (G-02, G-03) |
| `is_allowed_conditional_endpoint` | T-04 to T-07, PL-6, PS-5 | Covered (G-05) |
| `is_allowed_feed_endpoint` | T-39 to T-43 | Covered |

### 6.6. SS-5 Message Processing and SS-6 Rule Engine

**SS-5 Message Processing**

| Function | Tests | Status |
|-|-|-|
| `process_request` (PUSH event, `/events/index`, galaxy, `/galaxy_clusters/restSearch`, sightings, analyst data) | T-01, T-02, PS-1 to PS-7 | Covered (G-04, G-10) |
| `process_response` (HEAD passthrough, PULL event with `X-UserOrgUUID`, shadow attributes, galaxy cluster, sightings, analyst data) | T-12, T-13, PL-1 to PL-7, T-52 to T-54 | Covered (`empty request body` branch: G-10) |
| `process_feed_request` | T-25, T-38, T-41 | Covered |
| `process_feed_response` (status handling, signature, cache, manifest, event) | T-25 to T-38, T-46 to T-48 | Covered (G-15) |
| `process_feed_manifest` (per entry evaluation, rewrite only when an entry is removed) | T-25 to T-28, T-30 | Covered |
| `process_event`, `process_shadow_attributes`, `process_galaxy_clusters`, `process_analyst_data` | PL-*, PS-*, T-29 to T-37 | Covered |
| `process_sightings` (no rule, forwarded) | PL-6, PS-5 | Covered |
| `get_rules`: source rules for PUSH, destination rules for PULL; per-flow copy | PS-3, PL-3, PL-5; T-54 (copy) | Covered |
| `get_feed_rules` | T-27 to T-33 (feed_2 rules) | Covered |
| `get_event_from_message`, `get_feed_manifest_from_message`, `get_shadow_attributes_from_message`, `get_galaxy_cluster_from_message` | T-13, T-48 (`invalid JSON body`); positive in all content tests | Partial (G-10) |

**SS-6 Rule Engine**

| Function | Tests | Status |
|-|-|-|
| `check_event_level_rules` | PL-1, PS-1, PL-3, PS-3, T-25, T-27 | Covered |
| `check_attribute_level_rules` (including nested shadow attributes and analyst data) | PL-1, PS-1, PL-4, PS-6, T-29, T-31 to T-37 | Covered |
| `check_object_level_rules` | PL-1, PS-1, PS-6, T-36, T-37 | Covered |
| `check_analyst_data_rules`, `check_blocked_analyst_data_distribution_levels` | PL-7, PS-6, PS-7 | Covered |
| `check_analyst_relationship_rules` (Event, Object, Attribute related types) | PS-7 | Covered |
| `check_analyst_relationship_rules` (GalaxyCluster, Note, Opinion, Relationship related types) | — | Gap (G-08) |
| `check_event_required_taxonomies` | PL-3, PS-3, T-27, T-28, T-30 | Partial (G-06) |
| `check_attribute_required_taxonomies` with inheritance | T-29, T-33 | Covered |
| `check_attribute_required_taxonomies` without inheritance (shadow attributes) | — | Gap (G-07) |
| `check_required_taxonomy_exists`, `check_required_taxonomy_tags_allowed` | PL-3, PS-3, T-27, T-28, T-30, T-33 | Covered |
| `check_blocked_event_tags`, `check_blocked_attribute_tags` | PL-1, PS-1, PL-4, T-25, T-32 | Covered |
| `check_blocked_*_distribution_levels` (event, attribute, object, event report, galaxy, analyst data) | PL-1, PS-1, PL-4, PL-5, PS-4, PL-7, PS-6, PS-7 | Covered |
| `check_blocked_*_sharing_groups_uuids` (event, attribute, object) | PL-1, PS-1, PL-4 | Covered (letter case: Partial) |
| `check_sharing_group_user_org_uuid`, `check_*_sharing_groups_rules` | T-52 to T-54 | Partial (G-09: member organisation) |
| `check_blocked_attribute_types`, `check_blocked_attribute_categories`, `check_blocked_object_types` | PL-1, PS-1, PL-4, T-31, T-35, T-37 | Covered |

### 6.7. SS-7 Audit

| Behaviour | Tests | Status |
|-|-|-|
| Module level logging set-up from `logging.yaml`, file handler | — (exercised at import, not asserted) | Gap (G-25) |
| `sanitize_log_input`, `SafeFormatter` | — | Gap (G-22) |
| `forbidden`: record and `403` response; `mispguard_blocked` metadata preventing an `allowed` record | All rejection tests; T-59 | Covered |
| `forbidden_connection` | T-19, T-20 | Covered |
| `allowed` | T-58, T-09 | Partial (O-05) |
| `get_source` with an instance identifier (classified flow, or declared source of a flow not classified) | T-16, T-17, T-58, T-59, T-09, T-63 | Covered |
| `get_source` without an instance identifier | — | Gap (G-24) |

### 6.8. Depth Gaps per Subsystem

| Subsystem | Gaps |
|-|-|
| SS-1 Interception | G-11 (inner catch with real malformed messages), G-16 (`server_connect` decisions for instances, allowlist, undeclared hosts), G-26 (`fail_closed` on the non-HTTP hooks). |
| SS-2 Configuration Manager | G-13 (feed url parsing), G-17 (option reversion), G-18, G-19 (reload paths and watchdog events), O-01. |
| SS-3 Flow Classification | G-02, G-03, G-04, G-05. |
| SS-4 Authorization | G-01, G-02, G-12. |
| SS-5 Message Processing | G-10, G-15. |
| SS-6 Rule Engine | G-06, G-07, G-08, G-09, letter case on instance flows. |
| SS-7 Audit | G-22, G-23, G-24, G-25. |

## 7. Recommendations

### 7.1. Tests to Add

The following unit tests, written in the style of `src/test/test_misp_guard.py` with `test_config.json` unless stated otherwise, close the gaps of Sections 5.9 and 6.8.

| Id | Closes | Proposed test | Stimulus | Expected result |
|-|-|-|-|-|
| R-01 | O-01 | `test_no_config_file`, `test_invalid_config_file` rewritten with `pytest.raises(SystemExit)`; `test_empty_config_option` | `configure` with a missing path, with `{}`, and with `config=""`. | `SystemExit` with code `1` in every case, and the corresponding `failed to load config file...` record. |
| R-02 | O-02, O-03, O-04 | Correct the scenario files | Rename the duplicated `push_edit_event_blocked_attribute_tags`; use `test_event_blocked_object_attribute_tags.json` for `push_edit_event_blocked_object_attribute_tags` and `test_event_blocked_object_attribute_type.json` for `push_new_event_blocked_object_attribute_type`; add `push_new_event_blocked_attribute_type`; use the `Note` url in `pull_analyst_note_non-blocked`; fix `..._distribution_evel`. | Unchanged outcomes (`403` with the same reasons; `200`). |
| R-03 | G-01 | `test_src_by_host_name_and_dst_by_ip` | Flow from a client whose peer name is a declared `host`; request to a declared `ip` as host. | Forwarded; source and destination instance identified (`source: <...> (<instance>)`). |
| R-04 | G-02 | `test_mediated_path_wrong_method_is_blocked` (parametrized) | `[GET]/events/add`, `[POST]/events/view/[UUID]`, `[PUT]/events/edit/[UUID]`, `[GET]/galaxies/pushCluster`. | `403`; `rejecting non allowed request to <path>`; `endpoint not allowed`. |
| R-05 | G-03 | `test_sync_setup_endpoints_are_allowed` (parametrized) | `[GET]/servers/getVersion`, `[POST]/servers/postTest`, `[GET]/users/view/me.json`, `[GET]/servers/getAvailableSyncFilteringRules`, `[POST]/events/filterEventIdsForPush` from 20.0.0.2 to instance1-comp1.com. | Not rejected; `received request - [<METHOD>]<path>`; `request allowed: ...`. |
| R-06 | G-04 | `test_minimal_published_search_is_allowed`, `test_search_without_published_is_blocked`, `test_search_non_json_body_is_blocked` | `/events/index` and `/galaxy_clusters/restSearch` with `{"minimal":1,"published":1}`, with `{"minimal":1}`, with a non JSON body. | Allowed; `403` with the `{'minimal': 1, 'published': 1} is required ...` reason; `403` with `unexpected error, rejecting request`. |
| R-07 | G-05 | Scenario `push_sightings_filter_uuids_non-blocked` | `[POST]instance1-comp4.com/sightings/filterSightingUuidsForPush/[UUID]` from 10.0.0.1. | `200`. |
| R-08 | G-06, G-07 | Scenarios `pull_event_without_tags_required_taxonomy`, `pull_shadow_attributes_missing_required_taxonomy`, `pull_shadow_attributes_without_tags_required_taxonomy`, `pull_event_required_taxonomy_allowed_and_non_allowed_tag`, and a stronger T-28 | Event without `Tag`; shadow attributes towards instance1-comp4.com without a `tlp` tag and without `Tag`; event tagged `tlp:clear` and `tlp:amber`. | `403` with respectively `event is missing required taxonomies`, `attribute is missing required taxonomy: tlp`, `attribute is missing required taxonomies`, `event has a non-allowed tag of required taxonomy tlp: tlp:amber`; T-28 asserts the reason `event has a non-allowed tag of required taxonomy tlp: tlp:red`. |
| R-09 | G-08 | Scenarios `push_analyst_relationship_blocked_related_{galaxy_cluster,note,opinion,relationship}_distribution` | `pushAnalystData` with a relationship whose related entity has distribution `0`. | `403`; `galaxy cluster has blocked distribution level: 0` or `analyst data has blocked distribution level: 0`. |
| R-10 | G-09 | `test_pull_XUserOrgUUID_member_is_allowed` | T-52 fixtures with `X-UserOrgUUID: 87c33ffe-f83c-4eb1-be09-51f767f6fd5a` (member). Add a fixture with the sharing group on an object attribute. | `200`, no `not in sharing group` record; `403` for a non member on the object attribute fixture. |
| R-11 | G-10 | `test_malformed_messages_are_blocked` (parametrized) | PUSH `/events/add` with a body without `Event`; PULL event response with `content=None`; feed manifest `[]`; feed event `{}`; galaxy push and analyst data push with non JSON bodies. | `403` with `` no `Event` property in request body ``, `empty message body`, `invalid feed manifest body`, `invalid JSON body` or the JSON decoder error respectively. |
| R-12 | G-11 | `test_unexpected_error_is_blocked` (parametrized, request and response) | PUSH event whose attribute lacks `type`; PULL galaxy cluster without `distribution`; relationship without `related_object_type`; feed event attribute without `category`. | `403`; `unexpected error, rejecting request` or `unexpected error, rejecting response` (the inner catch, not the `fail_closed` record of T-21); flow never forwarded. |
| R-13 | G-12 | `test_allowed_url_response_from_unknown_src_is_blocked`, `test_allowed_domain_any_port_and_path` | `response` hook for an allowlisted flow from 123.123.123.123; allowlisted domain on port 8443 with another path from 20.0.0.2. | `403` with `source host ... does not exist ...`; forwarded with `domain ... was allowed by the allowlist`. |
| R-14 | G-13, G-14, G-15 | Feed configuration tests with a custom configuration (`tmp_path`) | Feeds `https://f.example:8443/a`, `http://f.example/b`, `https://f.example/a` and `https://f.example/a/b` on one host; response hook on a non mediated feed endpoint; feed responses `404` and `500`. | Each request matched to the expected feed (asserted through the feed id in the records); `rejecting non allowed feed response from <path>`; `404`/`500` forwarded unaltered. |
| R-15 | G-16, O-05 | `test_server_connect` (parametrized) and `test_allowed_instance_flow_is_logged` | `server_connect` for `instance1-comp1.com:443`, `instance1-comp1.com:4444`, `snort-org-site.s3.amazonaws.com:8080`, `unknown.example:443`; an allowed `/events/view` pull. | `error is None`, `connection not allowed.` with `destination port 4444 for host instance1-comp1.com is not allowed`, `error is None`, `connection not allowed.`; `request allowed` and `response allowed` records with the source. |
| R-16 | G-22, O-06 | `test_log_records_are_sanitized` | Format, with the TSF's `SafeFormatter`, records whose arguments and message contain `\r\n`, `\t`, `\x00`, `\x1b` and `\x7f`; and a flow whose path contains an encoded newline, formatted through the handler of `logging.yaml`. | No control character in the formatted records; a forged `request allowed` line cannot be produced. |
| R-17 | G-17 | `test_all_enforced_options_are_reverted` (parametrized) | `options.update` of `websocket=True`, `udp_hosts=[...]`, `ignore_hosts=[...]`, `allow_hosts=[...]` after load. | Each option back to its enforced value with its `mitmproxy option <name> set to ...` record. |
| R-18 | G-18 | Extend `test_schema_rejects_incomplete_config` | Non JSON file; feed identifier and `can_reach` key with upper case letters; `can_reach` value not matching the pattern; feed `type: "csv"`; `allowlist.domains` removed; instance without `blocked_object_types`. | `SystemExit(1)`; `failed to load config file: ...` with the location of the error. |
| R-19 | G-19, G-23 | `test_config_reload_edge_cases` and `test_config_watcher_events` | Reload with non JSON content; deletion of the file; unchanged content; `on_modified` and `on_moved` events built with watchdog event objects; a feed cache request before and after enabling `allow_caching`. | Previous configuration kept with `failed to reload ...` / `config file <file> not found, keeping the previous configuration`; no reload for the unchanged content; `<file> modified, reloading addon...`, `configuration loaded` and `MispGuard initialized` records; cache request `403` then `200`. |
| R-20 | G-20 | `test_missing_schema_file` | Run `configure` from a working directory without `config.schema.json`. | `SystemExit(1)`; `failed to load config file: ...`. |
| R-21 | G-24 | `test_blocked_unknown_source_record` | Assert the full record of T-14 and of T-19. | `... - source: 90.0.0.1` (no instance identifier); `... non HTTP traffic not allowed - source: <ip>`. |
| R-22 | G-25 | `test_log_file_format` | Load the TSF with the delivered `logging.yaml` redirected to `tmp_path`; produce one INFO, one WARNING, one ERROR and one DEBUG record. | Lines match `<date> <time>,<ms> - mispguard - <LEVEL> - <message>`; the DEBUG record is absent from the file. |
| R-23 | Partial rows | Strengthen existing assertions | T-12, T-07 and all rejections: assert body `Forbidden` and `Content-Type: text/plain`; instance flow letter case scenarios (`TLP:RED`, `PASSPORT-NUMBER`, `Person` object, upper case sharing group UUID). | `403` with the expected reasons; `HEAD` passthrough record at DEBUG level. |
| R-24 | G-26 | `test_unexpected_non_http_hook_error_drops_the_content` (parametrized) and `test_reject_after_error_failure_is_logged` | Fault injection in `forbidden_connection` for `tcp_start`/`udp_start`/`websocket_start`; a `tcp_message`, `udp_message` and `websocket_message` call on a flow whose last message raises on access; `reject_after_error` called with data on which the action fails. | `unexpected error in the <hook> hook, rejecting: ...`; content `b""` / message dropped; `failed to reject after an error in <hook>: ...`, no exception escaping. |

The line coverage is measured and enforced (O-07); measuring the branch coverage (`branch = true` in `src/.coveragerc`) would give the evaluator a finer measure of the residual untested code.

### 7.2. Process

- Run the suite on the commit tagged `v1.5` and archive the verbose output with this document; record the CI run identifiers for Python 3.12 and 3.13.
- Make the scenario `name` values unique and add a check in `load_pull_scenarios` / `load_push_scenarios` that rejects duplicated names.
- Keep this document in step with the test module: every new test function receives a `T-nn` identifier and is added to Sections 3, 5 and 6.

### 7.3. Integration Tests for ATE_IND.2

The developer tests are unit tests: they do not exercise mitmproxy itself (TLS interception, HTTP parsing, the actual invocation order of the hooks, the effect of `data.server.error` on a real connection, the effect of the enforced options on real TCP/UDP/WebSocket traffic), nor the real behaviour of MISP. For the independent testing of ATE_IND.2, and to close G-21 and the environment part of G-25, an integration test bed is recommended:

- A `docker compose` set-up with at least three MISP instances in two or more compartments, MISP Guard started as in AGD_PRE.md (`mitmdump -s mispguard.py --set config=config.json --certs ...` from `src/`), an HTTP(S) server serving a `misp` format feed, and a host outside the configuration. The MISP instances use MISP Guard as their proxy and trust its certificate authority.
- Test cases: PUSH and PULL of compliant and non compliant events between instances (the MISP side must show the event not created or not updated); a PULL across a compartment boundary; fetch of a feed with entries removed from the manifest; sightings and analyst data synchronisation with and without `allow_sightings`; renewal of the synchronisation key with and without `allow_sync_auth_key_refresh`; a direct TCP connection, a WebSocket upgrade and a CONNECT to an undeclared host through the proxy (all refused); a configuration change during a synchronisation; termination of `mitmdump` with an invalid configuration (exit status); verification of `logs/misp-guard.log` (format, rotation, absence of event content and of control characters).
- The expected results are derived from ADV_FSP.md and the observed results are recorded both on the MISP side (events present or absent, synchronisation logs) and in the TOE audit records.
- The test bed is built by the evaluation facility from the guidance (AGD_PRE.md, AGD_OPE.md), with MISP versions of its choice among those supported by MISP Guard; the developer supports it on request and is not delivering a test bed with the TOE.

## Appendix A. Data Driven Scenarios

Every scenario of `test_rules_pull` (T-50) and `test_rules_push` (T-51), in file order. *Request* abbreviates the long `/events/view` and `/shadow_attributes/index` paths. *Expected outcome* is the `expected_status_code` and, for the blocked scenarios, the reason asserted in the `request blocked: [METHOD]PATH - <reason>` record; the actual result of every scenario in the run of Section 4 is PASSED. Pytest suffixes `0` and `1` to the duplicated scenario name (O-02).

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
| 29 | PL-5 | `pull_galaxy_blocked_distribution_evel` | `[GET]instance1-comp4.com/galaxy_clusters/view/8faab056-4212-4e80-8b54-b7eadec6b739` | 10.0.0.1 | `test_galaxy_cluster_blocked_distribution.json` | Blocked (`403`): `galaxy cluster has blocked distribution level: 0`, PASSED |
| 30 | PL-5 | `pull_galaxy_non-blocked_distribution_level` | `[GET]instance1-comp4.com/galaxy_clusters/view/8faab056-4212-4e80-8b54-b7eadec6b739` | 10.0.0.1 | `test_galaxy_cluster_non-blocked_distribution.json` | Allowed (`200`), PASSED |
| 31 | PL-6 | `pull_sightings_non-blocked` | `[POST]instance1-comp4.com/sightings/restSearch/event` | 10.0.0.1 | `empty.json` | Allowed (`200`), PASSED |
| 32 | PL-7 | `pull_analyst_note_blocked_distribution_level` | `[GET]instance1-comp4.com/analyst_data/index/Note/uuid[]:6f847552-aaab-4378-aa5f-369c416822d1.json` | 10.0.0.1 | `test_analyst_note_blocked_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 33 | PL-7 | `pull_analyst_opinion_blocked_distribution_level` | `[GET]instance1-comp4.com/analyst_data/index/Opinion/uuid[]:9d9170c4-b9b8-4457-8f44-e5bbacc94367.json` | 10.0.0.1 | `test_analyst_opinion_blocked_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 34 | PL-7 | `pull_analyst_relationship_blocked_distribution_level` | `[GET]instance1-comp1.com/analyst_data/index/Relationship/uuid[]:8d96fbd5-2364-42e9-acca-4701bf794bfb.json` | 10.0.0.1 | `test_analyst_relationship_blocked_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 35 | PL-7 | `pull_analyst_opinion_non-blocked` | `[GET]instance1-comp1.com/analyst_data/index/Opinion/uuid[]:f43b2e9c-93c3-4d1e-a99a-e0996ced962c.json` | 10.0.0.1 | `test_analyst_opinion_non-blocked.json` | Allowed (`200`), PASSED |
| 36 | PL-7 | `pull_analyst_note_non-blocked` | `[GET]instance1-comp1.com/analyst_data/index/Opinion/uuid[]:9c0e3e20-b1ea-4473-81d2-845c4399c36d.json` | 10.0.0.1 | `test_analyst_note_non-blocked.json` | Allowed (`200`), PASSED |
| 37 | PL-7 | `pull_analyst_relationship_non-blocked` | `[GET]instance1-comp1.com/analyst_data/index/Relationship/uuid[]:41146bcb-2869-4cf0-8abb-015e8d1350c9.json` | 10.0.0.1 | `test_analyst_relationship_non-blocked.json` | Allowed (`200`), PASSED |
| 38 | PL-7 | `analyst_data_index_minimal_non-blocked` | `[POST]instance2-comp1.com/analyst_data/indexMinimal` | 10.0.0.1 | `test_analyst_data_index_minimal_non-blocked.json` | Allowed (`200`), PASSED |
| 39 | PL-1 | `pull_event_blocked_event_report_distribution` | `[GET]instance1-comp1.com/events/view/[UUID]/…` | 10.0.0.2 | `test_event_blocked_event_report_distribution.json` | Blocked (`403`): `event report has blocked distribution level: 0`, PASSED |

### A.2. `test_rules_push` scenarios (`src/test/test_push_scenarios.json`, 68 scenarios)

| # | Family | Scenario (pytest id) | Request | Source | Fixture | Expected and actual outcome |
|-|-|-|-|-|-|-|
| 1 | PS-1 | `push_new_event_blocked_event_tags` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_tags.json` | Blocked (`403`): `event has blocked tag: tlp:red`, PASSED |
| 2 | PS-1 | `push_edit_event_blocked_event_tags` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_tags.json` | Blocked (`403`): `event has blocked tag: tlp:red`, PASSED |
| 3 | PS-1 | `push_new_event_blocked_attribute_tags` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_tags.json` | Blocked (`403`): `attribute with a blocked tag: tlp:red`, PASSED |
| 4 | PS-1 | `push_edit_event_blocked_attribute_tags0` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_tags.json` | Blocked (`403`): `attribute with a blocked tag: tlp:red`, PASSED |
| 5 | PS-1 | `push_new_event_blocked_object_attribute_tags` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_attribute_tags.json` | Blocked (`403`): `attribute with a blocked tag: tlp:red`, PASSED |
| 6 | PS-1 | `push_edit_event_blocked_attribute_tags1` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_tags.json` | Blocked (`403`): `attribute with a blocked tag: tlp:red`, PASSED |
| 7 | PS-1 | `push_new_event_blocked_event_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_event_distribution.json` | Blocked (`403`): `event has blocked distribution level: 0`, PASSED |
| 8 | PS-1 | `push_edit_event_blocked_object_attribute_tags` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_tags.json` | Blocked (`403`): `attribute with a blocked tag: tlp:red`, PASSED |
| 9 | PS-1 | `push_new_event_blocked_attribute_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_distribution.json` | Blocked (`403`): `attribute with a blocked distribution level: 0`, PASSED |
| 10 | PS-1 | `push_edit_event_blocked_event_distribution` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_event_distribution.json` | Blocked (`403`): `event has blocked distribution level: 0`, PASSED |
| 11 | PS-1 | `push_new_event_blocked_object_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_distribution.json` | Blocked (`403`): `object with a blocked distribution level: 0`, PASSED |
| 12 | PS-1 | `push_edit_event_blocked_attribute_distribution` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_distribution.json` | Blocked (`403`): `attribute with a blocked distribution level: 0`, PASSED |
| 13 | PS-1 | `push_new_event_blocked_object_attribute_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_attribute_distribution.json` | Blocked (`403`): `attribute with a blocked distribution level: 0`, PASSED |
| 14 | PS-1 | `push_edit_event_blocked_object_distribution` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_object_distribution.json` | Blocked (`403`): `object with a blocked distribution level: 0`, PASSED |
| 15 | PS-1 | `push_new_event_blocked_event_sharing_group` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_sharing_group.json` | Blocked (`403`): `event has blocked sharing group uuid: b9e656ba-b9c0-4506-83ed-7b54b43a57cb`, PASSED |
| 16 | PS-1 | `push_edit_event_blocked_object_attribute_distribution` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_object_attribute_distribution.json` | Blocked (`403`): `attribute with a blocked distribution level: 0`, PASSED |
| 17 | PS-1 | `push_new_event_blocked_attribute_sharing_group` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_sharing_group.json` | Blocked (`403`): `attribute with a blocked sharing group uuid: b9e656ba-b9c0-4506-83ed-7b54b43a57cb`, PASSED |
| 18 | PS-1 | `push_edit_event_blocked_event_sharing_group` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_sharing_group.json` | Blocked (`403`): `event has blocked sharing group uuid: b9e656ba-b9c0-4506-83ed-7b54b43a57cb`, PASSED |
| 19 | PS-1 | `push_new_event_blocked_object_sharing_group` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_sharing_group.json` | Blocked (`403`): `object with a blocked sharing group uuid: b9e656ba-b9c0-4506-83ed-7b54b43a57cb`, PASSED |
| 20 | PS-1 | `push_edit_event_blocked_attribute_sharing_group` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_sharing_group.json` | Blocked (`403`): `attribute with a blocked sharing group uuid: b9e656ba-b9c0-4506-83ed-7b54b43a57cb`, PASSED |
| 21 | PS-1 | `push_new_event_blocked_object_attribute_sharing_group` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_attribute_sharing_group.json` | Blocked (`403`): `attribute with a blocked sharing group uuid: b9e656ba-b9c0-4506-83ed-7b54b43a57cb`, PASSED |
| 22 | PS-1 | `push_edit_event_blocked_object_sharing_group` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_object_sharing_group.json` | Blocked (`403`): `object with a blocked sharing group uuid: b9e656ba-b9c0-4506-83ed-7b54b43a57cb`, PASSED |
| 23 | PS-1 | `push_new_event_blocked_attribute_category` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_category.json` | Blocked (`403`): `attribute with a blocked category: Person`, PASSED |
| 24 | PS-1 | `push_edit_event_blocked_object_attribute_sharing_group` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_object_attribute_sharing_group.json` | Blocked (`403`): `attribute with a blocked sharing group uuid: b9e656ba-b9c0-4506-83ed-7b54b43a57cb`, PASSED |
| 25 | PS-1 | `push_new_event_blocked_object_attribute_type` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_type.json` | Blocked (`403`): `attribute with a blocked type: passport-number`, PASSED |
| 26 | PS-1 | `push_edit_event_blocked_attribute_type` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_type.json` | Blocked (`403`): `attribute with a blocked type: passport-number`, PASSED |
| 27 | PS-1 | `push_new_event_blocked_object_attribute_category` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_attribute_category.json` | Blocked (`403`): `attribute with a blocked category: Person`, PASSED |
| 28 | PS-1 | `push_edit_event_blocked_attribute_category` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_category.json` | Blocked (`403`): `attribute with a blocked category: Person`, PASSED |
| 29 | PS-1 | `push_new_event_blocked_object_type` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_type.json` | Blocked (`403`): `object with a blocked type: person`, PASSED |
| 30 | PS-1 | `push_edit_event_blocked_object_type` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_object_type.json` | Blocked (`403`): `object with a blocked type: person`, PASSED |
| 31 | PS-1 | `push_new_event_shadow_attributes_blocked_type` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_shadow_attribute_type.json` | Blocked (`403`): `attribute with a blocked type: passport-number`, PASSED |
| 32 | PS-1 | `push_edit_event_shadow_attributes_blocked_type` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_blocked_object_shadow_attribute_type.json` | Blocked (`403`): `attribute with a blocked type: passport-number`, PASSED |
| 33 | PS-1 | `push_new_event_non-blocked` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_non-blocked.json` | Allowed (`200`), PASSED |
| 34 | PS-1 | `push_edit_event_non-blocked` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 20.0.0.2 | `test_event_non-blocked.json` | Allowed (`200`), PASSED |
| 35 | PS-2 | `push_new_event_not_allowed_compartment` | `[POST]instance1-comp2.com/events/add/metadata:1` | 30.0.0.1 | `test_event_non-blocked.json` | Blocked (`403`): `cannot reach compartment`, PASSED |
| 36 | PS-2 | `push_edit_event_not_allowed_compartment` | `[POST]instance1-comp2.com/events/edit/[UUID]/metadata:1` | 30.0.0.1 | `test_event_non-blocked.json` | Blocked (`403`): `cannot reach compartment`, PASSED |
| 37 | PS-3 | `push_new_event_missing_required_tag` | `[POST]instance1-comp1.com/events/add/metadata:1` | 40.0.0.1 | `test_event_blocked_required_tag.json` | Blocked (`403`): `event is missing required taxonomy: tlp`, PASSED |
| 38 | PS-3 | `push_edit_event_missing_required_tag` | `[POST]instance1-comp1.com/events/edit/[UUID]/metadata:1` | 40.0.0.1 | `test_event_blocked_required_tag.json` | Blocked (`403`): `event is missing required taxonomy: tlp`, PASSED |
| 39 | PS-3 | `push_new_event_missing_required_allowed_tag` | `[POST]instance1-comp1.com/events/add/metadata:1` | 40.0.0.1 | `test_event_blocked_required_allowed_tag.json` | Blocked (`403`): `event is missing required taxonomy: tlp`, PASSED |
| 40 | PS-3 | `push_edit_event_missing_required_allowed_tag` | `[POST]instance1-comp1.com/events/edit/[UUID]/metadata:1` | 40.0.0.1 | `test_event_blocked_required_allowed_tag.json` | Blocked (`403`): `event is missing required taxonomy: tlp`, PASSED |
| 41 | PS-3 | `push_new_event_required_taxonomy_blocked_tag` | `[POST]instance1-comp1.com/events/add/metadata:1` | 40.0.0.1 | `test_event_blocked_required_blocked_tag.json` | Blocked (`403`): `event has blocked tag: tlp:rainbow`, PASSED |
| 42 | PS-3 | `push_edit_event_required_taxonomy_blocked_tag` | `[POST]instance1-comp1.com/events/edit/[UUID]/metadata:1` | 40.0.0.1 | `test_event_blocked_required_blocked_tag.json` | Blocked (`403`): `event has blocked tag: tlp:rainbow`, PASSED |
| 43 | PS-3 | `push_new_event_required_taxonomy_allowed_tag` | `[POST]instance1-comp1.com/events/add/metadata:1` | 40.0.0.1 | `test_event_non-blocked_required_allowed_tag.json` | Allowed (`200`), PASSED |
| 44 | PS-3 | `push_edit_event_required_taxonomy_allowed_tag` | `[POST]instance1-comp1.com/events/edit/[UUID]/metadata:1` | 40.0.0.1 | `test_event_non-blocked_required_allowed_tag.json` | Allowed (`200`), PASSED |
| 45 | PS-4 | `push_galaxy_cluster_blocked_distribution` | `[POST]instance1-comp1.com/galaxies/pushCluster` | 40.0.0.1 | `test_galaxy_clusters_blocked_distribution.json` | Blocked (`403`): `galaxy cluster has blocked distribution level: 0`, PASSED |
| 46 | PS-4 | `push_galaxy_cluster_non-blocked_distribution` | `[POST]instance1-comp1.com/galaxies/pushCluster` | 40.0.0.1 | `test_galaxy_clusters_non-blocked_distribution.json` | Allowed (`200`), PASSED |
| 47 | PS-5 | `push_sightings_non-blocked` | `[POST]instance1-comp4.com/sightings/bulkSaveSightings/5e168365-4391-44bd-851a-b48a14c30d77` | 10.0.0.1 | `empty.json` | Allowed (`200`), PASSED |
| 48 | PS-6 | `push_new_event_blocked_note_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_note_blocked_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 49 | PS-6 | `push_new_event_blocked_opinion_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_opinion_blocked_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 50 | PS-6 | `push_new_event_blocked_relationship_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_relationship_blocked_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 51 | PS-6 | `push_new_event_blocked_attribute_note_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_note_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 52 | PS-6 | `push_new_event_blocked_attribute_opinion_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_opinion_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 53 | PS-6 | `push_new_event_blocked_attribute_analyst_relationship_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_attribute_analyst_relationship_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 54 | PS-6 | `push_new_event_blocked_object_note_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_note_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 55 | PS-6 | `push_new_event_blocked_object_opinion_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_opinion_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 56 | PS-6 | `push_new_event_blocked_object_analyst_relationship_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_object_analyst_relationship_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 57 | PS-7 | `push_analyst_notes_non-blocked` | `[POST]instance2-comp1.com/analyst_data/pushAnalystData` | 10.0.0.1 | `test_push_analyst_note_non-blocked.json` | Allowed (`200`), PASSED |
| 58 | PS-7 | `push_analyst_notes_blocked_distribution` | `[POST]instance2-comp1.com/analyst_data/pushAnalystData` | 10.0.0.1 | `test_push_analyst_note_blocked_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 59 | PS-7 | `push_analyst_opinion_non-blocked` | `[POST]instance2-comp1.com/analyst_data/pushAnalystData` | 10.0.0.1 | `test_push_analyst_opinion_non-blocked.json` | Allowed (`200`), PASSED |
| 60 | PS-7 | `push_analyst_opinion_blocked_distribution` | `[POST]instance2-comp1.com/analyst_data/pushAnalystData` | 10.0.0.1 | `test_push_analyst_opinion_blocked_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 61 | PS-7 | `push_analyst_relationship_non-blocked` | `[POST]instance2-comp1.com/analyst_data/pushAnalystData` | 10.0.0.1 | `test_push_analyst_relationship_non-blocked.json` | Allowed (`200`), PASSED |
| 62 | PS-7 | `push_analyst_relationship_blocked_distribution` | `[POST]instance2-comp1.com/analyst_data/pushAnalystData` | 10.0.0.1 | `test_push_analyst_relationship_blocked_distribution.json` | Blocked (`403`): `analyst data has blocked distribution level: 0`, PASSED |
| 63 | PS-7 | `push_analyst_relationship_blocked_related_event_distribution` | `[POST]instance2-comp1.com/analyst_data/pushAnalystData` | 10.0.0.1 | `test_push_analyst_relationship_blocked_related_event_distribution.json` | Blocked (`403`): `event has blocked distribution level: 0`, PASSED |
| 64 | PS-7 | `push_analyst_relationship_blocked_related_attribute_distribution` | `[POST]instance2-comp1.com/analyst_data/pushAnalystData` | 10.0.0.1 | `test_push_analyst_relationship_blocked_related_attribute_distribution.json` | Blocked (`403`): `attribute with a blocked distribution level: 0`, PASSED |
| 65 | PS-7 | `push_analyst_relationship_blocked_related_object_distribution` | `[POST]instance2-comp1.com/analyst_data/pushAnalystData` | 10.0.0.1 | `test_push_analyst_relationship_blocked_related_object_distribution.json` | Blocked (`403`): `object with a blocked distribution level: 0`, PASSED |
| 66 | PS-7 | `filter_analyst_data_for_push_non-blocked` | `[POST]instance2-comp1.com/analyst_data/filterAnalystDataForPush` | 10.0.0.1 | `test_filter_analyst_data_for_push_non-blocked.json` | Allowed (`200`), PASSED |
| 67 | PS-1 | `push_new_event_blocked_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_event_distribution.json` | Blocked (`403`): `event has blocked distribution level: 0`, PASSED |
| 68 | PS-1 | `push_new_event_report_blocked_distribution` | `[POST]instance1-comp2.com/events/add/metadata:1` | 20.0.0.2 | `test_event_blocked_event_report_distribution.json` | Blocked (`403`): `event report has blocked distribution level: 0`, PASSED |
