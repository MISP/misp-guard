# MISP Guard - Tests (ATE_COV.1, ATE_FUN.1, ATE_IND.2)

| | |
|-|-|
| **Document** | Tests (ATE_COV.1, ATE_FUN.1, ATE_IND.2) |
| **Evaluation** | [Common Criteria EAL 2 Evaluation](README.md), document version 1.5 |
| **Target of Evaluation** | MISP Guard v1.5 |
| **Date** | 2026-12-15 |
| **Author** | CIRCL - Computer Incident Response Center Luxembourg (developer of the TOE) |

## 1. Test Approach (ATE_FUN.1)
The tests are automated with `pytest` in `src/test/test_misp_guard.py`. Each test builds mitmproxy flows (requests and responses) with the test configuration `src/test/test_config.json`, invokes the hooks of the addon, and checks the outcome: the status code of the response (`403` for a rejection, the original one otherwise), the content of the forwarded message for the manifest sanitization, and the audit records produced. The PUSH and PULL content rules are tested with data driven scenarios described in `src/test/test_push_scenarios.json` and `src/test/test_pull_scenarios.json`, using the MISP messages of `src/test/fixtures/`. Each scenario states the message, the endpoint and the expected outcome. Both positive (forwarded) and negative (rejected) cases are covered.

## 2. Test Environment
The tests run on the evaluated configuration of [ST.md](ST.md) Section 3.1 without network access: the flows are built in memory and no MISP instance is needed. They are reproduced from the `src/` directory with:
```
$ pip install -r requirements-dev.txt
$ pytest -v
```

## 3. Results
All tests pass on the evaluated revision; the complete output is in Section 6. The line coverage of the test suite exceeds 80%.

## 4. Test Coverage (ATE_COV.1)

| TSFI | Behaviour | Tests |
|-|-|-|
| TSFI-1 | Source verification (R1) | `test_pull_unknown_src_host`, `test_feed_request_from_unknown_src_host_is_blocked`, `test_allowed_domain_from_unknown_src_is_blocked`, `test_allowed_url_from_unknown_src_is_blocked` |
| TSFI-1 | Destination host and port, upstream connections (R3, FDP_IFF.1.5) | `test_pull_unknown_dst_host`, `test_dst_port_not_allowed`, `test_feed_host_connection_is_allowed` |
| TSFI-1 | Compartments (R3) | `test_compartment_not_reachable`, `test_rules_pull[pull_event_not_allowed_compartment]`, `test_rules_push[push_*_event_not_allowed_compartment]` |
| TSFI-1 | Mediated endpoints and search parameters (R4) | `test_non_allowed_endpoint_is_blocked`, `test_reject_non_minimal_events_index`, `test_reject_non_minimal_galaxy_clusters_rest_search`, `test_pull_event_head_passthrough` |
| TSFI-1 | Conditional endpoints (R4) | `test_sync_auth_key_refresh_is_allowed_if_enabled`, `test_sync_auth_key_refresh_is_blocked_if_not_enabled`, `test_sync_auth_key_refresh_other_user_is_blocked`, `test_sightings_are_blocked_if_not_enabled[*]`, `test_rules_pull[pull_sightings_non-blocked]`, `test_rules_push[push_sightings_non-blocked]` |
| TSFI-1 | Content rules on events, attributes, objects, shadow attributes, event reports (R5) | `test_rules_pull[*]`, `test_rules_push[*]` (blocked tags, required taxonomies, allowed tags, distribution levels, sharing groups, attribute types and categories, object types) |
| TSFI-1 | Content rules on galaxy clusters and analyst data (R5) | `test_rules_pull[pull_galaxy_*]`, `test_rules_pull[pull_analyst_*]`, `test_rules_push[push_galaxy_cluster_*]`, `test_rules_push[push_analyst_*]`, `test_rules_push[push_new_event_blocked_*_note/opinion/relationship_distribution]` |
| TSFI-1 | `X-UserOrgUUID` check (R5) | `test_pull_XUserOrgUUID_mismatch[*]`, `test_pull_XUserOrgUUID_all_orgs_server_skips_check`, `test_pull_XUserOrgUUID_does_not_persist_across_flows` |
| TSFI-1 | Allowlists (FDP_IFF.1.4) | `test_allowed_domain_from_known_src_is_allowed`, `test_allowed_url_from_known_src_is_allowed` and the two unknown source tests |
| TSFI-1 | Feeds: endpoints, manifest and event filtering, status handling (R2, R5, FDP_IFF.1.3) | `test_feed_*` (33 test cases, including the passthrough of `301`, `302`, `304`, `307` and `308` responses) |
| TSFI-1 | Unexpected errors escaping a hook (FPT_FLS.1) | `test_unexpected_hook_error_rejects_the_flow[*]`, `test_unexpected_server_connect_error_refuses_the_connection` |
| TSFI-1 | Malformed messages (FPT_FLS.1) | `test_pull_event_empty_response_invalid_json`, `test_feed_invalid_manifest_is_blocked`, `test_feed_signature_of_non_event_is_blocked`, `test_feed_non_200_success_response_is_blocked[*]` |
| TSFI-2 | Configuration loading, validation and reload (FMT_SMF.1, FPT_FLS.1) | `test_no_config_file`, `test_invalid_config_file`, `test_schema_validation_error_does_not_log_schema`, `test_schema_rejects_incomplete_config[*]`, `test_config_reload` |
| TSFI-3 | Addon unloaded while mitmproxy runs: mitmproxy stopped (FPT_FLS.1) | `test_unloading_the_addon_stops_mitmproxy[*]`, `test_shutdown_is_logged` |
| TSFI-3 | Start-up with and without configuration | `test_no_config_file`, and every test through `MispGuard initialized` |
| TSFI-4 | Audit records (FAU_GEN.1) | `test_allowed_flow_is_logged_with_source`, `test_blocked_flow_is_logged_with_source`, `test_allowed_domain_from_known_src_is_allowed` (allowlisted flow), `test_response_to_a_rejected_request_is_not_evaluated` (single record), `test_watchdog_logger_level`, `test_shutdown_is_logged`, `test_dst_port_not_allowed` and `test_compartment_not_reachable` (a single record per rejection), and the log assertions of the other tests |
| TSFI-1, TSFI-3 | Non HTTP traffic ([ADV_ARC.md](ADV_ARC.md) Section 4) | `test_non_http_proxy_options_are_enforced`, `test_non_http_flow_is_blocked[*]`, `test_websocket_flow_is_blocked` |
| — | No flow kept in memory after its processing ([ADV_ARC.md](ADV_ARC.md) Section 5) | `test_flow_checks_do_not_keep_flows_in_memory` |

The `--certs` option is a mitmproxy function outside the TOE.

## 5. Independent Testing (ATE_IND.2)
In this developer evaluation the tests were executed by the developer. An independent evaluator can reproduce them with the procedure of Section 2 on the delivered revision.

## 6. Detailed logs of test cases executed

The evidence below was produced by running `pytest -v` from the `src/` directory of the repository, on the evaluated configuration of [ST.md](ST.md) Section 3.1, following Section 2. The local paths of the environment where it was executed have been replaced by a generic path. It has to be regenerated on the commit tagged `v1.5` before the release.

```
============================= test session starts ==============================
platform linux -- Python 3.12.3, pytest-8.4.1, pluggy-1.6.0 -- /home/user/misp-guard/src/.venv/bin/python
rootdir: /home/user/misp-guard/src
plugins: asyncio-1.0.0
asyncio: mode=Mode.STRICT, asyncio_default_fixture_loop_scope=None, asyncio_default_test_loop_scope=function
collecting ... collected 190 items

test/test_misp_guard.py::TestMispGuard::test_reject_non_minimal_events_index PASSED [  0%]
test/test_misp_guard.py::TestMispGuard::test_reject_non_minimal_galaxy_clusters_rest_search PASSED [  1%]
test/test_misp_guard.py::TestMispGuard::test_non_allowed_endpoint_is_blocked PASSED [  1%]
test/test_misp_guard.py::TestMispGuard::test_sync_auth_key_refresh_is_allowed_if_enabled PASSED [  2%]
test/test_misp_guard.py::TestMispGuard::test_sync_auth_key_refresh_is_blocked_if_not_enabled PASSED [  2%]
test/test_misp_guard.py::TestMispGuard::test_sync_auth_key_refresh_other_user_is_blocked PASSED [  3%]
test/test_misp_guard.py::TestMispGuard::test_sightings_are_blocked_if_not_enabled[/sightings/bulkSaveSightings/5e168365-4391-44bd-851a-b48a14c30d77] PASSED [  3%]
test/test_misp_guard.py::TestMispGuard::test_sightings_are_blocked_if_not_enabled[/sightings/restSearch/event] PASSED [  4%]
test/test_misp_guard.py::TestMispGuard::test_sightings_are_blocked_if_not_enabled[/sightings/filterSightingUuidsForPush/5e168365-4391-44bd-851a-b48a14c30d77] PASSED [  4%]
test/test_misp_guard.py::TestMispGuard::test_allowed_domain_from_unknown_src_is_blocked PASSED [  5%]
test/test_misp_guard.py::TestMispGuard::test_allowed_domain_from_known_src_is_allowed PASSED [  5%]
test/test_misp_guard.py::TestMispGuard::test_allowed_url_from_unknown_src_is_blocked PASSED [  6%]
test/test_misp_guard.py::TestMispGuard::test_allowed_url_from_known_src_is_allowed PASSED [  6%]
test/test_misp_guard.py::TestMispGuard::test_pull_event_head_passthrough PASSED [  7%]
test/test_misp_guard.py::TestMispGuard::test_pull_event_empty_response_invalid_json PASSED [  7%]
test/test_misp_guard.py::TestMispGuard::test_pull_unknown_src_host PASSED [  8%]
test/test_misp_guard.py::TestMispGuard::test_pull_unknown_dst_host PASSED [  8%]
test/test_misp_guard.py::TestMispGuard::test_dst_port_not_allowed PASSED [  9%]
test/test_misp_guard.py::TestMispGuard::test_compartment_not_reachable PASSED [ 10%]
test/test_misp_guard.py::TestMispGuard::test_non_http_proxy_options_are_enforced PASSED [ 10%]
test/test_misp_guard.py::TestMispGuard::test_non_http_flow_is_blocked[TCP-ttcpflow] PASSED [ 11%]
test/test_misp_guard.py::TestMispGuard::test_non_http_flow_is_blocked[UDP-tudpflow] PASSED [ 11%]
test/test_misp_guard.py::TestMispGuard::test_websocket_flow_is_blocked PASSED [ 12%]
test/test_misp_guard.py::TestMispGuard::test_unexpected_hook_error_rejects_the_flow[request] PASSED [ 12%]
test/test_misp_guard.py::TestMispGuard::test_unexpected_hook_error_rejects_the_flow[response] PASSED [ 13%]
test/test_misp_guard.py::TestMispGuard::test_unexpected_server_connect_error_refuses_the_connection PASSED [ 13%]
test/test_misp_guard.py::TestMispGuard::test_schema_rejects_incomplete_config[<lambda>-'urls' is a required property] PASSED [ 14%]
test/test_misp_guard.py::TestMispGuard::test_schema_rejects_incomplete_config[<lambda>-'can_reach' is a required property] PASSED [ 14%]
test/test_misp_guard.py::TestMispGuard::test_schema_rejects_incomplete_config[<lambda>-'Instance-1' does not match any of the regexes] PASSED [ 15%]
test/test_misp_guard.py::TestMispGuard::test_schema_rejects_incomplete_config[<lambda>-is not a 'hostname'] PASSED [ 15%]
test/test_misp_guard.py::TestMispGuard::test_schema_rejects_incomplete_config[<lambda>-is not a 'uri'] PASSED [ 16%]
test/test_misp_guard.py::TestMispGuard::test_schema_rejects_incomplete_config[<lambda>-'blocked_tags' is a required property] PASSED [ 16%]
test/test_misp_guard.py::TestMispGuard::test_schema_rejects_incomplete_config[<lambda>-'allowed_tags' is a required property] PASSED [ 17%]
test/test_misp_guard.py::TestMispGuard::test_unloading_the_addon_stops_mitmproxy[False] PASSED [ 17%]
test/test_misp_guard.py::TestMispGuard::test_unloading_the_addon_stops_mitmproxy[True] PASSED [ 18%]
test/test_misp_guard.py::TestMispGuard::test_response_to_a_rejected_request_is_not_evaluated PASSED [ 18%]
test/test_misp_guard.py::TestMispGuard::test_watchdog_logger_level PASSED [ 19%]
test/test_misp_guard.py::TestMispGuard::test_flow_checks_do_not_keep_flows_in_memory PASSED [ 20%]
test/test_misp_guard.py::TestMispGuard::test_feed_manifest_blocked_events_are_removed PASSED [ 20%]
test/test_misp_guard.py::TestMispGuard::test_feed_manifest_non_blocked_events_are_untouched PASSED [ 21%]
test/test_misp_guard.py::TestMispGuard::test_feed_manifest_required_taxonomies PASSED [ 21%]
test/test_misp_guard.py::TestMispGuard::test_feed_manifest_required_taxonomy_non_allowed_tag PASSED [ 22%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_required_taxonomy_untagged_attribute PASSED [ 22%]
test/test_misp_guard.py::TestMispGuard::test_feed_manifest_required_taxonomy_letter_case[tags0-True] PASSED [ 23%]
test/test_misp_guard.py::TestMispGuard::test_feed_manifest_required_taxonomy_letter_case[tags1-False] PASSED [ 23%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_blocked_attribute_category_letter_case PASSED [ 24%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_attribute_blocked_tag PASSED [ 24%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_attribute_required_taxonomy_non_allowed_tag PASSED [ 25%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_non_blocked PASSED [ 25%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_blocked_attribute_type PASSED [ 26%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_with_object_non_blocked PASSED [ 26%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_with_object_blocked[person-domain-object with a blocked type: person] PASSED [ 27%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_with_object_blocked[domain-ip-email-attribute with a blocked type: email] PASSED [ 27%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_signature_passthrough PASSED [ 28%]
test/test_misp_guard.py::TestMispGuard::test_feed_signature_of_non_event_is_blocked PASSED [ 28%]
test/test_misp_guard.py::TestMispGuard::test_feed_cache_is_blocked_if_not_enabled PASSED [ 29%]
test/test_misp_guard.py::TestMispGuard::test_feed_cache_is_allowed_if_enabled PASSED [ 30%]
test/test_misp_guard.py::TestMispGuard::test_feed_cache_wrong_method_is_blocked PASSED [ 30%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_allowed_endpoint_is_blocked PASSED [ 31%]
test/test_misp_guard.py::TestMispGuard::test_feed_request_from_unknown_src_host_is_blocked PASSED [ 31%]
test/test_misp_guard.py::TestMispGuard::test_feed_request_to_non_feed_path_is_blocked PASSED [ 32%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_response_passthrough[301] PASSED [ 32%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_response_passthrough[302] PASSED [ 33%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_response_passthrough[304] PASSED [ 33%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_response_passthrough[307] PASSED [ 34%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_response_passthrough[308] PASSED [ 34%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_success_response_is_blocked[201] PASSED [ 35%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_success_response_is_blocked[203] PASSED [ 35%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_success_response_is_blocked[206] PASSED [ 36%]
test/test_misp_guard.py::TestMispGuard::test_feed_invalid_manifest_is_blocked PASSED [ 36%]
test/test_misp_guard.py::TestMispGuard::test_feed_host_connection_is_allowed PASSED [ 37%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_event_tags] PASSED [ 37%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_event_attribute_tags] PASSED [ 38%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_attribute_tags] PASSED [ 38%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_event_distribution] PASSED [ 39%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_attribute_distribution] PASSED [ 40%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_distribution] PASSED [ 40%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_attribute_distribution] PASSED [ 41%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_event_sharing_group] PASSED [ 41%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_attribute_sharing_group] PASSED [ 42%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_sharing_group] PASSED [ 42%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_attribute_sharing_group] PASSED [ 43%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_attribute_type] PASSED [ 43%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_attribute_type] PASSED [ 44%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_attribute_category] PASSED [ 44%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_attribute_category] PASSED [ 45%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_type] PASSED [ 45%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_shadow_attributes_blocked_tag] PASSED [ 46%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_shadow_attributes_blocked_distribution] PASSED [ 46%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_shadow_attributes_blocked_sharing_group] PASSED [ 47%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_shadow_attributes_blocked_type] PASSED [ 47%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_shadow_attributes_blocked_category] PASSED [ 48%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_shadow_attributes_blocked_type] PASSED [ 48%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_non-blocked] PASSED [ 49%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_not_allowed_compartment] PASSED [ 50%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_missing_required_taxonomy] PASSED [ 50%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_missing_required_allowed_tag] PASSED [ 51%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_required_taxonomy_blocked_tag] PASSED [ 51%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_required_taxonomy_allowed_tag] PASSED [ 52%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_galaxy_blocked_distribution_evel] PASSED [ 52%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_galaxy_non-blocked_distribution_level] PASSED [ 53%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_sightings_non-blocked] PASSED [ 53%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_analyst_note_blocked_distribution_level] PASSED [ 54%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_analyst_opinion_blocked_distribution_level] PASSED [ 54%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_analyst_relationship_blocked_distribution_level] PASSED [ 55%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_analyst_opinion_non-blocked] PASSED [ 55%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_analyst_note_non-blocked] PASSED [ 56%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_analyst_relationship_non-blocked] PASSED [ 56%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[analyst_data_index_minimal_non-blocked] PASSED [ 57%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_event_report_distribution] PASSED [ 57%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_event_tags] PASSED [ 58%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_event_tags] PASSED [ 58%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_tags] PASSED [ 59%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_attribute_tags0] PASSED [ 60%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_attribute_tags] PASSED [ 60%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_attribute_tags1] PASSED [ 61%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_event_distribution] PASSED [ 61%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_object_attribute_tags] PASSED [ 62%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_distribution] PASSED [ 62%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_event_distribution] PASSED [ 63%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_distribution] PASSED [ 63%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_attribute_distribution] PASSED [ 64%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_attribute_distribution] PASSED [ 64%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_object_distribution] PASSED [ 65%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_event_sharing_group] PASSED [ 65%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_object_attribute_distribution] PASSED [ 66%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_sharing_group] PASSED [ 66%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_event_sharing_group] PASSED [ 67%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_sharing_group] PASSED [ 67%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_attribute_sharing_group] PASSED [ 68%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_attribute_sharing_group] PASSED [ 68%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_object_sharing_group] PASSED [ 69%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_category] PASSED [ 70%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_object_attribute_sharing_group] PASSED [ 70%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_attribute_type] PASSED [ 71%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_attribute_type] PASSED [ 71%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_attribute_category] PASSED [ 72%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_attribute_category] PASSED [ 72%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_type] PASSED [ 73%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_object_type] PASSED [ 73%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_shadow_attributes_blocked_type] PASSED [ 74%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_shadow_attributes_blocked_type] PASSED [ 74%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_non-blocked] PASSED [ 75%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_non-blocked] PASSED [ 75%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_not_allowed_compartment] PASSED [ 76%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_not_allowed_compartment] PASSED [ 76%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_missing_required_tag] PASSED [ 77%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_missing_required_tag] PASSED [ 77%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_missing_required_allowed_tag] PASSED [ 78%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_missing_required_allowed_tag] PASSED [ 78%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_required_taxonomy_blocked_tag] PASSED [ 79%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_required_taxonomy_blocked_tag] PASSED [ 80%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_required_taxonomy_allowed_tag] PASSED [ 80%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_required_taxonomy_allowed_tag] PASSED [ 81%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_galaxy_cluster_blocked_distribution] PASSED [ 81%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_galaxy_cluster_non-blocked_distribution] PASSED [ 82%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_sightings_non-blocked] PASSED [ 82%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_note_distribution] PASSED [ 83%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_opinion_distribution] PASSED [ 83%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_relationship_distribution] PASSED [ 84%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_note_distribution] PASSED [ 84%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_opinion_distribution] PASSED [ 85%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_analyst_relationship_distribution] PASSED [ 85%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_note_distribution] PASSED [ 86%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_opinion_distribution] PASSED [ 86%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_analyst_relationship_distribution] PASSED [ 87%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_notes_non-blocked] PASSED [ 87%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_notes_blocked_distribution] PASSED [ 88%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_opinion_non-blocked] PASSED [ 88%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_opinion_blocked_distribution] PASSED [ 89%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_relationship_non-blocked] PASSED [ 90%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_relationship_blocked_distribution] PASSED [ 90%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_relationship_blocked_related_event_distribution] PASSED [ 91%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_relationship_blocked_related_attribute_distribution] PASSED [ 91%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_relationship_blocked_related_object_distribution] PASSED [ 92%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[filter_analyst_data_for_push_non-blocked] PASSED [ 92%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_distribution] PASSED [ 93%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_report_blocked_distribution] PASSED [ 93%]
test/test_misp_guard.py::TestMispGuard::test_pull_XUserOrgUUID_mismatch[test_event_xuserorguuid-blocked_sharing_group] PASSED [ 94%]
test/test_misp_guard.py::TestMispGuard::test_pull_XUserOrgUUID_mismatch[test_event_xuserorguuid-attribute_blocked_sharing_group] PASSED [ 94%]
test/test_misp_guard.py::TestMispGuard::test_pull_XUserOrgUUID_mismatch[test_event_xuserorguuid-object-attribute_blocked_sharing_group] PASSED [ 95%]
test/test_misp_guard.py::TestMispGuard::test_pull_XUserOrgUUID_all_orgs_server_skips_check PASSED [ 95%]
test/test_misp_guard.py::TestMispGuard::test_pull_XUserOrgUUID_does_not_persist_across_flows PASSED [ 96%]
test/test_misp_guard.py::TestMispGuard::test_no_config_file PASSED       [ 96%]
test/test_misp_guard.py::TestMispGuard::test_invalid_config_file PASSED  [ 97%]
test/test_misp_guard.py::TestMispGuard::test_schema_validation_error_does_not_log_schema PASSED [ 97%]
test/test_misp_guard.py::TestMispGuard::test_allowed_flow_is_logged_with_source PASSED [ 98%]
test/test_misp_guard.py::TestMispGuard::test_blocked_flow_is_logged_with_source PASSED [ 98%]
test/test_misp_guard.py::TestMispGuard::test_shutdown_is_logged PASSED   [ 99%]
test/test_misp_guard.py::TestMispGuard::test_config_reload PASSED        [100%]

======================= 190 passed, 3 warnings in 3.57s ========================
```
