# MISP Guard - Tests (ATE_COV.1, ATE_FUN.1, ATE_IND.2)

| | |
|-|-|
| **Document** | Tests (ATE_COV.1, ATE_FUN.1, ATE_IND.2) |
| **Evaluation** | [Common Criteria EAL 2 Evaluation](README.md), document version 2.0 |
| **Target of Evaluation** | MISP Guard v2.0 |
| **Date** | 2026-12-22 |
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
All tests pass on the evaluated revision; the complete output is in Section 6. The line coverage of `src/mispguard.py` by the test suite is 96.9 % (minimum 85 %, enforced by the continuous integration).

## 4. Test Coverage (ATE_COV.1)

| TSFI | Behaviour | Tests |
|-|-|-|
| TSFI-1 | Source verification (R1) | `test_pull_unknown_src_host`, `test_feed_request_from_unknown_src_host_is_blocked`, `test_allowed_domain_from_unknown_src_is_blocked`, `test_allowed_url_from_unknown_src_is_blocked`, `test_allowlisted_flow_from_undeclared_source_response`, `test_instances_are_recognised_by_host_name_and_ip_address` |
| TSFI-1 | Destination host and port, upstream connections (R3, FDP_IFF.1.5) | `test_pull_unknown_dst_host`, `test_dst_port_not_allowed`, `test_feed_host_connection_is_allowed`, `test_server_connect_decisions[*]` |
| TSFI-1 | Compartments (R3) | `test_compartment_not_reachable`, `test_rules_pull[pull_event_not_allowed_compartment]`, `test_rules_push[push_*_event_not_allowed_compartment]` |
| TSFI-1 | Mediated endpoints and search parameters (R4) | `test_non_allowed_endpoint_is_blocked`, `test_reject_non_minimal_events_index`, `test_reject_non_minimal_galaxy_clusters_rest_search`, `test_pull_event_head_passthrough`, `test_method_mismatch_on_a_mediated_path_is_blocked[*]`, `test_mediated_endpoint_is_forwarded[*]`, `test_index_requests_require_minimal_and_published[*]` |
| TSFI-1 | Conditional endpoints (R4) | `test_sync_auth_key_refresh_is_allowed_if_enabled`, `test_sync_auth_key_refresh_is_blocked_if_not_enabled`, `test_sync_auth_key_refresh_other_user_is_blocked`, `test_sightings_are_blocked_if_not_enabled[*]`, `test_rules_pull[pull_sightings_non-blocked]`, `test_rules_push[push_sightings_non-blocked]`, `test_sightings_are_allowed_if_enabled[*]` |
| TSFI-1 | Content rules on events, attributes, objects, shadow attributes, event reports (R5) | `test_rules_pull[*]`, `test_rules_push[*]` (blocked tags, required taxonomies, allowed tags, distribution levels, sharing groups, attribute types and categories, object types), `test_untagged_event_is_blocked_if_taxonomies_are_required`, `test_shadow_attributes_required_taxonomies[*]`, `test_event_with_a_non_allowed_tag_of_a_required_taxonomy`, `test_letter_case_insensitive_matching_on_instance_flows[*]` |
| TSFI-1 | Content rules on galaxy clusters and analyst data (R5) | `test_rules_pull[pull_galaxy_*]`, `test_rules_pull[pull_analyst_*]`, `test_rules_push[push_galaxy_cluster_*]`, `test_rules_push[push_analyst_*]`, `test_rules_push[push_new_event_blocked_*_note/opinion/relationship_distribution]`, `test_analyst_relationship_related_object_rules[*]` |
| TSFI-1 | `X-UserOrgUUID` check (R5) | `test_pull_XUserOrgUUID_mismatch[*]`, `test_pull_XUserOrgUUID_all_orgs_server_skips_check`, `test_pull_XUserOrgUUID_does_not_persist_across_flows`, `test_pull_XUserOrgUUID_member_organisation_is_allowed`, `test_pull_XUserOrgUUID_object_attribute_sharing_group[*]` |
| TSFI-1 | Allowlists (FDP_IFF.1.4) | `test_allowed_domain_from_known_src_is_allowed`, `test_allowed_url_from_known_src_is_allowed`, `test_allowlisted_domain_on_another_port_and_path` and the unknown source tests |
| TSFI-1 | Feeds: endpoints, manifest and event filtering, status handling (R2, R5, FDP_IFF.1.3) | `test_feed_*` (39 test cases, including the passthrough of `301`, `302`, `304`, `307`, `308`, `404` and `500` responses, feed urls with a port or the `http` scheme and overlapping feed paths), `test_non_allowed_feed_response_is_blocked`, `test_invalid_feed_manifest_body_is_blocked`, `test_invalid_feed_event_body_is_blocked[*]` |
| TSFI-1 | Unexpected errors escaping a hook (FPT_FLS.1) | `test_unexpected_hook_error_rejects_the_flow[*]`, `test_unexpected_server_connect_error_refuses_the_connection`, `test_fail_closed_on_non_http_message_hooks[*]`, `test_fail_closed_on_websocket_message_hook`, `test_fail_closed_on_non_http_start_hooks[*]`, `test_failure_of_the_fail_secure_action_is_logged` |
| TSFI-1 | Malformed messages (FPT_FLS.1) | `test_pull_event_empty_response_invalid_json`, `test_feed_invalid_manifest_is_blocked`, `test_feed_signature_of_non_event_is_blocked`, `test_feed_non_200_success_response_is_blocked[*]`, `test_unparsable_request_body_is_blocked[*]`, `test_unparsable_response_body_is_blocked[*]`, `test_empty_message_bodies_are_blocked`, `test_malformed_message_is_rejected[*]`, `test_malformed_galaxy_cluster_push_is_rejected[*]` |
| TSFI-2 | Configuration loading, validation and reload (FMT_SMF.1, FPT_FLS.1) | `test_no_config_file[*]`, `test_invalid_config_file`, `test_schema_validation_error_does_not_log_schema`, `test_schema_rejects_incomplete_config[*]`, `test_config_reload`, `test_schema_constraints[*]`, `test_non_json_config_file_at_start_up`, `test_config_reload_is_applied_in_the_event_loop`, `test_config_reload_on_real_file_system_events`, `test_failure_to_schedule_a_reload_is_logged`, `test_config_reload_edge_cases`, `test_config_option_change_and_flow_after_reload` |
| TSFI-3 | Addon unloaded while mitmproxy runs: mitmproxy stopped (FPT_FLS.1) | `test_unloading_the_addon_stops_mitmproxy[*]`, `test_shutdown_is_logged` |
| TSFI-3 | Start-up with and without configuration | `test_no_config_file[*]`, `test_start_up_without_a_tsf_file[*]`, `test_command_line_exit_status_on_invalid_configuration`, `test_command_line_mediates_the_traffic`, and every test through `MispGuard initialized` |
| TSFI-4 | Audit records (FAU_GEN.1) | `test_allowed_flow_is_logged_with_source`, `test_blocked_flow_is_logged_with_source`, `test_allowed_domain_from_known_src_is_allowed` (allowlisted flow), `test_response_to_a_rejected_request_is_not_evaluated` (single record), `test_watchdog_logger_level`, `test_shutdown_is_logged`, `test_control_characters_are_removed_from_the_records[*]`, `test_sanitize_log_input`, `test_logging_configuration`, `test_record_levels`, `test_source_of_undeclared_and_non_http_flows`, `test_dst_port_not_allowed` and `test_compartment_not_reachable` (a single record per rejection), and the log assertions of the other tests |
| TSFI-1, TSFI-3 | Non HTTP traffic and streamed bodies ([ADV_ARC.md](ADV_ARC.md) Section 4) | `test_non_http_proxy_options_are_enforced`, `test_non_http_flow_is_blocked[*]`, `test_websocket_flow_is_blocked`, `test_proxy_option_is_reverted_after_start_up[*]`, `test_command_line_does_not_stream_bodies` |
| — | No flow kept in memory after its processing ([ADV_ARC.md](ADV_ARC.md) Section 5) | `test_flow_checks_do_not_keep_flows_in_memory` |
| — | Consistency of the test data: unique scenario names | `test_scenario_names_are_unique[*]` |

The `--certs` option is a mitmproxy function outside the TOE.

## 5. Independent Testing (ATE_IND.2)
In this developer evaluation the tests were executed by the developer. An independent evaluator can reproduce them with the procedure of Section 2 on the delivered revision.

## 6. Detailed logs of test cases executed

The evidence below was produced by running `pytest -v` from the `src/` directory of the repository, on the evaluated configuration of [ST.md](ST.md) Section 3.1, following Section 2. The local paths of the environment where it was executed have been replaced by a generic path. It has to be regenerated on the commit tagged `v2.0` before the release.

```
============================= test session starts ==============================
platform linux -- Python 3.12.3, pytest-8.4.1, pluggy-1.6.0 -- /home/user/misp-guard/src/.venv/bin/python
rootdir: /home/user/misp-guard/src
plugins: cov-7.1.0, asyncio-1.0.0
asyncio: mode=Mode.STRICT, asyncio_default_fixture_loop_scope=None, asyncio_default_test_loop_scope=function
collecting ... collected 326 items

test/test_misp_guard.py::TestMispGuard::test_reject_non_minimal_events_index PASSED [  0%]
test/test_misp_guard.py::TestMispGuard::test_reject_non_minimal_galaxy_clusters_rest_search PASSED [  0%]
test/test_misp_guard.py::TestMispGuard::test_non_allowed_endpoint_is_blocked PASSED [  0%]
test/test_misp_guard.py::TestMispGuard::test_sync_auth_key_refresh_is_allowed_if_enabled PASSED [  1%]
test/test_misp_guard.py::TestMispGuard::test_sync_auth_key_refresh_is_blocked_if_not_enabled PASSED [  1%]
test/test_misp_guard.py::TestMispGuard::test_sync_auth_key_refresh_other_user_is_blocked PASSED [  1%]
test/test_misp_guard.py::TestMispGuard::test_sightings_are_blocked_if_not_enabled[/sightings/bulkSaveSightings/5e168365-4391-44bd-851a-b48a14c30d77] PASSED [  2%]
test/test_misp_guard.py::TestMispGuard::test_sightings_are_blocked_if_not_enabled[/sightings/restSearch/event] PASSED [  2%]
test/test_misp_guard.py::TestMispGuard::test_sightings_are_blocked_if_not_enabled[/sightings/filterSightingUuidsForPush/5e168365-4391-44bd-851a-b48a14c30d77] PASSED [  2%]
test/test_misp_guard.py::TestMispGuard::test_allowed_domain_from_unknown_src_is_blocked PASSED [  3%]
test/test_misp_guard.py::TestMispGuard::test_allowed_domain_from_known_src_is_allowed PASSED [  3%]
test/test_misp_guard.py::TestMispGuard::test_allowed_url_from_unknown_src_is_blocked PASSED [  3%]
test/test_misp_guard.py::TestMispGuard::test_allowed_url_from_known_src_is_allowed PASSED [  3%]
test/test_misp_guard.py::TestMispGuard::test_pull_event_head_passthrough PASSED [  4%]
test/test_misp_guard.py::TestMispGuard::test_pull_event_empty_response_invalid_json PASSED [  4%]
test/test_misp_guard.py::TestMispGuard::test_pull_unknown_src_host PASSED [  4%]
test/test_misp_guard.py::TestMispGuard::test_pull_unknown_dst_host PASSED [  5%]
test/test_misp_guard.py::TestMispGuard::test_dst_port_not_allowed PASSED [  5%]
test/test_misp_guard.py::TestMispGuard::test_compartment_not_reachable PASSED [  5%]
test/test_misp_guard.py::TestMispGuard::test_non_http_proxy_options_are_enforced PASSED [  6%]
test/test_misp_guard.py::TestMispGuard::test_non_http_flow_is_blocked[TCP-ttcpflow] PASSED [  6%]
test/test_misp_guard.py::TestMispGuard::test_non_http_flow_is_blocked[UDP-tudpflow] PASSED [  6%]
test/test_misp_guard.py::TestMispGuard::test_websocket_flow_is_blocked PASSED [  7%]
test/test_misp_guard.py::TestMispGuard::test_unexpected_hook_error_rejects_the_flow[request] PASSED [  7%]
test/test_misp_guard.py::TestMispGuard::test_unexpected_hook_error_rejects_the_flow[response] PASSED [  7%]
test/test_misp_guard.py::TestMispGuard::test_unexpected_server_connect_error_refuses_the_connection PASSED [  7%]
test/test_misp_guard.py::TestMispGuard::test_schema_rejects_incomplete_config[<lambda>-'urls' is a required property] PASSED [  8%]
test/test_misp_guard.py::TestMispGuard::test_schema_rejects_incomplete_config[<lambda>-'can_reach' is a required property] PASSED [  8%]
test/test_misp_guard.py::TestMispGuard::test_schema_rejects_incomplete_config[<lambda>-'Instance-1' does not match any of the regexes] PASSED [  8%]
test/test_misp_guard.py::TestMispGuard::test_schema_rejects_incomplete_config[<lambda>-is not a 'hostname'] PASSED [  9%]
test/test_misp_guard.py::TestMispGuard::test_schema_rejects_incomplete_config[<lambda>-is not a 'uri'] PASSED [  9%]
test/test_misp_guard.py::TestMispGuard::test_schema_rejects_incomplete_config[<lambda>-'blocked_tags' is a required property] PASSED [  9%]
test/test_misp_guard.py::TestMispGuard::test_schema_rejects_incomplete_config[<lambda>-'allowed_tags' is a required property] PASSED [ 10%]
test/test_misp_guard.py::TestMispGuard::test_unloading_the_addon_stops_mitmproxy[False] PASSED [ 10%]
test/test_misp_guard.py::TestMispGuard::test_unloading_the_addon_stops_mitmproxy[True] PASSED [ 10%]
test/test_misp_guard.py::TestMispGuard::test_response_to_a_rejected_request_is_not_evaluated PASSED [ 11%]
test/test_misp_guard.py::TestMispGuard::test_watchdog_logger_level PASSED [ 11%]
test/test_misp_guard.py::TestMispGuard::test_flow_checks_do_not_keep_flows_in_memory PASSED [ 11%]
test/test_misp_guard.py::TestMispGuard::test_feed_manifest_blocked_events_are_removed PASSED [ 11%]
test/test_misp_guard.py::TestMispGuard::test_feed_manifest_non_blocked_events_are_untouched PASSED [ 12%]
test/test_misp_guard.py::TestMispGuard::test_feed_manifest_required_taxonomies PASSED [ 12%]
test/test_misp_guard.py::TestMispGuard::test_feed_manifest_required_taxonomy_non_allowed_tag PASSED [ 12%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_required_taxonomy_untagged_attribute PASSED [ 13%]
test/test_misp_guard.py::TestMispGuard::test_feed_manifest_required_taxonomy_letter_case[tags0-True] PASSED [ 13%]
test/test_misp_guard.py::TestMispGuard::test_feed_manifest_required_taxonomy_letter_case[tags1-False] PASSED [ 13%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_blocked_attribute_category_letter_case PASSED [ 14%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_attribute_blocked_tag PASSED [ 14%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_attribute_required_taxonomy_non_allowed_tag PASSED [ 14%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_non_blocked PASSED [ 15%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_blocked_attribute_type PASSED [ 15%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_with_object_non_blocked PASSED [ 15%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_with_object_blocked[person-domain-object with a blocked type: person] PASSED [ 15%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_with_object_blocked[domain-ip-email-attribute with a blocked type: email] PASSED [ 16%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_signature_passthrough PASSED [ 16%]
test/test_misp_guard.py::TestMispGuard::test_feed_signature_of_non_event_is_blocked PASSED [ 16%]
test/test_misp_guard.py::TestMispGuard::test_feed_cache_is_blocked_if_not_enabled PASSED [ 17%]
test/test_misp_guard.py::TestMispGuard::test_feed_cache_is_allowed_if_enabled PASSED [ 17%]
test/test_misp_guard.py::TestMispGuard::test_feed_cache_wrong_method_is_blocked PASSED [ 17%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_allowed_endpoint_is_blocked PASSED [ 18%]
test/test_misp_guard.py::TestMispGuard::test_feed_request_from_unknown_src_host_is_blocked PASSED [ 18%]
test/test_misp_guard.py::TestMispGuard::test_feed_request_to_non_feed_path_is_blocked PASSED [ 18%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_response_passthrough[301] PASSED [ 19%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_response_passthrough[302] PASSED [ 19%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_response_passthrough[304] PASSED [ 19%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_response_passthrough[307] PASSED [ 19%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_response_passthrough[308] PASSED [ 20%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_success_response_is_blocked[201] PASSED [ 20%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_success_response_is_blocked[203] PASSED [ 20%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_success_response_is_blocked[206] PASSED [ 21%]
test/test_misp_guard.py::TestMispGuard::test_feed_invalid_manifest_is_blocked PASSED [ 21%]
test/test_misp_guard.py::TestMispGuard::test_feed_host_connection_is_allowed PASSED [ 21%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_event_tags] PASSED [ 22%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_event_attribute_tags] PASSED [ 22%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_attribute_tags] PASSED [ 22%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_event_distribution] PASSED [ 23%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_attribute_distribution] PASSED [ 23%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_distribution] PASSED [ 23%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_attribute_distribution] PASSED [ 23%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_event_sharing_group] PASSED [ 24%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_attribute_sharing_group] PASSED [ 24%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_sharing_group] PASSED [ 24%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_attribute_sharing_group] PASSED [ 25%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_attribute_type] PASSED [ 25%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_attribute_type] PASSED [ 25%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_attribute_category] PASSED [ 26%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_attribute_category] PASSED [ 26%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_type] PASSED [ 26%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_shadow_attributes_blocked_tag] PASSED [ 26%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_shadow_attributes_blocked_distribution] PASSED [ 27%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_shadow_attributes_blocked_sharing_group] PASSED [ 27%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_shadow_attributes_blocked_type] PASSED [ 27%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_shadow_attributes_blocked_category] PASSED [ 28%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_shadow_attributes_blocked_type] PASSED [ 28%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_non-blocked] PASSED [ 28%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_not_allowed_compartment] PASSED [ 29%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_missing_required_taxonomy] PASSED [ 29%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_missing_required_allowed_tag] PASSED [ 29%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_required_taxonomy_blocked_tag] PASSED [ 30%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_required_taxonomy_allowed_tag] PASSED [ 30%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_galaxy_blocked_distribution_level] PASSED [ 30%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_galaxy_non-blocked_distribution_level] PASSED [ 30%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_sightings_non-blocked] PASSED [ 31%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_analyst_note_blocked_distribution_level] PASSED [ 31%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_analyst_opinion_blocked_distribution_level] PASSED [ 31%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_analyst_relationship_blocked_distribution_level] PASSED [ 32%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_analyst_opinion_non-blocked] PASSED [ 32%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_analyst_note_non-blocked] PASSED [ 32%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_analyst_relationship_non-blocked] PASSED [ 33%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[analyst_data_index_minimal_non-blocked] PASSED [ 33%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_event_report_distribution] PASSED [ 33%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_event_tags] PASSED [ 34%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_event_tags] PASSED [ 34%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_tags] PASSED [ 34%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_attribute_tags] PASSED [ 34%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_attribute_tags] PASSED [ 35%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_event_distribution] PASSED [ 35%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_object_attribute_tags] PASSED [ 35%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_distribution] PASSED [ 36%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_event_distribution] PASSED [ 36%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_distribution] PASSED [ 36%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_attribute_distribution] PASSED [ 37%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_attribute_distribution] PASSED [ 37%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_object_distribution] PASSED [ 37%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_event_sharing_group] PASSED [ 38%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_object_attribute_distribution] PASSED [ 38%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_sharing_group] PASSED [ 38%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_event_sharing_group] PASSED [ 38%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_sharing_group] PASSED [ 39%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_attribute_sharing_group] PASSED [ 39%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_attribute_sharing_group] PASSED [ 39%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_object_sharing_group] PASSED [ 40%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_category] PASSED [ 40%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_object_attribute_sharing_group] PASSED [ 40%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_type] PASSED [ 41%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_attribute_type] PASSED [ 41%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_attribute_type] PASSED [ 41%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_object_attribute_type] PASSED [ 42%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_attribute_category] PASSED [ 42%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_attribute_category] PASSED [ 42%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_type] PASSED [ 42%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_object_type] PASSED [ 43%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_shadow_attributes_blocked_type] PASSED [ 43%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_shadow_attributes_blocked_type] PASSED [ 43%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_non-blocked] PASSED [ 44%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_non-blocked] PASSED [ 44%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_not_allowed_compartment] PASSED [ 44%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_not_allowed_compartment] PASSED [ 45%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_missing_required_tag] PASSED [ 45%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_missing_required_tag] PASSED [ 45%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_missing_required_allowed_tag] PASSED [ 46%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_missing_required_allowed_tag] PASSED [ 46%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_required_taxonomy_blocked_tag] PASSED [ 46%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_required_taxonomy_blocked_tag] PASSED [ 46%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_required_taxonomy_allowed_tag] PASSED [ 47%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_required_taxonomy_allowed_tag] PASSED [ 47%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_galaxy_cluster_blocked_distribution] PASSED [ 47%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_galaxy_cluster_non-blocked_distribution] PASSED [ 48%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_sightings_non-blocked] PASSED [ 48%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_note_distribution] PASSED [ 48%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_opinion_distribution] PASSED [ 49%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_relationship_distribution] PASSED [ 49%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_note_distribution] PASSED [ 49%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_opinion_distribution] PASSED [ 50%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_analyst_relationship_distribution] PASSED [ 50%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_note_distribution] PASSED [ 50%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_opinion_distribution] PASSED [ 50%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_analyst_relationship_distribution] PASSED [ 51%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_notes_non-blocked] PASSED [ 51%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_notes_blocked_distribution] PASSED [ 51%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_opinion_non-blocked] PASSED [ 52%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_opinion_blocked_distribution] PASSED [ 52%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_relationship_non-blocked] PASSED [ 52%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_relationship_blocked_distribution] PASSED [ 53%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_relationship_blocked_related_event_distribution] PASSED [ 53%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_relationship_blocked_related_attribute_distribution] PASSED [ 53%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_relationship_blocked_related_object_distribution] PASSED [ 53%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[filter_analyst_data_for_push_non-blocked] PASSED [ 54%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_report_blocked_distribution] PASSED [ 54%]
test/test_misp_guard.py::TestMispGuard::test_pull_XUserOrgUUID_mismatch[test_event_xuserorguuid-blocked_sharing_group] PASSED [ 54%]
test/test_misp_guard.py::TestMispGuard::test_pull_XUserOrgUUID_mismatch[test_event_xuserorguuid-attribute_blocked_sharing_group] PASSED [ 55%]
test/test_misp_guard.py::TestMispGuard::test_pull_XUserOrgUUID_mismatch[test_event_xuserorguuid-object-attribute_blocked_sharing_group] PASSED [ 55%]
test/test_misp_guard.py::TestMispGuard::test_pull_XUserOrgUUID_all_orgs_server_skips_check PASSED [ 55%]
test/test_misp_guard.py::TestMispGuard::test_pull_XUserOrgUUID_does_not_persist_across_flows PASSED [ 56%]
test/test_misp_guard.py::TestMispGuard::test_no_config_file[./test/not-found.json] PASSED [ 56%]
test/test_misp_guard.py::TestMispGuard::test_no_config_file[] PASSED     [ 56%]
test/test_misp_guard.py::TestMispGuard::test_invalid_config_file PASSED  [ 57%]
test/test_misp_guard.py::TestMispGuard::test_schema_validation_error_does_not_log_schema PASSED [ 57%]
test/test_misp_guard.py::TestMispGuard::test_allowed_flow_is_logged_with_source PASSED [ 57%]
test/test_misp_guard.py::TestMispGuard::test_blocked_flow_is_logged_with_source PASSED [ 57%]
test/test_misp_guard.py::TestMispGuard::test_shutdown_is_logged PASSED   [ 58%]
test/test_misp_guard.py::TestMispGuard::test_config_reload PASSED        [ 58%]
test/test_misp_guard.py::TestMispGuard::test_instances_are_recognised_by_host_name_and_ip_address PASSED [ 58%]
test/test_misp_guard.py::TestMispGuard::test_method_mismatch_on_a_mediated_path_is_blocked[GET-/events/add/metadata:1] PASSED [ 59%]
test/test_misp_guard.py::TestMispGuard::test_method_mismatch_on_a_mediated_path_is_blocked[PUT-/events/edit/385283a1-b5e0-4e10-a532-dce11c365a56] PASSED [ 59%]
test/test_misp_guard.py::TestMispGuard::test_method_mismatch_on_a_mediated_path_is_blocked[POST-/events/view/385283a1-b5e0-4e10-a532-dce11c365a56] PASSED [ 59%]
test/test_misp_guard.py::TestMispGuard::test_method_mismatch_on_a_mediated_path_is_blocked[GET-/servers/postTest] PASSED [ 60%]
test/test_misp_guard.py::TestMispGuard::test_method_mismatch_on_a_mediated_path_is_blocked[POST-/galaxy_clusters/view/8faab056-4212-4e80-8b54-b7eadec6b739] PASSED [ 60%]
test/test_misp_guard.py::TestMispGuard::test_mediated_endpoint_is_forwarded[GET-/servers/getVersion-None] PASSED [ 60%]
test/test_misp_guard.py::TestMispGuard::test_mediated_endpoint_is_forwarded[POST-/servers/postTest-body1] PASSED [ 61%]
test/test_misp_guard.py::TestMispGuard::test_mediated_endpoint_is_forwarded[GET-/users/view/me.json-None] PASSED [ 61%]
test/test_misp_guard.py::TestMispGuard::test_mediated_endpoint_is_forwarded[GET-/servers/getAvailableSyncFilteringRules-None] PASSED [ 61%]
test/test_misp_guard.py::TestMispGuard::test_mediated_endpoint_is_forwarded[POST-/events/filterEventIdsForPush-body4] PASSED [ 61%]
test/test_misp_guard.py::TestMispGuard::test_mediated_endpoint_is_forwarded[POST-/events/index-body5] PASSED [ 62%]
test/test_misp_guard.py::TestMispGuard::test_mediated_endpoint_is_forwarded[POST-/galaxy_clusters/restSearch-body6] PASSED [ 62%]
test/test_misp_guard.py::TestMispGuard::test_mediated_endpoint_is_forwarded[HEAD-/events/view/385283a1-b5e0-4e10-a532-dce11c365a56-None] PASSED [ 62%]
test/test_misp_guard.py::TestMispGuard::test_index_requests_require_minimal_and_published[body0-{'minimal': 1, 'published': 1} is required for %s requests-/events/index] PASSED [ 63%]
test/test_misp_guard.py::TestMispGuard::test_index_requests_require_minimal_and_published[body0-{'minimal': 1, 'published': 1} is required for %s requests-/galaxy_clusters/restSearch] PASSED [ 63%]
test/test_misp_guard.py::TestMispGuard::test_index_requests_require_minimal_and_published[body1-{'minimal': 1, 'published': 1} is required for %s requests-/events/index] PASSED [ 63%]
test/test_misp_guard.py::TestMispGuard::test_index_requests_require_minimal_and_published[body1-{'minimal': 1, 'published': 1} is required for %s requests-/galaxy_clusters/restSearch] PASSED [ 64%]
test/test_misp_guard.py::TestMispGuard::test_index_requests_require_minimal_and_published[body2-{'minimal': 1, 'published': 1} is required for %s requests-/events/index] PASSED [ 64%]
test/test_misp_guard.py::TestMispGuard::test_index_requests_require_minimal_and_published[body2-{'minimal': 1, 'published': 1} is required for %s requests-/galaxy_clusters/restSearch] PASSED [ 64%]
test/test_misp_guard.py::TestMispGuard::test_index_requests_require_minimal_and_published[not json-unexpected error, rejecting request-/events/index] PASSED [ 65%]
test/test_misp_guard.py::TestMispGuard::test_index_requests_require_minimal_and_published[not json-unexpected error, rejecting request-/galaxy_clusters/restSearch] PASSED [ 65%]
test/test_misp_guard.py::TestMispGuard::test_sightings_are_allowed_if_enabled[/sightings/filterSightingUuidsForPush/385283a1-b5e0-4e10-a532-dce11c365a56-request_body0] PASSED [ 65%]
test/test_misp_guard.py::TestMispGuard::test_sightings_are_allowed_if_enabled[/sightings/restSearch/event-request_body1] PASSED [ 65%]
test/test_misp_guard.py::TestMispGuard::test_sightings_are_allowed_if_enabled[/sightings/bulkSaveSightings/385283a1-b5e0-4e10-a532-dce11c365a56-request_body2] PASSED [ 66%]
test/test_misp_guard.py::TestMispGuard::test_untagged_event_is_blocked_if_taxonomies_are_required PASSED [ 66%]
test/test_misp_guard.py::TestMispGuard::test_shadow_attributes_required_taxonomies[None-attribute is missing required taxonomies] PASSED [ 66%]
test/test_misp_guard.py::TestMispGuard::test_shadow_attributes_required_taxonomies[tags1-attribute is missing required taxonomy: tlp] PASSED [ 67%]
test/test_misp_guard.py::TestMispGuard::test_shadow_attributes_required_taxonomies[tags2-attribute is missing required taxonomy: tlp] PASSED [ 67%]
test/test_misp_guard.py::TestMispGuard::test_shadow_attributes_required_taxonomies[tags3-attribute has a non-allowed tag of required taxonomy tlp: tlp:amber] PASSED [ 67%]
test/test_misp_guard.py::TestMispGuard::test_shadow_attributes_required_taxonomies[tags4-None] PASSED [ 68%]
test/test_misp_guard.py::TestMispGuard::test_event_with_a_non_allowed_tag_of_a_required_taxonomy PASSED [ 68%]
test/test_misp_guard.py::TestMispGuard::test_analyst_relationship_related_object_rules[GalaxyCluster-<lambda>-galaxy cluster has blocked distribution level: 0-0] PASSED [ 68%]
test/test_misp_guard.py::TestMispGuard::test_analyst_relationship_related_object_rules[GalaxyCluster-<lambda>-galaxy cluster has blocked distribution level: 0-1] PASSED [ 69%]
test/test_misp_guard.py::TestMispGuard::test_analyst_relationship_related_object_rules[Note-<lambda>-analyst data has blocked distribution level: 0-0] PASSED [ 69%]
test/test_misp_guard.py::TestMispGuard::test_analyst_relationship_related_object_rules[Note-<lambda>-analyst data has blocked distribution level: 0-1] PASSED [ 69%]
test/test_misp_guard.py::TestMispGuard::test_analyst_relationship_related_object_rules[Opinion-<lambda>-analyst data has blocked distribution level: 0-0] PASSED [ 69%]
test/test_misp_guard.py::TestMispGuard::test_analyst_relationship_related_object_rules[Opinion-<lambda>-analyst data has blocked distribution level: 0-1] PASSED [ 70%]
test/test_misp_guard.py::TestMispGuard::test_analyst_relationship_related_object_rules[Relationship-<lambda>-galaxy cluster has blocked distribution level: 0-0] PASSED [ 70%]
test/test_misp_guard.py::TestMispGuard::test_analyst_relationship_related_object_rules[Relationship-<lambda>-galaxy cluster has blocked distribution level: 0-1] PASSED [ 70%]
test/test_misp_guard.py::TestMispGuard::test_pull_XUserOrgUUID_member_organisation_is_allowed PASSED [ 71%]
test/test_misp_guard.py::TestMispGuard::test_pull_XUserOrgUUID_object_attribute_sharing_group[87c33ffe-f83c-4eb1-be09-51f767f6fd5a-True] PASSED [ 71%]
test/test_misp_guard.py::TestMispGuard::test_pull_XUserOrgUUID_object_attribute_sharing_group[8b9661a3-8544-4f8d-94be-cd7ebe87e922-False] PASSED [ 71%]
test/test_misp_guard.py::TestMispGuard::test_unparsable_request_body_is_blocked[instance1-comp1.com-/events/add/metadata:1-20.0.0.2-body0-no `Event` property in request body] PASSED [ 72%]
test/test_misp_guard.py::TestMispGuard::test_unparsable_request_body_is_blocked[instance1-comp1.com-/events/add/metadata:1-20.0.0.2-not json-invalid JSON body] PASSED [ 72%]
test/test_misp_guard.py::TestMispGuard::test_unparsable_request_body_is_blocked[instance1-comp1.com-/events/edit/385283a1-b5e0-4e10-a532-dce11c365a56-20.0.0.2--invalid JSON body] PASSED [ 72%]
test/test_misp_guard.py::TestMispGuard::test_unparsable_request_body_is_blocked[instance1-comp1.com-/galaxies/pushCluster-20.0.0.2-not json-Expecting value: line 1 column 1 (char 0)] PASSED [ 73%]
test/test_misp_guard.py::TestMispGuard::test_unparsable_request_body_is_blocked[instance1-comp4.com-/sightings/bulkSaveSightings/385283a1-b5e0-4e10-a532-dce11c365a56-10.0.0.1-not json-Expecting value: line 1 column 1 (char 0)] PASSED [ 73%]
test/test_misp_guard.py::TestMispGuard::test_unparsable_request_body_is_blocked[instance1-comp1.com-/analyst_data/pushAnalystData-20.0.0.2-not json-Expecting value: line 1 column 1 (char 0)] PASSED [ 73%]
test/test_misp_guard.py::TestMispGuard::test_unparsable_response_body_is_blocked[EVENT-not json-invalid JSON body] PASSED [ 73%]
test/test_misp_guard.py::TestMispGuard::test_unparsable_response_body_is_blocked[EVENT-body1-no `Event` property in request body] PASSED [ 74%]
test/test_misp_guard.py::TestMispGuard::test_unparsable_response_body_is_blocked[SHADOW-not json-invalid JSON body] PASSED [ 74%]
test/test_misp_guard.py::TestMispGuard::test_unparsable_response_body_is_blocked[/galaxy_clusters/view/8faab056-4212-4e80-8b54-b7eadec6b739-not json-invalid JSON body] PASSED [ 74%]
test/test_misp_guard.py::TestMispGuard::test_unparsable_response_body_is_blocked[/analyst_data/index/Note/uuid[]:9c0e3e20-b1ea-4473-81d2-845c4399c36d.json-not json-Expecting value: line 1 column 1 (char 0)] PASSED [ 75%]
test/test_misp_guard.py::TestMispGuard::test_empty_message_bodies_are_blocked PASSED [ 75%]
test/test_misp_guard.py::TestMispGuard::test_invalid_feed_manifest_body_is_blocked PASSED [ 75%]
test/test_misp_guard.py::TestMispGuard::test_malformed_message_is_rejected[request-attribute without type] PASSED [ 76%]
test/test_misp_guard.py::TestMispGuard::test_malformed_message_is_rejected[request-attribute without category] PASSED [ 76%]
test/test_misp_guard.py::TestMispGuard::test_malformed_message_is_rejected[request-object without name] PASSED [ 76%]
test/test_misp_guard.py::TestMispGuard::test_malformed_message_is_rejected[request-object without attributes] PASSED [ 76%]
test/test_misp_guard.py::TestMispGuard::test_malformed_message_is_rejected[request-relationship without related_object_type] PASSED [ 77%]
test/test_misp_guard.py::TestMispGuard::test_malformed_message_is_rejected[response-attribute without type] PASSED [ 77%]
test/test_misp_guard.py::TestMispGuard::test_malformed_message_is_rejected[response-attribute without category] PASSED [ 77%]
test/test_misp_guard.py::TestMispGuard::test_malformed_message_is_rejected[response-object without name] PASSED [ 78%]
test/test_misp_guard.py::TestMispGuard::test_malformed_message_is_rejected[response-object without attributes] PASSED [ 78%]
test/test_misp_guard.py::TestMispGuard::test_malformed_message_is_rejected[response-relationship without related_object_type] PASSED [ 78%]
test/test_misp_guard.py::TestMispGuard::test_malformed_galaxy_cluster_push_is_rejected[body0] PASSED [ 79%]
test/test_misp_guard.py::TestMispGuard::test_malformed_galaxy_cluster_push_is_rejected[body1] PASSED [ 79%]
test/test_misp_guard.py::TestMispGuard::test_malformed_galaxy_cluster_push_is_rejected[body2] PASSED [ 79%]
test/test_misp_guard.py::TestMispGuard::test_allowlisted_flow_from_undeclared_source_response PASSED [ 80%]
test/test_misp_guard.py::TestMispGuard::test_allowlisted_domain_on_another_port_and_path PASSED [ 80%]
test/test_misp_guard.py::TestMispGuard::test_feed_url_port_scheme_and_overlapping_paths[feed3.com-8080-/misp/manifest.json-feed_3] PASSED [ 80%]
test/test_misp_guard.py::TestMispGuard::test_feed_url_port_scheme_and_overlapping_paths[feed1.com-443-/doc/misp/feed-osint/manifest.json-feed_1] PASSED [ 80%]
test/test_misp_guard.py::TestMispGuard::test_feed_url_port_scheme_and_overlapping_paths[feed1.com-443-/doc/misp/feed-osint/sub/manifest.json-feed_4] PASSED [ 81%]
test/test_misp_guard.py::TestMispGuard::test_feed_port_is_part_of_the_feed_url PASSED [ 81%]
test/test_misp_guard.py::TestMispGuard::test_non_allowed_feed_response_is_blocked PASSED [ 81%]
test/test_misp_guard.py::TestMispGuard::test_feed_error_response_is_forwarded_unaltered[404] PASSED [ 82%]
test/test_misp_guard.py::TestMispGuard::test_feed_error_response_is_forwarded_unaltered[500] PASSED [ 82%]
test/test_misp_guard.py::TestMispGuard::test_server_connect_decisions[instance1-comp1.com-443-None] PASSED [ 82%]
test/test_misp_guard.py::TestMispGuard::test_server_connect_decisions[10.0.0.1-443-None] PASSED [ 83%]
test/test_misp_guard.py::TestMispGuard::test_server_connect_decisions[instance1-comp1.com-8443-destination port 8443 for host instance1-comp1.com is not allowed] PASSED [ 83%]
test/test_misp_guard.py::TestMispGuard::test_server_connect_decisions[10.0.0.1-80-destination port 80 for host 10.0.0.1 is not allowed] PASSED [ 83%]
test/test_misp_guard.py::TestMispGuard::test_server_connect_decisions[snort-org-site.s3.amazonaws.com-443-None] PASSED [ 84%]
test/test_misp_guard.py::TestMispGuard::test_server_connect_decisions[snort-org-site.s3.amazonaws.com-8080-None] PASSED [ 84%]
test/test_misp_guard.py::TestMispGuard::test_server_connect_decisions[feed1.com-443-None] PASSED [ 84%]
test/test_misp_guard.py::TestMispGuard::test_server_connect_decisions[feed1.com-80-] PASSED [ 84%]
test/test_misp_guard.py::TestMispGuard::test_server_connect_decisions[unknown.example-443-] PASSED [ 85%]
test/test_misp_guard.py::TestMispGuard::test_proxy_option_is_reverted_after_start_up[rawtcp-True] PASSED [ 85%]
test/test_misp_guard.py::TestMispGuard::test_proxy_option_is_reverted_after_start_up[websocket-True] PASSED [ 85%]
test/test_misp_guard.py::TestMispGuard::test_proxy_option_is_reverted_after_start_up[tcp_hosts-value2] PASSED [ 86%]
test/test_misp_guard.py::TestMispGuard::test_proxy_option_is_reverted_after_start_up[udp_hosts-value3] PASSED [ 86%]
test/test_misp_guard.py::TestMispGuard::test_proxy_option_is_reverted_after_start_up[ignore_hosts-value4] PASSED [ 86%]
test/test_misp_guard.py::TestMispGuard::test_proxy_option_is_reverted_after_start_up[allow_hosts-value5] PASSED [ 87%]
test/test_misp_guard.py::TestMispGuard::test_proxy_option_is_reverted_after_start_up[stream_large_bodies-1k] PASSED [ 87%]
test/test_misp_guard.py::TestMispGuard::test_schema_constraints[<lambda>-'Feed-1' does not match any of the regexes] PASSED [ 87%]
test/test_misp_guard.py::TestMispGuard::test_schema_constraints[<lambda>-'Compartment-1' does not match any of the regexes] PASSED [ 88%]
test/test_misp_guard.py::TestMispGuard::test_schema_constraints[<lambda>-'Compartment-2' does not match] PASSED [ 88%]
test/test_misp_guard.py::TestMispGuard::test_schema_constraints[<lambda>-'not a uri' is not a 'uri'] PASSED [ 88%]
test/test_misp_guard.py::TestMispGuard::test_schema_constraints[<lambda>-'csv' is not one of ['misp']] PASSED [ 88%]
test/test_misp_guard.py::TestMispGuard::test_schema_constraints[<lambda>-'domains' is a required property] PASSED [ 89%]
test/test_misp_guard.py::TestMispGuard::test_schema_constraints[<lambda>-'blocked_attribute_types' is a required property] PASSED [ 89%]
test/test_misp_guard.py::TestMispGuard::test_schema_constraints[<lambda>-'blocked_object_types' is a required property] PASSED [ 89%]
test/test_misp_guard.py::TestMispGuard::test_schema_constraints[<lambda>-'required_taxonomies' is a required property] PASSED [ 90%]
test/test_misp_guard.py::TestMispGuard::test_non_json_config_file_at_start_up PASSED [ 90%]
test/test_misp_guard.py::TestMispGuard::test_config_reload_is_applied_in_the_event_loop PASSED [ 90%]
test/test_misp_guard.py::TestMispGuard::test_config_reload_on_real_file_system_events PASSED [ 91%]
test/test_misp_guard.py::TestMispGuard::test_failure_to_schedule_a_reload_is_logged PASSED [ 91%]
test/test_misp_guard.py::TestMispGuard::test_config_reload_edge_cases PASSED [ 91%]
test/test_misp_guard.py::TestMispGuard::test_config_option_change_and_flow_after_reload PASSED [ 92%]
test/test_misp_guard.py::TestMispGuard::test_start_up_without_a_tsf_file[config.schema.json] PASSED [ 92%]
test/test_misp_guard.py::TestMispGuard::test_start_up_without_a_tsf_file[logging.yaml] PASSED [ 92%]
test/test_misp_guard.py::TestMispGuard::test_command_line_exit_status_on_invalid_configuration PASSED [ 92%]
test/test_misp_guard.py::TestMispGuard::test_command_line_mediates_the_traffic PASSED [ 93%]
test/test_misp_guard.py::TestMispGuard::test_command_line_does_not_stream_bodies PASSED [ 93%]
test/test_misp_guard.py::TestMispGuard::test_control_characters_are_removed_from_the_records[path] PASSED [ 93%]
test/test_misp_guard.py::TestMispGuard::test_control_characters_are_removed_from_the_records[tag] PASSED [ 94%]
test/test_misp_guard.py::TestMispGuard::test_sanitize_log_input PASSED   [ 94%]
test/test_misp_guard.py::TestMispGuard::test_logging_configuration PASSED [ 94%]
test/test_misp_guard.py::TestMispGuard::test_source_of_undeclared_and_non_http_flows PASSED [ 95%]
test/test_misp_guard.py::TestMispGuard::test_fail_closed_on_non_http_message_hooks[tcp] PASSED [ 95%]
test/test_misp_guard.py::TestMispGuard::test_fail_closed_on_non_http_message_hooks[udp] PASSED [ 95%]
test/test_misp_guard.py::TestMispGuard::test_fail_closed_on_websocket_message_hook PASSED [ 96%]
test/test_misp_guard.py::TestMispGuard::test_fail_closed_on_non_http_start_hooks[tcp_start] PASSED [ 96%]
test/test_misp_guard.py::TestMispGuard::test_fail_closed_on_non_http_start_hooks[udp_start] PASSED [ 96%]
test/test_misp_guard.py::TestMispGuard::test_fail_closed_on_non_http_start_hooks[websocket_start] PASSED [ 96%]
test/test_misp_guard.py::TestMispGuard::test_failure_of_the_fail_secure_action_is_logged PASSED [ 97%]
test/test_misp_guard.py::TestMispGuard::test_letter_case_insensitive_matching_on_instance_flows[<lambda>-event has blocked tag: TLP:RED] PASSED [ 97%]
test/test_misp_guard.py::TestMispGuard::test_letter_case_insensitive_matching_on_instance_flows[<lambda>-attribute with a blocked type: EMAIL] PASSED [ 97%]
test/test_misp_guard.py::TestMispGuard::test_letter_case_insensitive_matching_on_instance_flows[<lambda>-object with a blocked type: Person] PASSED [ 98%]
test/test_misp_guard.py::TestMispGuard::test_letter_case_insensitive_matching_on_instance_flows[<lambda>-event has blocked sharing group uuid: B9E656BA-B9C0-4506-83ED-7B54B43A57CB] PASSED [ 98%]
test/test_misp_guard.py::TestMispGuard::test_record_levels PASSED        [ 98%]
test/test_misp_guard.py::TestMispGuard::test_invalid_feed_event_body_is_blocked[{"event": {}}-no `Event` property in request body] PASSED [ 99%]
test/test_misp_guard.py::TestMispGuard::test_invalid_feed_event_body_is_blocked[-invalid JSON body] PASSED [ 99%]
test/test_misp_guard.py::TestMispGuard::test_scenario_names_are_unique[load_pull_scenarios] PASSED [ 99%]
test/test_misp_guard.py::TestMispGuard::test_scenario_names_are_unique[load_push_scenarios] PASSED [100%]

=============================== warnings summary ===============================
.venv/lib/python3.12/site-packages/pyasn1/codec/ber/encoder.py:952
  /home/user/misp-guard/src/.venv/lib/python3.12/site-packages/pyasn1/codec/ber/encoder.py:952: DeprecationWarning: tagMap is deprecated. Please use TAG_MAP instead.
    warnings.warn(f"{attr} is deprecated. Please use {newAttr} instead.", DeprecationWarning)

.venv/lib/python3.12/site-packages/pyasn1/codec/ber/encoder.py:952
  /home/user/misp-guard/src/.venv/lib/python3.12/site-packages/pyasn1/codec/ber/encoder.py:952: DeprecationWarning: typeMap is deprecated. Please use TYPE_MAP instead.
    warnings.warn(f"{attr} is deprecated. Please use {newAttr} instead.", DeprecationWarning)

.venv/lib/python3.12/site-packages/passlib/utils/__init__.py:854
  /home/user/misp-guard/src/.venv/lib/python3.12/site-packages/passlib/utils/__init__.py:854: DeprecationWarning: 'crypt' is deprecated and slated for removal in Python 3.13
    from crypt import crypt as _crypt

-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
======================= 326 passed, 3 warnings in 12.44s =======================
```
