# MISP Guard - TOE Design (ADV_TDS.1)

| | |
|-|-|
| **Document** | TOE Design (ADV_TDS.1) |
| **Evaluation** | [Common Criteria EAL 2 Evaluation](README.md), document version 1.5 |
| **Target of Evaluation** | MISP Guard v1.5 |
| **Date** | 2026-12-16 |
| **Author** | CIRCL - Computer Incident Response Center Luxembourg (developer of the TOE) |

## 1. Subsystems

The TSF is implemented in a single Python module, `src/mispguard.py`, organised in the following subsystems:

| Subsystem | Implementation | Behaviour | SFRs |
|-|-|-|-|
| **Interception** | mitmproxy hooks of the `MispGuard` class: `load`, `configure`, `server_connect`, `request`, `response`, `tcp_start`, `tcp_message`, `udp_start`, `udp_message`, `websocket_start`, `websocket_message`, `done`; `fail_closed`, `reject_after_error`, `stop_proxy_if_unloaded` | Entry points invoked by mitmproxy. Dispatches each flow to the feed, allowlist or instance processing, catches every exception, and rejects by default; `fail_closed` rejects the flow when an exception escapes a hook; `stop_proxy_if_unloaded` stops mitmproxy when the addon is unloaded while mitmproxy keeps running. | FDP_IFF.1, FPT_FLS.1 |
| **Configuration Manager** | `configure`, `enforce_proxy_options`, `watch_config_dir`, `ConfigWatcher` | Validates and parses the configuration, builds the host to instance mapping and the parsed feeds, keeps the last valid configuration, triggers reloads on file changes (a file that cannot be read on a change keeps the last valid configuration). | FMT_SMF.1, FMT_MSA.3, FPT_FLS.1 |
| **Flow Classification** | `get_feed`, `enrich_feed_flow`, `enrich_flow`, `MISPHTTPFlow`, endpoint tables `allowed_endpoints`, `conditional_endpoints`, `misp_feed_endpoints` | Identifies the feed, the source and destination instances and compartments, and the kind of message (event, galaxy cluster, sighting, analyst data, feed manifest, ...). | FDP_IFF.1 (R1, R2) |
| **Authorization** | `url_is_allowed`, `domain_is_allowed`, `src_instance_is_allowed`, `get_src_instance_id`, `get_dst_instance_id`, `can_reach_compartment`, `can_reach_dst_host_port`, `is_allowed_endpoint`, `is_allowed_conditional_endpoint`, `is_allowed_feed_endpoint` | Evaluates the source, destination, compartment, port and endpoint rules. | FDP_IFF.1 (R1 to R4, FDP_IFF.1.4, FDP_IFF.1.5) |
| **Message Processing** | `process_request`, `process_response`, `process_feed_request`, `process_feed_response`, `process_feed_manifest`, `process_event`, `process_shadow_attributes`, `process_galaxy_clusters`, `process_sightings`, `process_analyst_data`, `get_rules`, `get_feed_rules`, `get_*_from_message` | Parses the message bodies, selects the rule set of the originating instance or feed, sanitizes manifests, and invokes the rule engine. | FDP_IFF.1 (R5, FDP_IFF.1.3), FPT_FLS.1 |
| **Rule Engine** | `check_*` functions | Evaluates the content rules on events, attributes, objects, event reports, galaxy clusters and analyst data, raising `ForbiddenException` on a match. | FDP_IFF.1 (R5) |
| **Audit** | Module level logging set-up, `sanitize_log_input`, `SafeFormatter`, `forbidden`, `forbidden_connection`, `allowed`, `get_source` | Generates the audit records, rejects flows with a `403` response. | FAU_GEN.1 |

## 2. Interactions
1. mitmproxy invokes `load` and `configure` at start-up; the Configuration Manager loads the configuration and schedules the watcher.
2. For each upstream connection, mitmproxy invokes `server_connect`, which uses the configuration to accept or refuse it.
3. For each request, mitmproxy invokes `request`: Flow Classification identifies the flow, Authorization evaluates it, Message Processing evaluates the content with the Rule Engine, and Audit records the decision. A rejection sets a `403` response, which mitmproxy returns without contacting the destination.
4. For each response, mitmproxy invokes `response`, which follows the same sequence on the response content.
5. On a change of the configuration file, `ConfigWatcher` schedules the reload in the event loop of mitmproxy, where the flows are evaluated, and the reload invokes `configure`.
6. At shutdown, mitmproxy invokes `done`, which stops the watcher.

## 3. Decision Flow

<!-- The original figure of this workflow, superseded by the flowchart below, is kept
     at docs/img/filtering-workflow.png. It predates the feed ingestion and the endpoint
     authorization functions introduced in v1.3. -->

```mermaid
flowchart TD
    REQ([HTTP request]) --> FEED{Declared feed?}

    FEED -- yes --> FSRC{Source is a<br/>declared instance?}
    FSRC -- no --> BLOCK
    FSRC -- yes --> FEP{Mediated feed endpoint<br/>and setting enabled?}
    FEP -- no --> BLOCK
    FEP -- yes --> FKIND{Manifest, event,<br/>signature or cache?}
    FKIND -- manifest --> FMAN[Remove the entries of the events<br/>matching a block rule]
    FMAN --> FWD
    FKIND -- event --> RULES
    FKIND -- signature or cache --> FWD

    FEED -- no --> AL{Allowlisted<br/>url or domain?}
    AL -- yes --> ASRC{Source is a<br/>declared instance?}
    ASRC -- no --> BLOCK
    ASRC -- yes --> FWD
    AL -- no --> COMP{Can reach<br/>compartment?}
    COMP -- no --> BLOCK
    COMP -- yes --> HOST{Destination host<br/>and port allowed?}
    HOST -- no --> BLOCK
    HOST -- yes --> EP{Mediated endpoint<br/>and setting enabled?}
    EP -- no --> BLOCK
    EP -- yes --> RULES

    RULES[Check event rules<br/>blocked tags, required taxonomies,<br/>distribution levels, sharing groups] --> ATTR
    ATTR[Check attribute rules<br/>types, categories, blocked tags,<br/>distribution levels, sharing groups] --> OBJ
    OBJ[Check object rules<br/>types, distribution levels,<br/>sharing groups] --> MATCH{Any rule<br/>matched?}
    MATCH -- yes --> BLOCK
    MATCH -- no --> FWD

    BLOCK([403 Forbidden, logged])
    FWD([Forwarded, logged])
```

The feed responses are additionally subject to the status handling of [ADV_FSP.md](ADV_FSP.md) Section 4.4, and the feed requests from an undeclared source are rejected when the flow is classified.
