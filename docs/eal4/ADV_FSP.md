# MISP Guard - Functional Specification (ADV_FSP.4)

| | |
|-|-|
| **Document** | Functional Specification (ADV_FSP.4) |
| **TOE** | MISP Guard v2.0 |
| **Document version** | 1.0 (draft) |
| **Date** | 2026-12-23 |
| **Author** | CIRCL - Computer Incident Response Center Luxembourg (developer of the TOE) |

## 1. Introduction

### 1.1. Purpose and Scope

This document is the complete functional specification of MISP Guard v2.0, written to meet the ADV_FSP.4 requirements of CC:2022 Part 3 and their CEM:2022 work units. For every TSF interface (TSFI) it states:

- the purpose of the interface and its method of use;
- every parameter, with its type, allowed values, default and effect;
- every action the TSF performs at the interface, in the order in which the TSF evaluates them, with the SFR element or flow rule it enforces;
- every direct error message, with the condition that produces it and the resulting behaviour.

It also categorises each TSFI (Section 2) and traces every SFR element to the TSFIs (Section 10).

The TSF is implemented in one module, `src/mispguard.py`. Every statement in this document has been checked against that module, against `src/config.schema.json` and against `src/logging.yaml` at the tag `v2.0`. Where a behaviour depends on mitmproxy (outside the TOE), it was established from the source code of mitmproxy 12.1.1 or by running it, as stated in the description of the behaviour; no such behaviour remains unconfirmed.

### 1.2. Related Documents

| Document | Content used here |
|-|-|
| `ST.md` | Security Target. Section 6 holds the SFRs, including the flow rules R1 to R5 of FDP_IFF.1.2 and the rules of FDP_IFF.1.3 to FDP_IFF.1.5 that are referenced throughout this document. |
| `ADV_ARC.md` | Security architecture: secure initialisation, self protection, domain separation, non-bypassability. |
| `ADV_TDS.md` | TOE design: subsystems SS-1 to SS-7 and their modules. |
| `ADV_IMP.md` | Implementation representation. |
| `AGD_PRE.md`, `AGD_OPE.md` | Preparative procedures and operational guidance. |

### 1.3. Conventions

- **Placeholders** in message templates are written between angle brackets, e.g. `<path>`. Everything else in a template is literal text as it appears in the code, including backticks, which are part of several messages.
- **Paths** (`<path>`) are the value of `flow.request.path` as provided by mitmproxy: the path **including the query string**. Every endpoint regular expression in this document is matched against that value.
- **Regular expressions** are reproduced exactly as in the code, Python `re` syntax, matched with `re.match` (anchored at the start). `[\w\-]{36}` matches any 36 characters among letters, digits, `_` and `-`, which is how the TOE matches a UUID; it does not check the UUID structure.
- **Rejection** means that the TSF replaces the response of the flow with an HTTP response with status `403`, body `Forbidden` and header `Content-Type: text/plain`, records an audit record `request blocked: ...` (Section 9) and, at the request stage, the destination is not contacted.
- **Rule set** is the set of content rules of one instance or feed: `taxonomies_rules`, `blocked_distribution_levels`, `blocked_sharing_groups_uuids`, `blocked_attribute_types`, `blocked_attribute_categories`, `blocked_object_types` (Section 7.3).
- **R1 to R5** and **FDP_IFF.1.3/1.4/1.5** refer to the rules of FDP_IFF.1 in `ST.md` Section 6: R1 source, R2 feed endpoint, R3 compartment/destination, R4 endpoint, R5 content.
- **Action identifiers** are unique in the document: `Q` for request stage actions, `S` for response stage actions, `C` for connection actions, `N` for non HTTP actions, `L` for configuration load actions, `B` for start-up actions. They are prefixed with the TSFI number (e.g. `1.1-Q3`).
- **Message identifiers**: the audit records are numbered `I-n` (INFO), `W-n` (WARNING) and `E-n` (ERROR) in Section 9; the rejection reasons are numbered `RSN-n` in Section 3.6. The other sections reference these identifiers.

## 2. TSFI Summary and Categorisation

| TSFI | Interface | Mechanism | Category | Justification |
|-|-|-|-|-|
| **TSFI-1.1** | Instance HTTP flows | mitmproxy `request` and `response` hooks, for requests that do not target a declared feed, including the allowlisted ones. | SFR-enforcing | The TSF decides at this interface whether a request or response between MISP instances is forwarded or rejected, applying R1, R3, R4, R5, FDP_IFF.1.4 and FDP_IFF.1.5 (unparseable messages), and the fail secure behaviour of FPT_FLS.1. Each decision generates audit records (FAU_GEN.1). |
| **TSFI-1.2** | Feed HTTP flows | mitmproxy `request` and `response` hooks, for requests whose host, port and path prefix match a declared feed. | SFR-enforcing | The TSF enforces R1, R2, R5, the manifest sanitisation of FDP_IFF.1.3 and the status code rule of FDP_IFF.1.5 at this interface. |
| **TSFI-1.3** | Upstream connections | mitmproxy `server_connect` hook. | SFR-enforcing | The TSF refuses every upstream connection that is not towards a declared instance at its declared port, a declared feed host and port, or an allowlisted domain (FDP_IFF.1.5). |
| **TSFI-1.4** | Non HTTP traffic | mitmproxy `tcp_start`, `tcp_message`, `udp_start`, `udp_message`, `websocket_start`, `websocket_message` hooks and the mitmproxy options enforced by `enforce_proxy_options`. | SFR-enforcing | The TSF denies any traffic that is not HTTP (FDP_IFF.1.5) and records it (FAU_GEN.1). |
| **TSFI-2** | Configuration file | JSON file named by the `config` option, validated against `config.schema.json`, reloaded by the configuration watcher. | SFR-enforcing | It is the only management interface (FMT_SMF.1). It sets every security attribute used by FDP_IFF.1, with restrictive defaults (FMT_MSA.3). Its validation and the keep-previous-configuration behaviour enforce FPT_FLS.1. |
| **TSFI-3** | Start-up | mitmproxy command line options relevant to the TOE and the files read from the working directory at start-up. | SFR-enforcing | The `config` option and the files read at start-up determine whether the TOE starts at all (FPT_FLS.1: no start without a valid configuration), which configuration is enforced (FMT_MSA.3) and how the audit records are written (FAU_GEN.1). The parameters `-p` and `--certs` are SFR-supporting only: they configure mitmproxy (environment, OE.TLS) and the TSF does not evaluate them. |
| **TSFI-4** | Audit records | Python logging records emitted by the TOE at INFO level and above, written to `./logs/misp-guard.log` and to the standard output. | SFR-enforcing | Output interface through which FAU_GEN.1 is met. |

No TSFI is SFR-non-interfering. The TOE has no network management interface, no user interface and no API other than the above.

The subsystems realising each TSFI are described in `ADV_TDS.md`: TSFI-1.1 and TSFI-1.2 are realised by SS-1 Interception, SS-3 Flow Classification, SS-4 Authorization, SS-5 Message Processing, SS-6 Rule Engine and SS-7 Audit; TSFI-1.3 and TSFI-1.4 by SS-1, SS-2 Configuration Manager (enforced options) and SS-7; TSFI-2 and TSFI-3 by SS-2 and SS-7; TSFI-4 by SS-7.

## 3. TSFI-1.1 Instance HTTP Flows

### 3.1. Purpose

TSFI-1.1 is the interface through which the MISP instances send the HTTP(S) requests of the MISP synchronization protocol (PUSH and PULL) to each other through the TOE, and through which the responses of the destination instance are returned. At this interface the TSF authorises the source, the destination, the compartment relationship and the endpoint, evaluates the content of the messages that convey MISP data against the rule set of the instance the data originates from, and forwards or rejects each request and each response. The allowlisted urls and domains are also handled at this interface.

### 3.2. Method of Use

A MISP instance is configured to use the TOE as its HTTP(S) proxy (MISP settings `Proxy.host`, `Proxy.port`). mitmproxy accepts the connection, terminates TLS, parses the HTTP request and invokes the `request` hook of the TOE; if the request is not rejected, mitmproxy forwards it to the destination, receives the response and invokes the `response` hook. A request is handled by TSFI-1.1 when it does not target a declared feed (Section 4); the feed check is always performed first.

The `response` hook is also invoked by mitmproxy when the `request` hook has set the `403` response itself (`send_response` of mitmproxy 12.1.1 always triggers the response hook). The TSF evaluates that response too (Section 11, note 8).

### 3.3. Parameters

| Parameter | Source | Type / format | Allowed values | Effect |
|-|-|-|-|-|
| Source IP address | `flow.client_conn.peername[0]` | IP address string, as reported by mitmproxy | Any | Resolved to a source instance through the host mapping (R1). Recorded in every `request blocked` / `allowed` record as `<source>`. |
| Destination host | `flow.request.host` | Host name or IP address string | Any | Resolved to a destination instance through the host mapping (R3). Compared with `allowlist.domains` (FDP_IFF.1.4). |
| Destination port | `flow.request.port` | Integer | Any | Compared with the `port` of the destination instance (R3). |
| Method | `flow.request.method` | HTTP method string | Any | Compared with the method of the mediated endpoints (R4). |
| Path | `flow.request.path` | Path including the query string | Any | Matched against the endpoint regular expressions (R4) and used for the message classification (Section 3.5). |
| Url | `flow.request.url` | Full url as rendered by mitmproxy | Any | Compared, as an exact string, with `allowlist.urls` (FDP_IFF.1.4). |
| Request body | `flow.request.content` | Bytes, parsed as JSON where required | Depends on the endpoint (Section 3.5) | Evaluated against R4 (search parameters) and R5 (PUSH content). |
| Request parameters `minimal`, `published` | JSON body of `[POST]/events/index` and `[POST]/galaxy_clusters/restSearch` | JSON object members | Both must be present and equal to `1` | R4. |
| Response header `X-UserOrgUUID` | `flow.response.headers` (case insensitive name) | String | Any | For a PULL event response, adds the requesting organisation check (Section 3.5.3). |
| Response body | `flow.response.content` | Bytes, parsed as JSON where required | Depends on the endpoint | Evaluated against R5 (PULL content). |
| Response status code | `flow.response.status_code` | Integer | Any | Not evaluated for instance flows. |

### 3.4. Actions

#### 3.4.1. Request Stage (`request` hook)

| Id | Action | Rule |
|-|-|-|
| 1.1-Q1 | Look for a declared feed matching the request (Section 4.4, 1.2-Q1). If one matches, the request is handled by TSFI-1.2 and the following actions are not performed. | R2 precedence |
| 1.1-Q2 | Compare `flow.request.url` with `allowlist.urls`; on a match record I-9. Only if it does not match, compare `flow.request.host` with `allowlist.domains`; on a match record I-10. Both comparisons are exact and case sensitive. These comparisons are outside the exception handling of 1.1-Q13; an exception raised here is handled by 1.1-Q14. | FDP_IFF.1.4 |
| 1.1-Q3 | **Allowlisted request**: if the source IP address is not a key of the host mapping, reject with RSN-1. Otherwise record I-7 and I-17 (`request allowed`, with the declared source instance) and forward the request. No other action is performed. If no decision was made, reject with RSN-14 (not expected: the checks either allow or raise; it prevents the hook from returning without a decision, which mitmproxy would treat as forwarding the flow). | R1, FDP_IFF.1.4, FAU_GEN.1 |
| 1.1-Q4 | **Non allowlisted request**: resolve the source instance from the source IP address; if absent, reject with RSN-1. | R1 |
| 1.1-Q5 | Resolve the destination instance from the destination host; if absent, reject with RSN-2. | R3 |
| 1.1-Q6 | Read the `compartment_id` of the source and destination instances, and classify the message by its path (Section 3.5.2). | - |
| 1.1-Q7 | Check that the destination compartment is in `compartments_rules.can_reach[<source compartment>]`; otherwise reject with RSN-4. If the source compartment is not a key of `can_reach`, the lookup fails and the request is rejected with RSN-18. | R3 |
| 1.1-Q8 | Check that the destination port equals the `port` of the destination instance; otherwise reject with RSN-3. | R3 |
| 1.1-Q9 | Check that the method and path match a mediated endpoint (Table 3.5.1, first part). If not, check the conditional endpoints (Table 3.5.1, second part): on a match with the setting disabled or absent in the **destination** instance, record E-13 and continue to 1.1-Q10; on a match with the setting enabled, continue to 1.1-Q11. | R4 |
| 1.1-Q10 | If neither an endpoint nor an enabled conditional endpoint matched, record E-10 and reject with RSN-0. | R4, deny by default |
| 1.1-Q11 | Record I-11 and evaluate the request content according to the classification (Section 3.5.3, request column), in this order: PUSH event; `/events/index` parameters; PUSH galaxy cluster; `/galaxy_clusters/restSearch` parameters; PUSH sightings; PUSH analyst data. The first applicable branch that returns ends the evaluation. A content rule match rejects with the reason of the rule (RSN-30 to RSN-50). | R4, R5 |
| 1.1-Q12 | If the request was not rejected, record I-17 (`request allowed`) and forward it. | FAU_GEN.1 |
| 1.1-Q13 | Any exception raised during 1.1-Q3 to 1.1-Q12 is caught: a `ForbiddenException` is recorded as E-7 with its message and rejects the request with that message as reason; any other exception is recorded as E-7 with the exception text and rejects the request with RSN-18. | FPT_FLS.1 |
| 1.1-Q14 | **Hook level fail closed** (`fail_closed` decorator, applied to every hook of TSFI-1.1 to TSFI-1.4): any exception escaping the hook, i.e. raised outside the handling of 1.1-Q13 (1.1-Q1, 1.1-Q2, or in the rejection itself), is recorded as E-14 and the request is rejected: flow marked `mispguard_blocked`, response `403 Forbidden`, then E-11 with RSN-18 (`unexpected error, rejecting request`). If the rejection raises (e.g. while producing E-11), E-15 is recorded; the `403` response is set before E-11 is produced. | FPT_FLS.1 |

#### 3.4.2. Response Stage (`response` hook)

| Id | Action | Rule |
|-|-|-|
| 1.1-S0 | **Rejected request**: if the TSF rejected the request (any TSFI-1.1 or TSFI-1.2 flow), the response is the `403` set by the TSF; it is forwarded to the client without evaluation and without a further record, the rejection being already recorded. | FAU_GEN.1 |
| 1.1-S1 | Look for a declared feed (as 1.1-Q1); on a match the response is handled by TSFI-1.2. | - |
| 1.1-S2 | Allowlist comparison (as 1.1-Q2, records I-9 / I-10 again). | FDP_IFF.1.4 |
| 1.1-S3 | **Allowlisted**: if the source IP address is not declared, reject with RSN-1; otherwise record I-8 and I-17 (`response allowed`) and forward the response unaltered. If no decision was made, reject with RSN-15 (not expected: the checks either allow or raise; it prevents the hook from returning without a decision, which mitmproxy would treat as forwarding the flow). | R1, FDP_IFF.1.4, FAU_GEN.1 |
| 1.1-S4 | **Non allowlisted**: repeat 1.1-Q4 to 1.1-Q8 (source, destination, classification, compartment, port). The endpoint is not re-evaluated at this stage. If neither check rejects nor allows, reject with RSN-15 (not expected: the checks either allow or raise; it prevents the hook from returning without a decision, which mitmproxy would treat as forwarding the flow). | R1, R3 |
| 1.1-S5 | Evaluate the response content according to the classification (Section 3.5.3, response column), in this order: `[HEAD]` event passthrough; PULL event (`X-UserOrgUUID` handling included); shadow attributes; galaxy cluster view; PULL sightings; PULL analyst data. A rule match rejects the response with the reason of the rule. | R5 |
| 1.1-S6 | If the response was not rejected, and the flow was not rejected earlier by the TSF, record I-17 (`response allowed`) and forward it. | FAU_GEN.1 |
| 1.1-S7 | Exception handling as 1.1-Q13, with RSN-19 for unexpected errors. | FPT_FLS.1 |
| 1.1-S8 | Hook level fail closed as 1.1-Q14 (`response` hook): E-14, response replaced by `403 Forbidden`, then E-11 with RSN-19 (`unexpected error, rejecting response`). | FPT_FLS.1 |

The decision at the response stage replaces the response received from the destination. When the request has reached the destination and the response is rejected, the destination has processed the request (e.g. a PULL request has been answered), but the content does not reach the requesting instance.

### 3.5. Mediated Endpoints and Message Types

#### 3.5.1. Mediated Endpoints

Every request whose method and path do not match one of the rows below is rejected (1.1-Q10). The method must be exactly the one listed.

| # | Method | Path regular expression | Conditional setting (destination instance) |
|-|-|-|-|
| 1 | GET | `^\/servers\/getVersion$` | - |
| 2 | POST | `^\/servers\/postTest$` | - |
| 3 | GET | `^\/users\/view\/me\.json$` | - |
| 4 | POST | `^\/events\/index$` | - |
| 5 | POST | `^\/events\/filterEventIdsForPush$` | - |
| 6 | HEAD | `^\/events\/view\/[\w\-]{36}$` | - |
| 7 | POST | `^\/events\/add.*$` | - |
| 8 | POST | `^\/events\/edit\/[\w\-]{36}.*$` | - |
| 9 | GET | `^\/servers\/getAvailableSyncFilteringRules$` | - |
| 10 | GET | `^\/events\/view.*$` | - |
| 11 | GET | `^\/shadow_attributes\/index.*$` | - |
| 12 | POST | `^\/galaxies/pushCluster$` | - |
| 13 | POST | `^\/galaxy_clusters\/restSearch$` | - |
| 14 | GET | `^\/galaxy_clusters\/view\/[\w\-]{36}$` | - |
| 15 | POST | `^\/analyst_data\/indexMinimal$` | - |
| 16 | GET | `^\/analyst_data\/index\/Note\/uuid\[\]\:[\w\-]{36}.json$` | - |
| 17 | GET | `^\/analyst_data\/index\/Opinion\/uuid\[\]\:[\w\-]{36}.json$` | - |
| 18 | GET | `^\/analyst_data\/index\/Relationship\/uuid\[\]\:[\w\-]{36}.json$` | - |
| 19 | POST | `^\/analyst_data\/filterAnalystDataForPush$` | - |
| 20 | POST | `^\/analyst_data\/pushAnalystData$` | - |
| C1 | POST | `^\/users\/resetauthkey\/me$` | `allow_sync_auth_key_refresh` |
| C2 | POST | `^\/sightings\/restSearch\/event$` | `allow_sightings` |
| C3 | POST | `^\/sightings\/bulkSaveSightings\/[\w\-]{36}$` | `allow_sightings` |
| C4 | POST | `^\/sightings\/filterSightingUuidsForPush\/[\w\-]{36}$` | `allow_sightings` |

Matching notes:
- Rows 7, 8, 10 and 11 end with `.*` and therefore accept any suffix, including a query string. Every other row is anchored with `$`; a query string appended to those paths makes the request not match and it is rejected.
- In rows 16 to 18 the `.` before `json` is not escaped and matches any character.
- Rows 1 to 20 are evaluated before the conditional rows; no path matches both a row of the first part and a conditional row.
- The conditional setting is read from the **destination** instance; an absent setting is treated as `false`.

#### 3.5.2. Message Classification

After the endpoint tables, the TSF classifies the message by substring tests on the path (including the query string). Several flags can be set on one flow; the processing order of 1.1-Q11 and 1.1-S5 then determines the branch applied.

| Path contains | Flags set | Direction |
|-|-|-|
| `/events/view` | `is_event` | PULL |
| `/shadow_attributes/index` | `is_shadow_attributes` | PULL |
| `/events/add` or `/events/edit` | `is_event` | PUSH |
| `/events/index` | `is_event_index` | PUSH |
| `/galaxies/pushCluster` | `is_galaxy` | PUSH |
| `/galaxy_clusters/restSearch` or `/galaxy_clusters/view` | `is_galaxy` | PULL |
| `/sightings/restSearch/event` | `is_sighting` | PULL |
| `/sightings/bulkSaveSightings` | `is_sighting` | PUSH |
| `/analyst_data/indexMinimal` | `is_analyst_data`, `is_analyst_data_minimal_index` | PULL |
| `/analyst_data/index/Note/` | `is_analyst_data`, `is_analyst_note` | PULL |
| `/analyst_data/index/Opinion/` | `is_analyst_data`, `is_analyst_opinion` | PULL |
| `/analyst_data/index/Relationship/` | `is_analyst_data`, `is_analyst_relationship` | PULL |
| `/analyst_data/filterAnalystDataForPush` | `is_analyst_data`, `is_analyst_data_minimal_index` | PUSH |
| `/analyst_data/pushAnalystData` | `is_analyst_data` | PUSH |

The direction determines the **origin of the rule set** (R5): for PUSH flows the rule set of the **source** instance (the instance sending the data), for PULL flows the rule set of the **destination** instance (the instance serving the data). The rules of the receiving instance are not applied. The rule set used for a flow is a per flow copy; the `X-UserOrgUUID` value is only added to that copy.

#### 3.5.3. Processing per Endpoint

| # | Endpoint | Request stage evaluation | Response stage evaluation | Rule set origin |
|-|-|-|-|-|
| 1, 2, 3, 5, 9 | Version, connection test, user, `filterEventIdsForPush`, sync filtering rules | None | None | - |
| 4 | `[POST]/events/index` | Body parsed as JSON; rejected with RSN-10 unless it holds `minimal` equal to `1` and `published` equal to `1`. A body that is not JSON is rejected with RSN-18. | None | - |
| 6 | `[HEAD]/events/view/[UUID]` | None | Passthrough, no evaluation. | - |
| 7, 8 | `[POST]/events/add...`, `[POST]/events/edit/[UUID]...` | The body must be a JSON object with an `Event` member (RSN-5, RSN-6, RSN-7). The event is evaluated with the complete event rules (Section 3.5.4). | None | Source |
| 10 | `[GET]/events/view...` | None | If `flow.request.content` is `None`, rejected with RSN-8. The response body must be a JSON object with an `Event` member (RSN-5, RSN-6, RSN-7). If the response carries `X-UserOrgUUID`, its value is added to the rule set copy. The event is evaluated with the complete event rules. | Destination |
| 11 | `[GET]/shadow_attributes/index...` | None | Body parsed as JSON (RSN-5, RSN-6); it must be a list of objects each with a `ShadowAttribute` member, otherwise RSN-19. Each shadow attribute is evaluated with the attribute rules **without** inheritance of event taxonomies. | Destination |
| 12 | `[POST]/galaxies/pushCluster` | Body parsed as JSON (parse error text as reason, RSN-9); it must be a list of objects each with `GalaxyCluster.distribution`, otherwise RSN-18. Each cluster is evaluated with the galaxy cluster rule. | None | Source |
| 13 | `[POST]/galaxy_clusters/restSearch` | Body parsed as JSON; rejected with RSN-11 unless `minimal` and `published` both equal `1`. A body that is not JSON is rejected with RSN-18. | None | - |
| 14 | `[GET]/galaxy_clusters/view/[UUID]` | None | Body parsed as JSON (RSN-5, RSN-6); it must be an object with `GalaxyCluster.distribution`, otherwise RSN-19. Evaluated with the galaxy cluster rule. | Destination |
| 15, 19 | `indexMinimal`, `filterAnalystDataForPush` | None | None | - |
| 16, 17, 18 | `[GET]/analyst_data/index/[Note\|Opinion\|Relationship]/uuid[]:[UUID].json` | None | Body parsed as JSON (parse error text as reason, RSN-9) and iterated; each element holding `Note`, `Opinion` or `Relationship` is evaluated with the analyst data rules. | Destination |
| 20 | `[POST]/analyst_data/pushAnalystData` | Body parsed as JSON (RSN-9); the object is evaluated as a single element, as for 16 to 18. | None | Source |
| C1 | `[POST]/users/resetauthkey/me` | None | None | - |
| C2 | `[POST]/sightings/restSearch/event` | None | Body must parse as JSON (RSN-9); no rule is evaluated. | - |
| C3 | `[POST]/sightings/bulkSaveSightings/[UUID]` | Body must parse as JSON (RSN-9); no rule is evaluated. | None | - |
| C4 | `[POST]/sightings/filterSightingUuidsForPush/[UUID]` | None | None | - |

#### 3.5.4. Rules per Entity (R5)

The rules are evaluated in the order listed; the first rule that matches raises the rejection with the reason shown. Tag names, taxonomy names, attribute types and categories, object names and sharing group UUIDs are compared case insensitively. Distribution levels are compared as strings (`str(<value>)` against the configured list). The organisation UUID of the `X-UserOrgUUID` check is compared case sensitively.

| Entity | Order of evaluation | Reasons |
|-|-|-|
| **Event** (`Event` member) | (1) each tag in `blocked_tags`; (2) if `required_taxonomies` is not empty: the event must hold `Tag`, and for each required taxonomy a tag `<taxonomy>:...` (allowed one if `allowed_tags[<taxonomy>]` is not empty), and every tag of that taxonomy must be allowed; (3) `distribution` in `blocked_distribution_levels`; (4) each `EventReport` distribution; (5) if `blocked_sharing_groups_uuids` is not empty, `SharingGroup.uuid`; (6) if the rule set copy holds `X-UserOrgUUID` and the event has `SharingGroup`, the requesting organisation check; (7) each event `Note`, `Opinion` (analyst data rule) and `Relationship` (relationship rule); then (8) every `Attribute` with the attribute rules, inheriting the event taxonomies; then (9) every `Object` with the object rules, inheriting the event taxonomies. | RSN-30 to RSN-37, RSN-50, and those of the nested entities |
| **Attribute** (event attribute, object attribute, shadow attribute, related attribute) | (1) `category` in `blocked_attribute_categories`; (2) `type` in `blocked_attribute_types`; (3) `distribution`; (4) each tag in `blocked_tags` (only if `blocked_tags` is not empty); (5) required taxonomies: without inheritance the attribute must hold `Tag` and a (allowed) tag of each required taxonomy; with inheritance only the tags it holds must be allowed; (6) `SharingGroup.uuid` in `blocked_sharing_groups_uuids`; (7) `X-UserOrgUUID` check if applicable; (8) each nested `ShadowAttribute` with the attribute rules (same inheritance); (9) each `Note`, `Opinion`, `Relationship`. | RSN-38 to RSN-45, RSN-37, RSN-50 |
| **Object** | (1) `distribution`; (2) `SharingGroup.uuid`; (3) `X-UserOrgUUID` check if applicable; (4) `name` in `blocked_object_types`; (5) every `Attribute` with the attribute rules (inheritance as the object); (6) each `Note`, `Opinion`, `Relationship`. | RSN-46, RSN-47, RSN-48, RSN-37, RSN-50 |
| **Event report** | `distribution` only. | RSN-35 |
| **Galaxy cluster** | `GalaxyCluster.distribution` only. | RSN-49 |
| **Analyst data: note, opinion** | `distribution` only. | RSN-50 |
| **Analyst data: relationship** | (1) `distribution`; (2) according to `related_object_type`: `Event`: the event level rules (1) to (7) of the event row on `related_object`, **not** its attributes and objects; `Object`: the object rules on `related_object.Object` without inheritance; `Attribute`: the attribute rules on `related_object.Attribute` without inheritance; `GalaxyCluster`: the galaxy cluster rule on `related_object`; `Note`, `Opinion`: the analyst data rule; `Relationship`: the relationship rule, recursively. | RSN-50 and those of the related entity |
| **Sighting** | None. | - |
| **Feed manifest entry** | The event rules (1) to (7) on `{"Event": <entry metadata>}` (Section 4.5). | As for the event |

Absent optional properties (`Tag`, `distribution`, `SharingGroup`, `EventReport`, `Note`, `Opinion`, `Relationship`, `ShadowAttribute`, `Attribute`, `Object`) do not cause a rule to match. Properties read unconditionally must be present, otherwise the message is rejected as unexpected (RSN-18 / RSN-19): `Event.info` (read when the event processing starts), attribute `type` and `category`, object `name` and `Attribute`, tag `name`, `SharingGroup.uuid` when `SharingGroup` is present, `SharingGroup.SharingGroupOrg[].Organisation.uuid` and `SharingGroup.SharingGroupServer[].all_orgs` when the `X-UserOrgUUID` check applies, `GalaxyCluster.distribution`, relationship `related_object_type` and the members of `related_object` used by its branch.

**Requesting organisation check** (`X-UserOrgUUID`): applies only to the response of a PULL of an event (row 10), to the event and to every attribute and object holding `SharingGroup`, including those reached through analyst relationships of that event. The entity is accepted if one `SharingGroupOrg[].Organisation.uuid` equals the header value; otherwise, if one `SharingGroupServer[]` has a truthy `all_orgs`, W-1 is recorded and the entity is accepted; otherwise RSN-37.

### 3.6. Error Messages (Rejection Reasons)

Every rejection at TSFI-1.1 and TSFI-1.2, including those of the hook level fail closed path (1.1-Q14, 1.1-S8, where E-14 precedes E-11), produces the response `403 Forbidden` (body `Forbidden`, `Content-Type: text/plain`) and the record E-11 `request blocked: [<method>]<path> - <reason> - source: <source>` (Section 9), also when the rejection happens at the response stage. When the reason comes from an exception that reaches the exception handling of the hook (1.1-Q13), the record E-7 holding the bare reason or exception text precedes E-11; this is the case for RSN-1 to RSN-4, RSN-10, RSN-11, RSN-18 and RSN-19. The parse reasons (RSN-5 to RSN-9, RSN-12), RSN-13 and the content reasons (RSN-30 to RSN-50) are handled inside the message processing and produce E-11 only. The reasons are:

| Id | Reason (`<reason>`) | Condition | TSFI |
|-|-|-|-|
| RSN-0 | `endpoint not allowed` | Request not matching a mediated endpoint or an enabled conditional endpoint (preceded by E-10, or E-13 then E-10), or feed request not matching an enabled feed endpoint (preceded by E-8, or E-12 then E-8), or feed response in that case (preceded by E-9). | 1.1, 1.2 |
| RSN-1 | `source host <ip> does not exist in instances hosts mapping` | Source IP address is not the `ip` or `host` of a declared instance. | 1.1, 1.2 |
| RSN-2 | `destination host <host> does not exist in instances hosts mapping` | Destination host is not the `ip` or `host` of a declared instance. | 1.1 |
| RSN-3 | `destination port is not allowed` | Destination port differs from the `port` of the destination instance. | 1.1 |
| RSN-4 | `cannot reach compartment` | Destination compartment not listed in `can_reach` of the source compartment. | 1.1 |
| RSN-5 | `empty message body` | Message content is `None` (event, shadow attributes, galaxy cluster view, feed manifest, feed event). | 1.1, 1.2 |
| RSN-6 | `invalid JSON body` | Body is not valid JSON (same messages as RSN-5). | 1.1, 1.2 |
| RSN-7 | ``no `Event` property in request body`` | JSON body of an event (PUSH request, PULL response or feed event response) without the `Event` member. The text says "request body" also for responses. | 1.1, 1.2 |
| RSN-8 | `empty request body` | PULL event response whose request content is `None`. In mitmproxy 12.1.1 a buffered request, including a GET without a body, has the content `b""`; the content is `None` only for a request whose body was streamed (option `stream_large_bodies`) while `store_streamed_bodies` is off. The TOE enforces `stream_large_bodies=None` (TSFI-1.4), so the condition is not reachable in the evaluated configuration. | 1.1 |
| RSN-9 | `<JSON decoder error text>` (e.g. `Expecting value: line 1 column 1 (char 0)`) | Body of `pushCluster`, `bulkSaveSightings`, `pushAnalystData` requests, or of sightings / analyst data PULL responses, is not valid JSON. The text is that of the Python `json` exception. | 1.1 |
| RSN-10 | `{'minimal': 1, 'published': 1} is required for /events/index requests` | `[POST]/events/index` body without `minimal` = `1` and `published` = `1`. | 1.1 |
| RSN-11 | `{'minimal': 1, 'published': 1} is required for /galaxy_clusters/restSearch requests` | Same for `[POST]/galaxy_clusters/restSearch`. | 1.1 |
| RSN-12 | `invalid feed manifest body` | Feed manifest that is valid JSON but not a JSON object. | 1.2 |
| RSN-13 | `unexpected feed response status code <code>` | Feed response status code in the range 201 to 299. | 1.2 |
| RSN-14 | `not allowed, rejecting request` | Allowlisted request for which no check made a decision (fail closed, 1.1-Q3; not expected). | 1.1 |
| RSN-15 | `not allowed, rejecting response` | Response for which no check made a decision (fail closed, 1.1-S3, 1.1-S4; not expected). | 1.1 |
| RSN-16 | `unexpected feed response, rejecting response` | `200` feed response of an allowed endpoint that is neither a manifest, an event, an event signature nor a cache file (fail closed, 1.2-S7; not expected). | 1.2 |
| RSN-18 | `unexpected error, rejecting request` | Any exception other than `ForbiddenException` at the request stage (e.g. missing property, unexpected structure, configuration key absent): preceded by E-7 holding the exception text. Also any exception escaping the `request` hook (1.1-Q14): preceded by E-14. | 1.1, 1.2 |
| RSN-19 | `unexpected error, rejecting response` | Same at the response stage; preceded by E-7, or by E-14 when the exception escapes the `response` hook (1.1-S8). | 1.1, 1.2 |
| RSN-30 | `event has blocked tag: <tag>` | Event tag in `blocked_tags`. | 1.1, 1.2 |
| RSN-31 | `event is missing required taxonomies` | `required_taxonomies` not empty and the event has no `Tag` member. | 1.1, 1.2 |
| RSN-32 | `event is missing required taxonomy: <taxonomy>` | No event tag of a required taxonomy, or, when `allowed_tags[<taxonomy>]` is not empty, no allowed one. | 1.1, 1.2 |
| RSN-33 | `event has a non-allowed tag of required taxonomy <taxonomy>: <tag>` | The event holds an allowed tag of the required taxonomy and also a tag of that taxonomy not in its non-empty `allowed_tags` list. | 1.1, 1.2 |
| RSN-34 | `event has blocked distribution level: <level>` | Event distribution in `blocked_distribution_levels`. | 1.1, 1.2 |
| RSN-35 | `event report has blocked distribution level: <level>` | Event report distribution blocked. | 1.1, 1.2 |
| RSN-36 | `event has blocked sharing group uuid: <uuid>` | Event sharing group UUID in a non-empty `blocked_sharing_groups_uuids`. | 1.1, 1.2 |
| RSN-37 | `user with organisation uuid: <uuid> (X-UserOrgUUID) not in sharing group` | Requesting organisation check failed. | 1.1 |
| RSN-38 | `attribute with a blocked category: <category>` | Attribute category blocked. | 1.1, 1.2 |
| RSN-39 | `attribute with a blocked type: <type>` | Attribute type blocked. | 1.1, 1.2 |
| RSN-40 | `attribute with a blocked distribution level: <level>` | Attribute distribution blocked. | 1.1, 1.2 |
| RSN-41 | `attribute with a blocked tag: <tag>` | Attribute tag in `blocked_tags`. | 1.1, 1.2 |
| RSN-42 | `attribute is missing required taxonomies` | `required_taxonomies` not empty, attribute without `Tag`, evaluated without inheritance. | 1.1, 1.2 |
| RSN-43 | `attribute is missing required taxonomy: <taxonomy>` | Without inheritance, no (allowed) attribute tag of a required taxonomy. | 1.1, 1.2 |
| RSN-44 | `attribute has a non-allowed tag of required taxonomy <taxonomy>: <tag>` | Attribute tag of a required taxonomy not in its non-empty `allowed_tags` list (with or without inheritance). | 1.1, 1.2 |
| RSN-45 | `attribute with a blocked sharing group uuid: <uuid>` | Attribute sharing group UUID blocked. | 1.1, 1.2 |
| RSN-46 | `object with a blocked distribution level: <level>` | Object distribution blocked. | 1.1, 1.2 |
| RSN-47 | `object with a blocked sharing group uuid: <uuid>` | Object sharing group UUID blocked. | 1.1, 1.2 |
| RSN-48 | `object with a blocked type: <name>` | Object `name` in `blocked_object_types`. | 1.1, 1.2 |
| RSN-49 | `galaxy cluster has blocked distribution level: <level>` | Galaxy cluster distribution blocked. | 1.1 |
| RSN-50 | `analyst data has blocked distribution level: <level>` | Note, opinion or relationship distribution blocked. | 1.1, 1.2 |

`<tag>`, `<type>`, `<category>`, `<name>` and `<uuid>` are written with the letter case of the message, not of the configuration. The sharing group rule (`blocked_sharing_groups_uuids`) is not applied to analyst data and event reports, for which MISP does not provide sharing group UUIDs.

## 4. TSFI-1.2 Feed HTTP Flows

### 4.1. Purpose

TSFI-1.2 is the interface through which a declared MISP instance fetches a declared remote MISP format feed through the TOE. The TSF restricts the requests to the feed endpoints, removes from the feed manifest the events that do not satisfy the rule set of the feed, and rejects the feed events that do not satisfy it.

### 4.2. Method of Use

The MISP instance is configured with the feed url and uses the TOE as its proxy; it fetches `<FEED_URL>/manifest.json`, then the event documents. Each request and response passes through the `request` and `response` hooks as for TSFI-1.1. Feeds are not part of a compartment and the allowlists are not consulted for them.

### 4.3. Parameters

| Parameter | Source | Type / format | Effect |
|-|-|-|-|
| Source IP address | `flow.client_conn.peername[0]` | IP string | Must be a declared instance (R1). |
| Destination host, port | `flow.request.host`, `flow.request.port` | String, integer | Compared with the host and port parsed from the feed `url` (R2). |
| Path | `flow.request.path` | Path with query string | Must start with the feed base path followed by `/`; the remainder (relative path) is matched against the feed endpoints (R2). |
| Method | `flow.request.method` | String | Must be `GET` (R2). |
| Response status code | `flow.response.status_code` | Integer | 200: evaluated; 201 to 299: rejected; other: forwarded (FDP_IFF.1.5). |
| Response body | `flow.response.content` | JSON | Manifest: object of event UUID to event metadata. Event: object with an `Event` member (R5, FDP_IFF.1.3). |

### 4.4. Mediated Feed Endpoints

The relative path is `flow.request.path` with the feed base path (the path of the configured `url`, trailing `/` removed) cut from its start.

| Relative path regular expression | Method | Message type | Setting of the feed |
|-|-|-|-|
| `^\/manifest\.json$` | GET | Feed manifest | - |
| `^\/[\w\-]{36}\.json$` | GET | Feed event | - |
| `^\/[\w\-]{36}\.asc$` | GET | Feed event signature | - |
| `^\/hashes\.csv$` | GET | Feed cache | `allow_caching` (absent: `false`) |

All patterns are anchored with `$`; a query string makes the request not match. Any other method or relative path under a declared feed is rejected.

### 4.5. Actions

#### 4.5.1. Request Stage

| Id | Action | Rule |
|-|-|-|
| 1.2-Q1 | Select the first declared feed, in order of decreasing base path length, whose host equals `flow.request.host`, whose port equals `flow.request.port` and such that `flow.request.path` starts with `<base path>/`. A feed whose url has no path matches every path on its host and port. If none matches, the request is handled by TSFI-1.1. | R2 |
| 1.2-Q2 | Resolve the source instance; if absent, reject with RSN-1. | R1 |
| 1.2-Q3 | Match the relative path and method against Table 4.4; the first match determines the message type. | R2 |
| 1.2-Q4 | If no endpoint matched, record E-8 and reject with RSN-0. If the endpoint has a setting that is not `true` in the feed, record E-12, then E-8, and reject with RSN-0. | R2 |
| 1.2-Q5 | Record I-12 and I-17 (`request allowed`); forward the request. No content is evaluated at the request stage. | FAU_GEN.1 |
| 1.2-Q6 | Exception handling as 1.1-Q13, and hook level fail closed as 1.1-Q14 (E-14). | FPT_FLS.1 |

#### 4.5.2. Response Stage

| Id | Action | Rule |
|-|-|-|
| 1.2-S1 | Select the feed and repeat 1.2-Q2 to 1.2-Q3. If the endpoint is not allowed (as 1.2-Q4, E-12 when applicable), record E-9 and reject with RSN-0. | R1, R2 |
| 1.2-S2 | If the status code is between 201 and 299 inclusive, reject with RSN-13. | FDP_IFF.1.5 |
| 1.2-S3 | If the status code is not 200, forward the response unaltered (no INFO record other than I-17). | - |
| 1.2-S4 | Feed event signature: record I-13 and forward unaltered. | - |
| 1.2-S5 | Feed cache: record I-14 and forward unaltered. | - |
| 1.2-S6 | Feed manifest: parse the body (RSN-5, RSN-6, RSN-12). For each entry, evaluate the event rules (1) to (7) of Section 3.5.4 on `{"Event": <metadata>}` with the rule set of the feed. An entry raising a rule match is removed and I-15 is recorded. If at least one entry was removed, record I-16 and replace the response body with the JSON serialisation of the remaining entries; otherwise the body is left unchanged. Any exception other than a rule match rejects the whole response with RSN-19. | R5, FDP_IFF.1.3 |
| 1.2-S7 | Feed event: parse the body (RSN-5, RSN-6, RSN-7) and evaluate it with the complete event rules of Section 3.5.4 and the rule set of the feed. No `X-UserOrgUUID` check is performed for feeds. A `200` response of an allowed endpoint that is none of the kinds of 1.2-S4 to 1.2-S7 is rejected with RSN-16 (not expected: every allowed feed endpoint is of one of these kinds). | R5 |
| 1.2-S8 | If the response was not rejected, and the flow was not rejected earlier by the TSF, record I-17 (`response allowed`) and forward it. | FAU_GEN.1 |
| 1.2-S9 | Exception handling as 1.1-S7, and hook level fail closed as 1.1-S8 (E-14). | FPT_FLS.1 |

### 4.6. Error Messages

The rejection reasons of TSFI-1.2 are those marked `1.2` in Section 3.6: RSN-0, RSN-1, RSN-5, RSN-6, RSN-7, RSN-12, RSN-13, RSN-18, RSN-19 and the content reasons RSN-30 to RSN-50 except RSN-37 and RSN-49. The specific records are E-8, E-9 and E-12 (Section 9). A manifest entry removal is not an error: the manifest is forwarded and I-15 records the reason of the removal.

## 5. TSFI-1.3 Upstream Connections

### 5.1. Purpose

TSFI-1.3 is the interface at which mitmproxy asks the TOE whether it may open a connection towards an upstream server. The TSF refuses any connection whose destination is not authorised, independently of the HTTP processing of TSFI-1.1 and TSFI-1.2 (FDP_IFF.1.5).

### 5.2. Method of Use

mitmproxy invokes the `server_connect` hook before opening each upstream connection, with the destination address it has determined from the client request (for HTTPS, from the `CONNECT` request). The TOE refuses the connection by setting `data.server.error`; mitmproxy then does not open it.

### 5.3. Parameters

| Parameter | Source | Type | Effect |
|-|-|-|-|
| Destination host | `data.server.address[0]` | Host name or IP string | Compared with `allowlist.domains`, the feed hosts and the host mapping. |
| Destination port | `data.server.address[1]` | Integer | Compared with the feed port or the instance `port`. |

### 5.4. Actions

| Id | Action | Rule |
|-|-|-|
| 1.3-C1 | If the host is in `allowlist.domains` (exact match), allow the connection, any port. | FDP_IFF.1.4 |
| 1.3-C2 | If the host and port equal those of a declared feed, allow. | FDP_IFF.1.5 |
| 1.3-C3 | If the host is the `ip` or `host` of a declared instance: allow if the port equals the instance `port`; otherwise record E-5 and refuse (1.3-C4). | FDP_IFF.1.5 |
| 1.3-C4 | Otherwise refuse: set the connection error to `connection not allowed.`. | FDP_IFF.1.5 |
| 1.3-C5 | **Fail closed**: any exception raised by the hook is recorded as E-14 (`<hook>` = `server_connect`) and the connection is refused as in 1.3-C4. | FPT_FLS.1, FDP_IFF.1.5 |

### 5.5. Error Messages

| Message | Condition | Behaviour |
|-|-|-|
| E-5 `destination port <port> for host <host> is not allowed` | Declared instance host with another port. | Connection refused. |
| E-14 `unexpected error in the server_connect hook, rejecting: <exception repr>` | Exception raised by the hook (1.3-C5). | Connection refused. |
| `connection not allowed.` (connection error, not a TOE log record) | Any refused connection. | mitmproxy does not open the connection, logs `server connection to <address> killed before connect: connection not allowed.` (mitmproxy record, not a TOE record) and fails the client request. With mitmproxy 12.1.1 the client receives `502 Bad Gateway` (verified, e.g. `Cannot connect to <host>:<port>: Connection killed: connection not allowed.` for a `CONNECT` to an undeclared port). |

No TOE audit record is generated for a refused connection to an undeclared host (only the mitmproxy record). An exception in the hook refuses the connection (1.3-C5) and is recorded as E-14.

## 6. TSFI-1.4 Non HTTP Traffic

### 6.1. Purpose

TSFI-1.4 covers the traffic that mitmproxy can relay without presenting it to the HTTP hooks: raw TCP, UDP and WebSocket messages, hosts excluded from interception, and HTTP bodies streamed before the hooks evaluate them. The TSF prevents such traffic from being relayed and records any attempt (FDP_IFF.1.5).

### 6.2. Method of Use

The interface is not used deliberately: unmodified MISP instances only use HTTP(S). It is reached when a client sends non HTTP data, or when an administrator sets one of the mitmproxy options below on the command line.

### 6.3. Parameters

| Parameter | Type | Value enforced by the TOE | mitmproxy default | Effect of the enforcement |
|-|-|-|-|-|
| `rawtcp` | bool | `False` | `True` | Data that is not HTTP is not relayed as raw TCP. |
| `websocket` | bool | `False` | `True` | WebSocket upgrades are not supported. |
| `tcp_hosts` | list of patterns | `[]` | `[]` | No host is handled in generic TCP mode. |
| `udp_hosts` | list of patterns | `[]` | `[]` | No host is handled in generic UDP mode. |
| `ignore_hosts` | list of patterns | `[]` | `[]` | No host bypasses the interception. |
| `allow_hosts` | list of patterns | `[]` | `[]` | All hosts are intercepted. |
| `stream_large_bodies` | size or `None` | `None` | `None` | No body is streamed: every request and response body is buffered and evaluated by the hooks before it is forwarded. |
| TCP / UDP / WebSocket flow | mitmproxy flow | - | - | Server address (`<host>:<port>` or `unknown`) and source IP recorded in E-6. |

### 6.4. Actions

| Id | Action | Rule |
|-|-|-|
| 1.4-N1 | At every invocation of the `configure` hook (start-up, any mitmproxy option change, configuration file reload), for each option above that exists in mitmproxy and whose current value differs from the enforced value, record I-2 and set it. If any option was set, the `configure` invocation ends there; mitmproxy invokes `configure` again for the option change, which then loads the configuration. | FDP_IFF.1.5 |
| 1.4-N2 | `tcp_start`, `udp_start`, `websocket_start`: record E-6 with the protocol `TCP`, `UDP` or `WebSocket`. | FDP_IFF.1.5, FAU_GEN.1 |
| 1.4-N3 | `tcp_message`, `udp_message`: replace the content of the last message with empty bytes. `websocket_message`: drop the last message. | FDP_IFF.1.5 |
| 1.4-N4 | **Fail closed**: any exception raised by one of these hooks is recorded as E-14. For `tcp_message` and `udp_message` the content of the last message is then emptied, for `websocket_message` the last message is dropped; for `tcp_start`, `udp_start` and `websocket_start` no further action is taken (these hooks only record). If that action fails, E-15 is recorded. | FPT_FLS.1, FDP_IFF.1.5 |

The hooks of 1.4-N2 and 1.4-N3 are a second line of defence: with the enforced options, mitmproxy parses all traffic as HTTP and these hooks are not expected to be invoked. The flows are not killed (the code comment states that mitmproxy 12.1.1 does not stop a killed TCP, UDP or WebSocket flow).

### 6.5. Error Messages

| Message | Level | Condition | Behaviour |
|-|-|-|-|
| E-6 `request blocked: [<protocol>]<host>:<port> - non HTTP traffic not allowed - source: <source>` | ERROR | TCP, UDP or WebSocket flow started. `<host>:<port>` is `unknown` when the server address is not known. | Message content emptied or dropped. |
| E-14 `unexpected error in the <hook> hook, rejecting: <exception repr>` | ERROR | Exception raised by a TCP, UDP or WebSocket hook (1.4-N4). | Message content emptied or dropped (message hooks); none further (start hooks). |
| E-15 `failed to reject after an error in <hook>: <exception repr>` | ERROR | The action of 1.4-N4 raised an exception. | No further action. |
| I-2 `mitmproxy option <name> set to <value>, <reason>` | INFO | Option overridden. `<value>` is the Python representation: `False`, `[]` or `None`. `<reason>` is `streamed bodies are not inspected` for `stream_large_bodies`, `non HTTP traffic is not allowed` for the other options. | Option set to the enforced value. |

## 7. TSFI-2 Configuration File

### 7.1. Purpose

TSFI-2 is the management interface of the TOE (FMT_SMF.1). It declares the MISP instances, their compartments, rule sets and settings, the compartment relationships, the remote feeds and the allowlists, i.e. every security attribute of the flow policy (FDP_IFF.1.1). It is the only way to change the behaviour of the TSF at run time.

### 7.2. Method of Use

The administrator writes a JSON file (starting from `config.json.dist`) and names it with the mitmproxy option `config` (`--set config=<path>`, TSFI-3). The file is read at start-up and every time mitmproxy invokes the `configure` hook. The directory holding the file is watched; a modification or a move onto the file path whose content differs from the loaded content triggers a reload. The administrator edits the file in place and checks the audit records for I-3 or E-1/E-3 (`AGD_OPE.md`). Access to the file is controlled by the operating system (OE.ACCESS).

### 7.3. Parameters

The schema is `src/config.schema.json` (`$schema` JSON Schema 2020-12). It is applied with `jsonschema.validate` and the format checker of `Draft202012Validator`. Observed validation behaviour with the evaluated jsonschema 4.24.0: the formats `ipv4`, `ipv6`, `hostname`, `uri` and `uuid` are checked. `instances`, `feeds` and `compartments_rules.can_reach` set `additionalProperties: false`: a key not matching `^[a-z0-9_]+$` makes the configuration invalid. `taxonomies_rules` sets `additionalProperties: false` and requires its three members. The other objects (the top level, `allowlist`, `compartments_rules`, each instance and feed) do not restrict their members: undeclared members are accepted and ignored by the TSF (Section 11, note 12).

#### 7.3.1. Top Level

| Key | Type | Required | Constraints | Default | Effect |
|-|-|-|-|-|-|
| `allowlist` | object | yes | - | - | Allowlists (FDP_IFF.1.4). |
| `allowlist.urls` | array of string | yes | items `format: uri` (absolute URI, checked) | - | Exact urls exempted from R3 to R5 (R1 still applies). |
| `allowlist.domains` | array of string | yes | items `format: hostname` (checked) | - | Hosts exempted from R3 to R5 for any path, and allowed as upstream connection destinations for any port (TSFI-1.3). |
| `compartments_rules` | object | yes | - | - | Compartment relationships (R3). |
| `compartments_rules.can_reach` | object | yes | `additionalProperties: false` | - | Map of compartment to reachable compartments. |
| `compartments_rules.can_reach.<compartment>` | array of string | no | key `^[a-z0-9_]+$`; items `^[a-z0-9_]+$` | absent: the compartment reaches nothing (RSN-18) | Compartments that `<compartment>` can reach. A compartment reaches itself only if it lists itself. |
| `instances` | object | yes | `additionalProperties: false` | - | Declared MISP instances. May be empty (then every instance flow is rejected). |
| `instances.<instance_id>` | object | no | key `^[a-z0-9_]+$` | - | One declared instance (subject attributes of FDP_IFF.1.1). |
| `feeds` | object | no | `additionalProperties: false` | none | Declared feeds. |
| `feeds.<feed_id>` | object | no | key `^[a-z0-9_]+$` | - | One declared feed. |
| any other top level member | any | no | none | - | Ignored, except `instances_host_mapping`, which is overwritten by the TSF at load. |

#### 7.3.2. Instance Members (`instances.<instance_id>`)

| Key | Type | Required | Constraints | Default | Effect |
|-|-|-|-|-|-|
| `ip` | string | yes | `oneOf` `format: ipv4` / `format: ipv6` | - | Source and destination identification (R1, R3), upstream connection authorisation (TSFI-1.3). |
| `host` | string | yes | `format: hostname` | - | Destination identification (R3); also accepted as a source identifier if equal to the source address string. |
| `port` | integer | yes | 1 to 65535 | - | Only destination port allowed for this instance (R3, TSFI-1.3). |
| `compartment_id` | string | yes | `^[a-z0-9_]+$` | - | Compartment of the instance (R3). |
| `affiliation` | string | yes | - | - | Informative; not used by the TSF. |
| `allow_sync_auth_key_refresh` | boolean | no | - | `false` | Enables endpoint C1 towards this instance (R4). |
| `allow_sightings` | boolean | no | - | `false` | Enables endpoints C2 to C4 towards this instance (R4). |
| `taxonomies_rules` | object | yes | - | - | Taxonomy rules of the rule set (R5). |
| `taxonomies_rules.required_taxonomies` | array of string | yes | - | - | Taxonomies of which events (and stand-alone attributes) must hold a tag. |
| `taxonomies_rules.allowed_tags` | object | yes | values: arrays of strings | none | Per required taxonomy, the allowed tags. Looked up with the exact (case sensitive) required taxonomy name. |
| `taxonomies_rules.allowed_tags.<taxonomy>` | array of string | no | any key (e.g. `admiralty-scale`), validated through `additionalProperties` | absent or empty: any tag of the taxonomy is allowed | Allowed tags of `<taxonomy>`. |
| `taxonomies_rules.blocked_tags` | array of string | yes | - | - | Tags rejected on events and attributes. |
| `blocked_distribution_levels` | array of string | yes | items in `"0"` to `"5"` | - | Distribution levels rejected on every entity. |
| `blocked_sharing_groups_uuids` | array of string | yes | items `format: uuid` | - | Sharing group UUIDs rejected on events, attributes, objects. |
| `blocked_attribute_types` | array of string | yes | - | - | Attribute types rejected. |
| `blocked_attribute_categories` | array of string | yes | - | - | Attribute categories rejected. |
| `blocked_object_types` | array of string | yes | - | - | Object template names rejected. |

The rule set members are those listed from `taxonomies_rules` to `blocked_object_types`. They are applied to the data the instance sends (PUSH, source) or serves (PULL, destination).

#### 7.3.3. Feed Members (`feeds.<feed_id>`)

| Key | Type | Required | Constraints | Default | Effect |
|-|-|-|-|-|-|
| `type` | string | yes | `misp` | - | Feed format; only `misp` is accepted. Not otherwise used by the TSF. |
| `url` | string | yes | `format: uri` | - | Parsed into host (lower case host name), port (explicit port, else `443` for scheme `https` and `80` for any other scheme) and base path (trailing `/` removed) (R2, TSFI-1.3). |
| `allow_caching` | boolean | no | - | `false` | Enables `[GET]<FEED_URL>/hashes.csv` (R2). |
| `taxonomies_rules` and sub-members, `blocked_distribution_levels`, `blocked_sharing_groups_uuids`, `blocked_attribute_types`, `blocked_attribute_categories`, `blocked_object_types` | as for instances | as for instances | as for instances | as for instances | Rule set of the feed (R5, FDP_IFF.1.3). |

### 7.4. Actions

| Id | Action | Rule |
|-|-|-|
| 2-L1 | Enforce the proxy options (1.4-N1). | FDP_IFF.1.5 |
| 2-L2 | If the `config` option is empty or the file does not exist: at start-up record E-4 and exit with status 1; if a configuration is already loaded, record E-3 and keep it. | FPT_FLS.1 |
| 2-L3 | Read `config.schema.json` from the working directory and the configuration file; parse the configuration as JSON. | - |
| 2-L4 | Validate the configuration against the schema. | FMT_SMF.1, FPT_FLS.1 |
| 2-L5 | Build the host mapping: for each instance, its `host` and its `ip` map to its identifier (a later instance with the same `host` or `ip` overwrites an earlier one). The mapping is stored in the configuration as `instances_host_mapping`. | R1, R3 |
| 2-L6 | Parse each feed `url` (Section 7.3.3) and sort the feeds by decreasing base path length. | R2 |
| 2-L7 | Any failure in 2-L3 to 2-L6: at start-up record E-2 and exit with status 1; on reload record E-1 and keep the previous configuration. A schema violation is reported as `invalid configuration: <message> (at: <path>)`, where `<path>` is the `/` separated path of the invalid value, or `/` for the root. | FPT_FLS.1 |
| 2-L8 | Replace the configuration, then the parsed feeds, store the hash of the file content, and schedule the watcher on the directory of the file (rescheduled if the directory changed). | FMT_SMF.1 |
| 2-L9 | Record I-3, I-4 (the loaded configuration, including the host mapping) and I-5. | FAU_GEN.1 |
| 2-L10 | **Reload**: on a modification event for a path equal to the configuration path, or a move event whose destination is that path, compare the hash of the file content with the stored one; if different, record I-1 and perform 2-L1 to 2-L9. Creation and deletion events are not handled. If the file cannot be read at that moment, record E-17 and keep the previous configuration; the watcher keeps running. The event is received in the thread of the watchdog observer and the reload is run in the event loop of mitmproxy, in which the flows are evaluated, between two hook invocations; if it cannot be scheduled there (event loop closed), record E-18 and keep the previous configuration. | FMT_SMF.1 |
| 2-L11 | **Restrictive defaults**: the optional settings `allow_sync_auth_key_refresh`, `allow_sightings`, `allow_caching` are read with `false` as default; no instance, feed or compartment relationship exists unless declared; the sample `config.json.dist` holds empty allowlists. | FMT_MSA.3 |

### 7.5. Error Messages

| Message | Level | Condition | Behaviour |
|-|-|-|-|
| E-2 `failed to load config file: invalid configuration: <message> (at: <path>)` | ERROR | Schema violation at start-up. | Exit status 1. |
| E-2 `failed to load config file: <error>` | ERROR | Any other failure at start-up: unreadable file or schema, invalid JSON (`<error>` is the Python exception text, e.g. `Expecting value: line 1 column 1 (char 0)`), invalid feed url port. | Exit status 1. |
| E-1 `failed to reload config file, keeping the previous configuration: invalid configuration: <message> (at: <path>)` | ERROR | Schema violation on reload. | Previous configuration kept. |
| E-1 `failed to reload config file, keeping the previous configuration: <error>` | ERROR | Any other failure on reload. | Previous configuration kept. |
| E-3 `config file <path> not found, keeping the previous configuration` | ERROR | `configure` invoked with a missing file while a configuration is loaded. | Previous configuration kept. |
| E-17 `failed to read config file <path>, keeping the previous configuration: <error>` | ERROR | The watcher cannot read the file after a change notification (e.g. replaced or removed at that moment). | Previous configuration kept; the watcher keeps running. |
| E-18 `failed to schedule the reload of the config file, keeping the previous configuration: <error>` | ERROR | The reload cannot be handed over to the event loop of mitmproxy (e.g. the loop is closed while mitmproxy stops). | Previous configuration kept; the watcher keeps running. |
| E-4 ``failed to load config file, use: `--set config=config.json` `` | ERROR | `config` option empty or file missing at start-up. | Exit status 1. |

`exit(1)` raises `SystemExit`, which the mitmproxy hook wrapper (`safecall`, which catches `Exception` only) does not catch: verified with mitmdump 12.1.1, the process terminates with the exit status `1` (missing configuration, invalid JSON, schema violation).

## 8. TSFI-3 Start-up

### 8.1. Purpose

TSFI-3 is the interface through which the administrator starts the TOE: the mitmproxy command line and the files the TOE reads from the working directory at start-up. It determines whether the TSF is loaded, which configuration it enforces and where the audit records are written.

### 8.2. Method of Use

The evaluated start-up command, from the `src/` directory of the installation (`AGD_PRE.md`):

```
$ mitmdump -s mispguard.py -p 8888 --certs *=cert.pem --set config=config.json
```

At import of `mispguard.py` the TOE configures logging from `logging.yaml`; mitmproxy then calls `load` (which declares the `config` option) and `configure` (2-L1 to 2-L9).

### 8.3. Parameters

| Parameter | Type | Allowed values | Default | Effect |
|-|-|-|-|-|
| `-s` / `--scripts` | path | `mispguard.py` | none | Loads the TSF as a mitmproxy addon. Without it mitmproxy runs without the TSF (not the evaluated configuration). |
| `--set config=<path>` | string | Path of a readable configuration file | `""` | Configuration file (TSFI-2). Empty or missing file: E-4, exit 1. Relative paths are resolved against the working directory. |
| `-p` / `--listen-port` | integer | Any free port | mitmproxy default | Listening port. SFR-supporting, not evaluated by the TSF. |
| `--certs <spec>` | string | `*=<pem file>` | mitmproxy generated CA | Certificate and key presented to the instances (OE.TLS). SFR-supporting. |
| `--rawtcp`/`--no-rawtcp`, `--set websocket=`, `--tcp-hosts`, `--set udp_hosts=`, `--ignore-hosts`, `--allow-hosts`, `--set stream_large_bodies=` | various | Any | mitmproxy defaults | Overridden by the TSF at every `configure` (TSFI-1.4, I-2). |
| `-k` / `--ssl-insecure` | bool | Must not be set | `False` | Disables the verification of upstream certificates by mitmproxy. Not evaluated by the TSF; excluded from the evaluated configuration (OE.TLS). |
| `logging.yaml` (working directory) | YAML file | Python `logging.config.dictConfig` schema | Delivered file | Read at import. Defines the handlers, levels and formats of TSFI-4. |
| `config.schema.json` (working directory) | JSON file | Delivered file | - | Read at every load (2-L3). |
| `./logs/` (working directory) | directory | Writable by the TOE user | - | Location of the log file defined in `logging.yaml`. |

The delivered `logging.yaml` defines: formatter `simple` `%(asctime)s - %(name)s - %(levelname)s - %(message)s`; formatter `verbose` `%(asctime)s - %(name)s - %(levelname)s - %(funcName)s:%(lineno)d - %(message)s`; handler `console` (stdout, level DEBUG, `verbose`); handler `file` (`TimedRotatingFileHandler`, level INFO, `simple`, `when: D`, `backupCount: 365`, `./logs/misp-guard.log`); logger `root` at level INFO with both handlers; logger `watchdog` at level WARNING (its records propagate to the root handlers); `disable_existing_loggers: no`.

### 8.4. Actions

| Id | Action | Rule |
|-|-|-|
| 3-B1 | At import: read `logging.yaml` and apply it with `dictConfig`; replace the formatter of every handler then attached to the root logger by a formatter that removes the characters `\r`, `\n`, `\t`, `\x00`-`\x1f` and `\x7f` from the message and its arguments. | FAU_GEN.1 |
| 3-B2 | Create and start the configuration file watcher (directory not yet scheduled). | FMT_SMF.1 |
| 3-B3 | `load`: declare the option `config` (string, default `""`). | - |
| 3-B4 | `configure`: 2-L1 to 2-L9; exit 1 on a missing or invalid configuration. | FPT_FLS.1, FMT_MSA.3 |
| 3-B5 | `done` (shutdown): record I-6 and stop the watcher. | FAU_GEN.1 |
| 3-B6 | `done` while mitmproxy is not exiting (addon unloaded, e.g. `mispguard.py` modified): record E-16 and stop mitmproxy; the proxy no longer accepts connections and must be restarted. | FPT_FLS.1, FDP_IFC.1 |

### 8.5. Error Messages

| Message | Condition | Behaviour |
|-|-|-|
| E-2, E-4 | Missing or invalid configuration, missing `config.schema.json`. | Exit status 1 (Section 7.5). |
| E-16 | Addon unloaded while mitmproxy runs (3-B6). | mitmproxy stops (exit status 0). |
| No TOE message | `logging.yaml` missing or invalid in the working directory, or a dependency missing. | The import of the addon fails. mitmproxy 12.1.1 catches the error in its script loader (`script_error_handler`) and logs it. At start-up, mitmdump 12.1.1 then terminates with the exit status `1` (`Error logged during startup, exiting...`, verified with a missing `logging.yaml`). **While running**, mitmproxy unloads the addon and reloads the script when `mispguard.py` is modified. The addon then writes E-16 and stops mitmproxy, whether the modified script is valid or not: without this, a script that fails to import would leave mitmproxy running without the addon, forwarding every flow (verified with mitmdump 12.1.1 before and after the fix; [AVA.md](AVA.md) Section 2). MISP Guard must be restarted after any modification of `mispguard.py`; the TSF files should not be modifiable by the service account ([AGD_PRE.md](AGD_PRE.md), [AGD_OPE.md](AGD_OPE.md)). |

## 9. TSFI-4 Audit Records

### 9.1. Purpose

TSFI-4 is the output interface through which the TOE provides the audit records required by FAU_GEN.1.

### 9.2. Method of Use

The records are written with the Python logging library by the logger `logging.getLogger(__name__)` of the addon module, through the handlers of `logging.yaml`: to `./logs/misp-guard.log` (INFO and above, rotated daily) and to the standard output. The administrator reads them with operating system tools (`AGD_OPE.md`).

### 9.3. Format

| Field | Content |
|-|-|
| Date and time | `%(asctime)s`: `YYYY-MM-DD HH:MM:SS,mmm`, local time of the host (OE.TIME). |
| Logger | `%(name)s`. Under mitmdump the module is loaded as `__mitmproxy_script__.mispguard`, which is the logger name of the records (verified); the test suite, which imports the module as `src.mispguard`, shows `src.mispguard`. |
| Level | `INFO`, `WARNING` or `ERROR`. |
| Message | One of the templates below, with control characters removed. |

Fields are separated by ` - `. The standard output additionally holds `<function>:<line>` before the message. The JSON of I-4 is written on a single line, since its line breaks are removed. Records at DEBUG level are not emitted, the root logger level being INFO; they are not part of this interface.

`<source>` is the source IP address of the client connection, followed by ` (<instance_id>)` when the source has been resolved to a declared instance during the processing of the flow, or, for a flow that was not classified (allowlisted, or rejected before the classification), when the address is declared in the configuration. `<method>` and `<path>` are the request method and path (with query string).

mitmproxy writes its own records (e.g. `Addon error: ...`, `server connection to ... killed before connect: ...`) through the root logger; they are not TOE records. Verified with mitmdump 12.1.1: the mitmproxy records at INFO and above (e.g. `mitmproxy.proxy.server`, `mitmproxy.addons.script`) are written to the log file by the file handler of `logging.yaml`.

### 9.4. Records

| Id | Level | Template | Emitted when | TSFI |
|-|-|-|-|-|
| I-1 | INFO | `<config path> modified, reloading addon...` | Configuration file content changed (2-L10). | 2 |
| I-2 | INFO | `mitmproxy option <name> set to <value>, <reason>` (`non HTTP traffic is not allowed`, or `streamed bodies are not inspected` for `stream_large_bodies`) | Option overridden (1.4-N1). | 1.4, 3 |
| I-3 | INFO | `configuration loaded` | Successful load or reload. | 2 |
| I-4 | INFO | `<loaded configuration as JSON>` | Immediately after I-3. | 2 |
| I-5 | INFO | `MispGuard initialized` | After I-4, at every successful load **and reload**. | 2, 3 |
| I-6 | INFO | `MispGuard shutting down` | `done` hook. | 3 |
| I-7 | INFO | `request from allowed url - skipping further processing` | Allowlisted request from a declared source forwarded (1.1-Q3). | 1.1 |
| I-8 | INFO | `response from allowed url - skipping further processing` | Allowlisted response forwarded (1.1-S3). | 1.1 |
| I-9 | INFO | `url <url> was allowed by the allowlist` | Url in `allowlist.urls` (request and response stages). | 1.1 |
| I-10 | INFO | `domain <host> was allowed by the allowlist` | Host in `allowlist.domains` and url not in `allowlist.urls`. | 1.1 |
| I-11 | INFO | `received request - [<method>]<path>` | Instance request passed R1, R3, R4, before content evaluation. | 1.1 |
| I-12 | INFO | `received feed request - [<method>]<path>` | Feed request passed R1, R2. | 1.2 |
| I-13 | INFO | `` `<feed_id>` feed event signature response, passthrough`` | Feed signature response 200 forwarded. | 1.2 |
| I-14 | INFO | `` `<feed_id>` feed cache response, passthrough`` | Feed cache response 200 forwarded. | 1.2 |
| I-15 | INFO | ``event <uuid> removed from the `<feed_id>` feed manifest - <reason>`` | Manifest entry removed; `<reason>` is a content reason of Section 3.6. | 1.2 |
| I-16 | INFO | ``<n> of <m> events removed from the `<feed_id>` feed manifest`` | At least one entry removed. | 1.2 |
| I-17 | INFO | `<stage> allowed: [<method>]<path> - source: <source>` | `<stage>` is `request` or `response`; flow forwarded after full evaluation, or allowlisted flow from a declared source, and not rejected earlier by the TSF. | 1.1, 1.2 |
| W-1 | WARNING | ``sharing group server with `all_orgs` flag found, skip X-UserOrgUUID check`` | Requesting organisation check skipped. | 1.1 |
| E-1 | ERROR | `failed to reload config file, keeping the previous configuration: <error>` | Reload failure (Section 7.5). | 2 |
| E-2 | ERROR | `failed to load config file: <error>` | Start-up load failure. | 2, 3 |
| E-3 | ERROR | `config file <path> not found, keeping the previous configuration` | File missing while a configuration is loaded. | 2 |
| E-4 | ERROR | ``failed to load config file, use: `--set config=config.json` `` | No configuration at start-up. | 2, 3 |
| E-5 | ERROR | `destination port <port> for host <host> is not allowed` | Upstream connection refused (1.3-C3). | 1.3 |
| E-6 | ERROR | `request blocked: [<protocol>]<host>:<port> - non HTTP traffic not allowed - source: <source>` | TCP, UDP or WebSocket flow (1.4-N2). | 1.4 |
| E-7 | ERROR | `<reason or exception text>` | Exception caught by the `request` or `response` hook (1.1-Q13, 1.2-Q6); immediately followed by E-11. | 1.1, 1.2 |
| E-8 | ERROR | `rejecting non allowed feed request to <path>` | 1.2-Q4. | 1.2 |
| E-9 | ERROR | `rejecting non allowed feed response from <path>` | 1.2-S1. | 1.2 |
| E-10 | ERROR | `rejecting non allowed request to <path>` | 1.1-Q10. | 1.1 |
| E-11 | ERROR | `request blocked: [<method>]<path> - <reason> - source: <source>` | Every rejection of an HTTP flow, request or response stage; `<reason>` per Section 3.6. | 1.1, 1.2 |
| E-12 | ERROR | ``endpoint <path> is not enabled for the `<feed_id>` feed, set `<setting>: true` to allow it`` | Feed endpoint setting disabled. | 1.2 |
| E-13 | ERROR | ``endpoint <path> is not enabled for instance <instance_id>, set `<setting>: true` to allow it`` | Conditional endpoint setting disabled for the destination instance. | 1.1 |
| E-14 | ERROR | `unexpected error in the <hook> hook, rejecting: <exception repr>` | Exception escaping a hook (`fail_closed`); `<hook>` is `server_connect`, `request`, `response`, `tcp_start`, `tcp_message`, `udp_start`, `udp_message`, `websocket_start` or `websocket_message`; `<exception repr>` is `repr()` of the exception, e.g. `KeyError('urls')`. For the `request` and `response` hooks it is followed by E-11 with RSN-18 / RSN-19; for the other hooks no E-11 is produced. | 1.1, 1.2, 1.3, 1.4 |
| E-15 | ERROR | `failed to reject after an error in <hook>: <exception repr>` | The fail closed action following E-14 raised an exception. | 1.1, 1.2, 1.3, 1.4 |
| E-16 | ERROR | `MispGuard unloaded while mitmproxy is running, stopping mitmproxy; restart MISP Guard to resume the traffic` | mitmproxy unloaded the addon without exiting (modification of `mispguard.py`); mitmproxy is stopped. | 3 |
| E-17 | ERROR | `failed to read config file <path>, keeping the previous configuration: <error>` | The configuration file cannot be read after a change notification. | 2 |
| E-18 | ERROR | `failed to schedule the reload of the config file, keeping the previous configuration: <error>` | The reload cannot be scheduled in the event loop of mitmproxy. | 2 |

### 9.5. Content of the Records

The records contain no event content other than: the paths (which may include UUIDs), the reasons (which may include tag names, taxonomy names, attribute types and categories, object names, distribution levels, sharing group and organisation UUIDs), the exception texts of E-7 and E-1/E-2 (which may include a key name or a JSON parser position), and the loaded configuration (I-4).

## 10. SFR to TSFI Tracing

| SFR element | TSFIs | Actions and messages |
|-|-|-|
| FAU_GEN.1.1 a) start-up and shutdown of the audit functions | TSFI-3, TSFI-4 | 3-B4 (I-5), 3-B5 (I-6). |
| FAU_GEN.1.1 c) configuration load and reload, with content | TSFI-2, TSFI-4 | 2-L9 (I-3, I-4, I-5), 2-L10 (I-1, E-17, E-18), 2-L7 (E-1, E-2), 2-L2 (E-3, E-4). |
| FAU_GEN.1.1 c) flows forwarded | TSFI-1.1, TSFI-1.2, TSFI-4 | 1.1-Q12, 1.1-S6, 1.2-Q5, 1.2-S8 (I-17); allowlisted: 1.1-Q3, 1.1-S3 (I-7, I-8, I-9, I-10, I-17). |
| FAU_GEN.1.1 c) flows rejected with reason | TSFI-1.1, TSFI-1.2, TSFI-1.4, TSFI-4 | E-11 with RSN-n, E-7, E-6. |
| FAU_GEN.1.1 c) feed manifest entries removed | TSFI-1.2, TSFI-4 | 1.2-S6 (I-15, I-16). |
| FAU_GEN.1.1 c) endpoint not enabled, with setting | TSFI-1.1, TSFI-1.2, TSFI-4 | E-12, E-13. |
| FAU_GEN.1.2 | TSFI-4 | Section 9.3 (date, time, level, message), `<source>`, `<method>`, `<path>`, `<reason>`. |
| FDP_IFC.1.1 | TSFI-1.1, TSFI-1.2, TSFI-1.3, TSFI-1.4 | All flows between instances, from feeds, all upstream connections and non HTTP traffic are subject to the policy. |
| FDP_IFF.1.1 | TSFI-2, TSFI-1.1, TSFI-1.2 | Subject attributes from Section 7.3; information attributes are the parameters of Sections 3.3 and 4.3. |
| FDP_IFF.1.2 R1 | TSFI-1.1, TSFI-1.2 | 1.1-Q3, 1.1-Q4, 1.1-S3, 1.1-S4, 1.2-Q2, 1.2-S1 (RSN-1). |
| FDP_IFF.1.2 R2 | TSFI-1.2 | 1.2-Q1, 1.2-Q3, 1.2-Q4, 1.2-S1 (E-8, E-9, E-12, RSN-0). |
| FDP_IFF.1.2 R3 | TSFI-1.1 | 1.1-Q5, 1.1-Q7, 1.1-Q8 (RSN-2, RSN-3, RSN-4). |
| FDP_IFF.1.2 R4 | TSFI-1.1 | 1.1-Q9, 1.1-Q10, 1.1-Q11 (E-10, E-13, RSN-0, RSN-10, RSN-11). |
| FDP_IFF.1.2 R5 | TSFI-1.1, TSFI-1.2 | 1.1-Q11, 1.1-S5, 1.2-S6, 1.2-S7 (RSN-30 to RSN-50). |
| FDP_IFF.1.3 | TSFI-1.2 | 1.2-S6 (I-15, I-16). |
| FDP_IFF.1.4 | TSFI-1.1, TSFI-1.3 | 1.1-Q2, 1.1-Q3, 1.1-S2, 1.1-S3, 1.3-C1. |
| FDP_IFF.1.5 upstream connections | TSFI-1.3 | 1.3-C1 to 1.3-C4 (E-5). |
| FDP_IFF.1.5 feed status 201 to 299 | TSFI-1.2 | 1.2-S2 (RSN-13). |
| FDP_IFF.1.5 unparseable or unevaluable messages | TSFI-1.1, TSFI-1.2 | RSN-5 to RSN-9, RSN-12, RSN-18, RSN-19. |
| FDP_IFF.1.5 non HTTP traffic | TSFI-1.4, TSFI-3 | 1.4-N1 to 1.4-N3 (I-2, E-6). |
| FMT_MSA.3.1 | TSFI-2 | 2-L11. |
| FMT_MSA.3.2 | TSFI-2, TSFI-3 | Section 7.3 (the administrator sets the values in the file named by `config`). |
| FMT_SMF.1.1 | TSFI-2, TSFI-3 | 2-L3 to 2-L10. |
| FPT_FLS.1.1 configuration at start-up | TSFI-2, TSFI-3 | 2-L2, 2-L7, 3-B4 (E-2, E-4, exit 1). |
| FPT_FLS.1.1 configuration at reload | TSFI-2 | 2-L2, 2-L7, 2-L10 (E-1, E-3, E-17, E-18). |
| FPT_FLS.1.1 message failures | TSFI-1.1, TSFI-1.2 | 1.1-Q13, 1.1-S7, 1.2-Q6, 1.2-S9 (E-7, RSN-18, RSN-19); no decision: 1.1-Q3, 1.1-S3, 1.1-S4, 1.2-S7 (RSN-14 to RSN-16). |
| FPT_FLS.1.1 unexpected errors in a hook | TSFI-1.1, TSFI-1.2, TSFI-1.3, TSFI-1.4 | 1.1-Q14, 1.1-S8, 1.3-C5, 1.4-N4 (E-14, E-15). |
| FPT_FLS.1.1 addon unloaded while running | TSFI-3 | 3-B6 (E-16). |

## 11. Notes for the Evaluator

1. **Origin of the rules.** The content rules applied to a PUSH are those of the **source** instance; to a PULL, those of the **destination** instance (the one serving the data); to a feed, those of the feed. The rules of the receiving instance are never applied. `[POST]/events/index` is classified as PUSH by the code although MISP uses it when pulling; this has no effect on the rules, since only its parameters are evaluated.
2. **Endpoint check only at the request stage.** The response stage repeats R1 and R3 but not R4; a response is only reached for a request that passed R4 (or was rejected by the TSF itself, note 8).
3. **`X-UserOrgUUID`.** Only evaluated for the response of `[GET]/events/view...`, only when the serving instance sends the header (MISP setting `Security.user_org_uuid_in_response_header`), only for entities with a `SharingGroup`. The value lives in a per flow copy of the rule set and is never written to the configuration. The organisation UUID comparison is case sensitive. A sharing group server with `all_orgs` skips the check with W-1.
4. **Feed status codes.** Only `200` responses are evaluated; `201` to `299` are rejected (RSN-13); every other status (e.g. `3xx`, `4xx`, `5xx`) is forwarded unaltered. A redirection leads to a new request, evaluated on its own.
5. **Feed precedence.** The feed match is performed before the allowlist and instance processing. A feed declared on the host and port of an instance, or of an allowlisted domain, takes precedence for the paths under its base path.
6. **Allowlisted flows.** They are only checked for R1. They are recorded with I-9 or I-10, I-7 / I-8 and I-17 (`request allowed` / `response allowed`, with the method, the path and the declared source instance).
7. **Two records per exception.** A rejection resulting from an exception caught in the hooks (1.1-Q13) produces E-7 (bare reason or exception text) followed by E-11 (Section 3.6). A content rule rejection produces E-11 only. The allowlist records I-9 / I-10 are emitted at both stages of an allowlisted flow.
8. **Response hook on TSF generated responses.** mitmproxy invokes the `response` hook for the `403` response set by the `request` hook. The flow is marked (`mispguard_blocked`) so that no `response allowed` record is emitted, but the response stage evaluation still runs: a flow rejected for R1/R3 produces a second E-7 and E-11 with the same reason; a rejected feed request produces E-9 and a second E-11; a rejected sightings PULL (C2 with `allow_sightings` disabled) produces a second E-11 with the JSON error text of the `Forbidden` body. The client receives the `403` in all cases.
9. **Enforced proxy options.** The options of Section 6.3 are reset at every `configure` invocation, whatever the command line. Their override is recorded (I-2) and then triggers a second `configure` invocation, which performs the load.
10. **`MispGuard initialized`** (I-5) is emitted at every successful load, including reloads; the start-up is identified by the first I-5 after a process start, or by the absence of a preceding I-1.
11. **Two levels of fail closed.** Exceptions raised during the flow evaluation are handled inside the hooks and recorded as E-7 then E-11 with RSN-18/RSN-19. Exceptions escaping a hook (for example in the feed selection, the allowlist comparisons or the rejection itself) are handled by the `fail_closed` decorator: E-14 is recorded, then, for the `request` and `response` hooks, the flow is rejected (`403`) and E-11 is recorded with the same reasons RSN-18 / RSN-19, so a log review by `request blocked` finds these rejections too; E-14 distinguishes them from E-7 by naming the hook and the exception. For `server_connect` (connection refused) and the TCP, UDP and WebSocket hooks (message emptied or dropped), E-14 is the only record. A `403` set by the `request` hook through this path is again presented to the `response` hook (note 8).
12. **Schema coverage.** Every member read unconditionally by the code is required by the schema, including the members `required_taxonomies`, `allowed_tags` and `blocked_tags` of `taxonomies_rules` (required since v2.0; other members are not accepted in `taxonomies_rules`). Members undeclared by the schema inside an instance, a feed, `allowlist`, `compartments_rules` or at the top level are accepted and ignored. A compartment referenced by an instance `compartment_id` but absent from `can_reach` reaches nothing (RSN-18).
13. **Import failure.** The logging set-up runs at import; a missing `logging.yaml` in the working directory makes the import fail before any TSF code is registered (Section 8.5).
14. **Configuration replacement.** The reload runs in the event loop of mitmproxy, between two hook invocations: the evaluation of a flow by a hook always reads a single configuration. The `request` and `response` hooks of a flow are separate invocations, a reload between them applies the new configuration to the response stage.
15. **Required taxonomy semantics.** With a non-empty `allowed_tags` list, an event whose only tag of the taxonomy is not allowed is rejected with RSN-32 (not RSN-33); RSN-33 is produced when the event holds an allowed tag and also a non-allowed one. The taxonomy prefix comparison is case insensitive, but the `allowed_tags` key is looked up with the exact `required_taxonomies` string.
16. **Analyst relationship to an event** evaluates only the event level rules of the related event, not its attributes and objects. Attributes and objects reached through a relationship are evaluated without inheritance of event taxonomies.
17. **Path matching includes the query string**: anchored endpoints with a query string are rejected; the classification substrings are also searched in the query string, the processing order of Section 3.4 then applies and the result is a stricter evaluation, not a weaker one.
