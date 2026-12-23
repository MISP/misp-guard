# MISP Guard - Vulnerability Assessment (AVA_VAN.2)

| | |
|-|-|
| **Document** | Vulnerability Assessment (AVA_VAN.2) |
| **Evaluation** | [Common Criteria EAL 2 Evaluation](README.md), document version 2.0 |
| **Target of Evaluation** | MISP Guard v2.0 |
| **Date** | 2026-12-22 |
| **Author** | CIRCL - Computer Incident Response Center Luxembourg (developer of the TOE) |

## 1. Third Party Assessment
**Zigrin Security** conducted a white-box vulnerability assessment of the MISP Guard addon, commissioned by the developer. At EAL 2, the vulnerability analysis (AVA_VAN.2) is an evaluator activity; in this developer evaluation it is covered by this third party assessment.

The analysis was guided by the TOE specifications and covered the architecture and security functions, with special attention to the external interfaces. It focused on: bypassing the MISP Guard filters; leakage of sensitive data; compromise of the integrity of the processed data; harm to the users or organisations using the platforms; access to internal network assets by unauthorized persons; exfiltration of confidential information by unprivileged users; spoofing of users; and other attacks on confidentiality, integrity or availability.

| Severity | Score | ID | Description |
|-|-|-|-|
| Medium | 6.3 | ID 001 | Log Injection |
| Medium | 6.3 | ID 002 | Compartment rules port bypass |
| Medium | 4.8 | ID 003 | Sensitive Data Exposure Through Application Logs |
| Low | 2.3 |  ID 005 | Blocked Distribution Levels Filter Bypass |
| Informational | 2.3 | ID 004 | Filter Bypass Using Different Letter Case |
| Informational | 0.0 | ID 006 | Allowlist filter bypass |
| Informational | 0.0 | ID 007 | Insecure installation instructions |

All the findings were fixed in version [v1.2](https://github.com/MISP/misp-guard/releases/tag/v1.2), except ID 004 which was only partially fixed: attribute categories and the required taxonomies were still matched case sensitively. Its fix was completed in v1.4. The complete report can be provided upon request.

## 2. Developer Reviews
The review of revision 1.3 of the evaluation document against the code identified the following issues, fixed in v1.4:

| Severity | Description | Fix |
|-|-|-|
| Medium | Feed responses with a successful status code other than 200 (e.g. 203, 206) were forwarded without being filtered, allowing a feed host to bypass the filtering rules. | [#24](https://github.com/MISP/misp-guard/pull/24) |
| Low | An event holding an allowed and a non-allowed tag of a required taxonomy (e.g. `tlp:clear` and `tlp:amber`) was forwarded, as the allowed tags check passed on the first allowed tag. | [#23](https://github.com/MISP/misp-guard/pull/23) |
| Low | Attribute categories and the tags of the required taxonomies were matched case sensitively (completion of ID 004). | [#27](https://github.com/MISP/misp-guard/pull/27) |
| Informational | Sightings were forwarded without inspection, while the evaluation document stated they were inspected. They are now only synchronized towards the instances where it has been explicitly enabled. | [#29](https://github.com/MISP/misp-guard/pull/29) |
| Informational | Feed events holding objects, event reports or analyst data were always rejected, as their missing distribution level caused an error. The issue failed closed. | [#25](https://github.com/MISP/misp-guard/pull/25) |
| Informational | An invalid configuration file loaded while running was applied before being validated. The issue failed closed. | [#28](https://github.com/MISP/misp-guard/pull/28) |

The following issue was fixed after v1.4 and is included in v2.0:

| Severity | Description | Fix |
|-|-|-|
| Low | The `X-UserOrgUUID` value received in a response could be kept in the shared rules and applied to later flows. It is now scoped to the flow it was received in. | [#35](https://github.com/MISP/misp-guard/pull/35) |
| Low | The compartment and destination port checks were cached by flow (`functools.lru_cache`), keeping up to 128 processed flows, with their message bodies, referenced in memory. The cache was removed. | v2.0 |
| Informational | A configuration rejected by the schema was logged together with the schema. Only the validation message and the path of the invalid value are now logged. | v2.0 |
| Informational | The compartment and destination port rejections produced two `request blocked` records, the first one without source. They now produce a single record with the reason and the source. | v2.0 |
| High | An exception escaping a flow hook was handled by mitmproxy, which logs it and lets the flow continue: the flow was forwarded without evaluation. A configuration accepted by the schema without `allowlist.urls` or `allowlist.domains` raised such an exception for every request, so every request, including to non mediated endpoints, was forwarded (verified with mitmproxy 12.1.1). Every flow hook is now wrapped by `fail_closed()`, which rejects the flow on any unexpected exception, and the schema requires the keys the TSF relies on and rejects identifiers it would not validate. | v2.0 |
| Medium | Non HTTP traffic was relayed without evaluation: with the default mitmproxy options, raw bytes sent inside a `CONNECT` tunnel to a declared instance (or sent first by that instance) were forwarded in both directions without being presented to the addon and without any MISP Guard record, a channel between two declared instances bypassing every content rule. The TOE now enforces the mitmproxy options that keep all the traffic in the HTTP parser, and records and drops any TCP, UDP or WebSocket flow ([ADV_ARC.md](ADV_ARC.md) Section 4). | v2.0 |
| Medium | With the mitmproxy option `stream_large_bodies` set, request and response bodies above the threshold were relayed while they arrived, and the addon only evaluated them once they had been sent, with an empty content: a PUSH event or a PULL response carrying a blocked tag was delivered, and recorded as `request blocked` with the reason `empty message body`. The TOE now enforces `stream_large_bodies=None`, so every body is buffered and evaluated before it is forwarded ([ADV_ARC.md](ADV_ARC.md) Section 4). | v2.0 |
| High | When `mispguard.py` was modified while MISP Guard ran (e.g. by `git pull` without stopping the service), mitmproxy unloaded the addon and reloaded the script; a version that failed to import left mitmproxy running without the addon, forwarding every flow (verified with mitmproxy 12.1.1). MISP Guard now stops mitmproxy when it is unloaded while mitmproxy keeps running ([ADV_FSP.md](ADV_FSP.md) TSFI-3, [AGD_OPE.md](AGD_OPE.md) Section 3.1). | v2.0 |
| Low | An error while reading the configuration file after a change notification (e.g. the file replaced at that moment) ended the watchdog thread: later changes of the configuration were silently not applied. The error is now recorded and the watcher keeps running. | v2.0 |
| Low | The configuration reload ran in the thread of the watchdog observer, concurrently with the evaluation of the flows, and replaced the configuration and the parsed feeds in two assignments: a flow evaluated during a reload could read values of both configurations. No resulting bypass was identified. The reload now runs in the event loop of mitmproxy, between two hook invocations. | v2.0 |
| Informational | The dependencies were not pinned and the continuous integration tested Python versions not supported by the evaluated mitmproxy version. `src/requirements.txt` now locks all the dependencies with their hashes and the continuous integration runs on Python 3.12 and 3.13. | v2.0 |

The review of revision 1.4 of the evaluation document identified statements that did not match the code: galaxy clusters and analyst data were described as evaluated against every rule while only their distribution level is evaluated; the `[POST]/sightings/filterSightingUuidsForPush/[UUID]` endpoint was not listed; configuration changes were described as logged per attribute while the full loaded configuration is logged; log review scripts were mentioned that do not exist; access controls enforced by the operating system were described as TOE functions. These statements are corrected in this revision.

## 3. Residual Risks
The following properties of the TOE are known and accepted; they are mitigated by the environment or by the configuration:

| Residual risk | Mitigation |
|-|-|
| The metadata returned by the index and negotiation endpoints (`/events/index` minimal results, `/events/filterEventIdsForPush`, `/servers/getAvailableSyncFilteringRules`, `/users/view/me.json`, `/analyst_data/indexMinimal`) is forwarded without content evaluation; it discloses identifiers, timestamps and, for the filtering rules endpoint, the names of the tags and organisations available on the remote instance. | The searches are restricted to `minimal` and `published` results. The event content is evaluated when the event itself is transferred. |
| Event reports, galaxy clusters and analyst data are only evaluated on their distribution level. | Limitation of the data provided by MISP ([ADV_FSP.md](ADV_FSP.md) Section 2.7). |
| The `X-UserOrgUUID` check is skipped for sharing groups including a server with the `all_orgs` flag. | A warning is logged. |
| Sightings and the feed cache are forwarded without evaluation when enabled. | Disabled by default ([ADV_FSP.md](ADV_FSP.md) Sections 3.2, 4.5). |
| Allowlisted urls and domains bypass the compartment, endpoint and content rules. | Source restriction to declared instances; allowlists empty by default ([AGD_OPE.md](AGD_OPE.md)). |
| A `CONNECT` tunnel to a declared destination opens the upstream TCP connection before any data is evaluated. | No data is relayed unless it is parsed as HTTP and allowed by the hooks ([ADV_ARC.md](ADV_ARC.md) Section 4). |
| Every request and response body is buffered in memory before it is evaluated, since bodies are never streamed. | Denial of service is outside the scope of the Security Target; the mitmproxy option `body_size_limit` can bound the size of the bodies, a larger body is refused by mitmproxy and not forwarded. |
| The destination is not authenticated if mitmproxy runs with `--ssl-insecure`. | Excluded from the evaluated configuration (OE.TLS). |
| Sources are identified by their IP address. | OE.NETWORK prevents spoofing from outside the isolated networks. |
