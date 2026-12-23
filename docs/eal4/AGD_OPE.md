# MISP Guard - Operational User Guidance (AGD_OPE.1)

| | |
|-|-|
| **Document** | Operational User Guidance (AGD_OPE.1) |
| **Evaluation** | [Common Criteria EAL 4 developer evidence](README.md), document version 1.0 (draft) |
| **Target of Evaluation** | MISP Guard v2.0 |
| **Date** | 2026-12-22 |
| **Author** | CIRCL - Computer Incident Response Center Luxembourg (developer of the TOE) |

## 1. User Roles

The only role is the administrator, who manages the configuration and reviews the logs through the operating system. The MISP instances are not users of the TOE; they are subjects of the flow policy.

## 2. Security Impact of the Settings


| Setting | Secure value | Impact when relaxed |
|-|-|-|
| `compartments_rules.can_reach` | Only the required relationships | Data can flow between the compartments listed. |
| `taxonomies_rules`, `blocked_*` | Per the organisation's policy | Fewer rules means more data is released. |
| `allowlist.urls`, `allowlist.domains` | Empty | Allowlisted requests bypass the compartment, endpoint and content rules. A domain allows any path and port. |
| `allow_sightings` | `false` | Sightings are forwarded without inspection and disclose the observing organisations. |
| `allow_sync_auth_key_refresh` | `false` | The synchronization user can renew its own key on the destination. |
| `allow_caching` | `false` | The hashes of the values of non compliant feed events can reach the fetching instance. |

## 3. Changing the Configuration

Edit the configuration file in place. The change is applied automatically; check that the log contains `configuration loaded` and not `failed to reload config file`. If the reload failed, the previous configuration is still enforced.

The reload is applied between the evaluations of the flows: every request and every response is evaluated entirely with the previous or entirely with the new configuration, and every request or response received after the `configuration loaded` record is evaluated with the new one. The response of a flow whose request was evaluated before the reload is evaluated with the new configuration ([ADV_ARC.md](ADV_ARC.md) Section 3).

If the configuration file cannot be read when a change is notified (e.g. while it is being replaced), `failed to read config file <file>, keeping the previous configuration` is recorded; write the file again to apply it. If the reload cannot be scheduled because MISP Guard is stopping, `failed to schedule the reload of the config file, keeping the previous configuration` is recorded; the new configuration is loaded at the next start.


### 3.1. Upgrading MISP Guard

Stop MISP Guard before replacing `mispguard.py` (e.g. with `git pull` or `git checkout`), then verify the delivery and start it again. mitmproxy reloads a modified script while it runs; MISP Guard then stops mitmproxy (`MispGuard unloaded while mitmproxy is running, stopping mitmproxy; restart MISP Guard to resume the traffic`) so that no flow is forwarded while the TSF is not loaded. Until it is restarted, the MISP instances cannot synchronize.

The upgrade from v1.x is a major version change: its breaking changes and steps, including a check of the configuration against the new schema, are in the section "Upgrading to v2.0" of the `README.md` at the tag `v2.0`.

## 4. Reviewing the Logs (OE.AUDIT)

The log file is a text file that can be reviewed with standard tools, for example:
```
$ grep "request blocked" logs/misp-guard.log*
$ grep -E "configuration loaded|failed to (re)?load|shutting down" logs/misp-guard.log*
$ grep "removed from the" logs/misp-guard.log*
```
The administrators review the logs periodically, escalate the anomalies, and configure their log monitoring system to raise alerts on `request blocked` records where required.

## 5. Secure State

MISP Guard is in a secure state when it runs with a valid configuration. When it is stopped, no traffic flows between the instances, as they have no other path (OE.NETWORK).

## 6. Modes of Operation

| Mode | Entered when | Behaviour | Administrator action |
|-|-|-|-|
| Start-up | mitmproxy is started with the addon | The mitmproxy options that would relay non HTTP traffic are reset (`mitmproxy option <name> set to <value>, ...`), the configuration is validated and loaded. With a missing or invalid configuration MISP Guard terminates with the exit status `1`. | Check `MispGuard initialized` in the log. |
| Operation | A valid configuration is loaded | Every flow is evaluated against the configuration. | Review the logs (Section 4). |
| Reload | The configuration file is modified | The new configuration is applied once validated; otherwise the previous one stays in force. | Check `configuration loaded` or `failed to reload config file`. |
| Stopped | mitmproxy is stopped or fails | No traffic is forwarded (OE.NETWORK). | Restart; investigate `MispGuard shutting down` records that were not planned. |

## 7. Security Relevant Events

| Event | Record | Expected reaction |
|-|-|-|
| Flow rejected | `request blocked: [METHOD]PATH - <reason> - source: <source>` | Expected for data not compliant with the rules. Repeated rejections from one source, rejections of undeclared sources, `non HTTP traffic not allowed` or `cannot reach compartment` may indicate a misconfiguration or an attack on the isolation, and are escalated. |
| Feed manifest entry removed | `event <uuid> removed from the <feed> feed manifest - <reason>` | None; informational. |
| Configuration loaded | `configuration loaded`, followed by the configuration | Verify that the change was authorised; the record is the trace of the configuration in force. |
| Configuration load or reload failure | `failed to load config file: ...`, `failed to reload config file, keeping the previous configuration: ...` | Correct the configuration. |
| Configuration not reloaded | `failed to read config file <file>, keeping the previous configuration: ...`, `failed to schedule the reload of the config file, keeping the previous configuration: ...` | Write the file again, or restart MISP Guard. |
| mitmproxy option reset | `mitmproxy option <name> set to <value>, non HTTP traffic is not allowed`, or `mitmproxy option stream_large_bodies set to None, streamed bodies are not inspected` | At start-up with the default options, expected for `rawtcp` and `websocket`. At any other time, investigate who changed the options. |
| `all_orgs` sharing group | `sharing group server with all_orgs flag found, skip X-UserOrgUUID check` | None; the check is not applicable. |
| Shutdown | `MispGuard shutting down` | Investigate if not planned. |

The complete list of records is in [ADV_FSP.md](ADV_FSP.md).
