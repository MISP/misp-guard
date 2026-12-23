# MISP Guard - Operational User Guidance (AGD_OPE.1)

| | |
|-|-|
| **Document** | Operational User Guidance (AGD_OPE.1) |
| **Evaluation** | [Common Criteria EAL 2 Evaluation](README.md), document version 2.0 |
| **Target of Evaluation** | MISP Guard v2.0 |
| **Date** | 2026-12-15 |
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
