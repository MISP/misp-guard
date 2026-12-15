# MISP Guard - Security Architecture (ADV_ARC.1)

| | |
|-|-|
| **Document** | Security Architecture (ADV_ARC.1) |
| **Evaluation** | [Common Criteria EAL 4 developer evidence](README.md), document version 1.0 (draft) |
| **Target of Evaluation** | MISP Guard v1.5 |
| **Date** | 2026-12-15 |
| **Author** | CIRCL - Computer Incident Response Center Luxembourg (developer of the TOE) |

## 1. Secure Initialisation
MISP Guard is loaded by mitmproxy as an addon. Its logging is configured from `logging.yaml` when the addon is imported, before any flow is processed. The configuration is validated against the schema and fully parsed before being applied; without a valid configuration the addon terminates the mitmproxy process with the exit status `1`, so no traffic is proxied without the addon. The optional functions default to disabled (FMT_MSA.3).

## 2. Self Protection
- The TOE exposes no management interface over the network. The only management interface is the configuration file, protected by the operating system (OE.ACCESS).
- The content of the mediated messages is only parsed as JSON and compared with the configured values; it is never executed, used to build file paths, or used to modify the configuration. A reload is only triggered by a change of the configuration file on disk.
- The flow scoped values derived from a message (e.g. the `X-UserOrgUUID` header) are kept in a per flow copy of the rules and never written to the shared configuration.
- Control characters are removed from the audit records, so a mediated message cannot forge log records.
- The TOE runs with the privileges of the user running mitmproxy; that user must not be privileged ([AGD_PRE.md](AGD_PRE.md)).

## 3. Domain Separation
Each HTTP flow is processed independently in the hooks invoked by mitmproxy, with its own classification and its own copy of the applicable rules (`get_rules`, `get_feed_rules`). The hooks run in the single event loop of mitmproxy, so two flows are never evaluated concurrently.

**Configuration reload and concurrency**: a reload is triggered by `ConfigWatcher`, which runs in the thread of the watchdog observer and calls `configure()` from that thread, concurrently with the event loop. The new configuration is validated and fully parsed before it is applied, and is then applied by two successive assignments (`self.config`, then `self.feeds`). As a consequence:
- A flow being evaluated during a reload can read values of the previous and of the new configuration: for example the request with the previous rules and the response with the new ones, or, for a few instructions, the new `config` with the previous `feeds`. A feed declared in the previous configuration and removed from the new one raises an error in that window, which rejects the flow (fail secure).
- `enforce_proxy_options()` may update the mitmproxy options from the watchdog thread when the configuration is reloaded and an option has been changed in the meantime.

No path was identified by which this window allows a flow that neither the previous nor the new configuration allows, but the property has not been demonstrated (known open issue OI-1 of [AVA.md](AVA.md) Section 4). The recommended correction is to apply the reload in the event loop of mitmproxy and to replace the configuration and the parsed feeds in a single assignment.

## 4. Non-Bypassability
- **Network**: the MISP instances can only reach each other and the feed hosts through MISP Guard (OE.NETWORK).
- **Connections**: every upstream connection opened by mitmproxy is checked by the `server_connect` hook and refused unless its destination is a declared instance at its declared port, a declared feed host and port, or an allowlisted domain.
- **Requests and responses**: every HTTP request and response is presented by mitmproxy to the `request` and `response` hooks. The hooks deny by default: a request that is not a declared feed request, an allowlisted request or an instance request passing every check is rejected, and any exception during the evaluation rejects the flow.
- **Non HTTP traffic**: mitmproxy can relay traffic that it does not parse as HTTP (raw TCP inside a `CONNECT` tunnel, a protocol spoken first by the server, UDP, WebSockets after an upgrade, ignored hosts) without presenting it to the HTTP hooks. With mitmproxy 12.1.1 and its default options, raw bytes sent inside a `CONNECT` tunnel to a declared instance were relayed in both directions without any record of the TOE. The TOE therefore enforces the mitmproxy options `rawtcp=false`, `websocket=false` and empty `tcp_hosts`, `udp_hosts`, `ignore_hosts` and `allow_hosts` at every configuration, overriding the command line, so all the traffic is parsed as HTTP and presented to the hooks: non HTTP data is not relayed and a `101 Switching Protocols` response closes the connection. As a second line of defence, the TCP, UDP and WebSocket hooks record a `request blocked` audit record and drop the content of every message (`flow.kill()` does not stop these flows in mitmproxy 12.1.1). Unmodified MISP instances only use HTTP(S) through the proxy (A.UNMODIFIED_MISP), and the correctness of the HTTP parsing is a property of the mitmproxy version of the evaluated configuration (A.PLATFORM).

## 5. TLS Interception
The MISP synchronization protocol and the fetching of a remote feed are carried over HTTPS. To evaluate the content, MISP Guard terminates the connection of the requesting instance and opens a separate connection towards the destination. As a consequence:
- **Key material**: MISP Guard holds the private key of the certificate presented to the MISP instances (`--certs`). Its compromise would allow an attacker to impersonate the destinations towards the instances that trust it. It must be readable only by the user running MISP Guard (OE.TLS, OE.ACCESS).
- **Trust**: the MISP instances must trust that certificate only for the synchronization performed through MISP Guard. Adding it to a system wide trust store extends the trust beyond its purpose.
- **Plaintext in memory**: the content of every mediated exchange exists in clear text in the memory of the TOE while the rules are evaluated. The TOE keeps no reference to a flow once it has been processed (no cache keyed by the flow). No event content is written to disk.
- **Authentication of the destination**: mitmproxy verifies the certificate of the destination by default. The option `--ssl-insecure` (`-k`) disables this verification and must not be used (OE.TLS).

The TLS implementation is a property of mitmproxy, outside the TOE.

## 6. Correspondence with the Design
| Architectural property | Subsystems ([ADV_TDS.md](ADV_TDS.md)) | Main modules |
|-|-|-|
| Secure initialisation (Section 1) | SS-2 Configuration Manager, SS-7 Audit | `configure`, `enforce_proxy_options`, module level logging set-up |
| Self protection (Section 2) | SS-5 Message Processing, SS-7 Audit | `get_rules`, `get_feed_rules`, `get_*_from_message`, `sanitize_log_input`, `SafeFormatter` |
| Domain separation (Section 3) | SS-1 Interception, SS-2 Configuration Manager | `request`, `response`, `configure`, `ConfigWatcher` |
| Non-bypassability (Section 4) | SS-1 Interception, SS-4 Authorization | `server_connect`, `request`, `response`, `tcp_start`, `udp_start`, `websocket_start`, `enforce_proxy_options` |
| TLS interception (Section 5) | Environment (mitmproxy) | None in the TSF |

