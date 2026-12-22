# MISP Guard - Security Architecture (ADV_ARC.1)

| | |
|-|-|
| **Document** | Security Architecture (ADV_ARC.1) |
| **Evaluation** | [Common Criteria EAL 2 Evaluation](README.md), document version 2.0 |
| **Target of Evaluation** | MISP Guard v2.0 |
| **Date** | 2026-12-22 |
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
Each HTTP flow is processed independently in the hooks invoked by mitmproxy, with its own classification and its own copy of the applicable rules. The configuration is replaced as a whole on reload, so a flow is evaluated either entirely with the previous or entirely with the new configuration values it reads.

## 4. Non-Bypassability
- **Network**: the MISP instances can only reach each other and the feed hosts through MISP Guard (OE.NETWORK).
- **Connections**: every upstream connection opened by mitmproxy is checked by the `server_connect` hook and refused unless its destination is a declared instance at its declared port, a declared feed host and port, or an allowlisted domain.
- **Requests and responses**: every HTTP request and response is presented by mitmproxy to the `request` and `response` hooks. The hooks deny by default: a request that is not a declared feed request, an allowlisted request or an instance request passing every check is rejected, and any exception during the evaluation rejects the flow.
- **Non HTTP traffic**: mitmproxy can relay traffic that it does not parse as HTTP (raw TCP inside a `CONNECT` tunnel, a protocol spoken first by the server, UDP, WebSockets after an upgrade, ignored hosts) without presenting it to the HTTP hooks. With mitmproxy 12.1.1 and its default options, raw bytes sent inside a `CONNECT` tunnel to a declared instance were relayed in both directions without any record of the TOE. The TOE therefore enforces the mitmproxy options `rawtcp=false`, `websocket=false` and empty `tcp_hosts`, `udp_hosts`, `ignore_hosts` and `allow_hosts` at every configuration, overriding the command line, so all the traffic is parsed as HTTP and presented to the hooks: non HTTP data is not relayed and a `101 Switching Protocols` response closes the connection. As a second line of defence, the TCP, UDP and WebSocket hooks record a `request blocked` audit record and drop the content of every message (`flow.kill()` does not stop these flows in mitmproxy 12.1.1). Unmodified MISP instances only use HTTP(S) through the proxy (A.UNMODIFIED_MISP), and the correctness of the HTTP parsing is a property of the mitmproxy version of the evaluated configuration (A.PLATFORM).
- **Streamed bodies**: with the mitmproxy option `stream_large_bodies`, a request or response body above the threshold is relayed while it arrives, and the `request` and `response` hooks only run once it has been sent, with the content `None`. With mitmproxy 12.1.1 and `--set stream_large_bodies=1k`, a PUSH event and a PULL response carrying a blocked tag were delivered while the TOE recorded `request blocked: ... - empty message body`. The TOE therefore also enforces `stream_large_bodies=None` at every configuration, overriding the command line, so every body is buffered and evaluated before it is forwarded; the override is recorded as `mitmproxy option stream_large_bodies set to None, streamed bodies are not inspected`.

## 5. TLS Interception
The MISP synchronization protocol and the fetching of a remote feed are carried over HTTPS. To evaluate the content, MISP Guard terminates the connection of the requesting instance and opens a separate connection towards the destination. As a consequence:
- **Key material**: MISP Guard holds the private key of the certificate presented to the MISP instances (`--certs`). Its compromise would allow an attacker to impersonate the destinations towards the instances that trust it. It must be readable only by the user running MISP Guard (OE.TLS, OE.ACCESS).
- **Trust**: the MISP instances must trust that certificate only for the synchronization performed through MISP Guard. Adding it to a system wide trust store extends the trust beyond its purpose.
- **Plaintext in memory**: the content of every mediated exchange exists in clear text in the memory of the TOE while the rules are evaluated. The TOE keeps no reference to a flow once it has been processed (no cache keyed by the flow). No event content is written to disk.
- **Authentication of the destination**: mitmproxy verifies the certificate of the destination by default. The option `--ssl-insecure` (`-k`) disables this verification and must not be used (OE.TLS).

The TLS implementation is a property of mitmproxy, outside the TOE.
