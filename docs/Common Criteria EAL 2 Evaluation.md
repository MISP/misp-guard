# MISP Guard -  Common Criteria EAL 2 Evaluation

| | |
|-|-|
| **Document version** | 1.5 (current revision) |
| **Date** | 2026-12-15 |
| **Target of Evaluation** | MISP Guard v1.5 |
| **Author** | CIRCL - Computer Incident Response Center Luxembourg (developer of the TOE) |
| **Nature** | Developer evaluation following the structure of the Common Criteria EAL 2 package. Not a certification, see Section 2.1. |

**Revision history**

| Version | Date | Author | Changes |
|-|-|-|-|
| 1.5 | 2026-12-15 | CIRCL | Restructuring of the document along the Common Criteria CC:2022 Security Target and EAL 2 evidence structure, addressing the gap analysis of the document (see `EAL4_REPORT.md`). Statement of the nature of the evaluation and conformance claim (Section 2). Exact TOE identification and evaluated configuration (Section 3.1). Formal security problem definition (Section 4), security objectives (Section 5) and security functional requirements with dependency analysis (Section 6), replacing the descriptive access control, audit and management sections. The controls enforced by the operating system (access to the configuration, the logs and the interception key) are environment objectives and no longer TOE claims. TOE Summary Specification (Section 7). Functional specification extended with the interfaces, the origin of the rules applied to a flow, the `X-UserOrgUUID` check, the rules effectively applied to galaxy clusters and analyst data, the response status handling and the error messages (Section 8). New security architecture (Section 9), TOE design (Section 10), guidance (Section 11) and life cycle (Section 12) sections. Correction of the statements on configuration change logging and on log review scripts. Test coverage mapping (Section 13.4). Consolidated residual risks (Section 14.3). Terminology aligned with CC:2022 (`ACM` and `ADO` replaced by `ALC`). Mediated endpoints list completed with `[POST]/sightings/filterSightingUuidsForPush/[UUID]`. Regeneration of the test evidence (Section 18.3). |
| 1.4 | 2026-10-26 | CIRCL | Alignment of the document with the code: fixes found during the review of revision 1.3, allowed tags semantics, optional sightings synchronization, logging of the allowed flows and of the request sources, configuration reload, coverage of the TOE features, list of the mediated endpoints. Correction of the statements on alerts and of the revision identification. Regeneration of the test evidence. |
| 1.3 | 2026-09-01 | CIRCL | Addition of the feed ingestion and of the synchronization user authentication key refreshal functions. Addition of the TLS interception considerations and of the glossary. Regeneration of the test evidence. |
| Earlier revisions | | | Not recorded in this document. |

The section numbers referenced by the entries of revisions 1.4 and earlier refer to the numbering of those revisions.

## 1. Executive Summary

*MISP Guard* is a *mitmproxy* [^1] addon [^2] acting as a filtering intermediary between *MISP (Threat Information Sharing Platform)* instances, and between MISP instances and remote MISP feeds. It understands the MISP synchronization protocol and applies a configurable set of rules that prevents the unintentional leakage of threat intelligence data, as a second line of defence independent from the sharing controls built into MISP.

Supported rules:
- **Compartment Rules**: restrict which groups of MISP instances can communicate.
- **Taxonomy Rules**: required taxonomies, allowed tags and blocked tags.
- **Blocked Distribution Levels** and **Blocked Sharing Groups**.
- **Blocked Attribute Types**, **Blocked Attribute Categories** and **Blocked Object Types**.
- **Endpoint Authorization**: only the endpoints of the MISP synchronization protocol are mediated, optional ones (sightings, synchronization user authentication key refreshal, feed cache) only where explicitly enabled.
- **Feed Rules**: only declared feeds can be fetched, blocked events are removed from the feed manifest and rejected when fetched.
- **URL and domain allowlists**: exemptions from the content rules for requests originating from declared instances.

This document presents the evaluation of MISP Guard against the assurance components of the Evaluation Assurance Level 2 (EAL 2) package of the Common Criteria (CC:2022). It contains the Security Target of the TOE (Sections 3 to 7) and the developer evidence for each EAL 2 assurance class:

| Assurance class | EAL 2 components | Section |
|-|-|-|
| ASE: Security Target evaluation | ASE_CCL.1, ASE_ECD.1, ASE_INT.1, ASE_OBJ.2, ASE_REQ.2, ASE_SPD.1, ASE_TSS.1 | 2 to 7 |
| ADV: Development | ADV_ARC.1, ADV_FSP.2, ADV_TDS.1 | 8, 9, 10 |
| AGD: Guidance documents | AGD_OPE.1, AGD_PRE.1 | 11 |
| ALC: Life-cycle support | ALC_CMC.2, ALC_CMS.2, ALC_DEL.1 | 12 |
| ATE: Tests | ATE_COV.1, ATE_FUN.1, ATE_IND.2 | 13 |
| AVA: Vulnerability assessment | AVA_VAN.2 | 14 |

**Key outcomes**
1. MISP Guard enforces an information flow control policy that prevents the transfer of data not compliant with the configured rules between MISP instances, and the ingestion of non compliant feed data.
2. The policy denies by default: undeclared sources, destinations, feeds and endpoints are rejected, and failures (invalid configuration, unparsable messages, unexpected errors) result in the rejection of the flow or in keeping the last valid configuration.
3. Allowed and blocked flows are recorded with their source and the reason of the decision.
4. The findings of the third party vulnerability assessment and of the reviews of the previous revisions of this document have been fixed (Section 14).
5. The controls that MISP Guard does not implement itself (protection of the configuration, logs and interception key, log retention and review, alerts, network isolation) are stated as objectives for the environment (Section 5.2) and as mandatory deployment steps (Section 11).

[^1]: https://docs.mitmproxy.org/
[^2]: https://docs.mitmproxy.org/stable/addons-overview/

## 2. Introduction

Although MISP includes built-in security features and mechanisms to prevent information leakage and ensure data is shared only with authorized MISP instances, a user group raised concerns about mitigating the risk of a potential failure in these built-in security mechanisms. To address this concern, the idea emerged to create a separate, dedicated software solution acting as an intermediary, inspecting the traffic between MISP instances and enforcing a configurable set of rules to block incoming or outgoing data that matches defined filters.

Given its widespread use, permissive licensing and extensive documentation, mitmproxy was chosen as the core dependency of MISP Guard. Its support for custom addons made it the foundation for MISP Guard's functionality. Deployment consists of configuring each MISP instance to use MISP Guard as its proxy.

### 2.1. Nature of this Evaluation

This document is a **developer evaluation**. It was written by CIRCL, which also develops and maintains the TOE, following the structure and the assurance components of the CC:2022 EAL 2 package.

- It has **not** been performed by an accredited evaluation facility (ITSEF) and has **not** been validated by a certification body. It does not constitute a Common Criteria certificate and must not be presented as one.
- The activities that the Common Criteria assign to the evaluator (in particular the independent testing of ATE_IND.2 and the vulnerability analysis of AVA_VAN.2) were performed by the developer or commissioned by the developer to a third party (Section 14).
- The document contains both the developer evidence (Security Target, design, guidance, life cycle, tests) and the developer's assessment of it. In a certification these are separate deliverables: the developer evidence, and the Evaluation Technical Report written by the evaluator.

The steps required for a certification, and for a certification at EAL 4, are described in `EAL4_REPORT.md`.

### 2.2. Conformance Claim

| Claim | Value |
|-|-|
| Common Criteria version | CC:2022 Revision 1 (ISO/IEC 15408:2022) and the corresponding CEM:2022 |
| Part 2 | Conformant. Only security functional components of CC Part 2 are used, there are no extended components (ASE_ECD.1 is satisfied with an empty extended components definition). |
| Part 3 / Part 5 | Conformant. Evaluation Assurance Level 2 package, without augmentation. |
| Protection Profile | None. No protection profile applies to an application level filtering proxy for MISP. |

### 2.3. Document Structure

| Section | Content |
|-|-|
| 3 | TOE description: identification, evaluated configuration, features, boundaries and environment. |
| 4 | Security problem definition: assets, threats, organisational security policies and assumptions. |
| 5 | Security objectives and their rationale. |
| 6 | Security functional and assurance requirements and their rationale. |
| 7 | TOE Summary Specification. |
| 8 | Functional specification. |
| 9 | Security architecture. |
| 10 | TOE design. |
| 11 | Guidance. |
| 12 | Life-cycle support: configuration management and delivery. |
| 13 | Tests. |
| 14 | Vulnerability assessment and residual risks. |
| 15 to 18 | Results, conclusion, references and appendices. |

## 3. Target of Evaluation (TOE)

### 3.1. TOE Identification

| | |
|-|-|
| **TOE name** | MISP Guard |
| **TOE version** | v1.5, the release of the repository https://github.com/MISP/misp-guard identified by the signed tag `v1.5` |
| **TOE type** | Application level information flow control proxy (mitmproxy addon) |
| **Developer** | MISP project, CIRCL |
| **Security Target** | This document, revision 1.5, as included in the tag `v1.5` |

The evaluation covers exactly the revision identified by the tag `v1.5`. Later versions are not covered: a new version requires an analysis of the impact of its changes on this document and the publication of a new revision of it. The documents of the repository at that tag, including this one, are part of the evaluated revision. The configuration management and delivery procedures applying to it are described in Section 12.

**Evaluated configuration**

The TOE was evaluated in the following configuration. Other versions of the dependencies are not part of the evaluated configuration.

| Component | Version | Role |
|-|-|-|
| Python | 3.12 | Runtime |
| mitmproxy | 12.1.1 | Traffic interception, TLS and HTTP handling (environment) |
| jsonschema | 4.24.0 | Configuration validation (environment) |
| PyYAML | 6.0.2 | Logging configuration parsing (environment) |
| watchdog | 6.0.0 | Configuration file monitoring (environment) |
| Operating system | Linux | Host of the TOE (environment) |

The direct dependencies are pinned to the versions of the evaluated configuration in `src/requirements.in`. The `src/requirements.txt` file, generated from it with `pip-compile`, locks every dependency, including the indirect ones, to an exact version with the SHA-256 hashes of its distribution files; `pip` verifies the hashes at installation (Section 11.1).

### 3.2. TOE Overview and Usage

MISP Guard is deployed on a host placed between MISP instances located in isolated networks. Every MISP instance is configured to use MISP Guard as its HTTP(S) proxy, and the network prevents any other communication path between them. MISP Guard terminates the TLS connections of the MISP instances, inspects every HTTP request and response of the MISP synchronization protocol and of the fetching of the declared remote feeds, and forwards, sanitizes or rejects them according to its configuration.

The major security features of the TOE are:
- Information flow control between MISP instances and from remote feeds (Section 8).
- Fail secure behaviour on configuration and message processing failures (Section 8.7).
- Generation of audit records for the flow control decisions and the configuration loads (Section 8.8).
- Management of the security attributes through a validated configuration file (Section 8.6).

### 3.3. TOE Features and Coverage

The user group requirements that motivated MISP Guard are listed below, together with how each of them is fulfilled. Only the ones implemented by the TOE are claimed as TOE security functions; the others are environment objectives (Section 5.2) or out of scope.

| Requirement | Coverage |
|-|-|
| **Support for MISP Exchange** between compartments[^3], with proper isolation and controlled sharing. | TOE (FDP_IFC.1, FDP_IFF.1). |
| **Releasability Compliance**: forward events according to their releasability. | TOE, through the taxonomies, distribution level and sharing group rules (FDP_IFF.1). |
| **Filters Management** and **Flexibility in Synchronization**: rules and compartments managed through configuration. | TOE (FMT_MSA.3, FMT_SMF.1). Restriction of the management to administrators: environment (OE.ACCESS). |
| **Feed Ingestion** of declared remote MISP feeds with the same rules. | TOE (FDP_IFF.1). |
| **Synchronization Credential Renewal** per instance. | TOE (FDP_IFF.1, conditional endpoint). |
| **Minimal Data Storage** and **In-Memory Processing**: no event content written to disk. | TOE. Messages are processed in memory and the audit records do not contain event content (Section 8.8). The debug output, not enabled in the evaluated configuration, contains event titles (Section 11.1). |
| **Attribute Enforcement**: authority, classification and releasability enforced for every event. | Partially TOE. Classification and releasability through the taxonomies rules and the distribution levels. Authority only when expressed as a tag of a required taxonomy. Applies to the data mediated by the TOE, not to the events stored in the MISP instances. |
| **Long-Term Logging**: logs retained five years. | Environment (OE.AUDIT). The TOE writes the records, retention is configured in `logging.yaml` (Section 11.1) and the storage is protected by the operating system. |
| **Alerts** on blocked events. | Environment (OE.AUDIT). Raised by external log monitoring tools. |
| **Fault Recovery** of synchronizations. | Not provided. MISP Guard keeps no synchronization state; an interrupted synchronization is resumed by the MISP instances. Events are forwarded or rejected as a whole, a failure never results in a partially transferred event. |
| **Deployment as a Virtual Appliance**. | Not provided. The containerized deployment of the `misp-docker` project is not the evaluated configuration (Section 11.1). |

[^3]: A compartment is a logical group of MISP instances. By default any communication between instances of different compartments is blocked. To allow a MISP instance in compartment *A* to communicate with a MISP instance in compartment *B* a specific rule has to be introduced in the MISP Guard configuration.

### 3.4. TOE Boundaries

**Physical boundary**: the TOE consists of the following files of the repository at the tag `v1.5`:

| File | Description |
|-|-|
| `src/mispguard.py` | The addon, implementation of the TOE Security Functionality (TSF). |
| `src/config.schema.json` | JSON schema the configuration is validated against. |
| `src/logging.yaml` | Default logging configuration. |
| `src/config.json.dist` | Sample configuration. |
| `src/requirements.in` | Direct dependencies, pinned to the evaluated versions. |
| `src/requirements.txt` | All the dependencies, locked with their hashes, generated from `src/requirements.in`. |
| `README.md`, `docs/` | Guidance and evaluation documents. |

**Logical boundary**: the TSF comprise the flow control, fail secure, audit generation and configuration management functions described in Section 8.

**Outside the TOE**:
- mitmproxy, which performs the network interception, the TLS termination and origination, the certificate verification and the HTTP parsing. The TOE relies on it to be presented the HTTP messages through its addon hooks (Section 9).
- The Python runtime and the libraries listed in Section 3.1.
- The operating system, including the file system access control protecting the configuration, the logs and the interception key, and the time source.
- The MISP instances and the remote feed hosts.
- Log storage beyond the local files, log monitoring and alerting.

### 3.5. TOE Environment

The MISP instances are in isolated networks and communicate solely via MISP Guard. When the feed ingestion function is used, the hosts serving the declared remote feeds are an additional element of the environment: they are reachable only through MISP Guard and they are **not** trusted, the data they serve is subject to the same rules as the data received from another MISP instance.

The following infrastructure was used for the evaluation:

![Infrastructure used for the evaluation](img/evaluation-infrastructure.png)

The communication between the MISP instances is protected with TLS. As the traffic has to be inspected in order to be filtered, MISP Guard terminates the TLS connection established by the requesting instance and opens a separate one towards the destination. It therefore presents a certificate of its own to the MISP instances and holds the corresponding private key. The resulting obligations for the environment are listed in Section 9.5 and in the objective OE.TLS.

## 4. Security Problem Definition

### 4.1. Assets

| Asset | Description |
|-|-|
| **D.MISP_DATA** | The MISP data exchanged between MISP instances: events and their attributes, objects, event reports, shadow attributes, galaxy clusters, analyst data and sightings. |
| **D.FEED_DATA** | The data served by the remote feeds: manifest, events, signatures and cache. |
| **D.SYNC_KEY** | The authentication key of the synchronization user of a MISP instance. |
| **D.CONFIG** | The MISP Guard configuration: the declared instances, compartments, feeds, rules and settings. |
| **D.AUDIT** | The audit records generated by MISP Guard. |
| **D.TLS_KEY** | The certificate and private key used by MISP Guard to intercept the TLS connections. |

### 4.2. Threats

The threat agents are: (a) a failure or a misconfiguration of the sharing controls of a MISP instance, causing it to send or serve data it should not; (b) a remote feed publisher, untrusted; (c) a host on the networks connected to MISP Guard that is not a declared MISP instance.

| Threat | Description |
|-|-|
| **T.LEAK** | MISP data that does not comply with the releasability rules of the instance it originates from (blocked tags, missing required taxonomy or non allowed tag, blocked distribution level or sharing group, blocked attribute type or category, blocked object type, sharing group not including the requesting organisation) is transferred to another MISP instance. |
| **T.COMPARTMENT** | MISP data is transferred between instances of compartments that are not allowed to communicate, or to a host or port that is not the declared one of an instance. |
| **T.ENDPOINT** | A MISP instance, or a host using MISP Guard as proxy, uses API endpoints that are not part of the synchronization protocol (e.g. full searches, administration endpoints), or optional endpoints that have not been enabled, to obtain data or perform operations through MISP Guard. |
| **T.UNDECLARED_SOURCE** | A host that is not a declared MISP instance uses MISP Guard to reach a MISP instance or a feed. |
| **T.FEED** | A remote feed provides data that does not comply with the rules of the feed, which is then ingested by a MISP instance. |
| **T.MALFORMED** | A message that is malformed or has an unexpected structure or status code is forwarded without being evaluated against the rules. |
| **T.UNACCOUNTED** | Allowed or blocked flows, or changes of the configuration, are not recorded, preventing the detection and investigation of leaks or of attempted leaks. |
| **T.CONFIG_FAILURE** | An invalid or missing configuration results in the rules not being enforced. |

### 4.3. Organisational Security Policies

| Policy | Description |
|-|-|
| **P.RELEASABILITY** | The organisation operating MISP Guard defines, for each MISP instance and each remote feed, the rules that the data originating from it has to comply with to be released, and which compartments can communicate. |
| **P.ACCOUNTABILITY** | The flow control decisions are recorded, retained for at least five years and reviewed. |

### 4.4. Assumptions

| Assumption | Description |
|-|-|
| **A.UNMODIFIED_MISP** | The code of the MISP instances interacting with MISP Guard has not been modified to bypass the rules, and the instances only use the MISP synchronization protocol and feed fetching through MISP Guard. |
| **A.CONFIG** | MISP Guard is configured in accordance with the policies of the organisation (P.RELEASABILITY) and with the guidance (Section 11). |
| **A.ADMIN** | The administrators of MISP Guard and of its host are trusted, trained, and do not intentionally configure or manipulate the system to undermine its objectives. |
| **A.ACCESS** | Access to the host of MISP Guard, to its configuration, logs and interception key is restricted to the administrators by the operating system. |
| **A.NETWORK** | The MISP instances can only communicate with each other, and with the remote feed hosts, through MISP Guard. The network operates under normal conditions, without man in the middle attacks or packet injection between MISP Guard and the MISP instances. |
| **A.PLATFORM** | The host, the operating system, the Python runtime, mitmproxy and the libraries of the evaluated configuration operate correctly and are not compromised. |
| **A.DATA** | The data in the MISP instances is correctly classified (tags, distribution levels, sharing groups) before being processed by MISP Guard. |
| **A.TLS_KEY** | The interception certificate and private key are generated and protected by the administrator, trusted by the MISP instances only for the synchronization through MISP Guard, and not shared with any other system. |
| **A.TIME** | The operating system provides a reliable time source. |
| **A.AUDIT** | The audit records are protected from modification and deletion, retained for at least five years, reviewed, and monitored to raise alerts, by the environment. |

## 5. Security Objectives

### 5.1. Security Objectives for the TOE

| Objective | Description |
|-|-|
| **O.FLOW_RULES** | The TOE shall only forward MISP data, and feed data, that complies with the rules configured for the instance or feed it originates from, and reject the message carrying it otherwise. |
| **O.COMPARTMENT** | The TOE shall only forward flows between declared MISP instances whose compartments are allowed to communicate, towards the declared host and port of the destination instance. |
| **O.ENDPOINT** | The TOE shall only mediate the endpoints of the MISP synchronization protocol and of the declared feeds, and the optional endpoints only where they have been explicitly enabled. |
| **O.SOURCE** | The TOE shall only mediate requests originating from declared MISP instances. |
| **O.FEED** | The TOE shall only allow the fetching of declared feeds, remove from a feed manifest the events not complying with the rules of the feed, and reject the non compliant feed events. |
| **O.FAIL_SECURE** | The TOE shall not start without a valid configuration, keep enforcing the last valid configuration when an invalid one is loaded, and reject the messages it cannot evaluate. |
| **O.AUDIT** | The TOE shall generate audit records of its start and stop, of the configuration loads, and of every allowed and blocked flow with its source and the reason of the decision. |
| **O.MANAGE** | The TOE shall provide the means to define the security attributes through a validated configuration, with restrictive default values. |

### 5.2. Security Objectives for the Operational Environment

| Objective | Description |
|-|-|
| **OE.MISP** | The MISP instances run unmodified MISP code and use MISP Guard as their proxy for synchronization and feed fetching. |
| **OE.CONFIG** | The administrators configure MISP Guard according to the organisation's releasability policy and to the guidance. |
| **OE.ADMIN** | The administrators are trusted and trained. |
| **OE.ACCESS** | The operating system restricts the access to the host, to the configuration files, to the log files and to the interception key to the administrators, and only the user running MISP Guard can write the log files. |
| **OE.NETWORK** | The network prevents any communication between the MISP instances, and between them and the feed hosts, that does not go through MISP Guard. |
| **OE.PLATFORM** | The host, operating system, Python runtime, mitmproxy and libraries are those of the evaluated configuration, are maintained and are not compromised. |
| **OE.DATA** | The data is correctly classified in the MISP instances. |
| **OE.TLS** | The administrators generate and protect the interception key, the MISP instances trust its certificate only for this purpose, and MISP Guard verifies the certificates of the destinations (mitmproxy is not run with `--ssl-insecure` / `-k`). |
| **OE.TIME** | The operating system provides a reliable time source for the audit records. |
| **OE.AUDIT** | The environment protects the audit records, retains them for at least five years, reviews them, and raises alerts on blocked flows when required. |

### 5.3. Security Objectives Rationale

| | O.FLOW_RULES | O.COMPARTMENT | O.ENDPOINT | O.SOURCE | O.FEED | O.FAIL_SECURE | O.AUDIT | O.MANAGE | OE.MISP | OE.CONFIG | OE.ADMIN | OE.ACCESS | OE.NETWORK | OE.PLATFORM | OE.DATA | OE.TLS | OE.TIME | OE.AUDIT |
|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|
| T.LEAK | X | | | | | | | | | | | | X | | | | | |
| T.COMPARTMENT | | X | | | | | | | | | | | X | | | | | |
| T.ENDPOINT | | | X | | | | | | | | | | | | | | | |
| T.UNDECLARED_SOURCE | | | | X | | | | | | | | | X | | | | | |
| T.FEED | | | | | X | | | | | | | | X | | | | | |
| T.MALFORMED | | | | | | X | | | | | | | | | | | | |
| T.UNACCOUNTED | | | | | | | X | | | | | | | | | | X | X |
| T.CONFIG_FAILURE | | | | | | X | | X | | | | | | | | | | |
| P.RELEASABILITY | X | X | | | X | | | X | | X | | | | | | | | |
| P.ACCOUNTABILITY | | | | | | | X | | | | | | | | | | X | X |
| A.UNMODIFIED_MISP | | | | | | | | | X | | | | | | | | | |
| A.CONFIG | | | | | | | | | | X | | | | | | | | |
| A.ADMIN | | | | | | | | | | | X | | | | | | | |
| A.ACCESS | | | | | | | | | | | | X | | | | | | |
| A.NETWORK | | | | | | | | | | | | | X | | | | | |
| A.PLATFORM | | | | | | | | | | | | | | X | | | | |
| A.DATA | | | | | | | | | | | | | | | X | | | |
| A.TLS_KEY | | | | | | | | | | | | | | | | X | | |
| A.TIME | | | | | | | | | | | | | | | | | X | |
| A.AUDIT | | | | | | | | | | | | | | | | | | X |

- **T.LEAK** is countered by O.FLOW_RULES, which evaluates every mediated message against the rules of the originating instance, and by OE.NETWORK, which ensures there is no path avoiding MISP Guard.
- **T.COMPARTMENT** is countered by O.COMPARTMENT, which checks the compartment relationship and the destination host and port, supported by OE.NETWORK.
- **T.ENDPOINT** is countered by O.ENDPOINT, which rejects every endpoint that is not explicitly listed or not enabled.
- **T.UNDECLARED_SOURCE** is countered by O.SOURCE, which rejects requests whose source address is not a declared instance, supported by OE.NETWORK, which ensures that the source address cannot be spoofed from outside the isolated networks.
- **T.FEED** is countered by O.FEED, which restricts fetching to the declared feeds and applies the rules of the feed to the manifest and to the events.
- **T.MALFORMED** is countered by O.FAIL_SECURE, which rejects any message that cannot be parsed or evaluated, and the feed responses with an unexpected successful status code.
- **T.UNACCOUNTED** is countered by O.AUDIT, which generates the records, together with OE.TIME for their timestamps and OE.AUDIT for their protection, retention and review.
- **T.CONFIG_FAILURE** is countered by O.FAIL_SECURE and O.MANAGE: the configuration is validated against a schema before being used, the TOE does not start without a valid configuration and keeps the last valid one, and the optional functions default to disabled.
- **P.RELEASABILITY** is implemented by O.MANAGE and OE.CONFIG, which define the rules, and enforced by O.FLOW_RULES, O.COMPARTMENT and O.FEED.
- **P.ACCOUNTABILITY** is implemented by O.AUDIT, OE.TIME and OE.AUDIT, the latter covering the five years retention.
- Each assumption is upheld by the environment objective with the corresponding name.

## 6. Security Requirements

### 6.1. Conventions

The operations completed in the security functional requirements are shown as follows: assignments and selections in **[bold between brackets]**, refinements in *italics*. The policy enforced by the TOE is named **MISP Guard Flow Policy (MGFP)**.

### 6.2. Security Functional Requirements

| Class | Component |
|-|-|
| FAU: Security audit | FAU_GEN.1 Audit data generation |
| FDP: User data protection | FDP_IFC.1 Subset information flow control |
| | FDP_IFF.1 Simple security attributes |
| FMT: Security management | FMT_MSA.3 Static attribute initialisation |
| | FMT_SMF.1 Specification of Management Functions |
| FPT: Protection of the TSF | FPT_FLS.1 Failure with preservation of secure state |

#### 6.2.1. FAU_GEN.1 Audit data generation

**FAU_GEN.1.1** The TSF shall be able to generate an audit record of the following auditable events:
- a) Start-up and shutdown of the audit functions;
- b) All auditable events for the **[not specified]** level of audit; and
- c) **[the start-up of the TOE, the shutdown of the TOE, every successful and failed load and reload of the configuration together with the content of the loaded configuration, every request and response forwarded, every request and response rejected together with the reason of the rejection, every entry removed from a feed manifest, every request rejected because the endpoint is not enabled together with the setting that would enable it]**.

**FAU_GEN.1.2** The TSF shall record within each audit record at least the following information:
- a) Date and time of the event, type of event, subject identity (if applicable), and the outcome (success or failure) of the event; and
- b) For each audit event type, based on the auditable event definitions of the functional components included in the PP/ST, **[the HTTP method and path of the flow, the source IP address of the request and, when the source is a declared instance, its identifier in the configuration, and the reason of the rejection]**.

*Application note*: the subject identity of a flow is the source IP address and, for declared instances, the instance identifier. The date and time are provided by the operating system (OE.TIME). The audit functions start and stop with the TOE, their start-up and shutdown are recorded by the start-up and shutdown records of the TOE.

#### 6.2.2. FDP_IFC.1 Subset information flow control

**FDP_IFC.1.1** The TSF shall enforce the **[MGFP]** on **[subjects: the declared MISP instances, any other host sending requests to the TOE, the declared remote feeds; information: the HTTP requests and responses mediated by the TOE and the MISP entities they convey (events, attributes, objects, event reports, shadow attributes, galaxy clusters, analyst data, sightings, feed manifests, feed events, feed event signatures, feed caches, authentication key refreshals); operations: forward a request to its destination, forward a response to the requesting instance, remove an entry from a feed manifest]**.

#### 6.2.3. FDP_IFF.1 Simple security attributes

**FDP_IFF.1.1** The TSF shall enforce the **[MGFP]** based on the following types of subject and information security attributes: **[**
- **subject attributes: for MISP instances, the identifier, IP address, host name, port, compartment, rule set and the `allow_sightings` and `allow_sync_auth_key_refresh` settings; for feeds, the identifier, url (host, port and base path), rule set and the `allow_caching` setting; for any requesting host, the source IP address;**
- **information attributes: the HTTP method, destination host, port and path, the request parameters `minimal` and `published` of the search endpoints, the response status code, the `X-UserOrgUUID` response header, and, for the conveyed MISP entities, their tags, distribution level, sharing group UUID and member organisations, attribute type and category, and object template name;**
- **the compartments rules and the allowlisted urls and domains]**.

**FDP_IFF.1.2** The TSF shall permit an information flow between a controlled subject and controlled information via a controlled operation if the following rules hold: **[**
- **R1 (source): the source IP address of the request is the IP address of a declared instance;**
- **R2 (feed): when the request targets the host, port and base path of a declared feed, the path is one of the mediated feed endpoints (Section 8.4.2) and its setting, if any, is enabled for the feed;**
- **R3 (compartment): otherwise, the destination host is the host or IP address of a declared instance, the destination port is the declared port of that instance, and the compartment of the destination instance is listed as reachable by the compartment of the source instance;**
- **R4 (endpoint): the method and path match one of the mediated endpoints (Section 18.1.5), and, for the conditional endpoints, the corresponding setting is enabled for the destination instance; the `/events/index` and `/galaxy_clusters/restSearch` requests set `minimal` and `published` to `1`;**
- **R5 (content): the conveyed MISP entities do not match any rule of the rule set of the instance or feed the data originates from, as specified in Section 8.2 to 8.4**
**]**.

**FDP_IFF.1.3** The TSF shall enforce the **[following additional information flow control rule: the entries of a feed manifest whose event metadata does not satisfy R5 are removed from the manifest before it is forwarded]**.

**FDP_IFF.1.4** The TSF shall explicitly authorise an information flow based on the following rules: **[a request whose url is in the allowlisted urls, or whose host is in the allowlisted domains, is forwarded without the evaluation of R3 to R5, and its response is forwarded without the evaluation of R5, provided that R1 holds]**.

**FDP_IFF.1.5** The TSF shall explicitly deny an information flow based on the following rules: **[the connection to an upstream host that is not a declared instance at its declared port, a declared feed host and port, or an allowlisted domain; a feed response with a successful status code other than 200; any message that is required to be evaluated against R5 and cannot be parsed or evaluated; any traffic that is not HTTP]**.

#### 6.2.4. FMT_MSA.3 Static attribute initialisation

**FMT_MSA.3.1** The TSF shall enforce the **[MGFP]** to provide **[restrictive]** default values for security attributes that are used to enforce the SFP.

**FMT_MSA.3.2** The TSF shall allow the **[administrator]** to specify alternative initial values to override the default values when an object or information is created.

*Application note*: the restrictive defaults are: no instance, feed or compartment relationship exists unless declared; the `allow_sightings`, `allow_sync_auth_key_refresh` and `allow_caching` settings are disabled when absent; the allowlists are empty in the sample configuration. The administrator is the person able to modify the configuration file, as determined by the operating system (OE.ACCESS).

#### 6.2.5. FMT_SMF.1 Specification of Management Functions

**FMT_SMF.1.1** The TSF shall be capable of performing the following management functions: **[declaration of the MISP instances, their compartment, rule set and settings; declaration of the compartments rules; declaration of the remote feeds, their rule set and settings; declaration of the allowlisted urls and domains; reload of the configuration upon modification of the configuration file]**.

#### 6.2.6. FPT_FLS.1 Failure with preservation of secure state

**FPT_FLS.1.1** The TSF shall preserve a secure state when the following types of failures occur: **[missing or invalid configuration at start-up (the TOE does not start); missing or invalid configuration at reload (the last valid configuration remains enforced); message that cannot be parsed, message with an unexpected structure, or unexpected error during the evaluation of a flow (the flow is rejected)]**.

### 6.3. SFR Dependencies

| SFR | Dependencies | Satisfied by |
|-|-|-|
| FAU_GEN.1 | FPT_STM.1 | Not included. Reliable time stamps are provided by the operating system (OE.TIME). |
| FDP_IFC.1 | FDP_IFF.1 | FDP_IFF.1 |
| FDP_IFF.1 | FDP_IFC.1, FMT_MSA.3 | FDP_IFC.1, FMT_MSA.3 |
| FMT_MSA.3 | FMT_MSA.1, FMT_SMR.1 | Not included. The TOE has no management interface of its own and does not identify administrators: the restriction of the modification of the security attributes, and the administrator role, are enforced by the operating system access control on the configuration file (OE.ACCESS, OE.ADMIN). |
| FMT_SMF.1 | None | |
| FPT_FLS.1 | None | |

### 6.4. Security Requirements Rationale

| | O.FLOW_RULES | O.COMPARTMENT | O.ENDPOINT | O.SOURCE | O.FEED | O.FAIL_SECURE | O.AUDIT | O.MANAGE |
|-|-|-|-|-|-|-|-|-|
| FAU_GEN.1 | | | | | | | X | |
| FDP_IFC.1 | X | X | X | X | X | | | |
| FDP_IFF.1 | X | X | X | X | X | X | | |
| FMT_MSA.3 | | | | | | | | X |
| FMT_SMF.1 | | | | | | | | X |
| FPT_FLS.1 | | | | | | X | | |

- **O.FLOW_RULES**: FDP_IFC.1 defines the scope of the policy, FDP_IFF.1.2 rule R5 applies the content rules.
- **O.COMPARTMENT**: FDP_IFF.1.2 rule R3 and FDP_IFF.1.5 (upstream connection restriction).
- **O.ENDPOINT**: FDP_IFF.1.2 rules R2 and R4.
- **O.SOURCE**: FDP_IFF.1.2 rule R1, which also applies to the allowlisted flows (FDP_IFF.1.4).
- **O.FEED**: FDP_IFF.1.2 rules R2 and R5, FDP_IFF.1.3 (manifest sanitization).
- **O.FAIL_SECURE**: FPT_FLS.1 and FDP_IFF.1.5.
- **O.AUDIT**: FAU_GEN.1.
- **O.MANAGE**: FMT_SMF.1 and FMT_MSA.3.

### 6.5. Security Assurance Requirements

The security assurance requirements are those of the EAL 2 package of CC:2022, listed in Section 1. EAL 2 was chosen as it provides assurance through the analysis of the functional specification, the basic design and the guidance, independent testing and a vulnerability analysis against attackers with a basic attack potential, which is consistent with the threat agents of Section 4.2, the assumptions on the environment and the open source development of the TOE.

## 7. TOE Summary Specification

| SFR | Implementation |
|-|-|
| **FAU_GEN.1** | The Python logging library, configured from `logging.yaml`, writes INFO and higher records to a daily rotated file. The records have the format `date time - logger - level - message`. The start-up (`MispGuard initialized`) and shutdown (`MispGuard shutting down`) are logged by the `configure` and `done` hooks. Every configuration load logs `configuration loaded` followed by the content of the loaded configuration, every failed load or reload logs the error. Every allowed flow is logged by `allowed()` (`request allowed` / `response allowed`) and every rejected flow by `forbidden()` (`request blocked`), both with the method, path and source returned by `get_source()`. The removal of a manifest entry is logged by `process_feed_manifest()`. Control characters are removed from every record (`SafeFormatter`) to prevent log injection. The records are listed in Section 8.8. |
| **FDP_IFC.1, FDP_IFF.1** | Every upstream connection is checked by the `server_connect` hook (FDP_IFF.1.5). The mitmproxy options that would relay non HTTP traffic are enforced by `enforce_proxy_options()`, and the TCP, UDP and WebSocket hooks record and drop any such flow (FDP_IFF.1.5). Every request and response is processed by the `request` and `response` hooks. A flow targeting a declared feed is classified by `get_feed()` and `enrich_feed_flow()`, checked by `is_allowed_feed_endpoint()` (R1, R2) and its response filtered by `process_feed_response()` and `process_feed_manifest()` (R5, FDP_IFF.1.3). Other flows are first checked against the allowlists (`url_is_allowed()`, `domain_is_allowed()`, `src_instance_is_allowed()`, FDP_IFF.1.4), then classified by `enrich_flow()`, which resolves the source and destination instances (R1), checked by `can_reach_compartment()`, `can_reach_dst_host_port()` (R3), `is_allowed_endpoint()` and `is_allowed_conditional_endpoint()` (R4), and their content evaluated by `process_request()` and `process_response()` with the `check_*` rule functions (R5). A rejected flow is replaced by a `403 Forbidden` response. |
| **FMT_MSA.3** | The optional settings are read with a `false` default value, the instances, feeds and compartments relationships only exist when declared, the sample configuration `config.json.dist` holds empty rules and allowlists. |
| **FMT_SMF.1** | The configuration file passed with `--set config=` is validated against `config.schema.json` and parsed by `configure()`. Its directory is watched by `ConfigWatcher`, a modification of its content triggers a reload. |
| **FPT_FLS.1** | `configure()` exits at start-up when the configuration is missing or invalid, and keeps the previous configuration when a reload fails, the new configuration only replaces the one in use once fully validated and parsed. The `request` and `response` hooks catch every exception raised while evaluating a flow and reject it. The message parsers (`get_event_from_message()` and similar) reject empty, non JSON and structurally unexpected bodies. |

## 8. Functional Specification

This section describes the TSF interfaces (TSFI) and the behaviour of the TSF at those interfaces.

| TSFI | Interface | Description |
|-|-|-|
| **TSFI-1** | Proxy interface | The HTTP(S) requests sent by the MISP instances to MISP Guard, and the responses of the destinations. Sections 8.1 to 8.5. |
| **TSFI-2** | Configuration file | The JSON configuration file. Section 8.6. |
| **TSFI-3** | Start-up options | The mitmproxy command line options and the files loaded at start-up. Section 8.6.3. |
| **TSFI-4** | Audit records | The log records generated by the TOE. Section 8.8. |

### 8.1. Flow Processing (TSFI-1)

Every request received by MISP Guard is processed as follows; the full decision flow is shown in Section 10.3.

1. **Feed requests**: when the destination host, port and path prefix match a declared feed, the request is processed as described in Section 8.4.
2. **Allowlisted requests**: when the url is in `allowlist.urls` or the host is in `allowlist.domains`, the request is forwarded if its source is a declared instance (Section 8.5).
3. **Instance requests**: otherwise the source and destination must be declared instances, the destination port must be the declared port of the destination instance, the destination compartment must be reachable from the source compartment (Section 8.2.1), and the endpoint must be a mediated one (Section 8.3). The content is then evaluated (Section 8.2).
4. Every upstream connection is additionally restricted to the declared instances at their declared port, the declared feed hosts and ports, and the allowlisted domains; any other connection is refused by MISP Guard.

A rejected request or response is replaced by a `403 Forbidden` response with the body `Forbidden`, and a `request blocked` audit record is generated with the reason (Section 8.7).

### 8.2. Content Rules (TSFI-1)

#### 8.2.1. Compartment Rules
- `compartments_rules.can_reach` maps each compartment to the list of compartments it can reach. A flow between two instances is only allowed if the compartment of the destination instance is in the list of the compartment of the source instance. A compartment can only reach itself if it is listed in its own list.

#### 8.2.2. Origin of the Rules Applied to a Flow
- The content rules applied to a flow are the rules of the instance the data originates from: the **source** instance of the request for the PUSH endpoints (the instance sending the data), and the **destination** instance of the request for the PULL endpoints (the instance serving the data). The rules of a feed apply to the data fetched from that feed.
- The rules therefore define what may leave an instance. The rules are not combined with the ones of the receiving instance.

#### 8.2.3. Taxonomies Rules
- **Required Taxonomies**: events must hold a tag of each required taxonomy. The attributes of an event, including the attributes of its objects, inherit the required taxonomies of the event and do not need to be tagged themselves. Attributes transferred on their own, outside of an event (shadow attributes), must hold a tag of each required taxonomy.
- **Allowed Tags**: for each required taxonomy, a subset of acceptable tags can be specified. Every tag of a required taxonomy held by an event or by one of its attributes must be an allowed one; an event holding a non-allowed tag of a required taxonomy is blocked even if it also holds an allowed one.
- **Blocked Tags**: any event or attribute holding a blocked tag is rejected. As MISP represents the galaxy clusters attached to an event as tags of the event (`misp-galaxy:...`), they can be blocked with this rule.
- **Letter Case**: tags, taxonomies, attribute types, attribute categories, object types and sharing group UUIDs are matched regardless of their letter case.

#### 8.2.4. Distribution Level Rules
- Events, attributes, objects, event reports, galaxy clusters and analyst data whose distribution level is in `blocked_distribution_levels` are rejected. The levels are `0` Organisation Only, `1` Community Only, `2` Connected Communities, `3` All Communities, `4` Sharing Group, `5` Inherit Event.

#### 8.2.5. Sharing Group Rules
- **Blocked Sharing Group UUIDs**: events, attributes and objects assigned to a sharing group in `blocked_sharing_groups_uuids` are rejected.
- **Requesting organisation check**: when the response to a PULL of an event carries the `X-UserOrgUUID` header (enabled by the MISP setting `Security.user_org_uuid_in_response_header` on the serving instance), the event, attributes and objects assigned to a sharing group are rejected unless the organisation identified by the header is a member of the sharing group, or the sharing group includes a server with the `all_orgs` flag, in which case the check is skipped and a warning is logged. The header value only applies to the flow it was received in.

#### 8.2.6. Attribute and Object Rules
- **Blocked Attribute Types** and **Blocked Attribute Categories**: events containing an attribute, or an object attribute, of a blocked type or category are rejected, as are shadow attributes of a blocked type or category.
- **Blocked Object Types**: events containing an object of a blocked template name are rejected.

#### 8.2.7. Rules Applied per Entity

Not every rule can be evaluated on every entity, as not every entity carries the corresponding property:

| Entity | Rules evaluated |
|-|-|
| Event | Blocked tags, required taxonomies and allowed tags, distribution level, blocked sharing group, `X-UserOrgUUID`, and the rules of its attributes, objects, event reports and analyst data. |
| Attribute, object attribute, shadow attribute | Blocked type and category, distribution level, blocked tags, required taxonomies and allowed tags, blocked sharing group, `X-UserOrgUUID`, and the rules of its shadow attributes and analyst data. |
| Object | Distribution level, blocked sharing group, `X-UserOrgUUID`, blocked object type, the rules of its attributes and of its analyst data. |
| Event report | Distribution level only. MISP does not provide the sharing group UUID of an event report. |
| Galaxy cluster | Distribution level only. |
| Analyst data (notes, opinions) | Distribution level only. MISP does not provide the sharing group UUID of analyst data. |
| Analyst data (relationships) | Distribution level, and the rules of the related entity (event, object, attribute, galaxy cluster or analyst data). |
| Sighting | None, see Section 8.3.2. |

An entity that does not carry an optional property (tags, distribution level, sharing group) is not rejected by the rules based on that property; for example an attribute without distribution level is not rejected by the distribution level rules. An entity missing a property the rules require (the type or category of an attribute, the template name of an object, the distribution level of a galaxy cluster) causes the whole message to be rejected as unexpected (FPT_FLS.1).

### 8.3. Endpoint Authorization (TSFI-1)

#### 8.3.1. Mediated Endpoints
MISP Guard only mediates the endpoints required by the functions it supports, listed in Section 18.1.5; every other request is rejected. The search endpoints `[POST]/events/index` and `[POST]/galaxy_clusters/restSearch` are only mediated when their parameters `minimal` and `published` are both set to `1`. The paths of `[POST]/events/add`, `[POST]/events/edit/[UUID]`, `[GET]/events/view` and `[GET]/shadow_attributes/index` are matched as prefixes, so the trailing path elements and query strings used by MISP are accepted; the content of their messages is always evaluated.

A subset of the endpoints is subject to an explicit permission in the configuration and is rejected unless the corresponding setting is enabled. The rejection is logged identifying the endpoint, the instance or feed concerned and the setting that would allow it.

#### 8.3.2. Conditional Endpoints

| Setting | Scope | Endpoints | Default |
|-|-|-|-|
| `allow_sync_auth_key_refresh` | Destination instance, the one holding the key being renewed. | `[POST]/users/resetauthkey/me`. Only the key of the authenticated user itself can be renewed; requests targeting the key of any other user do not match the endpoint and are rejected. | Disabled |
| `allow_sightings` | Destination instance: the instance receiving the sightings for PUSH, the instance the sightings are requested from for PULL. | `[POST]/sightings/bulkSaveSightings/[UUID]`, `[POST]/sightings/filterSightingUuidsForPush/[UUID]` (PUSH), `[POST]/sightings/restSearch/event` (PULL). Their content is forwarded unaltered: sightings convey no distribution level, sharing group, tags, type or category, but they disclose the organisations that made the observations and the attributes they refer to. | Disabled |
| `allow_caching` | Feed. | `[GET]<FEED_URL>/hashes.csv`, see Section 8.4. | Disabled |

### 8.4. Feed Filtering (TSFI-1)

Remote feeds are declared under the `feeds` element of the configuration. Each feed declares its type, its url and its own rule set, using the rules of Section 8.2 except the compartment rules. Only the declared feeds can be fetched, and only by declared MISP instances.

#### 8.4.1. Supported Feed Formats
- Only the `misp` feed format is supported: a directory exposing a manifest of the events available in the feed and one document per event.

#### 8.4.2. Mediated Feed Endpoints

| Endpoint | Description | Condition |
|-|-|-|
| `[GET]<FEED_URL>/manifest.json` | The metadata of the events available in the feed. | Always mediated. |
| `[GET]<FEED_URL>/[UUID].json` | An individual event of the feed. | Always mediated. |
| `[GET]<FEED_URL>/[UUID].asc` | The detached signature of a protected event of the feed. | Always mediated. |
| `[GET]<FEED_URL>/hashes.csv` | The feed cache used by the fetching instance for the correlation lookups. | Only if `allow_caching` is enabled for the feed. |

Every other request towards the host, port and path of a declared feed is rejected.

#### 8.4.3. Two Stage Filtering
1. **Manifest Filtering**: each entry of the manifest is evaluated against the event level rules of the feed, and the entries of the events matching a block rule are removed before the manifest reaches the fetching instance, so those events are never requested. As the manifest only conveys the event tags, the taxonomies rules are the ones effectively applied at this stage. This is the only case in which MISP Guard modifies a mediated message; the events themselves are never modified, they are forwarded unaltered or rejected as a whole.
2. **Event Filtering**: every event document fetched from the feed is evaluated against the complete rule set of the feed, in the same way as an event pulled from another MISP instance.

#### 8.4.4. Response Status Handling
- A feed response with the status code `200` is evaluated as described above.
- A feed response with any other successful status code (`201` to `299`, e.g. `203` or `206`) is rejected, as its content cannot be evaluated reliably and could still be ingested.
- A feed response with a non successful status code (e.g. `304`, `404`, `500`) carries no feed data and is forwarded unaltered. A redirection (`3xx`) is forwarded to the fetching instance; the request that follows it is a new request, subject to the whole policy.

#### 8.4.5. Constraints and Residual Risks
- The events published in a MISP format feed do not convey a distribution level nor a sharing group at the event level. The rules of Sections 8.2.4 and 8.2.5 are evaluated on the entities of the ingested data that do define them.
- The feed cache conveys the hashes of the attribute values and the UUID of the event they belong to. Its content cannot be evaluated against the rules and is forwarded unaltered: an event that the rules would reject can still contribute the hashes of its attribute values to the cache of the fetching instance. The fetching of the feed cache is therefore disabled by default.
- The detached signature of a protected event conveys no event data and is forwarded unaltered. As events are never modified, the signature verification performed by the fetching instance is not affected.
- Feeds are not part of a compartment. The flow from a feed towards a MISP instance is authorized by the declaration of the feed and by the requesting instance being a declared one.

### 8.5. Allowlists (TSFI-1)
- **URLs**: a request whose exact url is in `allowlist.urls` is exempted from the compartment, endpoint and content rules.
- **Domains**: a request to a host in `allowlist.domains` is exempted from those rules, for any path and any port. This should only be used when listing exact urls is impractical.
- **Source Restriction**: the allowlist only exempts a request from the rules, not from the source verification. A request to an allowlisted url or domain is only forwarded if it originates from a declared MISP instance.
- An allowlisted request and its response are logged with `request from allowed url - skipping further processing` and `response from allowed url - skipping further processing`, or with the allowlist match records of Section 8.8.

### 8.6. Configuration (TSFI-2, TSFI-3)

#### 8.6.1. Configuration File
The configuration is a JSON document validated against `config.schema.json` before use. Its structure is:

| Element | Description |
|-|-|
| `allowlist.urls`, `allowlist.domains` | Allowlisted urls and domains (Section 8.5). Required. |
| `compartments_rules.can_reach` | Map of each compartment to the compartments it can reach. Required. |
| `instances.<id>` | Declared MISP instances. Required. Each holds `ip`, `host`, `port`, `compartment_id`, `affiliation` (informative), `allow_sync_auth_key_refresh`, `allow_sightings`, and the rule set. |
| `feeds.<id>` | Declared feeds. Optional. Each holds `type` (`misp`), `url`, `allow_caching`, and the rule set. |
| Rule set | `taxonomies_rules.required_taxonomies`, `taxonomies_rules.allowed_tags`, `taxonomies_rules.blocked_tags`, `blocked_distribution_levels`, `blocked_sharing_groups_uuids`, `blocked_attribute_types`, `blocked_attribute_categories`, `blocked_object_types`. |

The identifiers of instances and compartments are lower case alphanumeric strings with underscores. A source or destination is recognised by its IP address or host name as declared in `ip` and `host`.

#### 8.6.2. Loading and Reloading
- At start-up, a missing or invalid configuration (not JSON, not valid against the schema) is logged and MISP Guard terminates. A schema violation is logged as `invalid configuration: <message> (at: <path of the invalid value>)`, without the schema.
- The directory of the configuration file is watched. When the content of the file changes, the new configuration is validated and fully parsed before it replaces the one in use. If it is missing or invalid, the error is logged and the last valid configuration remains enforced.
- Each successful load logs `configuration loaded` followed by the complete loaded configuration, so the configuration in force at any time, and the changes between two loads, can be reconstructed from the audit records. The identity of the person who modified the file is not recorded by the TOE; it is a matter of the operating system (OE.ACCESS).

#### 8.6.3. Start-up Options (TSFI-3)

| Option | Description |
|-|-|
| `-s mispguard.py` / `--script mispguard.py` | Loads the MISP Guard addon into mitmproxy. |
| `--set config=<file>` | Path of the configuration file. Without it MISP Guard does not start. |
| `--certs *=<file>` | Certificate and private key presented to the MISP instances (environment, OE.TLS). |
| `-p <port>` | Listening port of the proxy (environment). |

The files `logging.yaml` and `config.schema.json` are read from the working directory, and the log file is written to `./logs/misp-guard.log` relative to it: MISP Guard must be started from the `src/` directory of the installation (Section 11.1). The mitmproxy option `--ssl-insecure` (`-k`) disables the verification of the destination certificates and is excluded from the evaluated configuration (OE.TLS). The mitmproxy options `rawtcp`, `websocket`, `tcp_hosts`, `udp_hosts`, `ignore_hosts` and `allow_hosts` are overridden by the TOE (Section 9.4); each override is recorded as `mitmproxy option <name> set to <value>, non HTTP traffic is not allowed`.

### 8.7. Errors (TSFI-1, TSFI-2)

Every rejection results in a `403 Forbidden` response and in an audit record `request blocked: [METHOD]PATH - <reason> - source: <source>`, where `<reason>` is one of the messages below. The same record format is used for the rejections that happen while processing a response.

| Condition | Reason message |
|-|-|
| Undeclared source | `source host <ip> does not exist in instances hosts mapping` |
| Undeclared destination | `destination host <host> does not exist in instances hosts mapping` |
| Endpoint not mediated (preceded by `rejecting non allowed request to <path>` or `rejecting non allowed feed request to <path>`) | `endpoint not allowed` |
| Destination port not allowed | `destination port is not allowed` |
| Compartment not reachable | `cannot reach compartment` |
| Conditional endpoint not enabled (preceded by `endpoint <path> is not enabled for instance <id>, set <setting>: true to allow it`, or the equivalent for a feed) | `endpoint not allowed` |
| Search without `minimal` and `published` | `{'minimal': 1, 'published': 1} is required for /events/index requests` (or `/galaxy_clusters/restSearch`) |
| Message cannot be parsed | `empty message body`, `empty request body`, `invalid JSON body`, `no Event property in request body`, `invalid feed manifest body` |
| Unexpected feed status | `unexpected feed response status code <code>` |
| Unexpected error | `unexpected error, rejecting request` / `unexpected error, rejecting response` |
| Content rule matched | `event has blocked tag: <tag>`, `event is missing required taxonomies`, `<entity> is missing required taxonomy: <taxonomy>`, `<entity> has a non-allowed tag of required taxonomy <taxonomy>: <tag>`, `event has blocked distribution level: <level>`, `event has blocked sharing group uuid: <uuid>`, `event report has blocked distribution level: <level>`, `attribute is missing required taxonomies`, `attribute with a blocked tag: <tag>`, `attribute with a blocked distribution level: <level>`, `attribute with a blocked sharing group uuid: <uuid>`, `attribute with a blocked type: <type>`, `attribute with a blocked category: <category>`, `object with a blocked distribution level: <level>`, `object with a blocked sharing group uuid: <uuid>`, `object with a blocked type: <name>`, `galaxy cluster has blocked distribution level: <level>`, `analyst data has blocked distribution level: <level>`, `user with organisation uuid: <uuid> (X-UserOrgUUID) not in sharing group` |

An upstream connection refused by the connection check is logged as `destination port <port> for host <host> is not allowed` when the host is a declared instance, and fails with the error `connection not allowed.`.

Configuration errors are described in Section 8.6.2: `failed to load config file: <error>`, `failed to load config file, use: --set config=config.json`, `failed to reload config file, keeping the previous configuration: <error>`, `config file <file> not found, keeping the previous configuration`.

### 8.8. Audit Records (TSFI-4)

The records are written in the format `<date> <time>,<ms> - <logger> - <level> - <message>` to `logs/misp-guard.log`, rotated daily, and to the standard output.

| Event | Level | Message |
|-|-|-|
| Start-up, configuration load and reload | INFO | `configuration loaded`, followed by the loaded configuration, then `MispGuard initialized` |
| Configuration file modified | INFO | `<file> modified, reloading addon...` |
| Configuration load failure | ERROR | See Section 8.6.2 |
| Shutdown | INFO | `MispGuard shutting down` |
| Request or response forwarded | INFO | `request allowed: [METHOD]PATH - source: <source>`, `response allowed: [METHOD]PATH - source: <source>`; for instance requests also `received request - [METHOD]PATH`, for feed requests `received feed request - [METHOD]PATH` |
| Allowlist match | INFO | `url <url> was allowed by the allowlist`, `domain <host> was allowed by the allowlist`, `request from allowed url - skipping further processing`, `response from allowed url - skipping further processing` |
| Request or response rejected | ERROR | `request blocked: [METHOD]PATH - <reason> - source: <source>`, see Section 8.7 |
| Feed manifest entry removed | INFO | `event <uuid> removed from the <feed> feed manifest - <reason>`, `<n> of <m> events removed from the <feed> feed manifest` |
| Feed signature or cache forwarded | INFO | `<feed> feed event signature response, passthrough`, `<feed> feed cache response, passthrough` |
| Non HTTP traffic (TCP, UDP, WebSocket) | ERROR | `request blocked: [TCP\|UDP\|WebSocket]<host>:<port> - non HTTP traffic not allowed - source: <source>` |
| mitmproxy option overridden | INFO | `mitmproxy option <name> set to <value>, non HTTP traffic is not allowed` |
| Sharing group with `all_orgs` server | WARNING | `sharing group server with all_orgs flag found, skip X-UserOrgUUID check` |

`<source>` is the source IP address followed, for declared instances, by the instance identifier between parentheses. The records do not contain event content: they contain the paths (which may include event UUIDs), the reasons of the rejections (which may include tag names, attribute types and categories, object names, distribution levels and sharing group UUIDs), and the loaded configuration. Control characters are removed from every record.

Records at DEBUG level are not written to the log file. They are not part of the audit trail and, when enabled on the standard output, include the title (`info`) of the processed events.

## 9. Security Architecture

### 9.1. Secure Initialisation
MISP Guard is loaded by mitmproxy as an addon. Its logging is configured from `logging.yaml` when the addon is imported, before any flow is processed. The configuration is validated against the schema and fully parsed before being applied; without a valid configuration the addon terminates the mitmproxy process with the exit status `1`, so no traffic is proxied without the addon. The optional functions default to disabled (FMT_MSA.3).

### 9.2. Self Protection
- The TOE exposes no management interface over the network. The only management interface is the configuration file, protected by the operating system (OE.ACCESS).
- The content of the mediated messages is only parsed as JSON and compared with the configured values; it is never executed, used to build file paths, or used to modify the configuration. A reload is only triggered by a change of the configuration file on disk.
- The flow scoped values derived from a message (e.g. the `X-UserOrgUUID` header) are kept in a per flow copy of the rules and never written to the shared configuration.
- Control characters are removed from the audit records, so a mediated message cannot forge log records.
- The TOE runs with the privileges of the user running mitmproxy; that user must not be privileged (Section 11.1).

### 9.3. Domain Separation
Each HTTP flow is processed independently in the hooks invoked by mitmproxy, with its own classification and its own copy of the applicable rules. The configuration is replaced as a whole on reload, so a flow is evaluated either entirely with the previous or entirely with the new configuration values it reads.

### 9.4. Non-Bypassability
- **Network**: the MISP instances can only reach each other and the feed hosts through MISP Guard (OE.NETWORK).
- **Connections**: every upstream connection opened by mitmproxy is checked by the `server_connect` hook and refused unless its destination is a declared instance at its declared port, a declared feed host and port, or an allowlisted domain.
- **Requests and responses**: every HTTP request and response is presented by mitmproxy to the `request` and `response` hooks. The hooks deny by default: a request that is not a declared feed request, an allowlisted request or an instance request passing every check is rejected, and any exception during the evaluation rejects the flow.
- **Non HTTP traffic**: mitmproxy can relay traffic that it does not parse as HTTP (raw TCP inside a `CONNECT` tunnel, a protocol spoken first by the server, UDP, WebSockets after an upgrade, ignored hosts) without presenting it to the HTTP hooks. With mitmproxy 12.1.1 and its default options, raw bytes sent inside a `CONNECT` tunnel to a declared instance were relayed in both directions without any record of the TOE. The TOE therefore enforces the mitmproxy options `rawtcp=false`, `websocket=false` and empty `tcp_hosts`, `udp_hosts`, `ignore_hosts` and `allow_hosts` at every configuration, overriding the command line, so all the traffic is parsed as HTTP and presented to the hooks: non HTTP data is not relayed and a `101 Switching Protocols` response closes the connection. As a second line of defence, the TCP, UDP and WebSocket hooks record a `request blocked` audit record and drop the content of every message (`flow.kill()` does not stop these flows in mitmproxy 12.1.1). Unmodified MISP instances only use HTTP(S) through the proxy (A.UNMODIFIED_MISP), and the correctness of the HTTP parsing is a property of the mitmproxy version of the evaluated configuration (A.PLATFORM).

### 9.5. TLS Interception
The MISP synchronization protocol and the fetching of a remote feed are carried over HTTPS. To evaluate the content, MISP Guard terminates the connection of the requesting instance and opens a separate connection towards the destination. As a consequence:
- **Key material**: MISP Guard holds the private key of the certificate presented to the MISP instances (`--certs`). Its compromise would allow an attacker to impersonate the destinations towards the instances that trust it. It must be readable only by the user running MISP Guard (OE.TLS, OE.ACCESS).
- **Trust**: the MISP instances must trust that certificate only for the synchronization performed through MISP Guard. Adding it to a system wide trust store extends the trust beyond its purpose.
- **Plaintext in memory**: the content of every mediated exchange exists in clear text in the memory of the TOE while the rules are evaluated. The TOE keeps no reference to a flow once it has been processed (no cache keyed by the flow). No event content is written to disk.
- **Authentication of the destination**: mitmproxy verifies the certificate of the destination by default. The option `--ssl-insecure` (`-k`) disables this verification and must not be used (OE.TLS).

The TLS implementation is a property of mitmproxy, outside the TOE.

## 10. TOE Design

### 10.1. Subsystems

The TSF is implemented in a single Python module, `src/mispguard.py`, organised in the following subsystems:

| Subsystem | Implementation | Behaviour | SFRs |
|-|-|-|-|
| **Interception** | mitmproxy hooks of the `MispGuard` class: `load`, `configure`, `server_connect`, `request`, `response`, `tcp_start`, `tcp_message`, `udp_start`, `udp_message`, `websocket_start`, `websocket_message`, `done` | Entry points invoked by mitmproxy. Dispatches each flow to the feed, allowlist or instance processing, catches every exception, and rejects by default. | FDP_IFF.1, FPT_FLS.1 |
| **Configuration Manager** | `configure`, `enforce_proxy_options`, `watch_config_dir`, `ConfigWatcher` | Validates and parses the configuration, builds the host to instance mapping and the parsed feeds, keeps the last valid configuration, triggers reloads on file changes. | FMT_SMF.1, FMT_MSA.3, FPT_FLS.1 |
| **Flow Classification** | `get_feed`, `enrich_feed_flow`, `enrich_flow`, `MISPHTTPFlow`, endpoint tables `allowed_endpoints`, `conditional_endpoints`, `misp_feed_endpoints` | Identifies the feed, the source and destination instances and compartments, and the kind of message (event, galaxy cluster, sighting, analyst data, feed manifest, ...). | FDP_IFF.1 (R1, R2) |
| **Authorization** | `url_is_allowed`, `domain_is_allowed`, `src_instance_is_allowed`, `get_src_instance_id`, `get_dst_instance_id`, `can_reach_compartment`, `can_reach_dst_host_port`, `is_allowed_endpoint`, `is_allowed_conditional_endpoint`, `is_allowed_feed_endpoint` | Evaluates the source, destination, compartment, port and endpoint rules. | FDP_IFF.1 (R1 to R4, FDP_IFF.1.4, FDP_IFF.1.5) |
| **Message Processing** | `process_request`, `process_response`, `process_feed_request`, `process_feed_response`, `process_feed_manifest`, `process_event`, `process_shadow_attributes`, `process_galaxy_clusters`, `process_sightings`, `process_analyst_data`, `get_rules`, `get_feed_rules`, `get_*_from_message` | Parses the message bodies, selects the rule set of the originating instance or feed, sanitizes manifests, and invokes the rule engine. | FDP_IFF.1 (R5, FDP_IFF.1.3), FPT_FLS.1 |
| **Rule Engine** | `check_*` functions | Evaluates the content rules on events, attributes, objects, event reports, galaxy clusters and analyst data, raising `ForbiddenException` on a match. | FDP_IFF.1 (R5) |
| **Audit** | Module level logging set-up, `sanitize_log_input`, `SafeFormatter`, `forbidden`, `forbidden_connection`, `allowed`, `get_source` | Generates the audit records, rejects flows with a `403` response. | FAU_GEN.1 |

### 10.2. Interactions
1. mitmproxy invokes `load` and `configure` at start-up; the Configuration Manager loads the configuration and schedules the watcher.
2. For each upstream connection, mitmproxy invokes `server_connect`, which uses the configuration to accept or refuse it.
3. For each request, mitmproxy invokes `request`: Flow Classification identifies the flow, Authorization evaluates it, Message Processing evaluates the content with the Rule Engine, and Audit records the decision. A rejection sets a `403` response, which mitmproxy returns without contacting the destination.
4. For each response, mitmproxy invokes `response`, which follows the same sequence on the response content.
5. On a change of the configuration file, `ConfigWatcher` invokes `configure`.
6. At shutdown, mitmproxy invokes `done`, which stops the watcher.

### 10.3. Decision Flow

<!-- The original figure of this workflow, superseded by the flowchart below, is kept
     at img/filtering-workflow.png. It predates the feed ingestion and the endpoint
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

The feed responses are additionally subject to the status handling of Section 8.4.4, and the feed requests from an undeclared source are rejected when the flow is classified.

## 11. Guidance

The installation and setup instructions are in the `README.md` file of the repository at the tag `v1.5`. The project wiki is not versioned with the TOE and is not part of the evaluated guidance. The procedures below complement the README and take precedence over it for the evaluated configuration.

### 11.1. Preparative Procedures (AGD_PRE.1)

1. **Verify the delivery** as described in Section 12.3.
2. **Install the evaluated configuration**: Python 3.12 and, in a virtual environment, the locked dependencies of Section 3.1 (`pip` verifies their hashes and refuses any other version):
   ```
   $ cd misp-guard/src
   $ python3.12 -m venv .venv
   $ . .venv/bin/activate
   $ pip install -r requirements.txt
   ```
3. **Create a dedicated, non privileged user** to run MISP Guard. Only this user can write `src/logs/`. The configuration file, `config.schema.json` and `logging.yaml` are only writable by the administrators and readable by the MISP Guard user.
4. **Generate the interception certificate and key** (OE.TLS), store them in a file readable only by the MISP Guard user, and configure each MISP instance to trust that certificate for its synchronization only, not in a system wide trust store.
5. **Configure the log retention**: set `handlers.file.backupCount` in `logging.yaml` to at least `1825` (five years with the default daily rotation). Forward the logs to a protected log management system if the local storage cannot guarantee their retention (OE.AUDIT).
6. **Write the configuration** from `config.json.dist`: declare every instance with its `ip`, `host`, `port` and `compartment_id`, the compartments rules, the rule set of each instance and feed, and keep the allowlists empty unless strictly needed. Keep `allow_sightings`, `allow_sync_auth_key_refresh` and `allow_caching` disabled unless the residual risks of Sections 8.3.2 and 8.4.5 are accepted.
7. **Start MISP Guard from the `src/` directory**, without `--ssl-insecure` (`-k`) and without `-v`:
   ```
   $ mitmdump -s mispguard.py -p 8888 --certs *=cert.pem --set config=config.json
   ```
   Check that the log contains `MispGuard initialized`.
8. **Configure the MISP instances** to use MISP Guard as proxy (`Proxy.host`, `Proxy.port`), and the network so that they cannot communicate by any other path (OE.NETWORK).
9. The containerized deployment of the `misp-docker` project, whose example uses `--ssl-insecure`, is not the evaluated configuration.

### 11.2. Operational Guidance (AGD_OPE.1)

**Role**: the only role is the administrator, who manages the configuration and reviews the logs through the operating system. The MISP instances are not users of the TOE; they are subjects of the flow policy.

**Security impact of the settings**:

| Setting | Secure value | Impact when relaxed |
|-|-|-|
| `compartments_rules.can_reach` | Only the required relationships | Data can flow between the compartments listed. |
| `taxonomies_rules`, `blocked_*` | Per the organisation's policy | Fewer rules means more data is released. |
| `allowlist.urls`, `allowlist.domains` | Empty | Allowlisted requests bypass the compartment, endpoint and content rules. A domain allows any path and port. |
| `allow_sightings` | `false` | Sightings are forwarded without inspection and disclose the observing organisations. |
| `allow_sync_auth_key_refresh` | `false` | The synchronization user can renew its own key on the destination. |
| `allow_caching` | `false` | The hashes of the values of non compliant feed events can reach the fetching instance. |

**Changing the configuration**: edit the configuration file in place. The change is applied automatically; check that the log contains `configuration loaded` and not `failed to reload config file`. If the reload failed, the previous configuration is still enforced.

**Reviewing the logs** (OE.AUDIT): the log file is a text file that can be reviewed with standard tools, for example:
```
$ grep "request blocked" logs/misp-guard.log*
$ grep -E "configuration loaded|failed to (re)?load|shutting down" logs/misp-guard.log*
$ grep "removed from the" logs/misp-guard.log*
```
The administrators review the logs periodically, escalate the anomalies, and configure their log monitoring system to raise alerts on `request blocked` records where required.

**Secure state**: MISP Guard is in a secure state when it runs with a valid configuration. When it is stopped, no traffic flows between the instances, as they have no other path (OE.NETWORK).

## 12. Life-Cycle Support

### 12.1. Configuration Management Capabilities (ALC_CMC.2)
- The TOE is developed in the Git repository https://github.com/MISP/misp-guard. Every change is a commit, and changes are integrated through pull requests in the `main` branch.
- Each release is uniquely identified by a signed annotated tag (`vX.Y` or `vX.Y.Z`) and the corresponding commit. The TOE of this evaluation is identified by the tag `v1.5`.
- The version of this document and the TOE version it covers are stated in its header, and the document is part of the tagged revision.
- The automated tests are executed by the continuous integration on every push and pull request, on Python 3.12 and 3.13, with the dependency versions of `src/requirements.txt`.

### 12.2. Configuration Management Scope (ALC_CMS.2)

| Configuration item | Location |
|-|-|
| TOE implementation | `src/mispguard.py`, `src/config.schema.json`, `src/logging.yaml`, `src/config.json.dist` |
| Dependencies list | `src/requirements.in` and the lock file with hashes `src/requirements.txt`, evaluated versions in Section 3.1 |
| Tests | `src/test/` |
| Continuous integration | `.github/workflows/test.yml` |
| Guidance | `README.md`, Section 11 of this document |
| Security flaw reporting policy | `SECURITY.md` |
| Evaluation evidence | `docs/Common Criteria EAL 2 Evaluation.md`, `docs/img/` |

The dependencies are maintained by third parties and are not under the configuration management of the TOE; their exact versions and the hashes of their distribution files are under configuration management in `src/requirements.txt`.

### 12.3. Delivery (ALC_DEL.1)
- The TOE is delivered from the GitHub repository over HTTPS. The release is the content of the repository at the tag `v1.5`.
- The release tags are signed with OpenPGP. The tag `v1.5` must be verified before installation:
  ```
  $ git clone https://github.com/MISP/misp-guard.git
  $ cd misp-guard
  $ git tag -v v1.5
  $ git checkout v1.5
  ```
  `git tag -v` must report a good signature from the key with the fingerprint `3404 0B06 55C2 EE04 2E28 2B80 DE5C 0DBA 3814 F9B1`, obtained from a trusted source, otherwise the delivery must not be used.
- Container images published by other projects are not part of the delivery of the TOE.

### 12.4. Security Flaw Reporting
Security vulnerabilities are reported to CIRCL, encrypted with the key published in `SECURITY.md`, and not through public issues. Confirmed vulnerabilities are fixed in a new release, a CVE is requested even for minor issues, and the fixes are listed in the release notes and in Section 14.2. This is not a claim of ALC_FLR, which is not part of EAL 2.

## 13. Tests

### 13.1. Test Approach (ATE_FUN.1)
The tests are automated with `pytest` in `src/test/test_misp_guard.py`. Each test builds mitmproxy flows (requests and responses) with the test configuration `src/test/test_config.json`, invokes the hooks of the addon, and checks the outcome: the status code of the response (`403` for a rejection, the original one otherwise), the content of the forwarded message for the manifest sanitization, and the audit records produced. The PUSH and PULL content rules are tested with data driven scenarios described in `src/test/test_push_scenarios.json` and `src/test/test_pull_scenarios.json`, using the MISP messages of `src/test/fixtures/`. Each scenario states the message, the endpoint and the expected outcome. Both positive (forwarded) and negative (rejected) cases are covered.

### 13.2. Test Environment
The tests run on the evaluated configuration of Section 3.1 without network access: the flows are built in memory and no MISP instance is needed. They are reproduced from the `src/` directory with:
```
$ pip install pytest pytest-asyncio
$ pytest -v
```

### 13.3. Results
All tests pass on the evaluated revision; the complete output is in Section 18.3. The line coverage of the test suite exceeds 80%.

### 13.4. Test Coverage (ATE_COV.1)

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
| TSFI-1 | Malformed messages (FPT_FLS.1) | `test_pull_event_empty_response_invalid_json`, `test_feed_invalid_manifest_is_blocked`, `test_feed_signature_of_non_event_is_blocked`, `test_feed_non_200_success_response_is_blocked[*]` |
| TSFI-2 | Configuration loading, validation and reload (FMT_SMF.1, FPT_FLS.1) | `test_no_config_file`, `test_invalid_config_file`, `test_schema_validation_error_does_not_log_schema`, `test_config_reload` |
| TSFI-3 | Start-up with and without configuration | `test_no_config_file`, and every test through `MispGuard initialized` |
| TSFI-4 | Audit records (FAU_GEN.1) | `test_allowed_flow_is_logged_with_source`, `test_blocked_flow_is_logged_with_source`, `test_shutdown_is_logged`, `test_dst_port_not_allowed` and `test_compartment_not_reachable` (a single record per rejection), and the log assertions of the other tests |
| TSFI-1, TSFI-3 | Non HTTP traffic (Section 9.4) | `test_non_http_proxy_options_are_enforced`, `test_non_http_flow_is_blocked[*]`, `test_websocket_flow_is_blocked` |
| — | No flow kept in memory after its processing (Section 9.5) | `test_flow_checks_do_not_keep_flows_in_memory` |

The `--certs` option is a mitmproxy function outside the TOE.

### 13.5. Independent Testing (ATE_IND.2)
In this developer evaluation the tests were executed by the developer. An independent evaluator can reproduce them with the procedure of Section 13.2 on the delivered revision.

## 14. Vulnerability Assessment

### 14.1. Third Party Assessment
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

### 14.2. Developer Reviews
The review of revision 1.3 of this document against the code identified the following issues, fixed in v1.4:

| Severity | Description | Fix |
|-|-|-|
| Medium | Feed responses with a successful status code other than 200 (e.g. 203, 206) were forwarded without being filtered, allowing a feed host to bypass the filtering rules. | [#24](https://github.com/MISP/misp-guard/pull/24) |
| Low | An event holding an allowed and a non-allowed tag of a required taxonomy (e.g. `tlp:clear` and `tlp:amber`) was forwarded, as the allowed tags check passed on the first allowed tag. | [#23](https://github.com/MISP/misp-guard/pull/23) |
| Low | Attribute categories and the tags of the required taxonomies were matched case sensitively (completion of ID 004). | [#27](https://github.com/MISP/misp-guard/pull/27) |
| Informational | Sightings were forwarded without inspection, while this document stated they were inspected. They are now only synchronized towards the instances where it has been explicitly enabled. | [#29](https://github.com/MISP/misp-guard/pull/29) |
| Informational | Feed events holding objects, event reports or analyst data were always rejected, as their missing distribution level caused an error. The issue failed closed. | [#25](https://github.com/MISP/misp-guard/pull/25) |
| Informational | An invalid configuration file loaded while running was applied before being validated. The issue failed closed. | [#28](https://github.com/MISP/misp-guard/pull/28) |

The following issue was fixed after v1.4 and is included in v1.5:

| Severity | Description | Fix |
|-|-|-|
| Low | The `X-UserOrgUUID` value received in a response could be kept in the shared rules and applied to later flows. It is now scoped to the flow it was received in. | [#35](https://github.com/MISP/misp-guard/pull/35) |
| Low | The compartment and destination port checks were cached by flow (`functools.lru_cache`), keeping up to 128 processed flows, with their message bodies, referenced in memory. The cache was removed. | v1.5 |
| Informational | A configuration rejected by the schema was logged together with the schema. Only the validation message and the path of the invalid value are now logged. | v1.5 |
| Informational | The compartment and destination port rejections produced two `request blocked` records, the first one without source. They now produce a single record with the reason and the source. | v1.5 |
| Medium | Non HTTP traffic was relayed without evaluation: with the default mitmproxy options, raw bytes sent inside a `CONNECT` tunnel to a declared instance (or sent first by that instance) were forwarded in both directions without being presented to the addon and without any MISP Guard record, a channel between two declared instances bypassing every content rule. The TOE now enforces the mitmproxy options that keep all the traffic in the HTTP parser, and records and drops any TCP, UDP or WebSocket flow (Section 9.4). | v1.5 |
| Informational | The dependencies were not pinned and the continuous integration tested Python versions not supported by the evaluated mitmproxy version. `src/requirements.txt` now locks all the dependencies with their hashes and the continuous integration runs on Python 3.12 and 3.13. | v1.5 |

The review of revision 1.4 of this document identified statements that did not match the code: galaxy clusters and analyst data were described as evaluated against every rule while only their distribution level is evaluated; the `[POST]/sightings/filterSightingUuidsForPush/[UUID]` endpoint was not listed; configuration changes were described as logged per attribute while the full loaded configuration is logged; log review scripts were mentioned that do not exist; access controls enforced by the operating system were described as TOE functions. These statements are corrected in this revision.

### 14.3. Residual Risks
The following properties of the TOE are known and accepted; they are mitigated by the environment or by the configuration:

| Residual risk | Mitigation |
|-|-|
| The metadata returned by the index and negotiation endpoints (`/events/index` minimal results, `/events/filterEventIdsForPush`, `/servers/getAvailableSyncFilteringRules`, `/users/view/me.json`, `/analyst_data/indexMinimal`) is forwarded without content evaluation; it discloses identifiers, timestamps and, for the filtering rules endpoint, the names of the tags and organisations available on the remote instance. | The searches are restricted to `minimal` and `published` results. The event content is evaluated when the event itself is transferred. |
| Event reports, galaxy clusters and analyst data are only evaluated on their distribution level. | Limitation of the data provided by MISP (Section 8.2.7). |
| The `X-UserOrgUUID` check is skipped for sharing groups including a server with the `all_orgs` flag. | A warning is logged. |
| Sightings and the feed cache are forwarded without evaluation when enabled. | Disabled by default (Sections 8.3.2, 8.4.5). |
| Allowlisted urls and domains bypass the compartment, endpoint and content rules. | Source restriction to declared instances; allowlists empty by default (Section 11.2). |
| A `CONNECT` tunnel to a declared destination opens the upstream TCP connection before any data is evaluated. | No data is relayed unless it is parsed as HTTP and allowed by the hooks (Section 9.4). |
| The destination is not authenticated if mitmproxy runs with `--ssl-insecure`. | Excluded from the evaluated configuration (OE.TLS). |
| Sources are identified by their IP address. | OE.NETWORK prevents spoofing from outside the isolated networks. |

## 15. Evaluation Results

The developer evaluation of MISP Guard v1.5 against the EAL 2 assurance components found the following:
- **ASE**: the Security Target (Sections 2 to 7) defines the security problem, the objectives and the requirements, with their rationale and dependency analysis.
- **ADV**: the functional specification (Section 8) describes every TSF interface with its parameters, actions and errors; the security architecture (Section 9) and the basic design (Section 10) describe how the TSF is protected and structured.
- **AGD**: the preparative and operational procedures (Section 11) complement the README for the evaluated configuration.
- **ALC**: the TOE is under Git configuration management with signed release tags, and its delivery can be verified (Section 12).
- **ATE**: the automated tests cover every TSFI and pass on the evaluated revision (Section 13).
- **AVA**: the findings of the third party assessment and of the developer reviews are fixed; the residual risks are documented (Section 14).

No non-conformance remains open for the claims of this document. The features of Section 3.3 that are not provided by the TOE (log retention, alerts, fault recovery and deployment as a virtual appliance) have to be fulfilled by the environment. As stated in Section 2.1, this result is the developer's own assessment and does not constitute a certification.

## 16. Conclusion

MISP Guard addresses its objective of preventing data leaks during synchronization between MISP instances and during the ingestion of remote feeds, as a control independent from the sharing mechanisms of MISP. Its deny by default flow policy, its fail secure behaviour and its audit records support the controlled exchange of threat intelligence. These properties hold under the assumptions of Section 4.4, in particular the network isolation of the MISP instances, the protection of the configuration, logs and interception key by the operating system, and a configuration following the guidance of Section 11.

## 17. References
- GitHub repository: https://github.com/MISP/misp-guard
- mitmproxy: https://mitmproxy.org/
- MISP Guard blog post: https://www.misp-project.org/2022/09/13/misp-guard.html/
- Common Criteria for Information Technology Security Evaluation, CC:2022 Revision 1, Parts 1 to 5: https://www.commoncriteriaportal.org/
- Common Methodology for Information Technology Security Evaluation, CEM:2022 Revision 1.

## 18. Appendices
### 18.1. MISP Synchronization and Feed Ingestion
#### 18.1.1. PUSH Method
```mermaid
sequenceDiagram
    participant MISP Internal 
    participant MISP Guard
    participant MISP External

    rect rgb(191, 223, 255)
    note right of MISP Internal: PUSH Events 

    MISP External->>MISP Guard: [GET]/servers/getVersion
    MISP Guard->>MISP Internal: [GET]/servers/getVersion
    MISP Internal->>MISP Guard: [GET]/servers/getVersion
    MISP Guard->>MISP External: [GET]/servers/getVersion

    MISP External->>MISP Guard: [POST]/events/filterEventIdsForPush
    MISP Guard->>MISP Internal: [POST]/events/filterEventIdsForPush
    MISP Internal->>MISP Guard: [POST]/events/filterEventIdsForPush
    MISP Guard->>MISP External: [POST]/events/filterEventIdsForPush
    
    MISP External->>MISP Guard: [HEAD]/events/view/[UUID]
    MISP Guard->>MISP Internal: [HEAD]/events/view/[UUID]
    MISP Internal->>MISP Guard: [HEAD]/events/view/[UUID]
    MISP Guard->>MISP External: [HEAD]/events/view/[UUID]
    
    rect rgb(191, 223, 255)
    note left of MISP Guard: 404: If the event does not exists in MISP Internal
    MISP External->>+MISP Guard: [POST]/events/add
    note right of MISP Guard: Outgoing Event is inspected and rejected with 403 if any block rule matches
    MISP Guard->>-MISP Internal: [POST]/events/add
    MISP Internal->>MISP Guard: [POST]/events/add
    MISP Guard->>MISP External: [POST]/events/add
    end

    rect rgb(191, 223, 255)
    note left of MISP Guard: 200: If the event already exists in MISP Internal
    MISP External->>+MISP Guard: [POST]/events/edit/[UUID]
    note right of MISP Guard: Outgoing Event is inspected and rejected with 403 if any block rule matches
    MISP Guard->>-MISP Internal: [POST]/events/edit/[UUID]
    MISP Internal->>MISP Guard: [POST]/events/edit/[UUID]
    MISP Guard->>MISP External: [POST]/events/edit/[UUID]
    end
    end 

    rect rgb(191, 223, 255)
    note right of MISP Internal: PUSH GalaxyClusters
    MISP External->>+MISP Guard: [POST]/galaxies/pushCluster
    note right of MISP Guard: Outgoing Galaxy Cluster is rejected with 403 if its distribution level is blocked
    MISP Guard->>-MISP Internal: [POST]/galaxies/pushCluster
    MISP Internal->>MISP Guard: [POST]/galaxies/pushCluster
    MISP Guard->>MISP External: [POST]/galaxies/pushCluster
    end

    rect rgb(191, 223, 255)
    note right of MISP Internal: PUSH Sightings
    MISP External->>+MISP Guard: [POST]/sightings/filterSightingUuidsForPush/[UUID]
    note right of MISP Guard: Rejected with 403 unless `allow_sightings` is enabled for the destination instance, sightings convey no data the filtering rules apply to
    MISP Guard->>-MISP Internal: [POST]/sightings/filterSightingUuidsForPush/[UUID]
    MISP Internal->>MISP Guard: [POST]/sightings/filterSightingUuidsForPush/[UUID]
    MISP Guard->>MISP External: [POST]/sightings/filterSightingUuidsForPush/[UUID]

    MISP External->>+MISP Guard: [POST]/sightings/bulkSaveSightings/[UUID]
    note right of MISP Guard: Rejected with 403 unless `allow_sightings` is enabled for the destination instance
    MISP Guard->>-MISP Internal: [POST]/sightings/bulkSaveSightings/[UUID]
    MISP Internal->>MISP Guard: [POST]/sightings/bulkSaveSightings/[UUID]
    MISP Guard->>MISP External: [POST]/sightings/bulkSaveSightings/[UUID]
    end
    
    rect rgb(191, 223, 255)
    note right of MISP Internal: PUSH AnalystData
    MISP External->>+MISP Guard: [POST]/analyst_data/filterAnalystDataForPush
    MISP Internal->>MISP Guard: [POST]/analyst_data/filterAnalystDataForPush
    MISP Guard->>MISP External: [POST]/analyst_data/filterAnalystDataForPush

    MISP External->>+MISP Guard: [POST]/analyst_data/pushAnalystData
    note right of MISP Guard: Outgoing Analyst Data is rejected with 403 if its distribution level, or a rule of a related entity, matches
    MISP Guard->>-MISP Internal: [POST]/analyst_data/pushAnalystData
    MISP Internal->>MISP Guard: [POST]/analyst_data/pushAnalystData
    MISP Guard->>MISP External: [POST]/analyst_data/pushAnalystData
    end
```
#### 18.1.2. PULL Method

```mermaid
sequenceDiagram
    participant MISP Internal
    participant MISP Guard
    participant MISP External

    rect rgb(191, 223, 255)
    note right of MISP Internal: PULL Events 
    MISP Internal->>MISP Guard: [GET]/servers/getVersion
    MISP Guard->>MISP External: [GET]/servers/getVersion
    MISP External->>MISP Guard: [GET]/servers/getVersion
    MISP Guard->>MISP Internal: [GET]/servers/getVersion

    MISP Internal->>+MISP Guard: [POST]/events/index
    note right of MISP Guard: Only `minimal` and `published` search requests to /events/index are allowed
    MISP Guard->>-MISP External: [POST]/events/index
    MISP External->>MISP Guard: [POST]/events/index
    MISP Guard->>MISP Internal: [POST]/events/index

    MISP Internal->>MISP Guard: [GET]/events/view/[UUID]
    MISP Guard->>MISP External: [GET]/events/view/[UUID]
    MISP External->>+MISP Guard: [GET]/events/view/[UUID]
    note right of MISP Guard: Incoming Event is inspected and rejected with 403 if any block rule matches
    MISP Guard->>-MISP Internal: [GET]/events/view/[UUID]
    end

    rect rgb(191, 223, 255)
    note right of MISP Internal: PULL ShadowAttributes 
    MISP Internal->>MISP Guard: [GET]/shadow_attributes/index
    MISP Guard->>MISP External: [GET]/shadow_attributes/index
    MISP External->>+MISP Guard: [GET]/shadow_attributes/index
    note right of MISP Guard: Incoming Shadow Attributes are inspected and rejected with 403 if any block rule matches
    MISP Guard->>-MISP Internal: [GET]/shadow_attributes/index
    end

    rect rgb(191, 223, 255)
    note right of MISP Internal: GalaxyClusters 
    MISP Internal->>+MISP Guard: [POST]/galaxy_clusters/restSearch
    note right of MISP Guard: Only `minimal` and `published` search requests to /galaxy_clusters/restSearch are allowed
    MISP Guard->>-MISP External: [POST]/galaxy_clusters/restSearch
    MISP External->>MISP Guard: [POST]/galaxy_clusters/restSearch
    MISP Guard->>MISP Internal: [POST]/galaxy_clusters/restSearch

    MISP Internal->>MISP Guard: [GET]/galaxy_clusters/view/[UUID]
    MISP Guard->>MISP External: [GET]/galaxy_clusters/view/[UUID]
    MISP External->>+MISP Guard: [GET]/galaxy_clusters/view/[UUID]
    note right of MISP Guard: Incoming Galaxy Cluster is rejected with 403 if its distribution level is blocked
    MISP Guard->>-MISP Internal: [GET]/galaxy_clusters/view/[UUID]
    end

    rect rgb(191, 223, 255)
    note right of MISP Internal: PULL Sightings 
    MISP Internal->>+MISP Guard: [POST]/sightings/restSearch/event
    note right of MISP Guard: Rejected with 403 unless `allow_sightings` is enabled for the destination instance, sightings convey no data the filtering rules apply to
    MISP Guard->>-MISP External: [POST]/sightings/restSearch/event
    MISP External->>MISP Guard: [POST]/sightings/restSearch/event
    MISP Guard->>MISP Internal: [POST]/sightings/restSearch/event
    end
    
    rect rgb(191, 223, 255)
    note right of MISP Internal: PULL AnalystData 
    MISP Internal->>MISP Guard: [POST]/analyst_data/indexMinimal
    MISP Guard->>MISP External: [POST]/analyst_data/indexMinimal
    MISP External->>+MISP Guard: [POST]/analyst_data/indexMinimal
    MISP Guard->>-MISP Internal: [POST]/analyst_data/indexMinimal

    MISP Internal->>MISP Guard: [GET]/analyst_data/index/[Note|Opinion|Relationship]/uuid[]:[UUID].json
    MISP Guard->>MISP External: [GET]/analyst_data/index/[Note|Opinion|Relationship]/uuid[]:[UUID].json
    MISP External->>+MISP Guard: [GET]/analyst_data/index/[Note|Opinion|Relationship]/uuid[]:[UUID].json
    note right of MISP Guard: Incoming Analyst Data is rejected with 403 if its distribution level, or a rule of a related entity, matches
    MISP Guard->>-MISP Internal: [GET]/analyst_data/index/[Note|Opinion|Relationship]/uuid[]:[UUID].json
    end

```
#### 18.1.3. Feed Fetch Method

The paths below are relative to the url of the feed declared in the configuration.

```mermaid
sequenceDiagram
    participant MISP Internal
    participant MISP Guard
    participant Feed

    rect rgb(191, 223, 255)
    note right of MISP Internal: FETCH Feed
    MISP Internal->>MISP Guard: [GET]/manifest.json
    MISP Guard->>Feed: [GET]/manifest.json
    Feed->>+MISP Guard: [GET]/manifest.json
    note right of MISP Guard: The event metadata of the manifest is inspected and the entries of the events matching a block rule are removed
    MISP Guard->>-MISP Internal: [GET]/manifest.json

    MISP Internal->>MISP Guard: [GET]/[UUID].json
    MISP Guard->>Feed: [GET]/[UUID].json
    Feed->>+MISP Guard: [GET]/[UUID].json
    note right of MISP Guard: The incoming event is inspected and rejected with 403 if any block rule matches
    MISP Guard->>-MISP Internal: [GET]/[UUID].json

    rect rgb(191, 223, 255)
    note left of MISP Guard: Only for protected events
    MISP Internal->>MISP Guard: [GET]/[UUID].asc
    MISP Guard->>Feed: [GET]/[UUID].asc
    Feed->>MISP Guard: [GET]/[UUID].asc
    MISP Guard->>MISP Internal: [GET]/[UUID].asc
    end
    end

    rect rgb(191, 223, 255)
    note right of MISP Internal: CACHE Feed
    MISP Internal->>+MISP Guard: [GET]/hashes.csv
    note right of MISP Guard: Rejected with 403 unless `allow_caching` is enabled for the feed, the feed cache conveys no filterable data
    MISP Guard->>-Feed: [GET]/hashes.csv
    Feed->>MISP Guard: [GET]/hashes.csv
    MISP Guard->>MISP Internal: [GET]/hashes.csv
    end
```

#### 18.1.4. Sync User Authentication Key Refreshal

```mermaid
sequenceDiagram
    participant MISP Internal
    participant MISP Guard
    participant MISP External

    rect rgb(191, 223, 255)
    note right of MISP Internal: REFRESH Sync Authentication Key
    MISP Internal->>+MISP Guard: [POST]/users/resetauthkey/me
    note right of MISP Guard: Rejected with 403 unless `allow_sync_auth_key_refresh` is enabled for the destination instance
    MISP Guard->>-MISP External: [POST]/users/resetauthkey/me
    MISP External->>MISP Guard: [POST]/users/resetauthkey/me
    MISP Guard->>MISP Internal: [POST]/users/resetauthkey/me
    end
```

#### 18.1.5. Mediated Endpoints

The complete set of endpoints mediated between MISP instances is listed below; every other request is rejected. The endpoints of the declared feeds are listed in Section 8.4.2.

| Endpoint | Used by | Notes |
|-|-|-|
| `[GET]/servers/getVersion` | PUSH, PULL | Version negotiation. |
| `[POST]/servers/postTest` | Connection test | |
| `[GET]/users/view/me.json` | Connection test | Retrieves the synchronization user. |
| `[GET]/servers/getAvailableSyncFilteringRules` | Synchronization setup | Retrieves the filtering rules available on the remote instance. |
| `[POST]/events/index` | PULL | Only `minimal` and `published` searches are allowed. |
| `[POST]/events/filterEventIdsForPush` | PUSH | |
| `[HEAD]/events/view/[UUID]` | PUSH | |
| `[POST]/events/add` | PUSH | Prefix match. The event is inspected. |
| `[POST]/events/edit/[UUID]` | PUSH | Prefix match. The event is inspected. |
| `[GET]/events/view/[UUID]` | PULL | Prefix match. The event is inspected. |
| `[GET]/shadow_attributes/index` | PULL | Prefix match. The shadow attributes are inspected. |
| `[POST]/galaxies/pushCluster` | PUSH | The distribution level of the galaxy cluster is inspected. |
| `[POST]/galaxy_clusters/restSearch` | PULL | Only `minimal` and `published` searches are allowed. |
| `[GET]/galaxy_clusters/view/[UUID]` | PULL | The distribution level of the galaxy cluster is inspected. |
| `[POST]/sightings/filterSightingUuidsForPush/[UUID]` | PUSH | Only if `allow_sightings` is enabled for the destination instance, see Section 8.3.2. |
| `[POST]/sightings/bulkSaveSightings/[UUID]` | PUSH | Only if `allow_sightings` is enabled for the destination instance, see Section 8.3.2. |
| `[POST]/sightings/restSearch/event` | PULL | Only if `allow_sightings` is enabled for the destination instance, see Section 8.3.2. |
| `[POST]/analyst_data/filterAnalystDataForPush` | PUSH | |
| `[POST]/analyst_data/pushAnalystData` | PUSH | The analyst data is inspected (Section 8.2.7). |
| `[POST]/analyst_data/indexMinimal` | PULL | |
| `[GET]/analyst_data/index/[Note\|Opinion\|Relationship]/uuid[]:[UUID].json` | PULL | The analyst data is inspected (Section 8.2.7). |
| `[POST]/users/resetauthkey/me` | Credential renewal | Only if `allow_sync_auth_key_refresh` is enabled for the destination instance, see Section 8.3.2. |

### 18.2. Glossary and Acronyms

**Common Criteria terminology**

| Term | Meaning |
|-|-|
| **CC** | Common Criteria for Information Technology Security Evaluation (ISO/IEC 15408), CC:2022 in this document. |
| **CEM** | Common Methodology for Information Technology Security Evaluation (ISO/IEC 18045). |
| **EAL** | Evaluation Assurance Level, a package of assurance components. EAL 2 corresponds to a structurally tested product. |
| **TOE** | Target of Evaluation, the product being evaluated: MISP Guard. See Section 3. |
| **TSF** | TOE Security Functionality, the parts of the TOE enforcing the SFRs. |
| **TSFI** | TSF Interface. See Section 8. |
| **ST** | Security Target, the statement of the security properties claimed for the TOE. Sections 2 to 7. |
| **SFR** | Security Functional Requirement. See Section 6.2. |
| **SAR** | Security Assurance Requirement. See Section 6.5. |
| **SFP** | Security Function Policy, here the MISP Guard Flow Policy (MGFP). |
| **PP** | Protection Profile. None is claimed. |
| **ITSEF** | IT Security Evaluation Facility, an accredited evaluation laboratory. |
| **ASE** | Assurance class covering the Security Target evaluation. |
| **ADV** | Assurance class covering the Development evidence. See Sections 8 to 10. |
| **AGD** | Assurance class covering the Guidance documents. See Section 11. |
| **ALC** | Assurance class covering the Life-cycle support, including configuration management and delivery. See Section 12. |
| **ATE** | Assurance class covering the Tests. See Section 13. |
| **AVA** | Assurance class covering the Vulnerability assessment. See Section 14. |
| **FAU_GEN** | Functional family covering the generation of audit data. See Section 6.2.1. |
| **FDP_IFC**, **FDP_IFF** | Functional families covering the information flow control policy and functions. See Sections 6.2.2 and 6.2.3. |
| **FMT_MSA**, **FMT_SMF** | Functional families covering the management of security attributes and management functions. See Sections 6.2.4 and 6.2.5. |
| **FPT_FLS** | Functional family covering the fail secure behaviour. See Section 6.2.6. |

**MISP and MISP Guard terminology**

| Term | Meaning |
|-|-|
| **MISP** | Open source Threat Information Sharing Platform between whose instances MISP Guard mediates. |
| **Event** | The container of a set of related indicators in MISP, holding attributes, objects and their metadata. |
| **Attribute** | An individual indicator of an event, characterized by a type and a category. |
| **Shadow Attribute** | A proposal to add or modify an attribute, transferred on its own. |
| **Object** | A structured group of attributes of an event, following an object template. |
| **Galaxy Cluster** | A knowledge base entry that can be attached to the entities of an event. |
| **Sighting** | A record of the observation of an attribute at a point in time. |
| **Analyst Data** | The notes, opinions and relationships that analysts attach to the entities of an event. |
| **Event Report** | A textual report attached to an event. |
| **Sharing Group** | A named set of organisations and instances an entity can be shared with, identified by a UUID. |
| **Distribution level** | The property of an entity determining how broadly it can be shared. See Section 8.2.4. |
| **Taxonomy** | A controlled vocabulary of machine tags used to classify the entities of an event. |
| **Tag** | A machine tag applied to an entity, usually belonging to a taxonomy, for example `tlp:red`. |
| **TLP** | Traffic Light Protocol, the taxonomy commonly used to state how a piece of information may be redistributed. |
| **PUSH** | The synchronization method in which the source instance sends its events to the destination instance. See Section 18.1.1. |
| **PULL** | The synchronization method in which the destination instance requests the events of the source instance. See Section 18.1.2. |
| **Feed** | A remote source publishing events as a set of static documents, fetched by a MISP instance. See Section 8.4. |
| **Feed manifest** | The document of a feed listing the metadata of every event it publishes. |
| **Feed cache** | The document of a feed listing the hashes of the attribute values, used by MISP for the correlation lookups. |
| **Compartment** | A logical group of MISP instances allowed to communicate with each other. See Section 8.2.1. |
| **Sync user** | The MISP user account, and its authentication key, used by an instance to authenticate against another one. See Section 8.3.2. |
| **Allowlist** | The set of urls and domains exempted from the rules. See Section 8.5. |
| **mitmproxy** | The proxy MISP Guard is implemented as an addon of. See Section 9. |

### 18.3. Detailed logs of test cases executed

The evidence below was produced by running `pytest -v` from the `src/` directory of the repository, on the evaluated configuration of Section 3.1, following Section 13.2. The local paths of the environment where it was executed have been replaced by a generic path. It has to be regenerated on the commit tagged `v1.5` before the release.

```
============================= test session starts ==============================
platform linux -- Python 3.12.3, pytest-8.4.1, pluggy-1.6.0 -- /home/user/misp-guard/src/.venv/bin/python
rootdir: /home/user/misp-guard/src
plugins: asyncio-1.0.0
asyncio: mode=Mode.STRICT, asyncio_default_fixture_loop_scope=None, asyncio_default_test_loop_scope=function
collecting ... collected 176 items

test/test_misp_guard.py::TestMispGuard::test_reject_non_minimal_events_index PASSED [  0%]
test/test_misp_guard.py::TestMispGuard::test_reject_non_minimal_galaxy_clusters_rest_search PASSED [  1%]
test/test_misp_guard.py::TestMispGuard::test_non_allowed_endpoint_is_blocked PASSED [  1%]
test/test_misp_guard.py::TestMispGuard::test_sync_auth_key_refresh_is_allowed_if_enabled PASSED [  2%]
test/test_misp_guard.py::TestMispGuard::test_sync_auth_key_refresh_is_blocked_if_not_enabled PASSED [  2%]
test/test_misp_guard.py::TestMispGuard::test_sync_auth_key_refresh_other_user_is_blocked PASSED [  3%]
test/test_misp_guard.py::TestMispGuard::test_sightings_are_blocked_if_not_enabled[/sightings/bulkSaveSightings/5e168365-4391-44bd-851a-b48a14c30d77] PASSED [  3%]
test/test_misp_guard.py::TestMispGuard::test_sightings_are_blocked_if_not_enabled[/sightings/restSearch/event] PASSED [  4%]
test/test_misp_guard.py::TestMispGuard::test_sightings_are_blocked_if_not_enabled[/sightings/filterSightingUuidsForPush/5e168365-4391-44bd-851a-b48a14c30d77] PASSED [  5%]
test/test_misp_guard.py::TestMispGuard::test_allowed_domain_from_unknown_src_is_blocked PASSED [  5%]
test/test_misp_guard.py::TestMispGuard::test_allowed_domain_from_known_src_is_allowed PASSED [  6%]
test/test_misp_guard.py::TestMispGuard::test_allowed_url_from_unknown_src_is_blocked PASSED [  6%]
test/test_misp_guard.py::TestMispGuard::test_allowed_url_from_known_src_is_allowed PASSED [  7%]
test/test_misp_guard.py::TestMispGuard::test_pull_event_head_passthrough PASSED [  7%]
test/test_misp_guard.py::TestMispGuard::test_pull_event_empty_response_invalid_json PASSED [  8%]
test/test_misp_guard.py::TestMispGuard::test_pull_unknown_src_host PASSED [  9%]
test/test_misp_guard.py::TestMispGuard::test_pull_unknown_dst_host PASSED [  9%]
test/test_misp_guard.py::TestMispGuard::test_dst_port_not_allowed PASSED [ 10%]
test/test_misp_guard.py::TestMispGuard::test_compartment_not_reachable PASSED [ 10%]
test/test_misp_guard.py::TestMispGuard::test_non_http_proxy_options_are_enforced PASSED [ 11%]
test/test_misp_guard.py::TestMispGuard::test_non_http_flow_is_blocked[TCP-ttcpflow] PASSED [ 11%]
test/test_misp_guard.py::TestMispGuard::test_non_http_flow_is_blocked[UDP-tudpflow] PASSED [ 12%]
test/test_misp_guard.py::TestMispGuard::test_websocket_flow_is_blocked PASSED [ 13%]
test/test_misp_guard.py::TestMispGuard::test_flow_checks_do_not_keep_flows_in_memory PASSED [ 13%]
test/test_misp_guard.py::TestMispGuard::test_feed_manifest_blocked_events_are_removed PASSED [ 14%]
test/test_misp_guard.py::TestMispGuard::test_feed_manifest_non_blocked_events_are_untouched PASSED [ 14%]
test/test_misp_guard.py::TestMispGuard::test_feed_manifest_required_taxonomies PASSED [ 15%]
test/test_misp_guard.py::TestMispGuard::test_feed_manifest_required_taxonomy_non_allowed_tag PASSED [ 15%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_required_taxonomy_untagged_attribute PASSED [ 16%]
test/test_misp_guard.py::TestMispGuard::test_feed_manifest_required_taxonomy_letter_case[tags0-True] PASSED [ 17%]
test/test_misp_guard.py::TestMispGuard::test_feed_manifest_required_taxonomy_letter_case[tags1-False] PASSED [ 17%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_blocked_attribute_category_letter_case PASSED [ 18%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_attribute_blocked_tag PASSED [ 18%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_attribute_required_taxonomy_non_allowed_tag PASSED [ 19%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_non_blocked PASSED [ 19%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_blocked_attribute_type PASSED [ 20%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_with_object_non_blocked PASSED [ 21%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_with_object_blocked[person-domain-object with a blocked type: person] PASSED [ 21%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_with_object_blocked[domain-ip-email-attribute with a blocked type: email] PASSED [ 22%]
test/test_misp_guard.py::TestMispGuard::test_feed_event_signature_passthrough PASSED [ 22%]
test/test_misp_guard.py::TestMispGuard::test_feed_signature_of_non_event_is_blocked PASSED [ 23%]
test/test_misp_guard.py::TestMispGuard::test_feed_cache_is_blocked_if_not_enabled PASSED [ 23%]
test/test_misp_guard.py::TestMispGuard::test_feed_cache_is_allowed_if_enabled PASSED [ 24%]
test/test_misp_guard.py::TestMispGuard::test_feed_cache_wrong_method_is_blocked PASSED [ 25%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_allowed_endpoint_is_blocked PASSED [ 25%]
test/test_misp_guard.py::TestMispGuard::test_feed_request_from_unknown_src_host_is_blocked PASSED [ 26%]
test/test_misp_guard.py::TestMispGuard::test_feed_request_to_non_feed_path_is_blocked PASSED [ 26%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_response_passthrough[301] PASSED [ 27%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_response_passthrough[302] PASSED [ 27%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_response_passthrough[304] PASSED [ 28%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_response_passthrough[307] PASSED [ 28%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_response_passthrough[308] PASSED [ 29%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_success_response_is_blocked[201] PASSED [ 30%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_success_response_is_blocked[203] PASSED [ 30%]
test/test_misp_guard.py::TestMispGuard::test_feed_non_200_success_response_is_blocked[206] PASSED [ 31%]
test/test_misp_guard.py::TestMispGuard::test_feed_invalid_manifest_is_blocked PASSED [ 31%]
test/test_misp_guard.py::TestMispGuard::test_feed_host_connection_is_allowed PASSED [ 32%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_event_tags] PASSED [ 32%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_event_attribute_tags] PASSED [ 33%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_attribute_tags] PASSED [ 34%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_event_distribution] PASSED [ 34%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_attribute_distribution] PASSED [ 35%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_distribution] PASSED [ 35%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_attribute_distribution] PASSED [ 36%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_event_sharing_group] PASSED [ 36%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_attribute_sharing_group] PASSED [ 37%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_sharing_group] PASSED [ 38%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_attribute_sharing_group] PASSED [ 38%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_attribute_type] PASSED [ 39%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_attribute_type] PASSED [ 39%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_attribute_category] PASSED [ 40%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_attribute_category] PASSED [ 40%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_object_type] PASSED [ 41%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_shadow_attributes_blocked_tag] PASSED [ 42%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_shadow_attributes_blocked_distribution] PASSED [ 42%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_shadow_attributes_blocked_sharing_group] PASSED [ 43%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_shadow_attributes_blocked_type] PASSED [ 43%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_shadow_attributes_blocked_category] PASSED [ 44%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_shadow_attributes_blocked_type] PASSED [ 44%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_non-blocked] PASSED [ 45%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_not_allowed_compartment] PASSED [ 46%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_missing_required_taxonomy] PASSED [ 46%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_missing_required_allowed_tag] PASSED [ 47%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_required_taxonomy_blocked_tag] PASSED [ 47%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_required_taxonomy_allowed_tag] PASSED [ 48%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_galaxy_blocked_distribution_evel] PASSED [ 48%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_galaxy_non-blocked_distribution_level] PASSED [ 49%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_sightings_non-blocked] PASSED [ 50%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_analyst_note_blocked_distribution_level] PASSED [ 50%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_analyst_opinion_blocked_distribution_level] PASSED [ 51%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_analyst_relationship_blocked_distribution_level] PASSED [ 51%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_analyst_opinion_non-blocked] PASSED [ 52%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_analyst_note_non-blocked] PASSED [ 52%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_analyst_relationship_non-blocked] PASSED [ 53%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[analyst_data_index_minimal_non-blocked] PASSED [ 53%]
test/test_misp_guard.py::TestMispGuard::test_rules_pull[pull_event_blocked_event_report_distribution] PASSED [ 54%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_event_tags] PASSED [ 55%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_event_tags] PASSED [ 55%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_tags] PASSED [ 56%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_attribute_tags0] PASSED [ 56%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_attribute_tags] PASSED [ 57%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_attribute_tags1] PASSED [ 57%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_event_distribution] PASSED [ 58%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_object_attribute_tags] PASSED [ 59%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_distribution] PASSED [ 59%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_event_distribution] PASSED [ 60%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_distribution] PASSED [ 60%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_attribute_distribution] PASSED [ 61%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_attribute_distribution] PASSED [ 61%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_object_distribution] PASSED [ 62%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_event_sharing_group] PASSED [ 63%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_object_attribute_distribution] PASSED [ 63%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_sharing_group] PASSED [ 64%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_event_sharing_group] PASSED [ 64%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_sharing_group] PASSED [ 65%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_attribute_sharing_group] PASSED [ 65%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_attribute_sharing_group] PASSED [ 66%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_object_sharing_group] PASSED [ 67%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_category] PASSED [ 67%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_object_attribute_sharing_group] PASSED [ 68%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_attribute_type] PASSED [ 68%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_attribute_type] PASSED [ 69%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_attribute_category] PASSED [ 69%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_attribute_category] PASSED [ 70%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_type] PASSED [ 71%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_blocked_object_type] PASSED [ 71%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_shadow_attributes_blocked_type] PASSED [ 72%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_shadow_attributes_blocked_type] PASSED [ 72%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_non-blocked] PASSED [ 73%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_non-blocked] PASSED [ 73%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_not_allowed_compartment] PASSED [ 74%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_not_allowed_compartment] PASSED [ 75%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_missing_required_tag] PASSED [ 75%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_missing_required_tag] PASSED [ 76%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_missing_required_allowed_tag] PASSED [ 76%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_missing_required_allowed_tag] PASSED [ 77%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_required_taxonomy_blocked_tag] PASSED [ 77%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_required_taxonomy_blocked_tag] PASSED [ 78%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_required_taxonomy_allowed_tag] PASSED [ 78%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_edit_event_required_taxonomy_allowed_tag] PASSED [ 79%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_galaxy_cluster_blocked_distribution] PASSED [ 80%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_galaxy_cluster_non-blocked_distribution] PASSED [ 80%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_sightings_non-blocked] PASSED [ 81%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_note_distribution] PASSED [ 81%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_opinion_distribution] PASSED [ 82%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_relationship_distribution] PASSED [ 82%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_note_distribution] PASSED [ 83%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_opinion_distribution] PASSED [ 84%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_attribute_analyst_relationship_distribution] PASSED [ 84%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_note_distribution] PASSED [ 85%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_opinion_distribution] PASSED [ 85%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_object_analyst_relationship_distribution] PASSED [ 86%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_notes_non-blocked] PASSED [ 86%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_notes_blocked_distribution] PASSED [ 87%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_opinion_non-blocked] PASSED [ 88%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_opinion_blocked_distribution] PASSED [ 88%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_relationship_non-blocked] PASSED [ 89%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_relationship_blocked_distribution] PASSED [ 89%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_relationship_blocked_related_event_distribution] PASSED [ 90%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_relationship_blocked_related_attribute_distribution] PASSED [ 90%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_analyst_relationship_blocked_related_object_distribution] PASSED [ 91%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[filter_analyst_data_for_push_non-blocked] PASSED [ 92%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_blocked_distribution] PASSED [ 92%]
test/test_misp_guard.py::TestMispGuard::test_rules_push[push_new_event_report_blocked_distribution] PASSED [ 93%]
test/test_misp_guard.py::TestMispGuard::test_pull_XUserOrgUUID_mismatch[test_event_xuserorguuid-blocked_sharing_group] PASSED [ 93%]
test/test_misp_guard.py::TestMispGuard::test_pull_XUserOrgUUID_mismatch[test_event_xuserorguuid-attribute_blocked_sharing_group] PASSED [ 94%]
test/test_misp_guard.py::TestMispGuard::test_pull_XUserOrgUUID_mismatch[test_event_xuserorguuid-object-attribute_blocked_sharing_group] PASSED [ 94%]
test/test_misp_guard.py::TestMispGuard::test_pull_XUserOrgUUID_all_orgs_server_skips_check PASSED [ 95%]
test/test_misp_guard.py::TestMispGuard::test_pull_XUserOrgUUID_does_not_persist_across_flows PASSED [ 96%]
test/test_misp_guard.py::TestMispGuard::test_no_config_file PASSED       [ 96%]
test/test_misp_guard.py::TestMispGuard::test_invalid_config_file PASSED  [ 97%]
test/test_misp_guard.py::TestMispGuard::test_schema_validation_error_does_not_log_schema PASSED [ 97%]
test/test_misp_guard.py::TestMispGuard::test_allowed_flow_is_logged_with_source PASSED [ 98%]
test/test_misp_guard.py::TestMispGuard::test_blocked_flow_is_logged_with_source PASSED [ 98%]
test/test_misp_guard.py::TestMispGuard::test_shutdown_is_logged PASSED   [ 99%]
test/test_misp_guard.py::TestMispGuard::test_config_reload PASSED        [100%]

======================= 176 passed, 3 warnings in 1.89s ========================
```
