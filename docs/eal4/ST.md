# MISP Guard - Security Target

| | |
|-|-|
| **Document** | Security Target |
| **Evaluation** | [Common Criteria EAL 4 developer evidence](README.md), document version 1.0 (draft) |
| **Target of Evaluation** | MISP Guard v2.0 |
| **Date** | 2026-12-23 |
| **Author** | CIRCL - Computer Incident Response Center Luxembourg (developer of the TOE) |

## 1. Introduction

### 1.1. ST Reference

| | |
|-|-|
| **Title** | MISP Guard Security Target |
| **Version** | 1.0 (draft), 2026-12-15 |
| **Location** | `docs/eal4/ST.md` of the repository https://github.com/MISP/misp-guard |
| **Author** | CIRCL - Computer Incident Response Center Luxembourg |
| **Evaluation scheme** | [TO CONFIRM: certification scheme (e.g. EUCC or a national Common Criteria scheme), certification body and evaluation facility (ITSEF) to be selected] |

### 1.2. TOE Reference

MISP Guard v2.0, identified by the signed tag `v2.0` of the repository https://github.com/MISP/misp-guard. The content of the TOE is identified independently of the commit by the Git tree of its `src/` directory, `caa089703702aaa6b83dfc08c4b0c19f925261aa` (`git rev-parse v2.0:src`), and by the SHA-256 hashes of the TSF files ([ADV_IMP.md](ADV_IMP.md) Section 3.2). The commit of the tag cannot be recorded in the tagged revision itself; it is recorded in the evaluation documents after the tag ([ALC.md](ALC.md) Section 1.7) ([TO CONFIRM: commit of tag `v2.0`]). If the TOE version submitted for certification differs (for example after the refactoring of the TSF into modules), this reference, Section 3.1 and the evidence of `docs/eal4/` are updated before the evaluation starts.

### 1.3. Background

Although MISP includes built-in security features and mechanisms to prevent information leakage and ensure data is shared only with authorized MISP instances, a user group raised concerns about mitigating the risk of a potential failure in these built-in security mechanisms. To address this concern, the idea emerged to create a separate, dedicated software solution acting as an intermediary, inspecting the traffic between MISP instances and enforcing a configurable set of rules to block incoming or outgoing data that matches defined filters.

Given its widespread use, permissive licensing and extensive documentation, mitmproxy was chosen as the core dependency of MISP Guard. Its support for custom addons made it the foundation for MISP Guard's functionality. Deployment consists of configuring each MISP instance to use MISP Guard as its proxy.

## 2. Conformance Claim

| Claim | Value |
|-|-|
| Common Criteria version | CC:2022 Revision 1 (ISO/IEC 15408:2022) and the corresponding CEM:2022 |
| Part 2 | Conformant. Only security functional components of CC Part 2 are used, there are no extended components (ASE_ECD.1 is satisfied with an empty extended components definition). |
| Part 3 / Part 5 | Conformant, augmented. Evaluation Assurance Level 4 package (EAL 4) augmented with ALC_FLR.2 (EAL 4+). |
| Protection Profile | None. No protection profile applies to an application level filtering proxy for MISP. |

## 3. Target of Evaluation (TOE)

### 3.1. TOE Identification

| | |
|-|-|
| **TOE name** | MISP Guard |
| **TOE version** | v2.0, the release of the repository https://github.com/MISP/misp-guard identified by the signed tag `v2.0` |
| **TOE type** | Application level information flow control proxy (mitmproxy addon) |
| **Developer** | MISP project, CIRCL |
| **Security Target** | This document (`docs/eal4/ST.md`), version 1.0 (draft) |

The evaluation covers exactly the revision identified by the tag `v2.0`. Later versions are not covered: a new version requires an analysis of the impact of its changes on this document and the publication of a new revision of it. The documents of the repository at that tag, including this one, are part of the evaluated revision. The configuration management and delivery procedures applying to it are described in [ALC.md](ALC.md).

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

The direct dependencies are pinned to the versions of the evaluated configuration in `src/requirements.in`. The `src/requirements.txt` file, generated from it with `pip-compile`, locks every dependency, including the indirect ones, to an exact version with the SHA-256 hashes of its distribution files; `pip` verifies the hashes at installation ([AGD_PRE.md](AGD_PRE.md)).

### 3.2. TOE Overview and Usage

MISP Guard is deployed on a host placed between MISP instances located in isolated networks. Every MISP instance is configured to use MISP Guard as its HTTP(S) proxy, and the network prevents any other communication path between them. MISP Guard terminates the TLS connections of the MISP instances, inspects every HTTP request and response of the MISP synchronization protocol and of the fetching of the declared remote feeds, and forwards, sanitizes or rejects them according to its configuration.

The major security features of the TOE are:
- Information flow control between MISP instances and from remote feeds ([ADV_FSP.md](ADV_FSP.md)).
- Fail secure behaviour on configuration and message processing failures ([ADV_FSP.md](ADV_FSP.md)).
- Generation of audit records for the flow control decisions and the configuration loads ([ADV_FSP.md](ADV_FSP.md)).
- Management of the security attributes through a validated configuration file ([ADV_FSP.md](ADV_FSP.md)).

### 3.3. TOE Features and Coverage

The user group requirements that motivated MISP Guard are listed below, together with how each of them is fulfilled. Only the ones implemented by the TOE are claimed as TOE security functions; the others are environment objectives (Section 5.2) or out of scope.

| Requirement | Coverage |
|-|-|
| **Support for MISP Exchange** between compartments[^1], with proper isolation and controlled sharing. | TOE (FDP_IFC.1, FDP_IFF.1). |
| **Releasability Compliance**: forward events according to their releasability. | TOE, through the taxonomies, distribution level and sharing group rules (FDP_IFF.1). |
| **Filters Management** and **Flexibility in Synchronization**: rules and compartments managed through configuration. | TOE (FMT_MSA.3, FMT_SMF.1). Restriction of the management to administrators: environment (OE.ACCESS). |
| **Feed Ingestion** of declared remote MISP feeds with the same rules. | TOE (FDP_IFF.1). |
| **Synchronization Credential Renewal** per instance. | TOE (FDP_IFF.1, conditional endpoint). |
| **Minimal Data Storage** and **In-Memory Processing**: no event content written to disk. | TOE. Messages are processed in memory and the audit records do not contain event content ([ADV_FSP.md](ADV_FSP.md)). The debug output, not enabled in the evaluated configuration, contains event titles ([AGD_PRE.md](AGD_PRE.md)). |
| **Attribute Enforcement**: authority, classification and releasability enforced for every event. | Partially TOE. Classification and releasability through the taxonomies rules and the distribution levels. Authority only when expressed as a tag of a required taxonomy. Applies to the data mediated by the TOE, not to the events stored in the MISP instances. |
| **Long-Term Logging**: logs retained five years. | Environment (OE.AUDIT). The TOE writes the records, retention is configured in `logging.yaml` ([AGD_PRE.md](AGD_PRE.md)) and the storage is protected by the operating system. |
| **Alerts** on blocked events. | Environment (OE.AUDIT). Raised by external log monitoring tools. |
| **Fault Recovery** of synchronizations. | Not provided. MISP Guard keeps no synchronization state; an interrupted synchronization is resumed by the MISP instances. Events are forwarded or rejected as a whole, a failure never results in a partially transferred event. |
| **Deployment as a Virtual Appliance**. | Not provided. The containerized deployment of the `misp-docker` project is not the evaluated configuration ([AGD_PRE.md](AGD_PRE.md)). |

[^1]: A compartment is a logical group of MISP instances. By default any communication between instances of different compartments is blocked. To allow a MISP instance in compartment *A* to communicate with a MISP instance in compartment *B* a specific rule has to be introduced in the MISP Guard configuration.

### 3.4. TOE Boundaries

**Physical boundary**: the TOE consists of the following files of the repository at the tag `v2.0`:

| File | Description |
|-|-|
| `src/mispguard.py` | The addon, implementation of the TOE Security Functionality (TSF). |
| `src/config.schema.json` | JSON schema the configuration is validated against. |
| `src/logging.yaml` | Default logging configuration. |
| `src/config.json.dist` | Sample configuration. |
| `src/requirements.in` | Direct dependencies, pinned to the evaluated versions. |
| `src/requirements.txt` | All the dependencies, locked with their hashes, generated from `src/requirements.in`. |
| `README.md`, `docs/eal4/AGD_PRE.md`, `docs/eal4/AGD_OPE.md` | Guidance. |
| `SECURITY.md` | Security flaw reporting policy. |

**Logical boundary**: the TSF comprise the flow control, fail secure, audit generation and configuration management functions described in [ADV_FSP.md](ADV_FSP.md).

**Outside the TOE**:
- mitmproxy, which performs the network interception, the TLS termination and origination, the certificate verification and the HTTP parsing. The TOE relies on it to be presented the HTTP messages through its addon hooks ([ADV_ARC.md](ADV_ARC.md)).
- The Python runtime and the libraries listed in Section 3.1.
- The operating system, including the file system access control protecting the configuration, the logs and the interception key, and the time source.
- The MISP instances and the remote feed hosts.
- Log storage beyond the local files, log monitoring and alerting.

### 3.5. TOE Environment

The MISP instances are in isolated networks and communicate solely via MISP Guard. When the feed ingestion function is used, the hosts serving the declared remote feeds are an additional element of the environment: they are reachable only through MISP Guard and they are **not** trusted, the data they serve is subject to the same rules as the data received from another MISP instance.

The following infrastructure illustrates a typical deployment:

![Infrastructure used for the evaluation](../img/evaluation-infrastructure.png)

The communication between the MISP instances is protected with TLS. As the traffic has to be inspected in order to be filtered, MISP Guard terminates the TLS connection established by the requesting instance and opens a separate one towards the destination. It therefore presents a certificate of its own to the MISP instances and holds the corresponding private key. The resulting obligations for the environment are listed in [ADV_ARC.md](ADV_ARC.md) Section 5 and in the objective OE.TLS.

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
| **A.CONFIG** | MISP Guard is configured in accordance with the policies of the organisation (P.RELEASABILITY) and with the guidance ([AGD_PRE.md](AGD_PRE.md)). |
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
- **R2 (feed): when the request targets the host, port and base path of a declared feed, the path is one of the mediated feed endpoints ([ADV_FSP.md](ADV_FSP.md)) and its setting, if any, is enabled for the feed;**
- **R3 (compartment): otherwise, the destination host is the host or IP address of a declared instance, the destination port is the declared port of that instance, and the compartment of the destination instance is listed as reachable by the compartment of the source instance;**
- **R4 (endpoint): the method and path match one of the mediated endpoints ([ADV_FSP.md](ADV_FSP.md)), and, for the conditional endpoints, the corresponding setting is enabled for the destination instance; the `/events/index` and `/galaxy_clusters/restSearch` requests set `minimal` and `published` to `1`;**
- **R5 (content): the conveyed MISP entities do not match any rule of the rule set of the instance or feed the data originates from, as specified in [ADV_FSP.md](ADV_FSP.md)**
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

The security assurance requirements are those of the EAL 4 package of CC:2022, augmented with ALC_FLR.2:

| Assurance class | Components | Evidence |
|-|-|-|
| ADV: Development | ADV_ARC.1, ADV_FSP.4, ADV_IMP.1, ADV_TDS.3 | [ADV_ARC.md](ADV_ARC.md), [ADV_FSP.md](ADV_FSP.md), [ADV_IMP.md](ADV_IMP.md), [ADV_TDS.md](ADV_TDS.md) |
| AGD: Guidance documents | AGD_OPE.1, AGD_PRE.1 | [AGD_OPE.md](AGD_OPE.md), [AGD_PRE.md](AGD_PRE.md) |
| ALC: Life-cycle support | ALC_CMC.4, ALC_CMS.4, ALC_DEL.1, ALC_DVS.1, **ALC_FLR.2**, ALC_LCD.1, ALC_TAT.1 | [ALC.md](ALC.md) |
| ASE: Security Target evaluation | ASE_CCL.1, ASE_ECD.1, ASE_INT.1, ASE_OBJ.2, ASE_REQ.2, ASE_SPD.1, ASE_TSS.1 | This document |
| ATE: Tests | ATE_COV.2, ATE_DPT.1, ATE_FUN.1, ATE_IND.2 | [ATE.md](ATE.md) |
| AVA: Vulnerability assessment | AVA_VAN.3 | Performed by the ITSEF; developer input in [AVA.md](AVA.md) |

### 6.6. Security Assurance Requirements Rationale

MISP Guard protects the separation between communities sharing sensitive threat intelligence. The threat agents of Section 4.2 include an untrusted remote feed publisher and hosts on the connected networks, which may be operated by skilled attackers interested in the data exchanged by the protected instances. EAL 4 was chosen because:
- Its vulnerability analysis (AVA_VAN.3) is performed against an attacker with an **Enhanced-Basic** attack potential, which is consistent with these threat agents, and corresponds to the assurance level "high" of the EUCC scheme.
- The complete functional specification (ADV_FSP.4), the modular design (ADV_TDS.3) and the analysis of the implementation representation (ADV_IMP.1) allow the evaluator to analyse the parsing and decision logic of the TSF, where a bypass of the flow policy would be located.
- The life-cycle components (ALC_CMC.4, ALC_CMS.4, ALC_DVS.1, ALC_LCD.1, ALC_TAT.1) address the integrity of an open source development and of its dependencies, which the operational environment relies on.

ALC_FLR.2 (flaw reporting procedures) is added because the TOE is deployed by many independent organisations: a flaw found by one of them has to be reported, corrected and communicated to all the users ([ALC.md](ALC.md) and `SECURITY.md`). It is also required by the vulnerability handling obligations of the EUCC scheme.

All the dependencies of the EAL 4 components are satisfied within the package; ALC_FLR.2 has no dependencies.

## 7. TOE Summary Specification

| SFR | Implementation |
|-|-|
| **FAU_GEN.1** | The Python logging library, configured from `logging.yaml`, writes INFO and higher records to a daily rotated file. The records have the format `date time - logger - level - message`. The start-up (`MispGuard initialized`) and shutdown (`MispGuard shutting down`) are logged by the `configure` and `done` hooks. Every configuration load logs `configuration loaded` followed by the content of the loaded configuration, every failed load or reload logs the error. Every allowed flow is logged by `allowed()` (`request allowed` / `response allowed`) and every rejected flow by `forbidden()` (`request blocked`), both with the method, path and source returned by `get_source()`. The removal of a manifest entry is logged by `process_feed_manifest()`. Control characters are removed from every record (`SafeFormatter`) to prevent log injection. The records are listed in [ADV_FSP.md](ADV_FSP.md) |
| **FDP_IFC.1, FDP_IFF.1** | Every upstream connection is checked by the `server_connect` hook (FDP_IFF.1.5). The mitmproxy options that would relay non HTTP traffic, or relay HTTP bodies before the hooks evaluate them (`stream_large_bodies`), are enforced by `enforce_proxy_options()`, and the TCP, UDP and WebSocket hooks record and drop any such flow (FDP_IFF.1.5). Every request and response is processed by the `request` and `response` hooks. A flow targeting a declared feed is classified by `get_feed()` and `enrich_feed_flow()`, checked by `is_allowed_feed_endpoint()` (R1, R2) and its response filtered by `process_feed_response()` and `process_feed_manifest()` (R5, FDP_IFF.1.3). Other flows are first checked against the allowlists (`url_is_allowed()`, `domain_is_allowed()`, `src_instance_is_allowed()`, FDP_IFF.1.4), then classified by `enrich_flow()`, which resolves the source and destination instances (R1), checked by `can_reach_compartment()`, `can_reach_dst_host_port()` (R3), `is_allowed_endpoint()` and `is_allowed_conditional_endpoint()` (R4), and their content evaluated by `process_request()` and `process_response()` with the `check_*` rule functions (R5). A rejected flow is replaced by a `403 Forbidden` response. |
| **FMT_MSA.3** | The optional settings are read with a `false` default value, the instances, feeds and compartments relationships only exist when declared, the sample configuration `config.json.dist` holds empty rules and allowlists. |
| **FMT_SMF.1** | The configuration file passed with `--set config=` is validated against `config.schema.json` and parsed by `configure()`. Its directory is watched by `ConfigWatcher`, a modification of its content triggers a reload. |
| **FPT_FLS.1** | `configure()` exits at start-up when the configuration is missing or invalid, and keeps the previous configuration when a reload fails, the new configuration only replaces the one in use once fully validated and parsed. The `request` and `response` hooks catch every exception raised while evaluating a flow and reject it. Every flow hook is in addition wrapped by `fail_closed()`: an exception escaping a hook, which mitmproxy would otherwise log before letting the flow continue, rejects the request or response with a `403`, refuses the upstream connection, or drops the non HTTP message. When mitmproxy unloads the addon while it keeps running (modification of `mispguard.py`), `done()` stops mitmproxy, so that no flow is forwarded without the TSF; an error while reading the configuration file on a change notification keeps the previous configuration and the watcher running. The message parsers (`get_event_from_message()` and similar) reject empty, non JSON and structurally unexpected bodies. |
