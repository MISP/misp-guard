# MISP Guard - Common Criteria EAL 2 Evaluation

| | |
|-|-|
| **Document version** | 1.5 (current revision) |
| **Date** | 2026-12-15 |
| **Target of Evaluation** | MISP Guard v1.5 |
| **Author** | CIRCL - Computer Incident Response Center Luxembourg (developer of the TOE) |
| **Nature** | Developer evaluation following the structure of the Common Criteria EAL 2 package. Not a certification, see Section 2. |

**Revision history**

| Version | Date | Author | Changes |
|-|-|-|-|
| 1.5 | 2026-12-15 | CIRCL | Restructuring of the document along the Common Criteria CC:2022 Security Target and EAL 2 evidence structure, addressing the gap analysis of the document (see `EAL4_REPORT.md`). Statement of the nature of the evaluation and conformance claim ([ST.md](ST.md) Section 1). Exact TOE identification and evaluated configuration ([ST.md](ST.md) Section 3.1). Formal security problem definition ([ST.md](ST.md) Section 4), security objectives ([ST.md](ST.md) Section 5) and security functional requirements with dependency analysis ([ST.md](ST.md) Section 6), replacing the descriptive access control, audit and management sections. The controls enforced by the operating system (access to the configuration, the logs and the interception key) are environment objectives and no longer TOE claims. TOE Summary Specification ([ST.md](ST.md) Section 7). Functional specification extended with the interfaces, the origin of the rules applied to a flow, the `X-UserOrgUUID` check, the rules effectively applied to galaxy clusters and analyst data, the response status handling and the error messages ([ADV_FSP.md](ADV_FSP.md)). New security architecture ([ADV_ARC.md](ADV_ARC.md)), TOE design ([ADV_TDS.md](ADV_TDS.md)), guidance ([AGD_PRE.md](AGD_PRE.md)) and life cycle ([ALC.md](ALC.md)) sections. Correction of the statements on configuration change logging and on log review scripts. Test coverage mapping ([ATE.md](ATE.md) Section 4). Consolidated residual risks ([AVA.md](AVA.md) Section 3). Terminology aligned with CC:2022 (`ACM` and `ADO` replaced by `ALC`). Mediated endpoints list completed with `[POST]/sightings/filterSightingUuidsForPush/[UUID]`. Regeneration of the test evidence ([ATE.md](ATE.md) Section 6). Split of the single document `docs/Common Criteria EAL 2 Evaluation.md` into one document per assurance class in `docs/eal2/`, with the same structure as the EAL 4 evidence in `docs/eal4/`. |
| 1.4 | 2026-10-26 | CIRCL | Alignment of the document with the code: fixes found during the review of revision 1.3, allowed tags semantics, optional sightings synchronization, logging of the allowed flows and of the request sources, configuration reload, coverage of the TOE features, list of the mediated endpoints. Correction of the statements on alerts and of the revision identification. Regeneration of the test evidence. |
| 1.3 | 2026-09-01 | CIRCL | Addition of the feed ingestion and of the synchronization user authentication key refreshal functions. Addition of the TLS interception considerations and of the glossary. Regeneration of the test evidence. |
| Earlier revisions | | | Not recorded in this document. |

The section numbers referenced by the entries of revisions 1.4 and earlier refer to the numbering of the single document of those revisions.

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

This evaluation assesses MISP Guard against the assurance components of the Evaluation Assurance Level 2 (EAL 2) package of the Common Criteria (CC:2022). It consists of the Security Target of the TOE and of one document of developer evidence per EAL 2 assurance class:

| Assurance class | EAL 2 components | Document |
|-|-|-|
| ASE: Security Target evaluation | ASE_CCL.1, ASE_ECD.1, ASE_INT.1, ASE_OBJ.2, ASE_REQ.2, ASE_SPD.1, ASE_TSS.1 | [ST.md](ST.md) |
| ADV: Development | ADV_ARC.1, ADV_FSP.2, ADV_TDS.1 | [ADV_ARC.md](ADV_ARC.md), [ADV_FSP.md](ADV_FSP.md), [ADV_TDS.md](ADV_TDS.md) |
| AGD: Guidance documents | AGD_OPE.1, AGD_PRE.1 | [AGD_PRE.md](AGD_PRE.md), [AGD_OPE.md](AGD_OPE.md) |
| ALC: Life-cycle support | ALC_CMC.2, ALC_CMS.2, ALC_DEL.1 | [ALC.md](ALC.md) |
| ATE: Tests | ATE_COV.1, ATE_FUN.1, ATE_IND.2 | [ATE.md](ATE.md) |
| AVA: Vulnerability assessment | AVA_VAN.2 | [AVA.md](AVA.md) |

**Key outcomes**
1. MISP Guard enforces an information flow control policy that prevents the transfer of data not compliant with the configured rules between MISP instances, and the ingestion of non compliant feed data.
2. The policy denies by default: undeclared sources, destinations, feeds and endpoints are rejected, and failures (invalid configuration, unparsable messages, unexpected errors) result in the rejection of the flow or in keeping the last valid configuration.
3. Allowed and blocked flows are recorded with their source and the reason of the decision.
4. The findings of the third party vulnerability assessment and of the reviews of the previous revisions of this document have been fixed ([AVA.md](AVA.md)).
5. The controls that MISP Guard does not implement itself (protection of the configuration, logs and interception key, log retention and review, alerts, network isolation) are stated as objectives for the environment ([ST.md](ST.md) Section 5.2) and as mandatory deployment steps ([AGD_PRE.md](AGD_PRE.md)).

[^1]: https://docs.mitmproxy.org/
[^2]: https://docs.mitmproxy.org/stable/addons-overview/

## 2. Nature of this Evaluation

This evaluation is a **developer evaluation**. It was written by CIRCL, which also develops and maintains the TOE, following the structure and the assurance components of the CC:2022 EAL 2 package.

- It has **not** been performed by an accredited evaluation facility (ITSEF) and has **not** been validated by a certification body. It does not constitute a Common Criteria certificate and must not be presented as one.
- The activities that the Common Criteria assign to the evaluator (in particular the independent testing of ATE_IND.2 and the vulnerability analysis of AVA_VAN.2) were performed by the developer or commissioned by the developer to a third party ([AVA.md](AVA.md)).
- The evaluation contains both the developer evidence (Security Target, design, guidance, life cycle, tests) and the developer's assessment of it. In a certification these are separate deliverables: the developer evidence, and the Evaluation Technical Report written by the evaluator.

The steps required for a certification, and for a certification at EAL 4, are described in [EAL4_REPORT.md](../EAL4_REPORT.md); the EAL 4 developer evidence is in [docs/eal4/](../eal4/README.md).

## 3. Documents

The evaluation is organised in the same documents as the EAL 4 evidence in `docs/eal4/`:

| Document | Content |
|-|-|
| [README.md](README.md) | This document: summary, nature of the evaluation, results, references and glossary. |
| [ST.md](ST.md) | Security Target: introduction, conformance claim, TOE description, security problem definition, objectives, requirements and TOE summary specification. |
| [ADV_ARC.md](ADV_ARC.md) | Security architecture. |
| [ADV_FSP.md](ADV_FSP.md) | Functional specification, with the description of the MISP synchronization and feed ingestion methods. |
| [ADV_TDS.md](ADV_TDS.md) | TOE design. |
| [AGD_PRE.md](AGD_PRE.md) | Preparative procedures. |
| [AGD_OPE.md](AGD_OPE.md) | Operational user guidance. |
| [ALC.md](ALC.md) | Life-cycle support: configuration management, delivery and security flaw reporting. |
| [ATE.md](ATE.md) | Tests, coverage and test evidence. |
| [AVA.md](AVA.md) | Vulnerability assessment and residual risks. |

ADV_IMP is not part of EAL 2; `docs/eal4/` additionally contains `ADV_IMP.md`.

## 4. Evaluation Results

The developer evaluation of MISP Guard v1.5 against the EAL 2 assurance components found the following:
- **ASE**: the Security Target ([ST.md](ST.md) Sections 1 to 7) defines the security problem, the objectives and the requirements, with their rationale and dependency analysis.
- **ADV**: the functional specification ([ADV_FSP.md](ADV_FSP.md)) describes every TSF interface with its parameters, actions and errors; the security architecture ([ADV_ARC.md](ADV_ARC.md)) and the basic design ([ADV_TDS.md](ADV_TDS.md)) describe how the TSF is protected and structured.
- **AGD**: the preparative and operational procedures ([AGD_PRE.md](AGD_PRE.md)) complement the README for the evaluated configuration.
- **ALC**: the TOE is under Git configuration management with signed release tags, and its delivery can be verified ([ALC.md](ALC.md)).
- **ATE**: the automated tests cover every TSFI and pass on the evaluated revision ([ATE.md](ATE.md)).
- **AVA**: the findings of the third party assessment and of the developer reviews are fixed; the residual risks are documented ([AVA.md](AVA.md)).

No non-conformance remains open for the claims of this document. The features of [ST.md](ST.md) Section 3.3 that are not provided by the TOE (log retention, alerts, fault recovery and deployment as a virtual appliance) have to be fulfilled by the environment. As stated in Section 2, this result is the developer's own assessment and does not constitute a certification.

## 5. Conclusion

MISP Guard addresses its objective of preventing data leaks during synchronization between MISP instances and during the ingestion of remote feeds, as a control independent from the sharing mechanisms of MISP. Its deny by default flow policy, its fail secure behaviour and its audit records support the controlled exchange of threat intelligence. These properties hold under the assumptions of [ST.md](ST.md) Section 4.4, in particular the network isolation of the MISP instances, the protection of the configuration, logs and interception key by the operating system, and a configuration following the guidance of [AGD_PRE.md](AGD_PRE.md).

## 6. References
- GitHub repository: https://github.com/MISP/misp-guard
- mitmproxy: https://mitmproxy.org/
- MISP Guard blog post: https://www.misp-project.org/2022/09/13/misp-guard.html/
- Common Criteria for Information Technology Security Evaluation, CC:2022 Revision 1, Parts 1 to 5: https://www.commoncriteriaportal.org/
- Common Methodology for Information Technology Security Evaluation, CEM:2022 Revision 1.

## 7. Glossary and Acronyms

**Common Criteria terminology**

| Term | Meaning |
|-|-|
| **CC** | Common Criteria for Information Technology Security Evaluation (ISO/IEC 15408), CC:2022 in this document. |
| **CEM** | Common Methodology for Information Technology Security Evaluation (ISO/IEC 18045). |
| **EAL** | Evaluation Assurance Level, a package of assurance components. EAL 2 corresponds to a structurally tested product. |
| **TOE** | Target of Evaluation, the product being evaluated: MISP Guard. See [ST.md](ST.md) Section 3. |
| **TSF** | TOE Security Functionality, the parts of the TOE enforcing the SFRs. |
| **TSFI** | TSF Interface. See [ADV_FSP.md](ADV_FSP.md). |
| **ST** | Security Target, the statement of the security properties claimed for the TOE. [ST.md](ST.md) Sections 1 to 7. |
| **SFR** | Security Functional Requirement. See [ST.md](ST.md) Section 6.2. |
| **SAR** | Security Assurance Requirement. See [ST.md](ST.md) Section 6.5. |
| **SFP** | Security Function Policy, here the MISP Guard Flow Policy (MGFP). |
| **PP** | Protection Profile. None is claimed. |
| **ITSEF** | IT Security Evaluation Facility, an accredited evaluation laboratory. |
| **ASE** | Assurance class covering the Security Target evaluation. |
| **ADV** | Assurance class covering the Development evidence. See [ADV_FSP.md](ADV_FSP.md), [ADV_ARC.md](ADV_ARC.md) and [ADV_TDS.md](ADV_TDS.md). |
| **AGD** | Assurance class covering the Guidance documents. See [AGD_PRE.md](AGD_PRE.md). |
| **ALC** | Assurance class covering the Life-cycle support, including configuration management and delivery. See [ALC.md](ALC.md). |
| **ATE** | Assurance class covering the Tests. See [ATE.md](ATE.md). |
| **AVA** | Assurance class covering the Vulnerability assessment. See [AVA.md](AVA.md). |
| **FAU_GEN** | Functional family covering the generation of audit data. See [ST.md](ST.md) Section 6.2.1. |
| **FDP_IFC**, **FDP_IFF** | Functional families covering the information flow control policy and functions. See [ST.md](ST.md) Sections 6.2.2 and 6.2.3. |
| **FMT_MSA**, **FMT_SMF** | Functional families covering the management of security attributes and management functions. See [ST.md](ST.md) Sections 6.2.4 and 6.2.5. |
| **FPT_FLS** | Functional family covering the fail secure behaviour. See [ST.md](ST.md) Section 6.2.6. |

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
| **Distribution level** | The property of an entity determining how broadly it can be shared. See [ADV_FSP.md](ADV_FSP.md) Section 2.4. |
| **Taxonomy** | A controlled vocabulary of machine tags used to classify the entities of an event. |
| **Tag** | A machine tag applied to an entity, usually belonging to a taxonomy, for example `tlp:red`. |
| **TLP** | Traffic Light Protocol, the taxonomy commonly used to state how a piece of information may be redistributed. |
| **PUSH** | The synchronization method in which the source instance sends its events to the destination instance. See [ADV_FSP.md](ADV_FSP.md) Section 9.1. |
| **PULL** | The synchronization method in which the destination instance requests the events of the source instance. See [ADV_FSP.md](ADV_FSP.md) Section 9.2. |
| **Feed** | A remote source publishing events as a set of static documents, fetched by a MISP instance. See [ADV_FSP.md](ADV_FSP.md) Section 4. |
| **Feed manifest** | The document of a feed listing the metadata of every event it publishes. |
| **Feed cache** | The document of a feed listing the hashes of the attribute values, used by MISP for the correlation lookups. |
| **Compartment** | A logical group of MISP instances allowed to communicate with each other. See [ADV_FSP.md](ADV_FSP.md) Section 2.1. |
| **Sync user** | The MISP user account, and its authentication key, used by an instance to authenticate against another one. See [ADV_FSP.md](ADV_FSP.md) Section 3.2. |
| **Allowlist** | The set of urls and domains exempted from the rules. See [ADV_FSP.md](ADV_FSP.md) Section 5. |
| **mitmproxy** | The proxy MISP Guard is implemented as an addon of. See [ADV_ARC.md](ADV_ARC.md). |
