# MISP Guard - Common Criteria EAL 4 Developer Evidence

| | |
|-|-|
| **Document version** | 1.0 (draft) |
| **Date** | 2026-12-15 |
| **Target of Evaluation** | MISP Guard v1.5 |
| **Claim** | CC:2022, EAL 4 augmented with ALC_FLR.2 |
| **Author** | CIRCL - Computer Incident Response Center Luxembourg (developer of the TOE) |
| **Nature** | Developer evidence prepared for an evaluation by an accredited evaluation facility (ITSEF). Not an evaluation result and not a certificate. |

**Revision history**

| Version | Date | Author | Changes |
|-|-|-|-|
| 1.0 (draft) | 2026-12-15 | CIRCL | First version of the EAL 4 evidence, derived from revision 1.5 of the EAL 2 evaluation ([docs/eal2/](../eal2/README.md)). |

## 1. Purpose

This directory contains the evidence the developer provides for a Common Criteria EAL 4 evaluation of MISP Guard. Unlike the EAL 2 evaluation of `docs/eal2/`, which is a developer evaluation containing the developer's own assessment, these documents contain only developer evidence: the evaluation, the independent testing and the vulnerability analysis are performed by the ITSEF, and the certificate is issued by a certification body. The steps and the plan towards the certificate are in [EAL4_REPORT.md](../EAL4_REPORT.md).

## 2. Documents

The documents follow the same structure as the EAL 2 evaluation in `docs/eal2/`, with `ADV_IMP.md` in addition.

| Document | Assurance components | Content |
|-|-|-|
| [README.md](README.md) | | This index. |
| [ST.md](ST.md) | ASE_CCL.1, ASE_ECD.1, ASE_INT.1, ASE_OBJ.2, ASE_REQ.2, ASE_SPD.1, ASE_TSS.1 | Security Target. |
| [ADV_ARC.md](ADV_ARC.md) | ADV_ARC.1 | Security architecture: secure initialisation, self protection, domain separation, non-bypassability. |
| [ADV_FSP.md](ADV_FSP.md) | ADV_FSP.4 | Complete functional specification: every TSFI with all its parameters, actions and error messages. |
| [ADV_TDS.md](ADV_TDS.md) | ADV_TDS.3 | Basic modular design: subsystems and modules. |
| [ADV_IMP.md](ADV_IMP.md) | ADV_IMP.1 | Implementation representation and its mapping to the design. |
| [AGD_PRE.md](AGD_PRE.md) | AGD_PRE.1 | Preparative procedures. |
| [AGD_OPE.md](AGD_OPE.md) | AGD_OPE.1 | Operational user guidance. |
| [ALC.md](ALC.md) | ALC_CMC.4, ALC_CMS.4, ALC_DEL.1, ALC_DVS.1, ALC_LCD.1, ALC_TAT.1, ALC_FLR.2 | Life-cycle support. |
| [ATE.md](ATE.md) | ATE_COV.2, ATE_DPT.1, ATE_FUN.1 | Test plan, procedures and results, coverage and depth analyses. |
| [AVA.md](AVA.md) | AVA_VAN.3 (evaluator activity) | Developer input to the vulnerability analysis. |
| [evidence/](evidence/README.md) | ATE_FUN.1 | Archived test output and coverage report of each release. |

ATE_IND.2 and AVA_VAN.3 are evaluator activities; the evidence above supports them.

## 3. Identifiers Used Across the Documents

| Identifier | Meaning | Defined in |
|-|-|-|
| TSFI-1.1 to TSFI-1.4, TSFI-2 to TSFI-4 | TSF interfaces: instance HTTP flows, feed HTTP flows, upstream connections, non HTTP traffic, configuration file, start-up, audit records. | [ADV_FSP.md](ADV_FSP.md) |
| SS-1 to SS-7 | Subsystems: Interception, Configuration Manager, Flow Classification, Authorization, Message Processing, Rule Engine, Audit. | [ADV_TDS.md](ADV_TDS.md) |
| Module names | Functions and classes of `src/mispguard.py`, by their name in the code. | [ADV_TDS.md](ADV_TDS.md), [ADV_IMP.md](ADV_IMP.md) |
| T-nn, G-nn | Test functions and coverage gaps. | [ATE.md](ATE.md) |
| CI-nn | Configuration items. | [ALC.md](ALC.md) |
| F-nn, N-nn | Findings of the gap analysis and of the code reviews. | [EAL4_REPORT.md](../EAL4_REPORT.md) |

## 4. Status

The documents are drafts for the pre-assessment by an ITSEF. Before the formal evaluation:
- the statements marked `[TO CONFIRM: ...]` have to be confirmed by the developer organisation;
- the procedures marked as to be put in place in [ALC.md](ALC.md) Section 8 have to be in place;
- the open findings and the test gaps listed in [EAL4_REPORT.md](../EAL4_REPORT.md) have to be resolved or justified;
- the documents have to be updated to the TOE version submitted for certification, in particular the line ranges of [ADV_IMP.md](ADV_IMP.md) and the test results of [ATE.md](ATE.md).
