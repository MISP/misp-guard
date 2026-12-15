## MISP Guard security advisories
The security fixes of MISP Guard are listed in the [release notes](https://github.com/MISP/misp-guard/releases) and in Section 2 of the [vulnerability assessment](docs/eal2/AVA.md) of the Common Criteria evaluation. The advisories of the MISP project are published on the [MISP project website](https://www.misp-project.org/security#advisories).

## Supported versions
Security fixes are provided for the latest release of MISP Guard. Users are expected to upgrade to the latest release, verifying its signed tag as described in Section 3 of the [life-cycle document](docs/eal2/ALC.md).

## Reporting security vulnerabilities for MISP Guard

Reporting security vulnerabilities is of great importance for us, as MISP Guard is the component enforcing the separation of the MISP instances and of the data shared between them, and is used to protect sensitive information sharing communities.

In the case of a security vulnerability report, we ask the reporter to send it directly to [CIRCL](https://www.circl.lu/contact/), if possible encrypted with the following GnuPG key: **CA57 2205 C002 4E06 BA70 BE89 EAAD CFFC 22BD 4CD5**. Please do not report security vulnerabilities through public GitHub issues or pull requests. We usually fix reported and confirmed security vulnerabilities in less than 48 hours, followed by a software release containing the fixes within the following days.

Examples of issues we consider security vulnerabilities:
- A message or a part of it (event, attribute, object, tag, sighting, galaxy cluster, analyst data...) forwarded although a configured rule should block it.
- A request reaching an endpoint, an instance, a port or a compartment that the configuration does not allow.
- Traffic relayed by MISP Guard without being evaluated.
- A way to make MISP Guard apply rules other than the configured ones, or to keep running without a valid configuration.
- Forged, missing or misleading audit records.

When reporting, please include the MISP Guard version, the mitmproxy version, the relevant part of the configuration (without secrets) and the steps or messages needed to reproduce the issue.

If you report security vulnerabilities, do not forget to **tell us if and how you want to be acknowledged** and if you already requested CVE(s). Otherwise, we will request the CVE(s) directly.

As one of the critical user-bases of MISP Guard consists of the CSIRT community, it is our duty to clearly state which bug could be abused and have a security impact on a MISP Guard deployment. CVE assignment is performed even for minor bugs suspected of having a security impact. This allows every user with MISP Guard set up in their environments to understand which bugs could impact their security.

We firmly believe that, even though unfortunately it is often not regarded as common practice in our industry, being as transparent as possible about vulnerabilities, no matter how minor, is of crucial importance. At MISP Project, we care about the security of our users and prefer to have a high number of published CVEs rather than sweeping some of them under the rug.
