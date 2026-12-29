# Security Policy

## Reporting a vulnerability

Please report security vulnerabilities privately, through GitHub:

**https://github.com/sysown/proxysql/security/advisories/new**

Do not open a public issue or pull request for a vulnerability, and do not discuss it in public channels before its advisory is published.

A good report has:

- the ProxySQL version (`proxysql --version`) and how it was installed;
- the configuration that is needed, as far as it differs from the defaults;
- the steps to reproduce it, or a proof of concept;
- what an attacker gains, and what they need to have first (network access, a frontend account, an admin account, ...).

## What to expect

- We acknowledge a report within **3 working days**.
- We tell you whether we can confirm it, and how severe we think it is, within **10 working days**.
- We aim to release a fix within **90 days** of the report. If we need longer, we tell you why and agree a date with you.
- We keep the report private until a fixed release is available, and publish the advisory together with that release.
- If we will not release a fix, for example because only a legacy series is affected, we tell you so and publish the advisory on a date agreed with you, within the same 90 days.
- We make sure that every confirmed vulnerability gets a CVE ID (see [CVE IDs](#cve-ids)).
- We credit you in the advisory, unless you prefer not to be named.

## Supported versions

| Series | Status | Security fixes |
|---|---|---|
| 3.1.x | Current stable | Yes |
| 4.0.x | Prerelease | In the next prerelease. Not for production. |
| 3.0.x, 2.7.x and earlier | Legacy | Only on request, under a commercial support agreement |

This follows the [ProxySQL Release and Support Policy](https://proxysql.com/documentation/release-policy), which has the details. Legacy releases made on request are public, like all others.

An advisory lists every affected version, legacy series included, and links the commits that fix the vulnerability, for those who maintain their own builds or backports.

Packages built by a Linux distribution follow the support periods of that distribution, which may backport a fix without changing the upstream version number.

## CVE IDs

- CVE IDs for ProxySQL are requested from GitHub, through the advisory of the vulnerability.
- Each vulnerability that can be fixed on its own gets its own CVE ID. The same vulnerability in several versions gets one.
- A vulnerability that exists only in a legacy series also gets a CVE ID, even if no fix is released.
- For a vulnerability in a bundled third-party library we refer to the CVE ID of the library and do not assign another one.
- To ask for a CVE ID, or for a correction of a CVE record, use the private reporting link above. We answer within 3 working days.

## Published advisories

All published advisories are at https://github.com/sysown/proxysql/security/advisories.

## Scope

In scope: ProxySQL itself and the plugins shipped in this repository. Which versions get a fix is described under [Supported versions](#supported-versions).

Usually not treated as a vulnerability:

- behaviour that needs full access to the admin interface, or shell access as the user ProxySQL runs as;
- reports from automated tools without a way to reproduce the problem;
- vulnerabilities in a bundled third-party library that ProxySQL does not expose.

If you are not sure whether something is in scope, report it anyway.
