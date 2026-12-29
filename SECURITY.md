# Security Policy

## Reporting a vulnerability

Please report security vulnerabilities privately, through GitHub:

**https://github.com/sysown/proxysql/security/advisories/new**

Do not open a public issue or pull request for a vulnerability, and do not discuss it in public channels before it is fixed.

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
- We make sure that every confirmed vulnerability gets a CVE ID (see [CVE IDs](#cve-ids)).
- We credit you in the advisory, unless you prefer not to be named.

## Supported versions

| Series | Security fixes |
|---|---|
| 3.1.x | yes |
| 3.0.x, 2.x and older | no |

4.0.x releases are pre-releases, for testing. Security fixes reach them with the next pre-release.

Older series do not get fixes. An advisory lists every affected version, also the ones that are no longer supported.

## CVE IDs

- CVE IDs for ProxySQL are requested from GitHub, through the advisory of the vulnerability.
- Each vulnerability that can be fixed on its own gets its own CVE ID. The same vulnerability in several versions gets one.
- A vulnerability that exists only in a version that is no longer supported also gets a CVE ID. Its record says that the version was unsupported when the ID was assigned, and we do not release a fix for it.
- For a vulnerability in a bundled third-party library we refer to the CVE ID of the library and do not assign another one.
- To ask for a CVE ID, or for a correction of a CVE record, use the private reporting link above. We answer within 3 working days.

## Published advisories

All published advisories are at https://github.com/sysown/proxysql/security/advisories.

## Scope

In scope: ProxySQL itself and the plugins shipped in this repository. Fixes are made for the supported versions only.

Usually not treated as a vulnerability:

- behaviour that needs full access to the admin interface, or shell access as the user ProxySQL runs as;
- reports from automated tools without a way to reproduce the problem;
- vulnerabilities in a bundled third-party library that ProxySQL does not expose.

If you are not sure whether something is in scope, report it anyway.
