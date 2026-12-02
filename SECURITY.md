# Security policy

## Supported scope

This policy covers the public Apache-2.0 demonstrator at https://github.com/Jerryolo/neonai-hub, using the current public default branch. Reports must identify the exact commit tested.

The separately licensed Proof-of-Silence v1.1.2 packages, other repositories, hosted services and private materials are outside this repository's scope. The demonstrator records illustrative decisions and supports verification of its exported records. It does not execute autonomous agent actions.

## Private reporting

Send reports privately to support@neonai.shop with the subject "Security report: neonai-hub". This is the project's existing public technical-support contact: https://neonai.shop/pages/contact.

Include:
- the repository and exact commit;
- your test environment;
- minimal reproducible steps with synthetic inputs;
- expected and observed behavior;
- the security impact and evidence needed to reproduce it.

Do not post exploit details, private information or operational secrets in a public issue. If testing unexpectedly reveals sensitive information, stop and describe the exposure without copying or sending the secret.

## Research boundaries

Use local copies of the public repository, systems you control, synthetic data and keys you generate for testing.

In scope:
- handling of illustrative verdict inputs and decision records;
- signature, hash and chain validation for the public demonstrator;
- offline verification of its exported records.

Out of scope:
- neonai.shop infrastructure, checkout and payment systems;
- customer information, accounts and communications;
- private code, internal architecture and operational private keys;
- third-party services and dependencies;
- social engineering, denial of service and destructive testing.

## Coordination

Every report must include a reproducible proof. We aim to acknowledge reports within seven days. The investigation and remediation timetable depends on the issue.

Coordinate public disclosure with the maintainer after private review. This policy does not promise financial rewards.

No independent external security assessment has been completed. A HackerOne program will be announced separately if approved. Until then, use the private reporting contact above.
