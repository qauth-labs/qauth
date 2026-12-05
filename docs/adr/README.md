# Architecture Decision Records (ADR)

This directory contains Architecture Decision Records (ADRs) for QAuth.

## What is an ADR?

An ADR is a document that captures an important architectural decision made along with its context and consequences.

## ADR Index

| ID                                                       | Title                                                                                       | Status      | Date       |
| -------------------------------------------------------- | ------------------------------------------------------------------------------------------- | ----------- | ---------- |
| [001](./001-jwt-key-management.md)                       | JWT Key Management Strategy                                                                 | Accepted    | 2026-01-15 |
| [002](./002-identifier-abstraction.md)                   | Identifier Abstraction — Email as Credential, Not Identity                                  | Accepted    | 2026-03-11 |
| [003](./003-credential-provider-interface.md)            | CredentialProvider Abstraction for Authentication Methods                                   | Accepted    | 2026-03-11 |
| [004](./004-wallet-agnostic-federation.md)               | Wallet-Agnostic VC Federation via OID4VP                                                    | Accepted    | 2026-03-11 |
| [005](./005-pqc-hybrid-signing.md)                       | Post-Quantum Cryptography — Hybrid Signing Roadmap                                          | Accepted    | 2026-03-18 |
| [006](./006-oauth-grants-and-audience.md)                | OAuth Grants — `client_credentials`, `client_secret_basic`, and `aud` Claim                 | Accepted    | 2026-04-16 |
| [007](./007-mcp-first-positioning.md)                    | MCP-First Positioning — OAuth 2.1 Authorization Server for MCP / AI Agents                  | Accepted    | 2026-06-23 |
| [008](./008-environment-aware-authorization.md)          | Environment-Aware Authorization Posture                                                     | Accepted    | 2026-06-25 |
| [009](./009-wallet-account-resolution.md)                | Wallet Account Resolution — `asserted-lookup` Default and the Subject-Identity Model        | Accepted ⚠️ | 2026-07-20 |
| [010](./010-acr-assurance-mapping.md)                    | eIDAS Level of Assurance → OIDC `acr` Value Mapping                                         | Accepted    | 2026-07-27 |
| [011](./011-enterprise-managed-authorization.md)         | Enterprise-Managed Authorization — Consuming and Minting ID-JAG                             | Accepted    | 2026-08-06 |
| [012](./012-dynamic-client-ownership.md)                 | Ownership of Dynamically Registered Clients                                                 | Accepted    | 2026-08-31 |
| [013](./013-same-device-return-leg.md)                   | Same-Device Return Leg — the OID4VP Response Code on Both Verifier Profiles                 | Accepted    | 2026-09-11 |
| [014](./014-agent-authority-tree.md)                     | Authority Tree — Session-Rooted, Sender-Constrained Delegation                              | Accepted    | 2026-09-21 |
| [015](./015-agent-tree-hardening.md)                     | Authority Tree Hardening — Where a Tree Ends, Who May Act on It, How an Agent Changes Hands | Accepted    | 2026-09-30 |
| [016](./016-agent-platform-bindings.md)                  | Agent Platform Bindings — Public Identities, Approval-Only Resources and Pass-Through Legs  | Accepted    | 2026-09-30 |
| [017](./017-first-party-login.md)                        | First-Party Login — Headless Sign-In on the Authorization Challenge Endpoint                | Accepted    | 2026-09-26 |
| [018](./018-1-0-scope-and-stability.md)                  | QAuth 1.0 — Scope, Stability Promise and Release Path                                       | Accepted    | 2026-10-09 |
| [019](./019-deployment-topology-and-trust-boundaries.md) | Deployment Topology, Trust Boundaries and Key Custody                                       | Accepted    | 2026-10-09 |
| [020](./020-ui-surfaces-and-acceptance-criteria.md)      | 1.0 UI Surfaces and Acceptance Criteria                                                     | Accepted    | 2026-10-10 |
| [021](./021-flows-and-ui-as-semantic-graphs.md)          | Flows and UI as Semantic Graphs                                                             | Accepted    | 2026-10-10 |
| [022](./022-pqc-signature-delivery.md)                   | Delivering the Post-Quantum Signature of Hybrid Tokens                                      | Accepted    | 2026-12-05 |

⚠️ **ADR-009** — findings partially superseded by CIR (EU) 2026/1730 and 2026/1731
(published 22 July 2026, in force 11 August 2026). No Decision has been changed;
one item is flagged as needing a human call. See
[ADR-009 § Drift re-check (2026-07-26)](./009-wallet-account-resolution.md#drift-re-check-2026-07-26)
and the [EUDI Regulatory Drift Log](../eudi-regulatory-drift-log.md).

## ADR Template

When creating a new ADR:

1. Copy the template below
2. Name the file `NNN-short-title.md` (e.g., `002-database-strategy.md`)
3. Fill in the sections
4. Update this index

```markdown
# ADR-NNN: Title

**Status:** Proposed | Accepted | Deprecated | Superseded  
**Date:** YYYY-MM-DD  
**Authors:** Names

## Context

What is the issue that we're seeing that is motivating this decision?

## Decision

What is the change that we're proposing and/or doing?

## Consequences

What becomes easier or more difficult to do because of this change?

### Positive

### Negative

### Neutral

## Related

Links to related ADRs, RFCs, or issues.
```

## References

- [ADR GitHub Organization](https://adr.github.io/)
- [Michael Nygard's article on ADRs](https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions)
