# Specification Pin Log

**Purpose.** QAuth's requirements are written by the IETF and the OpenID
Foundation, not by us, and a good part of what we cite is still moving.
[ADR-007](./adr/007-mcp-first-positioning.md) mandates "a standing quarterly
re-pin pass" over exactly these citations;
[ADR-011](./adr/011-enterprise-managed-authorization.md) restates the
obligation. This file is where that pass lives: what is pinned, to which
revision, **on what basis**, when it was last verified, and when it must be
looked at again.

It is the sibling of [`eudi-regulatory-drift-log.md`](./eudi-regulatory-drift-log.md),
which keeps sole ownership of the **EU legal instruments** — the eIDAS 2
implementing regulations, the ARF, ISO/IEC and ETSI. Nothing in that domain gets
a row here; go there instead. What this file owns is everything else that moves:
Internet-Drafts, OpenID Foundation specifications, the MCP authorization
specification and the MCP `ext-auth` extension catalogue.

**Published RFCs get no rows.** An RFC is immutable — RFC 8693 will not change
under us. Pin what moves.

> **This document is itself a status surface, and status surfaces decay.** It is
> only worth having because
> `apps/docs-site/src/invariants/spec-pins.test.ts` fails the build on a past
> `Re-check by` date, a missing or malformed date, a `latest` row re-checked
> later than its `Expires` allows, a row with no consumers, an unrecognised pin
> basis, or a `Consumers` path that no longer exists. That check compares against the REAL current date, not a pinned one, so it goes red
> on the day a row falls due even if nobody touched the repository. If it is
> ever made warn-only or frozen to a fixed date, delete this file: a table of
> dates that looks maintained and is not is worse than no table at all.

---

## Pass ledger

| Pass         | Trigger                                                       | Headline outcome                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| ------------ | ------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `2026-08-31` | #401 — first pass, log created                                | Rows established from citations already recorded in the ADRs and the code. **No new drift found; nothing re-pinned.**                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `2026-09-26` | Second pass; every row re-opened                              | Every row re-verified against upstream. **OAuth 2.1 re-pinned `-15` → `-16`.** Five rows added. An `Expires` column added. The Token Status List verdict corrected from HAIP 1.0 §6.1 to §9.4. The `Re-check by` rule made explicit: the expiry date applies to `latest` Internet-Draft rows only. `deliberate` widened to cover a spec QAuth does not implement.                                                                                                                                                                                                                                       |
| `2026-10-11` | ADR-011 moves to Accepted                                     | Two rows re-verified, the ones ADR-011 rests on. **ID-JAG `-04` is still the newest revision** (IETF `id-archive` over rsync, because Datatracker answers 403 from this host, and the draft repository's release list). The MCP `ext-auth` EMA file is unchanged since `e5eef54`. No drift; nothing re-pinned.                                                                                                                                                                                                                                                                                          |
| `2026-10-22` | #465 — rfc7523bis row falls due                               | One row re-verified, the one due on 2026-10-30. **rfc7523bis `-11` is still not an RFC.** It is in the RFC Editor queue, where a draft does not expire, so ADR-014's "none" was right and this log's 2026-10-30 was wrong. The row takes the quarterly date. Seven more files that cite the draft joined its `Consumers`.                                                                                                                                                                                                                                                                               |
| `2026-10-22` | #466 — ID-JAG `-04` expires soon                              | The ID-JAG row (due 2026-11-22) and the `ext-auth` row re-verified. **ID-JAG `-04` is still the newest revision; there is no `-05`.** The EMA file is unchanged since `e5eef54` and names `-04`. So ID-JAG moves from `latest` to `derived`, as the maintainer chose on 2026-10-19, and takes the quarterly date. Nothing re-pinned. Next pass: 2026-11-30.                                                                                                                                                                                                                                             |
| `2026-10-31` | Off-cycle: a batch of drafts posted on 2026-10-31             | **OAuth 2.1 re-pinned `-16` → `-17`.** ID-JAG reached `-06`, but the `ext-auth` EMA file was published on 2026-10-23 as dated revision `2026-07-28` with the `e5eef54` text unchanged, so it still names `-04` and the ID-JAG row stays. Reading the drafts against the code found four gaps, filed as #927–#930. Every row was re-checked; HAIP 1.0 §9.4 still names SD-JWT VC `-13` and Token Status List `-14`. Next pass: 2026-11-30.                                                                                                                                                               |
| `2026-12-03` | Quarterly pass, due 2026-11-30; the freshness check failed CI | **Two rows retired: rfc7523bis `-11` is RFC 10070 and the LAMPS composite draft `-19` is RFC 10073 (both November 2026), and published RFCs get no rows.** Nothing re-pinned. CIMD reached `-03` with normative changes, not yet read against the code. SD-JWT VC reached `-28` and JOSE composite `-07`; neither moves its row. HAIP 1.0, OpenID4VP, OpenID4VCI, OIDC Core errata set 2, MCP `2026-07-28` and the `ext-auth` EMA file are unchanged. The ID-JAG `-05`/`-06` list the 2026-10-31 pass left to this one is still owed. Next pass: 2027-02-28.                                            |
| `2026-12-03` | #1179 — leftovers of the quarterly pass                       | **No upstream text could be fetched, so nothing was re-checked.** Live citations of rfc7523bis now name RFC 10070 with no section number, since none was checked against the RFC; `.claude/agents/auth-specialist.md` still cites the draft. The ADRs that cited it carry a dated amendment, and ADR-005 one for RFC 10073. The ID-JAG `-05`/`-06` list is still owed.                                                                                                                                                                                                                                  |
| `2026-12-03` | #740 — QAuth's own Internet-Draft                             | **One row added: `draft-ayan-jose-parallel-hybrid-jws`, QAuth's own draft, at `-00` and not yet posted.** Its `Expires` is unknown until the maintainer posts it. Any posting date puts the expiry after 2027-02-28, so the row takes the quarterly date. Nothing else was re-checked.                                                                                                                                                                                                                                                                                                                  |
| `2026-12-05` | #1190 — the lattice result of 2026-11-30                      | **Two watched sources added: the `lattices/` repository of Anthropic's `formal-math`, and the statements of the Cryptography Incident Review Group.** Neither is a specification. They are watched because ADR-005's 2026-12-05 amendment rests on them and CIRG expects the attack to be improved, so both are re-checked by 2027-01-07, the day the security-topics-update row falls due, before the quarterly pass. Nothing else was re-checked.                                                                                                                                                     |
| `2026-12-06` | #1200 — the composite test vectors                            | **One row re-verified: `draft-ietf-jose-pq-composite-sigs` `-07` (2026-11-23) is still the newest revision** (the IETF `all_id2.txt` index over rsync). The experimental composite test vectors are written at `-07`, its five JOSE examples included; the server still signs no composite, so the row stays `deliberate`. Nothing re-pinned.                                                                                                                                                                                                                                                           |
| `2026-12-07` | #1178 — CIMD `-03` read against the code                      | **The CIMD row re-verified: `-03` (2026-11-02) is still the newest revision** (`id-archive` over rsync), and the code was read against it section by section. It now meets every MUST of `-03` and every SHOULD but the ones the CIMD row note lists with their reasons. The citations stay at `-00` while MCP `2026-07-28` cites it, so the row stays `deliberate`. Nothing re-pinned.                                                                                                                                                                                                                 |
| `2026-12-18` | #666 — FiPA conformance rows                                  | **One row added: `draft-ietf-oauth-first-party-apps` at `-04`**, which the new `oauth-first-party-apps` conformance rows cite. `-04` is dated 1 July 2026 and expires on 2 January 2027 (its archived text's header, from the IETF `id-archive` over rsync, which also lists no `-05`; the draft repository's `-04` tag is the same day's commit). The row is `latest`, so it falls due on that expiry, before the quarterly pass. Nothing else was re-checked.                                                                                                                                         |
| `2026-12-29` | Early pass: four rows due 2027-01-02 and 2027-01-07           | **Four rows re-verified, no drift, nothing re-pinned.** `draft-ietf-oauth-first-party-apps` `-04` and `draft-ietf-oauth-security-topics-update` `-03` are still the newest revisions, and both expire within days with no successor. The `lattices/` repository has no commit since 2026-11-30, and CIRG has published no second statement. All four rows take 2027-01-29, one month out; the `Re-check by` rule now says what a `latest` row does when its revision expires without a successor.                                                                                                       |
| `2026-12-31` | #1661 — ADR-014's watch list                                  | **Twelve rows added: eight Internet-Drafts, SSF 1.0, CAEP 1.0, CIBA Core 1.0 and the FAPI-CIBA working copy.** Each was opened that day, six of the drafts by header and change log only (see the sources). No row is re-pinned. Of the twelve, transaction tokens falls due first, on its expiry of 2027-01-31. The freshness check now refuses a `latest` row whose `Re-check by` is later than its `Expires`, so the two drafts that expire in January without a successor say so in `Expires`. OAuth 2.1 reached `-18` on 2026-12-11; it is not read yet, and its row waits for the quarterly pass. |

The first pass deliberately re-stated what ADR-005, ADR-007, ADR-009 and ADR-011
had already recorded, rather than re-investigating each source. Its
`Last verified` dates were the dates of those earlier checks. Inventing a fresh
"verified today" date for a source nobody opened would have been exactly the
unfalsifiable claim this log exists to stop.

The 2026-09-26 pass re-opened every upstream source, so every `Last verified`
in the table became that date. Later passes moved only the rows they
re-checked. Where a verdict still rests on an older check of
QAuth's own code, the cell says so and gives that check's date. The pass also
added five rows, the draft expiries, the HAIP §9.4 quote and the method notes.
Every number in it comes from a fresh fetch (see
[Method and controls](#method-and-controls)).

It also changed two definitions. First, the `Re-check by` rule now says
which expiry it means. The 2026-08-31 text said "for an Internet-Draft, its
expiry". Now the expiry counts only for a `latest` row, and it is the expiry of
the pinned revision. A `derived` or `deliberate` row keeps the quarterly date.
Second, the `deliberate` basis now also covers a spec QAuth knowingly does not
implement. The PQC rows already used it that way.

The pass also found one row the rule, as now written, should have caught. The
2026-08-31 pass pinned OAuth 2.1 at `-15` with `Re-check by` 2026-11-30. But
`-15` expired on 2026-09-03, so the rule gave 2026-09-03, and the row ran 23
days past its own expiry with nothing flagged. Read literally, the 2026-08-31
wording would also have caught SD-JWT VC `-13`, Token Status List `-14` and
CIMD `-00`, which had all expired by then. Those rows are `derived` or
`deliberate`, so under the rule as now written they keep the quarterly date.
The new `Expires` column puts each expiry in the table, where a reader can see
it. Since 2026-12-31 (#1661) the freshness check compares the two columns.

---

## Why `Pin basis` is a column and not prose

The EUDI log implies a pin basis in its narrative; this log makes it a field,
because without it the log has a failure mode with no visible symptom.

**SD-JWT VC is pinned at `-13` while `-19` is current.** That is not six
revisions of rot. HAIP 1.0 §9.4 names `-13`, and QAuth targets HAIP, so `-13` is
the correct revision to cite. It stays correct even though `-13` expired as an
Internet-Draft on 2026-05-10: HAIP 1.0 is Final and still names it. A
well-meaning "update everything to latest" pass would break EUDI conformance
while making the docs look **more** current — a regression that reads as an
improvement in every diff.

With the column, the re-check question for that row stops being "is there a
newer draft?" and becomes **"did HAIP change what it references?"** — which is
the question that can actually be wrong.

For the same reason, if an automated refresher is ever added, **it may only
open an issue. It must never commit a revision bump.** A bot that cannot read
this column cannot tell a derived pin from a latest-published one.

### The three bases

| Basis        | Meaning                                                                                                     | Re-check question                |
| ------------ | ----------------------------------------------------------------------------------------------------------- | -------------------------------- |
| `derived`    | The revision is fixed by a **profile or spec we conform to**, not by us. Bumping it is a conformance break. | Did the pinning document change? |
| `latest`     | We track the newest published revision.                                                                     | Is there a newer revision?       |
| `deliberate` | We knowingly cite an older revision, or knowingly do not implement the spec, for a recorded reason.         | Does the reason still hold?      |

---

## Pin table

**How `Re-check by` is set.** It is the earlier of two dates:

1. the next quarterly pass, **2027-02-28**; and
2. for a `latest` row pinned to an Internet-Draft, that revision's own expiry,
   if it has one. A draft in the RFC Editor queue has none.

When a pass finds that a `latest` revision has expired, or is about to, and no
newer one exists, the expiry can no longer be the date. The row then takes one
month after the check, or the quarterly date if that is sooner, until a new
revision or an RFC appears. `Expires` keeps the real expiry and says why the
row outlives it: `2027-01-02, no successor`, and `expired 2027-01-02` once that
day has passed. Write the note only after looking for a successor.

The freshness check holds a `latest` row to this. With a date in `Expires`,
`Re-check by` may not be later. With one of the two notes above, it may not be
more than 31 days after `Last verified`. A revision with no expiry has `—`,
`not yet posted` or `none: RFC Ed Queue`. Any other text in the cell fails, for
every basis.

A `derived` or `deliberate` row keeps the quarterly date, even when its
revision has already expired or expires before the pass (ID-JAG `-04`). The
document that dictates the pin keeps it alive, so
the draft's expiry is not a reason to look sooner. That expiry is still recorded
in `Expires`, so for those rows the two columns disagree on purpose. OpenID
Foundation Finals, MCP revisions and the `ext-auth` branch do not expire: their
`Expires` is `—` and they take the quarterly date. So does the FAPI-CIBA working
copy. A `deliberate` row that pins
no revision also shows `—`. An Internet-Draft in the RFC Editor queue does not
expire either. Its `Expires` reads `none: RFC Ed Queue`, and it takes the
quarterly date (see the rfc7523bis row note).

`Expires` comes from Datatracker for a draft's current revision and from the
archived text's `Expires:` line for a superseded one (see
[Method and controls](#method-and-controls)).

`Consumers` are paths that must exist; the freshness check fails when one does
not, because a pin nothing consumes is a pin nobody will notice going stale.

| Spec                                                                                                                  | Pinned revision                                                    | Expires                  | Pin basis    | Last verified | Re-check by  | Verdict                                                                                                                                                                                                                                                                                                                    | Consumers                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| --------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------ | ------------------------ | ------------ | ------------- | ------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| SD-JWT VC (`draft-ietf-oauth-sd-jwt-vc`)                                                                              | `-13`                                                              | expired 2026-05-10       | `derived`    | `2026-12-03`  | `2027-02-28` | Current for HAIP 1.0 §9.4, still the Final with no 1.1; upstream is at `-28`, in the RFC Editor queue                                                                                                                                                                                                                      | `libs/server/federation/src/oid4vp/sd-jwt-vc.ts`, `libs/server/federation/src/oid4vp/sd-jwt-vc.test.ts`, `libs/server/federation/src/oid4vp/sd-jwt-vc.credential-status.test.ts`, `libs/server/federation/src/oid4vp/presentation-rejection.ts`, `libs/server/config/src/lib/schemas/federation.ts`, `apps/auth-server/src/testing/mock-wallet.ts`, `apps/auth-server/src/testing/mock-wallet.test.ts`, `docs/adr/004-wallet-agnostic-federation.md`, `docs/adr/009-wallet-account-resolution.md`, `apps/docs-site/src/invariants/spec-pins.test.ts` |
| Token Status List (`draft-ietf-oauth-status-list`)                                                                    | `-14`                                                              | expired 2026-06-13       | `derived`    | `2026-12-03`  | `2027-02-28` | Current for HAIP 1.0 §9.4, still the Final with no 1.1; upstream is still at `-21`, in the RFC Editor queue                                                                                                                                                                                                                | `libs/server/federation/src/status/status-list-spec.ts`, `libs/server/federation/src/status/status-list-spec.test.ts`, `libs/server/federation/src/status`, `libs/server/federation/README.md`, `apps/auth-server/src/testing/mock-status-list.ts`, `docs/adr/004-wallet-agnostic-federation.md`                                                                                                                                                                                                                                                     |
| ID-JAG (`draft-ietf-oauth-identity-assertion-authz-grant`)                                                            | `-04`                                                              | 2026-11-22               | `derived`    | `2026-12-03`  | `2027-02-28` | Current for the EMA dated revision `2026-07-28` (`15ca394`), unchanged on `main` at `2050149` and still naming `-04`; upstream is still at `-06`                                                                                                                                                                           | `apps/auth-server/src/app/helpers/id-jag.ts`, `apps/auth-server/src/app/helpers/id-jag-draft-pin.test.ts`, `docs/adr/011-enterprise-managed-authorization.md`, `docs/adr/014-agent-authority-tree.md`, `apps/docs-site/src/invariants/spec-pins.test.ts`                                                                                                                                                                                                                                                                                             |
| CIMD (`draft-ietf-oauth-client-id-metadata-document`)                                                                 | `-00` cited, `-03` current                                         | expired 2026-04-11       | `deliberate` | `2026-12-07`  | `2027-02-28` | Reason holds: MCP `2026-07-28` is still the newest revision and cites `-00`. `-03` (2026-11-02) is still the newest CIMD revision; the code was read against it on 2026-12-07 (#1178) and meets every MUST, and every SHOULD but those the row note names                                                                  | `apps/auth-server/src/app/helpers/cimd.ts`, `apps/auth-server/src/app/helpers/client-resolution.ts`, `apps/auth-server/src/app/helpers/client-assertion.ts`, `apps/auth-server/src/app/helpers/discovery.ts`, `libs/server/config/src/lib/schemas/auth.ts`, `libs/server/egress/src/lib/egress-client.ts`, `apps/docs-site/src/content/docs/integrate/mcp-quickstart.md`, `docs/adr/007-mcp-first-positioning.md`                                                                                                                                    |
| OAuth 2.1 (`draft-ietf-oauth-v2-1`)                                                                                   | `-17`                                                              | 2027-05-04               | `latest`     | `2026-12-03`  | `2027-02-28` | `-17` was the newest revision on 2026-12-03. `-18` (2026-12-11) is out and not read yet; the quarterly pass reads it. Not an RFC                                                                                                                                                                                           | `docs/adr/007-mcp-first-positioning.md`, `.claude/skills/oauth-oidc/SKILL.md`, `.claude/skills/auth-oauth/reference.md`, `docs/conformance/specs.json`, `docs/conformance/requirements/oauth-2_1.json`, `apps/auth-server/src/app/routes/oauth/token.test.ts`                                                                                                                                                                                                                                                                                        |
| OAuth security BCP update (`draft-ietf-oauth-security-topics-update`)                                                 | `-03`                                                              | 2027-01-07, no successor | `latest`     | `2026-12-29`  | `2027-01-29` | Current; `-03` is still the newest revision on 2026-12-29. It expires with no successor yet, so the row is re-checked monthly                                                                                                                                                                                              | `.claude/skills/auth-oauth/reference.md`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| OAuth 2.0 for First-Party Applications (`draft-ietf-oauth-first-party-apps`)                                          | `-04`                                                              | 2027-01-02, no successor | `latest`     | `2026-12-29`  | `2027-01-29` | Current; `-04` (1 July 2026) is still the newest revision on 2026-12-29. It expires with no successor yet, so the row is re-checked monthly. QAuth's authorization challenge endpoint (ADR-017) and its conformance rows are written at `-04`                                                                              | `docs/adr/017-first-party-login.md`, `docs/conformance/specs.json`, `docs/conformance/requirements/oauth-first-party-apps.json`, `apps/auth-server/src/app/routes/oauth/authorize-challenge.ts`, `libs/server/step-grammar/src/lib/fipa-mapper.ts`                                                                                                                                                                                                                                                                                                   |
| OpenID4VP                                                                                                             | 1.0 Final (2025-07-09)                                             | —                        | `latest`     | `2026-12-03`  | `2027-02-28` | Final; no newer published revision; the unversioned page differs from the Final only in the known reference entry                                                                                                                                                                                                          | `libs/server/federation/src/oid4vp`, `libs/server/federation/src/profiles/verifier-profile.types.ts`, `apps/auth-server/src/app/routes/oid4vp`, `docs/adr/004-wallet-agnostic-federation.md`, `docs/adr/010-acr-assurance-mapping.md`, `docs/conformance/requirements/oid4vp-1_0.json`, `docs/conformance/specs.json`                                                                                                                                                                                                                                |
| OpenID4VC HAIP                                                                                                        | 1.0 Final (2025-12-24)                                             | —                        | `latest`     | `2026-12-03`  | `2027-02-28` | Final; no 1.1 published; the unversioned page is byte-identical to the Final, so §9.4 still names the two derived pins above                                                                                                                                                                                               | `libs/server/federation/src/profiles/verifier-profiles.ts`, `docs/conformance/requirements/haip-1_0.json`, `docs/conformance/specs.json`, `docs/adr/004-wallet-agnostic-federation.md`, `docs/adr/010-acr-assurance-mapping.md`, `docs/adr/013-same-device-return-leg.md`, `docs/wallet-interop-manual-validation.md`                                                                                                                                                                                                                                |
| OpenID4VCI                                                                                                            | 1.0 Final (2025-09-16)                                             | —                        | `latest`     | `2026-12-03`  | `2027-02-28` | Final; no newer published revision. Appendix D and §3.3.2 are what QAuth cites                                                                                                                                                                                                                                             | `libs/server/federation/src/attestation/attack-potential.ts`, `libs/server/federation/src/attestation/key-attestation.ts`, `libs/server/config/src/lib/schemas/key-attestation.ts`, `libs/server/config/src/lib/schemas/assurance.ts`, `libs/server/federation/src/subject/subject-resolution.types.ts`, `libs/server/federation/src/subject/subject-resolution-strategies.ts`, `docs/adr/009-wallet-account-resolution.md`, `docs/adr/010-acr-assurance-mapping.md`                                                                                 |
| OpenID Connect Core 1.0                                                                                               | Final, incorporating errata set 2 (2023-12-15)                     | —                        | `latest`     | `2026-12-03`  | `2027-02-28` | Errata set 2 is still the latest approved text; no errata set 3 or `-37` page is published                                                                                                                                                                                                                                 | `docs/adr/002-identifier-abstraction.md`, `docs/adr/010-acr-assurance-mapping.md`, `docs/adr/011-enterprise-managed-authorization.md`, `docs/conformance/requirements/oidc-core-1_0.json`, `docs/conformance/specs.json`                                                                                                                                                                                                                                                                                                                             |
| MCP authorization                                                                                                     | `2026-07-28`                                                       | —                        | `latest`     | `2026-12-03`  | `2027-02-28` | Current published revision; no newer release on 2026-12-03, only the `draft` tree                                                                                                                                                                                                                                          | `docs/adr/007-mcp-first-positioning.md`, `libs/sdk/resource-guard`, `apps/docs-site/src/content/docs/integrate/mcp-quickstart.md`, `apps/docs-site/src/content/docs/integrate/agent-authorization.md`, `apps/docs-site/src/content/docs/integrate/api-reference.md`, `apps/docs-site/src/content/docs/operate/docker.md`, `README.md`, `apps/auth-server/src/app/helpers/discovery.ts`, `docs/adr/014-agent-authority-tree.md`                                                                                                                       |
| MCP `ext-auth` EMA extension (STABLE)                                                                                 | dated revision `2026-07-28` (repo `main` at `15ca394`, 2026-10-23) | —                        | `latest`     | `2026-12-03`  | `2027-02-28` | Unchanged: no commit since `15ca394` touched the EMA files; `main` at `2050149` (2026-12-01) changed the README and added an experimental DPoP extension                                                                                                                                                                   | `docs/adr/011-enterprise-managed-authorization.md`, `apps/auth-server/src/app/routes/oauth/token.ts`, `apps/auth-server/src/app/routes/oauth/token.test.ts`, `apps/auth-server/src/app/helpers/id-jag.ts`, `docs/adr/007-mcp-first-positioning.md`, `docs/adr/014-agent-authority-tree.md`                                                                                                                                                                                                                                                           |
| PQC composite signatures for JOSE (`draft-ietf-jose-pq-composite-sigs`)                                               | `-07` in the test vectors only; not implemented                    | —                        | `deliberate` | `2026-12-06`  | `2027-02-28` | Reason holds at `-07` (2026-11-23), still the newest revision on 2026-12-06: QAuth signs in parallel, not composite (ADR-005 amendment #245). The experimental composite test vectors (#1200) are written at `-07`                                                                                                         | `docs/adr/005-pqc-hybrid-signing.md`, `apps/docs-site/src/content/docs/operate/pqc-verifier-guide.md`, `libs/core/crypto/src/lib/hybrid-signing.ts`, `test-vectors/pqc/composite-jws.json`, `libs/core/crypto/src/scripts/export-composite-jws-vectors.ts`                                                                                                                                                                                                                                                                                           |
| Parallel hybrid JWS (`draft-ayan-jose-parallel-hybrid-jws`)                                                           | `-00`                                                              | not yet posted           | `latest`     | `2026-12-03`  | `2027-02-28` | QAuth's own draft (#740), not yet posted. Its source is in `qauth-labs/ietf-drafts`, branch `draft/parallel-hybrid-jws`. The code, ADR-005 and the shared vectors implement `-00`: `pqc_ver` `urn:qauth:jws:parallel-hybrid:v1-rc.0`, `pqc_alg`, `pqc_kid`                                                                 | `libs/core/crypto/src/lib/hybrid-constants.ts`, `libs/core/crypto/src/lib/hybrid-signing.ts`, `docs/adr/005-pqc-hybrid-signing.md`, `apps/docs-site/src/content/docs/operate/pqc-verifier-guide.md`, `test-vectors/pqc/parallel-hybrid-jws.json`                                                                                                                                                                                                                                                                                                     |
| Lattice papers (Anthropic `formal-math`, [`lattices/`](https://github.com/anthropics/formal-math/tree/main/lattices)) | the four papers of 2026-11-30                                      | —                        | `latest`     | `2026-12-29`  | `2027-01-29` | Watched, not a specification. A quantum algorithm for search Module-LWE, quasi-polynomial for every fixed rank, stated as "not practical for the parameter sets of ML-KEM and ML-DSA". No new paper on 2026-12-29. Re-check: is there a new paper or a stronger result?                                                    | `docs/adr/005-pqc-hybrid-signing.md`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| CIRG statements ([cirg.org](https://cirg.org/statements/1/))                                                          | statement 1 (2026-11-30)                                           | —                        | `latest`     | `2026-12-29`  | `2027-01-29` | Watched, not a specification. Statement 1 assesses the lattice result, expects it to be improved, and recommends the highest security level each application can support. No newer statement on 2026-12-29. Re-check: is there a newer statement, or a changed assessment?                                                 | `docs/adr/005-pqc-hybrid-signing.md`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| OAuth Actor Profile (`draft-ietf-oauth-actor-profile`)                                                                | `-00`                                                              | 2027-06-21               | `latest`     | `2026-12-31`  | `2027-02-28` | Current (2026-12-18). The working group's successor of `draft-mcguinness-oauth-actor-profile`, "with no technical changes" from its `-02`. ADR-014 follows its `act` shape and rules since #1662, states four deviations and claims no conformance. Re-check: does a newer revision change a rule that §2, §3 or §4 takes? | `docs/adr/014-agent-authority-tree.md`, `apps/auth-server/src/app/helpers/agent-actor.ts`, `libs/server/jwt/src/types/jwt-service.ts`                                                                                                                                                                                                                                                                                                                                                                                                                |
| OAuth Entity Profiles (`draft-mora-oauth-entity-profiles`)                                                            | `-02`                                                              | 2027-04-19               | `latest`     | `2026-12-31`  | `2027-02-28` | Current (2026-10-16); no changes from `-01`. Defines `ai_agent`, the `sub_profile` value ADR-014 §3 puts in `act`                                                                                                                                                                                                          | `docs/adr/014-agent-authority-tree.md`, `apps/auth-server/src/app/helpers/agent-actor.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| AI Identity Management System (`draft-ietf-wimse-aims`)                                                               | `-01`                                                              | 2027-05-06               | `latest`     | `2026-12-31`  | `2027-02-28` | Current (2026-11-02). ADR-014 cites §6, §8, §10.3 and §11 of it since #1662                                                                                                                                                                                                                                                | `docs/adr/014-agent-authority-tree.md`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| WIMSE Workload Credentials (`draft-ietf-wimse-workload-creds`)                                                        | `-03`                                                              | 2027-05-03               | `latest`     | `2026-12-31`  | `2027-02-28` | Current (2026-10-30). Watched for one identity per credential, a section `-03` simplifies                                                                                                                                                                                                                                  | `docs/adr/014-agent-authority-tree.md`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| WIMSE Workload Proof Token (`draft-ietf-wimse-wpt`)                                                                   | `-02`                                                              | 2027-02-28               | `latest`     | `2026-12-31`  | `2027-02-28` | Current (2026-08-27). Watched beside the workload credentials. It expires on the day of the quarterly pass                                                                                                                                                                                                                 | `docs/adr/014-agent-authority-tree.md`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| Transaction Tokens (`draft-ietf-oauth-transaction-tokens`)                                                            | `-11`                                                              | 2027-01-31               | `latest`     | `2026-12-31`  | `2027-01-31` | Current (2026-07-30). ADR-014 rejects it as the tree id and reuses its `txn`. It expires before the quarterly pass, so the row falls due that day                                                                                                                                                                          | `docs/adr/014-agent-authority-tree.md`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| Attenuating Authorization Tokens (`draft-niyikiza-oauth-attenuating-agent-tokens`)                                    | `-02`                                                              | 2027-04-30               | `latest`     | `2026-12-31`  | `2027-02-28` | Current (2026-10-27). Breaks `-01` implementations; `par_hash`, whose idea ADR-014 reuses, is still in §4.6                                                                                                                                                                                                                | `docs/adr/014-agent-authority-tree.md`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| Agent delegation chains (`draft-asor-wimse-agent-delegation-chain`)                                                   | `-04`                                                              | 2027-06-10               | `latest`     | `2026-12-31`  | `2027-02-28` | Current (2026-12-07). Only its header and change logs were read, so open it before citing it. ADR-014 cites no section                                                                                                                                                                                                     | `docs/adr/014-agent-authority-tree.md`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| OpenID Shared Signals Framework                                                                                       | 1.0 Final (2025-08-29)                                             | —                        | `latest`     | `2026-12-31`  | `2027-02-28` | Final; no 1.1 published. The unversioned page is byte-identical to the Final, so no errata                                                                                                                                                                                                                                 | `docs/adr/014-agent-authority-tree.md`, `libs/server/ssf`, `libs/shared/events/src/lib/ssf-mapping.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| OpenID CAEP                                                                                                           | 1.0 Final (2025-08-29)                                             | —                        | `latest`     | `2026-12-31`  | `2027-02-28` | Final; no 1.1 published. The unversioned page is byte-identical to the Final, so no errata                                                                                                                                                                                                                                 | `docs/adr/014-agent-authority-tree.md`, `libs/server/ssf`, `libs/shared/events/src/lib/ssf-mapping.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| OpenID CIBA Core                                                                                                      | 1.0 Final (2021-09-01)                                             | —                        | `latest`     | `2026-12-31`  | `2027-02-28` | Final; the unversioned page is byte-identical to the Final, so no errata. ADR-014 §14 builds on it; no code yet (#1709)                                                                                                                                                                                                    | `docs/adr/014-agent-authority-tree.md`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| FAPI-CIBA                                                                                                             | working copy `fapi-ciba-03` (`ef79d7e`, 2026-06-26)                | —                        | `latest`     | `2026-12-31`  | `2027-02-28` | Unpublished, and pinned by commit (see the row note). ADR-014 §14 follows its choices: poll mode, `binding_message`, confidential clients. All three are still in it                                                                                                                                                       | `docs/adr/014-agent-authority-tree.md`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |

### Row notes

- **CIMD is `deliberate`, not `derived`.** The reason is recorded in ADR-007's
  "Underlying spec drift" section. QAuth cites `-00` because the MCP 2026-07-28
  specification does. Re-pinning the citation alone would put QAuth's
  advertised profile ahead of the MCP specification its clients implement. So
  the re-check question is: does MCP still cite `-00`? It does (see finding 3).
  A move to a later revision would not be text-only: QAuth's "CIMD §6" and
  "CIMD §6.2" references use `-00`/`-01` numbering, and `-02` moved Security
  Considerations to §8. The code is ahead of the citation: it meets everything
  `-01` and `-02` added (ADR-007, 2026-08-06), and on 2026-12-07 it was read
  against `-03` section by section (#1178). A comment that rests on `-03` says
  "CIMD -03 §n". What `-03` changed, and where QAuth stands:
  - **§3, the URL.** The client SHOULD normalise its URL and the server MUST
    NOT. QAuth refuses a `client_id` the URL parser would rewrite (an upper-case
    scheme or host, the default port, a dot segment, an empty userinfo or
    fragment) instead of fetching it under another string, so the URL fetched
    is always the `client_id`. The root path stays refused. A query is
    accepted: `-03` says SHOULD NOT.
  - **§4.1, §4.2, §4.4, §4.5.** Shared-secret methods are never selected. The
    loopback redirect URI port is matched loosely (RFC 8252 §7.3, #414).
    `client_uri` is never required to share an origin; QAuth shows no
    URI-based property of a document, only the host of the `client_id`. §4.5
    binds the client; QAuth's fetch carries no cookie and nothing about the
    user (§11.1).
  - **§5, client authentication.** `token_endpoint_auth_methods_supported` is
    recognised. The singular property must be one of it when both are present.
    Neither means `none`, never RFC 7591's `client_secret_basic`.
    `private_key_jwt` is picked when offered and then needs `jwks` or
    `jwks_uri`. A document that leaves no method QAuth supports is refused, and
    the authorization and token endpoints answer `invalid_client`. A public
    client that presents client authentication, and a `private_key_jwt` client
    that presents none, get `invalid_client`. The assertion's `alg` is checked
    against an allowlist and its `typ` too: absent, `JWT` and
    `client-authentication+jwt` pass, any other type is refused (RFC 10070 §4
    calls refusing a missing `typ` NOT RECOMMENDED).
  - **§6, §6.2.** `Accept: application/json`, only `200`, no redirect followed,
    grant and response types intersected with QAuth's: all already met. A
    document QAuth cannot use is never cached.
  - **§6.1, errors.** A network error, a timeout, a busy egress client, a `429`
    or a `5xx` is transient: the last valid copy keeps serving for
    `CIMD_CACHE_MAX_TTL` past its own lifetime, nothing is revoked, and with no
    copy the authorization and token endpoints answer `503`. Every other
    failure is terminal and drops the cached copies. A `client_id` mismatch
    also revokes the client's refresh tokens. No failure redirects to the
    client: the authorization endpoint answers `invalid_client` on its own
    response.
  - **§7.** The authorization response carries `iss` (RFC 9207) for every
    client (#282).
  - **§10.** A `client_id` equal to the realm's issuer, to an ID-JAG issuer
    the deployment trusts or to a protected resource registered in the realm
    is refused (§10.1). QAuth shows no client logo, so §10.9's prefetch does
    not apply, and the consent screen names a CIMD client by its host (§10.6,
    §10.10).
  - **Not met, on purpose.** §6.1 SHOULD inform the user of a failure: the
    authorization endpoint answers it as an OAuth error body on the issuer,
    not a page written for a person. §10.1 also names other authorization
    servers QAuth trusts; the issuers of a realm's upstream identity
    providers and the deployment's other realms are not compared, since a
    document served at such an issuer URL is that party's own. §10.11
    recommends reading at most 5 KB; `CIMD_MAX_DOCUMENT_BYTES` keeps its
    64 KiB default, which bounds the read as §10.11 asks: lowering the
    default would refuse documents that resolve today, and an operator may
    lower it. The MAYs are not
    taken: no per-URL fetch rate limit beyond the route limits, the egress
    pool and the cache (§6.2); no revocation when a document's keys change
    (§10.5.1) or when the trust policy refuses a host (§6.1).
- **The two PQC composite rows are `deliberate`, and the server pins nothing.** ADR-005's
  amendment #245 chose a parallel hybrid: two separate signatures over the same
  input. The ML-DSA-65 signature travels outside the token. The LAMPS and JOSE
  drafts define a composite instead: one algorithm id and one concatenated
  signature. QAuth's hybrid token stays an ordinary Ed25519 compact JWS, so a
  stock JOSE verifier checks it unmodified. The re-check question is whether
  that reason still holds at the newest revision. At JOSE `-04` (2026-09-11) it
  does: §4.4 still concatenates the component signatures under one algorithm
  id such as `ML-DSA-65-Ed25519`. `-04` also changed the ECDSA component
  encoding (new §4.5), which does not touch the Ed25519 pair. LAMPS `-19` (2026-04-21) became RFC 10073 in November 2026, so the
  2026-12-03 pass took its row out: published RFCs get no rows. The JOSE row
  stays, and its reason holds at `-07`. Since #1200 the experimental test
  vectors `test-vectors/pqc/composite-jws.json` are written at `-07`, for the
  post-quantum library of ADR-018 §7; the server still signs no composite. A
  new revision is read against them too: one that changes a label, a pre-hash
  or an encoding adds cases under new ids, as the vectors' versioning rule
  says.
- **The parallel hybrid JWS row is QAuth's own draft (#740).** It is `latest`:
  QAuth writes the draft and the code implements its newest revision, so the
  re-check question is whether a newer revision is posted and the code still
  matches it. The row went in before `-00` was posted. A draft expires 185 days
  after posting, so its `Expires` is filled in, and its `Re-check by` set to the
  earlier of the quarterly date and that expiry, at the first pass after the
  maintainer posts it. The draft's test-vector appendix is
  `test-vectors/pqc/parallel-hybrid-jws.json`, and the vector tests fail when
  the code and the vectors part.
- **rfc7523bis `-11` does not expire while it is in the RFC Editor queue.**
  Three sources gave three answers. Datatracker's `doc.json` said 2026-10-30,
  because `-11` was posted on 2026-04-28 and an I-D expires 185 days after
  posting. The draft's own header says 27 September 2026, because the authors
  have not changed the date line since `-07` (dated 26 March 2026). ADR-014's
  watch list says "none: in the RFC Editor queue", as it has since #419.
  **ADR-014 is right, and this log was wrong** until the 2026-10-22 pass.
  Datatracker's expiry job skips every active draft whose IESG state is
  anything but "I-D Exists" or "Dead" (`expirable_drafts` in
  `ietf/doc/expire.py`). `-11` is in "RFC Ed Queue", and the RFC Editor
  received it on 2026-04-30. So the `doc.json` date is computed but
  never applied, and the header date is stale text. Two observations confirm
  it. On 2026-10-22, 25 days after its header date, `-11` was still in the
  active Internet-Drafts directory. And 48 of the 138 active drafts in "RFC Ed
  Queue" were past their 185-day mark and still active, the oldest dated
  2022-03-04. So the row takes the quarterly date. It leaves the queue as an
  RFC, and then the row goes, or it goes back to the working group with a new
  IESG state, which the next pass sees.
  It left as RFC 10070 in November 2026, and the 2026-12-03 pass took the row
  out. The files that cited `-11` still named the draft (see that pass's
  sources). #1179 moved their citations to RFC 10070, without a section
  number (see the ledger).
- **ID-JAG is `derived` from the `ext-auth` EMA file (since 2026-10-22, #466).**
  QAuth's ID-JAG support follows the MCP EMA extension at the commit this log
  pins (ADR-018 §3). At `e5eef54` that file links `-04` by its archive URL
  eleven times, for §2, §3.1, §4.3, §4.3.3, §4.3.4, §4.4, §4.4.1, §4.5, §5,
  §6 and §7.2. It also links the unversioned Datatracker page twice. The
  `ext-auth` pull request that made it STABLE (#29, merged 2026-06-18) is
  titled "Align Enterprise-Managed Authorization with id-jag-04". So the
  extension fixes the revision QAuth implements, not the draft's newest
  revision. As a `latest` row, ID-JAG would fall due on 2026-11-22, when `-04`
  expires. With no `-05`, the rule would then give it no later date. The
  maintainer chose on 2026-10-19 to make the row `derived` (Option B in #466).
  Option A, keeping `latest` and changing this log's rule for a draft that
  expires with no successor, was not taken. The re-check question is now: does
  the EMA file, at the commit the `ext-auth` row pins, still name `-04`? A
  `-05` on its own does not move the row. The pass reads its diff against
  `-04` and files one issue per behaviour change. The row and `ID_JAG_DRAFT`
  move once the EMA file names the new revision and the code implements it.
  On 2026-10-23 the extension was published as a dated revision, `2026-07-28`
  (see the `ext-auth` note); its text is the `e5eef54` file, so it still names
  `-04` and the re-check question now reads that file.
- **The `ext-auth` pin is a branch.** The repository publishes no tags and no
  releases, so the pin is `main` plus the last commit that touched
  `specification/stable/enterprise-managed-authorization.mdx`. The file's blob
  is `586ce278` at both `e5eef54` and the `main` head on 2026-09-26. Two open
  pull requests (#12 and #30) change that file; neither has merged. Both were
  still open on 2026-10-22, and neither changes its ID-JAG links. Since
  2026-10-22 this row also dictates the ID-JAG row, so a new commit to the EMA
  file re-checks both.
  On 2026-10-23 (`15ca394`, the merge of #37) the repository moved to dated
  revisions: the EMA file is now
  `specification/stable/enterprise-managed-authorization/2026-07-28/enterprise-managed-authorization.mdx`
  (blob `5f5f4e5c`), and a `draft/` copy holds the next revision (blob
  `f4bf861b`). Both are the `e5eef54` text with only the status line changed
  (`Protocol Revision: 2026-07-28` and `draft`). The pin is now the dated file;
  a change to the `draft/` copy is a revision in the making, not a move. The
  same merge moved the OAuth Client Credentials extension to stable, dated
  `2026-07-28`. QAuth's discovery already meets it (`private_key_jwt` and
  `client_secret_basic` in `token_endpoint_auth_methods_supported`, with
  `token_endpoint_auth_signing_alg_values_supported`), and it pins only OAuth
  2.1 `-13`, so it gets no row. #12 and #30 were still open on 2026-10-31.

- **ADR-014's watch list is pinned here (#1661).** The twelve rows added on
  2026-12-31 are the documents of ADR-014's
  [Watch list](./adr/014-agent-authority-tree.md#watch-list) that can still
  change and that QAuth still reads. The list says in the same line why each of
  the others has no row. Most of the twelve have only the ADR as a consumer,
  because nothing of the tree that rests on them is built. The change that
  builds a part adds its files: #1700 added those of the actor profile and of
  the entity profiles, and #1709 adds those of CIBA Core. ADR-014 cites the revision it was written against, so a row can be ahead
  of the citation. The re-check question is then: does the newest revision
  change what ADR-014 takes from the draft?
- **FAPI-CIBA is a working copy, the one exception to "published revisions
  only".** The published text is Implementer's Draft 1 (15 August 2019).
  ADR-014 §14 follows the working copy, which is newer by seven years and also
  covers FAPI 2.0. It is the file `fapi-ciba.md` in the working group's
  Bitbucket repository, and the pin is the last commit that touched it. The
  re-check question: has the file a newer commit, or is there a published
  revision to pin instead?

- **The two lattice rows watch research, not a specification.** ADR-005's
  2026-12-05 amendment (#1190) rests on the papers of 2026-11-30 and on CIRG's
  assessment of them, which says "It is reasonable to expect that the attack
  will be improved in the near future." An improvement could change the ML-DSA
  level QAuth needs (#1198) or how far long-lived keys may rest on lattices
  (#1204). So both rows keep a monthly cadence while the result moves, earlier
  than the quarterly pass. The first re-check, on 2026-12-29, found nothing new;
  the next is due on 2027-01-29, with the two expiring OAuth drafts. The
  re-check question: is there a new paper or statement, and does it change what
  the amendment says? A re-check that finds one dates an amendment to ADR-005.

### Rows that were considered and deliberately excluded

- **RFC 9964** (ML-DSA for JOSE/COSE) and **RFC 9864** — published RFCs, and the
  reason `draft-ietf-cose-dilithium` has no row: #274 re-pinned QAuth off that
  draft onto its published successor, which is precisely the outcome this log
  wants. `libs/core/crypto/src/lib/hybrid-constants.ts` records it.
- **`draft-prabel-jose-pq-composite-sigs-02`** — cited only as the historical
  wrong answer that #274 corrected. It names a frozen revision; the correction
  is what a reader needs, not a freshness date.
- **EUDI ARF, the eIDAS 2 CIRs, ISO/IEC 18013-5, ETSI, W3C WebAuthn** — owned by
  [`eudi-regulatory-drift-log.md`](./eudi-regulatory-drift-log.md). QAuth cites
  WebAuthn only inside ADR-009's analysis of EU law. Two logs tracking one
  source is how they disagree.
- **Unpublished editor's drafts** — HAIP 1.1, the OID4VP 1.0 and HAIP 1.0
  errata-set-1 drafts, OIDC Core draft 36 and the MCP `draft` tree. This log
  pins published revisions only, with FAPI-CIBA as the one exception (see its
  row note). They are watch items in the findings below. The 1.1 drafts of SSF
  and CAEP, begun in November 2026, have no row for the same reason.
- **The other lines of ADR-014's watch list** — expired drafts without a
  successor, and documents only 1.x needs. The list gives each one's reason.
- **RFC 6749, 7636, 8693, 8707, 9700, 7591, 8414, 7523, 9101, 9728** — immutable.

---

## Findings of the 2026-09-26 pass

### 1. HAIP 1.0 §9.4 dictates the two derived pins

Read on 2026-09-26 from
<https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html>
(HTTP 200). The `-final` URL served the same bytes (sha256 `3996e0479d06b72d…`).
The page header says Status: Final, Published 24 December 2025. §9.4
"Pre-Final Specifications", verbatim, with the pilcrows removed and whitespace
normalised:

> Implementers should be aware that this specification uses several
> specifications that are not yet final specifications. Those specifications
> are:
>
> - SD-JWT-based Verifiable Credentials (SD-JWT VC) draft -13
>   [I-D.ietf-oauth-sd-jwt-vc]
> - Token Status List draft -14 [I-D.ietf-oauth-status-list]
>
> While breaking changes to the specifications referenced in this specification
> are not expected, should they occur, implementations compliant with this
> specification should continue to use the specifically referenced versions above
> in preference to the final versions, unless updated by a profile or new version
> of this specification.
>
> Note that specification versions mentioned in this specification overwrite the
> versions previously mentioned in [OIDF.OID4VCI] and [OIDF.OID4VP].

The specification writes "draft -13" with a space, and the quote keeps it.

**The Token Status List row used to say §6.1. That was the wrong section.**
§6.1, "IETF SD-JWT VC Profile", uses the Status List: the `status` claim, if
present, MUST contain `status_list`, and the public key that validates the
Status List Token's signature MUST be in its `x5c` header. But §6.1 cites the
draft by tag only and names no revision. §9.4 is the section that names `-14`. The row now says §9.4, like the SD-JWT VC
row and the comment beside the `TOKEN_STATUS_LIST_DRAFT` constant.

**§12 is not a second pin.** The published Final's Normative References list
`draft-ietf-oauth-sd-jwt-vc-13` and `draft-ietf-oauth-status-list-14`. But the
source cites both drafts without a revision, and the renderer fills in whatever
is current when the page is built. The HAIP 1.1 editor's draft, as rendered on
2026-09-26, lists `-19` and `-21` in its references while its own §9.4 still
says `-13` and `-14`. So §9.4 alone carries the pin.

**Nothing upstream is moving it yet.** HAIP 1.1 is not published: its `1_1`
URL returns 404. Two unpublished editor's drafts sit in the
`openid/OpenID4VC-HAIP` GitHub repository, one for HAIP 1.0 "incorporating
errata set 1" (`-1_0-09`) and one for HAIP 1.1 (`-1_1-01`). Both still name
SD-JWT VC draft -13 and Token Status List draft -14 in their Pre-Final
Specifications section.

### 2. SD-JWT VC has no pin constant

Token Status List is pinned in code: `TOKEN_STATUS_LIST_DRAFT` in
`libs/server/federation/src/status/status-list-spec.ts`, with a test that
asserts the literal. SD-JWT VC has no such constant. The only file near the
code that names `-13` is a comment in
`libs/server/config/src/lib/schemas/federation.ts`. The `@see` in
`libs/server/federation/src/oid4vp/sd-jwt-vc.ts` links the unversioned
Datatracker URL, which on 2026-09-26 resolved to `-19`. The section numbers the code
cites (§3.2.2.2, §3.2.1) are `-13` numbers; `-19` puts "Registered JWT Claims"
at §2.2.2.3.

So SD-JWT VC is the pin most likely to be "helpfully" refreshed by someone who
has not read HAIP §9.4. A re-pin would not be text-only either: `-18` and `-19`
add `aka_vcts` to the claims that must not be selectively disclosable, so
`NON_SELECTIVELY_DISCLOSABLE_CLAIMS` would have to change too.

This pass records the risk only. It adds no constant.

### 3. What MCP 2026-07-28 cites for OAuth 2.1

Counted on 2026-09-26 in the four source files under
`docs/specification/2026-07-28/basic/authorization/` on the `main` branch of
`modelcontextprotocol/modelcontextprotocol`. 2026-07-28 is still the newest
dated revision: `docs.json` labels it "(latest)", `/specification/latest`
redirects to it, and it is the newest non-prerelease GitHub release.

| Draft cited | Revision | Links |
| ----------- | -------- | ----- |
| OAuth 2.1   | `-13`    | 17    |
| OAuth 2.1   | `-14`    | 1     |
| CIMD        | `-00`    | 10    |

The counts are of link URLs. A few links also use the draft name as their
text, so a plain count of the draft name reads them twice and gives 18 and 12.

The one `-14` link is the refresh-token rule in `index.mdx` ("OAuth 2.1 Section
4.3"). It came in with SEP-2207 in March 2026. The refresh-token rotation rule
in `security-considerations.mdx` still cites `-13`. So MCP's OAuth 2.1 citation is
mixed, not one revision.

All three cited revisions had expired before 2026-07-28 was published. OAuth 2.1
`-13` expired on 29 November 2025, `-14` on 23 April 2026, and CIMD `-00` on 11
April 2026.

This does not move QAuth's OAuth 2.1 row. That row is `latest`, so it follows
the IETF draft (`-16`), not MCP. It does keep the CIMD row where it is: MCP
still cites `-00`, which is the reason that row records.

The unpublished `draft` tree (`docs/specification/draft/`) is the working text
of the next MCP revision, so it is a watch item too. On 2026-09-26 its four
authorization files cite the same revisions in the same counts as 2026-07-28:
OAuth 2.1 `-13` 17 times and `-14` once, CIMD `-00` 10 times. Nothing there is
moving the CIMD pin yet.

### 4. The OpenID Foundation errata trap

OID4VP 1.0 §1.2, OID4VCI 1.0 §1.1 and HAIP 1.0 §1.2 carry the same paragraph,
apart from the spec name. From OID4VP, read 2026-09-26:

> The latest revision of this specification, incorporating any errata updates,
> is published at openid-4-verifiable-presentations-1_0. The text of the final
> specification as approved will always be available at
> openid-4-verifiable-presentations-1_0-final. When referring to this
> specification from other documents, it is recommended to reference
> openid-4-verifiable-presentations-1_0.

QAuth follows that advice and cites the unversioned URLs. So an approved errata
set changes the text under QAuth's citations, with no new revision number and no
diff in this repository. OIDC Core 1.0 has no such paragraph, but its
unversioned URL behaves the same way: on 2026-09-26 it served errata set 2.

What the unversioned URLs served on 2026-09-26:

- **OID4VCI and HAIP:** byte-identical to their `-final` copies. No errata.
- **OID4VP:** differs from its `-final` copy in one reference entry only, its
  OID4VCI citation ("1.0 - draft 16" against "draft 15"). No errata.
- **OIDC Core:** errata set 2 (Final, 2023-12-15), byte-identical to
  `openid-connect-core-1_0-errata2.html`.

Errata work is under way for three of them. None of it is published:

- An OID4VP 1.0 "incorporating errata set 1" editor's draft (`-31`) on GitHub.
  Among other changes, it adds a sentence to §8.2 telling wallets not to follow
  HTTP redirects from the Response URI.
- A HAIP 1.0 "incorporating errata set 1" editor's draft (`-09`). It rewords one
  §5 bullet to name the `dcql_query` parameter.
- OIDC Core "draft 36 incorporating errata set 3", posted 2025-01-30 and marked
  Draft. It makes the OP's Issuer Identifier the **sole** audience of
  `private_key_jwt` and `client_secret_jwt` assertions and of Request Objects.

That last one matters to QAuth. `acceptedClientAssertionAudiences` in
`apps/auth-server/src/app/helpers/client-assertion.ts` accepts both the issuer
and the token endpoint URL, and ADR-011 records that design. It is compliant
under errata set 2. It would not be under errata set 3.
`draft-ietf-oauth-rfc7523bis-11`, now in the RFC Editor queue, says the same:
the issuer identifier as the sole audience value. This pass changes no code; it records the watch item. **Resolved on 2026-10-11:** the
maintainer decided that every client names the issuer as the sole audience (ADR-011 §7),
and the code does that now.

The conformance files quote these specifications verbatim
(`docs/conformance/requirements/*.json`). When an errata set is published, the
next pass should re-check those quotes against what the unversioned URLs then
serve. This trap is also listed under [Residual uncertainty](#residual-uncertainty).

### 5. Stale citations found, not changed in this pass

These were found while checking consumers. Each is a text fix for a later
change; none of them changes a pin.

- `apps/docs-site/src/invariants/spec-pins.test.ts` — a comment says SD-JWT VC
  "`-18` is current". It is `-19`. The assertions themselves still hold. The
  `realToday()` comment also says this test goes red when ID-JAG `-04` expires
  on 2026-11-22. The earliest `Re-check by` is now rfc7523bis `-11`, on
  2026-10-30, so the test goes red on 2026-10-31. **Resolved on 2026-10-22:**
  the rfc7523bis row now takes the quarterly date (#465), and the comment
  names no row (#466). It says the test goes red when the earliest
  `Re-check by` passes.
- `libs/server/config/src/lib/schemas/federation.ts` — cites "SD-JWT VC draft-13
  §3.2.2.2" for "`vct` is an arbitrary string". In `-13` that rule is §3.2.2.1,
  and it requires a Collision-Resistant Name.
- `libs/server/federation/src/oid4vp/sd-jwt-vc.ts`,
  `libs/server/federation/src/oid4vp/presentation-rejection.ts` and
  `libs/server/federation/src/oid4vp/sd-jwt-vc.test.ts` — comments cite
  §3.2.2.2 with no revision; that is a `-13` section number. They say it names
  six claims that must not be selectively disclosable. In `-13` it names seven,
  `vct#integrity` included. `NON_SELECTIVELY_DISCLOSABLE_CLAIMS` matches
  `-13` exactly, so behaviour is right; only the rationale text is off.
- `libs/server/federation/src/status/status-list-chain.ts` (the module that
  implements the rules),
  `libs/server/federation/src/status/status-list-chain.test.ts`,
  `libs/server/federation/src/attestation/key-attestation.ts`,
  `libs/server/federation/src/x509/anchored-chain.ts`,
  `libs/server/federation/README.md`,
  `libs/server/config/src/lib/schemas/federation.ts` (the
  `OID4VP_STATUS_LIST_TRUST_ANCHORS` docblock) and `.env.example` — cite HAIP
  §6.1.1 for the Status List Token `x5c` rules. Those rules are in §6.1.
  §6.1.1 covers only the `x5c` of the SD-JWT VC issuer. The other §6.1.1
  citations in the repository are about the credential issuer, and they are
  right.
- Twelve comments and test names in `apps/auth-server` and
  `libs/server/config/src/lib/schemas/auth.ts` still name MCP 2025-11-25 for
  behaviour that 2026-07-28 keeps. `registration-attribution.ts` also misquotes
  `README.md`, which now says MCP 2026-07-28.
- `docs/adr/014-agent-authority-tree.md` — its watch list dates rfc7523bis
  `-11` from the stale text header (26 March, expiring 27 September 2026).
  Datatracker says posted 2026-04-28, expiring 2026-10-30. **Resolved:** #419
  changed the watch list to "`-11` · 28 Apr 2026" and "none: in the RFC Editor
  queue". The 2026-10-22 pass found that ADR-014 is right and this log was
  wrong (see the rfc7523bis row note).
- `docs/adr/011-enterprise-managed-authorization.md`, "What EMA is" — "currently
  the only" STABLE extension carries no date. It is still true on 2026-09-26.
  **Resolved on 2026-10-22 (#466):** still true, and ADR-011 now gives that
  date.
- `apps/auth-server/src/app/helpers/id-jag.ts` and
  `apps/auth-server/src/app/helpers/id-jag-draft-pin.test.ts` — cite ADR-011
  by a line-number range that has since drifted off the sentence it meant. A
  heading citation would not drift.
- `MVP-PRD.md` — "Composite ML-DSA-65 + Ed25519, following
  `draft-ietf-lamps-pq-composite-sigs` (JOSE WG adoption Jan 2026)". That
  contradicts ADR-005's amendment and mixes up the LAMPS draft with the JOSE
  draft adopted in January 2026.

---

## Triggers

A pass runs when **any** of these fires:

1. **The quarterly calendar pass** asked for in ADR-007's "Process note". Next:
   **2027-02-28**.
2. **A draft expiry.** A `latest` I-D row's `Re-check by` is the earlier of the
   next quarter and its pinned revision's expiry, or one month after the check
   once that revision lapses with no successor. ID-JAG `-04` expires
   **2026-11-22**, a date recorded nowhere before this file existed. Since
   2026-10-22 that row is `derived`, so the date no longer fires a pass.
   rfc7523bis `-11` has no expiry while it is in the RFC Editor queue. See
   the row notes for both.
3. **An ADR moving Proposed → Accepted** re-verifies its own rows first. ADR-011
   did so on 2026-10-11 (see the ledger).
4. **A dictating document changing.** A new HAIP version or a published HAIP
   errata set re-checks the SD-JWT VC and Token Status List rows. An MCP
   revision after 2026-07-28 re-checks the CIMD and MCP rows. A new commit to
   the `ext-auth` EMA file re-checks the `ext-auth` and ID-JAG rows.
5. **A draft in the RFC Editor queue becoming an RFC.** Token Status List,
   rfc7523bis and the LAMPS composite draft were all in the RFC Editor queue on
   2026-09-26, and still were on 2026-10-22. rfc7523bis (RFC 10070) and the
   LAMPS draft (RFC 10073) came out in November 2026; Token Status List and,
   since November 2026, SD-JWT VC are in the queue now.

---

## Method and controls

**Read the pinning document, not just the pinned one.** For a `derived` row the
question is whether HAIP, or for ID-JAG the `ext-auth` EMA file, still
references that revision. A newer draft is not by itself drift.

**Use Datatracker for Internet-Drafts, and parse it with code.** Never read
revision numbers or dates from a summary. The current revision, its expiry and
the publication date of every revision come from one `doc.json`:

```bash
curl -s https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/doc.json \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["rev"], d["expires"]); print([(r["rev"], r["published"][:10]) for r in d["rev_history"] if r["name"] == d["name"]][-2:])'
# -> 16 2027-03-07 00:22:00
# -> [('15', '2026-03-02'), ('16', '2026-09-03')]
```

The expiry of a superseded revision is not in `doc.json`. Read it from the
`Expires:` line of the archived text:

```bash
curl -s https://www.ietf.org/archive/id/draft-ietf-oauth-v2-1-15.txt | grep -m1 -o 'Expires: [0-9]* [A-Za-z]* [0-9]*'
# -> Expires: 3 September 2026
```

Replacement and RFC status come from the relations API, asked in both
directions (`source__name=` and `target__name=`), for `replaces` and for
`became_rfc`:

```bash
curl -s 'https://datatracker.ietf.org/api/v1/doc/relateddocument/?source__name=draft-ietf-oauth-v2-1&relationship__slug=became_rfc&format=json' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["meta"]["total_count"])'
# -> 0
```

**When Datatracker answers 403.** From some hosts it answers every URL, the
API included, with a bot-challenge page.
Datatracker also publishes its draft index over rsync, and that index answers
the same questions. In `all_id2.txt`, field 2 is the status, field 3 the IESG
state, field 4 the RFC number and field 5 the replacing draft. A row whose
field 5 names the draft is a draft it replaces, so one scan covers `replaces`
in both directions and `became_rfc` from the draft's side:

```bash
rsync -q rsync.ietf.org::internet-drafts/all_id2.txt .
python3 -c 'import sys
for line in open("all_id2.txt", encoding="utf-8"):
    f = line.rstrip("\n").split("\t")
    if not line.startswith("#") and (f[0].rsplit("-", 1)[0] == sys.argv[1] or f[5] == sys.argv[1]):
        print(" | ".join(f[i] for i in (0, 2, 3, 4, 5, 6)))' draft-ietf-oauth-rfc7523bis
# -> draft-ietf-oauth-rfc7523bis-11 | Active | RFC Ed Queue |  |  | 2026-04-28
# -> draft-jones-oauth-rfc7523bis-00 | Replaced |  |  | draft-ietf-oauth-rfc7523bis | 2025-01-27
```

The RFC side of `became_rfc` is the RFC Editor's index, which names the draft
each RFC came from:

```bash
curl -s https://www.rfc-editor.org/rfc-index.xml | grep -c '<draft>draft-ietf-oauth-rfc7523bis-'
# -> 0
```

`rsync --list-only 'rsync.ietf.org::id-archive/<draft>-*.txt'` lists every
revision, and `rsync -q` with the same path fetches the archived texts.

**Controls applied before believing a result:**

- **Positive control.** Before trusting "no change" on any row, run the same
  query on a draft known to have moved since the last pass, and check that the
  query sees the move. On 2026-09-26 three had moved: OAuth 2.1 (`-16`,
  2026-09-03), SD-JWT VC (`-19`, 2026-08-31) and the JOSE composite draft
  (`-04`, 2026-09-11). A query that reported them unchanged would be broken, and
  so would every "no change" it reported elsewhere.
- **`time` is not a publication date.** In `doc.json`, `time` is the date of the
  last event on the document, such as an RFC Editor status change. Take
  publication dates from `rev_history`. On 2026-09-26, reading `time` would
  date LAMPS `-19` to 2026-09-23 and rfc7523bis `-11` to 2026-09-22. Both were
  published in April (2026-04-21 and 2026-04-28).
- **Cross-check the two expiry sources.** Datatracker sets an I-D's expiry at
  185 days after posting. The archived header's `Expires:` line is written by
  the authors. On 2026-09-26 they agree for every pinned revision except
  rfc7523bis `-11` (see the row notes). Where they disagree, Datatracker wins.
  Neither date applies to a draft in an IESG state other than "I-D Exists" or
  "Dead". Datatracker does not expire such a draft, so read the IESG state
  before the date.
- **Derived pins are checked at the dictating document.** The SD-JWT VC and
  Token Status List rows were verified by reading HAIP 1.0 §9.4 itself, not by
  asking Datatracker what is current, which answers a different question. The
  ID-JAG row is verified by reading the revision in the EMA file's archive
  links at the pinned commit.
- **MCP citations are counted in the specification's source files**, not taken
  from ADR-007's summary of them.
- **The `ext-auth` catalogue is listed through the GitHub contents API**, so
  "the only STABLE extension" is a directory listing and not a claim.
- **OIDF errata are checked by bytes.** Compare the sha256 of each unversioned
  URL with its `-final` copy (or `-errata2` for OIDC Core). A difference beyond
  the one known OID4VP reference entry means an errata set was published.
- **Pin to published revisions only.** ADR-007's 2026-08-06 addendum records
  why: reviewing against a release candidate compounded a stale-claim error.
- **Record the URL, the HTTP status and the date you read it**, not only the
  verdict, so the next pass is a diff rather than a fresh investigation.
- **A negative result still gets written down.** "Confirmed — no change" is the
  most common outcome and the most valuable to record, because it is what makes
  the next pass cheap.

### Sources read on 2026-09-26

All fetched with `curl` (GitHub API calls with `gh api`) and parsed with
`python3`. HTTP status in brackets.

- **Datatracker `doc.json` [200]** for all nine drafts in the table:
  `https://datatracker.ietf.org/doc/<draft>/doc.json`.
- **Datatracker relations [200]**, `replaces` and `became_rfc`, source and
  target side, for all nine drafts (36 queries). Every draft replaces one
  individual draft. None is replaced, and none has become an RFC.
- **Archived texts [200]**, `https://www.ietf.org/archive/id/<draft>-<rev>.txt`:
  sd-jwt-vc `-13`, `-17`, `-18`, `-19`; status-list `-14`, `-21`; identity-assertion-authz-grant
  `-04`; client-id-metadata-document `-00`, `-01`, `-02`; oauth-v2-1 `-13`,
  `-14`, `-15`, `-16`; jose-pq-composite-sigs `-03`, `-04`;
  lamps-pq-composite-sigs `-19`; rfc7523bis `-07`, `-10`, `-11`;
  security-topics-update `-03`.
- **Next revision, not yet published [404]:** sd-jwt-vc `-20`, status-list
  `-22`, identity-assertion-authz-grant `-05`, client-id-metadata-document
  `-03`, oauth-v2-1 `-17`, jose-pq-composite-sigs `-05`,
  lamps-pq-composite-sigs `-20`, rfc7523bis `-12`, security-topics-update `-04`.
- **OpenID Foundation [200]**, all under `https://openid.net/specs/`:
  `openid4vc-high-assurance-interoperability-profile-1_0.html`, `…-1_0-final.html`,
  `openid-4-verifiable-presentations-1_0.html`, `…-1_0-final.html`,
  `openid-4-verifiable-credential-issuance-1_0.html`, `…-1_0-final.html`,
  `openid-connect-core-1_0.html`, `…-errata2.html`, `…-36.html`.
- **OpenID Foundation, not published [404]:** HAIP `…-1_1.html`, OID4VP
  `…-1_1.html`, OID4VCI `…-1_1.html`, OIDC Core `…-37.html` and
  `…-errata3.html`.
- **Editor's drafts [200]:** `raw.githubusercontent.com/openid/OpenID4VC-HAIP/main/1.0/…-1_0.md`
  and `…/1.1/…-1_1.md`;
  `raw.githubusercontent.com/openid/OpenID4VP/main/1.0/…-1_0.md`;
  `openid.github.io/OpenID4VC-HAIP/openid4vc-high-assurance-interoperability-profile-1_1-wg-draft.html`.
- **MCP [200]:** `raw.githubusercontent.com/modelcontextprotocol/modelcontextprotocol/main/docs/specification/2026-07-28/basic/authorization/`
  `index.mdx`, `client-registration.mdx`, `security-considerations.mdx`,
  `authorization-server-discovery.mdx`, and `docs/docs.json`; the same four
  files under `docs/specification/draft/basic/authorization/`; `gh api` for the
  `docs/specification` listing, the releases, and pull request #2207
  ("SEP-2207: OIDC-flavored refresh token guidance", merged 2026-03-29).
- **MCP site [307]:** `https://modelcontextprotocol.io/specification/latest`,
  which redirects to `/specification/2026-07-28`.
- **`ext-auth` [200, `gh api`]:** `repos/modelcontextprotocol/ext-auth`, the
  `specification/stable` and `specification/draft` listings, the commit history
  of the EMA file, the file at `e5eef546`, tags, releases and open pull
  requests.

### Sources read on 2026-10-22 (rfc7523bis, #465)

One row, rfc7523bis, re-checked for #465. Fetched with `curl`, `rsync` and
`gh api`, and parsed with `python3` or `grep`. HTTP status in brackets.

- **Datatracker [403]:** `doc.json`, the document API and the relations API,
  each a bot-challenge page. The same facts were read from Datatracker's
  rsync index instead (see [Method and controls](#method-and-controls)).
- **`rsync.ietf.org::internet-drafts/all_id2.txt`**, generated 2026-10-21
  18:09:44 PDT. rfc7523bis `-11`: `Active`, IESG state `RFC Ed Queue`, no RFC
  number, not replaced, revision date 2026-04-28. It replaces
  `draft-jones-oauth-rfc7523bis-00` and nothing else. 48 of the 138 active
  drafts in `RFC Ed Queue` were past 185 days, the oldest
  `draft-ietf-ecrit-similar-location-19` (2022-03-04).
- **`rsync.ietf.org::id-archive/`:** rfc7523bis `-00` to `-11`, no `-12`. The
  headers of `-07`, `-08`, `-10` and `-11` all say 26 March 2026, expiring 27
  September 2026. `-11` §4 item (b) still makes the issuer identifier the sole
  `aud` value for client authentication. `rsync.ietf.org::internet-drafts/`
  (the active directory) still holds `-11`, and also
  `draft-ietf-ecrit-similar-location-19` and
  `draft-ietf-acme-integrations-17`, two queued drafts long past 185 days.
- **`https://www.rfc-editor.org/rfc-index.xml` [200]**, current to RFC 10065
  (October 2026). No RFC names `draft-ietf-oauth-rfc7523bis`.
- **`https://www.rfc-editor.org/queue2.xml` [302]**, served by
  `https://queue.rfc-editor.org/api/v1/queue.xml` [200]. rfc7523bis `-11`,
  received 2026-04-30, assignment `blocked`, no normative reference listed.
- **`ietf/doc/expire.py` in `ietf-tools/datatracker` [200, `gh api`]**, last
  changed in `4a024d9` (2026-02-10). `expirable_drafts` excludes every IESG
  state but `idexists` and `dead`; its comment reads "all IESG states except
  I-D Exists and Dead block expiry".
- **Positive controls, run on the same queries.** `draft-ietf-cose-dilithium`
  shows RFC 9964 on both sides, and `draft-ietf-oauth-browser-based-apps` shows
  RFC 10017. `draft-ietf-oauth-v2-1` shows `-16` (2026-09-03), the move the
  last pass recorded. The same index also shows `draft-ietf-jose-pq-composite-sigs`
  at `-06` (2026-10-20), a move since the last pass. That row was not
  re-checked here: the quarterly pass re-checks its reason at `-06`.

### Sources read on 2026-10-22 (ID-JAG, #466)

The ID-JAG row and the `ext-auth` row it now derives from, re-checked before
`-04` expires. Fetched with `curl`, `rsync` and `gh api`, and parsed with
`python3` or `grep`. HTTP status in brackets.

- **Datatracker [403]:** `doc.json` and the relations API for the draft, each a
  bot-challenge page. So was `www.ietf.org/archive/id/` [403]. The same facts
  were read over rsync.
- **`rsync.ietf.org::internet-drafts/all_id2.txt`**, generated 2026-10-21
  18:09:44 PDT. `draft-ietf-oauth-identity-assertion-authz-grant-04`: `Active`,
  IESG state `I-D Exists`, no RFC number, not replaced, revision date
  2026-05-21. It replaces `draft-parecki-oauth-identity-assertion-authz-grant`
  and nothing else. `I-D Exists` is an expirable state, so 2026-05-21 plus 185
  days, 2026-11-22, is a real expiry (`expirable_drafts` in Datatracker's
  `ietf/doc/expire.py`: "all IESG states except I-D Exists and Dead block
  expiry").
- **`rsync.ietf.org::id-archive/`:** `-00` to `-04`, no `-05`. The `-04` text's
  header says 21 May 2026, expiring 22 November 2026, so the two expiry
  sources agree. `rsync.ietf.org::internet-drafts/` (the active directory)
  holds `-04` only.
- **`https://www.rfc-editor.org/rfc-index.xml` [200]**, current to RFC 10065.
  No RFC names the draft.
- **The draft repository [200, `gh api`]**,
  `oauth-wg/oauth-identity-assertion-authz-grant`. The newest release is
  `-04` (2026-05-21). `main` is identical to the `-04` tag (`9c907a7`): nothing
  has merged since `-04`. Eleven pull requests are open, none merged. Among
  other things they propose mTLS binding (#118) and JWE encryption (#102) of
  an ID-JAG, `access_denied` at the IdP and the RAS (#112), a constrained
  `resource` with AS metadata `iss` validation (#123), and rules for subject
  tokens (#127, #128). None is in a published revision, so no behaviour change
  is filed. They are what a `-05` may carry.
- **`ext-auth` [200, `gh api`]:** `main` is `fb374c7d`, the merge of #29
  (2026-06-18), and no commit is newer. The EMA file's last commit is still
  `e5eef546`. Its blob is `586ce278` at `e5eef546` and at `main`.
  `specification/stable` holds only the EMA file; `specification/draft` holds
  only `oauth-client-credentials.mdx`. No tags, no releases. Open pull requests
  #12 and #30 change the EMA file but not its ID-JAG links; #33, #35 and #36
  change only `specification/draft/dpop-extension.mdx`.
- **Positive controls, run on the same queries.** The index shows
  `draft-ietf-jose-pq-composite-sigs` at `-06` (2026-10-20), a move since
  2026-09-26, and `id-archive` lists its `-05` and `-06`. In the draft
  repository, `main` is 20 commits ahead of the `-03` tag. The EMA
  file's blob at `9c25bbe8`, a commit before `e5eef546`, is `4945c570`, not
  `586ce278`.

### Sources read on 2026-10-31 (off-cycle)

- **IETF indexes [rsync]:** `rsync.ietf.org::internet-drafts/all_id2.txt`
  (generated 2026-10-31 15:09 PDT) and
  `rsync.rfc-editor.org::rfcs/rfc-index.xml`. They show:
  - OAuth 2.1 at `-17` (2026-10-31, I-D Exists). Its header says it expires
    4 May 2027.
  - ID-JAG at `-06` (2026-10-31). `-05` came in between.
  - SD-JWT VC at `-23` (2026-10-31, IESG Evaluation).
  - Token Status List still at `-21`, and rfc7523bis still at `-11`, both in
    the RFC Editor queue.
  - CIMD still at `-02`, and security-topics-update still at `-03`.
  - JOSE composite at `-06`. LAMPS composite still at `-19`, in the RFC
    Editor queue.
  - `draft-ietf-oauth-browser-based-apps` is RFC 10017, and
    `draft-ietf-cose-dilithium` is RFC 9964. Both were already cited by RFC
    number.
- **OAuth 2.1 `-16` → `-17` [rsync, both texts]:** Appendix F lists the
  changes, and the diff confirms them. Most are editorial or aimed at the
  client. The three passages that
  `docs/conformance/requirements/oauth-2_1.json` quotes are verbatim in
  `-17`, and §2.3, §2.3.1, §4.1.3, §7.3, §7.5.3, §7.15 and §8.4.2 keep their
  numbers. Three binding changes apply to QAuth:
  - §2.3: a redirect URI's query must not carry authorization response
    parameters (#929).
  - §3.1: no CORS at the authorization endpoint (#930).
  - §9.3.2, imported from RFC 10017 §6.3.2.3: a browser-based application's
    rotated refresh token must not outlive the first one (#928).
- **ID-JAG `-04` → `-06` [rsync, all three texts]:** read through the change
  logs of `-05` and `-06` and the diff. Reading it against QAuth turned up a
  gap in `-04` itself: §9.8.1.2 requires the `cnf` binding of an ID-JAG to be
  enforced, and QAuth ignores it (#927). The `-05`/`-06` behaviour changes are
  not filed one by one in this pass, as the ID-JAG row note says they should
  be, so the 2026-11-30 pass owes that list. Those changes include:
  - client authentication at the IdP;
  - a single audience, with `invalid_target`;
  - the `jwt-dpop` grant type for a bound ID-JAG;
  - a tenant context check;
  - `access_denied` alongside `invalid_grant`;
  - `invalid_request` for a subject token that fails validation;
  - `id_jag_signing_alg_values_supported`.
- **`ext-auth` [200, `gh api`]:** `main` is `15ca394` (2026-10-23). The
  compare from `e5eef54` changes `MAINTAINERS.md` and `README.md`, moves the
  EMA file to `…/draft/` with its status line changed, adds the dated
  `…/2026-07-28/` file, and does the same for `oauth-client-credentials.mdx`.
  The dated EMA file differs from the `e5eef54` file only in line 5, and it
  links ID-JAG `-04`.
- **MCP [200, `gh api`]:** the newest release of
  `modelcontextprotocol/modelcontextprotocol` is still `2026-07-28`.
- **OpenID Foundation [200, `curl`]:** `openid.net` answers this host,
  unlike Datatracker. HAIP 1.0 is still the Final of 2025-12-24. The
  `-final.html` and `1_0.html` pages are byte-identical, and §9.4
  "Pre-Final Specifications" still names `draft-ietf-oauth-sd-jwt-vc-13` and
  `draft-ietf-oauth-status-list-14`, so both derived pins stay. OpenID4VP 1.0
  (2025-07-09) and OpenID4VCI 1.0 (2025-09-16) are still the Finals, and no
  `1_1` page exists. OIDC Core is still "incorporating errata set 2", and no
  `errata3` page exists. The specs index has no errata for these four.

### Sources read on 2026-12-03 (quarterly pass)

The freshness check failed CI on 2026-12-03: every row fell due on 2026-11-30.
Every row was re-checked. Datatracker was not tried; the indexes come over
rsync, as the method allows.

- **IETF indexes [rsync]:** `rsync.ietf.org::internet-drafts/all_id2.txt` and
  `rsync.rfc-editor.org::rfcs/rfc-index.xml`, both fetched 2026-12-03. They
  show:
  - rfc7523bis `-11` is **RFC 10070**, "Updates to OAuth 2.0 JSON Web Token
    (JWT) Client Authentication and Assertion-Based Authorization Grants"
    (November 2026). The RFC index names `draft-ietf-oauth-rfc7523bis-11` as
    its source.
  - The LAMPS composite draft `-19` is **RFC 10073** (November 2026).
  - SD-JWT VC at `-28` (2026-11-30), now in the RFC Editor queue.
  - Token Status List still at `-21`, in the RFC Editor queue.
  - ID-JAG still at `-06`, OAuth 2.1 still at `-17`, and
    security-topics-update still at `-03`, all "I-D Exists".
  - CIMD at `-03` (2026-11-02). It expires 6 May 2027.
  - JOSE composite at `-07` (2026-11-23).
  - No pinned draft is replaced; each replaces one individual draft only.
- **Positive control:** the same scan saw the three drafts that moved since
  2026-10-31 (SD-JWT VC, CIMD, JOSE composite) and the two that became RFCs.
- **CIMD `-02` → `-03` [rsync, both texts]:** read through the `-03` change
  log, not the whole diff. It is not text-only. Among other changes, it:
  - makes a document with neither client authentication property mean
    `none`, and adds `token_endpoint_auth_methods_supported`;
  - requires `jwks` or `jwks_uri` with `private_key_jwt`;
  - forbids the root path `/` as a CIMD URL;
  - requires clients to normalize their client identifier URLs;
  - requires a server that displays a logo to prefetch it, serve it from a
    trusted server and check the image;
  - classifies a malformed document as a terminal failure.

  The code was checked against `-02` (ADR-007, 2026-08-06). It has not been
  read against `-03`. The row stays `deliberate`: MCP `2026-07-28` still cites
  `-00`. (Read against the code on 2026-12-07, #1178: see the CIMD row note.)

- **Citations of the two new RFCs, not changed in this pass:** fourteen files
  outside this log still cite `draft-ietf-oauth-rfc7523bis`. The row that
  retired listed nine as its consumers: `.claude/agents/auth-specialist.md`,
  `apps/auth-server/src/app/helpers/client-assertion.ts` and its test,
  `apps/docs-site/src/content/docs/integrate/oauth-flow.md`, ADR-011, ADR-014,
  ADR-015, ADR-017 and `apps/docs-site/src/invariants/spec-pins.test.ts`. ADR-005
  still cites `draft-ietf-lamps-pq-composite-sigs`.
- **ID-JAG `-05`/`-06` list:** still owed. The 2026-10-31 pass left the
  one-by-one list of their behaviour changes to this pass. This pass did not
  write it.
- **`ext-auth` [200, `gh api`]:** `main` is `2050149` (2026-12-01). The
  compare from `15ca394` changes `README.md` and adds
  `specification/experimental/dpop.mdx`. No EMA file changed. The `stable`
  directory still lists `enterprise-managed-authorization` and
  `oauth-client-credentials`.
- **MCP [200, `gh api`]:** the specification directories run to `2026-07-28`
  and `draft`; the newest release is still `2026-07-28`.
- **OpenID Foundation [`curl`]:** the HAIP, OpenID4VP and OpenID4VCI `1_1`
  pages and OIDC Core's `-37` and `errata3` pages answer 404. The Finals and
  `errata2` answer 200. HAIP, OpenID4VCI and OIDC Core are byte-identical to
  their `-final` (or `errata2`) copies. OpenID4VP differs from its `-final`
  copy only in the known OpenID4VCI reference entry.

---

### Sources read on 2026-12-07 (CIMD `-03`, #1178)

One row, CIMD, re-checked for #1178. Fetched with `rsync` and `curl`, and read
with `grep` and `sed`.

- **`rsync.ietf.org::id-archive/`:** CIMD `-00` to `-03`, no `-04`. `-03` is
  dated 2 November 2026 and expires 6 May 2027. `-02` and `-03` were read in
  full, `-03` section by section against the code.
- **RFC 10070** (rfc-editor.org): §4, for the `typ` of a client
  authentication JWT and its issuer-only audience.

### Sources read on 2026-12-29 (four rows due in early January)

Fetched with `rsync`, `curl` and `gh api`.

- **`rsync.ietf.org::id-archive/`:** first-party-apps `-00` to `-04`, no `-05`;
  the `-04` text says `Expires: 2 January 2027`. security-topics-update `-00` to
  `-03`, no `-04`; the `-03` text says `Expires: 7 January 2027`.
- **`rsync.ietf.org::internet-drafts/all_id2.txt`:** both drafts "Active",
  "I-D Exists", at those revisions.
- **`anthropics/formal-math`, `lattices/`:** one commit, `44431b0b29` of
  2026-11-30, which added the four papers.
- **cirg.org:** the home page lists one statement, the one of 2026-11-30, and
  `/statements/2/` answers 404. Statement 1 still says "It is reasonable to
  expect that the attack will be improved in the near future" and still
  recommends "the highest security level each application can support".

### Sources read on 2026-12-31 (ADR-014's watch list, #1661)

Fetched with `curl`, except where a line says otherwise. HTTP status in
brackets. This host reaches Datatracker, and not `www.ietf.org`,
`openid.github.io`, `openid.bitbucket.io` or `docs.kernel.org`.

- **Datatracker `doc.json` [200]** for the eight drafts of the new rows, for
  every other draft ADR-014's watch list names, and for the drafts those replaced
  or that replaced them. For a draft's current revision this log takes the dates
  from here. Two differ from the text's own header by a day:
  `draft-niyikiza-oauth-attenuating-agent-tokens-02` (header 26 October 2026,
  expires 29 April 2027) and `draft-kushwaha-scim-agent-governance-00` (header
  expires 27 January 2027). For `draft-liu-oauth-chain-delegation-00` it is two
  days (header 6 June 2026, expires 8 December 2026). The two rows marked
  `no successor` were read as well: first-party-apps is still at `-04` and
  security-topics-update at `-03`. Their dates do not move.
- **Draft texts [200]**, `https://datatracker.ietf.org/doc/html/<draft>-<rev>`:
  - **Actor profile:** the working group's `-00` against
    `draft-mcguinness-oauth-actor-profile-02`. They differ in names, dates,
    links and the history entry.
  - **AIMS:** `-00` against `-01`. §8 still forbids the LLM access to an agent's
    credentials, and §10.3 still puts the agent in `client_id` and the user in
    `sub`. `-01` adds text on retiring an agent, on long sessions and on
    sender-constrained tokens.
  - **Workload credentials `-03`, workload proof token `-02`, transaction tokens
    `-11`, entity profiles `-02`, attenuating tokens `-02` and agent delegation
    chain `-04`:** the headers and the change logs. The proof token now travels
    in the `Authorization` header. The delegation chain draft no longer asks
    to register `par_hash`, since the attenuating tokens draft asks for it.
  - **`draft-liu-oauth-delegation-chaining-00`:** the same author's new draft
    chains ID-JAGs and has no `delegation_chain` claim.
- **Positive control:** the same query shows OAuth 2.1 at `-18` (2026-12-11,
  expires 2027-06-14), a move since the 2026-12-03 pass. `-18` was not read
  against the code, so the row stays at `-17`.
- **OpenID Foundation [200]**, under `https://openid.net/specs/`: SSF 1.0, CAEP
  1.0 and CIBA Core 1.0. Each unversioned page is byte-identical to its `-final`
  copy. Not published [404]: SSF `…-1_1.html`, CAEP `…-1_1.html`, CIBA Core
  `…-1_1.html` and `…-1_0-errata1.html`. The Shared Signals group's
  specification page lists no agentic extension.
- **FAPI-CIBA [200]:** `fapi-ciba.md` on `master` and its commit list, from
  `api.bitbucket.org/2.0/repositories/openid/fapi`. The newest commit is
  `ef79d7e` (2026-06-26). It adds a note that the issuer identifier is the sole
  audience of a client assertion.
- **GitHub pages, read through a web reader and not parsed with code:**
  `openid/authzen` has the COAZ
  framework and the COAZ-MCP binding as separate files since 17 July 2026, and a COAZ-RAR binding since
  17 December 2026.
  `openid/sharedsignals` has 1.1 drafts of SSF and CAEP and no agentic
  extension. `torvalds/linux` removed the `Assisted-by` tag from
  `coding-assistants.rst` in `1e03529` (14 October 2026), and the file still says
  that an AI agent must not add `Signed-off-by`.

## Residual uncertainty

- **(a) The freshness check verifies dates, pin bases and consumer paths.** It does
  **not** verify that a pinned revision still exists upstream, or that a
  `derived` row's basis document still says what the table claims. Those need a
  human, which is what the quarterly pass is for. Since 2026-12-31 it also
  refuses a `latest` row whose `Re-check by` is later than its `Expires`, which
  is how OAuth 2.1 `-15` lapsed unflagged. It cannot tell whether an expiry is
  the real one, or whether a revision marked `no successor` has none.
- **(b) OIDF errata are invisible between passes.** Five rows cite unversioned
  URLs that absorb errata with no version number to diff (finding 4). A section
  number quoted in QAuth's code can change meaning upstream with no event in
  this repository. The byte comparison in the method catches it only at the
  next pass. SSF 1.0 and CAEP 1.0 are cited at their `-final` pages, which
  errata leave as they are.
- **(c) An I-D can be replaced between passes** without any signal here. The
  quarterly cadence and the expiry clock bound how long that can go unnoticed;
  nothing shortens it.
- **(d) `ext-auth` is pinned to a branch.** Nothing stops `main` from moving,
  and there is no tag or release to pin to instead. Since 2026-10-22 the
  ID-JAG row is derived from that branch too, so a move there can move the
  ID-JAG pin with no event in this repository until the next pass.
- **(e) The consumer lists are the load-bearing citations, not an exhaustive
  index.** Each row names the files that must change when its pin changes. A
  citation elsewhere can go stale without failing the check. `git grep` for the
  draft name is the exhaustive answer.
- **(f) Drafts in the RFC Editor queue.** On 2026-09-26, Token Status List,
  rfc7523bis and the LAMPS composite draft were frozen there, and the next
  change is an RFC number. Datatracker showed an expiry for each (LAMPS `-19`:
  2026-10-23), but it does not apply that date to a draft in the queue (see the
  rfc7523bis row note). So the queue gives no date to re-check by, and nothing
  here signals the RFC number between passes. The quarterly pass and trigger 5
  catch it. When Token Status List becomes an RFC, its row stays: HAIP 1.0
  §9.4 would still name `-14`. The same holds for SD-JWT VC, in the queue
  since November 2026: HAIP 1.0 §9.4 names `-13`. rfc7523bis and the LAMPS
  draft came out as RFCs 10070 and 10073 between the 2026-10-31 and
  2026-12-03 passes, and only the quarterly pass saw it.

---

## Next re-check

Every date in the table, in order:

| Date           | What falls due                                                                                                                                   |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| 2027-01-02     | first-party-apps `-04` expires. Not a fuse: re-checked on 2026-12-29, no successor.                                                              |
| 2027-01-07     | security-topics-update `-03` expires. Not a fuse: re-checked on 2026-12-29, no successor.                                                        |
| **2027-01-29** | Monthly re-check of four rows: first-party-apps, security-topics-update, the two watched lattice rows (#1190).                                   |
| **2027-01-31** | Transaction tokens `-11` expires, and its row falls due. A new revision is likely by then.                                                       |
| **2027-02-28** | The quarterly pass. `Re-check by` for the other 24 rows. The workload proof token `-02` expires that day. OAuth 2.1 `-18` is waiting to be read. |
| 2027-04-19     | Entity profiles `-02` expires. Not a fuse, like every date below: the quarterly pass comes first.                                                |
| 2027-04-30     | Attenuating tokens `-02` expires.                                                                                                                |
| 2027-05-03     | Workload credentials `-03` expires.                                                                                                              |
| 2027-05-04     | OAuth 2.1 `-17` expires.                                                                                                                         |
| 2027-05-06     | AIMS `-01` expires. So does CIMD `-03`, whose row is `deliberate`.                                                                               |
| 2027-06-10     | Agent delegation chain `-04` expires.                                                                                                            |
| 2027-06-21     | Actor profile `-00` expires.                                                                                                                     |

Past dates in the `Expires` column (SD-JWT VC `-13`, Token Status List `-14`,
CIMD `-00`, ID-JAG `-04` since 2026-11-22) are recorded, not due: those rows
are `derived` or `deliberate`.

Watch specifically for: a new HAIP version or a published HAIP errata set
(either could move the SD-JWT VC and Token Status List pins together), an MCP
revision after `2026-07-28` or a change in what the MCP `draft` tree cites
(either could move the CIMD pin), a new commit to the `ext-auth` EMA file or
a dated EMA revision that names an ID-JAG after `-04` (see the ID-JAG row note), OIDC Core errata
set 3 being approved (see finding 4), OAuth 2.1 reaching RFC status (which
would retire its row), `ext-auth` pull requests #12 or #30 merging.
