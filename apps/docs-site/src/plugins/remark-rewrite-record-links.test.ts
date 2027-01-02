import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { GITHUB_REPO_BLOB_BASE } from '../lib/records';
import { resolveRepoRoot } from '../lib/repo-root';
import {
  type MinimalTreeNode,
  remarkRewriteRecordLinks,
  rewriteRecordLink,
} from './remark-rewrite-record-links';

/**
 * Task 10 (#356): rewrites the in-tree `.md` links inside the rendered
 * records (`docs/adr/*.md`, `docs/security/*.md`) into working site
 * routes — or, for a real repo file the records collection does not
 * render, a GitHub blob URL — at build time. See the plugin's own doc
 * comment for the six-bucket rule this file tests.
 */

const REPO_ROOT = resolveRepoRoot();
const GITHUB_BLOB_BASE_URL = GITHUB_REPO_BLOB_BASE;
const OPTIONS = {
  repoRoot: REPO_ROOT,
  githubBlobBaseUrl: GITHUB_BLOB_BASE_URL,
};

function link(url: string): MinimalTreeNode {
  return { type: 'link', url, children: [{ type: 'text' }] };
}

function sourcePath(...segments: string[]): string {
  return join(REPO_ROOT, 'docs', ...segments);
}

/** A page of the site's own `docs` content collection — the bucket 2b family. */
function contentDocsPath(...segments: string[]): string {
  return join(
    REPO_ROOT,
    'apps',
    'docs-site',
    'src',
    'content',
    'docs',
    ...segments
  );
}

describe('rewriteRecordLink — the six buckets', () => {
  it('leaves an external https:// link untouched', () => {
    const node = link('https://openid.net/specs/openid-connect-core-1_0.html');
    rewriteRecordLink(
      node,
      sourcePath('adr', '002-identifier-abstraction.md'),
      OPTIONS
    );
    expect(node.url).toBe(
      'https://openid.net/specs/openid-connect-core-1_0.html'
    );
  });

  it('leaves a mailto: link untouched', () => {
    const node = link('mailto:security@qauth.dev');
    rewriteRecordLink(
      node,
      sourcePath('adr', '001-jwt-key-management.md'),
      OPTIONS
    );
    expect(node.url).toBe('mailto:security@qauth.dev');
  });

  it('leaves a bare #anchor untouched', () => {
    const node = link('#spec-status-2026-07-19');
    rewriteRecordLink(
      node,
      sourcePath('adr', '004-wallet-agnostic-federation.md'),
      OPTIONS
    );
    expect(node.url).toBe('#spec-status-2026-07-19');
  });

  it('rewrites an in-tree .md link (no anchor) to the target record’s site route', () => {
    const node = link('./007-mcp-first-positioning.md');
    rewriteRecordLink(
      node,
      sourcePath('adr', '003-credential-provider-interface.md'),
      OPTIONS
    );
    expect(node.url).toBe('/reference/records/adr/007-mcp-first-positioning/');
  });

  it('rewrites an in-tree .md link WITH an anchor to the site route, keeping the anchor', () => {
    const node = link('./004-wallet-agnostic-federation.md#decision');
    rewriteRecordLink(
      node,
      sourcePath('adr', '009-wallet-account-resolution.md'),
      OPTIONS
    );
    expect(node.url).toBe(
      '/reference/records/adr/004-wallet-agnostic-federation/#decision'
    );
  });

  it('resolves a cross-directory link from an ADR into docs/security', () => {
    const node = link('../security/005-pqc-hybrid-signing-review.md');
    rewriteRecordLink(
      node,
      sourcePath('adr', '005-pqc-hybrid-signing.md'),
      OPTIONS
    );
    expect(node.url).toBe(
      '/reference/records/security/005-pqc-hybrid-signing-review/'
    );
  });

  it('resolves a cross-directory link from the security review back into docs/adr', () => {
    const node = link('../adr/005-pqc-hybrid-signing.md');
    rewriteRecordLink(
      node,
      sourcePath('security', '005-pqc-hybrid-signing-review.md'),
      OPTIONS
    );
    expect(node.url).toBe('/reference/records/adr/005-pqc-hybrid-signing/');
  });

  it('resolves ./README.md within docs/adr to the records README route', () => {
    const node = link('./README.md');
    rewriteRecordLink(
      node,
      sourcePath('adr', '004-wallet-agnostic-federation.md'),
      OPTIONS
    );
    expect(node.url).toBe('/reference/records/adr/README/');
  });

  it('rewrites a link to a real repo file the records collection does NOT render to a GitHub blob URL — the brief’s own example', () => {
    // The Task 10 brief's own illustrative case was `../../MVP-PRD.md`,
    // since archived; `../../CHANGELOG.md` has the same shape: a real file
    // (verified below) that stays a repo file, never a rendered record. It
    // is a synthetic but faithful stand-in — same shape, same resolution,
    // same decision.
    expect(existsSync(join(REPO_ROOT, 'CHANGELOG.md'))).toBe(true);
    const node = link('../../CHANGELOG.md');
    rewriteRecordLink(
      node,
      sourcePath('adr', '007-mcp-first-positioning.md'),
      OPTIONS
    );
    expect(node.url).toBe(`${GITHUB_BLOB_BASE_URL}/CHANGELOG.md`);
  });

  it('rewrites a link to the EUDI regulatory drift log (a real, un-rendered docs/ root file) to a GitHub blob URL, anchor included', () => {
    const node = link(
      '../eudi-regulatory-drift-log.md#3-cir-eu-20242979-article-14-and-annex-v--pseudonyms--superseded'
    );
    rewriteRecordLink(
      node,
      sourcePath('adr', '009-wallet-account-resolution.md'),
      OPTIONS
    );
    expect(node.url).toBe(
      `${GITHUB_BLOB_BASE_URL}/docs/eudi-regulatory-drift-log.md#3-cir-eu-20242979-article-14-and-annex-v--pseudonyms--superseded`
    );
  });

  it('rewrites a relative .md link between two SITE CONTENT pages to the route Starlight serves, NOT a GitHub blob URL (bucket 2b)', () => {
    // The plugin is registered globally, so it also runs over every page of
    // the `docs` collection. Before bucket 2b, this link resolved to a real
    // file, was not a record, and therefore fell to bucket 3 — coming out as
    // `${GITHUB_BLOB_BASE_URL}/apps/docs-site/src/content/docs/extend/frontmatter.md`,
    // silently ejecting a reader of the rendered page into raw markdown
    // source. `link-resolution.ts` cannot catch that: it only asks whether
    // the relative target exists next to the page, which it does.
    expect(existsSync(contentDocsPath('extend', 'frontmatter.md'))).toBe(true);
    const node = link('./frontmatter.md');
    rewriteRecordLink(
      node,
      contentDocsPath('extend', 'architecture.md'),
      OPTIONS
    );
    expect(node.url).toBe('/extend/frontmatter/');
  });

  it('keeps the anchor when rewriting a site-content link to its route (bucket 2b)', () => {
    // `## Fields` in extend/frontmatter.md — a real heading, so the rewritten
    // link is one a reader can actually follow, not just a string match.
    const node = link('./frontmatter.md#fields');
    rewriteRecordLink(
      node,
      contentDocsPath('extend', 'architecture.md'),
      OPTIONS
    );
    expect(node.url).toBe('/extend/frontmatter/#fields');
  });

  it('collapses an index page to its lane route, the way Starlight serves it (bucket 2b)', () => {
    expect(existsSync(contentDocsPath('integrate', 'index.md'))).toBe(true);
    const node = link('../integrate/index.md');
    rewriteRecordLink(
      node,
      contentDocsPath('extend', 'architecture.md'),
      OPTIONS
    );
    expect(node.url).toBe('/integrate/');
  });

  it("leaves a repo-root-ABSOLUTE /docs/... link untouched — the docs collection's own, different convention (bucket 0)", () => {
    // `/docs/agent-authorization.md` is the real, pre-existing form used
    // throughout apps/docs-site/src/content/docs (e.g.
    // integrate/api-reference.md, operate/keys.md) — a repo-root-relative
    // reference, NOT resolved relative to the linking file the way `./`
    // and `../` are. Without the plugin's explicit bucket-0 check, this
    // would still happen to come out untouched today (`path.resolve` on an
    // absolute second argument discards `dirname(sourcePath)` and lands on
    // a filesystem-root path that doesn't exist) — but that would be
    // correct by accident of `path.resolve` semantics, not by a rule this
    // plugin states, and would diverge silently from `link-resolution.ts`,
    // which DOES treat a leading `/` as repo-root-relative
    // (`join(repoRoot, pathPart)`) and would find this exact file.
    expect(existsSync(join(REPO_ROOT, 'docs', 'agent-authorization.md'))).toBe(
      true
    );
    const node = link('/docs/agent-authorization.md');
    rewriteRecordLink(
      node,
      sourcePath('adr', '007-mcp-first-positioning.md'),
      OPTIONS
    );
    expect(node.url).toBe('/docs/agent-authorization.md');
  });

  it('leaves a repo-root-ABSOLUTE /docs/... link with an anchor untouched too (bucket 0)', () => {
    const node = link(
      '/docs/agent-authorization.md#1-agent-client-type-is_agent'
    );
    rewriteRecordLink(
      node,
      sourcePath('adr', '007-mcp-first-positioning.md'),
      OPTIONS
    );
    expect(node.url).toBe(
      '/docs/agent-authorization.md#1-agent-client-type-is_agent'
    );
  });

  it('MUTATION: leaves a .md link untouched when it resolves to nothing on disk', () => {
    const node = link('./999-does-not-exist.md');
    rewriteRecordLink(
      node,
      sourcePath('adr', '001-jwt-key-management.md'),
      OPTIONS
    );
    expect(node.url).toBe('./999-does-not-exist.md');
  });

  it('MUTATION: does not touch a relative link that is not markdown (e.g. an image)', () => {
    const node = link('./diagram.png');
    rewriteRecordLink(
      node,
      sourcePath('adr', '001-jwt-key-management.md'),
      OPTIONS
    );
    expect(node.url).toBe('./diagram.png');
  });

  it('MUTATION: a link with no url (non-link node) is a no-op, not a crash', () => {
    const node: MinimalTreeNode = { type: 'link' };
    expect(() =>
      rewriteRecordLink(
        node,
        sourcePath('adr', '001-jwt-key-management.md'),
        OPTIONS
      )
    ).not.toThrow();
    expect(node.url).toBeUndefined();
  });
});

describe('remarkRewriteRecordLinks — tree traversal (the unified attacher)', () => {
  it('rewrites every link nested anywhere in the tree, including inside a list item', () => {
    // Named references, kept instead of indexing back into `tree` after the
    // transform — the point of this test is the traversal, not re-deriving
    // tree shape via non-null-asserted child lookups.
    const inTreeLink = link('./002-identifier-abstraction.md');
    const externalLink = link('https://example.com/spec');
    const nestedAnchorLink = link('#same-page-anchor');
    const tree: MinimalTreeNode = {
      type: 'root',
      children: [
        { type: 'paragraph', children: [inTreeLink, externalLink] },
        {
          type: 'list',
          children: [
            {
              type: 'listItem',
              children: [{ type: 'paragraph', children: [nestedAnchorLink] }],
            },
          ],
        },
      ],
    };

    const transformer = remarkRewriteRecordLinks(OPTIONS);
    transformer(tree, {
      path: sourcePath('adr', '003-credential-provider-interface.md'),
    });

    expect(inTreeLink.url).toBe(
      '/reference/records/adr/002-identifier-abstraction/'
    );
    expect(externalLink.url).toBe('https://example.com/spec'); // untouched
    expect(nestedAnchorLink.url).toBe('#same-page-anchor'); // untouched, found 3 levels deep
  });

  it('is a no-op (does not throw) when the vfile carries no resolvable path', () => {
    const onlyLink = link('./001-jwt-key-management.md');
    const tree: MinimalTreeNode = { type: 'root', children: [onlyLink] };
    const transformer = remarkRewriteRecordLinks(OPTIONS);
    expect(() => transformer(tree, {})).not.toThrow();
    expect(onlyLink.url).toBe('./001-jwt-key-management.md'); // untouched: no source path to resolve against
  });
});

describe('rewriteRecordLink — the real docs/adr and docs/security corpus, enumerated exhaustively', () => {
  // Every markdown link `[text](url)` extracted from every file in
  // docs/adr/ and docs/security/ — not a sample. Mirrors the extraction
  // regex `src/invariants/link-resolution.ts` uses (`MD_LINK_RE`), since
  // this test exists to characterise the SAME corpus that guard would see
  // if it ever scanned records (it doesn't — see the Task 10 report).
  const MD_LINK_RE = /\[[^\]]*\]\(([^)]+)\)/g;

  interface ExtractedLink {
    file: string; // repo-relative, e.g. docs/adr/004-wallet-agnostic-federation.md
    url: string;
  }

  function extractAllLinks(): ExtractedLink[] {
    const links: ExtractedLink[] = [];
    for (const subdir of ['adr', 'security'] as const) {
      const dir = join(REPO_ROOT, 'docs', subdir);
      for (const fileName of readdirSync(dir).sort()) {
        if (!fileName.endsWith('.md')) continue;
        const file = `docs/${subdir}/${fileName}`;
        const content = readFileSync(join(dir, fileName), 'utf8');
        const re = new RegExp(MD_LINK_RE.source, MD_LINK_RE.flags);
        let match: RegExpExecArray | null;
        while ((match = re.exec(content))) {
          links.push({ file, url: match[1] ?? '' });
        }
      }
    }
    return links;
  }

  it('extracts exactly 560 links across the 21 ADRs, the ADR README, the security review and the threat model — the corpus the counts below are checked against', () => {
    // A fixed count, not a lower bound: this test's whole point is that the
    // categorisation below is checked against the FULL corpus, not a
    // sample. If a future ADR amendment changes the link count, this
    // assertion is meant to force a look at the new numbers below too.
    //
    // Rose 144 → 196 when main merged in: ADR-010 (acr assurance mapping) and
    // ADR-011 (enterprise managed authorization) joined the corpus, and ADR-007
    // was substantially expanded. Recounted mechanically, not adjusted by hand.
    //
    // 196 → 197 when #379 rewrote ADR-010 §5 and added §6: one new EXTERNAL
    // link, the OID4VCI 1.0 specification. Identified by diffing the extracted
    // link lists across the two revisions rather than by re-reading the ADR, so
    // the bucket it lands in below is a finding and not an assumption.
    //
    // 197 → 200 with #401's spec pin log: ADR-007's process note and two places
    // in ADR-011 now link `../spec-pin-log.md`. All three are in-tree `.md`
    // links to a document that is deliberately NOT a rendered record, so they
    // land in the BLOB bucket below — the same outcome, for the same reason, as
    // the EUDI drift log links already there.
    //
    // 200 → 203 with #374's ADR-012 (dynamic client ownership): one in-tree
    // link to ADR-007 (a rendered record → ROUTE bucket) and two external RFC
    // links (7591, 7592). Predicted from the ADR's own link list before
    // running, so the buckets below are a check and not a readjustment.
    //
    // 203 → 214 with #405's ADR-013 (same-device return leg): eight links in
    // the new record (two bare anchors, four in-tree links to rendered records
    // → ROUTE, two external spec links), one in-tree link from ADR-004's dated
    // status note pointing at ADR-013, and two new rows in the ADR README
    // index (012 and 013). Recounted mechanically with the plugin's own
    // extractor before the buckets below were touched.
    //
    // 214 → 290 with ADR-014 (agent authority tree, 2026-09-21): 75 links in
    // the new record — 54 external, 9 bare anchors, 10 in-tree links to
    // rendered records (006/007/008/011/012/013 → ROUTE), 2 to
    // `../spec-pin-log.md` (→ BLOB) — plus the README index row for 014
    // (→ ROUTE). Recounted with the plugin's own extractor and
    // rewriteRecordLink before the buckets below were touched.
    //
    // 290 → 307 with ADR-014's 2026-09-22 amendment (agent identity,
    // agent-side transmitters, commit provenance): the record now carries
    // 92 links — 66 external, 11 bare anchors, 13 in-tree record links
    // (002/006/007/008/011/012/013 → ROUTE) and the same 2 to
    // `../spec-pin-log.md`. Recounted the same way, and the +3 route links
    // are the check that the new ADR-002 and ADR-012 references really did
    // resolve to rendered records.
    //
    // 307 → 313 with ADR-014's 2026-09-24 amendment (remote approval, §14):
    // five external links in Related (CIBA Core 1.0, OID4VP 1.0, WebAuthn
    // Level 3, NIST SP 800-63B-4, Claude Code Remote Control) and one in-tree
    // link to ADR-004 (→ ROUTE). Predicted from the amendment's own link list
    // before running, so the buckets below are a check.
    //
    // 313 → 323 with docs/security/threat-model.md: seven external links to
    // published security advisories, two in-tree links to rendered records
    // (ADR-006, ADR-012 → ROUTE) and one to the root SECURITY.md, which is not
    // a record (→ BLOB). Predicted from the document's own link list before
    // running, so the buckets below are a check.
    //
    // 323 → 394 with ADR-018 (the 1.0 scope) and ADR-019 (the deployment
    // trust boundaries), 2026-10-09. ADR-018 carries 37 links: 11 external, 1
    // bare anchor, 17 in-tree record links (→ ROUTE) and 8 to un-rendered
    // files (SECURITY.md, the spec pin log, the OIDF runbook and the
    // conformance matrix → BLOB). ADR-019 carries 22: 12 external and 10
    // record links. The amendments add 12 record links: ADR-001 (1), ADR-004
    // (2), ADR-005 (2), ADR-007 (5) and the two README index rows. ADR-015,
    // ADR-016 and ADR-017 are named without links until their files are on
    // main. Counted per file against origin/main before the buckets below
    // were touched.
    //
    // 394 → 398 with the 2026-10-10 UI-scope amendments to ADR-018 and
    // ADR-019: five external links added (RFC 8628 and Standard Webhooks in
    // both records, the Shared Signals Framework in ADR-018) and one bare
    // anchor removed (ADR-018's link to its closed open question).
    //
    // 398 → 415 with ADR-020 (the 1.0 UI surfaces), 2026-10-10: 16 links in
    // the new record (6 external, 1 bare anchor to its own appendix, 9
    // in-tree record links → ROUTE) plus the README index row for 020
    // (→ ROUTE). ADR-015, ADR-016 and ADR-017 are named without links, as in
    // ADR-018. Counted per file with this test's own extraction regex before
    // the buckets below were touched.
    //
    // 415 → 431 with ADR-021 (flows and UI as semantic graphs), 2026-10-10:
    // 13 links in the new record (5 external, 7 in-tree record links → ROUTE,
    // 1 to the conformance matrix → BLOB), plus ADR-020 §6's pointer to
    // ADR-021 (→ ROUTE) and its srvx link (external), plus the README index
    // row for 021 (→ ROUTE). ADR-017 is named without a link, as elsewhere.
    // Counted per file with this test's own extraction regex before the
    // buckets below were touched.
    //
    // 431 → 560 when the records that were proposed in parallel meet on one
    // branch: ADR-014's restated Related links (+2), ADR-015 (18 links),
    // ADR-016 (26), ADR-017 (80) and the README rows for 015, 016 and 017 (+3).
    // Each of those PRs was counted against its own base, so the totals above
    // belong to the order the records land in, and this one to the union. The
    // sum was checked per file with this test's extraction regex: 2 + 18 + 26
    // + 80 + 3 = 129. ADR-018, ADR-019, ADR-020 and ADR-021 still name
    // ADR-015, ADR-016 and ADR-017 without links; linking them is a separate,
    // later edit.
    //
    // 560 → 569 with the 2026-10-11 review of ADR-011: 9 new links in the
    // record. One is a bare anchor to its own Review findings, seven are
    // in-tree record links (ADR-008 once, ADR-014, ADR-015 and ADR-017 twice
    // each → ROUTE) and one is the spec pin log (→ BLOB). Counted with this
    // test's own extraction regex before the buckets below were touched.
    //
    // 569 → 570 with the 2026-10-11 decisions on ADR-011 (an operator links the
    // enterprise subject; every client names the issuer as the sole `aud`): three
    // new record links (ADR-011 → ADR-019, ADR-019 → ADR-011, ADR-017 → ADR-011)
    // and two removed (ADR-011's follow-up list no longer links ADR-008 and
    // ADR-017), all → ROUTE. Counted with this test's own extraction regex before
    // the buckets below were touched.
    //
    // 570 → 574 with the 2026-10-19 amendments: ADR-011 §3 links ADR-014 and
    // ADR-014's header pointer links ADR-011 (GATE 4d); ADR-009 §1's amendment
    // links ADR-017 and ADR-004's links ADR-009 (wallet sign-in creates no
    // accounts). All four → ROUTE.
    //
    // 574 → 575 with the 2026-10-20 error-format amendment to ADR-019: one
    // external link in Related, RFC 9457. The rule's body names ADR-018 and
    // the other RFCs without links.
    //
    // 575 → 576 with the same amendment to ADR-018 §5: RFC 9457 joins the
    // record's Related list. §5 names ADR-019 without a link, as it already did.
    //
    // 576 → 575 with the 2026-10-22 amendment to ADR-021: the format is
    // delurio's, so the record's JSON Schema link (external) goes; delurio is
    // named without a link.
    //
    // 575 → 577 with the 2026-10-22 cache amendment to ADR-019 Decision 5: two
    // external links in Related, RFC 8246 and RFC 9111. The rule's body names
    // them and ADR-020 without links.
    //
    // 577 → 579 with the 2026-10-22 amendment to ADR-003 (the plugin API is
    // public and experimental): its note links ADR-018 and ADR-019, both →
    // ROUTE.
    //
    // 579 → 580 with the 2026-12-03 amendment to ADR-005 (#1179): its note links
    // the spec pin log (→ BLOB), and Related swaps the LAMPS composite draft for
    // RFC 10073 (external for external). The RFC 10070 edits to ADR-011,
    // ADR-014, ADR-015 and ADR-017 swap one external link for another.
    //
    // 580 → 581 with the 2026-12-03 #740 amendment to ADR-005: its note links
    // the spec pin log, where the Internet-Draft's row is.
    //
    // 581 → 583 with docs/security/crypto-inventory.md (#1188): two external
    // links, FIPS 203 and FIPS 204. Its code locations are named without links.
    //
    // 583 → 589 with the rest of the crypto inventory (#1189): four external
    // links (FIPS 203, FIPS 204, FIPS 205 and RFC 9964 in its reading guide)
    // and one bare anchor (the TLS certificates' pointer to the keys QAuth does
    // not hold); and the ADR-005 amendment's link to the inventory (→ ROUTE).
    //
    // 589 → 596 with the #1193 re-check of the PQC gate review: five external
    // links (the four tracking issues it names and the PQC Verifier Guide),
    // its link to ADR-018 (→ ROUTE), and the ADR-005 amendment's link to the
    // review (→ ROUTE).
    //
    // 596 → 612 with the 2026-12-05 amendments to ADR-005 (#1190, #1191) and
    // ADR-018: eleven external links (the sources of the threat model and FIPS
    // 205), four → ROUTE (the crypto inventory, ADR-018 and the PQC gate review
    // from ADR-005; ADR-005 from ADR-018) and the spec pin log (→ BLOB).
    //
    // 612 → 634 with ADR-022 (#1192): ten external links and one anchor in the
    // new record, and eleven → ROUTE (ADR-022 → ADR-005 twice, ADR-011 and
    // ADR-018; ADR-005 → ADR-022 five times; ADR-018 and the ADR README →
    // ADR-022).
    //
    // 634 → 639 with the 2026-12-05 ES384 amendment to ADR-005 (#1245): three
    // external links (RFC 7518 §3.4, Valsorda's reading of the NSA advisory
    // and the Chrome Root Program's CCADB post) and two → ROUTE (the crypto
    // inventory and ADR-022).
    //
    // 639 → 645 with the 2026-12-05 hash-based amendment to ADR-022 (#1247):
    // three external links (FIPS 205, CIRG's statement and the SLH-DSA JOSE and
    // COSE draft) and three → ROUTE (ADR-022 → ADR-005 and ADR-019; ADR-005 →
    // ADR-022).
    //
    // 645 → 646 with item 11 of the PQC gate review done (#1202): three links
    // to the PQC Operator Runbook (the item, the re-check verdict and §11.3,
    // P1) in place of the item's links to #1202 and the PQC Verifier Guide.
    //
    // 646 → 653 with the 2026-12-05 native-backend amendment to ADR-005
    // (#1197): seven external links, its sources (the noble-post-quantum and
    // mldsa-native READMEs, mldsa-native's SOUNDNESS.md, the native crate's
    // import record and releases, and CMVP certificates #5595 and #5596).
    //
    // 653 → 658 with the 2026-12-06 plain ML-DSA amendment to ADR-022 (#1241):
    // four external links (the OpenID Foundation's post, OpenID Connect
    // Dynamic Client Registration 1.0 §2, RFC 9964 and RFC 9864) and one →
    // ROUTE (ADR-005's pointer to the amendment).
    //
    // 658 → 659 with the store decision #1248 recorded in ADR-022: one →
    // ROUTE (ADR-022 → ADR-005's #1248 amendment).
    //
    // 659 → 663 with hybrid signing on by default (#1195): two external links
    // (an ADR's link to the upgrade note, the review's 2026-12-08 note to the
    // PQC Operator Runbook) and two → ROUTE (ADR-005 → ADR-022, ADR-022 →
    // ADR-005).
    //
    // 663 → 664 with the 2026-12-28 note in ADR-022: one external link, to the
    // PQC Operator Runbook.
    //
    // 664 → 726 with the internal review before v0.4.0 (#1508): 59 external
    // links (the issue, 57 advisories and their list), two → ROUTE (ADR-018 and
    // the threat model) and one to SECURITY.md (→ BLOB).
    //
    // 726 → 732 with the 2026-12-31 watch-list amendment to ADR-014 (#1661):
    // two external links in Related (the actor profile of the OAuth working
    // group and the entity profiles draft), three anchors to the watch list (the
    // note, Context and Related) and the note's link to the spec pin log (→ BLOB).
    //
    // 732 → 731 with the 2026-12-31 amendment to ADR-014 (#1662): Related no
    // longer links the individual draft that the working group's one replaced.
    //
    // 731 → 732 with the 2027-01-01 amendment to ADR-008 (#1703): one → ROUTE
    // (ADR-008 → ADR-014).
    //
    // 732 → 745 with docs/security/authority-tree-tests.md (#1738): one anchor and
    // four → ROUTE in the new record (ADR-014, ADR-015, ADR-016 and the threat
    // model), and four anchors and four → ROUTE in the threat model (the three ADRs
    // and the new record).
    //
    // 745 → 746 with the credential service in the threat model (#1716): one anchor,
    // to the routes of the tree.
    expect(extractAllLinks()).toHaveLength(746);
  });

  it('every link falls into exactly one of the four outcomes, with none left unresolved', () => {
    const links = extractAllLinks();
    let untouchedExternalOrAnchor = 0;
    let rewrittenToRoute = 0;
    let rewrittenToBlob = 0;
    let leftUnresolved = 0;

    for (const { file, url } of links) {
      const node = link(url);
      rewriteRecordLink(node, join(REPO_ROOT, file), OPTIONS);

      const isBareAnchorOrExternal =
        url.startsWith('#') || /^[a-z][a-z0-9+.-]*:/i.test(url);
      const pathPart = url.split('#', 1)[0] ?? '';
      const isInTreeMdLink =
        !isBareAnchorOrExternal && pathPart.endsWith('.md');
      const resultUrl = node.url ?? url; // rewriteRecordLink only ever leaves this a string

      if (!isInTreeMdLink) {
        expect(resultUrl).toBe(url); // bucket 1: untouched, byte-for-byte
        untouchedExternalOrAnchor += 1;
        continue;
      }
      if (resultUrl.startsWith('/reference/records/')) {
        rewrittenToRoute += 1;
      } else if (resultUrl.startsWith(GITHUB_BLOB_BASE_URL)) {
        rewrittenToBlob += 1;
      } else {
        expect(resultUrl).toBe(url); // bucket 4: untouched because unresolved
        leftUnresolved += 1;
      }
    }

    // Counts verified by direct enumeration of the corpus (see the Task 10
    // report): 93 external links, 17 bare #anchors, 78 links into another
    // rendered record, and 8 links to un-rendered docs/ files that fall back
    // to a GitHub blob URL. An earlier draft of this test asserted 57 and 4
    // here, from a by-hand tally of the corpus printout that miscounted the
    // EUDI drift log links by one; that run caught it, which is the point of
    // enumerating mechanically instead of eyeballing a sample.
    //
    // The blob bucket is 5 EUDI-regulatory-drift-log links, 3 links to
    // `docs/agent-authorization.md`, and (since #401) 3 to `docs/spec-pin-log.md`.
    // The middle group is worth understanding rather than just counting: that
    // guide moved to the site, so those ADR links land on its 3-line pointer
    // stub and the reader takes one extra hop to /integrate/agent-authorization/.
    // That is the migration's accepted trade-off (the epic's "moved guides
    // leave a pointer stub" decision), not a broken link — but if THAT group
    // grows, check whether a new ADR is pointing at a stub where it meant to
    // point at the guide.
    //
    // The pin-log group is the other kind: like the EUDI drift log beside it,
    // `docs/spec-pin-log.md` is an operational ledger that is deliberately not
    // rendered as a record, so a blob URL is the correct destination and not a
    // stub hop. 8 → 11 accordingly, with the external and route buckets
    // unchanged — which is the check that these really were in-tree links to an
    // unrendered doc.
    //
    // 93 → 94 external with #379's ADR-010 amendment (the OID4VCI 1.0 spec
    // URL). The three buckets below are unchanged by it, which is the check
    // that it really was an external link and not an in-tree one.
    //
    // ADR-012 (#374): 94 → 96 external (RFC 7591, RFC 7592) and 78 → 79 route
    // (its ADR-007 link). The blob bucket is unchanged, which is the check that
    // the ADR-007 link really did resolve to a rendered record rather than
    // falling back to a GitHub blob URL.
    //
    // ADR-013 (#405): 96 → 98 external (the OID4VP 1.0 and HAIP 1.0
    // specifications) and 17 → 19 bare anchors; 79 → 86 route (ADR-013's four
    // record links, ADR-004's note, and the two README index rows). Blob and
    // unresolved unchanged — the check that every new in-tree link resolved
    // to a rendered record.
    //
    // ADR-014 (2026-09-21): 98 → 152 external and 19 → 28 bare anchors;
    // 86 → 97 route (ADR-014's ten record links and the README index row);
    // 11 → 13 blob (its two `../spec-pin-log.md` links, the pin-log group
    // above). Unresolved unchanged — the check that nothing in the new record
    // points at a doc the plugin cannot place.
    //
    // ADR-014's 2026-09-24 amendment: 164 → 169 external, 100 → 101 route
    // (its ADR-004 link). Anchors, blob and unresolved unchanged.
    //
    // The threat model: 169 → 176 external (seven advisory URLs), 101 → 103
    // route (ADR-006, ADR-012) and 13 → 14 blob (SECURITY.md, a root file that
    // is not rendered as a record). Anchors and unresolved unchanged.
    //
    // ADR-018, ADR-019 and their amendments: 176 → 199 external and 30 → 31
    // bare anchors; 103 → 142 route (17 from ADR-018, 10 from ADR-019, 12
    // from the amendments and index rows); 14 → 22 blob (ADR-018's links to
    // SECURITY.md, the spec pin log, the OIDF runbook and the conformance
    // matrix). Unresolved unchanged — the check that no new link points at a
    // record that is not on main yet.
    //
    // The 2026-10-10 UI-scope amendments: 199 → 204 external and 31 → 30
    // bare anchors. Route, blob and unresolved unchanged.
    //
    // ADR-020: 204 → 210 external and 30 → 31 bare anchors; 142 → 152 route
    // (its nine record links and the README index row). Blob and unresolved
    // unchanged.
    //
    // ADR-021: 210 → 216 external (five in the record, srvx in ADR-020 §6);
    // 152 → 161 route (the record's seven record links, ADR-020's pointer and
    // the README index row); 22 → 23 blob (the conformance matrix). Anchors
    // and unresolved unchanged.
    //
    // ADR-014..017 meeting the 1.0 records on one branch: 216 → 279 external
    // and 31 → 37 bare anchors; 161 → 221 route. Blob and unresolved
    // unchanged.
    //   ADR-014 (restated)  +2 route (two Related links)
    //   ADR-015             7 external, 11 route
    //   ADR-016             11 external, 15 route
    //   ADR-017             45 external, 6 anchors, 29 route
    //   README              +3 route (the rows for 015, 016 and 017)
    // Those sum to 63 external, 6 anchors and 60 route, the 129 of the total
    // above. No new link leaves the rendered records for a blob URL.
    //
    // The 2026-10-11 review of ADR-011: external unchanged at 279 and bare
    // anchors 37 → 38; 221 → 228 route; 23 → 24 blob (the spec pin log).
    // Unresolved unchanged.
    //
    // The 2026-10-20 error-format amendments: 279 → 281 external (RFC 9457 in
    // ADR-019 and ADR-018). Anchors, route, blob and unresolved unchanged.
    //
    // The 2026-10-22 amendment to ADR-021: 281 → 280 external (its JSON
    // Schema link). Anchors, route, blob and unresolved unchanged.
    //
    // The 2026-10-22 cache amendment to ADR-019: 280 → 282 external (RFC 8246
    // and RFC 9111). Anchors, route, blob and unresolved unchanged.
    // The crypto inventory (#1188): 282 → 284 external (FIPS 203 and FIPS 204).
    // The rest of the inventory (#1189): 284 → 288 external and 38 → 39 bare
    // anchors. Route, blob and unresolved unchanged by the inventory itself.
    // The #1193 re-check: 288 → 293 external (issues #1193, #1196, #1201 and
    // #1202, and the PQC Verifier Guide). Anchors unchanged.
    // The 2026-12-05 ADR-005 amendments (#1190, #1191): 293 → 304 external (the
    // threat model's ten sources and FIPS 205). Anchors unchanged.
    // ADR-022 (#1192): 304 → 314 external (seven RFCs and three server
    // limits), 39 → 40 anchors (its link to its own §8).
    // The ES384 amendment to ADR-005 (#1245): 314 → 317 external (RFC 7518
    // §3.4 and two sources). Anchors unchanged.
    // The hash-based amendment to ADR-022 (#1247): 317 → 320 external (FIPS
    // 205, CIRG's statement, the SLH-DSA JOSE and COSE draft). Anchors unchanged.
    // Item 11 of the review done (#1202): 320 → 321 external (three links to
    // the PQC Operator Runbook in place of the item's two links).
    // The native-backend amendment to ADR-005 (#1197): 321 → 328 external
    // (its seven sources). Anchors unchanged.
    // The plain ML-DSA amendment to ADR-022 (#1241): 328 → 332 external (the
    // OpenID Foundation's post, OIDC DCR 1.0 §2, RFC 9964, RFC 9864).
    // Hybrid signing on by default (#1195): 332 → 334 external (the upgrade
    // note, and the review's note → the PQC Operator Runbook).
    // The 2026-12-28 note in ADR-022: 334 → 335 external (the PQC Operator
    // Runbook).
    // The internal review before v0.4.0 (#1508): 335 → 394 external.
    // ADR-014's watch-list amendment (#1661): 394 → 396 external and 40 → 43
    // anchors.
    // ADR-014's act rules (#1662): 396 → 395 external.
    // The tests of the Authority Tree (#1738): 43 → 48 anchors.
    // The credential service in the threat model (#1716): 48 → 49 anchors.
    expect(untouchedExternalOrAnchor).toBe(395 + 49);
    //
    // The 2026-10-11 decisions on ADR-011: 228 → 229 route (net +1, see the total
    // above). External, anchors, blob and unresolved unchanged.
    //
    // The 2026-10-19 amendments: 229 → 233 route (ADR-011 → ADR-014, ADR-014 →
    // ADR-011, ADR-009 → ADR-017, ADR-004 → ADR-009). Nothing else changes.
    //
    // The 2026-10-22 amendment to ADR-003: 233 → 235 route (ADR-003 → ADR-018,
    // ADR-003 → ADR-019). Nothing else changes.
    //
    // The 2026-12-04 #1189 amendment to ADR-005: 235 → 236 route (its link to
    // the crypto inventory, a rendered record). Blob and unresolved unchanged.
    //
    // The 2026-12-04 #1193 re-check: 236 → 238 route (the review → ADR-018,
    // the ADR-005 amendment → the review). Blob and unresolved unchanged.
    //
    // The 2026-12-05 amendments (#1190, #1191): 238 → 242 route (ADR-005 → the
    // crypto inventory, ADR-018 and the review; ADR-018 → ADR-005).
    //
    // ADR-022 (#1192): 242 → 253 route (see the total above).
    //
    // The ES384 amendment to ADR-005 (#1245): 253 → 255 route (ADR-005 → the
    // crypto inventory and ADR-022).
    // The hash-based amendment to ADR-022 (#1247): 255 → 258 route (ADR-022 →
    // ADR-005 and ADR-019; ADR-005 → ADR-022).
    // The plain ML-DSA amendment (#1241): 258 → 259 route (ADR-005 → ADR-022).
    // The store decision of #1248: 259 → 260 route (ADR-022 → ADR-005).
    // Hybrid signing on by default (#1195): 260 → 262 route (ADR-005 →
    // ADR-022, ADR-022 → ADR-005).
    // The internal review before v0.4.0 (#1508): 262 → 264 route.
    // The lifetimes of a tree's tokens (#1703): 264 → 265 route (ADR-008 → ADR-014).
    // The tests of the Authority Tree (#1738): 265 → 273 route (see the total above).
    expect(rewrittenToRoute).toBe(273);
    //
    // The 2026-12-03 amendment to ADR-005: 24 → 25 blob (the spec pin log).
    // External, anchors, route and unresolved unchanged.
    //
    // The 2026-12-03 #740 amendment to ADR-005: 25 → 26 blob (the spec pin
    // log again). Nothing else changes.
    //
    // The 2026-12-05 #1190 amendment to ADR-005: 26 → 27 blob (the spec pin
    // log, where the watched sources are).
    //
    // The internal review before v0.4.0 (#1508): 27 → 28 blob (SECURITY.md).
    //
    // ADR-014's watch-list amendment (#1661): 28 → 29 blob (the spec pin log).
    expect(rewrittenToBlob).toBe(29);
    expect(leftUnresolved).toBe(0);
  });
});
