import { describe, expect, it } from 'vitest';

import { UI_STYLESHEET_URL } from './ui-assets';
import {
  WALLET_LINK_CONFIRM_PATH,
  WALLET_LINK_CONFIRM_TITLE,
  WALLET_LINK_REBOUND,
  WALLET_LINKED,
  WALLET_LINKED_TITLE,
  WALLET_RETURN_REFUSAL,
  WALLET_RETURN_REFUSAL_TITLE,
  WALLET_SIGNED_IN,
  WALLET_SIGNED_IN_TITLE,
  walletLinkConfirmPage,
  walletLinkedPage,
  walletReturnRefusalPage,
  walletSignedInPage,
} from './wallet-ui';

/**
 * The two pages the same-device return leg renders (#405). The route suite
 * proves WHEN each is rendered and that every refusal is the same bytes; this
 * pins WHAT each page is made of, so a copy or markup change is a deliberate
 * edit here and not a surprise in a byte-compare elsewhere.
 */

const nonces = { cspNonce: 'style-nonce', scriptNonce: 'script-nonce' };
const returnPath = '/interaction/v1-rc.0/wallet/return';

describe('walletReturnRefusalPage (#405)', () => {
  const page = walletReturnRefusalPage({ ...nonces, returnPath });

  it('renders the one refusal, with no way to start a flow in this browser', () => {
    expect(page).toContain(`<h1>${WALLET_RETURN_REFUSAL_TITLE}</h1>`);
    expect(page).toContain(WALLET_RETURN_REFUSAL.replace(/'/g, '&#39;'));
    expect(page).not.toContain('Try again');
    expect(page).not.toContain('<a ');
  });

  it('is a pure function of the nonces: nothing from the request can reach it', () => {
    expect(walletReturnRefusalPage({ ...nonces, returnPath })).toBe(page);
  });

  it('scrubs the Response Code from the address bar with a nonced inline script', () => {
    expect(page).toContain('<script nonce="script-nonce">');
    expect(page).toContain(`history.replaceState(null, '', "${returnPath}")`);
    // The styles are the pages’ stylesheet (#472), which needs no nonce.
    expect(page).toContain(
      `<link rel="stylesheet" href="${UI_STYLESHEET_URL}" />`
    );
    expect(page).not.toContain('<style');
    expect(page).toContain('<meta name="robots" content="noindex" />');
  });
});

describe('walletSignedInPage (#405)', () => {
  it('tells the user to go back, and offers the continuation only as a secondary link', () => {
    const page = walletSignedInPage({
      ...nonces,
      returnPath,
      continueTo: 'https://auth.example.com/ui/interaction/abc?x=1&y=2',
    });

    expect(page).toContain(
      `<h1>${WALLET_SIGNED_IN_TITLE.replace(/'/g, '&#39;')}</h1>`
    );
    expect(page).toContain(WALLET_SIGNED_IN.replace(/'/g, '&#39;'));
    // Escaped into the attribute; it is a link, not a redirect.
    expect(page).toContain(
      '<a class="alt-action" href="https://auth.example.com/ui/interaction/abc?x=1&amp;y=2">Continue here instead</a>'
    );
    expect(page).not.toContain('http-equiv="refresh"');
    expect(page).toContain(`history.replaceState(null, '', "${returnPath}")`);
  });

  it('escapes a hostile continueTo rather than trusting it', () => {
    // The route passes a URL it built itself; the builder still escapes, so a
    // future caller cannot make it emit markup.
    const page = walletSignedInPage({
      ...nonces,
      returnPath,
      continueTo: '/"><script>',
    });
    expect(page).toContain('href="/&quot;&gt;&lt;script&gt;"');
    expect(page).not.toContain('href="/"><script>');
  });
});

describe('the linking terminal pages (#238, #405)', () => {
  const scrub = { scriptNonce: 'script-nonce', returnPath };

  it('renders the linked and rebound sentences, scrubs the code and offers no new try', () => {
    const linked = walletLinkedPage({
      cspNonce: 'style-nonce',
      rebound: false,
      scrub,
    });
    const rebound = walletLinkedPage({
      cspNonce: 'style-nonce',
      rebound: true,
      scrub,
    });

    expect(linked).toContain(`<h1>${WALLET_LINKED_TITLE}</h1>`);
    expect(linked).toContain(WALLET_LINKED);
    expect(rebound).toContain(WALLET_LINK_REBOUND);
    expect(linked).not.toContain(WALLET_LINK_REBOUND);
    for (const page of [linked, rebound]) {
      expect(page).not.toContain('Try again');
      expect(page).toContain('href="/">Back</a>');
      expect(page).toContain(`history.replaceState(null, '', "${returnPath}")`);
      expect(page).toContain('<script nonce="script-nonce">');
    }
  });
});

describe('walletLinkConfirmPage (ADR-013 as amended 2026-12-26)', () => {
  const page = (claims: readonly (readonly [string, unknown])[]) =>
    walletLinkConfirmPage({
      cspNonce: nonces.cspNonce,
      presented: {
        issuer: 'https://issuer.example',
        credentialType: 'urn:example:pid',
        claims,
        accountIdentifier: 'alice@example.com',
      },
      token: 't0ken',
      scrub: { scriptNonce: nonces.scriptNonce, returnPath },
    });

  it('shows the account, the issuer, the type and the claims, and posts the answer', () => {
    const shown = page([
      ['given_name', 'Alice'],
      ['address', { locality: 'Tokyo' }],
    ]);
    expect(shown).toContain(`<h1>${WALLET_LINK_CONFIRM_TITLE}</h1>`);
    for (const text of [
      'alice@example.com',
      'https://issuer.example',
      'urn:example:pid',
      '<strong>given_name</strong>: Alice',
      '{&quot;locality&quot;:&quot;Tokyo&quot;}',
    ]) {
      expect(shown).toContain(text);
    }
    expect(shown).toContain(
      `<form method="post" action="${WALLET_LINK_CONFIRM_PATH}">`
    );
    expect(shown).toContain(
      '<input type="hidden" name="token" value="t0ken" />'
    );
    expect(shown).toContain('name="decision" value="link"');
    expect(shown).toMatch(/name="decision"\s+value="cancel"/);
    expect(shown).toContain(`history.replaceState(null, '', "${returnPath}")`);
  });

  it('escapes what the credential says, in names and values', () => {
    const shown = page([['<img src=x>', '"><script>alert(1)</script>']]);
    expect(shown).not.toContain('<img');
    expect(shown).not.toContain('<script>alert');
    expect(shown).toContain('&lt;img src=x&gt;');
  });

  it('shows no character that reorders or hides text, and bounds each value and the list', () => {
    const shown = page([
      ['name', 'Ali\u202Ece\u200B\n<b>'],
      ['portrait', 'x'.repeat(5000)],
      ...Array.from({ length: 30 }, (_, i): [string, unknown] => [
        `claim-${i}`,
        i,
      ]),
    ]);
    expect(shown).not.toMatch(/[\u202E\u200B]/);
    expect(shown).toContain('Ali ce &lt;b&gt;');
    expect(shown).toContain(`${'x'.repeat(200)}…`);
    expect(shown).not.toContain('x'.repeat(201));
    expect(shown).toContain('claim-17');
    expect(shown).not.toContain('claim-18');
    expect(shown).toContain('And 12 more.');
  });
});
