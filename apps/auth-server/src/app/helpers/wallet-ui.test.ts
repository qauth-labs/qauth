import { describe, expect, it } from 'vitest';

import { UI_STYLESHEET_URL } from './ui-assets';
import {
  WALLET_LINK_REBOUND,
  WALLET_LINKED,
  WALLET_LINKED_TITLE,
  WALLET_RETURN_REFUSAL,
  WALLET_RETURN_REFUSAL_TITLE,
  WALLET_SIGNED_IN,
  WALLET_SIGNED_IN_TITLE,
  walletLinkedPage,
  walletLinkTerminalPage,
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
    expect(page).toContain(`<link rel="stylesheet" href="${UI_STYLESHEET_URL}" />`);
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

    expect(page).toContain(`<h1>${WALLET_SIGNED_IN_TITLE.replace(/'/g, '&#39;')}</h1>`);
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
    const page = walletSignedInPage({ ...nonces, returnPath, continueTo: '/"><script>' });
    expect(page).toContain('href="/&quot;&gt;&lt;script&gt;"');
    expect(page).not.toContain('href="/"><script>');
  });
});

describe('the linking terminal pages (#238, #405)', () => {
  const scrub = { scriptNonce: 'script-nonce', returnPath };

  it('renders the linked and rebound sentences, scrubs the code and offers no new try', () => {
    const linked = walletLinkedPage({ cspNonce: 'style-nonce', rebound: false, scrub });
    const rebound = walletLinkedPage({ cspNonce: 'style-nonce', rebound: true, scrub });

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

  it('the generic linking page says what happened and leads nowhere but back', () => {
    const page = walletLinkTerminalPage({
      cspNonce: 'style-nonce',
      title: 'Linking was not completed',
      message: 'nope',
    });

    expect(page).toContain('<p role="alert">nope</p>');
    expect(page.match(/<a /g)).toHaveLength(1);
    expect(page).toContain('href="/">Back</a>');
    expect(page).not.toContain('history.replaceState');
  });
});
