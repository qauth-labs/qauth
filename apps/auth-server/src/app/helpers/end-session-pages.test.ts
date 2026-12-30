import { defined } from '@qauth-labs/shared-testing/defined';
import { describe, expect, it } from 'vitest';

import { endSessionPage } from './end-session-pages';
import { UI_STYLESHEET_URL } from './ui-assets';

/**
 * The pages of RP-initiated logout (#675): what they show and what they
 * escape. The question itself is the ceremony app's (`logout_confirm`). The route
 * suite (`routes/oauth/end-session.test.ts`) covers when each page answers.
 */

const NONCE = 'n0nce';

/** Every `href` of a page, in order: what it links or loads. */
function hrefsOf(page: string): string[] {
  return [...page.matchAll(/href="([^"]*)"/g)].map(([, href]) => defined(href));
}

describe('the refusal page (#675)', () => {
  it('shows the trace id and no request parameter', () => {
    const page = endSessionPage({ kind: 'refused', traceId: 'req-<1>' }, NONCE);
    expect(page).toContain('This sign-out request is not valid');
    expect(page).toContain('Reference: req-&lt;1&gt;');
    expect(page).not.toContain('<form');
    // Nothing links or loads anything but the pages' stylesheet, and nothing redirects.
    expect(hrefsOf(page)).toEqual([UI_STYLESHEET_URL]);
    expect(page).not.toMatch(/http-equiv/i);
  });
});

describe('the status pages (#675)', () => {
  it('says signed out, or still signed in, with the style nonce and no script', () => {
    const page = endSessionPage({ kind: 'signed_out' }, NONCE);
    expect(page).toContain(`<style nonce="${NONCE}">`);
    expect(page).not.toContain('<script');
    expect(endSessionPage({ kind: 'signed_out' }, NONCE)).toContain(
      'You are signed out'
    );
    expect(endSessionPage({ kind: 'signed_in' }, NONCE)).toContain(
      'You are still signed in'
    );
  });

  it('says only this account is signed out while others stay, and links to sign out of them', () => {
    const leaving = {
      kind: 'leaving',
      host: 'app.example',
      href: undefined,
    } as const;
    for (const page of [
      endSessionPage({ kind: 'signed_out_one' }, NONCE),
      endSessionPage({ ...leaving, othersLeft: true }, NONCE),
    ]) {
      expect(page).toContain('This account is signed out');
      expect(page).not.toContain('You are signed out');
      expect(hrefsOf(page)).toContain('/oauth/end-session');
    }
  });
});

describe('the signed-out page of a client the operator did not set up (#675)', () => {
  it('names the host and links to the return URI, escaped', () => {
    const page = endSessionPage(
      {
        kind: 'leaving',
        othersLeft: false,
        host: 'app.example<b>',
        href: 'https://app.example/out?state="x"&a=1',
      },
      NONCE
    );
    expect(page).toContain('You are signed out');
    expect(page).toContain('<strong>app.example&lt;b&gt;</strong>');
    expect(page).toMatch(
      /<a href="https:\/\/app\.example\/out\?state=&quot;x&quot;&amp;a=1" rel="noopener noreferrer"\s*>/
    );
    expect(page).not.toContain('<form');
  });

  it('shows no link for a return URI that is not http(s)', () => {
    const page = endSessionPage(
      {
        kind: 'leaving',
        othersLeft: false,
        host: 'com.example.app',
        href: undefined,
      },
      NONCE
    );
    expect(page).toContain('com.example.app');
    expect(hrefsOf(page)).toEqual([UI_STYLESHEET_URL]);
    expect(page).not.toMatch(/http-equiv/i);
  });
});
