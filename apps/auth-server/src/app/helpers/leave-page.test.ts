import { describe, expect, it } from 'vitest';

import { leavePage, leavingUrlOf } from './leave-page';

/**
 * THE PAGE A FORM ANSWER LEAVES THE REALM ORIGIN FROM (#619): which redirects
 * it stands in for, and how it writes the URL. The route's use of it is in
 * `interaction-api.test.ts`.
 */

const REALM = { issuer: 'https://auth.example.com' };

describe('which redirects leave the realm origin (#619)', () => {
  it('leaves for the client’s redirect URI, an upstream provider and a native app’s scheme', () => {
    expect(
      leavingUrlOf(REALM, 'https://notes.example.com/callback?code=c&state=s')
    ).toBe('https://notes.example.com/callback?code=c&state=s');
    expect(
      leavingUrlOf(REALM, 'https://idp.example.org/authorize?client_id=q')
    ).toBe('https://idp.example.org/authorize?client_id=q');
    expect(leavingUrlOf(REALM, 'com.example.app:/callback?code=c')).toBe(
      'com.example.app:/callback?code=c'
    );
  });

  it('stays for the realm origin: the next ceremony page, a relative path, another port is another origin', () => {
    expect(
      leavingUrlOf(REALM, 'https://auth.example.com/ui/interaction/abc')
    ).toBeUndefined();
    expect(leavingUrlOf(REALM, '/device')).toBeUndefined();
    expect(leavingUrlOf(REALM, 'https://auth.example.com:8443/x')).toBe(
      'https://auth.example.com:8443/x'
    );
  });

  it('never leads to a URL that can run script, nor to one that does not parse', () => {
    expect(leavingUrlOf(REALM, 'javascript:alert(1)')).toBeUndefined();
    expect(
      leavingUrlOf(REALM, 'data:text/html,<script>alert(1)</script>')
    ).toBeUndefined();
    expect(leavingUrlOf(REALM, 'https://[bad')).toBeUndefined();
  });

  it('writes the URL as the URL parser serializes it: no quote, space or control character reaches the page', () => {
    const href = leavingUrlOf(
      REALM,
      'https://notes.example.com/cb?state=a"b\'c d<e>\tf'
    );
    expect(href).toBeDefined();
    expect(href).not.toMatch(/["\s<>]/);
    expect(href?.startsWith('https://')).toBe(true);
  });
});

describe('the page (#619)', () => {
  it('leads on by a refresh and a link to the same URL, attribute-escaped, with no script or style', () => {
    const page = leavePage("https://notes.example.com/cb?code=c&state=it's");
    expect(page).toContain(
      '<meta http-equiv="refresh" content="0; url=https://notes.example.com/cb?code=c&amp;state=it&#39;s" />'
    );
    expect(page).toContain(
      '<a href="https://notes.example.com/cb?code=c&amp;state=it&#39;s" rel="noreferrer">Continue</a>'
    );
    expect(page).not.toMatch(/<script|<style|style=/i);
  });

  it('is a page a screen reader can name: its language and its title', () => {
    const page = leavePage('https://notes.example.com/cb');
    expect(page).toMatch(/^<!doctype html>\s*<html lang="en">/);
    expect(page).toContain('<title>Continue</title>');
    expect(page).toContain('<meta name="referrer" content="no-referrer" />');
  });
});
