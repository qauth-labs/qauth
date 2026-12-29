import { describe, expect, it } from 'vitest';

import {
  cacheControlOf,
  isUiPath,
  SPIKE_POLICY,
  SPIKE_POLICY_WITH_FORM_ACTION,
  stripQauthCookies,
  uiResponseHeaders,
} from './proxy-policy.mts';

const asset = { method: 'GET', status: 200, setsCookie: false };

describe('the spike proxy policy', () => {
  it('allows scripts and styles from the origin only, with no nonce', () => {
    const directives = SPIKE_POLICY.split('; ');
    expect(directives).toContain("script-src 'self'");
    expect(directives).toContain("style-src 'self'");
    expect(directives).toContain("frame-ancestors 'none'");
    expect(SPIKE_POLICY).not.toMatch(
      /nonce|unsafe-inline|unsafe-eval|strict-dynamic/
    );
    expect(SPIKE_POLICY).not.toContain('form-action');
    expect(SPIKE_POLICY_WITH_FORM_ACTION).toBe(
      `${SPIKE_POLICY}; form-action 'self'`
    );
  });

  it('replaces the app headers on a page', () => {
    expect(
      uiResponseHeaders({ ...asset, path: '/ui/interaction/x' }, SPIKE_POLICY)
    ).toEqual({
      'content-security-policy': SPIKE_POLICY,
      'referrer-policy': 'no-referrer',
      'cache-control': 'no-store',
    });
  });

  it('lets a hashed asset be cached, as ADR-019 Decision 5 states', () => {
    expect(
      cacheControlOf({ ...asset, path: '/ui/assets/root-C0xUz8q5.css' })
    ).toBe('public, max-age=31536000, immutable');
    expect(
      cacheControlOf({
        ...asset,
        path: '/ui/assets/index-Bgki4nE1.js',
        method: 'HEAD',
      })
    ).toBe('public, max-age=31536000, immutable');
  });

  it('keeps no-store on everything else', () => {
    for (const response of [
      { ...asset, path: '/ui/assets/logo.svg' },
      { ...asset, path: '/ui/assets/index-Bgki4nE1.js.map' },
      { ...asset, path: '/ui/other/index-Bgki4nE1.js' },
      { ...asset, path: '/ui/assets/index-Bgki4nE1.js', status: 404 },
      { ...asset, path: '/ui/assets/index-Bgki4nE1.js', method: 'POST' },
      { ...asset, path: '/ui/assets/index-Bgki4nE1.js', setsCookie: true },
    ]) {
      expect(cacheControlOf(response), response.path).toBe('no-store');
    }
  });

  it("strips QAuth's cookies and keeps the others", () => {
    expect(
      stripQauthCookies('__Host-qauth_flow=a; other=b; __Host-qauth_session=c')
    ).toBe('other=b');
    expect(stripQauthCookies('__Host-qauth_flow=a')).toBeUndefined();
    expect(stripQauthCookies(undefined)).toBeUndefined();
  });

  it('routes /ui and below to the app, nothing else', () => {
    expect(isUiPath('/ui')).toBe(true);
    expect(isUiPath('/ui/interaction/x')).toBe(true);
    expect(isUiPath('/uix')).toBe(false);
    expect(isUiPath('/interaction/v1-rc.0/x/answer')).toBe(false);
  });
});
