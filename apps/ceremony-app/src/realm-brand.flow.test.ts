import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { createTestApp, INTERACTION_ID, json } from './testing/render';

/**
 * The pages of `core.realm-brand` (graphs/flows/core/realm-brand, #1599): a step's page through the
 * app's request handler, on the step reads the auth server answers with. The server leaves out a text
 * the contract's display rule refuses, and every text of a fixed step
 * (apps/auth-server/src/app/helpers/realm-brand.test.ts), so those reads carry none here.
 * realm-brand.flow.integration.test.ts of the auth server walks the read that fails.
 */

vi.mock('./enhance/scripts', () => ({
  THEME_SCRIPT_URL: '/ui/assets/theme-T3sTHa5h.js',
  SIGN_IN_SCRIPT_URL: '/ui/assets/sign-in-S1gN1nHa.js',
  CHALLENGE_SCRIPT_URL: '/ui/assets/challenge-Ch4LL3ng.js',
  RESEND_SCRIPT_URL: '/ui/assets/resend-R3s3nDhA.js',
  SIGN_OUT_SCRIPT_URL: '/ui/assets/sign-out-S1gN0uTh.js',
  COPY_SCRIPT_URL: '/ui/assets/copy-C0pYsCr1.js',
  RECOVERY_CODES_SCRIPT_URL: '/ui/assets/recovery-codes-R3c0v3ry.js',
  PASSKEY_SCRIPT_URL: '/ui/assets/passkey-P4ssK3yS.js',
}));

const { id: flowId, walk } = flowWalks('core/realm-brand');

const LOGOUT = stepUrn('logout_confirm');
const LOGO = '/interaction/v1-rc.0/brand/logo/realm-logo';
const OPEN = { name: stepUrn('identifier'), params: {}, heading: 'Sign in' };
const FIXED = {
  name: LOGOUT,
  params: { [LOGOUT]: {} },
  heading: 'Sign out of this account?',
};
const HEADINGS = [
  'ceremony.sign-in.identifier.heading',
  'ceremony.logout.heading',
] as const;

/** The answer of the page of `step`, whose read carries the realm's `text` for its heading. */
async function load(
  step: typeof OPEN | typeof FIXED,
  text: string | undefined,
  shows: string
) {
  const app = createTestApp(() =>
    json(200, {
      step: step.name,
      alternatives: [],
      params: step.params,
      csrf: 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0',
      brand: { logo: { light: { url: LOGO, width: 120, height: 40 } } },
      ...(text === undefined
        ? {}
        : {
            textOverrides: {
              en: Object.fromEntries(HEADINGS.map((key) => [key, text])),
            },
          }),
      expiresAt: '2030-01-01T00:00:00Z',
    })
  );
  const page = await app.fetch(`/ui/interaction/${INTERACTION_ID}`);
  const html = await page.text();
  expect(html).toContain(LOGO);
  expect(/<h1[^>]*>(.*?)<\/h1>/.exec(html)?.[1]).toBe(shows);
  return {
    status: page.status,
    headers: {
      'Content-Type': String(page.headers.get('content-type')),
      'Cache-Control': String(page.headers.get('cache-control')),
    },
    body: html,
  };
}

// outside replay: what a realm wrote of its own is set through the admin API, which no replay calls
describe(`${flowId}, in the ceremony app`, () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  it("shows the realm's text in place of the message", async () => {
    await walk({ events: ['LOAD_PAGE', 'DONE'], ends: 'page.realm_text' }, () =>
      load(OPEN, 'Welcome back', 'Welcome back')
    );
  });

  it.each([
    ['the realm wrote none', { text: 'none' }, OPEN, undefined],
    ['the display rule refuses it', { text: 'unfit' }, OPEN, undefined],
    [
      'the page cannot format it',
      { text: 'unformattable' },
      OPEN,
      'Welcome {back',
    ],
    ['the step takes none', { step: 'fixed' }, FIXED, undefined],
    // Were a read to carry one all the same, the page would not take it.
    [
      'the step takes none and the read has one',
      { step: 'fixed' },
      FIXED,
      'Welcome back',
    ],
  ])("shows QAuth's message where %s", async (_case, given, step, text) => {
    await walk(
      { given, events: ['LOAD_PAGE', 'DONE'], ends: 'page.qauth_text' },
      () => load(step, text, step.heading)
    );
  });
});
