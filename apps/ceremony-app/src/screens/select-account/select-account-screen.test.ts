import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  API_ORIGIN,
  createTestApp,
  INTERACTION_ID,
  json,
  type TestApp,
} from '../../testing/render';

// The pages render the app's own screens: no registry mock here.
vi.mock('../../enhance/scripts', () => ({
  THEME_SCRIPT_URL: '/ui/assets/theme-T3sTHa5h.js',
  SIGN_IN_SCRIPT_URL: '/ui/assets/sign-in-S1gN1nHa.js',
  SIGN_OUT_SCRIPT_URL: '/ui/assets/sign-out-S1gN0uTh.js',
  SELECT_ACCOUNT_SCRIPT_URL: '/ui/assets/select-account-S3l3cTaC.js',
  COPY_SCRIPT_URL: '/ui/assets/copy-C0pYsCr1.js',
}));

const START_PAGE = `/ui/interaction/${INTERACTION_ID}`;
const ANSWER = `/interaction/v1-rc.0/${INTERACTION_ID}/answer`;
const SELECT_ACCOUNT = 'urn:qauth:ia:select_account:v1-rc.0';
const IDENTIFIER = 'urn:qauth:ia:identifier:v1-rc.0';
const CSRF = 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0';

/** A select_account step read, as the server sends it: no account is in it. */
function read(extra: Record<string, unknown> = {}) {
  return {
    step: SELECT_ACCOUNT,
    alternatives: [IDENTIFIER],
    params: { [SELECT_ACCOUNT]: {} },
    csrf: CSRF,
    brand: {},
    expiresAt: '2030-01-01T00:00:00Z',
    ...extra,
  };
}

async function page(body: unknown): Promise<{ html: string; app: TestApp }> {
  const app = createTestApp(() => json(200, body));
  const response = await app.fetch(START_PAGE);
  expect(response.status).toBe(200);
  return { html: await response.text(), app };
}

/** The row's template, and the page around it. */
function parts(html: string): { row: string; rest: string } {
  const row =
    /<template data-chooser-row="">.*?<\/template>/s.exec(html)?.[0] ?? '';
  expect(row).not.toBe('');
  return { row, rest: html.replace(row, '') };
}

afterEach(() => {
  vi.unstubAllEnvs();
});

describe('the account chooser (#658)', () => {
  it('asks to choose an account, and loads its own script alone', async () => {
    const { html } = await page(read());
    expect(html).toContain('<title>Choose an account</title>');
    expect(html).toMatch(/<h1[^>]*>Choose an account<\/h1>/);
    expect(html).toContain(
      '<script src="/ui/assets/select-account-S3l3cTaC.js" defer=""></script>'
    );
    expect(html).not.toContain('sign-in-S1gN1nHa');
    expect(html).not.toContain('sign-out-S1gN0uTh');
  });

  it('reads the step alone, with no cookie: the server never asks for the list, and its page names nobody', async () => {
    const { html, app } = await page(read());
    expect(app.apiCalls.map((call) => call.url)).toEqual([
      `${API_ORIGIN}/interaction/v1-rc.0/${INTERACTION_ID}`,
    ]);
    expect(app.apiCalls[0]?.headers.has('cookie')).toBe(false);
    expect(html).not.toContain('@');
    // The list is empty and hidden until the script fills it.
    expect(html).toMatch(
      /<ul[^>]*data-chooser-list=""[^>]*hidden=""[^>]*><\/ul>/
    );
  });

  it('refuses a request that carries the flow cookie, which the proxy must strip', async () => {
    const app = createTestApp(() => json(200, read()));
    const response = await app.fetch(START_PAGE, {
      headers: { cookie: '__Host-qauth_flow=flow-secret' },
    });
    expect(response.status).toBe(400);
    expect(app.apiCalls).toEqual([]);
  });

  it('offers "Use another account" and says why nobody is listed without JavaScript', async () => {
    const { rest } = parts((await page(read())).html);
    expect(rest).toMatch(
      /<noscript>.*because JavaScript is off.*<\/noscript>/s
    );
    // The one form outside the row: the switch to the sign-in, with the step view's CSRF value.
    const forms = rest.match(/<form[^>]*>.*?<\/form>/gs) ?? [];
    expect(forms).toHaveLength(1);
    expect(forms[0]).toContain(`action="${ANSWER}"`);
    expect(forms[0]).toContain('method="post"');
    expect(forms[0]).toContain(`name="type" value="${IDENTIFIER}"`);
    expect(forms[0]).toContain(`name="csrf" value="${CSRF}"`);
    expect(forms[0]).toContain('>Use another account</button>');
  });

  it('holds each row as one plain form: the account, and "Sign out of this account"', async () => {
    const { row } = parts((await page(read())).html);
    expect(row.match(/<form/g)).toHaveLength(1);
    expect(row).toContain(`action="${ANSWER}"`);
    expect(row).toContain(`name="type" value="${SELECT_ACCOUNT}"`);
    expect(row).toContain(`name="csrf" value="${CSRF}"`);
    expect(row).toMatch(/<input[^>]*name="account"/);
    const buttons = row.match(/<button[^>]*>/g) ?? [];
    expect(buttons).toHaveLength(2);
    // The account itself sends no decision, which the contract reads as `select`.
    expect(buttons[0]).not.toContain('name=');
    expect(buttons[1]).toContain('name="decision"');
    expect(buttons[1]).toContain('value="sign_out"');
    expect(row).toContain('>Sign out of this account</button>');
  });

  it('holds its loading line and its two error states hidden, for the script to show', async () => {
    const { rest } = parts((await page(read())).html);
    for (const state of ['loading', 'failed', 'ended']) {
      expect(rest, state).toMatch(
        new RegExp(`<\\w+[^>]*data-chooser-${state}=""[^>]*hidden=""`)
      );
    }
    expect(rest).toContain('Your accounts could not be loaded');
    expect(rest).toMatch(
      new RegExp(`<a[^>]*href="${START_PAGE}"[^>]*>Try again</a>`)
    );
    expect(rest).toContain('This sign-in has ended');
    expect(rest).not.toContain('That account is no longer signed in');
  });

  it('says that the account is no longer signed in, with the trace id, after an answer that named none', async () => {
    const { rest } = parts(
      (
        await page(
          read({ error: 'account_unavailable', trace_id: 'trace-658' })
        )
      ).html
    );
    expect(rest).toMatch(/role="alert"[^>]*id="select-account-error"/);
    expect(rest).toContain(
      'That account is no longer signed in on this browser.'
    );
    expect(rest).toContain('trace-658');
  });
});
