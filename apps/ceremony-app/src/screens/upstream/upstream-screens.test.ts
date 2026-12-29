import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  createTestApp,
  INTERACTION_ID,
  json,
  REALM_ORIGIN,
} from '../../testing/render';

// The pages render the app's own screens: no registry mock here.
vi.mock('../../enhance/scripts', () => ({
  THEME_SCRIPT_URL: '/ui/assets/theme-T3sTHa5h.js',
  SIGN_IN_SCRIPT_URL: '/ui/assets/sign-in-S1gN1nHa.js',
  COPY_SCRIPT_URL: '/ui/assets/copy-C0pYsCr1.js',
  PASSKEY_SCRIPT_URL: '/ui/assets/passkey-P4ssK3yS.js',
}));

const START_PAGE = `/ui/interaction/${INTERACTION_ID}`;
const ANSWER = `/interaction/v1-rc.0/${INTERACTION_ID}/answer`;
const CANCEL = `/interaction/v1-rc.0/${INTERACTION_ID}/cancel`;
const CSRF = 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0';
const TRACE = 'callback-trace-1';

const CORP = { provider: 'example-corp', name: 'Example Corp' };
const HOSTILE = { provider: 'hostile', name: '<b onclick="x">Hostile</b>' };
const ASSERTION = {
  challenge: 'Y2hhbGxlbmdlLW9mLTMyLXJhbmRvbS1ieXRlcy0tLS0',
  rpId: 'realm.example',
  timeout: 300000,
  userVerification: 'required',
};

const urn = (name: string) => `urn:qauth:ia:${name}:v1-rc.0`;

/** A step read at `step`, with each step's `params` by its short name. */
function read(
  step: string,
  alternatives: readonly string[] = [],
  params: Record<string, object> = {},
  extra: Record<string, unknown> = {}
) {
  return {
    step: urn(step),
    alternatives: alternatives.map(urn),
    params: Object.fromEntries(
      Object.entries(params).map(([name, value]) => [urn(name), value])
    ),
    csrf: CSRF,
    brand: {},
    expiresAt: '2030-01-01T00:00:00Z',
    ...extra,
  };
}

/** The `upstream` step after `error`, naming Example Corp unless `named` is false. */
function refused(
  error: string,
  named = true,
  alternatives = ['identifier', 'register']
) {
  return read(
    'upstream',
    alternatives,
    {
      upstream: {
        providers: [CORP],
        ...(named ? { error_provider: CORP } : {}),
      },
    },
    { error, trace_id: TRACE }
  );
}

/** The `upstream_link` step. */
function link(create: boolean, error?: string) {
  return read(
    'upstream_link',
    [],
    { upstream_link: { provider: CORP, create } },
    error === undefined ? {} : { error, trace_id: TRACE }
  );
}

async function page(body: unknown): Promise<string> {
  const response = await createTestApp(() => json(200, body)).fetch(START_PAGE);
  expect(response.status).toBe(200);
  return response.text();
}

/** The forms of `html` that answer `step`, each as its markup. */
function formsAnswering(html: string, step: string): string[] {
  return [...html.matchAll(/<form[^>]*>.*?<\/form>/gs)]
    .map(([form]) => form)
    .filter((form) => form.includes(`name="type" value="${urn(step)}"`));
}

/** The one form of `html` that answers `step`: a plain post straight to the Interaction API. */
function formOf(html: string, step: string): string {
  const forms = formsAnswering(html, step);
  expect(forms).toHaveLength(1);
  expect(forms[0]).toContain(`action="${ANSWER}"`);
  expect(forms[0]).toContain('method="post"');
  expect(forms[0]).toContain(`name="csrf" value="${CSRF}"`);
  return forms[0] as string;
}

/** Each submit button of `form`: its name and value, and its label. */
function buttons(form: string): string[] {
  return [...form.matchAll(/<button([^>]*)>(.*?)<\/button>/gs)].map(
    ([, attributes, label]) => {
      const of = (name: string) =>
        new RegExp(` ${name}="([^"]*)"`).exec(attributes ?? '')?.[1];
      expect(of('type')).toBe('submit');
      return `${of('name')}=${of('value')}: ${label}`;
    }
  );
}

const heading = (html: string) => /<h1[^>]*>(.*?)<\/h1>/s.exec(html)?.[1];

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe('"Sign in with …" on the first sign-in page (#639)', () => {
  it('is one button for each provider, in the read’s order, in one plain form', async () => {
    const providers = [CORP, { provider: 'partner', name: 'Partner ID' }];
    const html = await page(
      read('identifier', ['upstream'], { upstream: { providers } })
    );
    expect(buttons(formOf(html, 'upstream'))).toEqual([
      'provider=example-corp: Sign in with Example Corp',
      'provider=partner: Sign in with Partner ID',
    ]);
    // Under the address form.
    expect(html.indexOf('name="login_hint"')).toBeLessThan(
      html.indexOf('name="provider"')
    );
  });

  it('shows a provider’s icon before its name, from the page’s own host alone (#714)', async () => {
    const icon = `/interaction/v1-rc.0/upstream/oidc_corp/icon/${'0a'.repeat(32)}`;
    const providers = [
      { ...CORP, icon: `${REALM_ORIGIN}${icon}` },
      {
        provider: 'partner',
        name: 'Partner ID',
        icon: `https://cdn.example${icon}`,
      },
      { provider: 'plain', name: 'Plain' },
    ];
    const form = formOf(
      await page(read('identifier', ['upstream'], { upstream: { providers } })),
      'upstream'
    );
    expect(
      buttons(form).map((button) => button.replace(/<img[^>]*>/, '<img>'))
    ).toEqual([
      'provider=example-corp: <img>Sign in with Example Corp',
      'provider=partner: Sign in with Partner ID',
      'provider=plain: Sign in with Plain',
    ]);
    const image = /<img[^>]*>/.exec(form)?.[0];
    expect(image).toContain(`src="${icon}"`);
    // Decoration: the button's name is its text.
    expect(image).toContain('alt=""');
  });

  it('is drawn only while the read offers the step', async () => {
    const html = await page(
      read('identifier', [], { upstream: { providers: [CORP] } })
    );
    expect(html).not.toContain('Example Corp');
    expect(html).not.toContain('data-slot="upstream"');
  });

  it('shows a provider’s name as text', async () => {
    const html = await page(
      read('identifier', ['upstream'], { upstream: { providers: [HOSTILE] } })
    );
    expect(html).not.toContain('<b onclick');
    expect(formOf(html, 'upstream')).toContain('&lt;b onclick=');
  });

  it('is on the passkey-first page as well', async () => {
    const html = await page(
      read('webauthn_get', ['identifier', 'password', 'upstream'], {
        webauthn_get: ASSERTION,
        upstream: { providers: [CORP] },
      })
    );
    expect(buttons(formOf(html, 'upstream'))).toHaveLength(1);
  });
});

describe('a sign-in that starts at the providers (#1504)', () => {
  it('lists them with no error and no address form', async () => {
    const html = await page(
      read('upstream', ['wallet', 'recovery_code'], {
        upstream: { providers: [CORP] },
      })
    );
    expect(heading(html)).toBe('Sign in');
    expect(html).not.toContain('id="upstream-error"');
    expect(html).not.toContain('Sign-in was not completed');
    expect(buttons(formOf(html, 'upstream'))).toEqual([
      'provider=example-corp: Sign in with Example Corp',
    ]);
    expect(formsAnswering(html, 'identifier')).toHaveLength(0);
    expect(formsAnswering(html, 'wallet')).toHaveLength(1);
    expect(formsAnswering(html, 'recovery_code')).toHaveLength(1);
  });
});

describe('a sign-in a provider did not complete (#639, #1081)', () => {
  const messages: readonly (readonly [string, string, string])[] = [
    [
      'provider_declined',
      'Example Corp did not sign you in: the sign-in was cancelled or refused there.',
      'The provider did not sign you in: the sign-in was cancelled or refused there.',
    ],
    [
      'provider_error',
      'Example Corp could not complete the sign-in.',
      'The provider could not complete the sign-in.',
    ],
    [
      'provider_unavailable',
      'Example Corp cannot be used to sign in right now.',
      'The provider cannot be used to sign in right now.',
    ],
    [
      'unknown_identity',
      'The Example Corp account you used does not sign in to an account here.',
      'The account you used at the provider does not sign in to an account here.',
    ],
  ];
  for (const [error, named, unnamed] of messages) {
    it(`says what happened after ${error}, naming the provider when the read does`, async () => {
      const html = await page(refused(error));
      expect(html).toContain('role="alert"');
      expect(html).toContain('Sign-in was not completed');
      expect(html).toContain(named);
      expect(html).toContain(TRACE);
      expect(await page(refused(error, false))).toContain(unnamed);
    });
  }

  it('says that there were too many attempts, or that the service is down', async () => {
    expect(await page(refused('too_many_requests'))).toContain(
      'Wait a few minutes, then try again, or sign in another way.'
    );
    const down = await page(refused('service_unavailable'));
    expect(down).toContain('role="alert"');
    expect(down).toContain(TRACE);
  });

  it('offers the address, the providers and the paths the read lists', async () => {
    const html = await page(refused('provider_declined'));
    expect(heading(html)).toBe('Sign in');
    expect(formOf(html, 'identifier')).toContain('name="login_hint"');
    expect(buttons(formOf(html, 'upstream'))).toEqual([
      'provider=example-corp: Sign in with Example Corp',
    ]);
    expect(formOf(html, 'register')).toContain('Create account');
    expect(formsAnswering(html, 'password_reset')).toHaveLength(0);
  });

  it('keeps the passkey under "Try another way", and no password before anyone is named', async () => {
    const body = refused('provider_declined', true, [
      'webauthn_get',
      'password',
      'identifier',
    ]);
    const html = await page({
      ...body,
      params: { ...body.params, [urn('webauthn_get')]: ASSERTION },
    });
    expect(formOf(html, 'webauthn_get')).toContain('data-passkey="get"');
    expect(formsAnswering(html, 'password')).toHaveLength(0);
    expect(html).toContain('/ui/assets/passkey-P4ssK3yS.js');
  });
});

describe('what a new upstream identity joins (#670)', () => {
  it('asks whether the person has an account, or starts a new one', async () => {
    const html = await page(link(true));
    expect(heading(html)).toBe('Is this your first time here?');
    expect(buttons(formOf(html, 'upstream_link'))).toEqual([
      'decision=link: I already have an account',
      'decision=create: Create a new account',
    ]);
    expect(html).toContain(`action="${CANCEL}"`);
    // The sign-in script fills in the account at the provider, which only this browser reads.
    expect(html).toContain('/ui/assets/sign-in-');
  });

  it.each([true, false])(
    'keeps a hidden line for the account at the provider, which the server never draws (create %s)',
    async (create) => {
      const html = await page(link(create));
      expect(html).toMatch(
        /<p[^>]*data-personal-line=""[^>]*hidden=""[^>]*>You are signed in to Example Corp as <strong[^>]*data-personal="account"[^>]*><\/strong>\.<\/p>/
      );
      // Said with no script too.
      expect(html).toContain(
        'If that Example Corp account is not yours, cancel.'
      );
    }
  );

  it('offers the existing account alone when no account can be created', async () => {
    const html = await page(link(false));
    expect(heading(html)).toBe('Link Example Corp to your account');
    expect(buttons(formOf(html, 'upstream_link'))).toEqual([
      'decision=link: I already have an account',
    ]);
  });

  const refusals: readonly (readonly [string, string])[] = [
    [
      'already_linked',
      'This Example Corp account is already linked to another account here.',
    ],
    [
      'provider_linked',
      'The account you signed in to already has another Example Corp account linked.',
    ],
    [
      'account_unavailable',
      'The account you signed in to cannot be linked right now.',
    ],
  ];
  for (const [error, text] of refusals) {
    it(`says why the link was refused (${error}), and leaves only the cancel`, async () => {
      const html = await page(link(true, error));
      expect(heading(html)).toBe('The account was not linked');
      expect(html).toContain(text);
      expect(html).toContain('Nothing was changed.');
      expect(html).toContain(TRACE);
      expect(formsAnswering(html, 'upstream_link')).toHaveLength(0);
      expect(html).toContain(`action="${CANCEL}"`);
    });
  }

  it('says on the sign-in that follows which provider it links', async () => {
    const note = 'Sign in to your account here to link Example Corp to it.';
    expect(
      await page(read('identifier', [], {}, { upstreamLink: CORP }))
    ).toContain(note);
    expect(
      await page(read('password', [], {}, { upstreamLink: CORP }))
    ).toContain(note);
    expect(await page(read('identifier'))).not.toContain('to link');
  });
});
