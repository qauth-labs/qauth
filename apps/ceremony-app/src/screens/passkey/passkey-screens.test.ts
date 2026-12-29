import { afterEach, describe, expect, it, vi } from 'vitest';

import { createTestApp, INTERACTION_ID, json } from '../../testing/render';

// The pages render the app's own screens: no registry mock here.
vi.mock('../../enhance/scripts', () => ({
  THEME_SCRIPT_URL: '/ui/assets/theme-T3sTHa5h.js',
  SIGN_IN_SCRIPT_URL: '/ui/assets/sign-in-S1gN1nHa.js',
  CHALLENGE_SCRIPT_URL: '/ui/assets/challenge-Ch4LL3ng.js',
  RESEND_SCRIPT_URL: '/ui/assets/resend-R3s3nDhA.js',
  SIGN_OUT_SCRIPT_URL: '/ui/assets/sign-out-S1gN0uTh.js',
  COPY_SCRIPT_URL: '/ui/assets/copy-C0pYsCr1.js',
  RECOVERY_CODES_SCRIPT_URL: '/ui/assets/recovery-codes-R3c0v3ry.js',
  PASSKEY_SCRIPT_URL: '/ui/assets/passkey-P4ssK3yS.js',
}));

const START_PAGE = `/ui/interaction/${INTERACTION_ID}`;
const ANSWER = `/interaction/v1-rc.0/${INTERACTION_ID}/answer`;
const CANCEL = `/interaction/v1-rc.0/${INTERACTION_ID}/cancel`;

const urn = (name: string) => `urn:qauth:ia:${name}:v1-rc.0`;

const GET_PARAMS = {
  challenge: 'Y2hhbGxlbmdlLW9mLTMyLXJhbmRvbS1ieXRlcy0tLS0',
  rpId: 'id.example.com',
  timeout: 300000,
  userVerification: 'required',
};

const CREATE_OPTIONS = {
  challenge: 'Y3JlYXRpb24tY2hhbGxlbmdlLW9mLTMyLWJ5dGVzLS0',
  rp: { id: 'id.example.com', name: 'Example' },
  pubKeyCredParams: [
    { type: 'public-key', alg: -8 },
    { type: 'public-key', alg: -7 },
  ],
  timeout: 300000,
  authenticatorSelection: {
    residentKey: 'required',
    userVerification: 'required',
  },
  attestation: 'none',
};

/** A step read at `step`, as the Interaction API answers it. */
function read(step: string, extra: Record<string, unknown> = {}) {
  return {
    step: urn(step),
    alternatives: [],
    params: {},
    csrf: 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0',
    brand: {},
    expiresAt: '2030-01-01T00:00:00Z',
    ...extra,
  };
}

/** A `webauthn_get` read with the engine's params, and `alternatives` beside it. */
function getRead(alternatives: string[], extra: Record<string, unknown> = {}) {
  return read('webauthn_get', {
    alternatives: alternatives.map(urn),
    params: { [urn('webauthn_get')]: GET_PARAMS },
    ...extra,
  });
}

/** A `webauthn_create` read, offered or required, with `alternatives` beside it. */
function createRead(
  optional: boolean,
  alternatives: string[] = [],
  extra = {}
) {
  return read('webauthn_create', {
    alternatives: alternatives.map(urn),
    params: { [urn('webauthn_create')]: { optional, options: CREATE_OPTIONS } },
    ...extra,
  });
}

/** The passkey-first offer: no identifier yet, the password and the identifier beside it. */
const PASSKEY_FIRST = [
  'password',
  'identifier',
  'recovery_code',
  'register',
  'password_reset',
];

async function page(body: unknown): Promise<string> {
  const app = createTestApp(() => json(200, body));
  const response = await app.fetch(START_PAGE);
  expect(response.status).toBe(200);
  expect(app.logged).toEqual([]);
  return response.text();
}

/** The `<form>` elements of `html` that answer `step`, each as its markup. */
function formsAnswering(html: string, step: string): string[] {
  return [...html.matchAll(/<form[^>]*>.*?<\/form>/gs)]
    .map(([form]) => form)
    .filter((form) => form.includes(`name="type" value="${urn(step)}"`));
}

/** The step each `<form>` of `html` answers, in the page's order. */
function answeredSteps(html: string): string[] {
  return [
    ...html.matchAll(/name="type" value="urn:qauth:ia:([a-z_]+):v1-rc\.0"/g),
  ].map(([, step]) => step as string);
}

/** The one element of `html` that `pattern` matches. */
function only(html: string, pattern: RegExp): string {
  const found =
    html.match(new RegExp(pattern.source, `${pattern.flags}g`)) ?? [];
  expect(found).toHaveLength(1);
  return found[0] as string;
}

/** The scripts the page names, besides the theme's. */
function scripts(html: string): string[] {
  return [...html.matchAll(/<script[^>]*src="([^"]+)"/g)]
    .map(([, src]) => src as string)
    .filter((src) => !src.includes('theme-'));
}

/** The options a passkey form hands its script, parsed. */
function optionsOf(form: string): unknown {
  const raw = form.match(/data-options="([^"]*)"/)?.[1] ?? '';
  return JSON.parse(raw.replaceAll('&quot;', '"').replaceAll('&amp;', '&'));
}

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe('the passkey-first sign-in page', () => {
  it('offers "Use a passkey" first, then the address, for every account alike', async () => {
    const html = await page(getRead(PASSKEY_FIRST));
    expect(html).toContain('>Sign in</h1>');
    const [form, ...others] = formsAnswering(html, 'webauthn_get');
    expect(others).toEqual([]);
    expect(form).toContain(`action="${ANSWER}"`);
    expect(form).toContain('data-answer=""');
    expect(form).toContain('data-passkey="get"');
    expect(form).toContain('name="webauthn_response"');
    expect(form).toMatch(
      /<button type="button"[^>]*data-passkey-start=""[^>]*>Use a passkey</
    );
    // The options are the engine's params, as they are: the page decides nothing.
    expect(optionsOf(form as string)).toEqual(GET_PARAMS);
    // The address form, whose field lists the browser's passkeys in its autofill.
    const address = only(html, /<input[^>]*name="login_hint"[^>]*>/);
    expect(address).toContain('autoComplete="username webauthn"');
    expect(scripts(html)).toEqual([
      '/ui/assets/sign-in-S1gN1nHa.js',
      '/ui/assets/passkey-P4ssK3yS.js',
    ]);
  });

  it('hides the passkey and its "or" until the script found WebAuthn, and needs no note', async () => {
    const html = await page(getRead(PASSKEY_FIRST));
    const control = only(html, /<div[^>]*data-passkey-control=""[^>]*>/);
    expect(control).toContain('hidden=""');
    expect(html.indexOf('>or<')).toBeGreaterThan(
      html.indexOf('data-passkey-control')
    );
    expect(html.indexOf('>or<')).toBeLessThan(
      html.indexOf('name="login_hint"')
    );
    // Without JavaScript the page is the identifier page: no note says what is missing.
    expect(html).not.toContain('data-passkey-unsupported');
  });

  it('lists a recovery code under "Try another way", and no password before the address', async () => {
    const html = await page(getRead(PASSKEY_FIRST));
    expect(answeredSteps(html)).toEqual([
      'webauthn_get',
      'identifier',
      'recovery_code',
      'password_reset',
      'register',
    ]);
    expect(formsAnswering(html, 'password')).toEqual([]);
    expect(html).toContain('>Forgot password?</button>');
    expect(html).toContain('>Create account</button>');
  });

  it('draws the five states of the button hidden, each for the script to show', async () => {
    const html = await page(getRead(PASSKEY_FIRST));
    const [form] = formsAnswering(html, 'webauthn_get');
    for (const [state, role, text] of [
      [
        'waiting',
        'status',
        'Waiting for your passkey. Follow the steps on your device.',
      ],
      ['cancelled', 'status', 'The passkey request was cancelled'],
      ['timeout', 'alert', 'The passkey request timed out'],
      ['failed', 'alert', 'Your passkey could not be used'],
    ] as const) {
      const element = only(
        form as string,
        new RegExp(
          `<div role="${role}"[^>]*data-passkey-state="${state}"[^>]*hidden=""[^>]*>.*?</div>`,
          's'
        )
      );
      expect(element).toContain(text);
    }
    expect(form).toContain('Try again, or try another way.');
  });

  it('says a refused passkey in its own words, naming no account', async () => {
    const html = await page(
      getRead(PASSKEY_FIRST, {
        error: 'invalid_credentials',
        trace_id: 'trace-7',
      })
    );
    const alert = only(
      html,
      /<div role="alert"[^>]*id="passkey-error"[^>]*>.*?<\/div>/s
    );
    expect(alert).toContain(
      'That passkey did not work. Try again, or try another way.'
    );
    expect(alert).toContain('trace-7');
  });

  it('draws the same markup for every account', async () => {
    const strip = (html: string) =>
      html.replace(/name="csrf" value="[^"]*"/g, 'csrf');
    const first = await page(getRead(PASSKEY_FIRST, { csrf: 'a'.repeat(43) }));
    const second = await page(getRead(PASSKEY_FIRST, { csrf: 'b'.repeat(43) }));
    expect(strip(first)).toBe(strip(second));
  });

  it('keeps the address form when the read holds no params for the passkey', async () => {
    const html = await page(
      read('webauthn_get', { alternatives: PASSKEY_FIRST.map(urn) })
    );
    expect(formsAnswering(html, 'webauthn_get')).toEqual([]);
    expect(formsAnswering(html, 'identifier')).toHaveLength(1);
  });
});

describe('the first page of a realm that allows no password (#1504)', () => {
  it('asks for the passkey with no address form, and says what to do without one', async () => {
    const html = await page(getRead(['recovery_code', 'register']));
    expect(html).toContain('>Sign in</h1>');
    expect(answeredSteps(html)).toEqual([
      'webauthn_get',
      'recovery_code',
      'register',
    ]);
    expect(html).not.toContain('name="login_hint"');
    // No address form follows, so there is no "or", and the page is not left empty without the
    // script: the note says so.
    expect(html).not.toContain('>or<');
    const note = only(
      html,
      /<div role="status"[^>]*data-passkey-unsupported=""[^>]*>.*?<\/div>/s
    );
    expect(note).toContain('Try another way.');
  });

  it.each(['upstream', 'wallet', 'register'])(
    'is told apart from an account’s factor by the %s way beside it',
    async (way) => {
      const html = await page(
        getRead(['recovery_code', way], {
          params: {
            [urn('webauthn_get')]: GET_PARAMS,
            [urn('upstream')]: {
              providers: [{ provider: 'example-corp', name: 'Example Corp' }],
            },
          },
        })
      );
      expect(html).toContain('>Sign in</h1>');
      expect(formsAnswering(html, way)).toHaveLength(1);
      expect(formsAnswering(html, 'identifier')).toEqual([]);
    }
  );

  it('shares the factor page when nothing else is offered, which claims nothing of an account', async () => {
    const html = await page(
      getRead(['recovery_code', 'add_account'], { notice: 'expired' })
    );
    expect(html).toContain('>Use your passkey</h1>');
    expect(html).toContain('Confirm it’s you to go on.');
    expect(html).not.toContain('protected by more than its password');
    expect(html).toContain('data-passkey="get"');
    expect(answeredSteps(html)).toEqual([
      'webauthn_get',
      'recovery_code',
      'add_account',
    ]);
    // The notice of a sign-in that started again is the first page's to show.
    expect(html).toMatch(/<div role="status"[^>]*>(?:(?!hidden).)*?start/s);
  });
});

describe("the account's passkey page", () => {
  it('asks a passkey-bound account for its passkey after its password, with the switch', async () => {
    const html = await page(getRead(['identifier', 'recovery_code']));
    expect(html).toContain('>Use your passkey</h1>');
    expect(html).toContain(
      'This account signs in with a passkey. Use it to continue.'
    );
    expect(html).toMatch(
      /<p[^>]*data-personal-line=""[^>]*hidden=""[^>]*>Signing in as <strong/
    );
    expect(formsAnswering(html, 'identifier')[0]).toContain(
      '>Not you? Sign out</button>'
    );
    expect(answeredSteps(html)).toEqual([
      'identifier',
      'webauthn_get',
      'recovery_code',
    ]);
    // Without the script, a note says so and points at the other ways.
    const note = only(
      html,
      /<div role="status"[^>]*data-passkey-unsupported=""[^>]*>.*?<\/div>/s
    );
    expect(note).not.toContain('hidden');
    expect(note).toContain('Passkeys are not available here');
    expect(note).toContain('Try another way.');
    expect(html).not.toContain(CANCEL);
  });

  it('offers "Use another account" beside "Not you?" on a sign-in asked for again (#658)', async () => {
    const html = await page(
      getRead(['identifier', 'recovery_code', 'add_account'])
    );
    expect(html).toContain('>Confirm it’s you</h1>');
    expect(answeredSteps(html)).toEqual([
      'identifier',
      'add_account',
      'webauthn_get',
      'recovery_code',
    ]);
    expect(formsAnswering(html, 'add_account')[0]).toContain(
      '>Use another account</button>'
    );
  });

  it('offers "Cancel sign-in" where the read offers no other way', async () => {
    // After a recovery code bound a new passkey (#655): the assertion alone completes the sign-in.
    const html = await page(getRead([]));
    expect(answeredSteps(html)).toEqual(['webauthn_get']);
    const cancel = only(
      html,
      /<form[^>]*action="[^"]*\/cancel"[^>]*>.*?<\/form>/s
    );
    expect(cancel).toContain('>Cancel sign-in</button>');
    expect(cancel).toContain('name="csrf"');
    expect(html).toContain(
      'Try again. If it keeps failing, cancel the sign-in and try again later.'
    );
    expect(html).toContain('or cancel the sign-in.');
  });
});

describe('the password page', () => {
  it('lists "Use a passkey" under "Try another way", hidden until the script shows it', async () => {
    const html = await page(
      read('password', {
        alternatives: [urn('webauthn_get'), urn('identifier')],
        params: { [urn('webauthn_get')]: GET_PARAMS },
      })
    );
    const item = only(html, /<li data-method="webauthn_get"[^>]*>/);
    expect(item).toContain('data-passkey-control=""');
    expect(item).toContain('hidden=""');
    // The passkey is the only other way: the section waits for the script with it.
    const section = only(html, /<section aria-labelledby="another-way"[^>]*>/);
    expect(section).toContain('data-passkey-control=""');
    expect(section).toContain('hidden=""');
    expect(answeredSteps(html)).toEqual([
      'identifier',
      'password',
      'webauthn_get',
    ]);
    expect(scripts(html)).toEqual([
      '/ui/assets/sign-in-S1gN1nHa.js',
      '/ui/assets/passkey-P4ssK3yS.js',
    ]);
    // Another way beside it: the section stays shown, and only the passkey waits.
    const both = await page(
      read('password', {
        alternatives: [
          urn('webauthn_get'),
          urn('recovery_code'),
          urn('identifier'),
        ],
        params: { [urn('webauthn_get')]: GET_PARAMS },
      })
    );
    expect(
      only(both, /<section aria-labelledby="another-way"[^>]*>/)
    ).not.toContain('hidden');
    expect(only(both, /<li data-method="webauthn_get"[^>]*>/)).toContain(
      'hidden=""'
    );
    // No passkey offered: no passkey script.
    const plain = await page(
      read('password', { alternatives: [urn('identifier')] })
    );
    expect(scripts(plain)).toEqual(['/ui/assets/sign-in-S1gN1nHa.js']);
  });
});

describe('the passkey enrolment page', () => {
  it('offers a passkey after a password sign-in, with a name and "Not now"', async () => {
    const html = await page(createRead(true));
    expect(html).toContain('>Sign in faster next time</h1>');
    const [create, notNow, ...others] = formsAnswering(html, 'webauthn_create');
    expect(others).toEqual([]);
    expect(create).toContain('data-passkey="create"');
    expect(create).toContain('data-answer=""');
    // The engine's creation options alone: the user entity and the passkeys to exclude are
    // personal data, which the script reads.
    expect(optionsOf(create as string)).toEqual(CREATE_OPTIONS);
    const name = only(create as string, /<input[^>]*name="nickname"[^>]*>/);
    expect(name).toMatch(/maxLength="64"/i);
    expect(name).toContain('aria-describedby="passkey-nickname-hint"');
    expect(create).toMatch(
      /<label[^>]*for="passkey-nickname"[^>]*>Passkey name \(optional\)</
    );
    expect(create).toMatch(
      /<button type="button"[^>]*data-passkey-start=""[^>]*>Add a passkey</
    );
    expect(create).toContain(
      'Try again, or choose Not now to continue without one.'
    );
    // "Not now" declines with no response, as a plain form that works without JavaScript.
    expect(notNow).toContain(`action="${ANSWER}"`);
    expect(notNow).toContain('>Not now</button>');
    expect(notNow).not.toContain('webauthn_response');
    expect(notNow).not.toContain('data-answer');
    expect(html).toContain('Choose Not now to continue.');
    expect(html).not.toContain(CANCEL);
  });

  it('cannot be skipped when the passkey is required: "Cancel sign-in" alone', async () => {
    const html = await page(createRead(false));
    expect(html).toContain('>Create a new passkey</h1>');
    expect(html).toContain('Passkeys you created before stop working.');
    expect(html).not.toContain('Not now');
    const [create, ...others] = formsAnswering(html, 'webauthn_create');
    expect(others).toEqual([]);
    expect(create).toContain('data-passkey="create"');
    expect(
      only(html, /<form[^>]*action="[^"]*\/cancel"[^>]*>.*?<\/form>/s)
    ).toContain('>Cancel sign-in</button>');
  });

  it('says a refused passkey in its own words', async () => {
    const html = await page(
      createRead(true, [], { error: 'invalid_credentials' })
    );
    expect(html).toContain('The passkey could not be saved. Try again.');
  });
});

describe('the passkey-first sign-up page', () => {
  it('offers "Create account with a passkey" above the address, with no name field', async () => {
    const html = await page(createRead(false, ['identifier', 'sign_in']));
    expect(html).toContain('>Create your account</h1>');
    const [create] = formsAnswering(html, 'webauthn_create');
    expect(create).toMatch(
      /<button type="button"[^>]*data-passkey-start=""[^>]*>Create account with a passkey</
    );
    expect(create).not.toContain('nickname');
    expect(html.indexOf('data-passkey="create"')).toBeLessThan(
      html.indexOf('name="login_hint"')
    );
    expect(html).toContain('Continue with your email address.');
    expect(answeredSteps(html)).toEqual([
      'webauthn_create',
      'identifier',
      'sign_in',
    ]);
  });

  it('says a refused passkey could not be saved, never that an address or password is wrong', async () => {
    const html = await page(
      createRead(false, ['identifier', 'sign_in'], {
        error: 'invalid_credentials',
      })
    );
    const alert = only(
      html,
      /<div[^>]*id="passkey-error"[^>]*>[\s\S]*?<\/div>/
    );
    expect(alert).toContain('The passkey could not be saved. Try again.');
    expect(alert).not.toContain('password');
  });
});
