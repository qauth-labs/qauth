import { PSEUDO_LOCALE, translatorFor } from '@qauth-labs/ui/i18n';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  CEREMONY_ERROR_KINDS,
  type CeremonyErrorKind,
  errorText,
  errorTitle,
} from '../components/ceremony-error';
import { createStepReadLimit } from '../server/step-read-limit';
import {
  API_ORIGIN,
  type ApiAnswer,
  createTestApp,
  INTERACTION_ID,
  json,
  TRACE_ID,
} from '../testing/render';

// The tests register a screen of their own for the password step
// (`testing/screens.tsx`), so the page's tests hold whatever a screen draws;
// the page of a new set of recovery codes draws the same screen, so the
// shell around it can be checked (#1365).
vi.mock('../screens/registry', async () => {
  const { TEST_SCREEN_STEP, TEST_SCREENS } = await import('../testing/screens');
  return {
    SCREENS: TEST_SCREENS,
    screenFor: (step: string) =>
      TEST_SCREENS.get(
        step === 'urn:qauth:ia:recovery_codes:v1-rc.0' ? TEST_SCREEN_STEP : step
      ),
  };
});

// Vitest builds no asset: the pages get the URLs the build gives the scripts,
// files under /ui/assets/ named by a hash of their content.
vi.mock('../enhance/scripts', () => ({
  THEME_SCRIPT_URL: '/ui/assets/theme-T3sTHa5h.js',
  SIGN_IN_SCRIPT_URL: '/ui/assets/sign-in-S1gN1nHa.js',
  CHALLENGE_SCRIPT_URL: '/ui/assets/challenge-Ch4LL3ng.js',
  RESEND_SCRIPT_URL: '/ui/assets/resend-R3s3nDhA.js',
  SIGN_OUT_SCRIPT_URL: '/ui/assets/sign-out-S1gN0uTh.js',
  COPY_SCRIPT_URL: '/ui/assets/copy-C0pYsCr1.js',
  RECOVERY_CODES_SCRIPT_URL: '/ui/assets/recovery-codes-R3c0v3ry.js',
  PASSKEY_SCRIPT_URL: '/ui/assets/passkey-P4ssK3yS.js',
}));
const THEME_SCRIPT = '/ui/assets/theme-T3sTHa5h.js';
const SIGN_IN_SCRIPT = '/ui/assets/sign-in-S1gN1nHa.js';
const COPY_SCRIPT = '/ui/assets/copy-C0pYsCr1.js';

const START_PAGE = `/ui/interaction/${INTERACTION_ID}`;

/** An error page's title in English, the one locale the app ships. */
const title = (kind: CeremonyErrorKind) =>
  errorTitle(translatorFor('en'), kind);

const STEP = {
  step: 'urn:qauth:ia:password:v1-rc.0',
  alternatives: [],
  params: {},
  csrf: 'csrf-value',
  brand: {},
  expiresAt: '2030-01-01T00:00:00Z',
};

const problem = (status: number, code: string, traceId = 'api-trace-1') =>
  json(status, { type: 'x', title: 't', status, code, trace_id: traceId });

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe('the start page', () => {
  it('renders the current step under /ui/', async () => {
    const app = createTestApp(() => json(200, STEP));
    const response = await app.fetch(START_PAGE);

    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    const html = await response.text();
    expect(
      html.startsWith(
        '<!DOCTYPE html><html lang="en" dir="ltr" data-theme-switch="">'
      )
    ).toBe(true);
    expect(html).toContain('<title>Sign in</title>');
    expect(html).toContain('data-step="password"');
    expect(html).toContain('<h1');
    // The step's form posts to the auth server, with the step's name and CSRF value.
    expect(html).toContain(
      `<form action="/interaction/v1-rc.0/${INTERACTION_ID}/answer" encType="application/x-www-form-urlencoded" method="post">`
    );
    expect(html).toContain(
      '<input type="hidden" name="type" value="urn:qauth:ia:password:v1-rc.0"/>'
    );
    expect(html).toContain(
      '<input type="hidden" name="csrf" value="csrf-value"/>'
    );
    // The dark mode switch: its script file in the head, its button hidden until the script runs.
    expect(html).toContain(`<script src="${THEME_SCRIPT}"></script>`);
    expect(html).toMatch(/<html lang="en" dir="ltr" data-theme-switch="">/);
    expect(html).toMatch(/<button[^>]* hidden=""[^>]*data-theme-toggle=""/);
    // A sign-in step's page names the sign-in screens' script too, deferred.
    expect(html).toContain(
      `<script src="${SIGN_IN_SCRIPT}" defer=""></script>`
    );
  });

  it('names the sign-in script on the sign-in steps’ pages alone', async () => {
    const app = createTestApp(() =>
      json(200, { ...STEP, step: 'urn:qauth:ia:not_a_step:v1-rc.0' })
    );
    const html = await (await app.fetch(START_PAGE)).text();
    expect(html).toContain(`<script src="${THEME_SCRIPT}"></script>`);
    expect(html).not.toContain(SIGN_IN_SCRIPT);
  });

  it('ignores return_to, redirect_uri, client_id and every other parameter', async () => {
    const app = createTestApp(() => json(200, STEP));
    const plain = await (await app.fetch(START_PAGE)).text();
    const response = await app.fetch(
      `${START_PAGE}?return_to=https%3A%2F%2Fattacker.example%2F&redirect_uri=https%3A%2F%2Fattacker.example%2Fcb&client_id=attacker-client&interactionId=${'b'.repeat(43)}&step=consent#frag`
    );

    expect(response.status).toBe(200);
    expect(response.headers.get('location')).toBeNull();
    const html = await response.text();
    // The same page, byte for byte, as without the query.
    expect(html).toBe(plain);
    expect(html).not.toContain('attacker');
    // The step was read with the id of the path alone, both times.
    expect(app.apiCalls.map((request) => request.url)).toEqual([
      `${API_ORIGIN}/interaction/v1-rc.0/${INTERACTION_ID}`,
      `${API_ORIGIN}/interaction/v1-rc.0/${INTERACTION_ID}`,
    ]);
  });

  it('sends the step read no cookie, credential or header of the browser', async () => {
    const app = createTestApp(() => json(200, STEP));
    await app.fetch(START_PAGE, {
      headers: {
        cookie: 'theme=dark',
        authorization: 'Bearer x',
        'x-forwarded-for': '1.2.3.4',
      },
    });
    const [request] = app.apiCalls;
    expect(request?.method).toBe('GET');
    expect(request?.headers.get('cookie')).toBeNull();
    expect(request?.headers.get('authorization')).toBeNull();
    expect(request?.headers.get('x-forwarded-for')).toBeNull();
  });

  it('does not ask the API for an id that is not an interaction id', async () => {
    const app = createTestApp(() => json(200, STEP));
    for (const id of [
      'short',
      'a'.repeat(44),
      `${'a'.repeat(42)}%2B`,
      `${'a'.repeat(42)}.`,
    ]) {
      const response = await app.fetch(`/ui/interaction/${id}`);
      expect(response.status, id).toBe(410);
      expect(await response.text()).toContain(title('ended'));
    }
    expect(app.apiCalls).toHaveLength(0);
  });

  const errorCases: ReadonlyArray<{
    readonly name: string;
    readonly answer: ApiAnswer;
    readonly status: number;
    readonly title: string;
    readonly logged: boolean;
    /**
     * The trace id the page shows: the API problem's, the id the auth server
     * logged the read under (#708), or else this request's own.
     */
    readonly shows?: string;
  }> = [
    {
      name: 'an ended interaction (410)',
      answer: () => problem(410, 'interaction_expired'),
      status: 410,
      title: title('ended'),
      logged: false,
      shows: 'api-trace-1',
    },
    {
      name: 'a rate limit (429)',
      answer: () => problem(429, 'rate_limited'),
      status: 429,
      title: title('rate-limited'),
      logged: false,
      shows: 'api-trace-1',
    },
    {
      name: 'a misdirected read (421)',
      answer: () => problem(421, 'misdirected_request'),
      status: 503,
      title: title('unavailable'),
      logged: true,
      shows: 'api-trace-1',
    },
    {
      name: 'an API failure (500)',
      answer: () => problem(500, 'server_error'),
      status: 503,
      title: title('unavailable'),
      logged: true,
      shows: 'api-trace-1',
    },
    {
      name: 'an undeclared status (404)',
      answer: () => json(404, {}),
      status: 502,
      title: title('unavailable'),
      logged: true,
    },
    {
      name: 'a redirect',
      answer: () =>
        new Response(null, { status: 302, headers: { location: '/x' } }),
      status: 502,
      title: title('unavailable'),
      logged: true,
    },
    {
      name: 'a 200 without a step',
      answer: () => json(200, { nope: true }),
      status: 502,
      title: title('unavailable'),
      logged: true,
    },
    {
      name: 'no connection',
      answer: () => Promise.reject(new TypeError('fetch failed')),
      status: 502,
      title: title('unavailable'),
      logged: true,
    },
  ];

  for (const {
    name,
    answer,
    status,
    title,
    logged,
    shows = TRACE_ID,
  } of errorCases) {
    it(`shows an error page with the trace id for ${name}`, async () => {
      const app = createTestApp(answer);
      const response = await app.fetch(START_PAGE);
      expect(response.status).toBe(status);
      expect(response.headers.get('cache-control')).toBe('no-store');
      const html = await response.text();
      expect(html).toContain(`<title>${title}</title>`);
      expect(html).toContain(
        `<code data-trace-id="" class="text-foreground select-all">${shows}</code>`
      );
      // Its one script beside the theme's copies the trace id.
      expect(html).toContain(`<script src="${COPY_SCRIPT}" defer=""></script>`);
      expect(html).not.toContain('data-step');
      expect(app.logged.length > 0).toBe(logged);
      for (const line of app.logged) {
        expect(line.fields['traceId']).toBe(TRACE_ID);
        expect(JSON.stringify(line)).not.toContain(INTERACTION_ID);
      }
    });
  }

  it('shows its own trace id when the API’s problem carries none it can show', async () => {
    for (const sent of ['', 'a b', '<b>', 'x'.repeat(129)]) {
      const app = createTestApp(() =>
        problem(410, 'interaction_expired', sent)
      );
      const html = await (await app.fetch(START_PAGE)).text();
      expect(html, sent).toContain(TRACE_ID);
      expect(html, sent).not.toContain('<b>');
    }
  });

  it('logs the trace id of the API’s problem beside its own', async () => {
    const app = createTestApp(() =>
      problem(503, 'temporarily_unavailable', 'api-trace-7')
    );
    await app.fetch(START_PAGE);
    expect(app.logged[0]?.fields).toMatchObject({
      traceId: TRACE_ID,
      status: 503,
      code: 'temporarily_unavailable',
      apiTraceId: 'api-trace-7',
    });
  });
});

describe('a step the app has no screen for', () => {
  const UNKNOWN = { ...STEP, step: 'urn:qauth:ia:identifier:v1-rc.0' };

  it('shows the error page in the realm’s shell, and logs the step', async () => {
    const app = createTestApp(() => json(200, UNKNOWN));
    const response = await app.fetch(START_PAGE);
    // A page the person reached as they should, which cannot go on: not a server error.
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    const html = await response.text();
    expect(html).toContain(`<title>${title('unknown-step')}</title>`);
    expect(html).toContain(TRACE_ID);
    expect(html).toContain('data-step="identifier"');
    expect(html).toContain(
      translatorFor('en').t('ceremony.error.unknown-step.detail', {
        step: 'identifier',
      })
    );
    expect(html).not.toContain('<form');
    expect(html).not.toContain('csrf-value');
    expect(app.logged).toEqual([
      {
        level: 'warn',
        message: 'the current step has no screen in this ceremony app',
        fields: { traceId: TRACE_ID, step: UNKNOWN.step },
      },
    ]);
  });

  for (const step of [
    'urn:qauth:ia:password:v1-rc.1',
    'urn:qauth:ia:password',
    'password',
  ]) {
    it(`treats ${step} as a step it does not know`, async () => {
      const app = createTestApp(() => json(200, { ...STEP, step }));
      const html = await (await app.fetch(START_PAGE)).text();
      expect(html).toContain(`<title>${title('unknown-step')}</title>`);
      expect(html).toContain('data-step="unknown"');
      expect(html).not.toContain('<form');
    });
  }
});

describe('the realm’s brand', () => {
  const branded = (brand: unknown, extra: Record<string, unknown> = {}) =>
    createTestApp(() => json(200, { ...STEP, ...extra, brand }));

  it('shows the realm’s name, footer and links from the step read', async () => {
    const app = branded({
      font: 'system',
      darkMode: 'enabled',
      strings: { en: { name: 'Example realm', footer: 'Run by Example Ltd.' } },
      links: {
        terms: 'https://example.com/terms',
        privacy: 'https://example.com/privacy',
        help: 'javascript:alert(1)',
      },
    });
    const html = await (await app.fetch(START_PAGE)).text();
    expect(html).toContain('Example realm');
    expect(html).toContain('Run by Example Ltd.');
    expect(html).toContain('href="https://example.com/terms"');
    expect(html).toContain('href="https://example.com/privacy"');
    expect(html).not.toContain('javascript:');
    // A word longer than the line breaks rather than scroll a phone sideways.
    expect(html).toMatch(
      /<p[^>]* class="[^"]*\bwrap-anywhere\b[^"]*"[^>]*>Example realm<\/p>/
    );
    expect(html).toMatch(
      /<p[^>]* class="[^"]*\bwrap-anywhere\b[^"]*"[^>]*>Run by Example Ltd\.<\/p>/
    );
  });

  it('picks the strings of the interaction’s ui_locales first', async () => {
    const app = branded(
      {
        strings: { en: { name: 'English name' }, fr: { name: 'Nom français' } },
        darkMode: 'enabled',
        font: 'system',
      },
      { uiLocales: ['fr', 'en'] }
    );
    const html = await (await app.fetch(START_PAGE)).text();
    expect(html).toContain('Nom français');
    expect(html).not.toContain('English name');
    // In a page shown in English, the French name is marked as French.
    expect(html).toMatch(/<p[^>]* lang="fr" dir="auto"[^>]*>Nom français<\/p>/);
  });

  it('shows a logo of the realm origin, and none of another host', async () => {
    const own = branded({
      font: 'system',
      darkMode: 'enabled',
      strings: { en: { name: 'Example realm' } },
      logo: {
        light: {
          url: 'https://realm.example/brand/logo.svg',
          width: 120,
          height: 40,
        },
        dark: { url: '/brand/logo-dark.svg', width: 120, height: 40 },
      },
    });
    const html = await (await own.fetch(START_PAGE)).text();
    expect(html).toContain('src="/brand/logo.svg"');
    expect(html).toContain('src="/brand/logo-dark.svg"');
    expect(html).toContain('alt="Example realm"');

    const foreign = branded({
      font: 'system',
      darkMode: 'enabled',
      logo: {
        light: { url: 'https://cdn.example/logo.svg', width: 1, height: 1 },
      },
    });
    const foreignHtml = await (await foreign.fetch(START_PAGE)).text();
    expect(foreignHtml).not.toContain('cdn.example');
    expect(foreignHtml).not.toContain('<img');
  });

  it('links the stylesheet of the realm’s colours', async () => {
    const app = branded({
      font: 'system',
      darkMode: 'enabled',
      colors: {
        light: { primary: '#1d4ed8', background: '#ffffff' },
        dark: { primary: '#2563eb', background: '#000000' },
      },
    });
    const html = await (await app.fetch(START_PAGE)).text();
    // Its rules lead with `html`, so they win whichever stylesheet loads first.
    expect(html).toMatch(
      /<link rel="stylesheet" href="\/ui\/brand\/1d4ed8-2563eb\.css"[^>]*>/
    );

    const plain = await (
      await branded({ font: 'system', darkMode: 'enabled' }).fetch(START_PAGE)
    ).text();
    expect(plain).not.toContain('/ui/brand/');
  });

  it('keeps a realm with dark mode off light, with no switch', async () => {
    const app = branded({ font: 'system', darkMode: 'disabled' });
    const html = await (await app.fetch(START_PAGE)).text();
    expect(html).toMatch(/<html lang="en" dir="ltr" data-theme="light">/);
    expect(html).not.toContain('data-theme-switch');
    expect(html).not.toContain('data-theme-toggle');
  });
});

describe('the step-read limit', () => {
  it('counts what another site opens apart from the pages the person opens', async () => {
    const app = createTestApp((request) =>
      request.url.includes(INTERACTION_ID) ? json(200, STEP) : json(410, {})
    );
    const from = (site: string): RequestInit => ({
      headers: { 'sec-fetch-dest': 'document', 'sec-fetch-site': site },
    });
    const random = `/ui/interaction/${'A'.repeat(43)}`;
    for (let load = 0; load < 60; load += 1) {
      const site = load % 2 === 0 ? 'cross-site' : 'same-site';
      expect((await app.fetch(random, from(site), '192.0.2.1')).status).toBe(
        410
      );
    }

    // The person's own sign-in goes on: a page of the realm, and one opened by hand.
    for (const site of ['same-origin', 'none']) {
      expect(
        (await app.fetch(START_PAGE, from(site), '192.0.2.1')).status,
        site
      ).toBe(200);
    }

    // One that starts from an app now is one click away: a link to the same page.
    const refused = await app.fetch(
      START_PAGE,
      from('cross-site'),
      '192.0.2.1'
    );
    expect(refused.status).toBe(429);
    expect(refused.headers.get('retry-after')).toMatch(/^[0-9]+$/);
    const html = await refused.text();
    expect(html).toContain(`<title>${title('other-site')}</title>`);
    expect(html).toContain(`href="/ui/interaction/${INTERACTION_ID}"`);
  });

  it('stops reading for a browser that has spent its reads, and says when to retry', async () => {
    let time = 0;
    const app = createTestApp(() => json(200, STEP), {
      stepReadLimit: createStepReadLimit({
        limit: 2,
        windowMs: 60_000,
        now: () => time,
      }),
    });
    for (let read = 0; read < 2; read += 1) {
      expect((await app.fetch(START_PAGE, undefined, '192.0.2.1')).status).toBe(
        200
      );
    }
    // An id that is not an interaction id costs no read, and is not counted.
    expect(
      (await app.fetch('/ui/interaction/short', undefined, '192.0.2.1')).status
    ).toBe(410);

    time = 15_000;
    const refused = await app.fetch(START_PAGE, undefined, '192.0.2.1');
    expect(refused.status).toBe(429);
    expect(refused.headers.get('retry-after')).toBe('45');
    expect(refused.headers.get('cache-control')).toBe('no-store');
    expect(await refused.text()).toContain(
      `<title>${title('rate-limited')}</title>`
    );
    expect((await app.fetch(START_PAGE, undefined, '192.0.2.1')).status).toBe(
      429
    );
    expect(app.apiCalls).toHaveLength(2);
    // One log line for the window, however many reads it refuses.
    expect(app.logged).toEqual([
      {
        level: 'warn',
        message:
          'refused a step read: the browser has spent its step reads for now',
        fields: { traceId: TRACE_ID, client: '192.0.2.1' },
      },
    ]);

    // Another browser has reads of its own; the first has new ones a window later.
    expect((await app.fetch(START_PAGE, undefined, '192.0.2.2')).status).toBe(
      200
    );
    time = 60_000;
    expect((await app.fetch(START_PAGE, undefined, '192.0.2.1')).status).toBe(
      200
    );
  });
});

describe('the error page', () => {
  it('shows the trace id the auth server sent, as text', async () => {
    const app = createTestApp();
    const sent = '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b';
    const response = await app.fetch(
      `/ui/error?code=interaction_expired&trace_id=${sent}`
    );
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    const html = await response.text();
    expect(html).toContain(`<title>${title('ended')}</title>`);
    expect(html).toContain(sent);
    expect(html).not.toContain(TRACE_ID);
    expect(app.apiCalls).toHaveLength(0);
  });

  it('shows its own trace id when the one sent is not a trace id', async () => {
    const app = createTestApp();
    for (const sent of ['%3Cscript%3E', 'a%20b', 'x'.repeat(129), '']) {
      const html = await (await app.fetch(`/ui/error?trace_id=${sent}`)).text();
      expect(html, sent).toContain(TRACE_ID);
      // The theme script's file and the copy script's are the page's scripts.
      expect(
        html
          .replace(`<script src="${THEME_SCRIPT}"></script>`, '')
          .replace(`<script src="${COPY_SCRIPT}" defer=""></script>`, '')
      ).not.toContain('<script');
    }
  });

  it('builds no link and no redirect from its query', async () => {
    const app = createTestApp();
    const response = await app.fetch(
      '/ui/error?code=logout_finished&host=attacker.example&return_to=https%3A%2F%2Fattacker.example&redirect_uri=https%3A%2F%2Fattacker.example&result=x'
    );
    expect(response.status).toBe(200);
    expect(response.headers.get('location')).toBeNull();
    expect(await response.text()).not.toContain('attacker');
  });
});

describe('the error page’s codes (#708, #622)', () => {
  const SENT = '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b';
  const english = translatorFor('en');

  const cases: ReadonlyArray<readonly [string, CeremonyErrorKind]> = [
    ['code=interaction_expired', 'ended'],
    ['code=authorization_refused&reason=client', 'client'],
    ['code=authorization_refused&reason=request', 'invalid-request'],
    ['code=authorization_refused', 'invalid-request'],
    ['code=authorization_refused&reason=other', 'invalid-request'],
    ['code=too_many_requests', 'too-many-requests'],
    ['code=too_many_requests&reason=client', 'too-many-requests'],
    ['code=logout_refused', 'logout-refused'],
    ['code=logout_finished&signed_out=true', 'signed-out'],
    ['code=logout_finished&signed_out=true&accounts=all', 'signed-out-all'],
    ['code=logout_finished&signed_out=true&accounts=some', 'signed-out'],
    ['code=logout_finished&signed_out=false', 'signed-in'],
    ['code=logout_finished&signed_out=false&accounts=all', 'signed-in'],
    ['code=logout_finished&signed_out=false&accounts=one', 'signed-out-one'],
    ['code=logout_finished&signed_out=true&accounts=one', 'signed-out'],
    ['code=logout_finished', 'nothing-to-continue'],
    ['code=logout_finished&signed_out=maybe', 'nothing-to-continue'],
    ['code=approval_finished&result=approved', 'approval-approved'],
    ['code=approval_finished&result=denied', 'approval-denied'],
    ['code=approval_finished&result=cancelled', 'approval-cancelled'],
    ['code=approval_finished&result=refused', 'nothing-to-continue'],
    ['code=approval_finished', 'nothing-to-continue'],
    ['code=approval_refused&signed_in=true', 'approval-refused'],
    ['code=approval_refused', 'approval-refused'],
    ['code=approval_refused&signed_in=false', 'approval-sign-in'],
    // A change the person asked for on their own account (#1665).
    [
      'code=approval_finished&result=approved&operation_of=account',
      'account-approval-approved',
    ],
    [
      'code=approval_finished&result=denied&operation_of=account',
      'account-approval-denied',
    ],
    [
      'code=approval_finished&result=cancelled&operation_of=account',
      'account-approval-cancelled',
    ],
    [
      'code=approval_finished&result=other&operation_of=account',
      'nothing-to-continue',
    ],
    [
      'code=approval_refused&signed_in=true&operation_of=account',
      'account-approval-refused',
    ],
    ['code=approval_refused&operation_of=account', 'account-approval-refused'],
    [
      'code=approval_refused&signed_in=false&operation_of=account',
      'account-approval-sign-in',
    ],
    [
      'code=approval_refused&signed_in=true&operation_of=account&reason=passkey_required',
      'account-approval-no-passkey',
    ],
    [
      'code=approval_refused&signed_in=true&operation_of=account&reason=account_not_verified',
      'account-approval-not-verified',
    ],
    [
      'code=approval_refused&signed_in=true&operation_of=account&reason=other',
      'account-approval-refused',
    ],
    [
      'code=approval_refused&signed_in=true&operation_of=other',
      'approval-refused',
    ],
    [
      'code=approval_refused&signed_in=true&reason=passkey_required',
      'approval-refused',
    ],
    [
      'code=approval_finished&result=approved&operation_of=other',
      'approval-approved',
    ],
    ['code=admin_enrolment_finished&enrolled=true', 'admin-enrolled'],
    [
      'code=admin_enrolment_finished&enrolled=false',
      'admin-enrolment-cancelled',
    ],
    ['code=admin_enrolment_finished', 'nothing-to-continue'],
    ['code=admin_enrolment_finished&enrolled=yes', 'nothing-to-continue'],
    ['code=admin_enrolment_refused', 'admin-enrolment-refused'],
    ['code=device_finished&result=approved', 'device-approved'],
    ['code=device_finished&result=denied', 'device-denied'],
    ['code=device_finished&result=cancelled', 'device-cancelled'],
    ['code=device_finished&result=expired', 'device-expired'],
    ['code=device_finished&result=refused', 'device-refused'],
    ['code=device_finished&result=other', 'nothing-to-continue'],
    ['code=device_finished', 'nothing-to-continue'],
    ['code=account_finished&result=signed_in', 'account-signed-in'],
    ['code=account_finished&result=closed', 'account-closed'],
    ['code=account_finished&result=cancelled', 'account-cancelled'],
    ['code=account_finished&result=refused', 'account-refused'],
    ['code=account_finished&result=other', 'nothing-to-continue'],
    ['code=account_finished', 'nothing-to-continue'],
    ['code=no_such_code', 'nothing-to-continue'],
    ['', 'nothing-to-continue'],
  ];

  for (const [query, kind] of cases) {
    it(`shows the ${kind} page for ?${query}, with the trace id, as a 200`, async () => {
      const app = createTestApp();
      const response = await app.fetch(`/ui/error?${query}&trace_id=${SENT}`);
      expect(response.status).toBe(200);
      const html = await response.text();
      const text = errorText(english.t, kind);
      expect(html).toContain(`<title>${text.title}</title>`);
      expect(html).toContain(`<h1`);
      expect(html).toContain(text.description);
      expect(html).toContain(text.action);
      expect(html).toContain(SENT);
      expect(app.apiCalls).toHaveLength(0);
    });
  }

  it('speaks of no admin where a change to the person’s own account ended (#1665)', () => {
    const own = CEREMONY_ERROR_KINDS.filter((kind) =>
      kind.startsWith('account-approval-')
    );
    expect(own).toHaveLength(7);
    for (const kind of own)
      expect(Object.values(errorText(english.t, kind)).join(' ')).not.toMatch(
        /admin/i
      );
  });

  it('names the app a sign-out did not go back to as text, never as a link', async () => {
    const app = createTestApp();
    const html = await (
      await app.fetch(
        `/ui/error?code=logout_finished&signed_out=true&host=notes.example.com:8443`
      )
    ).text();
    expect(html).toContain(
      errorText(english.t, 'signed-out', 'notes.example.com:8443').action
    );
    expect(html).not.toContain('href="https://notes.example.com');
    expect(html).not.toMatch(/<a\s/);
    expect(html).not.toContain('<form');
  });

  it('shows no host that is not one, nor one on a page that is not the signed-out page', async () => {
    const app = createTestApp();
    for (const host of [
      'evil.example%2Fphish',
      'a%20b.example',
      '%3Cb%3Ex%3C%2Fb%3E',
      `${'a'.repeat(64)}.example`,
      'https%3A%2F%2Fevil.example',
    ]) {
      const html = await (
        await app.fetch(
          `/ui/error?code=logout_finished&signed_out=true&host=${host}`
        )
      ).text();
      expect(html, host).toContain(errorText(english.t, 'signed-out').action);
      expect(html, host).not.toContain('evil');
      expect(html, host).not.toContain('<b>');
    }
    for (const query of [
      'code=logout_finished&signed_out=false',
      'code=logout_refused',
    ]) {
      const html = await (
        await app.fetch(`/ui/error?${query}&host=notes.example.com`)
      ).text();
      expect(html, query).not.toContain('notes.example.com');
    }
  });

  it('holds no stack, no SQL, no secret and no raw error text, whatever the query says', async () => {
    const app = createTestApp();
    const hostile = encodeURIComponent(
      'Error: at Object.<anonymous> (/app/x.js:1:1) SELECT * FROM users; client_secret=s3cr3t'
    );
    for (const name of [
      'code',
      'reason',
      'signed_out',
      'accounts',
      'error',
      'error_description',
    ]) {
      const html = await (
        await app.fetch(
          `/ui/error?code=logout_finished&signed_out=true&${name}=${hostile}`
        )
      ).text();
      for (const leak of [
        'at Object',
        'SELECT',
        's3cr3t',
        'client_secret',
        '/app/x.js',
      ]) {
        expect(html, `${name}: ${leak}`).not.toContain(leak);
      }
    }
  });
});

describe('a path no route matches', () => {
  it('gets a 404 page with the trace id', async () => {
    const app = createTestApp();
    const response = await app.fetch('/ui/somewhere/else');
    expect(response.status).toBe(404);
    expect(response.headers.get('cache-control')).toBe('no-store');
    const html = await response.text();
    expect(html).toContain(`<title>${title('not-found')}</title>`);
    expect(html).toContain(TRACE_ID);
  });
});

describe('the page’s language', () => {
  const PSEUDO = { locales: ['en', PSEUDO_LOCALE] };
  const pseudoTitle = (kind: CeremonyErrorKind) =>
    errorTitle(translatorFor(PSEUDO_LOCALE), kind);

  it('falls back to English for a language that is not installed, and says so in lang', async () => {
    const app = createTestApp(() => json(200, STEP));
    const response = await app.fetch(START_PAGE, {
      headers: { 'accept-language': 'de' },
    });
    expect(response.status).toBe(200);
    const html = await response.text();
    expect(
      html.startsWith(
        '<!DOCTYPE html><html lang="en" dir="ltr" data-theme-switch="">'
      )
    ).toBe(true);
    expect(html).toContain('<title>Sign in</title>');
  });

  it('shows the first installed language of Accept-Language, in every text of the page', async () => {
    const app = createTestApp(() => json(200, STEP), PSEUDO);
    const html = await (
      await app.fetch(START_PAGE, {
        headers: { 'accept-language': 'de-DE, en-XA;q=0.8, en;q=0.5' },
      })
    ).text();
    const pseudo = translatorFor(PSEUDO_LOCALE);
    expect(
      html.startsWith(
        '<!DOCTYPE html><html lang="en-XA" dir="ltr" data-theme-switch="">'
      )
    ).toBe(true);
    expect(html).toContain(`<title>${pseudo.t('ceremony.title')}</title>`);
    expect(html).toContain(pseudo.t('ceremony.shell.dark-mode'));
    // No English sentence is left: each came from the catalog.
    expect(html).not.toContain('Sign in');
    expect(html).not.toContain('Dark mode');
  });

  it('shows the step a page has no screen for as a value, not as text of the catalog', async () => {
    const app = createTestApp(
      () => json(200, { ...STEP, step: 'urn:qauth:ia:identifier:v1-rc.0' }),
      PSEUDO
    );
    const html = await (
      await app.fetch(START_PAGE, {
        headers: { 'accept-language': PSEUDO_LOCALE },
      })
    ).text();
    const pseudo = translatorFor(PSEUDO_LOCALE);
    expect(html).toContain(`<title>${pseudoTitle('unknown-step')}</title>`);
    expect(html).toContain(
      pseudo.t('ceremony.error.unknown-step.detail', { step: 'identifier' })
    );
    expect(html).toContain('identifier');
  });

  it('shows the error pages in it, those the handler answers itself included', async () => {
    const app = createTestApp(() => json(410, {}), PSEUDO);
    const headers = { 'accept-language': PSEUDO_LOCALE };
    for (const [path, init, kind] of [
      [START_PAGE, { headers }, 'ended'],
      ['/ui/error', { headers }, 'nothing-to-continue'],
      ['/ui/somewhere/else', { headers }, 'not-found'],
      ['/ui/_serverFn/x', { headers }, 'not-found'],
      [
        START_PAGE,
        { headers: { ...headers, cookie: '__Host-qauth_session=x' } },
        'qauth-cookie',
      ],
    ] as const) {
      const html = await (await app.fetch(path, init)).text();
      expect(html, path).toContain(
        '<html lang="en-XA" dir="ltr" data-theme-switch="">'
      );
      expect(html, path).toContain(`<title>${pseudoTitle(kind)}</title>`);
      expect(html, path).toContain(TRACE_ID);
    }
  });

  it('is English for the test locale while the app has not installed it', async () => {
    const app = createTestApp(() => json(200, STEP));
    const html = await (
      await app.fetch(START_PAGE, {
        headers: { 'accept-language': PSEUDO_LOCALE },
      })
    ).text();
    expect(
      html.startsWith(
        '<!DOCTYPE html><html lang="en" dir="ltr" data-theme-switch="">'
      )
    ).toBe(true);
  });

  it('shows the language the person chose for the interaction, whatever Accept-Language says (#1365)', async () => {
    const app = createTestApp(
      () => json(200, { ...STEP, chosenLocale: PSEUDO_LOCALE }),
      PSEUDO
    );
    const pseudo = translatorFor(PSEUDO_LOCALE);
    for (const acceptLanguage of [undefined, 'en', 'de-DE, en;q=0.5']) {
      const html = await (
        await app.fetch(START_PAGE, {
          headers:
            acceptLanguage === undefined
              ? {}
              : { 'accept-language': acceptLanguage },
        })
      ).text();
      expect(
        html.startsWith(
          '<!DOCTYPE html><html lang="en-XA" dir="ltr" data-theme-switch="">'
        ),
        acceptLanguage
      ).toBe(true);
      expect(html).toContain(`<title>${pseudo.t('ceremony.title')}</title>`);
      expect(html).toContain(pseudo.t('ceremony.shell.dark-mode'));
      expect(html).not.toContain('Dark mode');
    }
  });

  it('shows the choice of English over an Accept-Language of the test locale (#1365)', async () => {
    const app = createTestApp(
      () => json(200, { ...STEP, chosenLocale: 'en' }),
      PSEUDO
    );
    const html = await (
      await app.fetch(START_PAGE, {
        headers: { 'accept-language': PSEUDO_LOCALE },
      })
    ).text();
    expect(
      html.startsWith(
        '<!DOCTYPE html><html lang="en" dir="ltr" data-theme-switch="">'
      )
    ).toBe(true);
    expect(html).toContain('<title>Sign in</title>');
  });

  it('falls back as before for a choice the app has no locale for (#1365)', async () => {
    for (const chosenLocale of ['ja', 'zh-Hant-TW']) {
      const app = createTestApp(
        () => json(200, { ...STEP, chosenLocale }),
        PSEUDO
      );
      const fromHeader = await (
        await app.fetch(START_PAGE, {
          headers: { 'accept-language': PSEUDO_LOCALE },
        })
      ).text();
      expect(fromHeader, chosenLocale).toContain(
        '<html lang="en-XA" dir="ltr"'
      );
      const english = await (await app.fetch(START_PAGE)).text();
      expect(english, chosenLocale).toContain('<html lang="en" dir="ltr"');
    }
    // The test locale chosen, where the app has not installed it: English.
    const app = createTestApp(() =>
      json(200, { ...STEP, chosenLocale: PSEUDO_LOCALE })
    );
    const html = await (await app.fetch(START_PAGE)).text();
    expect(html).toContain('<html lang="en" dir="ltr"');
  });

  it('draws the picker as a form that posts each installed language with the step’s CSRF value (#1365)', async () => {
    const app = createTestApp(
      () => json(200, { ...STEP, chosenLocale: PSEUDO_LOCALE }),
      PSEUDO
    );
    const html = await (await app.fetch(START_PAGE)).text();
    const forms = [...html.matchAll(/<form [^>]*>/g)].map(([tag]) => tag);
    const picker = forms.find((tag) =>
      tag.includes(`/${INTERACTION_ID}/locale"`)
    );
    expect(picker).toBeDefined();
    expect(picker).toContain('method="post"');
    expect(picker).toContain('encType="application/x-www-form-urlencoded"');
    expect(picker).toContain(
      `action="/interaction/v1-rc.0/${INTERACTION_ID}/locale"`
    );
    const pickerHtml = html.slice(html.indexOf(picker as string));
    const body = pickerHtml.slice(0, pickerHtml.indexOf('</form>'));
    expect(body).toContain(
      '<input type="hidden" name="csrf" value="csrf-value"/>'
    );
    expect(body.match(/<button [^>]*type="submit"/g)).toHaveLength(2);
    expect(body).toMatch(/<button [^>]*value="en"[^>]*lang="en"/);
    expect(body).toMatch(
      /<button [^>]*value="en-XA"[^>]*lang="en-XA"[^>]*aria-current="true"/
    );
    expect(body.match(/name="locale"/g)).toHaveLength(2);
  });

  it('draws no picker on the page of a new set of recovery codes, which shows them once (#1365)', async () => {
    const app = createTestApp(
      () =>
        json(200, {
          ...STEP,
          step: 'urn:qauth:ia:recovery_codes:v1-rc.0',
          params: { 'urn:qauth:ia:recovery_codes:v1-rc.0': { shown: false } },
        }),
      PSEUDO
    );
    const html = await (await app.fetch(START_PAGE)).text();
    // The step's screen is drawn, in its shell, without the picker.
    expect(html).toContain('data-step="recovery_codes"');
    expect(html).toContain(`/interaction/v1-rc.0/${INTERACTION_ID}/answer`);
    expect(html).not.toContain('/locale"');
    expect(html).not.toContain('name="locale"');
  });

  it('draws no picker and no form for it while one locale is installed (#1365)', async () => {
    const app = createTestApp(() => json(200, { ...STEP, chosenLocale: 'en' }));
    const html = await (await app.fetch(START_PAGE)).text();
    expect(html).not.toContain('/locale"');
    expect(html).not.toContain('name="locale"');
    expect(html.match(/<form /g)).toHaveLength(1);
  });

  it('draws no picker on an error page, which has no interaction to keep a choice on (#1365)', async () => {
    const app = createTestApp(() => json(410, {}), PSEUDO);
    for (const path of [START_PAGE, '/ui/error', '/ui/somewhere/else']) {
      const html = await (await app.fetch(path)).text();
      expect(html, path).not.toContain('/locale"');
      expect(html, path).not.toContain('name="locale"');
    }
  });

  it('takes no cookie and no query parameter into account', async () => {
    const app = createTestApp(() => json(200, STEP), PSEUDO);
    const plain = await (await app.fetch(START_PAGE)).text();
    const chosen = await (
      await app.fetch(
        `${START_PAGE}?lang=en-XA&locale=en-XA&ui_locales=en-XA`,
        {
          headers: { cookie: 'lang=en-XA; locale=en-XA; NEXT_LOCALE=en-XA' },
        }
      )
    ).text();
    expect(chosen).toBe(plain);
    for (const query of ['?lang=en-XA', '?locale=en-XA', '?ui_locales=en-XA']) {
      expect(
        await (await app.fetch(`${START_PAGE}${query}`)).text(),
        query
      ).toBe(plain);
    }
    expect(
      plain.startsWith(
        '<!DOCTYPE html><html lang="en" dir="ltr" data-theme-switch="">'
      )
    ).toBe(true);
  });
});
