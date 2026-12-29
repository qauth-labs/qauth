import { afterEach, describe, expect, it, vi } from 'vitest';

import { createTestApp, INTERACTION_ID, json } from '../../testing/render';

// The pages render the app's own screens: no registry mock here.
vi.mock('../../enhance/scripts', () => ({
  THEME_SCRIPT_URL: '/ui/assets/theme-T3sTHa5h.js',
  SIGN_IN_SCRIPT_URL: '/ui/assets/sign-in-S1gN1nHa.js',
  PROFILE_SCRIPT_URL: '/ui/assets/profile-Pr0f1l3H.js',
  COPY_SCRIPT_URL: '/ui/assets/copy-C0pYsCr1.js',
}));

const START_PAGE = `/ui/interaction/${INTERACTION_ID}`;
const ANSWER = `/interaction/v1-rc.0/${INTERACTION_ID}/answer`;
const CANCEL = `/interaction/v1-rc.0/${INTERACTION_ID}/cancel`;
const PROFILE = 'urn:qauth:ia:profile:v1-rc.0';

const DEPARTMENT = {
  name: 'department',
  label: 'Department',
  help: 'The team you work in.',
  type: 'choice',
  required: true,
  options: [
    { value: 'sales', label: 'Sales & support' },
    { value: 'ops', label: 'Operations' },
  ],
};
const NICKNAME = {
  name: 'nickname',
  label: 'Nickname',
  type: 'text',
  required: false,
  min_length: 2,
  max_length: 40,
};
const BIRTHDAY = {
  name: 'birthday',
  label: 'Birthday',
  type: 'date',
  required: false,
  min: '1900-01-01',
  max: '2010-12-31',
};
const SITE = {
  name: 'site',
  label: 'Site',
  type: 'text',
  required: false,
  format: 'url',
};

function profileRead(
  params: Record<string, unknown>,
  extra: Record<string, unknown> = {}
) {
  return {
    step: PROFILE,
    alternatives: [],
    params: {
      [PROFILE]: {
        purpose: 'sign_up',
        fields: [DEPARTMENT, NICKNAME, BIRTHDAY, SITE],
        ...params,
      },
    },
    csrf: 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0',
    brand: {},
    expiresAt: '2030-01-01T00:00:00Z',
    ...extra,
  };
}

async function page(body: unknown): Promise<string> {
  const app = createTestApp(() => json(200, body));
  const response = await app.fetch(START_PAGE);
  expect(response.status).toBe(200);
  expect(app.logged).toEqual([]);
  return response.text();
}

/** The opening tag of the control named `values.<name>`. */
const control = (html: string, name: string) =>
  new RegExp(`<(?:input|select)[^>]*name="values\\.${name}"[^>]*>`).exec(
    html
  )?.[0] ?? '';

afterEach(() => {
  vi.restoreAllMocks();
});

describe('the profile page (#1506)', () => {
  it('asks for each field as its type says, in one plain form that answers the step', async () => {
    const html = await page(profileRead({}));

    expect(html).toContain('<title>Your details</title>');
    expect(html).toContain(
      'Your account is created. Add your details to finish.'
    );
    expect(
      [...html.matchAll(/<form[^>]*action="([^"]+)"/g)].map(
        ([, action]) => action
      )
    ).toEqual(expect.arrayContaining([ANSWER, CANCEL]));
    expect(html).toContain(`name="type" value="${PROFILE}"`);
    // A form the page's script has not marked posts as a plain HTML form.
    expect(html).toMatch(/<form[^>]*data-profile=""/);
    expect(html).not.toMatch(/<form[^>]*data-answer=""/);

    expect(control(html, 'department')).toMatch(/^<select/);
    expect(control(html, 'department')).toContain('required=""');
    expect(html).toContain('<option value="" selected="">Choose one</option>');
    expect(html).toContain(
      '<option value="sales">Sales &amp; support</option>'
    );
    expect(html).toContain('The team you work in.');
    expect(control(html, 'nickname')).toContain('type="text"');
    expect(control(html, 'nickname')).not.toContain('required');
    expect(html).toContain('Nickname (optional)</label>');
    expect(html).toContain('2 to 40 characters.');
    expect(control(html, 'birthday')).toContain('type="date"');
    expect(control(html, 'birthday')).toContain(
      'min="1900-01-01" max="2010-12-31"'
    );
    expect(control(html, 'site')).toContain('inputMode="url"');
  });

  it('names the profile script before the sign-in script, which sends its answer', async () => {
    const html = await page(profileRead({}));
    const scripts = [...html.matchAll(/<script[^>]*src="([^"]+)"/g)].map(
      ([, src]) => src
    );
    expect(scripts.filter((src) => !src?.includes('theme-'))).toEqual([
      '/ui/assets/profile-Pr0f1l3H.js',
      '/ui/assets/sign-in-S1gN1nHa.js',
    ]);
  });

  it.each([
    [
      'first_upstream',
      'Check the details the other service sent',
      'the details the other service',
    ],
    [
      'requested',
      'Your administrator asked you to check your details',
      'keeps what it has',
    ],
    ['missing', 'Your account needs a few more details', 'keeps what it has'],
  ])(
    'says why it asks for %s, and what it cannot show without JavaScript',
    async (...row) => {
      const [purpose, lead, note] = row;
      const html = await page(profileRead({ purpose }));
      expect(html).toContain(lead);
      expect(/<noscript>([\s\S]*?)<\/noscript>/.exec(html)?.[1]).toContain(
        note
      );
      // Only a new account is known to have no value: elsewhere the server says what is missing.
      const required = control(html, 'department');
      if (purpose === 'first_upstream')
        expect(required).toContain('required=""');
      else expect(required).toContain('aria-required="true"');
    }
  );

  it('marks each refused field with why, and names one it does not show', async () => {
    const html = await page(
      profileRead(
        {
          purpose: 'missing',
          rejected: [
            { field: 'department', code: 'required' },
            { field: 'nickname', code: 'too_short' },
            { field: 'birthday', code: 'not_allowed' },
            { field: 'site', code: 'invalid_format' },
            { field: 'badge', code: 'read_only' },
          ],
        },
        {
          error: 'profile_rejected',
          trace_id: '4bf92f3577b34da6a3ce929d0e0e4736',
        }
      )
    );
    expect(html).toContain('Some details need another look');
    expect(html).toContain('Nothing was saved.');
    expect(html).toContain('badge: this page no longer asks for it.');
    expect(html).toContain('4bf92f3577b34da6a3ce929d0e0e4736');
    expect(control(html, 'department')).toContain(
      'aria-describedby="profile-department-error profile-department-help"'
    );
    expect(control(html, 'department')).toContain('aria-invalid="true"');
    expect(html).toContain('Choose one of the entries in the list.');
    expect(html).toContain('Use at least 2 characters.');
    expect(html).toContain(
      'Choose a day from January 1, 1900 to December 31, 2010.'
    );
    expect(html).toContain(
      'Enter a web address that starts with http:// or https://.'
    );
  });

  it('shows a page to go on from when the realm took its last field away', async () => {
    const html = await page(profileRead({ fields: [] }));
    expect(html).toContain('Continue</button>');
    expect(html).not.toContain('name="values.');
  });
});
