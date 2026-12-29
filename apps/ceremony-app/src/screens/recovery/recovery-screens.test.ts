import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  createTestApp,
  INTERACTION_ID,
  json,
  TRACE_ID,
} from '../../testing/render';
import type { ScreenProps } from '../registry';
import { TryAnotherWay } from '../sign-in/another-way';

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
const DOWNLOAD = `/interaction/v1-rc.0/${INTERACTION_ID}/recovery-codes`;
const CSRF = 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0';
const urn = (name: string) => `urn:qauth:ia:${name}:v1-rc.0`;
const RECOVERY_CODE = urn('recovery_code');
const RECOVERY_CODES = urn('recovery_codes');
/** What a code looks like: no page may carry one but in the format line's example. */
const A_CODE = /[a-z2-7]{4}-[a-z2-7]{4}-[a-z2-7]{4}-[a-z2-7]{4}/g;

/** A step read at `step`, as the Interaction API answers it. */
function read(step: string, extra: Record<string, unknown> = {}) {
  return {
    step,
    alternatives: [],
    params: {},
    csrf: CSRF,
    brand: {},
    expiresAt: '2030-01-01T00:00:00Z',
    ...extra,
  };
}

/** The `recovery_codes` step's read, its set shown already or not. */
const codesRead = (shown = false) =>
  read(RECOVERY_CODES, {
    params: {
      [RECOVERY_CODES]: { count: 10, ...(shown ? { shown: true } : {}) },
    },
  });

async function page(body: unknown): Promise<string> {
  const app = createTestApp(() => json(200, body));
  const response = await app.fetch(START_PAGE);
  expect(response.status).toBe(200);
  expect(response.headers.get('cache-control')).toBe('no-store');
  return response.text();
}

/** The one element of `html` that `pattern` matches. */
function only(html: string, pattern: RegExp): string {
  const found =
    html.match(new RegExp(pattern.source, `${pattern.flags}g`)) ?? [];
  expect(found).toHaveLength(1);
  return found[0] as string;
}

/** Whether the element `marker` opens is drawn hidden. */
const hiddenAt = (html: string, marker: RegExp) =>
  /\shidden=""/.test(only(html, marker));

afterEach(() => {
  vi.unstubAllEnvs();
});

describe('"use a recovery code" (#650)', () => {
  it('asks for one code in one field with its format, in a form that works without JavaScript', async () => {
    const html = await page(
      read(RECOVERY_CODE, { alternatives: [urn('identifier')] })
    );
    expect(html).toContain('data-step="recovery_code"');
    expect(html).toMatch(/<h1[^>]*>Use a recovery code<\/h1>/);
    const field = only(html, /<input[^>]*name="recovery_code"[^>]*>/);
    expect(field).toContain('type="text"');
    expect(field).toMatch(/autoComplete="off"/i);
    expect(field).toMatch(/autoCapitalize="none"/i);
    expect(field).toMatch(/spellCheck="false"/i);
    expect(field).toMatch(/maxLength="39"/i);
    expect(field).toContain('required=""');
    expect(field).toContain('aria-describedby="recovery-code-format"');
    expect(field).not.toContain('aria-invalid="true"');
    expect(
      only(html, /<p id="recovery-code-format"[^>]*>[^<]*<\/p>/)
    ).toContain(
      'It looks like k7qd-2mvw-x4ra-p6tn: four groups of four letters and digits. Capitals, spaces and dashes do not matter.'
    );
    // What using it does, before it is sent.
    expect(html).toContain(
      'this one stops working when you use it. If your account has an email'
    );
    // The step after the code says the rest (ceremony.notice.recovery-code-used).
    expect(html).not.toContain('you may be asked to set up a new one');
    // A plain form post with the step's CSRF value, which the sign-in script sends as JSON.
    const forms = [...html.matchAll(/<form[^>]*>.*?<\/form>/gs)].map(
      ([form]) => form
    );
    const answer = forms.filter((form) =>
      form.includes(`value="${RECOVERY_CODE}"`)
    );
    expect(answer).toHaveLength(1);
    expect(answer[0]).toContain(`action="${ANSWER}"`);
    expect(answer[0]).toContain('method="post"');
    expect(answer[0]).toContain('data-answer=""');
    expect(answer[0]).toContain(`name="csrf" value="${CSRF}"`);
    expect(answer[0]).toContain('data-answer-alert="429"');
    // "Not you? Sign out", and the account line the script fills in.
    expect(
      forms.some((form) => form.includes(`value="${urn('identifier')}"`))
    ).toBe(true);
    expect(hiddenAt(html, /<p[^>]*data-personal-line=""[^>]*>/)).toBe(true);
    expect(html).toContain(
      '<script src="/ui/assets/sign-in-S1gN1nHa.js" defer=""></script>'
    );
    expect(html).not.toContain('recovery-codes-R3c0v3ry');
  });

  it('offers "Use another account" beside "Not you?" on a sign-in asked for again (#658)', async () => {
    const switches = (html: string) =>
      [...html.matchAll(/<form[^>]*>.*?<\/form>/gs)]
        .map(([form]) => form)
        .filter((form) => form.includes(`value="${urn('add_account')}"`));
    const again = await page(
      read(RECOVERY_CODE, {
        alternatives: [urn('identifier'), urn('add_account')],
      })
    );
    expect(switches(again)).toHaveLength(1);
    expect(switches(again)[0]).toContain('>Use another account</button>');
    expect(
      switches(
        await page(read(RECOVERY_CODE, { alternatives: [urn('identifier')] }))
      )
    ).toEqual([]);
  });

  it('says a refused code did not work, with the trace id, the same for every reason', async () => {
    const html = await page(
      read(RECOVERY_CODE, { error: 'invalid_credentials', trace_id: TRACE_ID })
    );
    const alert = only(
      html,
      /<div[^>]*id="recovery-code-error"[^>]*>.*?<\/div>/s
    );
    expect(alert).toContain(
      'That code did not work. Check it, or try another of your codes.'
    );
    expect(alert).toContain(TRACE_ID);
    expect(alert).not.toMatch(/left|remaining|used/);
    const field = only(html, /<input[^>]*name="recovery_code"[^>]*>/);
    expect(field).toContain('aria-invalid="true"');
    expect(field).toContain(
      'aria-describedby="recovery-code-format recovery-code-error"'
    );
  });

  it('is a way under "Try another way", beside the address step and a second factor', () => {
    const anotherWay = (at: string) =>
      renderToStaticMarkup(
        createElement(TryAnotherWay, {
          interactionId: INTERACTION_ID,
          interaction: read(at, {
            alternatives: [urn('password'), RECOVERY_CODE],
          }) as unknown as ScreenProps['interaction'],
        })
      );
    // Beside the sign-in's first step, where the code finds an account with no address (#655),
    // and beside a TOTP code's step, the way its screen (#654) draws it.
    for (const at of [urn('identifier'), urn('totp')]) {
      const html = anotherWay(at);
      const item = only(html, /<li data-method="recovery_code">.*?<\/li>/s);
      expect(item).toContain('Use a recovery code');
      expect(item).toContain('id="another-way-recovery_code-recovery-code"');
      expect(item).toContain(
        'aria-describedby="another-way-recovery_code-recovery-code-format"'
      );
      expect(item).toContain(`name="type" value="${RECOVERY_CODE}"`);
      expect(item).toContain(`action="${ANSWER}"`);
    }
    // The password needs the address first, so the address step does not list it.
    expect(anotherWay(urn('identifier'))).not.toContain(
      'data-method="password"'
    );
  });
});

describe('"save your recovery codes" (#650)', () => {
  it('draws an empty list for the script, a download that needs no script, and the confirmation', async () => {
    const html = await page(codesRead());
    expect(html).toContain('data-step="recovery_codes"');
    expect(html).toContain('<title>Save your recovery codes</title>');
    expect(html).toMatch(/<h1[^>]*>Save your recovery codes<\/h1>/);
    expect(html).toContain('They are shown only once');
    // No code is on the page: the server never reads them.
    expect(html.match(A_CODE)).toBeNull();
    expect(only(html, /<ol[^>]*data-codes=""[^>]*>/)).toContain(
      'aria-label="Your recovery codes"'
    );
    expect(html).toMatch(/<ol[^>]*data-codes=""[^>]*><\/ol>/);
    expect(hiddenAt(html, /<div[^>]*data-print-area=""[^>]*>/)).toBe(true);
    // Copy and print need the script; the download is a plain link to the API.
    expect(hiddenAt(html, /<button[^>]*data-copy-codes=""[^>]*>/)).toBe(true);
    expect(hiddenAt(html, /<button[^>]*data-print-codes=""[^>]*>/)).toBe(true);
    const link = only(html, /<a[^>]*data-download-codes=""[^>]*>[^<]*<\/a>/);
    expect(link).toContain(`href="${DOWNLOAD}"`);
    expect(link).toContain('download="recovery-codes.txt"');
    expect(link).toContain('Download the codes');
    // The confirmation: required, in the one form, and nothing skips it.
    const forms = [...html.matchAll(/<form[^>]*>.*?<\/form>/gs)].map(
      ([form]) => form
    );
    const answer = forms.filter((form) => form.includes(`action="${ANSWER}"`));
    expect(answer).toHaveLength(1);
    expect(answer[0]).toContain(`name="type" value="${RECOVERY_CODES}"`);
    expect(answer[0]).toContain(`name="csrf" value="${CSRF}"`);
    const box = only(answer[0] ?? '', /<input[^>]*type="checkbox"[^>]*>/);
    expect(box).toContain('name="acknowledged"');
    expect(box).toContain('value="true"');
    expect(box).toMatch(/\srequired(?:="")?[\s/>]/);
    expect(answer[0]?.match(/<button/g)).toHaveLength(1);
    expect(html).not.toMatch(/skip|later/i);
    // What a set already shown says, and "Cancel sign-in", wait hidden for the script.
    const shown = html.match(/<div[^>]*data-codes-shown=""[^>]*>/g) ?? [];
    expect(shown).toHaveLength(2);
    for (const part of shown) expect(part).toContain('hidden=""');
    expect(html).toContain(`action="${CANCEL}"`);
    // Its own script, never the sign-in script, whose personal read would take the codes.
    expect(html).toContain(
      '<script src="/ui/assets/recovery-codes-R3c0v3ry.js" defer=""></script>'
    );
    expect(html).not.toContain('sign-in-S1gN1nHa');
  });

  it('says the codes were shown once a read took them, with no list, no download and the confirmation', async () => {
    const html = await page(codesRead(true));
    expect(html).not.toContain('data-codes=""');
    expect(html).not.toContain('data-download-codes');
    expect(html).not.toContain(DOWNLOAD);
    expect(html).toContain(
      'Your codes were already shown once, and are not shown again.'
    );
    for (const shown of html.match(/<div[^>]*data-codes-shown=""[^>]*>/g) ??
      []) {
      expect(shown).not.toContain('hidden');
    }
    const forms = [...html.matchAll(/<form[^>]*>.*?<\/form>/gs)].map(
      ([form]) => form
    );
    expect(
      forms.filter((form) => form.includes(`action="${ANSWER}"`))[0]
    ).toContain('name="acknowledged"');
    const cancel = forms.filter((form) => form.includes(`action="${CANCEL}"`));
    expect(cancel).toHaveLength(1);
    expect(cancel[0]).toContain(`name="csrf" value="${CSRF}"`);
    expect(cancel[0]).toContain('Cancel sign-in');
  });
});

describe('the notice of a recovery code used (#650)', () => {
  it('is never held on the code’s own page, which comes before any code', async () => {
    const html = await page(read(RECOVERY_CODE));
    expect(html).not.toContain('data-notice');
    expect(html).not.toContain('You used a recovery code');
  });

  it('shows above any step the read carries it on, and is not held where the sign-in script is not loaded', async () => {
    const shown = await page({ ...codesRead(), notice: 'recovery_code_used' });
    expect(shown.indexOf('You used a recovery code')).toBeLessThan(
      shown.indexOf('<h1')
    );
    const none = await page(codesRead());
    expect(none).not.toContain('data-notice');
    expect(none).not.toContain('You used a recovery code');
  });
});
