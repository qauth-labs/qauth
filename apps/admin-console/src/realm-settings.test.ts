import { SECURITY_HEADERS } from '@qauth-labs/shared-admin-settings';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import { OPERATOR_REALM_ID, TENANT_REALM_ID } from './testing/fake-operator-realm';
import { readPage } from './testing/page-code';
import { CONSOLE_ORIGIN, NONCE } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * THE REALM SETTINGS SCREENS (#695), signed in to the fake operator realm:
 * each page as the server renders it, every setting with its explanation and
 * docs link, and each kind of change through the step-up function as the
 * pages run it: the admin API's preview, then the save. A change that tightens
 * a setting, and every brand and localization change, is a write that saves
 * at once; a loosening, any mail change and a shorter retention wait for the
 * admin's passkey. The SMTP password is sealed first and never shown.
 */

vi.mock('./styles/stylesheet', () => ({ STYLESHEET_URL: '/assets/app-T3sTHa5h.css' }));

const en = translatorFor('en');

/** The session cookie's name: `__Host-` on an https origin. */
const SESSION_COOKIE = '__Host-qauth-session';

/** `text` as the server renderer writes it into a page. */
const escaped = (text: string) =>
  text.replaceAll('&', '&amp;').replaceAll("'", '&#x27;').replaceAll('"', '&quot;');

/** The settings pages, their navigation names and the settings each renders. */
const PAGES = [
  {
    path: '/settings/login',
    title: en.t('admin.login.title'),
    nav: en.t('admin.nav.settings-login'),
    settings: ['accounts.allowSignUp', 'accounts.requireVerifiedAccount'],
  },
  {
    path: '/settings/sessions',
    title: en.t('admin.sessions.title'),
    nav: en.t('admin.nav.settings-sessions'),
    settings: [
      'sessions.maxLifespanSeconds',
      'sessions.idleTimeoutSeconds',
      'tokens.accessTokenLifespanSeconds',
      'tokens.developmentAccessTokenLifespanSeconds',
      'tokens.refreshTokenLifespanSeconds',
      'tokens.adminAccessTokenLifespanSeconds',
    ],
  },
  {
    path: '/settings/email',
    title: en.t('admin.email.title'),
    nav: en.t('admin.nav.settings-email'),
    settings: [
      'mail.provider',
      'mail.fromAddress',
      'mail.fromName',
      'mail.smtp.host',
      'mail.smtp.port',
      'mail.smtp.secure',
      'mail.smtp.user',
      'mail.smtp.password',
    ],
  },
  {
    path: '/settings/retention',
    title: en.t('admin.retention.title'),
    nav: en.t('admin.nav.settings-retention'),
    settings: ['retention.userEventDays', 'retention.adminEventDays'],
  },
  {
    path: '/settings/brand',
    title: en.t('admin.brand.title'),
    nav: en.t('admin.nav.settings-brand'),
    settings: [
      'brand.colors.light',
      'brand.colors.dark',
      'brand.font',
      'brand.darkMode',
      'brand.links.terms',
      'brand.links.privacy',
      'brand.links.help',
      'brand.strings',
    ],
  },
  {
    path: '/settings/localization',
    title: en.t('admin.localization.title'),
    nav: en.t('admin.nav.settings-localization'),
    settings: ['localization.overrides'],
  },
] as const;

async function signedIn(options: Parameters<typeof createSignedInApp>[0] = {}) {
  const setup = await createSignedInApp(options);
  await setup.browser.signIn();
  const csrf = csrfValue(TEST_SESSION_SECRET, setup.browser.cookies.get(SESSION_COOKIE) ?? '');
  const post = async (body: Record<string, unknown>) => {
    const response = await setup.browser.fetch('/actions/step-up', {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({ csrf, returnTo: '/settings/sessions', ...body }),
    });
    return (await response.json()) as Record<string, unknown>;
  };
  const request = (body: unknown, headers?: Record<string, string>) => ({
    path: { realmId: OPERATOR_REALM_ID },
    body,
    ...(headers === undefined ? {} : { headers }),
  });
  /** The preview of `body`, as a page asks for it. */
  const preview = async (body: unknown) => {
    const answer = await post({
      action: 'preview',
      operation: 'realms.policies.update',
      request: request(body),
    });
    expect(answer['kind'], JSON.stringify(answer)).toBe('preview');
    return answer['preview'] as {
      etag: string;
      class: string;
      approvalRequired: boolean;
      changes: Record<string, unknown>[];
    };
  };
  /** Save `body` at the ETag its preview read, as Save starts it. */
  const save = async (body: unknown) => {
    const { etag } = await preview(body);
    return post({
      action: 'start',
      operation: 'realms.policies.update',
      request: request(body, { 'if-match': etag }),
    });
  };
  /** Approve a started save's approval as the approval page would, and run it. */
  const approve = async (started: Record<string, unknown>) => {
    expect(started['kind'], JSON.stringify(started)).toBe('approval');
    const approvalId = (started['approval'] as { approvalId: string }).approvalId;
    setup.realm.decide(approvalId, 'approved');
    return post({ action: 'continue', approvalId });
  };
  const page = async (path: string) => (await setup.browser.fetch(path)).text();
  return { ...setup, post, preview, save, approve, page };
}

/** Whether the page marks the setting at `path` as differing from its default. */
const notDefault = (html: string, path: string) =>
  new RegExp(`data-setting="${path.replaceAll('.', '\\.')}" data-not-default=""`).test(html);

describe('the realm settings pages', () => {
  it('each show their settings, each with its explanation and docs link, under its own navigation entry', async () => {
    const { page } = await signedIn();
    for (const entry of PAGES) {
      const html = await page(entry.path);
      expect(html, entry.path).toContain(`<title>${escaped(entry.title)} · Admin console</title>`);
      expect(html, entry.path).toMatch(
        new RegExp(`<a href="${entry.path}" aria-current="page">${escaped(entry.nav)}</a>`)
      );
      for (const setting of entry.settings) {
        expect(html, setting).toContain(`data-setting="${setting}"`);
        // A realm at its defaults: nothing is marked.
        expect(notDefault(html, setting), setting).toBe(false);
      }
      expect(html, entry.path).toContain('href="https://docs.qauth.dev/reference/realm-policies/#');
    }
  });

  it('say that refresh-token rotation is always on, and is no setting', async () => {
    const { page } = await signedIn();
    const html = await page('/settings/sessions');
    expect(html).toContain('data-rotation="always"');
    expect(html).toContain(escaped(en.t('admin.sessions.rotation')));
  });

  it('say every mail change asks for the passkey, and show the SMTP password only as set or not', async () => {
    const { page } = await signedIn();
    const html = await page('/settings/email');
    expect(html).toContain(escaped(en.t('admin.email.security')));
    expect(html).toMatch(/type="password"[^>]*autoComplete="new-password"|type="password"/);
    expect(html).toContain(
      en.t('ui.setting-row.secret', { state: en.t('ui.secret-value.not-set') })
    );
  });

  it('list every security header read-only, with what it does and the docs section', async () => {
    const { page } = await signedIn();
    const html = await page('/settings/security-headers');
    expect(html).toContain(
      `<title>${escaped(en.t('admin.security-headers.title'))} · Admin console</title>`
    );
    for (const header of SECURITY_HEADERS.headers) {
      expect(html, header.name).toContain(`data-header="${header.name}"`);
    }
    expect(html).toContain(
      'href="https://docs.qauth.dev/operate/browser-security/#response-security-headers-issue-113"'
    );
    expect(html).toContain('SECURITY_HSTS_ENABLED, SECURITY_HSTS_MAX_AGE');
    expect(html).toContain(
      escaped(en.t('admin.security-headers.explain.strict-transport-security'))
    );
    // Read-only: nothing in the page's content to edit.
    expect(html.slice(html.indexOf('<main')).includes('<input')).toBe(false);
  });

  it('are in a realm-local admin’s navigation too', async () => {
    const { page } = await signedIn({ operator: false });
    const html = await page('/');
    for (const entry of PAGES) expect(html).toContain(`<a href="${entry.path}"`);
    expect(html).toContain('<a href="/settings/security-headers"');
  });

  it('edit the realm the pages act on', async () => {
    const { post, page } = await signedIn();
    const request = (headers?: Record<string, string>) => ({
      path: { realmId: TENANT_REALM_ID },
      body: { retention: { userEventDays: 120 } },
      ...(headers === undefined ? {} : { headers }),
    });
    const previewed = await post({
      action: 'preview',
      operation: 'realms.policies.update',
      request: request(),
    });
    const { etag } = previewed['preview'] as { etag: string };
    expect(
      await post({
        action: 'start',
        operation: 'realms.policies.update',
        request: request({ 'if-match': etag }),
      })
    ).toMatchObject({ kind: 'done' });
    const tenant = await page(`/settings/retention?realm=${TENANT_REALM_ID}`);
    expect(notDefault(tenant, 'retention.userEventDays')).toBe(true);
    expect(notDefault(await page('/settings/retention'), 'retention.userEventDays')).toBe(false);
  });

  it('run only scripts the answer’s nonce allows, and no inline style', async () => {
    const { page } = await signedIn();
    for (const path of [...PAGES.map((entry) => entry.path), '/settings/security-headers']) {
      const parsed = readPage(await page(path));
      for (const script of parsed.scripts) expect(script.nonce, path).toBe(NONCE);
      expect(parsed.scriptAttributes, path).toEqual([]);
      expect(parsed.inlineStyles, path).toEqual([]);
    }
  });
});

describe('a change of the realm settings', () => {
  it('of an access-token lifetime that shortens it is a write: it saves at once, and then shows as not the default', async () => {
    const { preview, save, page } = await signedIn();
    const body = { tokens: { accessTokenLifespanSeconds: 600 } };
    expect(await preview(body)).toMatchObject({
      class: 'write',
      approvalRequired: false,
      changes: [
        {
          path: 'tokens.accessTokenLifespanSeconds',
          before: 900,
          after: 600,
          direction: 'tightening',
          class: 'write',
        },
      ],
    });
    expect(await save(body)).toMatchObject({ kind: 'done', status: 200 });
    const html = await page('/settings/sessions');
    expect(notDefault(html, 'tokens.accessTokenLifespanSeconds')).toBe(true);
    expect(html).toContain('value="600"');
  });

  it('that lengthens a lifetime, or lifts a session limit, is a security change, which waits for the passkey', async () => {
    const { preview, save, approve, page } = await signedIn();
    expect(await preview({ tokens: { accessTokenLifespanSeconds: 1800 } })).toMatchObject({
      class: 'security',
      approvalRequired: true,
      changes: [{ direction: 'loosening', class: 'security' }],
    });
    // A session limit set is stricter than none; taking it away again loosens.
    expect(await save({ sessions: { idleTimeoutSeconds: 1800 } })).toMatchObject({
      kind: 'approval',
    });
    expect(await approve(await save({ sessions: { idleTimeoutSeconds: 1800 } }))).toMatchObject({
      kind: 'done',
    });
    expect(notDefault(await page('/settings/sessions'), 'sessions.idleTimeoutSeconds')).toBe(true);
    expect(await preview({ sessions: { idleTimeoutSeconds: null } })).toMatchObject({
      class: 'security',
      changes: [{ before: 1800, after: null, direction: 'loosening' }],
    });
  });

  it('of the SMTP sender asks for the passkey; a brand colour does not', async () => {
    const { save, approve, page } = await signedIn();
    const sender = await save({ mail: { fromAddress: 'no-reply@acme.example' } });
    expect(sender).toMatchObject({ kind: 'approval' });
    expect(await approve(sender)).toMatchObject({ kind: 'done', status: 200 });
    expect(notDefault(await page('/settings/email'), 'mail.fromAddress')).toBe(true);

    const colour = await save({
      brand: { colors: { light: { primary: '#1d4ed8', background: '#ffffff' } } },
    });
    expect(colour).toMatchObject({ kind: 'done', status: 200 });
    expect(notDefault(await page('/settings/brand'), 'brand.colors.light')).toBe(true);
  });

  it('of a brand colour pair under 4.5:1 is refused', async () => {
    const { post } = await signedIn();
    expect(
      await post({
        action: 'preview',
        operation: 'realms.policies.update',
        request: {
          path: { realmId: OPERATOR_REALM_ID },
          body: { brand: { colors: { dark: { primary: '#777777', background: '#888888' } } } },
        },
      })
    ).toMatchObject({ kind: 'refused', status: 422, code: 'invalid_policy' });
  });

  it('of the retention: a shorter one waits for the passkey, a longer one saves at once, and admin events stay at least 90 days', async () => {
    const { post, preview, save } = await signedIn();
    expect(await preview({ retention: { userEventDays: 30 } })).toMatchObject({
      class: 'security',
      changes: [{ direction: 'loosening' }],
    });
    expect(await save({ retention: { adminEventDays: 730 } })).toMatchObject({ kind: 'done' });
    const refused = await post({
      action: 'preview',
      operation: 'realms.policies.update',
      request: {
        path: { realmId: OPERATOR_REALM_ID },
        body: { retention: { adminEventDays: 60 } },
      },
    });
    expect(refused).toMatchObject({ kind: 'refused', status: 422 });
  });

  it('of a localization override is a write', async () => {
    const { save, page } = await signedIn();
    expect(
      await save({ localization: { overrides: { en: { 'ui.copy-field.copy': 'Copy it' } } } })
    ).toMatchObject({ kind: 'done' });
    const html = await page('/settings/localization');
    expect(notDefault(html, 'localization.overrides')).toBe(true);
    expect(html).toContain('data-override="ui.copy-field.copy"');
  });

  it('sets the SMTP password only with a value sealed for it, behind the passkey, and never shows it', async () => {
    const { post, save, approve, page } = await signedIn();
    const sealedAnswer = await post({
      action: 'start',
      operation: 'secrets.seal',
      request: {
        path: { realmId: OPERATOR_REALM_ID },
        body: {
          operation: 'realms.policies.update',
          member: '/mail/smtp/password',
          value: 'correct horse battery staple',
        },
      },
    });
    expect(sealedAnswer).toMatchObject({ kind: 'done', status: 200 });
    const { sealed } = sealedAnswer['data'] as { sealed: string };
    expect(sealed).toMatch(/^v1\./);

    // A value no seal made is refused before any approval.
    expect(
      await post({
        action: 'preview',
        operation: 'realms.policies.update',
        request: {
          path: { realmId: OPERATOR_REALM_ID },
          body: { mail: { smtp: { password: { sealed: 'v1.made-up' } } } },
        },
      })
    ).toMatchObject({ kind: 'refused', status: 422 });

    const started = await save({ mail: { smtp: { password: { sealed } } } });
    expect(await approve(started)).toMatchObject({ kind: 'done' });
    const html = await page('/settings/email');
    expect(html).toContain(en.t('ui.setting-row.secret', { state: en.t('ui.secret-value.set') }));
    expect(html).not.toContain('correct horse battery staple');
    expect(html).not.toContain(sealed);
    expect(html).toContain(escaped(en.t('admin.email.smtp-password-clear')));
  });
});
