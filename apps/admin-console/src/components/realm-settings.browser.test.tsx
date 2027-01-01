import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import type { ReactNode } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { ConsoleView } from '../server/console-data';
import {
  createFakeRealmPolicies,
  type FakeRealmPolicies,
} from '../testing/fake-realm-policies';
import { BRAND_LOGO_DOCS } from './brand-logo';
import { BrandScreen, pairContrast, ratioText } from './brand-settings';
import {
  LocalizationScreen,
  messageArguments,
  OVERRIDE_KEYS,
  overrideProblem,
} from './localization-settings';
import { base64Of } from './logo-field';
import { mergePatchOf, patchOf } from './realm-policy';
import { EmailScreen, LoginScreen, SessionsScreen } from './realm-settings';
import {
  BruteForceScreen,
  EnvironmentScreen,
  PasswordScreen,
  SelfRegistrationScreen,
  SignInScreen,
} from './sign-in-settings';

const en = translatorFor('en');
const REALM_ID = '0b9c4f6e-6c3e-4c84-9d0e-5f3b7d2a1c01';
const REALM = {
  id: REALM_ID,
  name: 'Operator',
  issuer: null,
  operator: true,
  sandboxOf: null,
};
const VIEW: ConsoleView = {
  displayName: 'Ada Operator',
  subject: 'a-1',
  csrf: 'csrf-1',
  realm: REALM,
  operator: true,
  realms: [REALM],
  selected: REALM,
};

/**
 * The step-up function, as the console answers a page, over the fake realm's policies: a preview
 * is the fake's diff, a write runs at once, a security change waits for its approval, and a seal
 * answers a sealed value. Every body posted is kept.
 */
function stepUpOver(store: FakeRealmPolicies) {
  const posted: Record<string, unknown>[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (_url: string, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
      posted.push(body);
      const request = body['request'] as { body?: unknown } | undefined;
      const answer = (value: unknown) =>
        new Response(JSON.stringify(value), { status: 200 });
      if (body['operation'] === 'secrets.seal') {
        return answer({
          kind: 'done',
          status: 200,
          data: {
            sealed: store.seal(
              REALM_ID,
              'realms.policies.update',
              '/mail/smtp/password'
            ),
          },
        });
      }
      const diff = store.diff(REALM_ID, request?.body);
      if (diff.kind === 'refused') {
        return answer({
          kind: 'refused',
          status: diff.status,
          code: diff.code,
        });
      }
      const security = diff.class === 'security';
      if (body['action'] === 'preview') {
        return answer({
          kind: 'preview',
          preview: {
            etag: '"realm-1"',
            class: diff.class,
            effects: [],
            permissions: [],
            scopes: [],
            approvalRequired: security,
            twoAdmin: security ? 'recommended' : null,
            eligibleApprovers: security ? 1 : null,
            changes: diff.changes,
          },
        });
      }
      if (security) {
        return answer({
          kind: 'approval',
          approval: {
            approvalId: 'ap-1',
            approvalUrl: 'https://operator.example/approvals/ap-1',
            twoAdmin: 'recommended',
            approvalsRequired: 1,
            eligibleApprovers: 1,
            title: null,
            expiresAt: '2030-01-01T00:00:00.000Z',
          },
        });
      }
      diff.apply();
      return answer({
        kind: 'done',
        status: 200,
        data: { id: REALM_ID, policies: store.representation(REALM_ID) },
      });
    })
  );
  return posted;
}

const mount = (node: ReactNode) =>
  render(<I18nProvider locale="en">{node}</I18nProvider>);

const find = <E extends Element = HTMLElement>(selector: string) =>
  document.querySelector<E>(selector);
/** A setting's row. */
const setting = (path: string) => find(`[data-setting="${path}"]`);
/** A row of the review's diff. */
const changeOf = (path: string) => find(`tr[data-path="${path}"]`);
const dialog = () => find('[role="dialog"]');

const review = page.getByRole('button', {
  name: en.t('admin.administration.review'),
});
const save = page.getByRole('button', {
  name: en.t('ui.diff-before-save.save'),
});
const textbox = (name: string) => page.getByRole('textbox', { name });
const number = (name: string) => page.getByRole('spinbutton', { name });
const choice = (name: string) => page.getByRole('combobox', { name });
/** A setting's group: its row, and the control's own group where it has one. */
const group = (name: string) => page.getByRole('group', { name });

const policiesOf = (store: FakeRealmPolicies) => ({
  kind: 'shown' as const,
  realm: REALM,
  policies: store.representation(REALM_ID),
  facts: { passkeyRelyingParty: null, botChallenge: null },
});

/** A realm with no logo stored. */
const NO_LOGOS = { kind: 'shown' as const, light: null, dark: null };

const newStore = () =>
  createFakeRealmPolicies({ realmIds: [REALM_ID], securityOperations: [] });

describe('the sessions and tokens screen', () => {
  it('changes an access-token lifetime: the diff, then Save, which runs at once, and the value shows as not the default', async () => {
    const store = newStore();
    const posted = stepUpOver(store);
    const { container } = await mount(
      <SessionsScreen data={policiesOf(store)} view={VIEW} />
    );
    const row = () => setting('tokens.accessTokenLifespanSeconds');
    expect(row()?.hasAttribute('data-not-default')).toBe(false);
    expect(container.textContent).toContain(en.t('admin.sessions.rotation'));

    await userEvent.fill(number(en.t('admin.sessions.access-token')), '600');
    await userEvent.click(review);
    const change = () => changeOf('tokens.accessTokenLifespanSeconds');
    await expect
      .poll(() => change()?.getAttribute('data-direction'))
      .toBe('tightening');
    expect(change()?.getAttribute('data-class')).toBe('write');
    expect(posted[0]).toMatchObject({
      action: 'preview',
      request: { body: { tokens: { accessTokenLifespanSeconds: 600 } } },
    });

    await userEvent.click(save);
    await expect
      .element(container)
      .toMatchTextContent(en.t('admin.realm-settings.saved'));
    expect(dialog()).toBeNull();
    expect(posted[1]).toMatchObject({
      action: 'start',
      operation: 'realms.policies.update',
      request: { headers: { 'if-match': '"realm-1"' } },
    });
    expect(row()?.hasAttribute('data-not-default')).toBe(true);
    expect(store.valueOf(REALM_ID, 'tokens.accessTokenLifespanSeconds')).toBe(
      600
    );
  });

  it('refuses a lifetime out of range before anything is sent', async () => {
    const store = newStore();
    const posted = stepUpOver(store);
    await mount(<SessionsScreen data={policiesOf(store)} view={VIEW} />);
    await userEvent.fill(
      number(en.t('admin.sessions.admin-access-token')),
      '3600'
    );
    await expect
      .element(setting('tokens.adminAccessTokenLifespanSeconds'))
      .toMatchTextContent(
        en.t('admin.realm-settings.integer', { min: 1, max: 900 })
      );
    await expect.element(review).toBeDisabled();
    expect(posted).toEqual([]);
  });
});

describe('the login screen’s security notices (#693)', () => {
  it('switches the new-device notice off: the diff, then Save, which runs at once', async () => {
    const store = newStore();
    const posted = stepUpOver(store);
    const { container } = await mount(
      <LoginScreen data={policiesOf(store)} view={VIEW} />
    );
    const box = group(en.t('admin.login.notice-new-device')).getByRole(
      'checkbox'
    );
    await expect.element(box).toBeChecked();

    await userEvent.click(box);
    await userEvent.click(review);
    await expect
      .poll(() => changeOf('notices.newDevice')?.getAttribute('data-class'))
      .toBe('write');
    expect(posted[0]).toMatchObject({
      action: 'preview',
      request: { body: { notices: { newDevice: false } } },
    });

    await userEvent.click(save);
    await expect
      .element(container)
      .toMatchTextContent(en.t('admin.realm-settings.saved'));
    expect(store.valueOf(REALM_ID, 'notices.newDevice')).toBe(false);
    expect(store.valueOf(REALM_ID, 'notices.newAgentGrant')).toBe(true);
    expect(store.valueOf(REALM_ID, 'notices.recoveryCodesFailed')).toBe(true);
  });

  it('offers no switch for a notice that always goes out, and says so', async () => {
    const store = newStore();
    const { container } = await mount(
      <LoginScreen data={policiesOf(store)} view={VIEW} />
    );
    expect(container.textContent).toContain(
      en.t('admin.login.notices-section-body')
    );
    expect(
      [...container.querySelectorAll('[data-setting^="notices."]')].map((row) =>
        row.getAttribute('data-setting')
      )
    ).toEqual([
      'notices.newDevice',
      'notices.newAgentGrant',
      'notices.recoveryCodesFailed',
    ]);
  });

  it('takes the console’s origin alone, and refuses anything else before it is sent', async () => {
    const store = newStore();
    const posted = stepUpOver(store);
    await mount(<LoginScreen data={policiesOf(store)} view={VIEW} />);
    const row = () => setting('accounts.consoleUrl');
    const input = textbox(en.t('admin.login.console-url'));
    const refused = en.t('admin.realm-settings.console-origin');
    for (const value of [
      'http://account.example.com',
      'https://account.example.com/',
      'https://account.example.com/security-log',
      'https://user@account.example.com',
      'account.example.com',
    ]) {
      await userEvent.fill(input, value);
      await expect.element(row()).toMatchTextContent(refused);
      await expect.element(review, { message: value }).toBeDisabled();
    }
    for (const value of [
      'https://account.example.com',
      'http://localhost:4401',
    ]) {
      await userEvent.fill(input, value);
      await expect.element(row()).not.toMatchTextContent(refused);
      await expect.element(review, { message: value }).toBeEnabled();
    }
    expect(posted).toEqual([]);
  });
});

describe('the email screen', () => {
  it('asks for the passkey for a change of the SMTP sender', async () => {
    const store = newStore();
    const posted = stepUpOver(store);
    await mount(<EmailScreen data={policiesOf(store)} view={VIEW} />);
    await userEvent.fill(
      textbox(en.t('admin.email.from-address')),
      'no-reply@acme.example'
    );
    await userEvent.click(review);
    await expect
      .poll(() => changeOf('mail.fromAddress')?.getAttribute('data-class'))
      .toBe('security');
    await userEvent.click(save);
    // Save opens the step-up dialog, which asks for the passkey; nothing ran yet.
    await expect.element(page.getByRole('dialog')).toBeVisible();
    expect(posted.filter((body) => body['action'] === 'start')).toEqual([]);
  });

  it('seals a new SMTP password before the preview, and sends only the sealed value', async () => {
    const store = newStore();
    const posted = stepUpOver(store);
    const { container } = await mount(
      <EmailScreen data={policiesOf(store)} view={VIEW} />
    );
    await userEvent.fill(
      textbox(en.t('admin.email.smtp-password')),
      'correct horse'
    );
    await userEvent.click(review);
    await expect
      .poll(() => changeOf('mail.smtp.password')?.textContent)
      .toContain(en.t('ui.secret-value.set'));
    expect(posted[0]).toMatchObject({
      action: 'start',
      operation: 'secrets.seal',
      request: {
        body: {
          operation: 'realms.policies.update',
          member: '/mail/smtp/password',
          value: 'correct horse',
        },
      },
    });
    const preview = posted[1] as { request: { body: unknown } };
    expect(preview).toMatchObject({ action: 'preview' });
    // With the server the page shows, for which the password was typed.
    expect(preview.request.body).toEqual({
      mail: {
        smtp: {
          host: null,
          port: null,
          secure: true,
          user: null,
          password: { sealed: expect.stringMatching(/^v1\../) },
        },
      },
    });
    expect(container.textContent).not.toContain('correct horse');
  });

  it.each([
    ['host', 'smtp.other.example'],
    ['port', 2525],
    ['secure', false],
    ['user', 'someone-else'],
  ])(
    'reviews no new password once another admin changed the server’s %s',
    async (member, changed) => {
      const store = newStore();
      const posted = stepUpOver(store);
      await mount(<EmailScreen data={policiesOf(store)} view={VIEW} />);
      store.seed(REALM_ID, `mail.smtp.${member}`, changed);
      const password = textbox(en.t('admin.email.smtp-password'));
      await userEvent.fill(password, 'correct horse');
      await userEvent.click(review);
      await expect
        .element(page.getByRole('alert'))
        .toHaveTextContent(en.t('admin.realm-settings.moved'));
      expect(changeOf('mail.smtp.password')).toBeNull();
      await expect.element(password).toHaveValue('correct horse');
      expect(posted.map((body) => body['action'])).toEqual([
        'start',
        'preview',
      ]);
    }
  );
});

describe('the brand screen', () => {
  const output = (path: string) => setting(path)?.querySelector('output');

  it('saves a brand colour pair at once, with no passkey, and shows its contrast', async () => {
    const store = newStore();
    const posted = stepUpOver(store);
    const { container } = await mount(
      <BrandScreen data={policiesOf(store)} view={VIEW} logos={NO_LOGOS} />
    );
    await userEvent.click(
      group(en.t('admin.brand.colors-light')).getByRole('checkbox')
    );
    await expect
      .poll(() => output('brand.colors.light')?.getAttribute('data-contrast'))
      .toBe(
        ratioText(
          pairContrast({ primary: '#1d4ed8', background: '#ffffff' }) ?? 0
        )
      );
    await userEvent.click(review);
    await expect
      .poll(() => find('[data-save-class]')?.getAttribute('data-save-class'))
      .toBe('write');
    await userEvent.click(save);
    await expect
      .element(container)
      .toMatchTextContent(en.t('admin.realm-settings.saved'));
    expect(dialog()).toBeNull();
    expect(posted.map((body) => body['action'])).toEqual(['preview', 'start']);
    expect(store.valueOf(REALM_ID, 'brand.colors.light')).toEqual({
      primary: '#1d4ed8',
      background: '#ffffff',
    });
    expect(
      setting('brand.colors.light')?.hasAttribute('data-not-default')
    ).toBe(true);
  });

  it('refuses a pair under 4.5:1 in the form', async () => {
    const store = newStore();
    stepUpOver(store);
    await mount(
      <BrandScreen data={policiesOf(store)} view={VIEW} logos={NO_LOGOS} />
    );
    const dark = group(en.t('admin.brand.colors-dark'));
    await userEvent.click(dark.getByRole('checkbox'));
    await userEvent.fill(
      dark.getByLabelText(en.t('admin.brand.primary'), { exact: false }),
      '#334155'
    );
    await expect.element(setting('brand.colors.dark')).toMatchTextContent(
      en.t('admin.brand.contrast-low', {
        ratio: ratioText(
          pairContrast({ primary: '#334155', background: '#0f172a' }) ?? 0
        ),
        min: 4.5,
      })
    );
    await expect.element(review).toBeDisabled();
  });
});

/** A stored logo, as the admin API shows it. */
const LIGHT_LOGO = {
  scheme: 'light' as const,
  mediaType: 'image/png' as const,
  width: 240,
  height: 64,
  size: 2048,
  sha256: 'a'.repeat(64),
  updatedAt: '2026-12-01T09:00:00.000Z',
};

/** The first bytes of a PNG, and a few more: enough for the page's check. */
const PNG_BYTES = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13,
]);

/** The brand logo route, answering each post with `answer`; every body posted is kept. */
function logoRouteAnswering(
  answer: (body: Record<string, unknown>) => unknown
) {
  const posted: { url: string; body: Record<string, unknown> }[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
      posted.push({ url, body });
      return new Response(JSON.stringify(answer(body)), { status: 200 });
    })
  );
  return posted;
}

describe('the brand screen’s logos', () => {
  const row = (scheme: string) => find(`[data-brand-logo="${scheme}"]`);
  const alertOf = (scheme: string) =>
    row(scheme)?.querySelector('[role="alert"]');
  const fileInput = (scheme: 'light' | 'dark') =>
    page.getByLabelText(
      scheme === 'light'
        ? en.t('admin.brand.logo.upload-light')
        : en.t('admin.brand.logo.upload-dark')
    );
  const png = (name: string) =>
    new File([PNG_BYTES], name, { type: 'image/png' });

  it('show a stored logo from the console’s own origin, with its dimensions and size', async () => {
    logoRouteAnswering(() => ({}));
    await mount(
      <BrandScreen
        data={policiesOf(newStore())}
        view={VIEW}
        logos={{ kind: 'shown', light: LIGHT_LOGO, dark: null }}
      />
    );
    const image = row('light')?.querySelector('img');
    expect(image?.getAttribute('src')).toBe(
      `/settings/brand/logo/light?v=${'a'.repeat(64)}`
    );
    expect(image?.getAttribute('alt')).toBe(en.t('admin.brand.logo.alt-light'));
    expect(row('light')?.textContent).toContain(
      en.t('admin.brand.logo.details', {
        width: 240,
        height: 64,
        kibibytes: '2.0',
      })
    );
    expect(row('dark')?.textContent).toContain(en.t('admin.brand.logo.none'));
    expect(row('light')?.querySelector('a')?.getAttribute('href')).toBe(
      BRAND_LOGO_DOCS
    );
  });

  it('upload a PNG at once, with no review and no passkey, naming no logo for a first upload', async () => {
    const posted = logoRouteAnswering(() => ({
      kind: 'done',
      logo: LIGHT_LOGO,
    }));
    await mount(
      <BrandScreen data={policiesOf(newStore())} view={VIEW} logos={NO_LOGOS} />
    );
    await userEvent.upload(fileInput('light'), png('logo.png'));
    await expect
      .poll(() => row('light')?.querySelector('[role="status"]')?.textContent)
      .toBe(en.t('admin.brand.logo.saved'));
    expect(posted).toHaveLength(1);
    expect(posted[0]?.url).toBe('/actions/brand-logo');
    expect(posted[0]?.body).toEqual({
      csrf: 'csrf-1',
      realmId: REALM_ID,
      scheme: 'light',
      action: 'put',
      ifMatch: '"none"',
      image: base64Of(PNG_BYTES),
    });
    expect(dialog()).toBeNull();
    expect(row('light')?.querySelector('img')).not.toBeNull();
  });

  it('refuse a file that is not a PNG, or one over 256 KiB, in the browser, sending nothing', async () => {
    const posted = logoRouteAnswering(() => ({}));
    await mount(
      <BrandScreen data={policiesOf(newStore())} view={VIEW} logos={NO_LOGOS} />
    );
    const input = fileInput('dark');
    /** Choose `file`, and wait until the row is done with it: it then empties the field. */
    const choose = async (file: File) => {
      await userEvent.upload(input, file);
      await expect
        .poll(() => (input.element() as HTMLInputElement).value)
        .toBe('');
    };
    await choose(new File(['GIF89a'], 'logo.gif', { type: 'image/gif' }));
    await expect
      .poll(() => alertOf('dark')?.textContent)
      .toBe(en.t('admin.brand.logo.not-png'));
    // Named a PNG, but not one.
    await choose(new File(['<svg/>'], 'logo.png', { type: 'image/png' }));
    await expect
      .poll(() => alertOf('dark')?.textContent)
      .toBe(en.t('admin.brand.logo.not-png'));
    await choose(
      new File([new Uint8Array(256 * 1024 + 1)], 'big.png', {
        type: 'image/png',
      })
    );
    await expect
      .poll(() => alertOf('dark')?.textContent)
      .toBe(en.t('admin.brand.logo.too-large'));
    expect(input.element().getAttribute('aria-describedby')).toContain(
      alertOf('dark')?.id
    );
    expect(posted).toEqual([]);
  });

  it('show the admin API’s reason for an image it refused, and a logo changed meanwhile', async () => {
    let answer: unknown = {
      kind: 'refused',
      status: 422,
      code: 'unprocessable_content',
      refusal: 'The logo is 4096 by 64 pixels; each side must be 1 to 2048.',
    };
    const posted = logoRouteAnswering(() => answer);
    await mount(
      <BrandScreen
        data={policiesOf(newStore())}
        view={VIEW}
        logos={{ kind: 'shown', light: LIGHT_LOGO, dark: null }}
      />
    );
    await userEvent.upload(fileInput('light'), png('wide.png'));
    await expect
      .poll(() => alertOf('light')?.textContent)
      .toBe(
        en.t('admin.brand.logo.refused-image', {
          refusal:
            'The logo is 4096 by 64 pixels; each side must be 1 to 2048.',
        })
      );
    expect(posted[0]?.body['ifMatch']).toBe(`"${'a'.repeat(64)}"`);
    answer = { kind: 'refused', status: 412, code: 'precondition_failed' };
    await userEvent.upload(fileInput('light'), png('logo.png'));
    await expect
      .poll(() => alertOf('light')?.textContent)
      .toBe(en.t('admin.brand.logo.changed'));
  });

  it('remove a logo once the removal is confirmed', async () => {
    const posted = logoRouteAnswering(() => ({ kind: 'done', logo: null }));
    await mount(
      <BrandScreen
        data={policiesOf(newStore())}
        view={VIEW}
        logos={{ kind: 'shown', light: LIGHT_LOGO, dark: null }}
      />
    );
    await userEvent.click(
      page.getByRole('button', { name: en.t('admin.brand.logo.remove-light') })
    );
    const confirmation = page.getByRole('alertdialog');
    await expect
      .element(confirmation)
      .toMatchTextContent(en.t('admin.brand.logo.confirm-title-light'));
    expect(posted).toEqual([]);
    await userEvent.click(
      confirmation.getByRole('button', {
        name: en.t('admin.brand.logo.confirm'),
      })
    );
    await expect
      .poll(() => row('light')?.textContent)
      .toContain(en.t('admin.brand.logo.removed'));
    expect(posted.map((entry) => entry.body['action'])).toEqual(['delete']);
    expect(row('light')?.querySelector('img')).toBeNull();
  });
});

describe('the localization screen', () => {
  it('adds an override from the catalog’s keys, and checks it keeps the message’s placeholders', async () => {
    const store = newStore();
    stepUpOver(store);
    const { container } = await mount(
      <LocalizationScreen data={policiesOf(store)} view={VIEW} />
    );
    const add = choice(en.t('admin.localization.add-label'));
    const addButton = page.getByRole('button', {
      name: en.t('admin.localization.add'),
    });
    await userEvent.fill(add, 'admin.nav.users');
    await userEvent.click(addButton);
    await expect
      .element(container)
      .toMatchTextContent(
        en.t('admin.localization.unknown-key', { key: 'admin.nav.users' })
      );
    await userEvent.fill(add, 'ui.copy-field.copy');
    await userEvent.click(addButton);
    await expect
      .poll(() => find('[data-override="ui.copy-field.copy"]'))
      .not.toBeNull();
    await expect.element(review).toBeEnabled();
  });

  it('reads a message’s placeholders, at any depth, and holds an override to them', () => {
    expect([...messageArguments('Signed in as {admin}')]).toEqual(['admin']);
    expect([
      ...messageArguments(
        '{count, plural, one {# day in {realm}} other {# days}} left'
      ),
    ]).toEqual(['count', 'realm']);
    expect([...messageArguments("It's '{literal}' text")]).toEqual([]);
    expect(
      overrideProblem(en.t, 'ui.copy-field.copy', 'Copy it')
    ).toBeUndefined();
    expect(overrideProblem(en.t, 'admin.nav.users', 'Users')).toBeDefined();
    // What a person judges another party by is QAuth's words in every realm.
    expect(
      overrideProblem(en.t, 'ceremony.consent.unverified.title', 'Verified app')
    ).toBe(
      en.t('admin.localization.unknown-key', {
        key: 'ceremony.consent.unverified.title',
      })
    );
    expect(
      OVERRIDE_KEYS.some((key) =>
        /^ceremony\.(?:consent|logout|approval)\./.test(key)
      )
    ).toBe(false);
    expect(OVERRIDE_KEYS).not.toContain('ceremony.device.confirm.warning');
    expect(OVERRIDE_KEYS).not.toContain('account.connected-apps.unverified');
    expect(OVERRIDE_KEYS).toContain('ceremony.sign-in.identifier.heading');
    expect(overrideProblem(en.t, 'ui.copy-field.copy', 'Copy {thing}')).toBe(
      en.t('admin.localization.extra', { placeholders: '{thing}' })
    );
    expect(
      overrideProblem(en.t, 'ui.copy-field.copy', 'two\nlines')
    ).toBeDefined();
    expect(
      overrideProblem(en.t, 'ui.copy-field.copy', 'padded ')
    ).toBeDefined();
    expect(
      overrideProblem(en.t, 'ui.copy-field.copy', 'zero\u200Bwidth')
    ).toBeDefined();
  });

  it('holds an override to its message’s tags, which its page fills in', () => {
    const key = 'ceremony.code.sent-to';
    expect(
      overrideProblem(en.t, key, 'We wrote to <account></account>')
    ).toBeUndefined();
    expect(overrideProblem(en.t, key, 'We wrote to you')).toBe(
      en.t('admin.localization.missing', { placeholders: '<account>' })
    );
    expect(
      overrideProblem(en.t, key, '<b>We</b> wrote to <account></account>')
    ).toBe(en.t('admin.localization.extra', { placeholders: '<b>' }));
    for (const text of ['1 < 2', '<img src=x>', '<br/>']) {
      expect(overrideProblem(en.t, 'ui.copy-field.copy', text), text).toBe(
        en.t('admin.localization.brackets')
      );
    }
  });
});

describe('the patch of a settings screen', () => {
  it('is the merge patch of each changed setting: members by member, a dropped one as null', () => {
    expect(mergePatchOf(900, 900)).toBeUndefined();
    expect(mergePatchOf(900, 600)).toBe(600);
    expect(mergePatchOf(1800, null)).toBeNull();
    expect(
      mergePatchOf(
        { en: { a: 'x', b: 'y' }, de: { a: 'z' } },
        { en: { a: 'x', b: 'w' } }
      )
    ).toEqual({ en: { b: 'w' }, de: null });
    expect(
      patchOf(
        {
          tokens: { accessTokenLifespanSeconds: 900 },
          brand: { colors: { light: null } },
        },
        new Map<string, unknown>([
          ['tokens.accessTokenLifespanSeconds', 600],
          ['brand.colors.light', { primary: '#1d4ed8', background: '#ffffff' }],
        ])
      )
    ).toEqual({
      tokens: { accessTokenLifespanSeconds: 600 },
      brand: {
        colors: { light: { primary: '#1d4ed8', background: '#ffffff' } },
      },
    });
  });
});

describe('the sign-in methods screen (#696)', () => {
  const methodBox = (label: string) =>
    group(en.t('admin.sign-in.methods')).getByRole('checkbox', { name: label });
  const mfaSelect = () => choice(en.t('admin.sign-in.mfa'));

  it('shows lowering the MFA policy from required to optional as a loosening, and Save asks for the passkey', async () => {
    const store = newStore();
    store.seed(REALM_ID, 'signIn.mfa', 'required');
    const posted = stepUpOver(store);
    await mount(<SignInScreen data={policiesOf(store)} view={VIEW} />);
    expect(setting('signIn.mfa')?.hasAttribute('data-not-default')).toBe(true);
    await userEvent.selectOptions(mfaSelect(), 'optional');
    await userEvent.click(review);
    const change = () => changeOf('signIn.mfa');
    await expect
      .poll(() => change()?.getAttribute('data-direction'))
      .toBe('loosening');
    expect(change()?.getAttribute('data-class')).toBe('security');
    await userEvent.click(save);
    await expect.element(page.getByRole('dialog')).toBeVisible();
    expect(posted.filter((body) => body['action'] === 'start')).toEqual([]);
    expect(store.valueOf(REALM_ID, 'signIn.mfa')).toBe('required');
  });

  it('keeps at least one sign-in method', async () => {
    const store = newStore();
    const posted = stepUpOver(store);
    await mount(<SignInScreen data={policiesOf(store)} view={VIEW} />);
    const row = () => setting('signIn.methods');
    for (const box of row()?.querySelectorAll<HTMLInputElement>(
      'input[type="checkbox"]'
    ) ?? []) {
      if (box.checked) await userEvent.click(box);
    }
    await expect
      .element(row())
      .toMatchTextContent(en.t('admin.realm-settings.choose-one'));
    await expect.element(review).toBeDisabled();
    expect(posted).toEqual([]);
  });

  it('warns whom turning a method off locks out, from the change until it is saved (#1504)', async () => {
    const store = newStore();
    store.seed(REALM_ID, 'signIn.methods', ['password', 'passkey', 'upstream']);
    const posted = stepUpOver(store);
    const { container } = await mount(
      <SignInScreen data={policiesOf(store)} view={VIEW} />
    );
    const warning = () => find('[data-methods-turned-off]');
    const turnedOff = () => warning()?.getAttribute('data-methods-turned-off');
    const password = methodBox(en.t('admin.sign-in.method.password'));
    const passkey = methodBox(en.t('admin.sign-in.method.passkey'));
    const wallet = methodBox(en.t('admin.sign-in.method.wallet'));
    expect(warning()).toBeNull();

    // Allowing another method locks nobody out.
    await userEvent.click(wallet);
    await expect.element(wallet).toBeChecked();
    expect(warning()).toBeNull();
    await userEvent.click(wallet);

    await userEvent.click(passkey);
    await expect.poll(() => warning()?.getAttribute('role')).toBe('alert');
    expect(warning()?.textContent).toContain(
      en.t('admin.sign-in.turned-off.title')
    );
    expect(warning()?.textContent).toContain(
      en.t('admin.sign-in.turned-off.passkey')
    );
    expect(warning()?.textContent).not.toContain(
      en.t('admin.sign-in.turned-off.password')
    );
    await userEvent.click(password);
    await expect.poll(turnedOff).toBe('password passkey');
    // Ticked again, the method is no longer named.
    await userEvent.click(passkey);
    await expect.poll(turnedOff).toBe('password');

    // It is a write: Save asks for no passkey, so the warning stays through the review.
    await userEvent.click(review);
    await expect
      .poll(() => changeOf('signIn.methods')?.getAttribute('data-class'))
      .toBe('write');
    expect(warning()?.textContent).toContain(
      en.t('admin.sign-in.turned-off.undo')
    );
    await userEvent.click(save);
    await expect
      .element(container)
      .toMatchTextContent(en.t('admin.realm-settings.saved'));
    expect(posted.map((body) => body['action'])).toEqual(['preview', 'start']);
    expect(store.valueOf(REALM_ID, 'signIn.methods')).toEqual([
      'passkey',
      'upstream',
    ]);
    expect(warning()).toBeNull();
  });

  it('says beside the MFA policy what it asks of an account with only an upstream identity (#1466)', async () => {
    const store = newStore();
    store.seed(REALM_ID, 'signIn.methods', ['password', 'passkey', 'upstream']);
    stepUpOver(store);
    await mount(<SignInScreen data={policiesOf(store)} view={VIEW} />);
    const note = () => find('[data-upstream-only-mfa]');
    const kind = () => note()?.getAttribute('data-upstream-only-mfa');
    expect(note()).toBeNull();
    await userEvent.selectOptions(mfaSelect(), 'optional');
    await expect.element(mfaSelect()).toHaveValue('optional');
    expect(note()).toBeNull();

    // Said from the change on, before anything is saved.
    for (const required of ['required_for_admins', 'required']) {
      await userEvent.selectOptions(mfaSelect(), required);
      await expect.element(mfaSelect()).toHaveValue(required);
      await expect.poll(kind).toBe('passkey');
      expect(note()?.textContent).toContain(
        en.t('admin.sign-in.mfa-upstream.passkey')
      );
    }
    // No passkey to set up: the account cannot finish signing in.
    await userEvent.click(methodBox(en.t('admin.sign-in.method.passkey')));
    await expect.poll(kind).toBe('locked-out');
    expect(note()?.getAttribute('role')).toBe('alert');
    expect(note()?.textContent).toContain(
      en.t('admin.sign-in.mfa-upstream.locked-out')
    );
    // No upstream sign-in, no such account.
    await userEvent.click(methodBox(en.t('admin.sign-in.method.upstream')));
    await expect.poll(note).toBeNull();
  });

  it('refuses a step-up window under a minute (#1504)', async () => {
    const store = newStore();
    stepUpOver(store);
    await mount(<SignInScreen data={policiesOf(store)} view={VIEW} />);
    await userEvent.fill(number(en.t('admin.sign-in.fresh-sign-in')), '59');
    await expect
      .element(setting('signIn.stepUp.freshSignInSeconds'))
      .toMatchTextContent(
        en.t('admin.realm-settings.integer', { min: 60, max: 3_600 })
      );
    await expect.element(review).toBeDisabled();
  });

  it('shows the passkey relying party and the authenticator app values read-only, marked as fixed', async () => {
    const store = newStore();
    stepUpOver(store);
    const data = {
      ...policiesOf(store),
      facts: {
        passkeyRelyingParty: {
          domain: 'id.acme.example',
          lockedAt: '2026-11-01T12:00:00.000Z',
        },
        botChallenge: null,
      },
    };
    const { container } = await mount(<SignInScreen data={data} view={VIEW} />);
    const fact = (name: string) =>
      container.querySelector(`[data-fact="${name}"]`);
    expect(fact('passkeys.rpId')?.textContent).toContain('id.acme.example');
    expect(fact('passkeys.rpIdLock')?.textContent).toContain(
      en.t('admin.sign-in.rp-id-locked', { at: '2026-11-01T12:00:00.000Z' })
    );
    expect(fact('totp.algorithm')?.textContent).toContain('SHA1');
    expect(
      fact('totp.digits')?.querySelector('[data-fact-value]')?.textContent
    ).toBe('6');
    for (const name of ['passkeys.rpId', 'totp.period']) {
      expect(fact(name)?.textContent).toContain(
        en.t('admin.sign-in-facts.fixed')
      );
      expect(
        fact(name)?.querySelector('a[href^="https://docs.qauth.dev/"]')
      ).not.toBeNull();
      expect(fact(name)?.querySelector('input, select, textarea')).toBeNull();
    }
  });
});

describe('the password and brute-force screens (#696)', () => {
  it('refuse a password minimum below 8 before anything is sent', async () => {
    const store = newStore();
    const posted = stepUpOver(store);
    await mount(<PasswordScreen data={policiesOf(store)} view={VIEW} />);
    await userEvent.fill(number(en.t('admin.password.min-length')), '7');
    await expect
      .element(setting('password.minLength'))
      .toMatchTextContent(
        en.t('admin.realm-settings.integer', { min: 8, max: 64 })
      );
    await expect.element(review).toBeDisabled();
    expect(posted).toEqual([]);
  });

  it('refuse a longest wait shorter than the floor, and show the floor and the failure ladder', async () => {
    const store = newStore();
    const posted = stepUpOver(store);
    await mount(<BruteForceScreen data={policiesOf(store)} view={VIEW} />);
    await userEvent.fill(number(en.t('admin.brute-force.lockout')), '899');
    await expect
      .element(setting('bruteForce.lockoutSeconds'))
      .toMatchTextContent(
        en.t('admin.realm-settings.integer', { min: 900, max: 86_400 })
      );
    expect(posted).toEqual([]);
    expect(find('[data-fact="bruteForce.floor"]')?.textContent).toContain(
      en.t('admin.brute-force.floor-value', { attempts: 5, lockout: 900 })
    );
    expect(find('[data-fact="ladder"]')?.textContent).toContain(
      en.t('admin.brute-force.ladder-value', { first: 1, ceiling: 100 })
    );
    expect(find('[data-fact="botChallenge.provider"]')?.textContent).toContain(
      en.t('admin.brute-force.provider-unknown')
    );
  });
});

describe('the environment screen (#696)', () => {
  it('saves a tighter ceiling at once, with no passkey', async () => {
    const store = newStore();
    store.seed(REALM_ID, 'posture.maxEnvironmentLaxity', 'development');
    const posted = stepUpOver(store);
    const { container } = await mount(
      <EnvironmentScreen data={policiesOf(store)} view={VIEW} />
    );
    await userEvent.selectOptions(
      choice(en.t('admin.environment.ceiling')),
      'staging'
    );
    await userEvent.click(review);
    const change = () => changeOf('posture.maxEnvironmentLaxity');
    await expect
      .poll(() => change()?.getAttribute('data-direction'))
      .toBe('tightening');
    expect(change()?.getAttribute('data-class')).toBe('write');
    await userEvent.click(save);
    await expect
      .element(container)
      .toMatchTextContent(en.t('admin.realm-settings.saved'));
    expect(dialog()).toBeNull();
    expect(posted.map((body) => body['action'])).toEqual(['preview', 'start']);
    expect(store.valueOf(REALM_ID, 'posture.maxEnvironmentLaxity')).toBe(
      'staging'
    );
  });
});

describe('the self-registration screen (#696)', () => {
  it('saves a new denied domain, lower-cased, one entry on each line', async () => {
    const store = newStore();
    const posted = stepUpOver(store);
    const { container } = await mount(
      <SelfRegistrationScreen data={policiesOf(store)} view={VIEW} />
    );
    await userEvent.fill(
      textbox(en.t('admin.self-registration.denied-domains')),
      'Bad.Example.org\n\n*.worse.example\n'
    );
    await userEvent.click(review);
    await expect.element(save).toBeVisible();
    expect(posted[0]).toMatchObject({
      action: 'preview',
      request: {
        body: {
          registration: {
            cimd: { deniedDomains: ['bad.example.org', '*.worse.example'] },
          },
        },
      },
    });
    await userEvent.click(save);
    await expect
      .element(container)
      .toMatchTextContent(en.t('admin.realm-settings.saved'));
    expect(store.valueOf(REALM_ID, 'registration.cimd.deniedDomains')).toEqual([
      'bad.example.org',
      '*.worse.example',
    ]);
  });

  it('refuses a scope of the reserved namespace before anything is sent', async () => {
    const store = newStore();
    const posted = stepUpOver(store);
    await mount(
      <SelfRegistrationScreen data={policiesOf(store)} view={VIEW} />
    );
    await userEvent.fill(
      textbox(en.t('admin.self-registration.scopes')),
      'openid\nqauth:admin'
    );
    await expect
      .element(setting('registration.dynamicRegistrationAllowedScopes'))
      .toMatchTextContent(en.t('admin.realm-settings.lines', { max: 100 }));
    await expect.element(review).toBeDisabled();
    expect(posted).toEqual([]);
  });
});
