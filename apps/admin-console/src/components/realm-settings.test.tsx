// @vitest-environment jsdom
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { act, type ReactNode } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { ConsoleView } from '../server/console-data';
import { createFakeRealmPolicies, type FakeRealmPolicies } from '../testing/fake-realm-policies';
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

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const en = translatorFor('en');
const REALM_ID = '0b9c4f6e-6c3e-4c84-9d0e-5f3b7d2a1c01';
const REALM = { id: REALM_ID, name: 'Operator', issuer: null, operator: true, sandboxOf: null };
const VIEW: ConsoleView = {
  displayName: 'Ada Operator',
  subject: 'a-1',
  csrf: 'csrf-1',
  realm: REALM,
  operator: true,
  realms: [REALM],
  selected: REALM,
};

/** The pages each test mounted: unmounted after it, so no dialog's focus scope outlives its page. */
const roots: Root[] = [];

afterEach(async () => {
  act(() => {
    for (const root of roots.splice(0)) root.unmount();
  });
  // Let a focus scope's last animation frame run while its nodes are still known.
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 20));
  });
  vi.unstubAllGlobals();
  document.body.innerHTML = '';
});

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
      const answer = (value: unknown) => new Response(JSON.stringify(value), { status: 200 });
      if (body['operation'] === 'secrets.seal') {
        return answer({
          kind: 'done',
          status: 200,
          data: { sealed: store.seal(REALM_ID, 'realms.policies.update', '/mail/smtp/password') },
        });
      }
      const diff = store.diff(REALM_ID, request?.body);
      if (diff.kind === 'refused') {
        return answer({ kind: 'refused', status: diff.status, code: diff.code });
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

function mount(node: ReactNode): HTMLElement {
  const container = document.createElement('div');
  document.body.append(container);
  const root = createRoot(container);
  roots.push(root);
  act(() => {
    root.render(<I18nProvider locale="en">{node}</I18nProvider>);
  });
  return container;
}

/** Type `value` into a field, as React reads a change. */
function type(input: Element | null, value: string) {
  if (!(input instanceof HTMLInputElement)) throw new Error('no such field');
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
  act(() => {
    setter?.call(input, value);
    input.dispatchEvent(new Event('input', { bubbles: true }));
  });
}

function click(element: Element | null | undefined) {
  if (!(element instanceof HTMLElement)) throw new Error('nothing to click');
  act(() => element.click());
}

const button = (text: string) =>
  [...document.querySelectorAll('button')].find((candidate) => candidate.textContent === text);

/** Let the posts and their answers run. */
async function settle() {
  for (let round = 0; round < 5; round += 1) {
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
  }
}

const policiesOf = (store: FakeRealmPolicies) => ({
  kind: 'shown' as const,
  realm: REALM,
  policies: store.representation(REALM_ID),
  facts: { passkeyRelyingParty: null, botChallenge: null },
});

/** A realm with no logo stored. */
const NO_LOGOS = { kind: 'shown' as const, light: null, dark: null };

const newStore = () => createFakeRealmPolicies({ realmIds: [REALM_ID], securityOperations: [] });

describe('the sessions and tokens screen', () => {
  it('changes an access-token lifetime: the diff, then Save, which runs at once, and the value shows as not the default', async () => {
    const store = newStore();
    const posted = stepUpOver(store);
    const container = mount(<SessionsScreen data={policiesOf(store)} view={VIEW} />);
    const row = () => container.querySelector('[data-setting="tokens.accessTokenLifespanSeconds"]');
    expect(row()?.hasAttribute('data-not-default')).toBe(false);
    expect(container.textContent).toContain(en.t('admin.sessions.rotation'));

    type(row()?.querySelector('input') ?? null, '600');
    click(button(en.t('admin.administration.review')));
    await settle();
    const change = container.querySelector('tr[data-path="tokens.accessTokenLifespanSeconds"]');
    expect(change?.getAttribute('data-direction')).toBe('tightening');
    expect(change?.getAttribute('data-class')).toBe('write');
    expect(posted[0]).toMatchObject({
      action: 'preview',
      request: { body: { tokens: { accessTokenLifespanSeconds: 600 } } },
    });

    click(button(en.t('ui.diff-before-save.save')));
    await settle();
    expect(document.querySelector('[role="dialog"]')).toBeNull();
    expect(posted[1]).toMatchObject({
      action: 'start',
      operation: 'realms.policies.update',
      request: { headers: { 'if-match': '"realm-1"' } },
    });
    expect(container.textContent).toContain(en.t('admin.realm-settings.saved'));
    expect(row()?.hasAttribute('data-not-default')).toBe(true);
    expect(store.valueOf(REALM_ID, 'tokens.accessTokenLifespanSeconds')).toBe(600);
  });

  it('refuses a lifetime out of range before anything is sent', () => {
    const store = newStore();
    const posted = stepUpOver(store);
    const container = mount(<SessionsScreen data={policiesOf(store)} view={VIEW} />);
    const row = container.querySelector('[data-setting="tokens.adminAccessTokenLifespanSeconds"]');
    type(row?.querySelector('input') ?? null, '3600');
    expect(row?.textContent).toContain(en.t('admin.realm-settings.integer', { min: 1, max: 900 }));
    expect(button(en.t('admin.administration.review'))?.disabled).toBe(true);
    expect(posted).toEqual([]);
  });
});

describe('the login screen’s security notices (#693)', () => {
  it('switches the new-device notice off: the diff, then Save, which runs at once', async () => {
    const store = newStore();
    const posted = stepUpOver(store);
    const container = mount(<LoginScreen data={policiesOf(store)} view={VIEW} />);
    const row = container.querySelector('[data-setting="notices.newDevice"]');
    const box = row?.querySelector<HTMLInputElement>('input[type="checkbox"]') ?? null;
    expect(box?.checked).toBe(true);

    act(() => box?.click());
    click(button(en.t('admin.administration.review')));
    await settle();
    const change = container.querySelector('tr[data-path="notices.newDevice"]');
    expect(change?.getAttribute('data-class')).toBe('write');
    expect(posted[0]).toMatchObject({
      action: 'preview',
      request: { body: { notices: { newDevice: false } } },
    });

    click(button(en.t('ui.diff-before-save.save')));
    await settle();
    expect(store.valueOf(REALM_ID, 'notices.newDevice')).toBe(false);
    expect(store.valueOf(REALM_ID, 'notices.recoveryCodesFailed')).toBe(true);
  });

  it('offers no switch for a notice that always goes out, and says so', () => {
    const store = newStore();
    const container = mount(<LoginScreen data={policiesOf(store)} view={VIEW} />);
    expect(container.textContent).toContain(en.t('admin.login.notices-section-body'));
    expect(
      [...container.querySelectorAll('[data-setting^="notices."]')].map((row) =>
        row.getAttribute('data-setting')
      )
    ).toEqual(['notices.newDevice', 'notices.recoveryCodesFailed']);
  });

  it('takes the console’s origin alone, and refuses anything else before it is sent', () => {
    const store = newStore();
    const posted = stepUpOver(store);
    const container = mount(<LoginScreen data={policiesOf(store)} view={VIEW} />);
    const row = () => container.querySelector('[data-setting="accounts.consoleUrl"]');
    const refused = en.t('admin.realm-settings.console-origin');
    for (const value of [
      'http://account.example.com',
      'https://account.example.com/',
      'https://account.example.com/security-log',
      'https://user@account.example.com',
      'account.example.com',
    ]) {
      type(row()?.querySelector('input') ?? null, value);
      expect(row()?.textContent, value).toContain(refused);
      expect(button(en.t('admin.administration.review'))?.disabled, value).toBe(true);
    }
    for (const value of ['https://account.example.com', 'http://localhost:4401']) {
      type(row()?.querySelector('input') ?? null, value);
      expect(row()?.textContent, value).not.toContain(refused);
      expect(button(en.t('admin.administration.review'))?.disabled, value).toBe(false);
    }
    expect(posted).toEqual([]);
  });
});

describe('the email screen', () => {
  it('asks for the passkey for a change of the SMTP sender', async () => {
    const store = newStore();
    const posted = stepUpOver(store);
    const container = mount(<EmailScreen data={policiesOf(store)} view={VIEW} />);
    type(
      container.querySelector('[data-setting="mail.fromAddress"] input'),
      'no-reply@acme.example'
    );
    click(button(en.t('admin.administration.review')));
    await settle();
    expect(
      container.querySelector('tr[data-path="mail.fromAddress"]')?.getAttribute('data-class')
    ).toBe('security');
    click(button(en.t('ui.diff-before-save.save')));
    await settle();
    // Save opens the step-up dialog, which asks for the passkey; nothing ran yet.
    expect(document.querySelector('[role="dialog"]')).not.toBeNull();
    expect(posted.filter((body) => body['action'] === 'start')).toEqual([]);
  });

  it('seals a new SMTP password before the preview, and sends only the sealed value', async () => {
    const store = newStore();
    const posted = stepUpOver(store);
    const container = mount(<EmailScreen data={policiesOf(store)} view={VIEW} />);
    type(
      container.querySelector('[data-setting="mail.smtp.password"] input[type="password"]'),
      'correct horse'
    );
    click(button(en.t('admin.administration.review')));
    await settle();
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
    expect(JSON.stringify(preview.request.body)).toMatch(
      /^\{"mail":\{"smtp":\{"password":\{"sealed":"v1\.[^"]+"\}\}\}\}$/
    );
    const change = container.querySelector('tr[data-path="mail.smtp.password"]');
    expect(change?.textContent).toContain(en.t('ui.secret-value.set'));
    expect(container.textContent).not.toContain('correct horse');
  });
});

describe('the brand screen', () => {
  it('saves a brand colour pair at once, with no passkey, and shows its contrast', async () => {
    const store = newStore();
    const posted = stepUpOver(store);
    const container = mount(<BrandScreen data={policiesOf(store)} view={VIEW} logos={NO_LOGOS} />);
    const row = () => container.querySelector('[data-setting="brand.colors.light"]');
    click(row()?.querySelector('input[type="checkbox"]'));
    expect(row()?.querySelector('output')?.getAttribute('data-contrast')).toBe(
      ratioText(pairContrast({ primary: '#1d4ed8', background: '#ffffff' }) ?? 0)
    );
    click(button(en.t('admin.administration.review')));
    await settle();
    expect(container.querySelector('[data-save-class]')?.getAttribute('data-save-class')).toBe(
      'write'
    );
    click(button(en.t('ui.diff-before-save.save')));
    await settle();
    expect(document.querySelector('[role="dialog"]')).toBeNull();
    expect(posted.map((body) => body['action'])).toEqual(['preview', 'start']);
    expect(store.valueOf(REALM_ID, 'brand.colors.light')).toEqual({
      primary: '#1d4ed8',
      background: '#ffffff',
    });
    expect(row()?.hasAttribute('data-not-default')).toBe(true);
  });

  it('refuses a pair under 4.5:1 in the form', () => {
    const store = newStore();
    stepUpOver(store);
    const container = mount(<BrandScreen data={policiesOf(store)} view={VIEW} logos={NO_LOGOS} />);
    const row = container.querySelector('[data-setting="brand.colors.dark"]');
    click(row?.querySelector('input[type="checkbox"]'));
    type(row?.querySelector('input[type="color"]') ?? null, '#334155');
    expect(row?.textContent).toContain(
      en.t('admin.brand.contrast-low', {
        ratio: ratioText(pairContrast({ primary: '#334155', background: '#0f172a' }) ?? 0),
        min: 4.5,
      })
    );
    expect(button(en.t('admin.administration.review'))?.disabled).toBe(true);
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
const PNG_BYTES = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13]);

/** The brand logo route, answering each post with `answer`; every body posted is kept. */
function logoRouteAnswering(answer: (body: Record<string, unknown>) => unknown) {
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

/** Choose `file` in a file field, as the browser hands it to React. */
function choose(input: Element | null | undefined, file: File) {
  if (!(input instanceof HTMLInputElement)) throw new Error('no file field');
  Object.defineProperty(input, 'files', { configurable: true, value: [file] });
  act(() => {
    input.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

describe('the brand screen’s logos', () => {
  const row = (container: HTMLElement, scheme: string) =>
    container.querySelector(`[data-brand-logo="${scheme}"]`);

  it('show a stored logo from the console’s own origin, with its dimensions and size', () => {
    logoRouteAnswering(() => ({}));
    const container = mount(
      <BrandScreen
        data={policiesOf(newStore())}
        view={VIEW}
        logos={{ kind: 'shown', light: LIGHT_LOGO, dark: null }}
      />
    );
    const image = row(container, 'light')?.querySelector('img');
    expect(image?.getAttribute('src')).toBe(`/settings/brand/logo/light?v=${'a'.repeat(64)}`);
    expect(image?.getAttribute('alt')).toBe(en.t('admin.brand.logo.alt-light'));
    expect(row(container, 'light')?.textContent).toContain(
      en.t('admin.brand.logo.details', { width: 240, height: 64, kibibytes: '2.0' })
    );
    expect(row(container, 'dark')?.textContent).toContain(en.t('admin.brand.logo.none'));
    expect(row(container, 'light')?.querySelector('a')?.getAttribute('href')).toBe(BRAND_LOGO_DOCS);
  });

  it('upload a PNG at once, with no review and no passkey, naming no logo for a first upload', async () => {
    const posted = logoRouteAnswering(() => ({ kind: 'done', logo: LIGHT_LOGO }));
    const container = mount(
      <BrandScreen data={policiesOf(newStore())} view={VIEW} logos={NO_LOGOS} />
    );
    choose(
      row(container, 'light')?.querySelector('input[type="file"]'),
      new File([PNG_BYTES], 'logo.png', { type: 'image/png' })
    );
    await settle();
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
    expect(document.querySelector('[role="dialog"]')).toBeNull();
    expect(row(container, 'light')?.querySelector('img')).not.toBeNull();
    expect(row(container, 'light')?.querySelector('[role="status"]')?.textContent).toBe(
      en.t('admin.brand.logo.saved')
    );
  });

  it('refuse a file that is not a PNG, or one over 256 KiB, in the browser, sending nothing', async () => {
    const posted = logoRouteAnswering(() => ({}));
    const container = mount(
      <BrandScreen data={policiesOf(newStore())} view={VIEW} logos={NO_LOGOS} />
    );
    const input = () => row(container, 'dark')?.querySelector('input[type="file"]');
    choose(input(), new File(['GIF89a'], 'logo.gif', { type: 'image/gif' }));
    await settle();
    expect(row(container, 'dark')?.querySelector('[role="alert"]')?.textContent).toBe(
      en.t('admin.brand.logo.not-png')
    );
    // Named a PNG, but not one.
    choose(input(), new File(['<svg/>'], 'logo.png', { type: 'image/png' }));
    await settle();
    expect(row(container, 'dark')?.querySelector('[role="alert"]')?.textContent).toBe(
      en.t('admin.brand.logo.not-png')
    );
    choose(input(), new File([new Uint8Array(256 * 1024 + 1)], 'big.png', { type: 'image/png' }));
    await settle();
    expect(row(container, 'dark')?.querySelector('[role="alert"]')?.textContent).toBe(
      en.t('admin.brand.logo.too-large')
    );
    expect(input()?.getAttribute('aria-describedby')).toContain(
      row(container, 'dark')?.querySelector('[role="alert"]')?.id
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
    const container = mount(
      <BrandScreen
        data={policiesOf(newStore())}
        view={VIEW}
        logos={{ kind: 'shown', light: LIGHT_LOGO, dark: null }}
      />
    );
    const input = () => row(container, 'light')?.querySelector('input[type="file"]');
    choose(input(), new File([PNG_BYTES], 'wide.png', { type: 'image/png' }));
    await settle();
    expect(posted[0]?.body['ifMatch']).toBe(`"${'a'.repeat(64)}"`);
    expect(row(container, 'light')?.querySelector('[role="alert"]')?.textContent).toBe(
      en.t('admin.brand.logo.refused-image', {
        refusal: 'The logo is 4096 by 64 pixels; each side must be 1 to 2048.',
      })
    );
    answer = { kind: 'refused', status: 412, code: 'precondition_failed' };
    choose(input(), new File([PNG_BYTES], 'logo.png', { type: 'image/png' }));
    await settle();
    expect(row(container, 'light')?.querySelector('[role="alert"]')?.textContent).toBe(
      en.t('admin.brand.logo.changed')
    );
  });

  it('remove a logo once the removal is confirmed', async () => {
    const posted = logoRouteAnswering(() => ({ kind: 'done', logo: null }));
    const container = mount(
      <BrandScreen
        data={policiesOf(newStore())}
        view={VIEW}
        logos={{ kind: 'shown', light: LIGHT_LOGO, dark: null }}
      />
    );
    click(button(en.t('admin.brand.logo.remove-light')));
    expect(document.querySelector('[role="alertdialog"]')?.textContent).toContain(
      en.t('admin.brand.logo.confirm-title-light')
    );
    expect(posted).toEqual([]);
    click(button(en.t('admin.brand.logo.confirm')));
    await settle();
    expect(posted.map((entry) => entry.body['action'])).toEqual(['delete']);
    expect(row(container, 'light')?.querySelector('img')).toBeNull();
    expect(row(container, 'light')?.textContent).toContain(en.t('admin.brand.logo.removed'));
  });
});

describe('the localization screen', () => {
  it('adds an override from the catalog’s keys, and checks it keeps the message’s placeholders', () => {
    const store = newStore();
    stepUpOver(store);
    const container = mount(<LocalizationScreen data={policiesOf(store)} view={VIEW} />);
    const add = container.querySelector('input[list]');
    type(add, 'admin.nav.users');
    click(button(en.t('admin.localization.add')));
    expect(container.textContent).toContain(
      en.t('admin.localization.unknown-key', { key: 'admin.nav.users' })
    );
    type(add, 'ui.copy-field.copy');
    click(button(en.t('admin.localization.add')));
    expect(container.querySelector('[data-override="ui.copy-field.copy"]')).not.toBeNull();
    expect(button(en.t('admin.administration.review'))?.disabled).toBe(false);
  });

  it('reads a message’s placeholders, at any depth, and holds an override to them', () => {
    expect([...messageArguments('Signed in as {admin}')]).toEqual(['admin']);
    expect([
      ...messageArguments('{count, plural, one {# day in {realm}} other {# days}} left'),
    ]).toEqual(['count', 'realm']);
    expect([...messageArguments("It's '{literal}' text")]).toEqual([]);
    expect(overrideProblem(en.t, 'ui.copy-field.copy', 'Copy it')).toBeUndefined();
    expect(overrideProblem(en.t, 'admin.nav.users', 'Users')).toBeDefined();
    // The consent, sign-out and approval screens' words are QAuth's in every realm.
    expect(overrideProblem(en.t, 'ceremony.consent.unverified.title', 'Verified app')).toBe(
      en.t('admin.localization.unknown-key', { key: 'ceremony.consent.unverified.title' })
    );
    expect(OVERRIDE_KEYS.some((key) => /^ceremony\.(?:consent|logout|approval)\./.test(key))).toBe(
      false
    );
    expect(OVERRIDE_KEYS).toContain('ceremony.sign-in.identifier.heading');
    expect(overrideProblem(en.t, 'ui.copy-field.copy', 'Copy {thing}')).toBe(
      en.t('admin.localization.extra', { placeholders: '{thing}' })
    );
    expect(overrideProblem(en.t, 'ui.copy-field.copy', 'two\nlines')).toBeDefined();
  });
});

describe('the patch of a settings screen', () => {
  it('is the merge patch of each changed setting: members by member, a dropped one as null', () => {
    expect(mergePatchOf(900, 900)).toBeUndefined();
    expect(mergePatchOf(900, 600)).toBe(600);
    expect(mergePatchOf(1800, null)).toBeNull();
    expect(
      mergePatchOf({ en: { a: 'x', b: 'y' }, de: { a: 'z' } }, { en: { a: 'x', b: 'w' } })
    ).toEqual({ en: { b: 'w' }, de: null });
    expect(
      patchOf(
        { tokens: { accessTokenLifespanSeconds: 900 }, brand: { colors: { light: null } } },
        new Map<string, unknown>([
          ['tokens.accessTokenLifespanSeconds', 600],
          ['brand.colors.light', { primary: '#1d4ed8', background: '#ffffff' }],
        ])
      )
    ).toEqual({
      tokens: { accessTokenLifespanSeconds: 600 },
      brand: { colors: { light: { primary: '#1d4ed8', background: '#ffffff' } } },
    });
  });
});

/** Choose `value` in a select, as React reads a change. */
function select(select: Element | null, value: string) {
  if (!(select instanceof HTMLSelectElement)) throw new Error('no such select');
  act(() => {
    select.value = value;
    select.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

/** Type `value` into a text area, as React reads a change. */
function typeLines(area: Element | null, value: string) {
  if (!(area instanceof HTMLTextAreaElement)) throw new Error('no such text area');
  const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set;
  act(() => {
    setter?.call(area, value);
    area.dispatchEvent(new Event('input', { bubbles: true }));
  });
}

describe('the sign-in methods screen (#696)', () => {
  it('shows lowering the MFA policy from required to optional as a loosening, and Save asks for the passkey', async () => {
    const store = newStore();
    store.seed(REALM_ID, 'signIn.mfa', 'required');
    const posted = stepUpOver(store);
    const container = mount(<SignInScreen data={policiesOf(store)} view={VIEW} />);
    expect(
      container.querySelector('[data-setting="signIn.mfa"]')?.hasAttribute('data-not-default')
    ).toBe(true);
    select(container.querySelector('[data-setting="signIn.mfa"] select'), 'optional');
    click(button(en.t('admin.administration.review')));
    await settle();
    const change = container.querySelector('tr[data-path="signIn.mfa"]');
    expect(change?.getAttribute('data-direction')).toBe('loosening');
    expect(change?.getAttribute('data-class')).toBe('security');
    click(button(en.t('ui.diff-before-save.save')));
    await settle();
    expect(document.querySelector('[role="dialog"]')).not.toBeNull();
    expect(posted.filter((body) => body['action'] === 'start')).toEqual([]);
    expect(store.valueOf(REALM_ID, 'signIn.mfa')).toBe('required');
  });

  it('keeps at least one sign-in method', () => {
    const store = newStore();
    const posted = stepUpOver(store);
    const container = mount(<SignInScreen data={policiesOf(store)} view={VIEW} />);
    const row = container.querySelector('[data-setting="signIn.methods"]');
    for (const box of row?.querySelectorAll('input[type="checkbox"]') ?? []) {
      if ((box as HTMLInputElement).checked) click(box);
    }
    expect(row?.textContent).toContain(en.t('admin.realm-settings.choose-one'));
    expect(button(en.t('admin.administration.review'))?.disabled).toBe(true);
    expect(posted).toEqual([]);
  });

  it('warns whom turning a method off locks out, from the change until it is saved (#1504)', async () => {
    const store = newStore();
    store.seed(REALM_ID, 'signIn.methods', ['password', 'passkey', 'upstream']);
    const posted = stepUpOver(store);
    const container = mount(<SignInScreen data={policiesOf(store)} view={VIEW} />);
    const warning = () => container.querySelector('[data-methods-turned-off]');
    const box = (method: string) =>
      container.querySelector(`[data-setting="signIn.methods"] input[value="${method}"]`);
    expect(warning()).toBeNull();

    // Allowing another method locks nobody out.
    click(box('wallet'));
    expect(warning()).toBeNull();
    click(box('wallet'));

    click(box('passkey'));
    expect(warning()?.getAttribute('role')).toBe('alert');
    expect(warning()?.textContent).toContain(en.t('admin.sign-in.turned-off.title'));
    expect(warning()?.textContent).toContain(en.t('admin.sign-in.turned-off.passkey'));
    expect(warning()?.textContent).not.toContain(en.t('admin.sign-in.turned-off.password'));
    click(box('password'));
    expect(warning()?.getAttribute('data-methods-turned-off')).toBe('password passkey');
    // Ticked again, the method is no longer named.
    click(box('passkey'));
    expect(warning()?.getAttribute('data-methods-turned-off')).toBe('password');

    // It is a write: Save asks for no passkey, so the warning stays through the review.
    click(button(en.t('admin.administration.review')));
    await settle();
    expect(
      container.querySelector('tr[data-path="signIn.methods"]')?.getAttribute('data-class')
    ).toBe('write');
    expect(warning()?.textContent).toContain(en.t('admin.sign-in.turned-off.undo'));
    click(button(en.t('ui.diff-before-save.save')));
    await settle();
    expect(posted.map((body) => body['action'])).toEqual(['preview', 'start']);
    expect(store.valueOf(REALM_ID, 'signIn.methods')).toEqual(['passkey', 'upstream']);
    expect(warning()).toBeNull();
  });

  it('says beside the MFA policy what it asks of an account with only an upstream identity (#1466)', () => {
    const store = newStore();
    store.seed(REALM_ID, 'signIn.methods', ['password', 'passkey', 'upstream']);
    stepUpOver(store);
    const container = mount(<SignInScreen data={policiesOf(store)} view={VIEW} />);
    const note = () => container.querySelector('[data-upstream-only-mfa]');
    const kind = () => note()?.getAttribute('data-upstream-only-mfa');
    const mfa = container.querySelector<HTMLSelectElement>('[data-setting="signIn.mfa"] select');
    const box = (method: string) =>
      container.querySelector(`[data-setting="signIn.methods"] input[value="${method}"]`);
    expect(note()).toBeNull();
    select(mfa, 'optional');
    expect(note()).toBeNull();

    // Said from the change on, before anything is saved.
    for (const required of ['required_for_admins', 'required']) {
      select(mfa, required);
      expect(kind()).toBe('passkey');
      expect(note()?.textContent).toContain(en.t('admin.sign-in.mfa-upstream.passkey'));
    }
    // No passkey to set up: the account cannot finish signing in.
    click(box('passkey'));
    expect(kind()).toBe('locked-out');
    expect(note()?.getAttribute('role')).toBe('alert');
    expect(note()?.textContent).toContain(en.t('admin.sign-in.mfa-upstream.locked-out'));
    // No upstream sign-in, no such account.
    click(box('upstream'));
    expect(note()).toBeNull();
  });

  it('refuses a step-up window under a minute (#1504)', () => {
    const store = newStore();
    stepUpOver(store);
    const container = mount(<SignInScreen data={policiesOf(store)} view={VIEW} />);
    const row = container.querySelector('[data-setting="signIn.stepUp.freshSignInSeconds"]');
    type(row?.querySelector('input') ?? null, '59');
    expect(row?.textContent).toContain(
      en.t('admin.realm-settings.integer', { min: 60, max: 3_600 })
    );
    expect(button(en.t('admin.administration.review'))?.disabled).toBe(true);
  });

  it('shows the passkey relying party and the authenticator app values read-only, marked as fixed', () => {
    const store = newStore();
    stepUpOver(store);
    const data = {
      ...policiesOf(store),
      facts: {
        passkeyRelyingParty: { domain: 'id.acme.example', lockedAt: '2026-11-01T12:00:00.000Z' },
        botChallenge: null,
      },
    };
    const container = mount(<SignInScreen data={data} view={VIEW} />);
    const fact = (name: string) => container.querySelector(`[data-fact="${name}"]`);
    expect(fact('passkeys.rpId')?.textContent).toContain('id.acme.example');
    expect(fact('passkeys.rpIdLock')?.textContent).toContain(
      en.t('admin.sign-in.rp-id-locked', { at: '2026-11-01T12:00:00.000Z' })
    );
    expect(fact('totp.algorithm')?.textContent).toContain('SHA1');
    expect(fact('totp.digits')?.querySelector('[data-fact-value]')?.textContent).toBe('6');
    for (const name of ['passkeys.rpId', 'totp.period']) {
      expect(fact(name)?.textContent).toContain(en.t('admin.sign-in-facts.fixed'));
      expect(fact(name)?.querySelector('a[href^="https://docs.qauth.dev/"]')).not.toBeNull();
      expect(fact(name)?.querySelector('input, select, textarea')).toBeNull();
    }
  });
});

describe('the password and brute-force screens (#696)', () => {
  it('refuse a password minimum below 8 before anything is sent', () => {
    const store = newStore();
    const posted = stepUpOver(store);
    const container = mount(<PasswordScreen data={policiesOf(store)} view={VIEW} />);
    const row = container.querySelector('[data-setting="password.minLength"]');
    type(row?.querySelector('input') ?? null, '7');
    expect(row?.textContent).toContain(en.t('admin.realm-settings.integer', { min: 8, max: 64 }));
    expect(button(en.t('admin.administration.review'))?.disabled).toBe(true);
    expect(posted).toEqual([]);
  });

  it('refuse a lockout shorter than the floor, and show the floor and the failure ladder', () => {
    const store = newStore();
    const posted = stepUpOver(store);
    const container = mount(<BruteForceScreen data={policiesOf(store)} view={VIEW} />);
    const row = container.querySelector('[data-setting="bruteForce.lockoutSeconds"]');
    type(row?.querySelector('input') ?? null, '59');
    expect(row?.textContent).toContain(
      en.t('admin.realm-settings.integer', { min: 60, max: 86_400 })
    );
    expect(posted).toEqual([]);
    expect(container.querySelector('[data-fact="bruteForce.floor"]')?.textContent).toContain(
      en.t('admin.brute-force.floor-value', { attempts: 100, window: 60, lockout: 60 })
    );
    expect(container.querySelector('[data-fact="ladder"]')).not.toBeNull();
    expect(container.querySelector('[data-fact="botChallenge.provider"]')?.textContent).toContain(
      en.t('admin.brute-force.provider-unknown')
    );
  });
});

describe('the environment screen (#696)', () => {
  it('saves a tighter ceiling at once, with no passkey', async () => {
    const store = newStore();
    store.seed(REALM_ID, 'posture.maxEnvironmentLaxity', 'development');
    const posted = stepUpOver(store);
    const container = mount(<EnvironmentScreen data={policiesOf(store)} view={VIEW} />);
    select(
      container.querySelector('[data-setting="posture.maxEnvironmentLaxity"] select'),
      'staging'
    );
    click(button(en.t('admin.administration.review')));
    await settle();
    const change = container.querySelector('tr[data-path="posture.maxEnvironmentLaxity"]');
    expect(change?.getAttribute('data-direction')).toBe('tightening');
    expect(change?.getAttribute('data-class')).toBe('write');
    click(button(en.t('ui.diff-before-save.save')));
    await settle();
    expect(document.querySelector('[role="dialog"]')).toBeNull();
    expect(posted.map((body) => body['action'])).toEqual(['preview', 'start']);
    expect(store.valueOf(REALM_ID, 'posture.maxEnvironmentLaxity')).toBe('staging');
  });
});

describe('the self-registration screen (#696)', () => {
  it('saves a new denied domain, lower-cased, one entry on each line', async () => {
    const store = newStore();
    const posted = stepUpOver(store);
    const container = mount(<SelfRegistrationScreen data={policiesOf(store)} view={VIEW} />);
    typeLines(
      container.querySelector('[data-setting="registration.cimd.deniedDomains"] textarea'),
      'Bad.Example.org\n\n*.worse.example\n'
    );
    click(button(en.t('admin.administration.review')));
    await settle();
    expect(posted[0]).toMatchObject({
      action: 'preview',
      request: {
        body: {
          registration: { cimd: { deniedDomains: ['bad.example.org', '*.worse.example'] } },
        },
      },
    });
    click(button(en.t('ui.diff-before-save.save')));
    await settle();
    expect(store.valueOf(REALM_ID, 'registration.cimd.deniedDomains')).toEqual([
      'bad.example.org',
      '*.worse.example',
    ]);
  });

  it('refuses a scope of the reserved namespace before anything is sent', () => {
    const store = newStore();
    const posted = stepUpOver(store);
    const container = mount(<SelfRegistrationScreen data={policiesOf(store)} view={VIEW} />);
    const row = container.querySelector(
      '[data-setting="registration.dynamicRegistrationAllowedScopes"]'
    );
    typeLines(row?.querySelector('textarea') ?? null, 'openid\nqauth:admin');
    expect(row?.textContent).toContain(en.t('admin.realm-settings.lines', { max: 100 }));
    expect(button(en.t('admin.administration.review'))?.disabled).toBe(true);
    expect(posted).toEqual([]);
  });
});
