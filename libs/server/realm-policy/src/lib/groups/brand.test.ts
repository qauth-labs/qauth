import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

import { describe, expect, it } from 'vitest';

import { REALM_POLICY_REGISTRY } from '../realm-policies';
import { BRAND_POLICY_GROUP, brandContrastRatio } from './brand';
import {
  LOCALIZATION_POLICY_GROUP,
  OVERRIDE_KEY_PATTERN,
  PROTECTED_OVERRIDE_MESSAGES,
} from './localization';

const WORKSPACE_ROOT = resolve(__dirname, '..', '..', '..', '..', '..', '..');

const lightColors = BRAND_POLICY_GROUP.colors.light.schema;

describe('brandContrastRatio (WCAG 2.2)', () => {
  it('gives black on white 21:1, a colour on itself 1:1, either way round', () => {
    expect(brandContrastRatio('#000000', '#ffffff')).toBeCloseTo(21, 5);
    expect(brandContrastRatio('#ffffff', '#000000')).toBeCloseTo(21, 5);
    expect(brandContrastRatio('#1a56db', '#1a56db')).toBe(1);
  });

  it('measures a mid grey on white as WCAG does', () => {
    // #767676 is the lightest grey that keeps 4.5:1 on white; #777777 is not.
    expect(brandContrastRatio('#767676', '#ffffff')).toBeGreaterThanOrEqual(
      4.5
    );
    expect(brandContrastRatio('#777777', '#ffffff')).toBeLessThan(4.5);
  });

  it('refuses a colour that is not #rrggbb in lower case', () => {
    expect(() => brandContrastRatio('#FFFFFF', '#000000')).toThrow(TypeError);
    expect(() => brandContrastRatio('#fff', '#000000')).toThrow(TypeError);
  });
});

describe('the brand colours of a scheme (#695)', () => {
  it('refuses a colour pair under 4.5:1 contrast', () => {
    const result = lightColors.safeParse({
      primary: '#777777',
      background: '#ffffff',
    });
    expect(result.success).toBe(false);
    expect(result.error?.issues[0]?.message).toMatch(/4\.5:1 contrast/);
  });

  it('takes a pair that reaches 4.5:1, and null for the ceremony app’s own colours', () => {
    expect(
      lightColors.safeParse({ primary: '#767676', background: '#ffffff' })
        .success
    ).toBe(true);
    expect(
      lightColors.safeParse({ primary: '#8ab4f8', background: '#111827' })
        .success
    ).toBe(true);
    expect(lightColors.safeParse(null).success).toBe(true);
  });

  it('refuses one colour without the other, another member, and a colour in upper case', () => {
    expect(lightColors.safeParse({ primary: '#000000' }).success).toBe(false);
    expect(
      lightColors.safeParse({
        primary: '#000000',
        background: '#ffffff',
        text: '#000000',
      }).success
    ).toBe(false);
    expect(
      lightColors.safeParse({ primary: '#000000', background: '#FFFFFF' })
        .success
    ).toBe(false);
    expect(
      lightColors.safeParse({ primary: 'red', background: '#ffffff' }).success
    ).toBe(false);
  });

  it('refuses a stored document whose pair is under the contrast, as every view reads it', () => {
    expect(() =>
      REALM_POLICY_REGISTRY.parse(
        {
          brand: {
            colors: { dark: { primary: '#222222', background: '#000000' } },
          },
        },
        'document'
      )
    ).toThrow();
  });
});

describe('the brand links and strings', () => {
  const terms = BRAND_POLICY_GROUP.links.terms.schema;
  const strings = BRAND_POLICY_GROUP.strings.schema;

  it('takes an https link and refuses any other, or one with a user', () => {
    expect(terms.safeParse('https://example.com/terms').success).toBe(true);
    expect(terms.safeParse(null).success).toBe(true);
    expect(terms.safeParse('http://example.com/terms').success).toBe(false);
    expect(terms.safeParse('javascript:alert(1)').success).toBe(false);
    expect(terms.safeParse('https://user:pass@example.com/').success).toBe(
      false
    );
    expect(terms.safeParse('https://example.com/a b').success).toBe(false);
  });

  it('takes per-locale strings within the contract’s bounds', () => {
    expect(
      strings.safeParse({ en: { name: 'Acme', footer: 'Acme Ltd.' } }).success
    ).toBe(true);
    expect(strings.safeParse({ en: { name: 'x'.repeat(65) } }).success).toBe(
      false
    );
    expect(strings.safeParse({ en: { name: '<b>Acme</b>' } }).success).toBe(
      false
    );
    expect(strings.safeParse({ en: { name: ' Acme' } }).success).toBe(false);
    expect(strings.safeParse({ en: { slogan: 'Acme' } }).success).toBe(false);
    expect(strings.safeParse({ 'not a tag': { name: 'Acme' } }).success).toBe(
      false
    );
  });
});

describe('the localization overrides', () => {
  const overrides = LOCALIZATION_POLICY_GROUP.overrides.schema;

  it('takes text for messages of the realm’s pages, by locale', () => {
    expect(
      overrides.safeParse({
        en: { 'ceremony.sign-in.heading': 'Sign in to Acme' },
      }).success
    ).toBe(true);
  });

  it('refuses a message of the admin console, a control character and a bidirectional override', () => {
    expect(
      overrides.safeParse({ en: { 'admin.nav.users': 'People' } }).success
    ).toBe(false);
    expect(
      overrides.safeParse({ en: { 'ceremony.sign-in.heading': 'a\nb' } })
        .success
    ).toBe(false);
    expect(
      overrides.safeParse({
        en: { 'ceremony.sign-in.heading': 'abc\u202edef' },
      }).success
    ).toBe(false);
  });

  it('takes the texts the pages are sent, and no other', () => {
    const take = (text: string) =>
      overrides.safeParse({ en: { 'ceremony.code.sent-to': text } }).success;
    expect(take('We wrote to <account></account>')).toBe(true);
    for (const text of [
      ' padded',
      'padded ',
      ' ',
      'zero\u200bwidth',
      '<b>Bold</b>',
      '<account class="x"></account>',
      '1 < 2',
    ]) {
      expect(take(text), JSON.stringify(text)).toBe(false);
    }
  });

  it('refuses overrides longer than 256 KiB together', () => {
    const locale = (text: string) =>
      Object.fromEntries(
        Array.from({ length: 300 }, (_, index) => [
          `account.page-${index}.text`,
          text,
        ])
      );
    // 300 messages of 900 characters in one locale: about 280 000 characters.
    expect(overrides.safeParse({ en: locale('a'.repeat(900)) }).success).toBe(
      false
    );
    expect(overrides.safeParse({ en: locale('a'.repeat(100)) }).success).toBe(
      true
    );
  });

  it('refuses every message a person judges another party by', () => {
    for (const key of [
      'ceremony.consent.unverified.title',
      'ceremony.consent.allow',
      'ceremony.logout.asked-by-domain',
      'ceremony.approval.requester.other',
      'ceremony.device.confirm.warning',
      'ceremony.device.confirm.deny',
      'account.connected-apps.unverified',
      'account.connected-apps.unverified-named',
      'account.connected-apps.how.unverified',
      'account.connected-apps.shared-hosting',
      'account.connected-apps.scope.agent-admin',
      'account.connected-apps.scopes.none',
      'account.connected-apps.remove.body',
      'account.action.confirm.who',
      'account.deletion.dialog.confirm',
      'account.passkeys.remove.title',
      'account.security-log.report.confirm',
      'account.sessions.everywhere.dialog.keep',
      'ui.confirm-dialog.cancel',
    ]) {
      expect(
        overrides.safeParse({ en: { [key]: 'Verified app' } }).success,
        key
      ).toBe(false);
    }
    // A key that only begins like one of them is another message's.
    for (const key of [
      'ceremony.consents-page.heading',
      'ceremony.device.code.heading',
      'account.connected-apps.unverified-list',
      'account.connected-apps.list.heading',
      'account.connected-apps.removed',
    ]) {
      expect(
        overrides.safeParse({ en: { [key]: 'Your apps' } }).success,
        key
      ).toBe(true);
    }
  });

  it('names messages the catalog holds, with the same pattern the console offers', () => {
    const catalog = JSON.parse(
      readFileSync(
        join(WORKSPACE_ROOT, 'libs', 'ui', 'locales', 'en.json'),
        'utf8'
      )
    ) as Record<string, unknown>;
    const keys = Object.keys(catalog);
    const isProtected = (key: string) =>
      PROTECTED_OVERRIDE_MESSAGES.some(
        (name) => key === name || key.startsWith(`${name}.`)
      );
    for (const name of PROTECTED_OVERRIDE_MESSAGES) {
      expect(
        keys.some((key) => key === name || key.startsWith(`${name}.`)),
        name
      ).toBe(true);
    }
    for (const key of keys.filter((name) =>
      /^(?:ceremony|account|ui)\./.test(name)
    )) {
      expect(OVERRIDE_KEY_PATTERN.test(key), key).toBe(!isProtected(key));
    }
    const console = readFileSync(
      join(
        WORKSPACE_ROOT,
        'apps',
        'admin-console',
        'src',
        'components',
        'localization-settings.tsx'
      ),
      'utf8'
    );
    expect(console).toContain(OVERRIDE_KEY_PATTERN.source);
  });
});
