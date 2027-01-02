import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import { MESSAGE_KEYS, type MessageKey } from './catalog';
import { PSEUDO_LOCALE } from './locales';
import { pseudoLocalize } from './pseudo';
import { type Messages, resolveMessages } from './resolve-messages';
import {
  createTranslator,
  type RichValues,
  type Translator,
  translatorFor,
} from './translator';

/** English, with `key` set to `message`. */
const withMessage = (key: MessageKey, message: string): Messages => ({
  ...resolveMessages('en'),
  [key]: message,
});

describe('a translator', () => {
  it('fills a message’s arguments', () => {
    expect(
      translatorFor('en').t('ui.copy-field.copied-status', {
        label: 'Client ID',
      })
    ).toBe('Client ID copied');
  });

  it('formats a plural by the locale’s rules', () => {
    const plural =
      '{count, plural, =0 {no codes} one {# code} other {# codes}} left';
    const en = createTranslator('en', withMessage('ceremony.title', plural));
    expect(en.t('ceremony.title', { count: 0 })).toBe('no codes left');
    expect(en.t('ceremony.title', { count: 1 })).toBe('1 code left');
    expect(en.t('ceremony.title', { count: 1200 })).toBe('1,200 codes left');
    // Another locale's plural rules and digits: Polish has a "few" form, and groups with a space.
    const pl = createTranslator(
      'pl',
      withMessage(
        'ceremony.title',
        '{count, plural, one {# kod} few {# kody} many {# kodów} other {# kodu}}'
      )
    );
    expect(pl.t('ceremony.title', { count: 3 })).toBe('3 kody');
    expect(pl.t('ceremony.title', { count: 5 })).toBe('5 kodów');
  });

  it('formats dates and numbers with Intl in its locale', () => {
    const when = new Date(Date.UTC(2026, 11, 10, 9, 30));
    const options = { dateStyle: 'long', timeZone: 'UTC' } as const;
    expect(translatorFor('en').formatDate(when, options)).toBe(
      'December 10, 2026'
    );
    expect(createTranslator('de').formatDate(when, options)).toBe(
      '10. Dezember 2026'
    );
    expect(translatorFor('en').formatNumber(1234567.891)).toBe('1,234,567.891');
    expect(createTranslator('de').formatNumber(1234567.891)).toBe(
      '1.234.567,891'
    );
    expect(
      createTranslator('fr').formatNumber(0.25, { style: 'percent' })
    ).toBe('25 %');
    // A date or number argument of a message is formatted the same way.
    const de = createTranslator(
      'de',
      withMessage('ceremony.title', 'Bis {when, date, long}')
    );
    expect(de.t('ceremony.title', { when })).toBe('Bis 10. Dezember 2026');
  });

  it('keeps a message’s tags as text in t(), and renders them as elements in rich()', () => {
    const translator = translatorFor('en');
    expect(translator.t('ui.secret-reveal.warning')).toContain(
      '<strong>not</strong>'
    );
    const node = translator.rich('ui.secret-reveal.warning', {
      strong: (chunks) => <strong>{chunks}</strong>,
    });
    expect(renderToStaticMarkup(<p>{node}</p>)).toBe(
      '<p>Copy this secret now. For your security, it will <strong>not</strong> be shown again. If you lose it you will have to regenerate it.</p>'
    );
  });

  it('writes values as text, never as HTML', () => {
    const node = translatorFor('en').rich('ui.error-page.trace-id', {
      label: 'Trace ID',
      traceId: '<img src=x onerror=alert(1)>',
      code: (chunks) => <code>{chunks}</code>,
    });
    expect(renderToStaticMarkup(<p>{node}</p>)).toBe(
      '<p>Trace ID: <code>&lt;img src=x onerror=alert(1)&gt;</code></p>'
    );
  });

  it('falls back to the English message when a translation fails to format', () => {
    // A translated message that names an argument the page does not pass.
    const broken = createTranslator(
      'de',
      withMessage('ui.copy-field.copied-status', '{nicht} kopieren')
    );
    expect(
      broken.t('ui.copy-field.copied-status', { label: 'Client ID' })
    ).toBe('Client ID copied');
  });

  it('throws when the English message itself cannot take the values', () => {
    expect(() =>
      translatorFor('en').t('ui.copy-field.copied-status')
    ).toThrow();
  });

  it('names its locale and direction', () => {
    expect(translatorFor('en')).toMatchObject({ locale: 'en', dir: 'ltr' });
    expect(createTranslator('ar')).toMatchObject({ locale: 'ar', dir: 'rtl' });
  });

  it('is made once per installed locale, and anew for any other', () => {
    expect(translatorFor('en')).toBe(translatorFor('en'));
    expect(translatorFor(PSEUDO_LOCALE)).toBe(translatorFor(PSEUDO_LOCALE));
    expect(translatorFor('de')).not.toBe(translatorFor('de'));
  });
});

describe('a realm’s override', () => {
  const label = 'ui.copy-field.copied-status';
  const own = 'Client ID copied';

  it('wins over the catalog’s message', () => {
    const t = translatorFor('en', { [label]: 'Take {label}' });
    expect(t.t(label, { label: 'Client ID' })).toBe('Take Client ID');
    expect(t.t('ceremony.title')).toBe('Sign in');
    expect(translatorFor('en').t(label, { label: 'Client ID' })).toBe(own);
  });

  it.each([
    ['is no ICU MessageFormat', '{label copied'],
    ['names an argument the page does not pass', '{thing} copied'],
    [
      'names an argument in a branch that is not taken',
      '{label, select, x {{thing}} other {y}}',
    ],
    ['names a member every object has', '{constructor} copied'],
    ['formats its argument as what it is not', '{label, date, long}'],
  ])('shows the catalog’s message when it %s', (_case, text) => {
    expect(
      translatorFor('en', { [label]: text }).t(label, { label: 'Client ID' })
    ).toBe(own);
  });

  it('renders the tags of its message, and shows the catalog’s where one is missing', () => {
    const shown = (text: string) =>
      renderToStaticMarkup(
        <p>
          {translatorFor('en', { 'ceremony.code.sent-to': text }).rich(
            'ceremony.code.sent-to',
            {
              account: (chunks) => <b data-personal="address">{chunks}</b>,
            }
          )}
        </p>
      );
    const account = '<b data-personal="address"></b>';
    expect(shown('We wrote to <account></account>.')).toBe(
      `<p>We wrote to ${account}.</p>`
    );
    expect(shown('We <i>wrote</i> to <account></account>.')).toBe(
      `<p>We wrote to ${account}.</p>`
    );
    for (const text of ['We wrote to you.', 'To <account>', 'To {account}']) {
      expect(shown(text), text).toBe(`<p>Sent to ${account}</p>`);
    }
  });

  it('gives way to the locale’s own message, not the English one', () => {
    const pseudo = translatorFor(PSEUDO_LOCALE, { [label]: '{broken' });
    expect(pseudo.t(label, { label: 'Client ID' })).toBe(
      '[Client ID çöþîéð öñé]'
    );
  });

  it('is never kept for a page without overrides', () => {
    expect(translatorFor('en', {})).not.toBe(translatorFor('en'));
    expect(translatorFor('en', null)).toBe(translatorFor('en'));
  });
});

describe('the test locale', () => {
  const pseudo = translatorFor(PSEUDO_LOCALE);

  it('accents every letter and keeps the message’s shape', () => {
    expect(
      pseudo.t('ui.copy-field.copied-status', { label: 'Client ID' })
    ).toBe('[Client ID çöþîéð öñé]');
    expect(pseudo.t('ceremony.title')).toBe('[Šîĝñ îñ öñé]');
  });

  it('maps each ASCII letter to one other character', () => {
    const [literal] = pseudoLocalize(
      'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'
    );
    const text = (
      pseudoLocalize(
        'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'
      )[1] as {
        value: string;
      }
    ).value;
    expect(literal).toMatchObject({ value: '[' });
    expect(Array.from(text)).toHaveLength(52);
    expect(text).not.toMatch(/[A-Za-z]/);
  });

  it('makes every message of the catalog at least 30% longer, with the same values', () => {
    const values: RichValues = {
      label: 'L',
      step: 's',
      page: 'P',
      tab: 'T',
      console: 'C',
      traceId: 'T',
      strong: (chunks) => chunks,
      code: (chunks) => chunks,
      account: (chunks) => chunks,
      wait: (chunks) => chunks,
      link: (chunks) => chunks,
      duration: 'D',
      site: 'S',
      host: (chunks) => chunks,
      scheme: (chunks) => chunks,
      url: (chunks) => chunks,
      name: (chunks) => chunks,
      id: (chunks) => chunks,
      issuer: (chunks) => chunks,
      resource: (chunks) => chunks,
      terms: (chunks) => chunks,
      value: (chunks) => chunks,
      when: (chunks) => chunks,
      // The tree an agent's consent allows (#1714).
      adapters: (chunks) => chunks,
      // What an agent of a client may do, by credential adapter, in the admin console (#1741).
      adapter: 'A',
      location: 'L',
      date: 'D',
      levels: 2,
      length: 8,
      minutes: 10,
      seconds: 60,
      min: 15,
      max: 256,
      example: 'E',
      digits: 6,
      package: 'K',
      admin: 'A',
      person: 'P',
      errorCode: 'E',
      enabled: 'true',
      count: 2,
      reason: 'denied',
      feature: 'F',
      defaultValue: 'V',
      state: 'S',
      setting: 'S',
      scope: 'Q',
      phrase: 'P',
      column: 'C',
      realm: 'R',
      role: 'R',
      target: 'T',
      accountId: 'A',
      grant: 'G',
      time: 'T',
      kids: 'K',
      description: 'D',
      serviceAccount: 'S',
      issuerUrl: 'I',
      subject: 'S',
      operation: 'O',
      given: 1,
      required: 2,
      effects: 'E',
      address: 'A',
      group: 'G',
      client: 'C',
      // Who gave a client the name no one verified, in the admin console's pickers.
      origin: 'self',
      attribute: 'A',
      // An account's sessions, consents and linked accounts in the admin console (#699).
      methods: 'M',
      used: 'U',
      ends: 'E',
      agent: 'A',
      kind: 'K',
      scopes: 'S',
      clientId: 'C',
      type: 'T',
      sid: 'S',
      provider: 'P',
      resourceUri: 'R',
      // A client's own sign-in policy in the admin console (#1511).
      mode: 'M',
      // An account's required actions in the admin console (#700).
      action: 'A',
      // The realm settings screens of the admin console (#695).
      ratio: '4.5',
      key: 'K',
      original: 'O',
      placeholders: 'P',
      header: 'H',
      width: 512,
      height: 128,
      kibibytes: '12.5',
      refusal: 'R',
      // The sign-in policy screens of the admin console (#696).
      at: 'A',
      steps: 1,
      attempts: 100,
      window: 60,
      lockout: 60,
      free: 5,
      first: 1,
      longest: 15,
      ceiling: 100,
      // #697: the user profile screen.
      requirement: 'R',
      editor: 'E',
      field: 'F',
      // #702: the scope catalog screens.
      locale: 'L',
      // #706: the event viewers.
      days: 90,
      number: 1,
      // #707: the realm file screens.
      file: 'F',
      sandbox: 'S',
      live: 'L',
      permissions: 'P',
      path: 'P',
      tightening: 1,
      loosening: 1,
      neutral: 1,
      digest: 'D',
      // #603: the add-app wizard.
      app: 'A',
      environment: 'E',
      // #688: the account console's sessions.
      region: 'R',
      country: 'C',
      device: 'D',
      // #689: the account console's security log.
      city: 'C',
      // #686: the account console's passkeys.
      passkey: 'P',
      uri: 'U',
      // #692: the account console's account deletion.
      word: 'W',
      // #607: the search box.
      query: 'Q',
      // #701: a client's secrets, sessions and refresh tokens, shared by the portal and the console.
      created: 'C',
      signedIn: 'S',
      since: 'S',
      granted: 'G',
      refreshed: 'R',
      expires: 'E',
      tokens: 2,
      sessions: 1,
      // #701: the admin console's client screens.
      status: 'S',
      declared: 'D',
      // #705: the admin console's resource server screens.
      consent: 'C',
      languages: 'L',
      // #704: the admin console's token mapper screens.
      mapper: 'M',
      claim: 'C',
      reserved: 'R',
      prefixes: 'P',
      // #714: the admin console's identity provider screens.
      plugin: 'P',
      // #1509: the admin console's webhook screens.
      event: 'E',
      consecutive: 1,
      total: 9,
      // #1510: the admin console's keys and realm sessions screens.
      active: 'A',
      next: 'N',
      published: 'P',
      takesOver: 'T',
      algorithm: 'A',
      owner: 'O',
      until: 'U',
      kid: 'K',
      error: 'E',
      // #1695: what an AI agent says of itself on the consent screen.
      task: (chunks) => chunks,
      session: (chunks) => chunks,
    };
    // The text a reader sees, character references read as one character.
    const shownText = (translator: Translator, key: MessageKey) =>
      renderToStaticMarkup(<>{translator.rich(key, values)}</>).replace(
        /&[^;]+;/g,
        '_'
      );
    for (const key of MESSAGE_KEYS) {
      const english = shownText(translatorFor('en'), key);
      const accented = shownText(pseudo, key);
      expect(english, key).not.toBe('');
      expect(Array.from(accented).length, key).toBeGreaterThanOrEqual(
        Math.ceil(Array.from(english).length * 1.3)
      );
      expect(accented, key).toMatch(/^\[.*\]$/su);
    }
  });

  it('keeps plural and select branches, with their keys and #', () => {
    const translator = createTranslator(PSEUDO_LOCALE, {
      ...resolveMessages(PSEUDO_LOCALE),
      'ceremony.title': pseudoLocalize(
        '{count, plural, one {# code} other {# codes}} for {who, select, admin {an admin} other {you}}'
      ),
    });
    expect(translator.t('ceremony.title', { count: 2, who: 'admin' })).toBe(
      '[2 çöðéš ƒöŕ áñ áðɱîñ öñé ţŵö]'
    );
  });
});
