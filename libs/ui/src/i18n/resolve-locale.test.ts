import { describe, expect, it } from 'vitest';

import { installedLocales, PSEUDO_LOCALE, textDirection } from './locales';
import {
  lookupLocale,
  parseAcceptLanguage,
  resolveLocale,
} from './resolve-locale';

describe('parseAcceptLanguage', () => {
  it('orders the languages by weight, then as sent', () => {
    expect(
      parseAcceptLanguage('fr-CH, fr;q=0.9, en;q=0.8, de;q=0.7, *;q=0.5')
    ).toEqual(['fr-CH', 'fr', 'en', 'de']);
    expect(parseAcceptLanguage('de;q=0.5, en;q=0.5, ja')).toEqual([
      'ja',
      'de',
      'en',
    ]);
  });

  it('leaves out q=0, the wildcard and anything that is not a language range', () => {
    expect(parseAcceptLanguage('en;q=0, de')).toEqual(['de']);
    expect(parseAcceptLanguage('*')).toEqual([]);
    expect(
      parseAcceptLanguage(
        '<script>, en_US, de;q=2, fr;q=0.1234, it;x=1, es;q=0.5;q=x, pt'
      )
    ).toEqual(['pt']);
    expect(parseAcceptLanguage('')).toEqual([]);
    expect(parseAcceptLanguage(null)).toEqual([]);
    expect(parseAcceptLanguage(undefined)).toEqual([]);
  });

  it('reads a bounded part of a long header', () => {
    const header = `${Array.from({ length: 5000 }, () => 'xx').join(',')},en`;
    expect(parseAcceptLanguage(header)).toHaveLength(32);
    expect(parseAcceptLanguage(header)).not.toContain('en');
  });
});

describe('lookupLocale', () => {
  it('cuts subtags off the end until an installed locale matches (RFC 4647 §3.4)', () => {
    expect(lookupLocale('en-GB', ['en'])).toBe('en');
    expect(lookupLocale('de-CH-1996', ['en', 'de'])).toBe('de');
    expect(lookupLocale('zh-Hant-TW', ['zh-Hant', 'zh'])).toBe('zh-Hant');
    expect(lookupLocale('EN-xa', ['en', 'en-XA'])).toBe('en-XA');
    expect(lookupLocale('de', ['en'])).toBeUndefined();
    // A singleton is never the end of a prefix.
    expect(lookupLocale('de-x-foo', ['de-x', 'de'])).toBe('de');
  });
});

describe('resolveLocale', () => {
  it('falls back to English for a language that is not installed', () => {
    expect(resolveLocale({ acceptLanguage: 'de' })).toBe('en');
    expect(resolveLocale({ acceptLanguage: 'de-DE,de;q=0.9' })).toBe('en');
    expect(resolveLocale()).toBe('en');
  });

  it('takes the first language of Accept-Language that is installed', () => {
    const installed = ['en', 'de', 'fr'];
    expect(
      resolveLocale({ acceptLanguage: 'ja, fr-CA;q=0.9, de;q=0.8', installed })
    ).toBe('fr');
    expect(
      resolveLocale({ acceptLanguage: 'de;q=0.4, fr;q=0.6', installed })
    ).toBe('fr');
  });

  it('then the realm’s default, when it is installed, then English', () => {
    const installed = ['en', 'de'];
    expect(
      resolveLocale({ acceptLanguage: 'ja', realmDefault: 'de', installed })
    ).toBe('de');
    expect(
      resolveLocale({ acceptLanguage: 'ja', realmDefault: 'de-AT', installed })
    ).toBe('de');
    expect(
      resolveLocale({ acceptLanguage: 'ja', realmDefault: 'it', installed })
    ).toBe('en');
    expect(
      resolveLocale({ acceptLanguage: 'en', realmDefault: 'de', installed })
    ).toBe('en');
    expect(resolveLocale({ realmDefault: ' ', installed })).toBe('en');
  });

  it('serves the test locale only where it is installed', () => {
    expect(resolveLocale({ acceptLanguage: PSEUDO_LOCALE })).toBe('en');
    expect(
      resolveLocale({
        acceptLanguage: `${PSEUDO_LOCALE}, en;q=0.5`,
        installed: installedLocales({ pseudo: true }),
      })
    ).toBe(PSEUDO_LOCALE);
  });

  it('takes the language the person chose first, when an installed locale serves it (#1365)', () => {
    const installed = ['en', 'de', 'fr'];
    expect(
      resolveLocale({
        chosen: 'fr',
        acceptLanguage: 'de',
        realmDefault: 'de',
        installed,
      })
    ).toBe('fr');
    expect(
      resolveLocale({ chosen: 'fr-CA', acceptLanguage: 'de', installed })
    ).toBe('fr');
    expect(
      resolveLocale({ chosen: 'en', acceptLanguage: 'de, fr;q=0.5', installed })
    ).toBe('en');
    expect(
      resolveLocale({
        chosen: PSEUDO_LOCALE,
        acceptLanguage: 'de',
        installed: installedLocales({ pseudo: true }),
      })
    ).toBe(PSEUDO_LOCALE);
  });

  it('falls back as without a choice when no installed locale serves it (#1365)', () => {
    const installed = ['en', 'de'];
    expect(
      resolveLocale({ chosen: 'ja', acceptLanguage: 'de', installed })
    ).toBe('de');
    expect(
      resolveLocale({
        chosen: 'ja',
        acceptLanguage: 'ko',
        realmDefault: 'de',
        installed,
      })
    ).toBe('de');
    expect(resolveLocale({ chosen: 'ja', installed })).toBe('en');
    expect(
      resolveLocale({ chosen: 'zh-Hant-TW', acceptLanguage: 'de', installed })
    ).toBe('de');
    // The lookup cuts subtags off a choice too: English serves the test locale's tag.
    expect(
      resolveLocale({ chosen: PSEUDO_LOCALE, acceptLanguage: 'de', installed })
    ).toBe('en');
    for (const chosen of ['', ' ', null, undefined]) {
      expect(
        resolveLocale({ chosen, acceptLanguage: 'de', installed }),
        String(chosen)
      ).toBe('de');
    }
  });

  it('returns an installed locale even when English is not one', () => {
    expect(resolveLocale({ acceptLanguage: 'ja', installed: ['de'] })).toBe(
      'de'
    );
    expect(resolveLocale({ installed: [] })).toBe('en');
  });
});

describe('installedLocales', () => {
  it('is English alone in 1.0, the test locale only when asked for', () => {
    expect(installedLocales()).toEqual(['en']);
    expect(installedLocales({ pseudo: true })).toEqual(['en', PSEUDO_LOCALE]);
  });
});

describe('textDirection', () => {
  it('is rtl for a language written right to left, by its likely script', () => {
    for (const locale of [
      'ar',
      'ar-EG',
      'he',
      'fa',
      'ur',
      'ps',
      'yi',
      'dv',
      'ckb',
    ]) {
      expect(textDirection(locale), locale).toBe('rtl');
    }
    // Azerbaijani in the Arabic script is rtl; in the Latin script, ltr.
    expect(textDirection('az-Arab')).toBe('rtl');
    expect(textDirection('az')).toBe('ltr');
  });

  it('is ltr otherwise, and for a tag that is not BCP 47', () => {
    for (const locale of [
      'en',
      PSEUDO_LOCALE,
      'de',
      'ja',
      'zh-Hant',
      'tr',
      'not a tag',
      '',
    ]) {
      expect(textDirection(locale), locale).toBe('ltr');
    }
  });
});
