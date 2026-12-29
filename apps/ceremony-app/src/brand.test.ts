import { describe, expect, it } from 'vitest';

import {
  brandStylesheetPath,
  DEFAULT_PAGE_BRAND,
  pageBrand,
  safeLink,
  sameOriginImage,
} from './brand';

const HOST = 'realm.example';
const context = { locale: 'en', host: HOST };

describe('the brand a page shows', () => {
  it('is the app’s default for a step read with no brand block', () => {
    expect(pageBrand(undefined, context)).toEqual(DEFAULT_PAGE_BRAND);
    expect(pageBrand({ font: 'system', darkMode: 'enabled' }, context)).toEqual(
      {
        links: [],
        darkMode: true,
      }
    );
  });

  it('turns dark mode off only for `disabled`', () => {
    expect(
      pageBrand({ font: 'system', darkMode: 'disabled' }, context).darkMode
    ).toBe(false);
    for (const darkMode of ['enabled', 'off', 'DISABLED', undefined]) {
      const brand = { font: 'system', darkMode } as never;
      expect(pageBrand(brand, context).darkMode, String(darkMode)).toBe(true);
    }
  });

  it('takes the strings of the first ui_locale it has, then the page’s locale', () => {
    const strings = {
      en: { name: 'English', footer: 'Footer' },
      'FR-ca': { name: 'Québécois' },
      de: 'not strings',
    };
    const brand = { font: 'system', darkMode: 'enabled', strings } as never;
    expect(
      pageBrand(brand, { ...context, uiLocales: ['de', 'fr-CA', 'en'] })
    ).toMatchObject({
      name: 'Québécois',
    });
    expect(
      pageBrand(brand, { ...context, uiLocales: ['de', 'fr-CA'] }).footer
    ).toBeUndefined();
    expect(pageBrand(brand, { ...context, uiLocales: ['ja'] })).toMatchObject({
      name: 'English',
      footer: 'Footer',
    });
    expect(pageBrand(brand, { ...context, locale: 'ja' }).name).toBeUndefined();
  });

  it('names the language of strings in one other than the page’s', () => {
    const strings = {
      en: { name: 'English' },
      'fr-CA': { name: 'Québécois' },
      'x y': { name: 'Odd' },
    };
    const brand = { font: 'system', darkMode: 'enabled', strings } as never;
    expect(
      pageBrand(brand, { ...context, uiLocales: ['fr-ca'] }).stringsLang
    ).toBe('fr-CA');
    expect(
      pageBrand(brand, { ...context, uiLocales: ['EN'] }).stringsLang
    ).toBeUndefined();
    expect(pageBrand(brand, context).stringsLang).toBeUndefined();
    // A key that is not a language tag is not written into `lang`.
    expect(pageBrand(brand, { ...context, uiLocales: ['x y'] })).toMatchObject({
      name: 'Odd',
    });
    expect(
      pageBrand(brand, { ...context, uiLocales: ['x y'] }).stringsLang
    ).toBeUndefined();
  });

  it('takes the realm’s heading of the sign-in page with its other strings', () => {
    const strings = { 'fr-CA': { title: 'Connexion à Exemple' } };
    const brand = { font: 'system', darkMode: 'enabled', strings } as never;
    expect(pageBrand(brand, { ...context, uiLocales: ['fr-CA'] })).toEqual({
      title: 'Connexion à Exemple',
      stringsLang: 'fr-CA',
      links: [],
      darkMode: true,
    });
  });

  it('leaves out an empty or over-long string', () => {
    const brand = {
      font: 'system',
      darkMode: 'enabled',
      strings: { en: { name: '   ', footer: 'x'.repeat(501) } },
    } as never;
    expect(pageBrand(brand, context)).toEqual({ links: [], darkMode: true });
  });

  it('keeps the footer links in their order, http and https only', () => {
    const brand = {
      font: 'system',
      darkMode: 'enabled',
      links: {
        help: 'https://help.example/',
        privacy: 'javascript:alert(1)',
        terms: 'http://example.com/terms',
      },
    } as never;
    expect(pageBrand(brand, context).links).toEqual([
      { kind: 'terms', href: 'http://example.com/terms' },
      { kind: 'help', href: 'https://help.example/' },
    ]);
  });

  it('shows no dark logo in a realm with dark mode off', () => {
    const logo = {
      light: { url: '/logo.svg', width: 10, height: 10 },
      dark: { url: '/logo-dark.svg', width: 10, height: 10 },
    };
    expect(
      pageBrand({ font: 'system', darkMode: 'disabled', logo }, context).logo
    ).toEqual({
      light: { src: '/logo.svg', width: 10, height: 10 },
    });
  });

  it('shows the dark logo only beside a light one', () => {
    const dark = { url: '/logo-dark.svg', width: 10, height: 10 };
    expect(
      pageBrand(
        { font: 'system', darkMode: 'enabled', logo: { dark } } as never,
        context
      ).logo
    ).toBeUndefined();
    expect(
      pageBrand(
        {
          font: 'system',
          darkMode: 'enabled',
          logo: { light: { url: '/logo.svg', width: 10, height: 10 }, dark },
        },
        context
      ).logo
    ).toEqual({
      light: { src: '/logo.svg', width: 10, height: 10 },
      dark: { src: '/logo-dark.svg', width: 10, height: 10 },
    });
  });
});

describe('the stylesheet of the brand colours', () => {
  const colors = (light: unknown, dark: unknown) => ({
    light: { primary: light },
    dark: { primary: dark },
  });

  it('is named by the primary of each mode', () => {
    const brand = {
      darkMode: 'enabled',
      colors: colors('#1d4ed8', '#2563eb'),
    } as never;
    expect(pageBrand(brand, context).stylesheet).toBe(
      '/ui/brand/1d4ed8-2563eb.css'
    );
    const lightOnly = {
      darkMode: 'enabled',
      colors: { light: { primary: '#1d4ed8' } },
    } as never;
    expect(pageBrand(lightOnly, context).stylesheet).toBe(
      '/ui/brand/1d4ed8-default.css'
    );
  });

  it('leaves out the dark colour in a realm with dark mode off', () => {
    const brand = {
      darkMode: 'disabled',
      colors: colors('#1d4ed8', '#2563eb'),
    } as never;
    expect(pageBrand(brand, context).stylesheet).toBe(
      '/ui/brand/1d4ed8-default.css'
    );
    const darkOnly = {
      darkMode: 'disabled',
      colors: colors(undefined, '#2563eb'),
    } as never;
    expect(pageBrand(darkOnly, context).stylesheet).toBeUndefined();
  });

  it('is none for a realm with no colour the contract allows', () => {
    expect(
      pageBrand({ darkMode: 'enabled' } as never, context).stylesheet
    ).toBeUndefined();
    for (const value of [
      '#1D4ED8',
      '1d4ed8',
      '#1d4ed',
      'red',
      '#1d4ed8;}',
      42,
      null,
    ]) {
      expect(brandStylesheetPath(value, value), String(value)).toBeUndefined();
    }
    expect(brandStylesheetPath('#1d4ed8', 'blue')).toBe(
      '/ui/brand/1d4ed8-default.css'
    );
  });
});

describe('a brand image', () => {
  it('is written as a path of the page’s own host', () => {
    expect(
      sameOriginImage({ url: 'https://realm.example/a/logo.svg?v=2' }, HOST)
    ).toEqual({
      src: '/a/logo.svg?v=2',
    });
    expect(
      sameOriginImage({ url: '/a/logo.svg', width: 64, height: 32 }, HOST)
    ).toEqual({
      src: '/a/logo.svg',
      width: 64,
      height: 32,
    });
    expect(
      sameOriginImage({ url: 'https://REALM.example/logo.svg' }, HOST)?.src
    ).toBe('/logo.svg');
  });

  it('is dropped when it is of another host, scheme or form', () => {
    for (const url of [
      'https://cdn.example/logo.svg',
      '//cdn.example/logo.svg',
      'https://realm.example.attacker.example/logo.svg',
      'https://realm.example:8443/logo.svg',
      'https://user:pass@realm.example/logo.svg',
      'data:image/svg+xml,<svg/>',
      'javascript:alert(1)',
      '/\\cdn.example/logo.svg',
      'http://[::1/',
    ]) {
      expect(sameOriginImage({ url }, HOST), url).toBeUndefined();
    }
    expect(sameOriginImage({ src: '/logo.svg' }, HOST)).toBeUndefined();
    expect(sameOriginImage('/logo.svg', HOST)).toBeUndefined();
  });

  it('passes on only a sane width and height', () => {
    for (const side of [0, -1, 1.5, 5000, '64', Number.NaN]) {
      expect(
        sameOriginImage({ url: '/l.svg', width: side, height: side }, HOST)
      ).toEqual({
        src: '/l.svg',
      });
    }
  });
});

describe('a brand link', () => {
  it('is an http or https URL with no credentials', () => {
    expect(safeLink('https://example.com/terms')).toBe(
      'https://example.com/terms'
    );
    expect(safeLink('http://example.com')).toBe('http://example.com/');
    for (const value of [
      'javascript:alert(1)',
      'data:text/html,x',
      '/relative',
      'https://user@example.com/',
      'mailto:help@example.com',
      42,
      undefined,
    ]) {
      expect(safeLink(value), String(value)).toBeUndefined();
    }
  });
});
