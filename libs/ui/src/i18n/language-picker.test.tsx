// @vitest-environment jsdom
import { render, screen, within } from '@testing-library/react';
import { renderToString } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import { ErrorPage } from '../primitives/error-page';
import { I18nProvider, useTranslator } from './context';
import { languageName, LanguagePicker } from './language-picker';
import { installedLocales, PSEUDO_LOCALE } from './locales';

const hrefFor = (locale: string) => `/ui/error?lang=${locale}`;

describe('LanguagePicker', () => {
  it('renders nothing while one locale is installed', () => {
    expect(renderToString(<LanguagePicker current="en" hrefFor={hrefFor} />)).toBe('');
    expect(renderToString(<LanguagePicker current="en" hrefFor={hrefFor} locales={['en']} />)).toBe(
      ''
    );
    expect(renderToString(<LanguagePicker current="en" hrefFor={hrefFor} locales={[]} />)).toBe('');
  });

  it('renders a link per locale once two are installed, on the server', () => {
    const html = renderToString(
      <LanguagePicker current="en" hrefFor={hrefFor} locales={installedLocales({ pseudo: true })} />
    );
    expect(html).toContain('<nav aria-label="Language">');
    expect(html).toContain(`href="/ui/error?lang=en" hrefLang="en" lang="en" aria-current="true"`);
    expect(html).toContain(`href="/ui/error?lang=${PSEUDO_LOCALE}" hrefLang="${PSEUDO_LOCALE}"`);
    expect(html.match(/<a /g)).toHaveLength(2);
    expect(html).not.toContain('<script');
  });

  it('names each language in itself, and marks the current one', () => {
    render(<LanguagePicker current="de" hrefFor={hrefFor} locales={['en', 'de', 'fr', 'ar']} />);
    const nav = screen.getByRole('navigation', { name: 'Language' });
    const links = within(nav).getAllByRole('link');
    expect(links.map((link) => link.textContent)).toEqual([
      'English',
      'Deutsch',
      'Français',
      'العربية',
    ]);
    expect(within(nav).getByRole('link', { current: true }).textContent).toBe('Deutsch');
    expect(links[3]?.getAttribute('lang')).toBe('ar');
  });

  it('takes its name from the page’s locale, or from label', () => {
    const pseudo = renderToString(
      <I18nProvider locale={PSEUDO_LOCALE}>
        <LanguagePicker current="en" hrefFor={hrefFor} locales={['en', 'de']} />
      </I18nProvider>
    );
    expect(pseudo).toContain('aria-label="[Ļáñĝûáĝé öñé]"');
    expect(
      renderToString(
        <LanguagePicker current="en" hrefFor={hrefFor} locales={['en', 'de']} label="Sprache" />
      )
    ).toContain('aria-label="Sprache"');
  });
});

describe('languageName', () => {
  it('is the tag itself when the platform has no name for it', () => {
    expect(languageName('en')).toBe('English');
    expect(languageName('not a tag')).toBe('not a tag');
  });
});

describe('the translator of a page', () => {
  function Probe() {
    const { locale, t } = useTranslator();
    return <span data-locale={locale}>{t('ceremony.title')}</span>;
  }

  it('is English outside a provider', () => {
    expect(renderToString(<Probe />)).toBe('<span data-locale="en">Sign in</span>');
  });

  it('is the provider’s locale with the realm’s overrides', () => {
    expect(
      renderToString(
        <I18nProvider locale="en" overrides={{ 'ceremony.title': 'Sign in to <b>Example</b>' }}>
          <Probe />
        </I18nProvider>
      )
    ).toBe('<span data-locale="en">Sign in to Example</span>');
  });

  it('reaches the components of libs/ui', () => {
    const html = renderToString(
      <I18nProvider locale={PSEUDO_LOCALE}>
        <ErrorPage title="t" description="d" action="a" traceId="trace-1" />
      </I18nProvider>
    );
    expect(html).toContain('[Ţŕáçé ÎÐ öñé]');
    expect(
      renderToString(<ErrorPage title="t" description="d" action="a" traceId="x" />)
    ).toContain('Trace ID');
  });
});
