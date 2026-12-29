import { renderToString } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import { ErrorPage } from '../primitives/error-page';
import { holdNavigations } from '../testing/navigation';
import { I18nProvider, useTranslator } from './context';
import {
  LANGUAGE_PICKER_FIELD,
  languageName,
  LanguagePicker,
} from './language-picker';
import { installedLocales, PSEUDO_LOCALE } from './locales';

const ACTION =
  '/interaction/v1-rc.0/aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU/locale';
const FIELDS = { csrf: 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0' };
const props = { action: ACTION, fields: FIELDS };

describe('LanguagePicker', () => {
  it('renders nothing while one locale is installed: no form, no button', () => {
    expect(renderToString(<LanguagePicker current="en" {...props} />)).toBe('');
    expect(
      renderToString(
        <LanguagePicker current="en" {...props} locales={['en']} />
      )
    ).toBe('');
    expect(
      renderToString(<LanguagePicker current="en" {...props} locales={[]} />)
    ).toBe('');
  });

  it('renders a form that posts each locale with the hidden fields, on the server, without a script', () => {
    const html = renderToString(
      <LanguagePicker
        current="en"
        {...props}
        locales={installedLocales({ pseudo: true })}
      />
    );
    const form = new DOMParser()
      .parseFromString(html, 'text/html')
      .querySelector('form');
    expect(form?.getAttribute('method')).toBe('post');
    expect(form?.getAttribute('action')).toBe(ACTION);
    expect(form?.getAttribute('enctype')).toBe(
      'application/x-www-form-urlencoded'
    );
    expect(form?.getAttribute('aria-label')).toBe('Language');
    expect(html).toContain(
      `<input type="hidden" name="csrf" value="${FIELDS.csrf}"/>`
    );
    expect(html.match(/<form /g)).toHaveLength(1);
    expect(html.match(/<button /g)).toHaveLength(2);
    expect(html.match(/<input /g)).toHaveLength(1);
    expect(html).not.toContain('<a ');
    expect(html).not.toContain('<script');
  });

  it('names each language in itself, posts it as locale, and marks the current one', async () => {
    const held = holdNavigations();
    await render(
      <LanguagePicker
        current="de"
        {...props}
        locales={['en', 'de', 'fr', 'ar']}
      />
    );
    const form = page.getByRole('form', { name: 'Language' });
    await expect.element(form).toBeVisible();
    const buttons = form.getByRole('button').elements();
    expect(buttons.map((button) => button.textContent)).toEqual([
      'English',
      'Deutsch',
      'Français',
      'العربية',
    ]);
    for (const [index, locale] of ['en', 'de', 'fr', 'ar'].entries()) {
      const button = buttons[index] as HTMLButtonElement;
      expect(button.type).toBe('submit');
      expect(button.name).toBe(LANGUAGE_PICKER_FIELD);
      expect(button.value).toBe(locale);
      expect(button.getAttribute('lang')).toBe(locale);
    }
    expect(LANGUAGE_PICKER_FIELD).toBe('locale');
    expect(
      buttons.filter((button) => button.getAttribute('aria-current') === 'true')
    ).toEqual([buttons[1]]);
    // The post a button makes: the hidden fields and its own locale, nothing else.
    await userEvent.click(form.getByRole('button', { name: 'Français' }));
    await expect
      .poll(() =>
        held.map(({ url, formData }) => [
          url,
          formData && [...formData.entries()],
        ])
      )
      .toEqual([
        [
          ACTION,
          [
            ['csrf', FIELDS.csrf],
            ['locale', 'fr'],
          ],
        ],
      ]);
  });

  it('takes its name from the page’s locale, or from label', () => {
    const pseudo = renderToString(
      <I18nProvider locale={PSEUDO_LOCALE}>
        <LanguagePicker current="en" {...props} locales={['en', 'de']} />
      </I18nProvider>
    );
    expect(pseudo).toContain('aria-label="[Ļáñĝûáĝé öñé]"');
    expect(
      renderToString(
        <LanguagePicker
          current="en"
          {...props}
          locales={['en', 'de']}
          label="Sprache"
        />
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
    expect(renderToString(<Probe />)).toBe(
      '<span data-locale="en">Sign in</span>'
    );
  });

  it('is the provider’s locale with the realm’s overrides', () => {
    expect(
      renderToString(
        <I18nProvider
          locale="en"
          overrides={{ 'ceremony.title': 'Sign in to <b>Example</b>' }}
        >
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
      renderToString(
        <ErrorPage title="t" description="d" action="a" traceId="x" />
      )
    ).toContain('Trace ID');
  });
});
