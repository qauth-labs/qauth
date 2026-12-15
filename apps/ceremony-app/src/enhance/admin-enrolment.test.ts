// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { I18nProvider } from '@qauth-labs/ui/i18n';
import { createElement } from 'react';
import { renderToString } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { AdminEnrolmentPage } from '../components/admin-enrolment-page';

/**
 * The admin enrolment page's script (`admin-enrolment.js`), run on the page
 * the app renders, at the URL the break-glass CLI prints.
 */

const SOURCE = readFileSync(join(import.meta.dirname, 'admin-enrolment.js'), 'utf8');
const TOKEN = 'dG9rZW4tb2YtMzItcmFuZG9tLWJ5dGVzLW9mLWEtbGluaw';

function run(url: string): void {
  window.history.replaceState({ kept: true }, '', url);
  document.body.innerHTML = renderToString(
    createElement(I18nProvider, { locale: 'en', children: createElement(AdminEnrolmentPage) })
  );
  new Function(SOURCE)();
}

const form = () => document.querySelector('form[data-enrolment-start]') as HTMLFormElement;
const token = () => (form().elements.namedItem('token') as HTMLInputElement).value;
const missing = () => document.querySelector('[data-enrolment-missing]') as HTMLElement;
const noScript = () => document.querySelector('[data-enrolment-no-script]') as HTMLElement;

afterEach(() => {
  vi.restoreAllMocks();
  document.body.innerHTML = '';
});

describe('the admin enrolment script (#622)', () => {
  it('takes the token from the fragment into the form, and out of the address bar', () => {
    const submit = vi.spyOn(HTMLFormElement.prototype, 'requestSubmit');
    run(`/ui/admin-enrolment#token=${TOKEN}`);

    expect(token()).toBe(TOKEN);
    expect(form().hidden).toBe(false);
    expect(form().getAttribute('action')).toBe('/auth/admin-enrolment');
    expect(noScript().hidden).toBe(true);
    expect(missing().hidden).toBe(true);
    expect(window.location.hash).toBe('');
    expect(window.location.href).not.toContain(TOKEN);
    expect(window.history.state).toEqual({ kept: true });
    // Nothing starts on load: the person presses Continue.
    expect(submit).not.toHaveBeenCalled();
  });

  it('says the link is incomplete when the fragment holds no token', () => {
    run('/ui/admin-enrolment');
    expect(form().hidden).toBe(true);
    expect(token()).toBe('');
    expect(missing().hidden).toBe(false);
    expect(noScript().hidden).toBe(true);
  });

  it('refuses a token that is not base64url, and still clears the fragment', () => {
    run('/ui/admin-enrolment#token=%3Cscript%3E');
    expect(form().hidden).toBe(true);
    expect(token()).toBe('');
    expect(missing().hidden).toBe(false);
    expect(window.location.hash).toBe('');
  });
});
