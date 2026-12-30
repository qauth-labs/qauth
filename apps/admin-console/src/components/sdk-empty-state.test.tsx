import { I18nProvider, SOURCE_CATALOG } from '@qauth-labs/ui/i18n';
import { snippetsFor } from '@qauth-labs/ui/sdk-snippets';
import { renderToString } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import { type EmptyStateScreen, SdkEmptyState } from './sdk-empty-state';

/** The text React renders for a value: HTML-escaped. */
const escaped = (value: string) =>
  value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/'/g, '&#x27;')
    .replace(/"/g, '&quot;');

const render = (screen: EmptyStateScreen, values = {}) =>
  renderToString(
    <I18nProvider locale="en">
      <SdkEmptyState screen={screen} values={values} />
    </I18nProvider>
  );

describe('SdkEmptyState', () => {
  it.each([
    ['ADM-16', 'admin.empty-state.clients.heading'],
    ['UPS-07', 'admin.empty-state.providers.heading'],
  ] as const)(
    '%s names the empty list and shows its snippets to copy',
    (screen, headingKey) => {
      const html = render(screen);
      expect(html).toContain(SOURCE_CATALOG[headingKey].message);
      for (const snippet of snippetsFor(screen)) {
        expect(html).toContain(escaped(snippet.install));
        expect(html).toContain(escaped(snippet.code.split('\n')[0] ?? ''));
        expect(html).toContain(`href="${snippet.guide}"`);
        expect(html).toContain(`>${snippet.packageName} code</span>`);
      }
    }
  );

  it('fills in what the console knows', () => {
    const html = render('ADM-16', {
      issuer: 'https://id.acme.test',
      realmId: 'realm-7',
    });
    expect(html).toContain(escaped("issuer: 'https://id.acme.test',"));
    expect(html).toContain(escaped("const realmId = 'realm-7';"));
  });
});
