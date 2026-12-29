import { snippetsFor } from '@qauth-labs/ui/sdk-snippets';
import { renderToString } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';

vi.mock('@tanstack/react-router', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('@tanstack/react-router')>();
  return {
    ...actual,
    Link: ({ children }: { children: React.ReactNode }) => (
      <span>{children}</span>
    ),
  };
});

import { FirstClientEmptyState } from './first-client-empty-state';

/** The text React renders for a value: HTML-escaped. */
const escaped = (value: string) =>
  value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/'/g, '&#x27;');

describe('FirstClientEmptyState (DEV-01)', () => {
  const html = renderToString(<FirstClientEmptyState />);

  it('shows the next step: create the first client', () => {
    expect(html).toContain('You don&#x27;t have any OAuth clients yet.');
    expect(html).toContain('Create your first client');
    expect(html).toContain('Sign users in from your server');
    expect(html).toContain('Accept its tokens in your API');
  });

  it('shows each DEV-01 snippet to copy, with its install command and guide', () => {
    for (const snippet of snippetsFor('DEV-01')) {
      expect(html).toContain(escaped(snippet.install));
      expect(html).toContain(escaped(snippet.code.split('\n')[0] ?? ''));
      expect(html).toContain(`href="${snippet.guide}"`);
      expect(html).toContain(`>${snippet.packageName} code</span>`);
    }
  });

  it('says the browser gets no token', () => {
    expect(html).toContain('never an access or refresh token');
  });
});
