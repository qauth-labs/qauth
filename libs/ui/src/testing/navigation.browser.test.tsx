import { describe, expect, it } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import { holdNavigations } from './navigation';

describe('holdNavigations', () => {
  it('holds a link, a posted form and a script, and says where each one goes', async () => {
    const held = holdNavigations();
    await render(
      <>
        <a href="/next?a=1">Next</a>
        <a href="https://other.example/page">Elsewhere</a>
        <form method="post" action="/sign-out">
          <input type="hidden" name="csrf" value="check" />
          <button type="submit">Sign out</button>
        </form>
      </>
    );
    await userEvent.click(page.getByRole('link', { name: 'Next' }));
    await userEvent.click(page.getByRole('link', { name: 'Elsewhere' }));
    await userEvent.click(page.getByRole('button', { name: 'Sign out' }));
    document.querySelector('form')?.submit();
    // A form posts in a task of its own.
    await expect.poll(() => held).toHaveLength(4);
    window.location.assign('/assigned');
    window.location.replace('/replaced');
    window.location.reload();

    await expect.poll(() => held).toHaveLength(7);
    expect(held.map(({ url }) => url)).toEqual([
      '/next?a=1',
      'https://other.example/page',
      '/sign-out',
      '/sign-out',
      '/assigned',
      '/replaced',
      `${window.location.pathname}${window.location.search}`,
    ]);
    expect(held.map(({ formData }) => formData?.get('csrf') ?? null)).toEqual([
      null,
      null,
      'check',
      'check',
      null,
      null,
      null,
    ]);
    expect(held.slice(4).map(({ type }) => type)).toEqual([
      'push',
      'replace',
      'reload',
    ]);
    await expect
      .element(page.getByRole('link', { name: 'Next' }))
      .toBeVisible();
  });

  it('lets the page change its own address', () => {
    const held = holdNavigations();
    const before = window.location.href;
    window.history.replaceState(null, '', '/security?tab=password');
    expect(window.location.pathname).toBe('/security');
    window.history.replaceState(null, '', before);
    expect(held).toEqual([]);
  });
});
