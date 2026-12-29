import { renderToString } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { page } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import { ErrorPage } from './error-page';

const PAGE = {
  title: 'This link has expired',
  description: 'Sign-in links work for 10 minutes.',
  action: 'Go back to the app and sign in again.',
  traceId: '4bf92f3577b34da6a3ce929d0e0e4736',
};

const MARKUP = '<img src=x onerror="alert(1)"><b>bold</b>';

describe('ErrorPage', () => {
  it('is a region named by its h1 heading: what happened, then what to do', async () => {
    await render(<ErrorPage {...PAGE} />);
    const region = page.getByRole('region', { name: PAGE.title });
    await expect
      .element(page.getByRole('heading', { level: 1, name: PAGE.title }))
      .toBeVisible();
    await expect.element(region).toMatchTextContent(PAGE.description);
    await expect.element(region).toMatchTextContent(PAGE.action);
  });

  it('shows the trace id it is given', async () => {
    await render(<ErrorPage {...PAGE} />);
    const traceId = page.getByText(PAGE.traceId).element();
    expect(traceId.tagName).toBe('CODE');
    expect(traceId.parentElement?.textContent).toBe(
      `Trace ID: ${PAGE.traceId}`
    );
  });

  it('takes a translated trace id label', async () => {
    await render(<ErrorPage {...PAGE} traceIdLabel="トレース ID" />);
    expect(
      page.getByText(PAGE.traceId).element().parentElement?.textContent
    ).toBe(`トレース ID: ${PAGE.traceId}`);
  });

  it('renders a string passed as detail as text, never as HTML', async () => {
    const { container } = await render(<ErrorPage {...PAGE} detail={MARKUP} />);
    expect(container.querySelector('img')).toBeNull();
    expect(container.querySelector('b')).toBeNull();
    expect(page.getByText(MARKUP).element().textContent).toBe(MARKUP);

    const html = renderToString(<ErrorPage {...PAGE} detail={MARKUP} />);
    expect(html).not.toContain('<img');
    expect(html).toContain(
      '&lt;img src=x onerror=&quot;alert(1)&quot;&gt;&lt;b&gt;bold&lt;/b&gt;'
    );
  });

  it('writes every field as text, even one that is not a string', async () => {
    // A caller past the types (`any`) hands it an element: it shows as text, not as markup.
    const element = (<img src="x" alt="" />) as unknown as string;
    const { container } = await render(
      <ErrorPage {...PAGE} description={element} detail={element} />
    );
    expect(container.querySelector('img')).toBeNull();
    expect(container.textContent).toContain('[object Object]');
  });

  it('shows no detail line when none is given, and holds nothing focusable', async () => {
    const { container } = await render(<ErrorPage {...PAGE} />);
    expect(container.querySelectorAll('p')).toHaveLength(3);
    expect(container.querySelector('a, button, input, [tabindex]')).toBeNull();
  });

  it('draws a hidden copy button beside the trace id when asked, for a script to show', async () => {
    const { container } = await render(<ErrorPage {...PAGE} copyable />);
    const button = container.querySelector<HTMLButtonElement>(
      'button[data-copy-trace-id]'
    );
    expect(button).not.toBeNull();
    // Hidden until a script shows it: without JavaScript it would do nothing.
    expect(button?.hidden).toBe(true);
    expect(button?.type).toBe('button');
    expect(button?.textContent).toBe('Copy');
    // Its name is its visible text, then what it copies (WCAG 2.5.3): never a message of its own,
    // which a translation could word without the visible text.
    expect(button?.hasAttribute('aria-label')).toBe(false);
    expect(button?.dataset['copied']).toBe('Trace ID copied');
    // The trace id it copies is on the same line, and the status beside it is empty.
    const line = button?.parentElement;
    expect(line?.querySelector('[data-trace-id]')?.textContent).toBe(
      PAGE.traceId
    );
    const status = line?.querySelector('[data-copy-status]');
    expect(status?.getAttribute('role')).toBe('status');
    expect(status?.textContent).toBe('');
    // Shown, as the app's script shows it, it is named so.
    if (button) button.hidden = false;
    await expect
      .element(page.getByRole('button', { name: 'Copy Trace ID' }))
      .toBeVisible();
    expect(page.getByRole('button', { name: 'Copy Trace ID' }).element()).toBe(
      button
    );
  });

  it('names the copy button after a translated trace id label', async () => {
    const { container } = await render(
      <ErrorPage {...PAGE} copyable traceIdLabel="Reference" />
    );
    const button = container.querySelector<HTMLButtonElement>(
      'button[data-copy-trace-id]'
    );
    if (button) button.hidden = false;
    await expect
      .element(page.getByRole('button', { name: 'Copy Reference' }))
      .toBeVisible();
    expect(page.getByRole('button', { name: 'Copy Reference' }).element()).toBe(
      button
    );
  });
});
