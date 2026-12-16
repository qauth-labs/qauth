// @vitest-environment jsdom
import { render, screen } from '@testing-library/react';
import { renderToString } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import { ErrorPage } from './error-page';

const PAGE = {
  title: 'This link has expired',
  description: 'Sign-in links work for 10 minutes.',
  action: 'Go back to the app and sign in again.',
  traceId: '4bf92f3577b34da6a3ce929d0e0e4736',
};

const MARKUP = '<img src=x onerror="alert(1)"><b>bold</b>';

describe('ErrorPage', () => {
  it('is a region named by its h1 heading: what happened, then what to do', () => {
    render(<ErrorPage {...PAGE} />);
    const region = screen.getByRole('region', { name: PAGE.title });
    expect(screen.getByRole('heading', { level: 1, name: PAGE.title })).toBeTruthy();
    expect(region.textContent).toContain(PAGE.description);
    expect(region.textContent).toContain(PAGE.action);
  });

  it('shows the trace id it is given', () => {
    render(<ErrorPage {...PAGE} />);
    const traceId = screen.getByText(PAGE.traceId);
    expect(traceId.tagName).toBe('CODE');
    expect(traceId.parentElement?.textContent).toBe(`Trace ID: ${PAGE.traceId}`);
  });

  it('takes a translated trace id label', () => {
    render(<ErrorPage {...PAGE} traceIdLabel="トレース ID" />);
    expect(screen.getByText(PAGE.traceId).parentElement?.textContent).toBe(
      `トレース ID: ${PAGE.traceId}`
    );
  });

  it('renders a string passed as detail as text, never as HTML', () => {
    const { container } = render(<ErrorPage {...PAGE} detail={MARKUP} />);
    expect(container.querySelector('img')).toBeNull();
    expect(container.querySelector('b')).toBeNull();
    expect(screen.getByText(MARKUP).textContent).toBe(MARKUP);

    const html = renderToString(<ErrorPage {...PAGE} detail={MARKUP} />);
    expect(html).not.toContain('<img');
    expect(html).toContain('&lt;img src=x onerror=&quot;alert(1)&quot;&gt;&lt;b&gt;bold&lt;/b&gt;');
  });

  it('writes every field as text, even one that is not a string', () => {
    // A caller past the types (`any`) hands it an element: it shows as text, not as markup.
    const element = (<img src="x" alt="" />) as unknown as string;
    const { container } = render(<ErrorPage {...PAGE} description={element} detail={element} />);
    expect(container.querySelector('img')).toBeNull();
    expect(container.textContent).toContain('[object Object]');
  });

  it('shows no detail line when none is given, and holds nothing focusable', () => {
    const { container } = render(<ErrorPage {...PAGE} />);
    expect(container.querySelectorAll('p')).toHaveLength(3);
    expect(container.querySelector('a, button, input, [tabindex]')).toBeNull();
  });

  it('draws a hidden copy button beside the trace id when asked, for a script to show', () => {
    const { container } = render(<ErrorPage {...PAGE} copyable />);
    const button = container.querySelector<HTMLButtonElement>('button[data-copy-trace-id]');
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
    expect(line?.querySelector('[data-trace-id]')?.textContent).toBe(PAGE.traceId);
    const status = line?.querySelector('[data-copy-status]');
    expect(status?.getAttribute('role')).toBe('status');
    expect(status?.textContent).toBe('');
    // Shown, as the app's script shows it, it is named so.
    if (button) button.hidden = false;
    expect(screen.getByRole('button', { name: 'Copy Trace ID' })).toBe(button);
  });

  it('names the copy button after a translated trace id label', () => {
    const { container } = render(<ErrorPage {...PAGE} copyable traceIdLabel="Reference" />);
    const button = container.querySelector<HTMLButtonElement>('button[data-copy-trace-id]');
    if (button) button.hidden = false;
    expect(screen.getByRole('button', { name: 'Copy Reference' })).toBe(button);
  });
});
