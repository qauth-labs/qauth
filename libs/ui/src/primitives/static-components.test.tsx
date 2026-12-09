// @vitest-environment jsdom
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderToString } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';

import { Alert } from './alert';
import { Button } from './button';
import { Heading } from './heading';
import { Link } from './link';
import { PageShell } from './page-shell';
import { Text } from './text';
import { VisuallyHidden } from './visually-hidden';

describe('Alert', () => {
  it.each([
    ['info', 'status'],
    ['success', 'status'],
    ['warning', 'alert'],
    ['error', 'alert'],
  ] as const)('a %s message is a %s region', (variant, role) => {
    render(
      <Alert variant={variant} title="Heads up">
        The message.
      </Alert>
    );
    const region = screen.getByRole(role);
    expect(region).toHaveProperty('textContent', 'Heads upThe message.');
    expect(region.getAttribute('data-variant')).toBe(variant);
  });

  it('takes a role the caller gives it', () => {
    render(<Alert role="note">Note</Alert>);
    expect(screen.getByRole('note')).toBeTruthy();
  });

  it('is not in the tab order, so Tab passes over it', async () => {
    const user = userEvent.setup();
    render(
      <>
        <Alert variant="error">Something failed.</Alert>
        <button type="button">Next</button>
      </>
    );
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Next' }));
  });

  it('renders on the server with its role', () => {
    expect(renderToString(<Alert variant="error">Failed</Alert>)).toContain('role="alert"');
  });
});

describe('Button: loading', () => {
  it('says it is busy and stays reachable by Tab', async () => {
    const user = userEvent.setup();
    render(<Button loading>Save</Button>);
    const button = screen.getByRole('button', { name: 'Save' });
    expect(button.getAttribute('aria-busy')).toBe('true');
    expect(button.getAttribute('aria-disabled')).toBe('true');
    await user.tab();
    expect(document.activeElement).toBe(button);
  });

  it('ignores a click and Enter, and does not submit its form', async () => {
    const user = userEvent.setup();
    const onClick = vi.fn();
    const onSubmit = vi.fn((event: React.FormEvent) => event.preventDefault());
    render(
      <form onSubmit={onSubmit}>
        <Button type="submit" loading onClick={onClick}>
          Save
        </Button>
      </form>
    );
    const button = screen.getByRole('button', { name: 'Save' });
    await user.click(button);
    button.focus();
    await user.keyboard('{Enter}');
    expect(onClick).not.toHaveBeenCalled();
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it('runs its action on Enter when it is not loading', async () => {
    const user = userEvent.setup();
    const onClick = vi.fn();
    render(<Button onClick={onClick}>Save</Button>);
    await user.tab();
    await user.keyboard('{Enter}');
    expect(onClick).toHaveBeenCalledOnce();
  });
});

describe('Link', () => {
  it('is a link named by its text, reached by Tab', async () => {
    const user = userEvent.setup();
    render(<Link href="/terms">Terms of use</Link>);
    const link = screen.getByRole('link', { name: 'Terms of use' });
    expect(link.getAttribute('href')).toBe('/terms');
    await user.tab();
    expect(document.activeElement).toBe(link);
  });

  it('gives a new-tab link noopener and noreferrer, unless it sets its own rel', () => {
    render(
      <>
        <Link href="https://example.com/a" target="_blank">
          A
        </Link>
        <Link href="https://example.com/b" target="_blank" rel="noopener">
          B
        </Link>
        <Link href="/c">C</Link>
      </>
    );
    expect(screen.getByRole('link', { name: 'A' }).getAttribute('rel')).toBe('noopener noreferrer');
    expect(screen.getByRole('link', { name: 'B' }).getAttribute('rel')).toBe('noopener');
    expect(screen.getByRole('link', { name: 'C' }).hasAttribute('rel')).toBe(false);
  });
});

describe('VisuallyHidden', () => {
  it('names the control it sits in, with a class and no inline style', () => {
    render(
      <button type="button">
        <svg aria-hidden="true" />
        <VisuallyHidden>Close</VisuallyHidden>
      </button>
    );
    expect(screen.getByRole('button', { name: 'Close' })).toBeTruthy();
    expect(renderToString(<VisuallyHidden>Close</VisuallyHidden>)).toBe(
      '<span class="sr-only">Close</span>'
    );
  });
});

describe('Heading', () => {
  it.each([1, 2, 3, 4, 5, 6] as const)('level %i is a heading of that level', (level) => {
    render(<Heading level={level}>Sign in</Heading>);
    const heading = screen.getByRole('heading', { level, name: 'Sign in' });
    expect(heading.tagName).toBe(`H${level}`);
  });

  it('uses the display face for page and section headings only', () => {
    expect(renderToString(<Heading level={2}>A</Heading>)).toContain('font-display');
    expect(renderToString(<Heading level={4}>A</Heading>)).toContain('font-sans');
  });
});

describe('Text', () => {
  it('is a paragraph by default and takes another element', () => {
    render(
      <>
        <Text>Body</Text>
        <Text as="span" tone="muted" size="sm">
          Aside
        </Text>
      </>
    );
    expect(screen.getByText('Body').tagName).toBe('P');
    expect(screen.getByRole('paragraph')).toBe(screen.getByText('Body'));
    const aside = screen.getByText('Aside');
    expect(aside.tagName).toBe('SPAN');
    expect(aside.className).toContain('text-muted-foreground');
    expect(aside.className).toContain('text-sm');
  });
});

describe('PageShell', () => {
  it('puts the content in the main landmark, with a banner and content info', () => {
    render(
      <PageShell header={<span>Realm</span>} footer={<a href="/terms">Terms</a>}>
        <p>Content</p>
      </PageShell>
    );
    expect(screen.getByRole('main').textContent).toBe('Content');
    expect(screen.getByRole('banner').textContent).toBe('Realm');
    expect(screen.getByRole('contentinfo').textContent).toBe('Terms');
  });

  it('is one column, phone width first, centred and capped on a larger screen', () => {
    const html = renderToString(<PageShell>Content</PageShell>);
    expect(html).toContain('max-w-md');
    expect(html).toContain('mx-auto');
    expect(html).not.toContain('<header');
    expect(html).not.toContain('<footer');
  });
});
