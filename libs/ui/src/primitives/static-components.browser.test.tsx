import { renderToString } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import { Alert } from './alert';
import { AppShell } from './app-shell';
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
  ] as const)('a %s message is a %s region', async (variant, role) => {
    await render(
      <Alert variant={variant} title="Heads up">
        The message.
      </Alert>
    );
    await expect.element(page.getByRole(role)).toBeVisible();
    const region = page.getByRole(role).element();
    expect(region).toHaveProperty('textContent', 'Heads upThe message.');
    expect(region.getAttribute('data-variant')).toBe(variant);
  });

  it('takes a role the caller gives it', async () => {
    await render(<Alert role="note">Note</Alert>);
    await expect.element(page.getByRole('note')).toBeVisible();
  });

  it('is not in the tab order, so Tab passes over it', async () => {
    await render(
      <>
        <Alert variant="error">Something failed.</Alert>
        <button type="button">Next</button>
      </>
    );
    await userEvent.tab();
    await expect
      .element(page.getByRole('button', { name: 'Next' }))
      .toHaveFocus();
  });

  it('renders on the server with its role', async () => {
    expect(renderToString(<Alert variant="error">Failed</Alert>)).toContain(
      'role="alert"'
    );
  });
});

describe('Button: loading', () => {
  it('says it is busy and stays reachable by Tab', async () => {
    await render(<Button loading>Save</Button>);
    const button = page.getByRole('button', { name: 'Save' });
    await expect.element(button).toHaveAttribute('aria-busy', 'true');
    await expect.element(button).toHaveAttribute('aria-disabled', 'true');
    await userEvent.tab();
    await expect.element(button).toHaveFocus();
  });

  it('ignores a click and Enter, and does not submit its form', async () => {
    const onClick = vi.fn();
    const onSubmit = vi.fn((event: React.FormEvent) => event.preventDefault());
    await render(
      <form aria-label="Settings" onSubmit={onSubmit}>
        <Button type="submit" loading onClick={onClick}>
          Save
        </Button>
      </form>
    );
    const button = page.getByRole('button', { name: 'Save' });
    // Playwright will not click an `aria-disabled` target, so the press goes to the form, at the
    // place where the button is: the button receives it, as from a person's pointer.
    const form = page.getByRole('form', { name: 'Settings' });
    const at = button.element().getBoundingClientRect();
    const from = form.element().getBoundingClientRect();
    await userEvent.click(form, {
      position: {
        x: at.x - from.x + at.width / 2,
        y: at.y - from.y + at.height / 2,
      },
    });
    await expect.element(button).toHaveFocus();
    await userEvent.keyboard('{Enter}');
    expect(onClick).not.toHaveBeenCalled();
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it('runs its action on Enter when it is not loading', async () => {
    const onClick = vi.fn();
    await render(<Button onClick={onClick}>Save</Button>);
    await userEvent.tab();
    await userEvent.keyboard('{Enter}');
    expect(onClick).toHaveBeenCalledOnce();
  });
});

describe('Link', () => {
  it('is a link named by its text, reached by Tab', async () => {
    await render(<Link href="/terms">Terms of use</Link>);
    const link = page.getByRole('link', { name: 'Terms of use' });
    await expect.element(link).toHaveAttribute('href', '/terms');
    await userEvent.tab();
    await expect.element(link).toHaveFocus();
  });

  it('gives a new-tab link noopener and noreferrer, unless it sets its own rel', async () => {
    await render(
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
    const link = (name: string) => page.getByRole('link', { name });
    await expect
      .element(link('A'))
      .toHaveAttribute('rel', 'noopener noreferrer');
    await expect.element(link('B')).toHaveAttribute('rel', 'noopener');
    await expect.element(link('C')).not.toHaveAttribute('rel');
  });
});

describe('VisuallyHidden', () => {
  it('names the control it sits in, with a class and no inline style', async () => {
    await render(
      <button type="button">
        <svg aria-hidden="true" />
        <VisuallyHidden>Close</VisuallyHidden>
      </button>
    );
    await expect
      .element(page.getByRole('button', { name: 'Close' }))
      .toBeVisible();
    expect(renderToString(<VisuallyHidden>Close</VisuallyHidden>)).toBe(
      '<span class="sr-only">Close</span>'
    );
  });
});

describe('Heading', () => {
  it.each([1, 2, 3, 4, 5, 6] as const)(
    'level %i is a heading of that level',
    async (level) => {
      await render(<Heading level={level}>Sign in</Heading>);
      await expect
        .element(page.getByRole('heading', { level, name: 'Sign in' }))
        .toBeVisible();
      const heading = page
        .getByRole('heading', { level, name: 'Sign in' })
        .element();
      expect(heading.tagName).toBe(`H${level}`);
    }
  );

  it('uses the display face for page and section headings only', async () => {
    expect(renderToString(<Heading level={2}>A</Heading>)).toContain(
      'font-display'
    );
    expect(renderToString(<Heading level={4}>A</Heading>)).toContain(
      'font-sans'
    );
  });
});

describe('Text', () => {
  it('is a paragraph by default and takes another element', async () => {
    await render(
      <>
        <Text>Body</Text>
        <Text as="span" tone="muted" size="sm">
          Aside
        </Text>
      </>
    );
    const body = page.getByText('Body').element();
    expect(body.tagName).toBe('P');
    expect(page.getByRole('paragraph').element()).toBe(body);
    const aside = page.getByText('Aside').element();
    expect(aside.tagName).toBe('SPAN');
    expect(aside.className).toContain('text-muted-foreground');
    expect(aside.className).toContain('text-sm');
  });
});

describe('PageShell', () => {
  it('puts the content in the main landmark, with a banner and content info', async () => {
    await render(
      <PageShell
        header={<span>Realm</span>}
        footer={<a href="/terms">Terms</a>}
      >
        <p>Content</p>
      </PageShell>
    );
    await expect.element(page.getByRole('main')).toBeVisible();
    expect(page.getByRole('main').element().textContent).toBe('Content');
    await expect.element(page.getByRole('banner')).toBeVisible();
    expect(page.getByRole('banner').element().textContent).toBe('Realm');
    await expect.element(page.getByRole('contentinfo')).toBeVisible();
    expect(page.getByRole('contentinfo').element().textContent).toBe('Terms');
  });

  it('is one column, phone width first, centred and capped on a larger screen', async () => {
    const html = renderToString(<PageShell>Content</PageShell>);
    expect(html).toContain('max-w-md');
    expect(html).toContain('mx-auto');
    expect(html).not.toContain('<header');
    expect(html).not.toContain('<footer');
  });
});

describe('AppShell', () => {
  const navigation = (
    <ul>
      <li>
        <a href="/overview" aria-current="page">
          Overview
        </a>
      </li>
      <li>
        <a href="/sessions">Sessions</a>
      </li>
    </ul>
  );

  it('puts each part in its landmark: banner, named navigation, main and content info', async () => {
    await render(
      <AppShell
        header={<span>Account</span>}
        headerActions={<button type="button">Sign out</button>}
        navigation={navigation}
        navigationLabel="Account"
        footer={<a href="/terms">Terms</a>}
      >
        <h1>Overview</h1>
      </AppShell>
    );
    await expect.element(page.getByRole('banner')).toBeVisible();
    expect(page.getByRole('banner').element().textContent).toBe(
      'AccountSign out'
    );
    const nav = page.getByRole('navigation', { name: 'Account' }).element();
    expect(nav.querySelectorAll('a')).toHaveLength(2);
    await expect.element(page.getByRole('main')).toBeVisible();
    expect(page.getByRole('main').element().textContent).toBe('Overview');
    await expect.element(page.getByRole('contentinfo')).toBeVisible();
    expect(page.getByRole('contentinfo').element().textContent).toBe('Terms');
  });

  it('starts with a skip link that leads to the content, which can take focus', async () => {
    await render(
      <AppShell header={<a href="/">Account</a>} navigation={navigation}>
        <p>Content</p>
      </AppShell>
    );
    await expect.element(page.getByRole('main')).toBeVisible();
    const skip = page.getByRole('link', { name: 'Skip to content' }).element();
    const main = page.getByRole('main').element() as HTMLElement;
    expect(skip.getAttribute('href')).toBe(`#${main.id}`);
    expect(main.id).toBe('main-content');
    expect(main.tabIndex).toBe(-1);
    await userEvent.tab();
    await expect.element(skip).toHaveFocus();
    await userEvent.tab();
    await expect
      .element(page.getByRole('link', { name: 'Account' }))
      .toHaveFocus();
  });

  it('takes the skip link’s text and the content id', async () => {
    await render(
      <AppShell header="Admin" skipLinkLabel="Zum Inhalt" mainId="inhalt">
        <p>Inhalt</p>
      </AppShell>
    );
    await expect
      .element(page.getByRole('link', { name: 'Zum Inhalt' }))
      .toHaveAttribute('href', '#inhalt');
    await expect
      .element(page.getByRole('main'))
      .toHaveAttribute('id', 'inhalt');
  });

  it('renders no navigation, header actions or footer it is not given', async () => {
    const html = renderToString(<AppShell header="Account">Content</AppShell>);
    expect(html).not.toContain('<nav');
    expect(html).not.toContain('<footer');
    expect(html.match(/<header/g)).toHaveLength(1);
    expect(html.match(/<main/g)).toHaveLength(1);
  });

  it('is one column a phone wide by default, and puts the navigation beside the content on a desktop-first shell', async () => {
    const phone = renderToString(
      <AppShell header="Account" navigation={navigation}>
        Content
      </AppShell>
    );
    expect(phone).toContain('data-layout="phone-first"');
    expect(phone).toContain('max-w-2xl');
    expect(phone).not.toContain('lg:grid-cols');

    const desktop = renderToString(
      <AppShell header="Admin" layout="desktop-first" navigation={navigation}>
        Content
      </AppShell>
    );
    expect(desktop).toContain('data-layout="desktop-first"');
    expect(desktop).toContain('lg:grid-cols-');
    expect(desktop).not.toContain('max-w-2xl');
  });

  it('renders on the server with no inline style or script', async () => {
    const html = renderToString(
      <AppShell
        header="Admin"
        layout="desktop-first"
        navigation={navigation}
        footer="v0"
      >
        Content
      </AppShell>
    );
    expect(html).not.toContain('style=');
    expect(html).not.toContain('<script');
  });
});
