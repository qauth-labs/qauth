import { describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import {
  CommandPalette,
  type CommandPaletteGroup,
  looksLikeToken,
} from './command-palette';

/**
 * The search palette (#607): opened with Ctrl+K or ⌘K, used with the keyboard alone, its results
 * grouped and announced.
 */

const GROUPS: CommandPaletteGroup[] = [
  {
    id: 'users',
    label: 'Accounts',
    results: [
      {
        id: 'u1',
        label: 'Ada Lovelace',
        description: 'ada@example.com',
        href: '/users/u1',
      },
      { id: 'u2', label: 'Alan Turing', href: '/users/u2' },
    ],
  },
  {
    id: 'clients',
    label: 'Clients',
    results: [{ id: 'c1', label: 'Ada app', href: '/c/c1' }],
  },
  { id: 'sessions', label: 'Sessions', results: [] },
];

async function setup(
  search = vi.fn<
    (query: string, signal: AbortSignal) => Promise<CommandPaletteGroup[]>
  >(async () => GROUPS)
) {
  const onNavigate = vi.fn();
  const screen = await render(
    <>
      <button type="button">Before</button>
      <CommandPalette
        search={search}
        onNavigate={onNavigate}
        searchPageHref="/search"
        tokenInspectorHref="/token-inspector"
      />
    </>
  );
  return { screen, onNavigate, search };
}

const dialog = page.getByRole('dialog');
const field = page.getByRole('searchbox');
const before = page.getByRole('button', { name: 'Before' });
const trigger = page.getByRole('link', { name: /Search/ });

/** The palette's polite live region. */
const status = dialog.getByRole('status');

describe('CommandPalette', () => {
  it('is a link to the search page without JavaScript, with its shortcut', async () => {
    await setup();
    await expect.element(trigger).toHaveAttribute('href', '/search');
    await expect
      .element(trigger)
      .toHaveAttribute('aria-keyshortcuts', 'Control+K Meta+K');
  });

  it('opens with Ctrl+K into its search field, searches as one types, and announces the count', async () => {
    const { search } = await setup();
    await userEvent.click(before);

    await userEvent.keyboard('{Control>}k{/Control}');
    const palette = page.getByRole('dialog', { name: 'Search' });
    await expect.element(palette.getByRole('searchbox')).toHaveFocus();

    await userEvent.keyboard('ada');
    await expect.element(status).toHaveTextContent('3 results');
    expect(search).toHaveBeenLastCalledWith('ada', expect.any(AbortSignal));
    const listbox = palette.getByRole('listbox');
    // The groups in their order, each under its heading; an empty one is left out.
    await expect.element(listbox.getByText('Accounts')).toBeVisible();
    await expect.element(listbox.getByText('Clients')).toBeVisible();
    await expect.element(listbox.getByText('Sessions')).not.toBeInTheDocument();
    expect(
      listbox
        .getByRole('option')
        .elements()
        .map((option) => option.textContent)
    ).toEqual([
      'Ada Lovelaceada@example.com',
      'Alan Turing',
      'Ada app',
      'All results',
    ]);
  });

  it('moves through the results with the arrow keys and opens one with Enter, focus kept in the field', async () => {
    const { onNavigate } = await setup();
    await userEvent.keyboard('{Meta>}k{/Meta}');
    await expect.element(field).toBeVisible();
    await userEvent.keyboard('ada');
    await expect.element(status).toHaveTextContent('3 results');

    await userEvent.keyboard('{ArrowDown}');
    await expect.element(field).toHaveFocus();
    await expect
      .poll(
        () =>
          document.getElementById(
            field.element().getAttribute('aria-activedescendant') ?? ''
          )?.textContent
      )
      .toContain('Alan Turing');
    await userEvent.keyboard('{Enter}');

    await expect.element(dialog).not.toBeInTheDocument();
    expect(onNavigate).toHaveBeenCalledWith('/users/u2');
  });

  it('offers every result on the search page as its last row', async () => {
    const { onNavigate } = await setup();
    await userEvent.keyboard('{Control>}k{/Control}');
    await expect.element(field).toBeVisible();
    await userEvent.keyboard('ada');
    await expect.element(status).toHaveTextContent('3 results');

    await userEvent.keyboard(
      '{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{Enter}'
    );

    await expect.poll(() => onNavigate.mock.calls).toEqual([['/search?q=ada']]);
  });

  it('announces no results and a failed search', async () => {
    const empty = await setup(vi.fn(async () => []));
    await userEvent.keyboard('{Control>}k{/Control}');
    await expect.element(field).toBeVisible();
    await userEvent.keyboard('zzz');
    await expect.element(status).toHaveTextContent('No results.');
    await userEvent.keyboard('{Escape}{Escape}');
    await expect.element(dialog).not.toBeInTheDocument();

    await empty.screen.unmount();
    await setup(
      vi.fn(async () => {
        throw new Error('down');
      })
    );
    await userEvent.keyboard('{Control>}k{/Control}');
    await expect.element(field).toBeVisible();
    await userEvent.keyboard('ada');
    await expect
      .element(status)
      .toHaveTextContent('The search failed. Try again.');
  });

  it('never searches a pasted token, and offers the token inspector instead', async () => {
    const { search, onNavigate } = await setup();
    await userEvent.keyboard('{Control>}k{/Control}');
    await expect.element(field).toHaveFocus();
    // Whole, as a paste puts it in: never one character after another.
    await userEvent.fill(field, 'eyJhbGciOiJFUzM4NCJ9.eyJzdWIiOiJ4In0.c2ln');

    await expect.element(status).toMatchTextContent(/never searched/);
    expect(search).not.toHaveBeenCalled();
    await userEvent.keyboard('{ArrowDown}{Enter}');
    await expect
      .poll(() => onNavigate.mock.calls)
      .toEqual([['/token-inspector']]);
  });

  it('closes with Escape and gives focus back to where it was', async () => {
    await setup();
    await userEvent.click(before);
    await userEvent.keyboard('{Control>}k{/Control}');
    await expect.element(field).toBeVisible();

    await userEvent.keyboard('{Escape}');

    await expect.element(dialog).not.toBeInTheDocument();
    await expect.element(before).toHaveFocus();
  });

  it('opens from its trigger with Enter, as a link the keyboard reaches', async () => {
    await setup();
    await userEvent.tab();
    await userEvent.tab();
    await expect.element(trigger).toHaveFocus();

    await userEvent.keyboard('{Enter}');

    await expect.element(field).toBeVisible();
  });
});

describe('looksLikeToken', () => {
  it('reads a JWT, or the start of one, and nothing else', () => {
    expect(looksLikeToken('eyJhbGciOiJFUzM4NCJ9.e30.c2ln')).toBe(true);
    expect(looksLikeToken(' eyJhbGc.')).toBe(true);
    expect(looksLikeToken('eyJust-a-name')).toBe(false);
    expect(looksLikeToken('ada@example.com')).toBe(false);
  });
});
