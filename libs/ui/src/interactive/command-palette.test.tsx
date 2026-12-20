// @vitest-environment jsdom
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { CommandPalette, type CommandPaletteGroup, looksLikeToken } from './command-palette';

/**
 * The search palette (#607): opened with Ctrl+K or ⌘K, used with the keyboard alone, its results
 * grouped and announced.
 */

const GROUPS: CommandPaletteGroup[] = [
  {
    id: 'users',
    label: 'Accounts',
    results: [
      { id: 'u1', label: 'Ada Lovelace', description: 'ada@example.com', href: '/users/u1' },
      { id: 'u2', label: 'Alan Turing', href: '/users/u2' },
    ],
  },
  { id: 'clients', label: 'Clients', results: [{ id: 'c1', label: 'Ada app', href: '/c/c1' }] },
  { id: 'sessions', label: 'Sessions', results: [] },
];

function setup(
  search = vi.fn<(query: string, signal: AbortSignal) => Promise<CommandPaletteGroup[]>>(
    async () => GROUPS
  )
) {
  const user = userEvent.setup();
  const onNavigate = vi.fn();
  render(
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
  return { user, onNavigate, search };
}

/** The palette's polite live region. */
function status(): HTMLElement {
  return within(screen.getByRole('dialog')).getByRole('status');
}

describe('CommandPalette', () => {
  it('is a link to the search page without JavaScript, with its shortcut', () => {
    setup();
    const trigger = screen.getByRole('link', { name: /Search/ });
    expect(trigger.getAttribute('href')).toBe('/search');
    expect(trigger.getAttribute('aria-keyshortcuts')).toBe('Control+K Meta+K');
  });

  it('opens with Ctrl+K into its search field, searches as one types, and announces the count', async () => {
    const { user, search } = setup();
    await user.click(screen.getByRole('button', { name: 'Before' }));

    await user.keyboard('{Control>}k{/Control}');
    const dialog = await screen.findByRole('dialog', { name: 'Search' });
    const field = within(dialog).getByRole('searchbox');
    expect(document.activeElement).toBe(field);

    await user.keyboard('ada');
    await waitFor(() => expect(status().textContent).toBe('3 results'));
    expect(search).toHaveBeenLastCalledWith('ada', expect.any(AbortSignal));
    const listbox = within(dialog).getByRole('listbox');
    // The groups in their order, each under its heading; an empty one is left out.
    expect(within(listbox).getByText('Accounts')).toBeTruthy();
    expect(within(listbox).getByText('Clients')).toBeTruthy();
    expect(within(listbox).queryByText('Sessions')).toBeNull();
    expect(
      within(listbox)
        .getAllByRole('option')
        .map((option) => option.textContent)
    ).toEqual(['Ada Lovelaceada@example.com', 'Alan Turing', 'Ada app', 'All results']);
  });

  it('moves through the results with the arrow keys and opens one with Enter, focus kept in the field', async () => {
    const { user, onNavigate } = setup();
    await user.keyboard('{Meta>}k{/Meta}');
    const field = await screen.findByRole('searchbox');
    await user.keyboard('ada');
    await waitFor(() => expect(status().textContent).toBe('3 results'));

    await user.keyboard('{ArrowDown}');
    expect(document.activeElement).toBe(field);
    const active = document.getElementById(field.getAttribute('aria-activedescendant') ?? '');
    expect(active?.textContent).toContain('Alan Turing');
    await user.keyboard('{Enter}');

    expect(onNavigate).toHaveBeenCalledWith('/users/u2');
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('offers every result on the search page as its last row', async () => {
    const { user, onNavigate } = setup();
    await user.keyboard('{Control>}k{/Control}');
    await screen.findByRole('searchbox');
    await user.keyboard('ada');
    await waitFor(() => expect(status().textContent).toBe('3 results'));

    await user.keyboard('{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{Enter}');

    expect(onNavigate).toHaveBeenCalledWith('/search?q=ada');
  });

  it('announces no results and a failed search', async () => {
    const empty = setup(vi.fn(async () => []));
    await empty.user.keyboard('{Control>}k{/Control}');
    await screen.findByRole('searchbox');
    await empty.user.keyboard('zzz');
    await waitFor(() => expect(status().textContent).toBe('No results.'));
    await empty.user.keyboard('{Escape}{Escape}');
    expect(screen.queryByRole('dialog')).toBeNull();

    document.body.innerHTML = '';
    const failing = setup(
      vi.fn(async () => {
        throw new Error('down');
      })
    );
    await failing.user.keyboard('{Control>}k{/Control}');
    await screen.findByRole('searchbox');
    await failing.user.keyboard('ada');
    await waitFor(() => expect(status().textContent).toBe('The search failed. Try again.'));
  });

  it('never searches a pasted token, and offers the token inspector instead', async () => {
    const { user, search, onNavigate } = setup();
    await user.keyboard('{Control>}k{/Control}');
    await screen.findByRole('searchbox');
    await user.paste('eyJhbGciOiJFUzM4NCJ9.eyJzdWIiOiJ4In0.c2ln');

    await waitFor(() => expect(status().textContent).toMatch(/never searched/));
    expect(search).not.toHaveBeenCalled();
    await user.keyboard('{ArrowDown}{Enter}');
    expect(onNavigate).toHaveBeenCalledWith('/token-inspector');
  });

  it('closes with Escape and gives focus back to where it was', async () => {
    const { user } = setup();
    const before = screen.getByRole('button', { name: 'Before' });
    await user.click(before);
    await user.keyboard('{Control>}k{/Control}');
    await screen.findByRole('searchbox');

    await user.keyboard('{Escape}');

    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    await waitFor(() => expect(document.activeElement).toBe(before));
  });

  it('opens from its trigger with Enter, as a link the keyboard reaches', async () => {
    const { user } = setup();
    await user.tab();
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole('link', { name: /Search/ }));

    await user.keyboard('{Enter}');

    expect(await screen.findByRole('searchbox')).toBeTruthy();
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
