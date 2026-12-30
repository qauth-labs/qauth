import { describe, expect } from 'vitest';
import { page, userEvent } from 'vitest/browser';

import type { SearchResult } from '../server/search';
import { VIEW, walkWays, type Way } from '../testing/user-page-walk';
import { ConsolePalette } from './console-search';

/**
 * WHAT AN ADMIN DOES IN THE SEARCH BOX (graphs/flows/admin/search) beside opening what it found: typing on, clearing
 * the query, closing the box, and pressing Enter with nothing to open. The replay walks the shortest way to each page
 * the box opens (graphs/flows/admin/search/binding.yaml).
 */

const NOTHING: SearchResult = {
  users: [],
  clients: [],
  sessions: [],
  tokens: [],
};
const FOUND: SearchResult = {
  users: [
    {
      id: 'e1000000-0000-4000-8000-000000000001',
      name: 'Grace Hopper',
      identifier: 'grace@example.com',
      enabled: true,
    },
  ],
  clients: [],
  sessions: [
    {
      sid: 'a7000000-0000-4000-8000-000000000001',
      state: 'live',
      expiresAt: '2026-12-31T00:00:00.000Z',
      userId: 'e1000000-0000-4000-8000-000000000001',
    },
  ],
  tokens: [
    {
      jti: 'b7000000-0000-4000-8000-000000000001',
      client_id: 'docs-app',
      revoked: true,
    },
  ],
};

/** What the admin types, first and then: two queries of each kind. The tokens are headers that sign nothing. */
const TYPED: Readonly<Record<string, readonly [string, string]>> = {
  words: ['gra', 'grace'],
  token: ['eyJhbGciOiJub25lIn0.', 'eyJhbGciOiJub25lIn0.bm90LWEtdG9rZW4.'],
};

/** What a search ends with, and the event that brings it. A token is not searched, so nothing has to come. */
interface Ending {
  readonly of: string;
  readonly given?: Way['given'];
  readonly events: readonly string[];
}
const EMPTY_ENDINGS: readonly Ending[] = [
  { of: 'no result', given: { found: 'none' }, events: ['TYPE', 'DONE'] },
  { of: 'a failed search', events: ['TYPE', 'FAIL.failed'] },
];
const ENDINGS: readonly Ending[] = [
  { of: 'results', given: { found: 'some' }, events: ['TYPE', 'DONE'] },
  ...EMPTY_ENDINGS,
  { of: 'a token', given: { typed: 'token' }, events: ['TYPE'] },
];

const trigger = page.getByRole('link', { name: 'Search Ctrl K', exact: true });
const palette = page.getByRole('dialog', { name: 'Search', exact: true });
const field = palette.getByRole('searchbox');
const status = palette.getByRole('status');
const options = palette.getByRole('option');

const fieldValue = () => field.element().getAttribute('value') ?? '';

// outside replay: a replay takes the shortest way to each end, and none back
describe('the search box', () => {
  walkWays({
    flow: 'search',
    content: () => <ConsolePalette view={VIEW} />,
    events: {
      OPEN_PALETTE: () => userEvent.click(trigger),
      TYPE: async (_at, { typed }) => {
        const [first, next] = TYPED[String(typed)] ?? ['', ''];
        await userEvent.fill(field, fieldValue() === first ? next : first);
      },
      CLEAR: () => userEvent.keyboard('{Escape}'),
      CLOSE: async () => {
        if (fieldValue() === '') await userEvent.keyboard('{Escape}');
        else
          await userEvent.click(page.elementLocator(document.body), {
            position: { x: 5, y: 5 },
          });
        await expect.element(trigger).toHaveFocus();
      },
      SUBMIT: () => userEvent.keyboard('{Enter}'),
      DONE: (at, { found }) =>
        at.answer({
          kind: 'shown',
          result: found === 'none' ? NOTHING : FOUND,
        }),
      'FAIL.failed': (at) => at.drop(),
    },
    states: {
      consolePage: async (at) => {
        await expect.element(trigger).toBeVisible();
        await expect.element(palette).not.toBeInTheDocument();
        expect(at.wentTo()).toBeNull();
        // No search is left running.
        if (at.posts.length > 0) expect(at.gaveUp()).toBe(true);
      },
      paletteOpen: async () => {
        await expect.element(field).toHaveFocus();
        await expect.element(field).toHaveValue('');
        await expect.element(status).toBeEmptyDOMElement();
        await expect.element(palette.getByText(/^Type a name,/)).toBeVisible();
      },
      searchingFromPalette: async (at) => {
        await expect.element(status).toHaveTextContent('Searching…');
        await expect.poll(() => at.posts.at(-1)?.q).toBe(fieldValue());
        expect(at.gaveUp()).toBe(false);
      },
      paletteToken: async (at) => {
        await expect.element(status).toMatchTextContent(/^That is a token\./);
        await expect
          .element(options)
          .toHaveTextContent('Open the token inspector');
        expect(at.posts).toEqual([]);
      },
      paletteResults: async () => {
        await expect.element(status).toHaveTextContent('3 results');
        for (const group of ['Accounts', 'Sessions', 'Revoked tokens'])
          await expect
            .element(palette.getByRole('group', { name: group, exact: true }))
            .toBeVisible();
        expect(options.elements()).toHaveLength(4);
      },
      paletteNone: async () => {
        await expect.element(status).toHaveTextContent('No results.');
        // The list's empty row, which says the same: nothing to open.
        expect(options.elements().map((row) => row.textContent)).toEqual([
          'No results.',
        ]);
      },
      paletteFailed: () =>
        expect
          .element(status)
          .toHaveTextContent('The search failed. Try again.'),
      'search_page_opened.submitted': async (at) => {
        await expect.poll(() => at.wentTo()).toMatch(/^\/search\?q=gra$/);
        await expect.element(palette).not.toBeInTheDocument();
      },
    },
    // The page's own status is the server's: the replay and search.flow.test.ts load it.
    answered: (at) => ({ status: 200, body: at.wentTo() }),
    ways: [
      {
        what: 'closes with nothing typed',
        from: 'consolePage',
        events: ['OPEN_PALETTE', 'CLOSE'],
        ends: 'consolePage',
      },
      {
        what: 'gives up the search in flight when the admin types on, and when the box is closed',
        from: 'consolePage',
        events: ['OPEN_PALETTE', 'TYPE', 'TYPE', 'CLOSE'],
        ends: 'consolePage',
      },
      {
        what: 'gives up the search in flight when the query is cleared',
        from: 'consolePage',
        events: ['OPEN_PALETTE', 'TYPE', 'CLEAR'],
        ends: 'paletteOpen',
      },
      {
        what: 'opens the search page when Enter comes before the answer',
        from: 'consolePage',
        events: ['OPEN_PALETTE', 'TYPE', 'SUBMIT'],
        ends: 'search_page_opened.submitted',
      },
      ...ENDINGS.flatMap(({ of, given, events }): Way[] => [
        {
          what: `goes from ${of} to the next query, and back to an empty field`,
          from: 'consolePage',
          given,
          events: ['OPEN_PALETTE', ...events, ...events, 'CLEAR'],
          ends: 'paletteOpen',
        },
        {
          what: `closes over ${of}`,
          from: 'consolePage',
          given,
          events: ['OPEN_PALETTE', ...events, 'CLOSE'],
          ends: 'consolePage',
        },
      ]),
      ...EMPTY_ENDINGS.map(({ of, given, events }): Way => ({
        what: `opens the search page with Enter over ${of}`,
        from: 'consolePage',
        given,
        events: ['OPEN_PALETTE', ...events, 'SUBMIT'],
        ends: 'search_page_opened.submitted',
      })),
    ],
  });
});
