import type { AdminSchemas } from '@qauth-labs/admin';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';

import { CLIENT, openClientPage } from '../testing/client-page';
import { press } from '../testing/review-page';
import { agentDraftOf, agentPatchOf } from './client-agent';

/**
 * THE AGENT TAB OF A CLIENT (#1741), on the client's own page in Chromium: what
 * it offers, the merge patch a change makes, and the review before the save.
 */

vi.mock('../server/csrf', () => ({ csrfValue: vi.fn(), isCsrfValue: vi.fn() }));
vi.mock('../server/request-context', () => ({ currentRequest: vi.fn() }));
vi.mock('@tanstack/react-start', () => ({
  createServerOnlyFn: (load: unknown) => load,
}));
vi.mock('@tanstack/react-router', async (importOriginal) => {
  const { CONSOLE_VIEW } = await import('../testing/console-view');
  return {
    ...(await importOriginal<typeof import('@tanstack/react-router')>()),
    getRouteApi: () => ({ useLoaderData: () => CONSOLE_VIEW }),
  };
});

const en = translatorFor('en');

const WIDGETS = 'https://git.example.com/acme/widgets';
const AGENT: AdminSchemas.AdminClient = {
  ...CLIENT,
  client_id: 'lead',
  name: 'Lead',
  isAgent: true,
  maxAgentMode: 'admin',
  spawnAllowlist: ['reviewer', 'gone'],
  registeredRights: {
    github: {
      actions: ['contents:read', 'pulls:write'],
      locations: [WIDGETS],
    },
    linear: { actions: ['issues:read'] },
  },
};
const TYPES = [
  { client_id: 'reviewer', name: 'Code reviewer' },
  { client_id: 'tester', name: 'Test runner' },
];

const open = (
  client: AdminSchemas.AdminClient = AGENT,
  agentTypes: typeof TYPES | null = TYPES
) => openClientPage('agent', { client, agentTypes });

const choice = (name: string) =>
  page.getByRole('checkbox', { name, exact: true });
const adapter = (name: string) =>
  page.getByRole('group', { name, exact: true });
const field = (group: string, name: string) =>
  adapter(group).getByRole('textbox', { name, exact: true });
const REVIEW = en.t('admin.clients.review');
const ACTIONS = en.t('admin.clients.rights.actions');
const NAME = en.t('admin.clients.rights.name');
const LOCATIONS = en.t('admin.clients.rights.locations');
const BOUNDED = en.t('admin.clients.rights.bounded');
const ADD = en.t('admin.clients.rights.add');

/** The rows of the review's table: each field with its value before and after. */
const reviewed = () =>
  [...document.querySelectorAll('tr[data-path]')].map((row) => [
    row.getAttribute('data-path'),
    ...[...row.querySelectorAll('td')]
      .slice(0, 2)
      .map((cell) => cell.textContent.split('\n')),
  ]);

function previewOf(
  changes: readonly (readonly [string, unknown, unknown])[]
): AdminSchemas.AdminChangePreview {
  return {
    etag: '"client-1"',
    class: 'security',
    effects: ['token-content'],
    permissions: ['clients.security'],
    scopes: ['qauth:admin:security'],
    approvalRequired: true,
    twoAdmin: 'recommended',
    eligibleApprovers: 1,
    changes: changes.map(([path, before, after]) => ({
      path,
      before,
      after,
      class: 'security',
      direction: 'loosening',
      effects: ['token-content'],
      permissions: ['clients.security'],
      scopes: ['qauth:admin:security'],
      secret: false,
      environmentBound: false,
    })),
  };
}

describe('the agents a client may start', () => {
  it('are the agent types of the realm by name and client_id, itself among them, and one that is gone', async () => {
    await open();
    for (const [name, ticked] of [
      ['gone (no longer an agent type here)', true],
      ['Code reviewer (reviewer)', true],
      ['Test runner (tester)', false],
      ['Lead (lead)', false],
    ] as const) {
      await expect.element(choice(name)).toBeVisible();
      expect((choice(name).element() as HTMLInputElement).checked, name).toBe(
        ticked
      );
    }
  });

  it('are sent as the whole list, and reviewed by name', async () => {
    const opened = await open();
    await userEvent.click(choice('Test runner (tester)'));
    await userEvent.click(choice('gone (no longer an agent type here)'));
    await press(REVIEW);
    await expect
      .poll(() => opened.posted.at(-1))
      .toMatchObject({
        action: 'preview',
        operation: 'clients.update',
        request: { body: { spawnAllowlist: ['reviewer', 'tester'] } },
      });
    opened.answer({
      kind: 'preview',
      preview: previewOf([
        ['spawnAllowlist', AGENT.spawnAllowlist, ['reviewer', 'tester']],
      ]),
    });
    await expect
      .poll(reviewed)
      .toEqual([
        [
          'spawnAllowlist',
          ['Code reviewer (reviewer)', 'gone (no longer an agent type here)'],
          ['Code reviewer (reviewer)', 'Test runner (tester)'],
        ],
      ]);
  });

  it('are one line each in the review, whatever a client is called', async () => {
    const opened = await open(AGENT, [
      ...TYPES,
      { client_id: 'helper', name: 'Code reviewer (reviewer)\nHelper' },
    ]);
    const shown = 'Code reviewer (reviewer)\\u{000A}Helper (helper)';
    await userEvent.click(choice(shown));
    await press(REVIEW);
    await expect.poll(() => opened.posted).toHaveLength(1);
    opened.answer({
      kind: 'preview',
      preview: previewOf([['spawnAllowlist', [], ['helper']]]),
    });
    await expect.poll(() => reviewed()[0]?.[2]).toEqual([shown]);
  });

  it('are those it lists already where the realm’s could not be read', async () => {
    await open(AGENT, null);
    await expect.element(choice('reviewer')).toBeVisible();
    await expect.element(choice('lead')).toBeVisible();
    await expect
      .element(page.getByText(en.t('admin.clients.spawn.unread')))
      .toBeVisible();
  });
});

describe('the registered rights', () => {
  const GITHUB = en.t('admin.clients.rights.of', { adapter: 'github' });
  const LINEAR = en.t('admin.clients.rights.of', { adapter: 'linear' });

  it('are a group for each adapter, one action or place on each line, and the places only where they are bounded', async () => {
    await open();
    await expect
      .element(field(GITHUB, ACTIONS))
      .toHaveValue('contents:read\npulls:write');
    await expect.element(field(GITHUB, LOCATIONS)).toHaveValue(WIDGETS);
    await expect.element(field(LINEAR, ACTIONS)).toHaveValue('issues:read');
    await expect.element(field(LINEAR, LOCATIONS)).not.toBeInTheDocument();
    await expect
      .element(
        adapter(LINEAR).getByText(en.t('admin.clients.rights.unbounded-help'))
      )
      .toBeVisible();
  });

  it('are sent adapter by adapter: a list replaced, a bound lifted, one taken away and one added', async () => {
    const opened = await open();
    await userEvent.fill(field(GITHUB, ACTIONS), 'contents:read\n\n');
    await userEvent.click(
      adapter(GITHUB).getByRole('checkbox', { name: BOUNDED })
    );
    await press(en.t('admin.clients.rights.remove', { adapter: 'linear' }));
    // The focus goes to the button that is left, and then to the new name.
    await expect.element(page.getByRole('button', { name: ADD })).toHaveFocus();
    await press(ADD);
    const fresh = en.t('admin.clients.rights.new');
    await expect.element(field(fresh, NAME)).toHaveFocus();
    await userEvent.fill(field(fresh, ACTIONS), 'issues:read');
    await userEvent.fill(field(fresh, NAME), 'jira');
    await press(REVIEW);
    await expect
      .poll(() => opened.posted.at(-1))
      .toMatchObject({
        request: {
          body: {
            registeredRights: {
              github: { actions: ['contents:read'], locations: null },
              linear: null,
              // Bounded until the admin says otherwise: no place yet.
              jira: { actions: ['issues:read'], locations: [] },
            },
          },
        },
      });
    opened.answer({
      kind: 'preview',
      preview: previewOf([
        [
          'registeredRights',
          AGENT.registeredRights,
          {
            github: { actions: ['contents:read'] },
            jira: { actions: ['issues:read'], locations: [] },
          },
        ],
      ]),
    });
    await expect
      .poll(reviewed)
      .toEqual([
        [
          'registeredRights',
          [
            'github: contents:read',
            'github: pulls:write',
            `github: at ${WIDGETS}`,
            'linear: issues:read',
            'linear: at every location',
          ],
          [
            'github: contents:read',
            'github: at every location',
            'jira: issues:read',
            'jira: at no location',
          ],
        ],
      ]);
  });

  it('name each adapter once, as the admin API takes a name, before anything is asked', async () => {
    const opened = await open();
    await userEvent.fill(field(LINEAR, NAME), 'Linear App');
    await press(REVIEW);
    await expect
      .element(page.getByText(en.t('admin.clients.problem.adapter-name')))
      .toBeVisible();
    await userEvent.fill(
      field(en.t('admin.clients.rights.of', { adapter: 'Linear App' }), NAME),
      'github'
    );
    await press(REVIEW);
    await expect
      .element(
        page.getByText(
          en.t('admin.clients.problem.adapter-twice', { adapter: 'github' })
        )
      )
      .toBeVisible();
    expect(opened.posted).toEqual([]);
  });
});

describe('a client that is no agent type', () => {
  it('is offered neither list, and says why', async () => {
    await open({ ...CLIENT, isAgent: true });
    await expect
      .element(page.getByText(en.t('admin.clients.agent.no-type')))
      .toBeVisible();
    await expect
      .element(page.getByRole('button', { name: ADD }))
      .not.toBeInTheDocument();
  });

  it('becomes one with its lists in one change', async () => {
    const opened = await open({ ...CLIENT, client_id: 'lead', name: 'Lead' });
    // Its row's label names it too.
    await userEvent.click(
      page.getByRole('checkbox', {
        name: en.t('admin.clients.agent.check'),
        exact: false,
      })
    );
    await userEvent.selectOptions(
      page.getByRole('combobox', {
        name: en.t('admin.clients.field.agent-mode'),
        exact: true,
      }),
      'readonly'
    );
    await userEvent.click(choice('Lead (lead)'));
    await press(REVIEW);
    await expect
      .poll(() => opened.posted.at(-1)?.request)
      .toMatchObject({
        body: {
          isAgent: true,
          maxAgentMode: 'readonly',
          spawnAllowlist: ['lead'],
        },
      });
    opened.answer({
      kind: 'preview',
      preview: previewOf([['spawnAllowlist', [], ['lead']]]),
    });
    await expect.poll(() => reviewed()[0]?.[2]).toEqual(['Lead (lead)']);
  });
});

it('shows the stored settings as JSON, whatever the form holds', async () => {
  await open();
  await userEvent.click(choice('Test runner (tester)'));
  await userEvent.click(page.getByText(en.t('admin.clients.agent.stored')));
  const { isAgent, maxAgentMode, spawnAllowlist, registeredRights } = AGENT;
  expect(
    JSON.parse(
      document.querySelector('[data-stored-json] pre')?.textContent ?? ''
    )
  ).toEqual({ isAgent, maxAgentMode, spawnAllowlist, registeredRights });
});

describe('the patch of the Agent tab', () => {
  const patchOf = (
    client: AdminSchemas.AdminClient,
    changes: Partial<ReturnType<typeof agentDraftOf>> = {}
  ) => agentPatchOf(client, { ...agentDraftOf(client), ...changes });

  it('is empty for a form nothing was changed in, whatever the order of a list', () => {
    expect(patchOf(AGENT)).toEqual({ patch: {} });
    expect(patchOf(AGENT, { spawnAllowlist: ['gone', 'reviewer'] })).toEqual({
      patch: {},
    });
  });

  it('leaves the lists to the admin API when the client stops being an agent type', () => {
    expect(patchOf(AGENT, { isAgent: false })).toEqual({
      patch: { isAgent: false },
    });
    expect(patchOf(AGENT, { maxAgentMode: '' })).toEqual({
      patch: { maxAgentMode: null },
    });
  });

  it('takes the lists off a client that is none, and holds them all the same', () => {
    expect(patchOf({ ...AGENT, isAgent: false })).toEqual({
      patch: { spawnAllowlist: null, registeredRights: null },
    });
  });

  it('leaves a row out that was added and left blank', () => {
    const blank = {
      key: 9,
      adapter: ' ',
      actions: '\n',
      bounded: true,
      locations: '',
    };
    expect(
      patchOf(AGENT, { rights: [...agentDraftOf(AGENT).rights, blank] })
    ).toEqual({ patch: {} });
  });
});
