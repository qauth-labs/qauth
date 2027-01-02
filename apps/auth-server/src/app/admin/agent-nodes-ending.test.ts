import { describe, expect, it, vi } from 'vitest';

import {
  endingsOfPlan,
  loweredMode,
  withNodesEnding,
} from './agent-nodes-ending';
import type { ImportPlan } from './imports/plan';

/**
 * Which changes of a client end nodes of Authority Trees, as the previews ask the
 * database for their number (#1725). That the database ends the same nodes is in
 * `libs/infra/db`'s `agent-client-end.integration.test.ts`.
 */

const agent = (maxAgentMode: string | null, isAgent = true) => ({
  isAgent,
  maxAgentMode,
});

describe('the mode a changed client keeps (#1725)', () => {
  it.each([
    [agent('exec'), agent('admin'), 'admin'],
    [agent('exec'), agent('readonly'), 'readonly'],
    [agent('readonly'), agent(null), 'none'],
    [agent('exec'), agent('exec', false), 'none'],
    // A mode this release does not know permits none.
    [agent('exec'), agent('superuser'), 'none'],
  ])('is lowered from %j to %j: %s', (before, after, keeps) => {
    expect(loweredMode(before, after)).toBe(keeps);
  });

  it.each([
    [agent('exec'), agent('exec')],
    [agent('readonly'), agent('exec')],
    [agent(null), agent('exec')],
    [agent(null), agent(null, false)],
    // No agent held a mode, whatever the column says.
    [agent('exec', false), agent(null, false)],
  ])('is not lowered from %j to %j', (before, after) => {
    expect(loweredMode(before, after)).toBeUndefined();
  });
});

const REALM = '0192f1c4-4444-7000-8000-000000000004';

/** A plan of these changes of clients. */
const planOf = (
  ...changes: {
    readonly key: string;
    readonly op: 'create' | 'update' | 'delete';
    readonly path?: string;
    readonly after?: unknown;
  }[]
) =>
  ({
    realmId: REALM,
    warnings: ['said before'],
    changes: changes.map((change) => ({
      section: 'clients',
      path: '',
      after: null,
      ...change,
    })),
  }) as unknown as ImportPlan;

const HELD = [
  { client_id: 'exec', is_agent: true, max_agent_mode: 'exec' },
  { client_id: 'admin', is_agent: true, max_agent_mode: 'admin' },
  { client_id: 'app' },
];

describe('the nodes an import ends (#1725)', () => {
  it('are those of the clients it deletes and lowers', () => {
    expect(
      endingsOfPlan(
        planOf(
          { key: 'app', op: 'delete' },
          {
            key: 'exec',
            op: 'update',
            path: 'max_agent_mode',
            after: 'readonly',
          },
          { key: 'admin', op: 'update', path: 'is_agent', after: false }
        ),
        HELD
      )
    ).toEqual([
      { clientId: 'app', keeps: null },
      { clientId: 'exec', keeps: 'readonly' },
      { clientId: 'admin', keeps: 'none' },
    ]);
  });

  it('are none for a client it creates, raises or changes otherwise', () => {
    expect(
      endingsOfPlan(
        planOf(
          { key: 'new', op: 'create', after: { is_agent: true } },
          { key: 'admin', op: 'update', path: 'max_agent_mode', after: 'exec' },
          { key: 'exec', op: 'update', path: 'name', after: 'Renamed' }
        ),
        HELD
      )
    ).toEqual([]);
  });

  it('are counted together, in the transaction of the plan, and said in a warning', async () => {
    const countNodesEnding = vi.fn(async () => 3);
    const tx = {} as never;
    const plan = planOf({ key: 'app', op: 'delete' });

    const answered = await withNodesEnding(
      { countNodesEnding },
      plan,
      HELD,
      tx
    );

    expect(countNodesEnding.mock.calls).toEqual([
      [REALM, [{ clientId: 'app', keeps: null }], tx],
    ]);
    expect(answered).toEqual({
      ...plan,
      warnings: [
        'said before',
        'the import ends 3 live agent nodes at once: those of the clients it deletes or gives a lower agent mode, each with what it started',
      ],
    });
  });

  it('are not said where there are none, nor asked for where nothing is lowered', async () => {
    const countNodesEnding = vi.fn(async () => 0);
    const deletes = planOf({ key: 'app', op: 'delete' });
    expect(
      await withNodesEnding({ countNodesEnding }, deletes, HELD, undefined)
    ).toBe(deletes);
    expect(countNodesEnding).toHaveBeenCalledOnce();

    const renames = planOf({
      key: 'exec',
      op: 'update',
      path: 'name',
      after: 'x',
    });
    expect(
      await withNodesEnding({ countNodesEnding }, renames, HELD, undefined)
    ).toBe(renames);
    expect(countNodesEnding).toHaveBeenCalledOnce();
  });
});
