import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { differences, flowWalks } from './flow-walk';

/** Two exits: the probe answers `/health`, and any other path is not found. */
const HEALTH = '../fixtures/flows/health';
const ALIVE = {
  status: 200,
  headers: {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  },
  body: {
    status: 'ok',
    timestamp: '2026-12-29T00:00:00.000Z',
    roles: ['admin'],
  },
};

let folder = '';

beforeEach(() => {
  folder = mkdtempSync(join(tmpdir(), 'flow-walk-'));
  vi.stubEnv('QAUTH_FLOW_REPORTS', folder);
});

afterEach(() => {
  vi.unstubAllEnvs();
  rmSync(folder, { recursive: true, force: true });
});

const reports = (): string[] =>
  readdirSync(folder, { recursive: true, encoding: 'utf8' }).filter((path) =>
    path.endsWith('coverage.json')
  );

describe('walk', () => {
  // First: what a file's walks reached adds up over its tests.
  it('reports nothing for an answer that is not the graph’s', async () => {
    const { walk } = flowWalks(HEALTH);
    const plan = { events: ['ASK'], ends: 'alive' };

    await expect(walk(plan, () => ({ ...ALIVE, status: 503 }))).rejects.toThrow(
      'fixtures.health: alive is not what was answered: answer.status is 503, not 200'
    );
    await expect(walk(plan, () => undefined)).rejects.toThrow(
      'is not what was answered'
    );
    await expect(
      walk(plan, () => {
        throw new Error('the code failed');
      })
    ).rejects.toThrow('the code failed');
    expect(reports()).toEqual([]);
  });

  it('reports the states and transitions the graph gives a walk that was answered', async () => {
    await flowWalks(HEALTH).walk(
      { events: ['ASK'], ends: 'alive' },
      () => ALIVE
    );

    expect(reports()).toHaveLength(1);
    expect(
      JSON.parse(readFileSync(join(folder, String(reports()[0])), 'utf8'))
    ).toEqual({
      schema: 'delurio-coverage/0',
      flows: {
        'fixtures.health': {
          states: ['idle', 'routing', 'alive'],
          transitions: ['idle|ASK|0', 'routing|always|0'],
        },
      },
    });
  });

  it.each([
    [
      { events: ['ASK'], ends: 'not_found.route' },
      'ends this walk in alive, not in',
    ],
    [{ events: ['ASK', 'ASK'], ends: 'alive' }, 'alive does not take "ASK"'],
    [{ given: { path: 'nowhere' }, events: ['ASK'], ends: 'alive' }, 'nowhere'],
    [{ from: 'gone', events: [], ends: 'alive' }, 'has no state gone'],
  ])('refuses the plan %j, and runs nothing', async (plan, why) => {
    const run = vi.fn();

    await expect(flowWalks(HEALTH).walk(plan, run)).rejects.toThrow(why);
    expect(run).not.toHaveBeenCalled();
  });
});

describe('differences', () => {
  it('takes null for no value, and an empty one for a value', () => {
    const declared = { body: { at: 'when it ended' } };

    expect(differences(declared, { body: { at: null } })).toEqual([
      'answer.body.at is missing: when it ended',
    ]);
    for (const at of [0, false, ''])
      expect(differences(declared, { body: { at } })).toEqual([]);
  });

  it('takes a header with parameters after its value, and no other text that starts so', () => {
    const type = 'application/problem+json';
    const sent = `${type}; charset=utf-8`;

    expect(
      differences(
        { headers: { 'Content-Type': type } },
        { headers: { 'Content-Type': sent } }
      )
    ).toEqual([]);
    expect(
      differences(
        { headers: { 'Content-Type': sent } },
        { headers: { 'Content-Type': type } }
      )
    ).toHaveLength(1);
    expect(
      differences({ body: { type } }, { body: { type: sent } })
    ).toHaveLength(1);
  });

  it('holds a value exactly, and of words about one only that it is there', () => {
    const declared = {
      status: 200,
      body: { code: 'gone', at: 'when it ended', list: [1, null] },
    };

    expect(
      differences(declared, {
        status: 200,
        body: { code: 'gone', at: 7, list: [1, null] },
      })
    ).toEqual([]);
    expect(
      differences(declared, { status: 404, body: { code: 'here', list: [1] } })
    ).toEqual([
      'answer.status is 404, not 200',
      'answer.body.code is "here", not "gone"',
      'answer.body.at is missing: when it ended',
      'answer.body.list is [1], not a list of 2',
    ]);
  });
});
