import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  AGENT,
  answerAuthorityTreeCases,
  type AnsweredCase,
  AUTHORITY_TREE_CASE_ENVIRONMENT,
  authorityTreeFixture,
  ORDINARY,
} from '../testing/authority-tree-cases';
import {
  baseEnvironment,
  bootAuthServer,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import {
  recordedAnswer,
  recordedTexts,
  withAccessTokenPayload,
} from '../testing/recorded-answers';

/**
 * WHILE `AUTHORITY_TREE_ENABLED` IS OFF, THE AUTHORITY TREE CHANGES NOTHING
 * (ADR-014 "Decision" and "Phasing" P0a, #1660), against a real Postgres and
 * Redis: every answer of the token and introspection endpoints, for one agent
 * client and one ordinary client, equals the one
 * `authority-tree-off.fixture.txt` recorded before any of the tree was built.
 *
 * Each part of the tree that is built keeps the first `describe` as it is, and
 * so does the fixture. With the switch on, a part may change what the agent
 * client is answered: it then takes that case out of the agent's comparison
 * below, and says in a test of its own what the case answers instead. The
 * ordinary client's cases stay the fixture's for good. So far the agent's
 * access tokens that come of its code carry a `tree_id` (#1679), and the
 * introspection of each has the members of its tree (#1690).
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const FIXTURE = join(__dirname, 'authority-tree-off.fixture.txt');

type Cases = ReadonlyMap<string, AnsweredCase>;

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;
let off: Cases;
let on: Cases;
let recorded: ReadonlyMap<string, string>;

/** Every case's answer of a server booted with `environment` and nothing in its database. */
async function answersWith(
  started: E2eInfrastructure,
  environment: Readonly<Record<string, string>>
): Promise<Cases> {
  const server = await bootAuthServer({
    ...baseEnvironment(started, jwt),
    ...AUTHORITY_TREE_CASE_ENVIRONMENT,
    ...environment,
  });
  try {
    // The configuration this server booted with, not the one the test means.
    const { env } = await import('../config/env');
    expect(env.AUTHORITY_TREE_ENABLED).toBe(
      environment['AUTHORITY_TREE_ENABLED'] === 'true'
    );
    await resetE2eState(server.app);
    return await answerAuthorityTreeCases(server.app);
  } finally {
    await server.close();
  }
}

/** The recorded texts. A machine that is no CI runner records them when the file is gone. */
function readFixture(cases: Cases): ReadonlyMap<string, string> {
  if (!existsSync(FIXTURE) && !process.env['CI']) {
    writeFileSync(
      FIXTURE,
      authorityTreeFixture(
        new Map([...cases].map(([name, { text }]) => [name, text]))
      )
    );
  }
  return recordedTexts(readFileSync(FIXTURE, 'utf8'));
}

beforeAll(async () => {
  if (!(await requireDockerOrSkip())) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
  off = await answersWith(infra, {});
  on = await answersWith(infra, {
    AUTHORITY_TREE_ENABLED: 'true',
    DPOP_ENABLED: 'true',
  });
  recorded = readFixture(off);
}, 300_000);

afterAll(async () => {
  await infra?.teardown();
  for (const name of [
    ...Object.keys(AUTHORITY_TREE_CASE_ENVIRONMENT),
    'AUTHORITY_TREE_ENABLED',
    'DPOP_ENABLED',
  ])
    delete process.env[name];
});

beforeEach((context) => {
  if (infra === undefined) context.skip();
});

/** Hold each case of `cases` whose name begins with `client` to the fixture. */
function expectRecorded(cases: Cases, client: string): void {
  const names = [...cases.keys()].filter((name) => name.startsWith(client));
  expect(names).not.toEqual([]);
  for (const name of names)
    expect(cases.get(name)?.text, name).toBe(recorded.get(name));
}

describe('with AUTHORITY_TREE_ENABLED unset', () => {
  it('answers the cases the fixture holds, and no other', () => {
    expect([...off.keys()]).toEqual([...recorded.keys()]);
  });

  it.each([ORDINARY, AGENT])('answers every case of the %s as recorded', (of) =>
    expectRecorded(off, of)
  );

  it.each<[string, (payload: string) => string]>([
    [
      'one claim more',
      (payload) => payload.replace(/}$/, ',"tree_id":"a-tree"}'),
    ],
    [
      'the same claims in another order',
      (payload) =>
        JSON.stringify(
          Object.fromEntries(Object.entries(JSON.parse(payload)).reverse())
        ),
    ],
  ])('would fail for an access token with %s', (_name, edit) => {
    const name = `${AGENT}: token exchange, delegated access token`;
    const { answer, placeholders, text } = defined(off.get(name));
    expect(text).toBe(recorded.get(name));

    const changed = withAccessTokenPayload(answer, edit);
    expect(recordedAnswer(changed, placeholders)).not.toBe(recorded.get(name));
  });
});

/** The member an access token in a tree has beside the recorded ones (ADR-014 §1). */
const TREE_ID = /^(access_token payload .*),"tree_id":"([^"]*)"/m;

/** The agent's cases whose access token comes of the person's approval. */
const IN_A_TREE = [
  `${AGENT}: authorization_code with openid`,
  `${AGENT}: refresh_token`,
  `${AGENT}: token exchange, delegated access token`,
];

/** The introspections of those tokens by the agent. */
const INTROSPECTED_IN_A_TREE = [
  'authorization_code',
  'refresh_token',
  'delegated',
].map((token) => `${AGENT}: introspection of the ${token} access token`);

/** What such an introspection answers after the recorded members (ADR-014 §2). */
const TREE_MEMBERS = /,"jti":"<uuid>","tree_id":.*(?=}$)/;

describe('with AUTHORITY_TREE_ENABLED=true', () => {
  it('answers every case of the ordinary client as recorded', () => {
    expectRecorded(on, ORDINARY);
  });

  // GATE 4d (#753) changes none of them: the agent is registered for every
  // scope its exchanges ask for. What it refuses is in
  // token-exchange-registered-scopes.flow.integration.test.ts.
  it('answers every case of the agent client as recorded, but for the tree_id of the access tokens that come of its code and their introspection', () => {
    const trees = new Map<string, string | undefined>();
    const withoutTreeId: Cases = new Map(
      [...on]
        .filter(([name]) => !INTROSPECTED_IN_A_TREE.includes(name))
        .map(([name, answered]) => {
          const found = TREE_ID.exec(answered.text);
          if (found !== null) trees.set(name, found[2]);
          return [
            name,
            { ...answered, text: answered.text.replace(TREE_ID, '$1') },
          ];
        })
    );

    expectRecorded(withoutTreeId, AGENT);
    expect([...trees.keys()]).toEqual(IN_A_TREE);
    const [treeId, ...others] = new Set(trees.values());
    expect(treeId).toMatch(/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
    expect(others).toEqual([]);
  });

  // What the members say is in authority-tree-introspection.integration.test.ts.
  it('answers the introspection of those access tokens as recorded, and then the members of their tree', () => {
    for (const name of INTROSPECTED_IN_A_TREE) {
      const { answer, text } = defined(on.get(name));
      expect(text.replace(TREE_MEMBERS, ''), name).toBe(recorded.get(name));

      const members = Object.keys(JSON.parse(answer.body) as object);
      expect(members.slice(members.indexOf('token_type') + 1), name).toEqual([
        'jti',
        'tree_id',
        'token_use',
        ...(name.includes('delegated') ? ['act'] : []),
        'qauth_delegation',
      ]);
    }
  });
});
