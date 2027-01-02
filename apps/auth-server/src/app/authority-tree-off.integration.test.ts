import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { dpopTestKey } from '../testing/admin-dpop';
import {
  AGENT,
  type AgentKeys,
  answerAuthorityTreeCases,
  type AnsweredCase,
  AUTHORITY_TREE_CASE_ENVIRONMENT,
  authorityTreeFixture,
  ORDINARY,
} from '../testing/authority-tree-cases';
import { clientAssertionKey } from '../testing/client-assertion';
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
 * access tokens that come of its code carry a `tree_id` (#1679), the
 * introspection of each has the members of its tree (#1690), an agent type gets
 * no `client_credentials` token and no ID-JAG (#1673), its tokens are bound to
 * the key it proves (#1691), and those of a tree live at most 300 seconds
 * (#1703). One with a `spawn_allowlist` gets more audiences, in
 * `spawn-allowlist.integration.test.ts` (#1687).
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const FIXTURE = join(__dirname, 'authority-tree-off.fixture.txt');
/** A resource that the cases name. */
const LISTED = 'https://other.example.com/';
/** What an operator may list it in, which only the tree reads. */
const LISTS = {
  AGENT_BEARER_LEAF_RESOURCES: LISTED,
  AGENT_RESOURCE_REVOCATION_WINDOWS: `${LISTED}|10`,
};

type Cases = ReadonlyMap<string, AnsweredCase>;

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;
let off: Cases;
/** As {@link off}, of clients that send what the tree reads while it is on (#1887). */
let offAsked: Cases;
let on: Cases;
let recorded: ReadonlyMap<string, string>;
let keys: AgentKeys;

/** Every case's answer of a server booted with `environment` and nothing in its database. */
async function answersWith(
  started: E2eInfrastructure,
  environment: Readonly<Record<string, string>>,
  cases?: Parameters<typeof answerAuthorityTreeCases>[1]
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
    return await answerAuthorityTreeCases(server.app, cases);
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
  // The lists of resources are set, and change no recorded answer (#1691, #1703).
  // That a token for a listed resource is bound then as before is in
  // `agent-type-dpop.integration.test.ts`, and that it lives as long in
  // `authority-tree-lifetimes.integration.test.ts`. Nor does a `spawn_allowlist`,
  // which gives the root of a tree more audiences (#1687).
  off = await answersWith(infra, LISTS, { startsHelper: true });
  offAsked = await answersWith(infra, LISTS, {
    startsHelper: true,
    sendsTreeParameters: true,
  });
  // An agent type of the tree authenticates by an assertion alone (#1673), and
  // proves a key (#1691); what it is answered then is what its secret is
  // answered today.
  keys = { key: await clientAssertionKey(), dpopKey: await dpopTestKey() };
  on = await answersWith(
    infra,
    { AUTHORITY_TREE_ENABLED: 'true', DPOP_ENABLED: 'true' },
    { agentKeys: keys }
  );
  recorded = readFixture(off);
}, 300_000);

afterAll(async () => {
  await infra?.teardown();
  for (const name of [
    ...Object.keys(AUTHORITY_TREE_CASE_ENVIRONMENT),
    'AUTHORITY_TREE_ENABLED',
    ...Object.keys(LISTS),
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

  it.each([ORDINARY, AGENT])(
    'answers every case of the %s as recorded, also when its requests carry authorization_details, a binding code, an agent_id and a spawn assertion',
    (of) => expectRecorded(offAsked, of)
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

/** The actor of such a token (ADR-014 §3, #1700), and what the recorded one of a delegated token is. */
const ACTOR =
  '"act":{"iss":"https://auth.example.com","sub":"recorded-agent","sub_profile":"ai_agent"}';
const RECORDED_ACTOR = '"act":{"sub":"recorded-agent"}';

/** The introspections of those tokens by the agent. */
const INTROSPECTED_IN_A_TREE = [
  'authorization_code',
  'refresh_token',
  'delegated',
].map((token) => `${AGENT}: introspection of the ${token} access token`);

/**
 * `text` as it would be for a token that is bound to no key: what an agent type's
 * answer has of the key it proved (ADR-014 §3, #1691) taken out.
 */
const unbound = (text: string): string =>
  text
    .replaceAll('"token_type":"DPoP"', '"token_type":"Bearer"')
    .replaceAll(`,"cnf":{"jkt":"${keys.dpopKey.thumbprint}"}`, '');

/**
 * `text` as it would be for an access token that lives as long as any other
 * client's, and not the 300 seconds a tree allows in production (§6, #1703).
 */
const uncapped = (text: string): string =>
  text
    .replace('"expires_in":300', '"expires_in":900')
    .replace('"exp":<iat + 300>', '"exp":<iat + 900>');

/** What such an introspection answers after the recorded members (ADR-014 §2). */
const TREE_MEMBERS = /,"jti":"<uuid>","tree_id":.*(?=}$)/;

describe('with AUTHORITY_TREE_ENABLED=true', () => {
  it('answers every case of the ordinary client as recorded', () => {
    expectRecorded(on, ORDINARY);
  });

  /** The cases the tree answers an agent type otherwise (#1673), and the token one of them no longer gives. */
  const CLIENT_CREDENTIALS = `${AGENT}: client_credentials`;
  const NO_TOKEN = `${AGENT}: introspection of the client_credentials access token`;
  const ID_JAG = `${AGENT}: token exchange minting an ID-JAG`;

  // GATE 4d (#753) changes none of them: the agent is registered for every
  // scope its exchanges ask for. What it refuses is in
  // token-exchange-registered-scopes.flow.integration.test.ts.
  it('answers every other case of the agent client as recorded, but for the tree_id, the actor, the key and the lifetime of the access tokens that come of its code', () => {
    const trees = new Map<string, string | undefined>();
    const named: string[] = [];
    const bound: string[] = [];
    const capped: string[] = [];
    const otherwise = [CLIENT_CREDENTIALS, ID_JAG, ...INTROSPECTED_IN_A_TREE];
    const others: Cases = new Map(
      [...on]
        .filter(([name]) => !otherwise.includes(name))
        .map(([name, answered]) => {
          const long = uncapped(answered.text);
          if (long !== answered.text) capped.push(name);
          const text = unbound(long);
          if (text !== long) bound.push(name);
          const found = TREE_ID.exec(text);
          if (found !== null) trees.set(name, found[2]);
          if (text.includes(ACTOR)) named.push(name);
          // With the switch off the exchange alone names an actor.
          const actor = name.includes('delegated')
            ? text.replace(ACTOR, RECORDED_ACTOR)
            : text.replace(`,${ACTOR}`, '');
          return [name, { ...answered, text: actor.replace(TREE_ID, '$1') }];
        })
    );

    expectRecorded(others, AGENT);
    expect([...recorded.keys()].filter((name) => !on.has(name))).toEqual([
      NO_TOKEN,
    ]);
    expect([...trees.keys()]).toEqual(IN_A_TREE);
    expect(named).toEqual(IN_A_TREE);
    expect(bound).toEqual(IN_A_TREE);
    // The delegated token is recorded as one that ends with its subject token.
    expect(capped).toEqual(IN_A_TREE.slice(0, 2));
    const [treeId, ...otherTrees] = new Set(trees.values());
    expect(treeId).toMatch(/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
    expect(otherTrees).toEqual([]);
  });

  it.each([
    [CLIENT_CREDENTIALS, { error: 'unauthorized_client' }],
    [
      ID_JAG,
      {
        error: 'invalid_request',
        error_description: 'unsupported requested_token_type',
      },
    ],
  ])('refuses %s, which the fixture answers', (name, body) => {
    const { answer } = defined(on.get(name));
    expect(answer.status).toBe(400);
    expect(JSON.parse(answer.body)).toEqual(body);
    expect(recorded.get(name)).toBeDefined();
  });

  // What the members say is in authority-tree-introspection.integration.test.ts.
  it('answers the introspection of those access tokens as recorded, and then the members of their tree', () => {
    for (const name of INTROSPECTED_IN_A_TREE) {
      const { answer, text } = defined(on.get(name));
      expect(uncapped(unbound(text)).replace(TREE_MEMBERS, ''), name).toBe(
        recorded.get(name)
      );

      const members = Object.keys(JSON.parse(answer.body) as object);
      expect(members.slice(members.indexOf('token_type') + 1), name).toEqual([
        'cnf',
        'jti',
        'tree_id',
        'token_use',
        'act',
        'qauth_delegation',
      ]);
    }
  });
});
