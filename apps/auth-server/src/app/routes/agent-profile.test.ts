import rateLimit from '@fastify/rate-limit';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import Fastify, { type FastifyInstance } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { ENV } = vi.hoisted(() => ({
  ENV: { NODE_ENV: 'test', AUTHORITY_TREE_ENABLED: true },
}));
vi.mock('../../config/env', () => ({ env: ENV }));

import { failOnce } from '../../testing/flow-faults';
import { httpAnswer } from '../../testing/http-answer';
import { rgbaPng } from '../../testing/png-fixtures';
import { testPolicyStore } from '../../testing/realm-policies';
import { supplyRequestRealm, testRealm } from '../../testing/request-realm';
import { agentNameOf } from '../helpers/agent-name';
import { AGENT_PROFILE_STATEMENT } from '../helpers/agent-profile';
import { realmRateLimitKey } from '../helpers/realm-rate-limit';
import { routeSurfaceProblem } from '../helpers/route-surface';
import errorHandler from '../plugins/error-handler';
import agentProfileRoutes from './agent-profile';

/**
 * The public profile of an agent (#1666) behind the real error handler, over
 * agents kept in memory: what each form answers, what it never says, and what is
 * read for a private agent, with the walks of `authority-tree.agent-profile`. The
 * same against a database, on two realms, is in
 * `agent-profile.integration.test.ts`.
 */

const { id: flowId, walk } = flowWalks('authority-tree/agent-profile');

const REALM = testRealm({
  id: 'aaaaaaaa-0000-4000-8000-00000000000a',
  issuer: 'https://auth.test.example.com',
});
const OWNER = '11111111-1111-4111-8111-111111111111';
const AGENT = '22222222-2222-4222-8222-222222222222';
const ADDRESS = 'ada@example.com';
const PICTURE = rgbaPng(8, 8);
const BROWSER = 'text/html,application/xhtml+xml,*/*;q=0.8';
const JSON_TYPE = 'application/json';

/** A row with every column the real one has, those the profile never shows too. */
const AGENT_ROW = {
  id: AGENT,
  realmId: REALM.id,
  handle: 'release-bot',
  handleFixed: true,
  displayName: 'Release bot',
  description: 'Prepares the releases.' as string | null,
  active: true,
  profileVisibility: 'public' as 'public' | 'private',
  rootCeiling: { scopes: ['widgets:read'], rights: {} },
  ownerUserId: OWNER,
  version: 7,
  createdAt: 1,
  updatedAt: 1,
};
const BINDING_ROW = {
  id: '33333333-3333-4333-8333-333333333333',
  agentId: AGENT,
  realmId: REALM.id,
  platform: 'code-host',
  externalId: '4815162342',
  upstreamId: '1234567',
  externalLogin: 'release-bot[bot]' as string | null,
  externalEmail: '4815162342+release-bot@users.example.com',
  adapterRef: 'main-key',
  proof: { slug: 'release-bot-proof' },
  boundAt: 1,
};

let app: FastifyInstance;
let agent: typeof AGENT_ROW;
let bindings: (typeof BINDING_ROW)[];
let picture: Buffer | undefined;
/** What the owner wrote in the field `name` of their profile. */
let ownerName: string | undefined;
/** Whether the owner's account is enabled. */
let ownerEnabled: boolean;

/** The repositories, as far as the routes use them, in memory. */
const repositories = {
  agents: {
    // As the database answers it: what may be seen, and no other column.
    findPublicByHandle: async (realmId: string, handle: string) => {
      const { id, displayName, description, active, ownerUserId } = agent;
      return realmId === REALM.id &&
        handle === agent.handle &&
        agent.profileVisibility === 'public' &&
        ownerEnabled
        ? { id, handle, displayName, description, active, ownerUserId }
        : undefined;
    },
  },
  agentAvatars: {
    find: async () =>
      picture && { width: 8, height: 8, size: picture.length, sha256: 'ab' },
    findImage: async () => picture && { image: picture, sha256: 'ab' },
  },
  agentBindings: { listByAgent: async () => bindings },
  userAttributes: {
    listForAccount: async () => [
      { key: 'email', value: ADDRESS, source: 'self_reported', verified: true },
      ...(ownerName === undefined
        ? []
        : [
            {
              key: 'name',
              value: ownerName,
              source: 'self_reported',
              verified: false,
            },
          ]),
    ],
  },
};

/** Every read there is beside the one of the agent's own row. */
function readsOfTheRest() {
  return [
    vi.spyOn(repositories.agentAvatars, 'find'),
    vi.spyOn(repositories.agentAvatars, 'findImage'),
    vi.spyOn(repositories.agentBindings, 'listByAgent'),
    vi.spyOn(repositories.userAttributes, 'listForAccount'),
  ];
}

beforeEach(async () => {
  ENV.AUTHORITY_TREE_ENABLED = true;
  agent = { ...AGENT_ROW };
  bindings = [{ ...BINDING_ROW }];
  picture = PICTURE;
  ownerName = 'Ada Lovelace';
  ownerEnabled = true;
  app = await serverOf();
});

afterEach(async () => {
  vi.restoreAllMocks();
  await app.close();
});

async function serverOf(): Promise<FastifyInstance> {
  const server = Fastify({ logger: false, genReqId: () => 'req-1666' });
  server.setValidatorCompiler(validatorCompiler);
  server.setSerializerCompiler(serializerCompiler);
  server.decorate('repositories', repositories as never);
  server.decorate(
    'policyStore',
    testPolicyStore(
      {},
      {
        userProfile: {
          fields: [
            {
              name: 'name',
              label: 'Name',
              help: null,
              type: 'text',
              required: false,
              editor: 'user',
              validators: [],
            },
          ] as never,
        },
      }
    ) as never
  );
  supplyRequestRealm(server, REALM);
  server.addHook('onRoute', (route) => {
    const problem = routeSurfaceProblem(route);
    if (problem !== undefined) throw new Error(problem);
  });
  await server.register(errorHandler);
  // The general limit, which neither route may fall back to.
  await server.register(rateLimit, {
    max: 1,
    timeWindow: 60_000,
    keyGenerator: realmRateLimitKey,
  });
  await server.register(agentProfileRoutes);
  await server.ready();
  return server;
}

const open = (accept?: string, handle = 'release-bot') =>
  app.inject({
    url: `/agents/${handle}`,
    headers: accept === undefined ? {} : { accept },
  });
const load = (handle = 'release-bot') =>
  app.inject({ url: `/agents/${handle}/avatar.png` });

describe('the public profile of an agent (#1666)', () => {
  it('carries its members in JSON, and no other', async () => {
    const response = await open(JSON_TYPE);
    expect(response.statusCode, response.body).toBe(200);
    expect(response.json()).toEqual({
      format: 'qauth-agent-profile/1-rc.0',
      name: 'release-bot@auth.test.example.com',
      displayName: 'Release bot',
      description: 'Prepares the releases.',
      avatar: 'https://auth.test.example.com/agents/release-bot/avatar.png',
      active: true,
      owner: { displayName: 'Ada Lovelace' },
      bindings: [{ platform: 'code-host', externalLogin: 'release-bot[bot]' }],
      statement: AGENT_PROFILE_STATEMENT,
    });
  });

  it('shows the same on the page', async () => {
    const { body } = await open(BROWSER);
    for (const shown of [
      '<h1><bdi>Release bot</bdi></h1>',
      'release-bot@auth.test.example.com',
      'Prepares the releases.',
      'src="/agents/release-bot/avatar.png"',
      '<bdi>Ada Lovelace</bdi>',
      '<p>Active</p>',
      '<li>code-host: <bdi>release-bot[bot]</bdi></li>',
      AGENT_PROFILE_STATEMENT,
    ])
      expect(body).toContain(shown);
  });

  it.each([BROWSER, JSON_TYPE])(
    'says nothing else of the agent, its bindings or its owner (%s)',
    async (accept) => {
      const { body } = await open(accept);
      for (const hidden of [
        AGENT,
        OWNER,
        ADDRESS,
        'widgets:read',
        BINDING_ROW.id,
        BINDING_ROW.externalId,
        BINDING_ROW.upstreamId,
        BINDING_ROW.adapterRef,
        BINDING_ROW.proof.slug,
        'users.example.com',
      ])
        expect(body).not.toContain(hidden);
      expect(body).not.toMatch(/tree_?id|jti|scope|client_?id|model/i);
    }
  );

  it('shows an owner without a name as a verified account, and never by their address', async () => {
    ownerName = undefined;
    expect((await open(JSON_TYPE)).json()).toMatchObject({
      owner: { displayName: null },
    });
    const { body } = await open(BROWSER);
    expect(body).toContain('a verified account of this issuer');
    expect(body).not.toContain(ADDRESS);
  });

  it.each([ADDRESS, `Ada <${ADDRESS}>`, 'ada@localhost'])(
    'shows an owner whose name holds an address as one without a name (%s)',
    async (name) => {
      ownerName = name;
      expect((await open(JSON_TYPE)).json()).toMatchObject({
        owner: { displayName: null },
      });
      const { body } = await open(BROWSER);
      expect(body).toContain('a verified account of this issuer');
      expect(body).not.toContain('ada@');
    }
  );

  it('shows a name with an @ that is no address', async () => {
    ownerName = '@ada';
    expect((await open(JSON_TYPE)).json()).toMatchObject({
      owner: { displayName: '@ada' },
    });
  });

  it('shows what an agent lacks as missing, and a deactivated one as that', async () => {
    agent = { ...agent, description: null, active: false };
    bindings = [];
    picture = undefined;
    expect((await open(JSON_TYPE)).json()).toMatchObject({
      description: null,
      avatar: null,
      active: false,
      bindings: [],
    });
    const { body } = await open(BROWSER);
    expect(body).toContain('<p>Deactivated</p>');
    expect(body).toContain('no identity on another platform');
    expect(body).not.toContain('<img');

    bindings = [{ ...BINDING_ROW, externalLogin: null }];
    expect((await open(JSON_TYPE)).json()).toMatchObject({
      bindings: [{ platform: 'code-host', externalLogin: null }],
    });
    expect((await open(BROWSER)).body).toContain('<li>code-host</li>');
  });

  it('shows markup as text, whoever wrote it', async () => {
    const markup = (who: string) => `<img src=x onerror=alert('${who}')>`;
    agent = {
      ...agent,
      displayName: markup('name'),
      description: markup('description'),
    };
    ownerName = markup('owner');
    bindings = [{ ...BINDING_ROW, externalLogin: markup('login') }];
    const { body } = await open(BROWSER);
    expect(body).not.toContain('<img src=x');
    for (const who of ['name', 'description', 'owner', 'login'])
      expect(body).toContain(
        `&lt;img src=x onerror=alert(&#39;${who}&#39;)&gt;`
      );
  });

  it.each([
    [undefined, 'text/html'],
    ['', 'text/html'],
    ['*/*', 'text/html'],
    [BROWSER, 'text/html'],
    ['text/html, application/json', 'text/html'],
    ['application/json;q=0.5, text/html', 'text/html'],
    ['application/json;q=0', 'text/html'],
    ['application/json;q=none', 'text/html'],
    [JSON_TYPE, JSON_TYPE],
    ['application/json, text/plain, */*', JSON_TYPE],
    ['Application/JSON; charset=utf-8 ; Q=0.9, text/html;q=0.1', JSON_TYPE],
  ])('answers Accept: %s with %s', async (accept, type) => {
    const response = await open(accept);
    expect(response.statusCode).toBe(200);
    expect(response.headers['content-type']).toBe(`${type}; charset=utf-8`);
    expect(response.headers.vary).toBe('Accept');
  });

  it('keeps what the CORS plugin said of the answer', async () => {
    const server = Fastify({ logger: false });
    server.addHook('onRequest', async (_request, reply) => {
      reply.header('Vary', 'Origin');
    });
    server.decorate('repositories', repositories as never);
    supplyRequestRealm(server, REALM);
    server.setValidatorCompiler(validatorCompiler);
    server.setSerializerCompiler(serializerCompiler);
    await server.register(agentProfileRoutes);
    const response = await server.inject('/agents/nobody');
    expect(response.headers.vary).toBe('Origin, Accept');
    await server.close();
  });

  it('answers a private agent as a handle nobody has, in every form', async () => {
    for (const answered of [
      (handle: string) => open(BROWSER, handle),
      (handle: string) => open(JSON_TYPE, handle),
      (handle: string) => load(handle),
    ]) {
      /** The answer, without what names the request itself. */
      const seen = async (handle: string) => {
        const { statusCode, headers, body } = await answered(handle);
        const {
          date: _date,
          'x-ratelimit-remaining': _left,
          'x-ratelimit-reset': _reset,
          ...kept
        } = headers;
        return {
          statusCode,
          headers: kept,
          body: body.replaceAll(handle, '<handle>'),
        };
      };
      // As long as the other, for the same Content-Length.
      const unknown = await seen('another-bot');
      agent = { ...agent, handle: 'private-bot', profileVisibility: 'private' };
      const isPrivate = await seen('private-bot');
      expect(isPrivate).toEqual(unknown);
      expect(isPrivate.statusCode).toBe(404);
      expect(isPrivate.headers['cache-control']).toBe('no-store');
    }
  });

  it('reads nothing more of a private agent than of a handle nobody has', async () => {
    const reads = readsOfTheRest();
    agent = { ...agent, profileVisibility: 'private' };
    for (const handle of ['release-bot', 'nobody'])
      for (const answer of [
        await open(BROWSER, handle),
        await open(JSON_TYPE, handle),
        await load(handle),
      ])
        expect(answer.statusCode).toBe(404);
    for (const read of reads) expect(read).not.toHaveBeenCalled();
  });

  it.each(['Release-Bot', 'a', '-bot', 'bot_1', 'bot%00', AGENT, '..%2Fbot'])(
    'asks the database for no handle that is none by its form (%s)',
    async (handle) => {
      const find = vi.spyOn(repositories.agents, 'findPublicByHandle');
      expect((await open(JSON_TYPE, handle)).statusCode).toBe(404);
      expect((await load(handle)).statusCode).toBe(404);
      // A UUID has the form, and is the handle of no agent.
      if (handle !== AGENT) expect(find).not.toHaveBeenCalled();
    }
  );

  it('shows no agent of a disabled account, and reads nothing more of it', async () => {
    const reads = readsOfTheRest();
    ownerEnabled = false;
    for (const answer of [
      await open(BROWSER),
      await open(JSON_TYPE),
      await load(),
    ])
      expect(answer.statusCode).toBe(404);
    for (const read of reads) expect(read).not.toHaveBeenCalled();
  });

  it('registers nothing while the Authority Tree is off', async () => {
    ENV.AUTHORITY_TREE_ENABLED = false;
    const off = await serverOf();
    expect(off.hasRoute({ method: 'GET', url: '/agents/:handle' })).toBe(false);
    expect(
      off.hasRoute({ method: 'GET', url: '/agents/:handle/avatar.png' })
    ).toBe(false);
    await off.close();
  });
});

describe('the name of an agent outside its realm (ADR-016 §5)', () => {
  it.each([
    ['https://auth.example.com', 'build-bot@auth.example.com'],
    ['https://auth.example.com/id', 'build-bot@auth.example.com'],
    ['http://localhost:3000', 'build-bot@localhost:3000'],
  ])('has the host of the issuer %s', (issuer, name) => {
    expect(agentNameOf({ issuer }, 'build-bot')).toBe(name);
  });
});

describe(flowId, () => {
  it.each([
    ['page', () => open(BROWSER)],
    ['json', () => open(JSON_TYPE)],
    ['picture', () => load()],
  ] as const)('shows a public agent: %s', (asks, answered) =>
    walk(
      {
        given: { asks },
        events: ['OPEN', 'DONE', 'DONE'],
        ends: `shown.${asks}`,
      },
      async () => {
        const answer = await answered();
        if (asks === 'picture')
          expect(answer.rawPayload.equals(PICTURE)).toBe(true);
        return httpAnswer(answer);
      }
    )
  );

  it.each([
    ['page', () => open(BROWSER)],
    ['json', () => open(JSON_TYPE)],
    ['picture', () => load()],
  ] as const)('refuses a private agent: %s', (asks, answered) =>
    walk(
      {
        given: { asks, agent: 'private' },
        events: ['OPEN', 'DONE'],
        ends: `not_found.private_${asks}`,
      },
      async () => {
        agent = { ...agent, profileVisibility: 'private' };
        return httpAnswer(await answered());
      }
    )
  );

  it.each([
    ['page', () => open(BROWSER, 'nobody')],
    ['json', () => open(JSON_TYPE, 'nobody')],
    ['picture', () => load('nobody')],
  ] as const)('refuses a handle nobody has: %s', (asks, answered) =>
    walk(
      {
        given: { asks, agent: 'unknown' },
        events: ['OPEN', 'DONE'],
        ends: `not_found.unknown_${asks}`,
      },
      async () => httpAnswer(await answered())
    )
  );

  it('has no picture of an agent without one', () =>
    walk(
      {
        given: { asks: 'picture', picture: 'none' },
        events: ['OPEN', 'DONE', 'DONE'],
        ends: 'not_found.no_picture',
      },
      async () => {
        picture = undefined;
        return httpAnswer(await load());
      }
    ));

  it('refuses an address past its limit, each route by a count of its own', () =>
    walk(
      {
        given: { address: 'over' },
        events: ['OPEN'],
        ends: 'too_many_requests.address',
      },
      async () => {
        for (let n = 0; n < 300; n += 1)
          expect((await open(JSON_TYPE, 'nobody')).statusCode).toBe(404);
        const over = await open(BROWSER);
        expect((await load()).statusCode).toBe(200);
        return httpAnswer(over);
      }
    ));

  it.each([
    [
      'the agent',
      { asks: 'page' },
      ['OPEN', 'FAIL.server'],
      'server_error.agent',
      () => failOnce(repositories.agents, 'findPublicByHandle'),
      () => open(BROWSER),
    ],
    [
      'the rest of the profile',
      { asks: 'page' },
      ['OPEN', 'DONE', 'FAIL.server'],
      'server_error.profile',
      () => failOnce(repositories.agentBindings, 'listByAgent'),
      () => open(BROWSER),
    ],
    [
      'the picture',
      { asks: 'picture' },
      ['OPEN', 'DONE', 'FAIL.server'],
      'server_error.picture',
      () => failOnce(repositories.agentAvatars, 'findImage'),
      () => load(),
    ],
  ] as const)(
    'fails whole when it cannot read %s',
    (_what, given, events, ends, fail, answered) =>
      walk({ given, events, ends }, async () => {
        const fault = fail();
        const answer = await answered();
        expect(defined(fault).failed()).toBe(true);
        return httpAnswer(answer);
      })
  );
});
