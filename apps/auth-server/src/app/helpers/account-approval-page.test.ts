import { randomBytes } from 'node:crypto';

import type {
  WebAuthnCeremonyState,
  WebAuthnChallengeStore,
} from '@qauth-labs/fastify-plugin-federation';
import {
  ceremonyPagePath,
  DISPLAY_TEXT_PATTERN,
} from '@qauth-labs/shared-interaction-contract';
import {
  flowWalks,
  type WalkEvent,
} from '@qauth-labs/shared-testing/flow-walk';
import Fastify, {
  type FastifyInstance,
  type FastifyReply,
  type FastifyRequest,
} from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { failOnce } from '../../testing/flow-faults';
import { httpAnswer } from '../../testing/http-answer';
import {
  type MemoryAccountApprovals,
  memoryAccountApprovals,
} from '../../testing/memory-account-approvals';
import { testPolicyStore } from '../../testing/realm-policies';
import { supplyRequestRealm, testRealm } from '../../testing/request-realm';
import { type SoftPasskey, softPasskey } from '../../testing/soft-passkey';
import { ACCOUNT_APPROVAL_PURPOSE } from '../account-approvals/canonical-request';
import { ADMIN_APPROVAL_PURPOSE } from '../admin/approvals/canonical-request';
import { createWebAuthnApprovalFactor } from '../approvals/webauthn-factor';
import errorHandler from '../plugins/error-handler';
import approvalRoutes from '../routes/approvals';
import {
  accountApprovalPersonalData,
  decideAccountApproval,
  startAccountApprovalPage,
} from './account-approval-page';
import {
  approvalEnding,
  approvalEndUrl,
  approvalPersonalData,
  decideApproval,
  sendApprovalRefused,
} from './approval-page';
import { APPROVAL_STEP, type ApprovalEnding } from './approval-step';
import { InteractionExpiredError } from './interaction-expired';
import type { ApprovalRequest, InteractionStep } from './interaction-record';

const { startApprovalInteraction, resolveBrowserSession } = vi.hoisted(() => ({
  startApprovalInteraction: vi.fn(),
  resolveBrowserSession: vi.fn(),
}));
vi.mock('../../config/env', () => ({
  env: {
    NODE_ENV: 'test',
    AUTHORITY_TREE_ENABLED: true,
    AUTHORIZE_RATE_LIMIT: 1000,
    AUTHORIZE_RATE_LIMIT_LENIENT: 1000,
    AUTHORIZE_RATE_WINDOW: 60,
  },
}));
vi.mock('./interaction', () => ({ startApprovalInteraction }));
vi.mock('./browser-session', () => ({ resolveBrowserSession }));

/**
 * THE APPROVAL PAGE OF A PERSON'S OWN OPERATION (#1665) over the real passkey
 * factor, with software passkeys and approvals kept in memory: who may open and
 * answer one, what the page shows, and that nothing but a passkey of the person
 * approves. `account-approvals.integration.test.ts` runs the whole round.
 */

const REALM_ID = '44444444-4444-4444-8444-444444444444';
const ADA = '66666666-6666-4666-8666-666666666666';
const BOB = '77777777-7777-4777-8777-777777777777';
const SOME_ID = '55555555-5555-4555-8555-555555555555';
const RP_ID = 'auth.example.com';
const REALM = testRealm({
  id: REALM_ID,
  issuer: `https://${RP_ID}`,
  webauthnRpId: null,
} as never);
const OPERATION = 'account.agents.rootCeiling.raise';
const INTERACTION_ID = 'i'.repeat(43);
const DISPLAY = {
  title: 'Raise what <Release bot> may do',
  fields: [
    { label: 'Scopes', value: 'widgets:write', before: 'widgets:read' },
    { label: 'Note', value: ' spaced ' },
  ],
};

interface Row {
  id: string;
  realmId: string;
  userId: string;
  providerType: string;
  externalSub: string;
  credentialData: Record<string, unknown>;
  disabledAt: Date | null;
  newUntil: number | null;
  isPrimary: boolean;
}

let approvals: MemoryAccountApprovals;
let rows: Row[];
let events: { type: string; data: Record<string, unknown> }[];
let verified: boolean;
let logged: unknown[];
let fastify: FastifyInstance;
let request: FastifyRequest;
const reply = {} as FastifyReply;

/** A challenge store in memory, whose `take` reads and deletes in one step. */
function memoryChallenges(): WebAuthnChallengeStore {
  const entries = new Map<string, WebAuthnCeremonyState>();
  return {
    async begin(transactionId, state) {
      entries.set(transactionId, structuredClone(state));
    },
    async take(transactionId) {
      const state = entries.get(transactionId);
      entries.delete(transactionId);
      return state;
    },
  };
}

/** Register a passkey to `userId`, new until `newUntil`. */
function register(userId: string, newUntil: number | null = null): SoftPasskey {
  const passkey = softPasskey(RP_ID);
  rows.push({
    id: `row-${rows.length}`,
    realmId: REALM_ID,
    userId,
    providerType: 'webauthn',
    externalSub: passkey.credentialId,
    credentialData: { ...passkey.credentialData },
    disabledAt: null,
    newUntil,
    isPrimary: false,
  });
  return passkey;
}

const sessionOf = (userId: string, sid = `session-of-${userId}`) => ({
  sid,
  realmId: REALM_ID,
  userId,
  createdAt: Date.now() - 60_000,
});

/** An approval `userId` filed. */
async function filed(userId = ADA): Promise<string> {
  const now = Date.now();
  const { id } = await approvals.create({
    realmId: REALM_ID,
    userId,
    operationId: OPERATION,
    display: DISPLAY,
    opHash: randomBytes(32),
    nonce: randomBytes(32),
    createdAt: now,
    expiresAt: now + 300_000,
  });
  return id;
}

beforeEach(() => {
  approvals = memoryAccountApprovals();
  rows = [];
  events = [];
  logged = [];
  verified = true;
  startApprovalInteraction.mockReset();
  startApprovalInteraction.mockResolvedValue({ id: INTERACTION_ID });
  resolveBrowserSession.mockReset();
  resolveBrowserSession.mockResolvedValue(sessionOf(ADA));
  const log = {
    info: (...entry: unknown[]) => void logged.push(entry),
    warn: (...entry: unknown[]) => void logged.push(entry),
    error: (...entry: unknown[]) => void logged.push(entry),
  };
  const store = async (event: (typeof events)[number]) => {
    events.push(event);
    return 'event-id';
  };
  const server = {
    policyStore: testPolicyStore({}, {}),
    log,
    db: { transaction: (work: (tx: unknown) => unknown) => work({}) },
    repositories: {
      accountApprovals: approvals,
      realms: { findById: async () => REALM },
      users: { findById: async (_realmId: string, id: string) => ({ id }) },
      events: {
        emit: (_tx: unknown, event: (typeof events)[number]) => store(event),
        emitInOwnTransaction: store,
      },
      userCredentials: {
        findPrimaryByUserId: async () => ({
          providerType: 'password',
          credentialData: {
            password_hash: '$argon2id$h',
            email_verified: verified,
          },
        }),
        findAllByUserIdAndType: async (userId: string, type: string) =>
          rows.filter(
            (row) => row.userId === userId && row.providerType === type
          ),
        findByRealmProviderSub: async (
          realmId: string,
          type: string,
          sub: string
        ) =>
          rows.find(
            (row) =>
              row.realmId === realmId &&
              row.providerType === type &&
              row.externalSub === sub
          ),
        updateCredentialData: async (
          id: string,
          data: Record<string, unknown>
        ) => {
          const row = rows.find((candidate) => candidate.id === id);
          if (row !== undefined) row.credentialData = data;
        },
      },
    },
    accountApprovalFactor: null as unknown,
  };
  const challenges = memoryChallenges();
  server.accountApprovalFactor = createWebAuthnApprovalFactor(
    server as unknown as FastifyInstance,
    { challenges, purpose: ACCOUNT_APPROVAL_PURPOSE, settledOnly: true }
  );
  fastify = server as unknown as FastifyInstance;
  request = {
    id: 'req-1',
    ip: '192.0.2.1',
    headers: {},
    realm: REALM,
    server,
    log,
  } as unknown as FastifyRequest;
});

const open = (approvalId: unknown) =>
  startAccountApprovalPage(fastify, request, reply, approvalId);

/** Open the page, which must start: what the interaction holds and its step. */
async function started(approvalId: string) {
  expect(await open(approvalId)).toEqual({
    kind: 'started',
    id: INTERACTION_ID,
  });
  const [, , start] = (startApprovalInteraction.mock.lastCall ?? []) as [
    unknown,
    unknown,
    { request: ApprovalRequest; step: InteractionStep }?,
  ];
  if (start === undefined) throw new Error('no interaction');
  const { request: held, step } = start;
  return { held, step };
}

const challengeOf = (step: InteractionStep) => ({
  challenge: String(
    (step.params as { challenge?: unknown } | undefined)?.challenge
  ),
  rpId: RP_ID,
});

/** Answer `held`, and say how it ended and what the browser shows next. */
async function answer(
  held: ApprovalRequest,
  given: Parameters<typeof decideAccountApproval>[4]
) {
  const endings: unknown[] = [];
  const decision = await decideAccountApproval(
    fastify,
    request,
    reply,
    held,
    given,
    (ending) => void endings.push(ending)
  );
  return { decision, endings };
}

const approveWith = (held: ApprovalRequest, response: string) =>
  answer(held, { decision: 'approve', webauthn_response: response });

const typesOf = () =>
  events.map(({ type }) =>
    type.replace('urn:qauth:event:', '').replace(':v1-rc.0', '')
  );

const refusedAs = (reason?: string) => ({
  kind: 'refused',
  signedIn: true,
  account: {
    operationOf: 'account',
    result: 'refused',
    ...(reason === undefined ? {} : { reason }),
  },
});

describe('opening the page', () => {
  it('starts an interaction that says it is of the person’s own account', async () => {
    const passkey = register(ADA);
    const id = await filed();
    const { held, step } = await started(id);
    expect(held).toMatchObject({
      approvalId: id,
      approverId: ADA,
      operationOf: 'account',
    });
    expect(step).toMatchObject({
      name: APPROVAL_STEP,
      params: {
        rpId: RP_ID,
        userVerification: 'required',
        operationOf: 'account',
      },
    });
    expect(JSON.stringify(step)).not.toContain(passkey.credentialId);
    expect(approvals.rows.get(id)?.status).toBe('pending');
  });

  it('gives one answer for an id that is malformed, unknown, another person’s, decided or expired', async () => {
    register(ADA);
    register(BOB);
    const declined = await filed();
    await approvals.decline(
      { realmId: REALM_ID, userId: ADA, id: declined },
      Date.now()
    );
    const lapsed = await filed();
    const row = approvals.rows.get(lapsed);
    if (row !== undefined)
      approvals.rows.set(lapsed, { ...row, expiresAt: Date.now() });
    for (const id of [
      undefined,
      'not-an-id',
      SOME_ID,
      await filed(BOB),
      declined,
      lapsed,
    ])
      expect(await open(id), String(id)).toEqual(refusedAs());
    expect(startApprovalInteraction).not.toHaveBeenCalled();
  });

  it('asks a browser with no session to sign in', async () => {
    resolveBrowserSession.mockResolvedValue(null);
    expect(await open(await filed())).toEqual({
      ...refusedAs(),
      signedIn: false,
    });
  });

  it('tells an account with no passkey to add one, and one that is not verified, whatever the id', async () => {
    const id = await filed();
    for (const any of [id, SOME_ID])
      expect(await open(any)).toEqual(refusedAs('passkey_required'));
    register(ADA);
    verified = false;
    for (const any of [id, SOME_ID])
      expect(await open(any)).toEqual(refusedAs('account_not_verified'));
    expect(typesOf()).toEqual([
      'user.agent_ownership_refused',
      'user.agent_ownership_refused',
    ]);
  });

  it('counts no passkey still in its waiting time, and none with passkeys off', async () => {
    register(ADA, Date.now() + 60_000);
    const id = await filed();
    expect(await open(id)).toEqual(refusedAs('passkey_required'));
    register(ADA);
    expect((await open(id)).kind).toBe('started');
    Object.assign(fastify, { accountApprovalFactor: null });
    expect(await open(id)).toEqual(refusedAs('passkey_required'));
  });
});

describe('what the page shows', () => {
  it('is the renderer’s text, each string in the contract’s display form', async () => {
    register(ADA);
    const { held } = await started(await filed());
    const shown = await accountApprovalPersonalData(
      fastify,
      request,
      reply,
      held
    );
    expect(shown).toEqual({
      operation: {
        id: OPERATION,
        headline: 'Raise what \\u{003C}Release bot\\u{003E} may do',
        fields: [
          { label: 'Scopes', value: 'widgets:write', before: 'widgets:read' },
          { label: 'Note', value: '\\u{0020}spaced\\u{0020}' },
        ],
      },
      ownRequest: true,
      approvalsRequired: 1,
      approvalsGiven: 0,
    });
    const pattern = new RegExp(DISPLAY_TEXT_PATTERN, 'u');
    const { operation } = shown as unknown as {
      operation: { headline: string; fields: Record<string, string>[] };
    };
    for (const text of [
      operation.headline,
      ...operation.fields.flatMap((field) => Object.values(field)),
    ])
      expect(pattern.test(text), text).toBe(true);
    // The admin's page hands such an interaction over.
    expect(await approvalPersonalData(fastify, request, reply, held)).toEqual(
      shown
    );
  });

  it('is nothing to another browser session, or once it was answered', async () => {
    register(ADA);
    const id = await filed();
    const { held } = await started(id);
    resolveBrowserSession.mockResolvedValue(sessionOf(ADA, 'another-session'));
    await expect(
      accountApprovalPersonalData(fastify, request, reply, held)
    ).rejects.toThrow(InteractionExpiredError);
    resolveBrowserSession.mockResolvedValue(sessionOf(ADA));
    await approvals.withdraw(
      { realmId: REALM_ID, userId: ADA, id },
      Date.now()
    );
    await expect(
      accountApprovalPersonalData(fastify, request, reply, held)
    ).rejects.toThrow(InteractionExpiredError);
  });
});

describe('answering', () => {
  it('approves with the person’s passkey, once, and records it', async () => {
    const passkey = register(ADA);
    const id = await filed();
    const { held, step } = await started(id);
    const assertion = passkey.assert(challengeOf(step));
    expect(await approveWith(held, assertion)).toEqual({
      decision: { kind: 'finished' },
      endings: [{ operationOf: 'account', result: 'approved' }],
    });
    expect(approvals.rows.get(id)).toMatchObject({
      status: 'approved',
      credentialId: passkey.credentialId,
    });
    expect(events).toEqual([
      expect.objectContaining({
        type: 'urn:qauth:event:user.approval_approved:v1-rc.0',
        data: { approvalId: id, operation: OPERATION },
      }),
    ]);
    // Posted again, it finds nothing that waits.
    expect((await approveWith(held, assertion)).endings).toEqual([
      { operationOf: 'account', result: 'refused' },
    ]);
  });

  it('asks again after an assertion that does not count, with a new challenge', async () => {
    const passkey = register(ADA);
    const foreign = register(BOB);
    const isNew = register(ADA, Date.now() + 60_000);
    const id = await filed();
    const { held, step } = await started(id);
    let current = step;
    const other = (await started(await filed())).step;
    for (const [what, response] of [
      [
        'no user verification',
        () => passkey.assert(challengeOf(current), { userVerified: false }),
      ],
      ['another person’s passkey', () => foreign.assert(challengeOf(current))],
      ['a passkey that is new', () => isNew.assert(challengeOf(current))],
      [
        'another approval’s challenge',
        () => passkey.assert(challengeOf(other)),
      ],
      ['a password', () => 'correct horse battery staple'],
      ['a one-time code', () => '{"code":"123456"}'],
      ['nothing', () => ''],
    ] as const) {
      const { decision, endings } = await approveWith(held, response());
      expect(endings, what).toEqual([]);
      expect(decision, what).toMatchObject({
        kind: 'step',
        step: {
          error: 'invalid_credentials',
          params: { operationOf: 'account' },
        },
      });
      if (decision.kind !== 'step') throw new Error('no step');
      expect(challengeOf(decision.step)).not.toEqual(challengeOf(current));
      current = decision.step;
      expect(approvals.rows.get(id)?.status, what).toBe('pending');
    }
    expect(events).toEqual([]);
    expect(
      (await approveWith(held, passkey.assert(challengeOf(current)))).endings
    ).toEqual([{ operationOf: 'account', result: 'approved' }]);
  });

  it('takes no challenge made for an admin’s approval', async () => {
    const passkey = register(ADA);
    const id = await filed();
    const { held } = await started(id);
    const row = approvals.rows.get(id);
    if (row === undefined) throw new Error('no approval');
    const admin = createWebAuthnApprovalFactor(fastify, {
      challenges: memoryChallenges(),
      purpose: ADMIN_APPROVAL_PURPOSE,
    });
    const { challenge } = await admin.createChallenge(row, {
      realmId: REALM_ID,
      accountId: ADA,
    });
    const { endings } = await approveWith(
      held,
      passkey.assert({ challenge, rpId: RP_ID })
    );
    expect(endings).toEqual([]);
    expect(approvals.rows.get(id)?.status).toBe('pending');
  });

  it('declines for good, with no passkey asked', async () => {
    const passkey = register(ADA);
    const id = await filed();
    const { held, step } = await started(id);
    expect((await answer(held, { decision: 'deny' })).endings).toEqual([
      { operationOf: 'account', result: 'denied' },
    ]);
    expect(approvals.rows.get(id)?.status).toBe('declined');
    expect(typesOf()).toEqual(['user.approval_declined']);
    expect(
      (await approveWith(held, passkey.assert(challengeOf(step)))).endings
    ).toEqual([{ operationOf: 'account', result: 'refused' }]);
    expect(approvals.rows.get(id)?.status).toBe('declined');
  });

  it.each(['approve', 'deny'] as const)(
    'refuses to %s for an account that is no longer verified, and from another session',
    async (decision) => {
      const passkey = register(ADA);
      const id = await filed();
      const { held, step } = await started(id);
      const given =
        decision === 'approve'
          ? {
              decision,
              webauthn_response: passkey.assert(challengeOf(step)),
            }
          : { decision };
      for (const session of [
        null,
        sessionOf(ADA, 'another-session'),
        sessionOf(BOB, held.sid),
      ]) {
        resolveBrowserSession.mockResolvedValue(session);
        expect((await answer(held, given)).endings).toEqual([
          { operationOf: 'account', result: 'refused' },
        ]);
      }
      resolveBrowserSession.mockResolvedValue(sessionOf(ADA));
      verified = false;
      expect((await answer(held, given)).endings).toEqual([
        {
          operationOf: 'account',
          result: 'refused',
          reason: 'account_not_verified',
        },
      ]);
      expect(approvals.rows.get(id)?.status).toBe('pending');
      expect(typesOf()).toEqual(['user.agent_ownership_refused']);
    }
  );

  it('ends as refused when the last passkey went meanwhile, or the approval expired', async () => {
    const passkey = register(ADA);
    const id = await filed();
    const { held, step } = await started(id);
    const response = passkey.assert(challengeOf(step));
    const row = approvals.rows.get(id);
    if (row === undefined) throw new Error('no approval');
    approvals.rows.set(id, { ...row, expiresAt: Date.now() });
    expect((await approveWith(held, response)).endings).toEqual([
      { operationOf: 'account', result: 'refused' },
    ]);
    approvals.rows.set(id, row);
    rows = [];
    expect((await approveWith(held, response)).endings).toEqual([
      {
        operationOf: 'account',
        result: 'refused',
        reason: 'passkey_required',
      },
    ]);
  });

  it('is what the approval step hands such an interaction to', async () => {
    register(ADA);
    const id = await filed();
    const { held } = await started(id);
    const endings: unknown[] = [];
    await decideApproval(
      fastify,
      request,
      reply,
      { purpose: 'approval', request: held } as never,
      { decision: 'deny' },
      (ending) => void endings.push(ending)
    );
    expect(endings).toEqual([{ operationOf: 'account', result: 'denied' }]);
  });

  it('logs no assertion', async () => {
    const passkey = register(ADA);
    const { held, step } = await started(await filed());
    const refused = passkey.assert(challengeOf(step), { userVerified: false });
    await approveWith(held, refused);
    const { signature } = (
      JSON.parse(refused) as { response: { signature: string } }
    ).response;
    expect(logged.length).toBeGreaterThan(0);
    expect(JSON.stringify(logged)).not.toContain(signature);
  });
});

describe('the auth server’s own refusal page', () => {
  it.each([
    [undefined, true, 'This approval link cannot be used'],
    ['passkey_required', true, 'You need a passkey to approve this'],
    ['account_not_verified', true, 'Your account is not verified'],
    [undefined, false, 'Sign in to approve'],
  ] as const)(
    'speaks of the person’s own account (%s, signed in: %s)',
    (reason, signedIn, title) => {
      const sent = { code: 0, body: '' };
      const page = {
        header: () => page,
        code: (code: number) => {
          sent.code = code;
          return page;
        },
        send: (body: string) => {
          sent.body = body;
          return page;
        },
      };
      sendApprovalRefused(
        fastify,
        request,
        page as unknown as FastifyReply,
        signedIn,
        {
          operationOf: 'account',
          result: 'refused',
          ...(reason === undefined ? {} : { reason }),
        }
      );
      expect(sent.code).toBe(400);
      expect(sent.body).toContain(title);
      expect(sent.body).not.toMatch(/admin/i);
    }
  );
});

/**
 * The walks of `core.account-approval` (graphs/flows/core/account-approval). The
 * start and the status page are the real routes; the answer, the cancel and the
 * personal read come through routes that do what the Interaction API does with
 * them, which the integration suite runs itself.
 */
describe('the flow graph', () => {
  const { id: flowId, walk } = flowWalks('core/account-approval');
  type Given = Readonly<Record<string, string>>;
  let web: FastifyInstance;
  let named: boolean;
  /** What an answer is decided on: the interaction that was started. */
  let held: ApprovalRequest;
  let given: Parameters<typeof decideAccountApproval>[4];

  beforeEach(async () => {
    named = false;
    web = Fastify({ logger: false });
    web.setValidatorCompiler(validatorCompiler);
    web.setSerializerCompiler(serializerCompiler);
    const pages = [{}, { ceremonyApp: { errorPage: '/ui/error' } }].map(
      (policy) => testPolicyStore({}, policy as never)
    );
    web.decorate('policyStore', {
      getter: () => pages[named ? 1 : 0] as never,
    });
    web.decorate('repositories', fastify.repositories);
    web.decorate('db', fastify.db);
    web.decorate('accountApprovalFactor', fastify.accountApprovalFactor);
    supplyRequestRealm(web, REALM);
    await web.register(errorHandler);
    await web.register(approvalRoutes);
    web.post('/answer', async (request, reply) => {
      let ending: ApprovalEnding | undefined;
      const decided = await decideAccountApproval(
        web,
        request,
        reply,
        held,
        given,
        (how) => void (ending = how)
      );
      reply.header('Cache-Control', 'no-store');
      if (decided.kind === 'step')
        return reply.redirect(
          `${String(REALM.issuer)}${ceremonyPagePath(INTERACTION_ID)}`,
          303
        );
      if (ending === undefined) throw new Error('no ending');
      return reply.redirect(approvalEndUrl(web, request, ending), 303);
    });
    web.post('/cancel', async (request, reply) =>
      reply
        .header('Cache-Control', 'no-store')
        .redirect(
          approvalEndUrl(web, request, approvalEnding(held, 'cancelled')),
          303
        )
    );
    web.get('/personal', async (request, reply) => {
      const data = await accountApprovalPersonalData(web, request, reply, held);
      return reply
        .header('Cache-Control', 'no-store')
        .send({ data: { [APPROVAL_STEP]: data } });
    });
    await web.ready();
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    await web.close();
  });

  const get = (url: string) => web.inject({ method: 'GET', url });
  const post = (url: string) => web.inject({ method: 'POST', url });
  const factor = () => {
    const configured = web.accountApprovalFactor;
    if (configured === null) throw new Error('no factor');
    return configured;
  };
  const takeFactorAway = () => void (web.accountApprovalFactor = null as never);

  const walked = (
    from: Given,
    events: readonly WalkEvent[],
    ends: string,
    run: () => ReturnType<typeof get>
  ) =>
    walk(
      {
        given: { ...(named ? { errorPage: 'named' } : {}), ...from },
        events,
        ends,
      },
      async () => {
        const response = await run();
        const location = String(response.headers['location'] ?? '');
        // What the URL of a 303 says, which the graph gives in words.
        if (location.includes('/approvals/status'))
          expect(location).toContain('operation_of=account');
        if (location.includes('/ui/error'))
          expect(location).toContain('operation_of=account');
        const reason = /no_passkey/.test(ends)
          ? 'passkey_required'
          : /not_verified/.test(ends)
            ? 'account_not_verified'
            : undefined;
        if (
          response.statusCode === 303 &&
          !location.includes('/ui/interaction')
        )
          expect(new URL(location).searchParams.get('reason')).toBe(
            reason ?? null
          );
        return httpAnswer(response);
      }
    );

  const done = (count: number) => Array.from({ length: count }, () => 'DONE');
  const STARTED = ['OPEN', ...done(6), 'READ'];

  /** An approval of Ada's whose page is open, and the assertion that approves it. */
  async function atStep() {
    const passkey = register(ADA);
    const id = await filed();
    const page = await started(id);
    held = page.held;
    given = {
      decision: 'approve',
      webauthn_response: passkey.assert(challengeOf(page.step)),
    };
    return { id, passkey, step: page.step };
  }

  const key = (id: string) => ({ realmId: REALM_ID, userId: ADA, id });

  describe.each([false, true])(
    `${flowId}, with the realm's error page named: %s`,
    (isNamed) => {
      beforeEach(() => {
        named = isNamed;
      });
      const end = (plain: string, onErrorPage: string) =>
        isNamed ? onErrorPage : plain;

      it('refuses a start', async () => {
        register(ADA);
        const id = await filed();
        const url = `/approvals/account/${id}`;
        await walked(
          { id: 'malformed' },
          ['OPEN'],
          end('bad_request.malformed_id', 'approval_refused.at_start'),
          () => get('/approvals/account/no-id')
        );
        await walked(
          { approval: 'gone' },
          ['OPEN'],
          end('bad_request.not_usable', 'approval_refused.at_start'),
          () => get(`/approvals/account/${SOME_ID}`)
        );
        rows = [];
        await walked(
          { passkey: 'none' },
          ['OPEN'],
          end('bad_request.no_passkey', 'approval_refused.no_passkey'),
          () => get(url)
        );
        verified = false;
        await walked(
          { owner: 'unverified' },
          ['OPEN'],
          end('bad_request.not_verified', 'approval_refused.not_verified'),
          () => get(url)
        );
        takeFactorAway();
        await walked(
          { passkey: 'off' },
          ['OPEN'],
          end('bad_request.no_passkey', 'approval_refused.no_passkey'),
          () => get(url)
        );
        resolveBrowserSession.mockResolvedValue(null);
        await walked(
          { session: 'absent' },
          ['OPEN'],
          end('sign_in_required.no_session', 'approval_refused.no_session'),
          () => get(url)
        );
      });

      it('ends as the person answers', async () => {
        const first = await atStep();
        await walked(
          {},
          [...STARTED, 'ANSWER'],
          end('approved', 'approval_finished.approved'),
          () => post('/answer')
        );
        expect(approvals.rows.get(first.id)?.status).toBe('approved');
        const second = await atStep();
        given = { decision: 'deny' };
        await walked(
          {},
          [...STARTED, { event: 'ANSWER', then: { answer: 'deny' } }],
          end('denied', 'approval_finished.denied'),
          () => post('/answer')
        );
        expect(approvals.rows.get(second.id)?.status).toBe('declined');
        const third = await atStep();
        await walked(
          {},
          [...STARTED, 'CANCEL'],
          end('cancelled', 'approval_finished.cancelled'),
          () => post('/cancel')
        );
        await walked(
          {},
          [...STARTED, 'READ_PERSONAL', 'DONE', 'DONE', 'CANCEL'],
          end('cancelled', 'approval_finished.cancelled'),
          () => post('/cancel')
        );
        expect(approvals.rows.get(third.id)?.status).toBe('pending');
      });

      it('ends as refused, and says what the account lacks', async () => {
        const refused = end('refused.at_answer', 'approval_refused.at_answer');
        const answered = (
          then: Given,
          ends: string,
          events: readonly string[] = []
        ) =>
          walked(
            {},
            [...STARTED, { event: 'ANSWER', then }, ...events],
            ends,
            () => post('/answer')
          );
        const { id } = await atStep();
        resolveBrowserSession.mockResolvedValue(null);
        await answered({ session: 'absent' }, refused);
        resolveBrowserSession.mockResolvedValue(sessionOf(ADA));
        verified = false;
        await answered(
          { owner: 'unverified' },
          end('refused.not_verified', 'approval_refused.not_verified_at_answer')
        );
        verified = true;
        // Two writers at once: the other one came first.
        const lost = vi
          .spyOn(approvals, 'approve')
          .mockResolvedValueOnce(undefined);
        await answered({ giving: 'lostRace' }, refused);
        expect(lost).toHaveBeenCalled();
        await approvals.withdraw(key(id), Date.now());
        await answered({ approval: 'gone' }, refused);
        given = { decision: 'deny' };
        await answered({ approval: 'gone', answer: 'deny' }, refused);

        await atStep();
        takeFactorAway();
        await answered(
          { passkey: 'off', answer: 'approve' },
          end('refused.no_passkey', 'approval_refused.no_passkey_at_answer')
        );
      });

      it('runs the checks of a start again after an assertion that does not count', async () => {
        const { passkey, step } = await atStep();
        const refusedAnswer = () =>
          void (given = {
            decision: 'approve',
            webauthn_response: passkey.assert(challengeOf(step), {
              userVerified: false,
            }),
          });
        refusedAnswer();
        const again = (then: Given, ends: string, events: WalkEvent[] = []) =>
          walked(
            {},
            [
              ...STARTED,
              { event: 'ANSWER', then: { giving: 'notVerified' } },
              ...done(3),
              { event: 'DONE', then },
              ...events,
            ],
            ends,
            () => post('/answer')
          );
        await again({}, 'askingAfterRefusal');
        // What changes while the answer is decided.
        const meanwhile = (change: () => unknown) => {
          const real = factor().verify.bind(factor());
          vi.spyOn(factor(), 'verify').mockImplementationOnce(async (input) => {
            change();
            return real(input);
          });
        };
        meanwhile(() => (verified = false));
        await again(
          { owner: 'unverified' },
          end('refused.not_verified', 'approval_refused.not_verified_at_answer')
        );
        verified = true;
        meanwhile(() => approvals.rows.delete(held.approvalId));
        await again(
          { approval: 'gone' },
          end('refused.at_answer', 'approval_refused.at_answer')
        );
        const next = await atStep();
        given = {
          decision: 'approve',
          webauthn_response: next.passkey.assert(challengeOf(next.step), {
            userVerified: false,
          }),
        };
        meanwhile(() => (rows = []));
        await again(
          { passkey: 'none' },
          end('refused.no_passkey', 'approval_refused.no_passkey_at_answer')
        );
      });

      it('says on the status page how it ended', async () => {
        const status = (
          from: Given,
          query: string,
          ends: string,
          events: readonly string[] = []
        ) =>
          walked(from, ['STATUS', ...events], ends, () =>
            get(`/approvals/status?operation_of=account&${query}`)
          );
        for (const result of ['approved', 'denied', 'cancelled'])
          await status(
            { result },
            `result=${result}`,
            end(`status.${result}`, `status.error_page_${result}`)
          );
        for (const [reason, query, ends] of [
          ['none', 'result=refused', 'refused'],
          ['passkeyRequired', 'reason=passkey_required', 'no_passkey'],
          ['notVerified', 'reason=account_not_verified', 'not_verified'],
        ] as const)
          await status(
            { result: 'other', reason },
            query,
            end(`status.${ends}`, `status.error_page_${ends}`)
          );
        if (!isNamed) return;
        resolveBrowserSession.mockResolvedValue(null);
        await status(
          { result: 'other', session: 'absent' },
          'result=refused',
          'status.error_page_refused_signed_out'
        );
      });
    }
  );

  it('sends the browser to the ceremony page, and shows it the operation', async () => {
    register(ADA);
    const id = await filed();
    await walk(
      { events: STARTED.slice(0, -1), ends: 'atCeremonyPage' },
      async () => httpAnswer(await get(`/approvals/account/${id}`))
    );
    held = (await started(id)).held;
    const personal = ['READ_PERSONAL', ...done(2)];
    await walk(
      { events: [...STARTED, ...personal], ends: 'showingPersonal' },
      async () => httpAnswer(await get('/personal'))
    );
    await walk(
      {
        events: [...STARTED, ...personal, 'ANSWER'],
        ends: 'approved',
      },
      async () => {
        const answered = await atStep();
        const response = await post('/answer');
        expect(approvals.rows.get(answered.id)?.status).toBe('approved');
        return httpAnswer(response);
      }
    );
    await walk(
      {
        events: [...STARTED, ...personal, 'READ', 'CANCEL'],
        ends: 'cancelled',
      },
      async () => httpAnswer(await post('/cancel'))
    );
    held = (await started(id)).held;
    resolveBrowserSession.mockResolvedValue(null);
    await walk(
      {
        events: [
          ...STARTED,
          { event: 'READ_PERSONAL', then: { session: 'absent' } },
        ],
        ends: 'interaction_expired.session_changed',
      },
      async () => httpAnswer(await get('/personal'))
    );
    resolveBrowserSession.mockResolvedValue(sessionOf(ADA));
    await approvals.withdraw(key(id), Date.now());
    await walk(
      {
        events: [
          ...STARTED,
          { event: 'READ_PERSONAL', then: { approval: 'gone' } },
        ],
        ends: 'interaction_expired.approval_gone',
      },
      async () => httpAnswer(await get('/personal'))
    );
  });

  it('shows the step again after a refused assertion, which a new one answers', async () => {
    const { passkey, step } = await atStep();
    given = {
      decision: 'approve',
      webauthn_response: passkey.assert(challengeOf(step), {
        userVerified: false,
      }),
    };
    expect((await post('/answer')).statusCode).toBe(303);
    const again = await started(held.approvalId);
    given = {
      decision: 'approve',
      webauthn_response: passkey.assert(challengeOf(again.step)),
    };
    await walk(
      {
        events: [
          ...STARTED,
          { event: 'ANSWER', then: { giving: 'notVerified' } },
          ...done(7),
          'READ',
          { event: 'ANSWER', then: { giving: 'given' } },
        ],
        ends: 'approved',
      },
      async () => httpAnswer(await post('/answer'))
    );
  });

  it('decides nothing while a store or the factor fails', async () => {
    const { id, passkey } = await atStep();
    const url = `/approvals/account/${id}`;
    const { userCredentials } = web.repositories;
    const session = () => ({
      failed: () => resolveBrowserSession.mock.results.length > 0,
    });
    const sessionFails = () => {
      resolveBrowserSession.mockClear();
      resolveBrowserSession.mockRejectedValueOnce(new Error('store gone'));
      return session();
    };
    const interactionFails = () => {
      startApprovalInteraction.mockClear();
      startApprovalInteraction.mockRejectedValueOnce(new Error('store gone'));
      return {
        failed: () => startApprovalInteraction.mock.results.length > 0,
      };
    };
    const FAIL = 'FAIL.server';
    for (const [passed, ends, fail] of [
      [0, 'session_store', sessionFails],
      [1, 'owner', () => failOnce(userCredentials, 'findPrimaryByUserId')],
      [2, 'passkeys', () => failOnce(factor(), 'credentialsOf')],
      [3, 'approval_store', () => failOnce(approvals, 'findForPage')],
      [4, 'approval_factor', () => failOnce(factor(), 'createChallenge')],
      [5, 'interaction_store', interactionFails],
    ] as const) {
      const fault = fail();
      await walk(
        {
          events: ['OPEN', ...done(passed), FAIL],
          ends: `server_error.${ends}`,
        },
        async () => httpAnswer(await get(url))
      );
      expect(fault.failed(), ends).toBe(true);
    }
    // Each start made a challenge of its own: the last one counts.
    const last = await started(id);
    held = last.held;
    given = {
      decision: 'approve',
      webauthn_response: passkey.assert(challengeOf(last.step)),
    };
    for (const [passed, ends, fail] of [
      [0, 'session_store_at_personal', sessionFails],
      [
        1,
        'approval_store_at_personal',
        () => failOnce(approvals, 'findForPage'),
      ],
    ] as const) {
      const fault = fail();
      await walk(
        {
          events: [...STARTED, 'READ_PERSONAL', ...done(passed), FAIL],
          ends: `server_error.${ends}`,
        },
        async () => httpAnswer(await get('/personal'))
      );
      expect(fault.failed(), ends).toBe(true);
    }
    for (const [passed, ends, fail] of [
      [0, 'session_store_at_answer', sessionFails],
      [
        1,
        'owner_at_answer',
        () => failOnce(userCredentials, 'findPrimaryByUserId'),
      ],
      [2, 'approval_store_at_answer', () => failOnce(approvals, 'findForPage')],
      [3, 'approval_factor_at_answer', () => failOnce(factor(), 'verify')],
      [4, 'approval_write', () => failOnce(approvals, 'approve')],
    ] as const) {
      const fault = fail();
      await walk(
        {
          events: [...STARTED, 'ANSWER', ...done(passed), FAIL],
          ends: `server_error.${ends}`,
        },
        async () => httpAnswer(await post('/answer'))
      );
      expect(fault.failed(), ends).toBe(true);
    }
    given = { decision: 'deny' };
    const fault = failOnce(approvals, 'decline');
    await walk(
      {
        events: [
          ...STARTED,
          { event: 'ANSWER', then: { answer: 'deny' } },
          ...done(2),
          FAIL,
        ],
        ends: 'server_error.approval_write',
      },
      async () => httpAnswer(await post('/answer'))
    );
    expect(fault.failed()).toBe(true);
    expect(approvals.rows.get(id)?.status).toBe('pending');
    named = true;
    sessionFails();
    await walk(
      {
        given: { errorPage: 'named', result: 'other' },
        events: ['STATUS', FAIL],
        ends: 'server_error.session_store_at_status',
      },
      async () =>
        httpAnswer(
          await get('/approvals/status?operation_of=account&result=refused')
        )
    );
  });
});
