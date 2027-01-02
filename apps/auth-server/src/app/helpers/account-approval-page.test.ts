import { randomBytes } from 'node:crypto';

import type {
  WebAuthnCeremonyState,
  WebAuthnChallengeStore,
} from '@qauth-labs/fastify-plugin-federation';
import { DISPLAY_TEXT_PATTERN } from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import {
  type MemoryAccountApprovals,
  memoryAccountApprovals,
} from '../../testing/memory-account-approvals';
import { testPolicyStore } from '../../testing/realm-policies';
import { testRealm } from '../../testing/request-realm';
import { type SoftPasskey, softPasskey } from '../../testing/soft-passkey';
import { ACCOUNT_APPROVAL_PURPOSE } from '../account-approvals/canonical-request';
import { ADMIN_APPROVAL_PURPOSE } from '../admin/approvals/canonical-request';
import { createWebAuthnApprovalFactor } from '../approvals/webauthn-factor';
import {
  accountApprovalPersonalData,
  decideAccountApproval,
  startAccountApprovalPage,
} from './account-approval-page';
import {
  approvalPersonalData,
  decideApproval,
  sendApprovalRefused,
} from './approval-page';
import { APPROVAL_STEP } from './approval-step';
import { InteractionExpiredError } from './interaction-expired';
import type { ApprovalRequest, InteractionStep } from './interaction-record';

const { startApprovalInteraction, resolveBrowserSession } = vi.hoisted(() => ({
  startApprovalInteraction: vi.fn(),
  resolveBrowserSession: vi.fn(),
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
  startApprovalInteraction.mockResolvedValue({ id: 'interaction-id' });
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
    id: 'interaction-id',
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
