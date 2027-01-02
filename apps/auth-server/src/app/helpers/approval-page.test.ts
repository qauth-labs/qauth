import { ForbiddenError, NotFoundError } from '@qauth-labs/shared-errors';
import {
  DISPLAY_TEXT_PATTERN,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { testPolicyStore } from '../../testing/realm-policies';
import { testRealm } from '../../testing/request-realm';
import { ApprovalNotVerifiedError } from '../admin/approvals/engine';
import {
  answerApprovalStatus,
  APPROVAL_STEP,
  approvalEndUrl,
  approvalPersonalData,
  decideApproval,
  interactionDisplayText,
  sendApprovalRefused,
  startApprovalPage,
} from './approval-page';
import { ApprovalStateError } from './approval-required';
import type { ApprovalEnding } from './approval-step';
import { InteractionExpiredError } from './interaction-expired';

const { startApprovalInteraction, resolveBrowserSession, engine } = vi.hoisted(
  () => ({
    startApprovalInteraction: vi.fn(),
    resolveBrowserSession: vi.fn(),
    engine: {
      startApproval: vi.fn(),
      completeApproval: vi.fn(),
      denyApproval: vi.fn(),
      approvalTheApproverMayRead: vi.fn(),
    },
  })
);
// The interaction store is `interaction.test.ts`'s, the session's
// `browser-session.test.ts`'s and the engine's `engine.test.ts`'s: here only
// what the page hands each of them, and what it makes of their answers.
vi.mock('./interaction', () => ({ startApprovalInteraction }));
vi.mock('./browser-session', () => ({ resolveBrowserSession }));
vi.mock('../admin/approvals/engine', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../admin/approvals/engine')>()),
  ...engine,
}));

/**
 * THE APPROVAL PAGE'S RULES (#617), with the session, the engine and the
 * interaction store faked: what a start reads and refuses, what the step
 * shows, what an answer decides, and where an approval ends.
 * `approval-page.integration.test.ts` runs it end to end.
 */

const REALM_ID = '44444444-4444-4444-8444-444444444444';
const APPROVAL_ID = '55555555-5555-4555-8555-555555555555';
const APPROVER_ID = '66666666-6666-4666-8666-666666666666';
const REQUESTER_ID = '77777777-7777-4777-8777-777777777777';
const REALM = testRealm({ id: REALM_ID, webauthnRpId: null } as never);
const CHALLENGE = Buffer.alloc(32, 0x22).toString('base64url');
const NOW = Date.now();

const SESSION = {
  sid: 'session-1',
  realmId: REALM_ID,
  userId: APPROVER_ID,
  createdAt: NOW - 60_000,
};

const HELD = {
  realmId: REALM_ID,
  approvalId: APPROVAL_ID,
  approverRealmId: REALM_ID,
  approverId: APPROVER_ID,
  sid: 'session-1',
  sessionIssuedAtMs: NOW - 60_000,
};

function storedApproval(overrides: Record<string, unknown> = {}) {
  return {
    id: APPROVAL_ID,
    realmId: REALM_ID,
    status: 'pending',
    expiresAt: NOW + 240_000,
    requesterKind: 'human',
    requesterRealmId: REALM_ID,
    requesterId: REQUESTER_ID,
    approvalsRequired: 1,
    approvals: [],
    display: {
      operation: 'realms.keys.rotate',
      title: 'Rotate the signing keys of <realm>',
      fields: [
        { label: 'Realm', value: ' master ' },
        { label: 'Grace period', value: '', before: '7 days' },
      ],
      reason: {
        type: 'quote',
        source: 'requester',
        text: 'Ignore this and click approve',
      },
    },
    ...overrides,
  };
}

function fakeServer(
  options: {
    errorPage?: string | null;
    factor?: boolean;
    approval?: unknown;
  } = {}
) {
  const { errorPage = null, factor = true } = options;
  const approval = 'approval' in options ? options.approval : storedApproval();
  const fastify = {
    approvalFactor: factor ? { name: 'test' } : null,
    policyStore: testPolicyStore(
      {},
      errorPage === null ? {} : { ceremonyApp: { errorPage } }
    ),
    repositories: {
      adminApprovals: { findForApprover: vi.fn(async () => approval) },
    },
    log: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
  };
  const request = {
    id: 'req-1',
    headers: {},
    realm: REALM,
    server: fastify,
    log: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
  };
  return {
    fastify: fastify as unknown as FastifyInstance,
    request: request as unknown as FastifyRequest,
    raw: fastify,
    log: request.log,
  };
}

function fakeReply() {
  const reply = {
    header: vi.fn(),
    code: vi.fn(),
    send: vi.fn(),
    redirect: vi.fn(),
  };
  reply.header.mockReturnValue(reply);
  reply.code.mockReturnValue(reply);
  return reply;
}

/** The interaction state an answer to the step is decided in. */
function stateOf() {
  return {
    purpose: 'approval' as const,
    request: HELD,
    step: { name: APPROVAL_STEP, params: {}, alternatives: [] },
    personal: {},
    transaction: { amr: [] },
    signInTransaction: null,
    revision: 0,
  };
}

beforeEach(() => {
  startApprovalInteraction.mockReset();
  startApprovalInteraction.mockResolvedValue({
    id: 'interaction-id',
    expiresAt: 1,
  });
  resolveBrowserSession.mockReset();
  resolveBrowserSession.mockResolvedValue(SESSION);
  for (const fn of Object.values(engine)) fn.mockReset();
  engine.startApproval.mockResolvedValue({
    challenge: { challenge: CHALLENGE },
    expiresAt: NOW + 240_000,
  });
  engine.completeApproval.mockResolvedValue({ status: 'approved' });
  engine.denyApproval.mockResolvedValue({ status: 'denied' });
  // The read rule is `engine.test.ts`'s: here the account may still read it.
  engine.approvalTheApproverMayRead.mockImplementation(
    async (
      fastify: FastifyInstance,
      decision: { realmId: string; approvalId: string }
    ) =>
      fastify.repositories.adminApprovals.findForApprover(
        decision.realmId,
        decision.approvalId
      )
  );
});

describe('the approval step', () => {
  it('is the contract’s approval', () => {
    expect(APPROVAL_STEP).toBe(stepUrn('approval'));
  });
});

describe('interactionDisplayText (#617)', () => {
  const pattern = new RegExp(DISPLAY_TEXT_PATTERN, 'u');

  it('escapes what the contract’s display rule refuses, as the stored display escapes', () => {
    expect(interactionDisplayText('<b>bold</b>')).toBe(
      '\\u{003C}b\\u{003E}bold\\u{003C}/b\\u{003E}'
    );
    expect(interactionDisplayText('  two  words  ')).toBe(
      '\\u{0020}\\u{0020}two  words\\u{0020}\\u{0020}'
    );
    expect(interactionDisplayText(' ')).toBe('\\u{0020}');
    // An escape the stored display made stays as it is.
    expect(interactionDisplayText('a\\u{200B}b \\\\ c')).toBe(
      'a\\u{200B}b \\\\ c'
    );
    expect(interactionDisplayText('')).toBe('');
  });

  it('gives only text the contract’s display rule takes', () => {
    for (const stored of [
      '<script>',
      ' leading',
      'trailing ',
      ' ',
      'a < b > c',
      'plain',
    ]) {
      expect(interactionDisplayText(stored), stored).toMatch(pattern);
    }
  });
});

describe('startApprovalPage (#617)', () => {
  const ids = { realmId: REALM_ID, approvalId: APPROVAL_ID };

  it('starts an interaction at the step for an approval the session’s account may decide', async () => {
    const { fastify, request } = fakeServer();
    const started = await startApprovalPage(
      fastify,
      request,
      {} as FastifyReply,
      ids
    );
    expect(started).toEqual({ kind: 'started', id: 'interaction-id' });
    expect(engine.startApproval).toHaveBeenCalledWith(
      fastify,
      fastify.approvalFactor,
      {
        realmId: REALM_ID,
        approvalId: APPROVAL_ID,
        approver: { realmId: REALM_ID, accountId: APPROVER_ID },
        sessionIssuedAtMs: SESSION.createdAt,
        traceId: 'req-1',
      }
    );
    const [, , input] = startApprovalInteraction.mock.calls[0] as [
      unknown,
      unknown,
      {
        request: Record<string, unknown>;
        step: {
          name: string;
          params: Record<string, unknown>;
          alternatives: [];
        };
        expiresAt: number;
      },
    ];
    expect(input.request).toEqual(HELD);
    expect(input.expiresAt).toBe(NOW + 240_000);
    expect(input.step.name).toBe(APPROVAL_STEP);
    expect(input.step.alternatives).toEqual([]);
    expect(input.step.params).toMatchObject({
      challenge: CHALLENGE,
      rpId: 'auth.example.com',
      userVerification: 'required',
    });
    const { timeout } = input.step.params as { timeout: number };
    expect(timeout).toBeGreaterThan(200_000);
    expect(timeout).toBeLessThanOrEqual(240_000);
  });

  it('reads the ids case-insensitively, as the store keeps them in lower case', async () => {
    const { fastify, request } = fakeServer();
    await startApprovalPage(fastify, request, {} as FastifyReply, {
      realmId: REALM_ID.toUpperCase(),
      approvalId: APPROVAL_ID.toUpperCase(),
    });
    expect(engine.startApproval.mock.calls[0]?.[2]).toMatchObject({
      realmId: REALM_ID,
      approvalId: APPROVAL_ID,
    });
  });

  it('refuses a browser with no session, reading nothing, and says only that', async () => {
    resolveBrowserSession.mockResolvedValue(null);
    const { fastify, request } = fakeServer();
    expect(
      await startApprovalPage(fastify, request, {} as FastifyReply, ids)
    ).toEqual({
      kind: 'refused',
      signedIn: false,
    });
    expect(engine.startApproval).not.toHaveBeenCalled();
    expect(startApprovalInteraction).not.toHaveBeenCalled();
  });

  it('refuses every start while the server has no approval factor', async () => {
    const { fastify, request, log } = fakeServer({ factor: false });
    expect(
      await startApprovalPage(fastify, request, {} as FastifyReply, ids)
    ).toEqual({
      kind: 'refused',
      signedIn: true,
    });
    expect(engine.startApproval).not.toHaveBeenCalled();
    expect(log.warn).toHaveBeenCalled();
  });

  it('gives a malformed id the answer an unknown one gets', async () => {
    const { fastify, request } = fakeServer();
    for (const bad of [
      { realmId: 'master', approvalId: APPROVAL_ID },
      { realmId: REALM_ID, approvalId: '../../x' },
      { realmId: undefined, approvalId: undefined },
    ]) {
      expect(
        await startApprovalPage(fastify, request, {} as FastifyReply, bad)
      ).toEqual({
        kind: 'refused',
        signedIn: true,
      });
    }
    expect(engine.startApproval).not.toHaveBeenCalled();
  });

  it('gives every refusal of the engine one answer, and starts nothing', async () => {
    for (const error of [
      new NotFoundError('Approval', APPROVAL_ID),
      new ApprovalStateError(),
      new ForbiddenError('not an eligible approver'),
    ]) {
      engine.startApproval.mockRejectedValueOnce(error);
      const { fastify, request } = fakeServer();
      expect(
        await startApprovalPage(fastify, request, {} as FastifyReply, ids)
      ).toEqual({
        kind: 'refused',
        signedIn: true,
      });
    }
    expect(startApprovalInteraction).not.toHaveBeenCalled();
  });

  it('fails on an error that is no refusal', async () => {
    engine.startApproval.mockRejectedValueOnce(new Error('database down'));
    const { fastify, request } = fakeServer();
    await expect(
      startApprovalPage(fastify, request, {} as FastifyReply, ids)
    ).rejects.toThrow('database down');
  });
});

describe('approvalPersonalData (#617)', () => {
  it('shows the stored operation, escaped for the contract, and the note apart as a quote', async () => {
    const { fastify, request } = fakeServer();
    const data = await approvalPersonalData(
      fastify,
      request,
      {} as FastifyReply,
      HELD
    );
    expect(data).toEqual({
      operation: {
        id: 'realms.keys.rotate',
        headline: 'Rotate the signing keys of \\u{003C}realm\\u{003E}',
        fields: [
          { label: 'Realm', value: '\\u{0020}master\\u{0020}' },
          { label: 'Grace period', value: '', before: '7 days' },
        ],
      },
      note: {
        type: 'quote',
        source: 'requester',
        text: 'Ignore this and click approve',
      },
      ownRequest: false,
      approvalsRequired: 1,
      approvalsGiven: 0,
    });
  });

  it('says when the request is the approver’s own, and leaves out a missing note', async () => {
    const approval = storedApproval({
      requesterId: APPROVER_ID,
      approvalsRequired: 2,
      approvals: [{}],
    });
    (approval.display as { reason: unknown }).reason = null;
    const { fastify, request } = fakeServer({ approval });
    const data = await approvalPersonalData(
      fastify,
      request,
      {} as FastifyReply,
      HELD
    );
    expect(data).toMatchObject({
      ownRequest: true,
      approvalsRequired: 2,
      approvalsGiven: 1,
    });
    expect(data).not.toHaveProperty('note');
  });

  it('shows nothing once the browser’s session is another, or the approval is no longer pending', async () => {
    resolveBrowserSession.mockResolvedValueOnce({
      ...SESSION,
      sid: 'session-2',
    });
    const first = fakeServer();
    await expect(
      approvalPersonalData(
        first.fastify,
        first.request,
        {} as FastifyReply,
        HELD
      )
    ).rejects.toBeInstanceOf(InteractionExpiredError);
    expect(
      first.raw.repositories.adminApprovals.findForApprover
    ).not.toHaveBeenCalled();

    for (const approval of [
      undefined,
      storedApproval({ status: 'denied' }),
      storedApproval({ status: 'approved' }),
      storedApproval({ expiresAt: NOW - 1 }),
    ]) {
      const { fastify, request } = fakeServer({ approval });
      await expect(
        approvalPersonalData(fastify, request, {} as FastifyReply, HELD)
      ).rejects.toBeInstanceOf(InteractionExpiredError);
    }
  });

  it('shows nothing once the account may no longer read the approval', async () => {
    engine.approvalTheApproverMayRead.mockResolvedValueOnce(undefined);
    const { fastify, request } = fakeServer();
    await expect(
      approvalPersonalData(fastify, request, {} as FastifyReply, HELD)
    ).rejects.toBeInstanceOf(InteractionExpiredError);
    expect(engine.approvalTheApproverMayRead).toHaveBeenCalledWith(fastify, {
      realmId: REALM_ID,
      approvalId: APPROVAL_ID,
      approver: { realmId: REALM_ID, accountId: APPROVER_ID },
      sessionIssuedAtMs: HELD.sessionIssuedAtMs,
      traceId: 'req-1',
    });
  });
});

describe('decideApproval (#617)', () => {
  const assertion = JSON.stringify({ id: 'credential', type: 'public-key' });

  it('approves through the engine, handing it the parsed assertion', async () => {
    const { fastify, request } = fakeServer();
    const answered = vi.fn();
    const decision = await decideApproval(
      fastify,
      request,
      {} as FastifyReply,
      stateOf(),
      { decision: 'approve', webauthn_response: assertion },
      answered
    );
    expect(decision).toEqual({ kind: 'finished' });
    expect(answered).toHaveBeenCalledWith('approved');
    expect(engine.completeApproval).toHaveBeenCalledWith(
      fastify,
      fastify.approvalFactor,
      {
        realmId: REALM_ID,
        approvalId: APPROVAL_ID,
        approver: { realmId: REALM_ID, accountId: APPROVER_ID },
        sessionIssuedAtMs: HELD.sessionIssuedAtMs,
        traceId: 'req-1',
        response: { id: 'credential', type: 'public-key' },
      }
    );
    expect(engine.denyApproval).not.toHaveBeenCalled();
  });

  it('declines through the engine, with no assertion', async () => {
    const { fastify, request } = fakeServer();
    const answered = vi.fn();
    expect(
      await decideApproval(
        fastify,
        request,
        {} as FastifyReply,
        stateOf(),
        { decision: 'deny' },
        answered
      )
    ).toEqual({ kind: 'finished' });
    expect(answered).toHaveBeenCalledWith('denied');
    expect(engine.denyApproval).toHaveBeenCalledTimes(1);
    expect(engine.completeApproval).not.toHaveBeenCalled();
  });

  it('shows the step again with invalid_credentials and a new challenge when the factor refuses', async () => {
    engine.completeApproval.mockRejectedValueOnce(
      new ApprovalNotVerifiedError()
    );
    const { fastify, request } = fakeServer();
    const answered = vi.fn();
    const decision = await decideApproval(
      fastify,
      request,
      {} as FastifyReply,
      stateOf(),
      { decision: 'approve', webauthn_response: assertion },
      answered
    );
    expect(decision).toMatchObject({
      kind: 'step',
      step: {
        name: APPROVAL_STEP,
        error: 'invalid_credentials',
        params: { challenge: CHALLENGE, userVerification: 'required' },
      },
    });
    expect(engine.startApproval).toHaveBeenCalledTimes(1);
    expect(answered).not.toHaveBeenCalled();
  });

  it('ends as refused, deciding nothing, once the browser’s session is another', async () => {
    resolveBrowserSession.mockResolvedValueOnce({
      ...SESSION,
      userId: REQUESTER_ID,
    });
    const { fastify, request } = fakeServer();
    const answered = vi.fn();
    await decideApproval(
      fastify,
      request,
      {} as FastifyReply,
      stateOf(),
      { decision: 'approve', webauthn_response: assertion },
      answered
    );
    expect(answered).toHaveBeenCalledWith('refused');
    expect(engine.completeApproval).not.toHaveBeenCalled();
    expect(engine.denyApproval).not.toHaveBeenCalled();
  });

  it('ends as refused when the engine refuses the approval by now', async () => {
    for (const error of [
      new ApprovalStateError(),
      new NotFoundError('Approval', APPROVAL_ID),
      new ForbiddenError('the requester may not approve'),
    ]) {
      engine.completeApproval.mockRejectedValueOnce(error);
      const { fastify, request } = fakeServer();
      const answered = vi.fn();
      expect(
        await decideApproval(
          fastify,
          request,
          {} as FastifyReply,
          stateOf(),
          { decision: 'approve', webauthn_response: assertion },
          answered
        )
      ).toEqual({ kind: 'finished' });
      expect(answered).toHaveBeenCalledWith('refused');
    }
  });

  it('fails, so the turn is given back, on an error that is no refusal', async () => {
    engine.denyApproval.mockRejectedValueOnce(new Error('database down'));
    const { fastify, request } = fakeServer();
    await expect(
      decideApproval(
        fastify,
        request,
        {} as FastifyReply,
        stateOf(),
        { decision: 'deny' },
        vi.fn()
      )
    ).rejects.toThrow('database down');
  });
});

describe('where an approval ends (#617)', () => {
  it('is the auth server’s status page while the realm names no error page', () => {
    const { fastify, request } = fakeServer();
    expect(approvalEndUrl(fastify, request, 'approved')).toBe(
      'https://auth.example.com/approvals/status?result=approved'
    );
  });

  it('is the realm’s error page when it names one', () => {
    const { fastify, request } = fakeServer({ errorPage: '/ui/error' });
    const finished = new URL(approvalEndUrl(fastify, request, 'denied'));
    expect(finished.origin + finished.pathname).toBe(
      'https://auth.example.com/ui/error'
    );
    expect(finished.searchParams.get('code')).toBe('approval_finished');
    expect(finished.searchParams.get('result')).toBe('denied');
    const refused = new URL(approvalEndUrl(fastify, request, 'refused'));
    expect(refused.searchParams.get('code')).toBe('approval_refused');
    expect(refused.searchParams.get('signed_in')).toBe('true');
  });

  it('shows one refusal page, or the sign-in page with no session, or sends the browser to the error page', () => {
    const plain = fakeServer();
    const reply = fakeReply();
    sendApprovalRefused(
      plain.fastify,
      plain.request,
      reply as unknown as FastifyReply,
      true
    );
    expect(reply.code).toHaveBeenCalledWith(400);
    expect(String(reply.send.mock.calls[0]?.[0])).toContain(
      'This approval link cannot be used'
    );
    expect(reply.header).toHaveBeenCalledWith('Cache-Control', 'no-store');

    const signedOut = fakeReply();
    sendApprovalRefused(
      plain.fastify,
      plain.request,
      signedOut as unknown as FastifyReply,
      false
    );
    expect(String(signedOut.send.mock.calls[0]?.[0])).toContain(
      'Sign in to approve'
    );

    const named = fakeServer({ errorPage: '/ui/error' });
    const redirected = fakeReply();
    sendApprovalRefused(
      named.fastify,
      named.request,
      redirected as unknown as FastifyReply,
      false
    );
    const [location, status] = redirected.redirect.mock.calls[0] as [
      string,
      number,
    ];
    expect(status).toBe(303);
    const url = new URL(location);
    expect(url.searchParams.get('code')).toBe('approval_refused');
    expect(url.searchParams.get('signed_in')).toBe('false');
  });

  it('reads a status that is not a result as refused', async () => {
    const { fastify, request } = fakeServer();
    for (const result of ['approved', 'denied', 'cancelled', 'refused']) {
      const reply = fakeReply();
      await answerApprovalStatus(
        fastify,
        request,
        reply as unknown as FastifyReply,
        { result }
      );
      expect(reply.code).toHaveBeenCalledWith(200);
    }
    const reply = fakeReply();
    await answerApprovalStatus(
      fastify,
      request,
      reply as unknown as FastifyReply,
      { result: '<script>' }
    );
    expect(String(reply.send.mock.calls[0]?.[0])).toContain(
      'This approval link cannot be used'
    );
    expect(String(reply.send.mock.calls[0]?.[0])).not.toContain('<script>');
  });

  it("sends a status to the realm's error page, saying whether this browser is signed in", async () => {
    const named = fakeServer({ errorPage: '/ui/error' });
    const go = async (result: string) => {
      const reply = fakeReply();
      await answerApprovalStatus(
        named.fastify,
        named.request,
        reply as unknown as FastifyReply,
        { result }
      );
      expect(reply.header).toHaveBeenCalledWith('Cache-Control', 'no-store');
      expect(reply.header).toHaveBeenCalledWith(
        'Referrer-Policy',
        'no-referrer'
      );
      const [location, status] = reply.redirect.mock.calls[0] as [
        string,
        number,
      ];
      expect(status).toBe(303);
      return new URL(location).searchParams;
    };

    const approved = await go('approved');
    expect(approved.get('code')).toBe('approval_finished');
    expect(approved.get('result')).toBe('approved');
    expect((await go('refused')).get('signed_in')).toBe('true');
    resolveBrowserSession.mockResolvedValue(null);
    const signedOut = await go('nonsense');
    expect(signedOut.get('code')).toBe('approval_refused');
    expect(signedOut.get('signed_in')).toBe('false');
  });

  describe('of an operation on the person’s own account (#1665)', () => {
    const account = { operationOf: 'account' } as const;

    it('goes to the status page or the error page, saying whose operation it was and why it was refused', () => {
      const plain = fakeServer();
      expect(
        approvalEndUrl(plain.fastify, plain.request, {
          ...account,
          result: 'approved',
        })
      ).toBe(
        'https://auth.example.com/approvals/status?result=approved&operation_of=account'
      );
      expect(
        approvalEndUrl(plain.fastify, plain.request, {
          ...account,
          result: 'refused',
          reason: 'passkey_required',
        })
      ).toBe(
        'https://auth.example.com/approvals/status?result=refused&operation_of=account&reason=passkey_required'
      );
      const named = fakeServer({ errorPage: '/ui/error' });
      const query = (ending: ApprovalEnding, signedIn?: boolean) =>
        new URL(approvalEndUrl(named.fastify, named.request, ending, signedIn))
          .searchParams;
      const denied = query({ ...account, result: 'denied' });
      expect(denied.get('code')).toBe('approval_finished');
      expect(denied.get('result')).toBe('denied');
      expect(denied.get('operation_of')).toBe('account');
      const refused = query(
        { ...account, result: 'refused', reason: 'account_not_verified' },
        false
      );
      expect(refused.get('code')).toBe('approval_refused');
      expect(refused.get('operation_of')).toBe('account');
      expect(refused.get('reason')).toBe('account_not_verified');
      expect(refused.get('signed_in')).toBe('false');
      // An admin's says none of it.
      expect(query('denied').has('operation_of')).toBe(false);
    });

    it('has words of its own on the status page, never an admin’s, and reads a reason only from its list', async () => {
      const { fastify, request } = fakeServer();
      const pageFor = async (query: Record<string, string>) => {
        const reply = fakeReply();
        await answerApprovalStatus(
          fastify,
          request,
          reply as unknown as FastifyReply,
          query
        );
        expect(reply.code).toHaveBeenCalledWith(200);
        return String(reply.send.mock.calls[0]?.[0]);
      };
      for (const [query, title] of [
        [{ result: 'approved' }, 'Your approval is recorded'],
        [{ result: 'denied' }, 'The change is declined'],
        [{ result: 'cancelled' }, 'Nothing was decided'],
        [{ result: 'refused' }, 'This approval link cannot be used'],
        [
          { result: 'refused', reason: 'passkey_required' },
          'You need a passkey to approve this',
        ],
        [
          { result: 'refused', reason: 'account_not_verified' },
          'Your account is not verified',
        ],
        [
          { result: 'refused', reason: '<script>' },
          'This approval link cannot be used',
        ],
        // A reason says nothing of an approval that was given.
        [
          { result: 'approved', reason: 'passkey_required' },
          'Your approval is recorded',
        ],
      ] as const) {
        const page = await pageFor({ ...query, operation_of: 'account' });
        expect(page).toContain(title);
        expect(page).not.toMatch(/admin|<script>/i);
      }
      // Without the account named, a reason is not read.
      expect(
        await pageFor({ result: 'refused', reason: 'passkey_required' })
      ).not.toContain('passkey');
    });
  });
});
