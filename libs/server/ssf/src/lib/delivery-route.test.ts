import { EgressError, type EgressRequest } from '@qauth-labs/server-egress';
import type {
  Delivery,
  DeliverySigner,
} from '@qauth-labs/server-event-delivery';
import {
  CAEP_CREDENTIAL_CHANGE,
  CAEP_SESSION_REVOKED,
  CAEP_TOKEN_CLAIMS_CHANGE,
  EVENT_TYPES,
  type EventEnvelope,
  QAUTH_BREAK_GLASS_USED,
  QAUTH_KEK_ROTATED,
  QAUTH_KEY_EMERGENCY_RETIRED,
  QAUTH_TOKEN_REVOKED,
  RISC_ACCOUNT_DISABLED,
  RISC_ACCOUNT_ENABLED,
  RISC_ACCOUNT_PURGED,
  ssfStreamVerificationRequested,
} from '@qauth-labs/shared-events';
import { assert, describe, expect, it, vi } from 'vitest';

import {
  SSF_POLL_METHOD,
  SSF_POLL_SETS_MAX,
  SSF_PUSH_METHOD,
  SSF_VERIFICATION_EVENT,
} from './constants';
import {
  createSsfDeliveryRoute,
  receiverErrorClass,
  type SsfDeliveryStream,
  type SsfPollSetStore,
  type SsfStreamSource,
} from './delivery-route';
import { ssfEventsSupported } from './event-types';
import { subjectIdentifierSchema } from './subjects';

const REALM = '0192a000-0000-7000-8000-000000000001';
const OTHER_REALM = '0192a000-0000-7000-8000-000000000002';
const STREAM = '0192a000-0000-7000-8000-0000000000aa';
const EVENT_ID = '0192a000-0000-7000-8000-0000000000ee';

function egressError(
  reason: 'address' | 'timeout',
  outcome: 'blocked' | 'failed'
) {
  return new EgressError({
    reason,
    outcome,
    purpose: 'ssf_push',
    host: 'receiver.example',
    message: `${outcome}: ${reason}`,
  });
}

function stream(overrides: Partial<SsfDeliveryStream> = {}): SsfDeliveryStream {
  return {
    id: STREAM,
    realmId: REALM,
    audience: 'receiver',
    deliveryMethod: SSF_PUSH_METHOD,
    endpointUrl: 'https://receiver.example/events',
    authorizationHeader: null,
    status: 'enabled',
    // Every event QAuth sends: a test that drops one says so.
    eventsRequested: ssfEventsSupported(),
    active: true,
    issuer: 'https://auth.example.com',
    ...overrides,
  };
}

function verification(overrides: Partial<EventEnvelope> = {}): EventEnvelope {
  return {
    id: EVENT_ID,
    type: ssfStreamVerificationRequested.type,
    time: '2026-10-25T10:00:00.000Z',
    realm: REALM,
    category: 'user',
    subject: { type: 'ssf_stream', id: STREAM },
    data: { state: 'abc' },
    ...overrides,
  } as EventEnvelope;
}

const delivery: Delivery = {
  id: 'd1',
  destinationKind: 'ssf',
  destinationId: STREAM,
  realmId: REALM,
  eventId: EVENT_ID,
  attempt: 1,
};

function setup(
  options: {
    stream?: SsfDeliveryStream | undefined;
    answer?: (
      request: EgressRequest
    ) => { status: number; body?: string } | Error;
    /** Whether the stream still has the subject an event is about; it has, by default. */
    hasSubject?: boolean;
    /** Whether a poll stream holds as many SETs as it may; it does not, by default. */
    full?: boolean;
    /** Whether the stream still takes the SET when it is stored; it does, by default. */
    kept?: boolean;
  } = {}
) {
  const requests: EgressRequest[] = [];
  const egress = {
    request: vi.fn(async (request: EgressRequest) => {
      requests.push(request);
      const answer = options.answer?.(request) ?? { status: 202 };
      if (answer instanceof Error) throw answer;
      return {
        status: answer.status,
        headers: {},
        body: Buffer.from(answer.body ?? ''),
        url: String(request.url),
        redirects: 0,
      };
    }),
  };
  const streams: SsfStreamSource = {
    listDestinations: async () => [
      {
        id: STREAM,
        realmId: REALM,
        audience: 'receiver',
        eventsRequested: [],
        subjects: [{ type: 'user', id: 'u1' }],
      },
    ],
    findForDelivery: async () =>
      'stream' in options ? options.stream : stream(),
    hasSubject: vi.fn(async () => options.hasSubject ?? true),
  };
  const signer = {
    signWebhook: vi.fn(async () => 'v1,x'),
    signEventToken: vi.fn<DeliverySigner['signEventToken']>(async () => ({
      token: 'h.p.s',
    })),
    decrypt: vi.fn<DeliverySigner['decrypt']>(async () =>
      new TextEncoder().encode('Bearer t')
    ),
  };
  const pollSets = {
    isFull: vi.fn(async () => options.full ?? false),
    store: vi.fn<SsfPollSetStore['store']>(async () => options.kept ?? true),
  };
  const onPollSet = vi.fn();
  const route = createSsfDeliveryRoute({
    streams,
    pollSets,
    egress,
    onPollSet,
  });
  const context = { signal: new AbortController().signal, signer };
  return { route, requests, signer, context, streams, pollSets, onPollSet };
}

/** A stream its receiver polls (RFC 8936, #1659). */
const pollStream = (overrides: Partial<SsfDeliveryStream> = {}) =>
  stream({
    deliveryMethod: SSF_POLL_METHOD,
    endpointUrl: null,
    ...overrides,
  });

describe('the delivery to a poll stream (RFC 8936, #1659)', () => {
  it('signs the SET as for push, keeps it for seven days and sends nothing', async () => {
    const { route, requests, signer, context, pollSets, onPollSet } = setup({
      stream: pollStream(),
    });
    const before = Date.now();

    const outcome = await route.deliver(delivery, verification(), context);

    expect(outcome).toEqual({ ok: true });
    expect(requests).toEqual([]);
    expect(signer.signEventToken).toHaveBeenCalledExactlyOnceWith({
      realmId: REALM,
      typ: 'secevent+jwt',
      claims: expect.objectContaining({ jti: EVENT_ID, aud: 'receiver' }),
    });
    expect(pollSets.store).toHaveBeenCalledExactlyOnceWith({
      streamId: STREAM,
      jti: EVENT_ID,
      compactSet: 'h.p.s',
      pqcSignatures: null,
      now: expect.any(Number),
      expiresAt: expect.any(Number),
    });
    const [kept] = pollSets.store.mock.lastCall ?? [];
    assert.isDefined(kept);
    expect(kept.now).toBeGreaterThanOrEqual(before);
    expect(kept.expiresAt - kept.now).toBe(7 * 24 * 60 * 60 * 1000);
    expect(onPollSet).toHaveBeenCalledExactlyOnceWith(STREAM);
  });

  it('keeps the detached signatures of a hybrid SET beside it', async () => {
    const { route, signer, context, pollSets } = setup({
      stream: pollStream(),
    });
    const signatures = {
      pqcSignature: 'ml',
      pqcAlg: 'ML-DSA-87',
      pqcHbsSignature: 'slh',
      pqcHbsAlg: 'SLH-DSA-SHA2-128f',
    };
    signer.signEventToken.mockResolvedValue({ token: 'h.p.s', ...signatures });

    await route.deliver(delivery, verification(), context);

    expect(pollSets.store).toHaveBeenCalledWith(
      expect.objectContaining({ pqcSignatures: signatures })
    );
  });

  it('holds the deliveries of a full stream, and signs nothing', async () => {
    const { route, signer, context, pollSets } = setup({
      stream: pollStream(),
      full: true,
    });

    expect(await route.deliver(delivery, verification(), context)).toEqual({
      ok: false,
      hold: true,
    });
    expect(pollSets.isFull).toHaveBeenCalledWith(
      STREAM,
      SSF_POLL_SETS_MAX,
      expect.any(Number)
    );
    expect(SSF_POLL_SETS_MAX).toBe(10_000);
    expect(signer.signEventToken).not.toHaveBeenCalled();
    expect(pollSets.store).not.toHaveBeenCalled();
  });

  it('holds a paused stream, and a SET its stream stopped taking while it was signed', async () => {
    const paused = setup({ stream: pollStream({ status: 'paused' }) });
    expect(
      await paused.route.deliver(delivery, verification(), paused.context)
    ).toEqual({ ok: false, hold: true });
    expect(paused.signer.signEventToken).not.toHaveBeenCalled();

    const changed = setup({ stream: pollStream(), kept: false });
    expect(
      await changed.route.deliver(delivery, verification(), changed.context)
    ).toEqual({ ok: false, hold: true });
    expect(changed.onPollSet).not.toHaveBeenCalled();
  });

  it('ends what no push would send either, and keeps nothing', async () => {
    for (const [options, errorClass] of [
      [{ stream: pollStream({ status: 'disabled' }) }, 'stream_disabled'],
      [{ stream: pollStream({ active: false }) }, 'stream_inactive'],
    ] as const) {
      const { route, context, pollSets } = setup(options);
      expect(await route.deliver(delivery, verification(), context)).toEqual({
        ok: false,
        errorClass,
        retry: false,
      });
      expect(pollSets.store).not.toHaveBeenCalled();
    }
  });
});

describe('createSsfDeliveryRoute', () => {
  it('lists each stream with the types it requested and its subjects', async () => {
    const { route } = setup();
    expect(route.kind).toBe('ssf');
    expect(await route.destinations()).toEqual([
      {
        id: STREAM,
        realmId: REALM,
        types: [],
        subjects: [{ type: 'user', id: 'u1' }],
      },
    ]);
  });

  it('pushes a signed verification SET whose jti is the event id', async () => {
    // A stream gets its verification whatever events it requests and
    // subjects it has (SSF 1.0 §8.1.4).
    const { route, requests, signer, context, streams } = setup({
      stream: stream({ eventsRequested: [] }),
      hasSubject: false,
    });
    const outcome = await route.deliver(delivery, verification(), context);
    expect(outcome).toEqual({ ok: true, statusCode: 202 });
    expect(streams.hasSubject).not.toHaveBeenCalled();
    expect(signer.signEventToken).toHaveBeenCalledWith({
      realmId: REALM,
      typ: 'secevent+jwt',
      claims: {
        jti: EVENT_ID,
        iat: Date.parse('2026-10-25T10:00:00.000Z') / 1000,
        aud: 'receiver',
        sub_id: { format: 'opaque', id: STREAM },
        events: { [SSF_VERIFICATION_EVENT]: { state: 'abc' } },
      },
    });
    expect(requests).toEqual([
      {
        method: 'POST',
        url: 'https://receiver.example/events',
        headers: {
          'content-type': 'application/secevent+jwt',
          accept: 'application/json',
        },
        body: 'h.p.s',
        purpose: 'ssf_push',
        source: 'client',
        limits: { maxRedirects: 0, maxResponseBytes: 65536 },
      },
    ]);
    expect(signer.decrypt).not.toHaveBeenCalled();
  });

  it('sends the receiver header, decrypted for the attempt under its stream context', async () => {
    const { route, requests, signer, context } = setup({
      stream: stream({ authorizationHeader: 'v1.k.i.c' }),
    });
    await route.deliver(delivery, verification(), context);
    expect(signer.decrypt).toHaveBeenCalledWith({
      realmId: REALM,
      ciphertext: 'v1.k.i.c',
      context: `delivery:ssf_streams.authorization_header:${STREAM}`,
    });
    expect(requests[0]?.headers).toMatchObject({ authorization: 'Bearer t' });
  });

  it.each([
    [
      { status: 503 },
      { ok: false, statusCode: 503, errorClass: 'http_status' },
    ],
    [
      { status: 401 },
      { ok: false, statusCode: 401, errorClass: 'http_status' },
    ],
    [
      { status: 400, body: '{"err":"invalid_audience"}' },
      {
        ok: false,
        statusCode: 400,
        errorClass: 'set_invalid_audience',
        retry: false,
      },
    ],
    [
      { status: 400, body: '{"err":"invalid_key"}' },
      {
        ok: false,
        statusCode: 400,
        errorClass: 'set_invalid_key',
        retry: true,
      },
    ],
    // A 400 without a known `err` says nothing about the SET: retried.
    [
      { status: 400, body: 'not json' },
      { ok: false, statusCode: 400, errorClass: 'http_status' },
    ],
    [
      { status: 400, body: '{"err":"something_else"}' },
      { ok: false, statusCode: 400, errorClass: 'http_status' },
    ],
    [
      egressError('address', 'blocked'),
      { ok: false, errorClass: 'destination_blocked', retry: true },
    ],
    [egressError('timeout', 'failed'), { ok: false, errorClass: 'timeout' }],
  ])('turns %o into %o', async (answer, outcome) => {
    const { route, context } = setup({ answer: () => answer });
    expect(await route.deliver(delivery, verification(), context)).toEqual(
      outcome
    );
  });

  it.each([
    ['a deleted stream', undefined, 'stream_deleted', false],
    ['an inactive stream', stream({ active: false }), 'stream_inactive', false],
    [
      'a disabled stream',
      stream({ status: 'disabled' }),
      'stream_disabled',
      false,
    ],
    [
      'a stream of another realm',
      stream({ realmId: OTHER_REALM }),
      'realm_mismatch',
      false,
    ],
  ])(
    'ends a delivery to %s without sending',
    async (_label, found, errorClass, retry) => {
      const { route, requests, signer, context } = setup({ stream: found });
      expect(await route.deliver(delivery, verification(), context)).toEqual({
        ok: false,
        errorClass,
        retry,
      });
      expect(requests).toEqual([]);
      expect(signer.signEventToken).not.toHaveBeenCalled();
    }
  );

  it('holds the events of a paused stream: no attempt spent, nothing sent', async () => {
    const { route, requests, context } = setup({
      stream: stream({ status: 'paused' }),
    });
    expect(await route.deliver(delivery, verification(), context)).toEqual({
      ok: false,
      hold: true,
    });
    expect(requests).toEqual([]);
  });

  it("never sends another stream's verification, nor an event it does not offer", async () => {
    const { route, requests, context } = setup();
    const other = verification({
      subject: { type: 'ssf_stream', id: 'another-stream' },
    });
    expect(await route.deliver(delivery, other, context)).toMatchObject({
      errorClass: 'event_not_offered',
      retry: false,
    });
    const signIn = verification({
      type: 'urn:qauth:event:user.signed_in:v1-rc.0',
    });
    expect(await route.deliver(delivery, signIn, context)).toMatchObject({
      errorClass: 'event_not_offered',
    });
    expect(requests).toEqual([]);
  });

  it('shows a receiver one class for an endpoint refused and one not reached', () => {
    expect(receiverErrorClass('destination_blocked')).toBe(
      'destination_unreachable'
    );
    expect(receiverErrorClass('network')).toBe('destination_unreachable');
    for (const kept of [
      'http_status',
      'timeout',
      'set_invalid_key',
      'attempt_interrupted',
    ]) {
      expect(receiverErrorClass(kept)).toBe(kept);
    }
  });

  it('lets an unexpected failure through as a thrown error', async () => {
    const { route, context } = setup({ answer: () => new Error('boom') });
    await expect(
      route.deliver(delivery, verification(), context)
    ).rejects.toThrow('boom');
  });
});

describe('the SETs of mapped event types (#540)', () => {
  const typeOf = (name: string) => ({
    type: `urn:qauth:event:${name}:v1-rc.0`,
  });
  const userSignedOut = typeOf('user.signed_out');
  const userDisabled = typeOf('user.disabled');
  const userEnabled = typeOf('user.enabled');
  const userSessionRevoked = typeOf('user.session_revoked');
  const userDeleted = typeOf('user.deleted');
  const userUnclaimedEnded = typeOf('user.unclaimed_ended');
  const userPasswordReset = typeOf('user.password_reset');
  const userPasswordChanged = typeOf('user.password_changed');
  const userCredentialAdded = typeOf('user.credential_added');
  const userCredentialRemoved = typeOf('user.credential_removed');
  const consentRevoked = typeOf('consent.revoked');
  const tokenFamilyRevoked = typeOf('token.family_revoked');
  const tokenRevoked = typeOf('token.revoked');
  const agentTreeRevoked = typeOf('agent.tree_revoked');
  const agentNodeRevoked = typeOf('agent.node_revoked');
  const clientSecretRotated = typeOf('client.secret_rotated');
  const clientSecretAdded = typeOf('client.secret_added');
  const clientSecretRetired = typeOf('client.secret_retired');
  const apiKeyCreated = typeOf('api_key.created');
  const apiKeyRevoked = typeOf('api_key.revoked');
  const walletLinked = typeOf('wallet.linked');
  const keyEmergencyRetired = typeOf('key.emergency_retired');
  const adminBreakGlassUsed = typeOf('admin.break_glass_used');
  const keyKekRotated = typeOf('key.kek_rotated');
  const ISSUER = 'https://auth.example.com';
  const USER = '0192a000-0000-7000-8000-0000000000b1';
  const TREE = '0192a000-0000-4000-8000-0000000000e7';
  const NODE_TOKEN = '0192a000-0000-4000-8000-0000000000e8';
  const TIME = '2026-10-30T09:30:00.900Z';
  const SECONDS = Math.floor(Date.parse(TIME) / 1000);

  /** An event of `type` as the store hands it over; the fields a type needs are in `overrides`. */
  function event(
    type: string,
    overrides: Partial<EventEnvelope> = {}
  ): EventEnvelope {
    return {
      id: EVENT_ID,
      type,
      time: TIME,
      realm: REALM,
      category: 'user',
      actor: { type: 'user', id: USER },
      subject: { type: 'user', id: USER },
      data: {},
      ...overrides,
    } as EventEnvelope;
  }

  /**
   * One event of every mapped type, as QAuth emits it; the last test fails
   * when a type gains a mapping and no sample here.
   */
  const SAMPLES: Record<string, EventEnvelope> = {
    [userSignedOut.type]: event(userSignedOut.type),
    // The `db:disable-user` operator tool switches an account (#748).
    [userDisabled.type]: event(userDisabled.type, {
      category: 'admin',
      actor: { type: 'operator_cli', id: 'root' },
    }),
    [userEnabled.type]: event(userEnabled.type, {
      category: 'admin',
      actor: { type: 'operator_cli', id: 'root' },
    }),
    // Each session the tool's disablement ended (#893).
    [userSessionRevoked.type]: event(userSessionRevoked.type, {
      category: 'admin',
      actor: { type: 'operator_cli', id: 'root' },
      data: {
        sid: '0192a000-0000-7000-8000-0000000000d3',
        reason: 'account_disabled',
      },
    }),
    // An admin's deletion of the account through the admin API (#681).
    [userDeleted.type]: event(userDeleted.type, {
      category: 'admin',
      actor: { type: 'user', id: '0192a000-0000-7000-8000-0000000000a9' },
    }),
    // The first mailbox proof of an address ended its unclaimed account (#641).
    [userUnclaimedEnded.type]: event(userUnclaimedEnded.type, {
      // The person who proved the mailbox, by the id of their new account.
      actor: { type: 'user', id: '0192a000-0000-7000-8000-0000000000b2' },
      client: { id: 'notes-app' },
      data: {
        successor: '0192a000-0000-7000-8000-0000000000b2',
        flow: 'register',
      },
    }),
    // The owner's password reset (#642), from the client the sign-in was for.
    [userPasswordReset.type]: event(userPasswordReset.type, {
      client: { id: 'notes-app' },
    }),
    // A person's own password change (#844), with no client named.
    [userPasswordChanged.type]: event(userPasswordChanged.type),
    // A passkey or authenticator app bound or removed (#1064), with the kind
    // of authenticator the CAEP credential_type names.
    [userCredentialAdded.type]: event(userCredentialAdded.type, {
      data: {
        type: 'passkey',
        credentialId: '0192a000-0000-7000-8000-0000000000d1',
        authenticator: 'roaming',
      },
    }),
    [userCredentialRemoved.type]: event(userCredentialRemoved.type, {
      data: {
        type: 'totp',
        credentialId: '0192a000-0000-7000-8000-0000000000d2',
        authenticator: 'app',
        whileNew: true,
      },
    }),
    [consentRevoked.type]: event(consentRevoked.type, {
      client: { id: 'receiver' },
      data: {
        consentId: '0192a000-0000-7000-8000-0000000000c1',
        revokedRefreshCount: 2,
      },
    }),
    [tokenFamilyRevoked.type]: event(tokenFamilyRevoked.type, {
      actor: { type: 'client', id: 'receiver' },
      client: { id: 'receiver' },
      data: {
        reason: 'refresh_replay',
        refreshFamilyId: '0192a000-0000-7000-8000-0000000000f1',
        revokedRefreshCount: 3,
      },
    }),
    [tokenRevoked.type]: event(tokenRevoked.type, {
      actor: { type: 'client', id: 'receiver' },
      client: { id: 'receiver' },
      data: { typeHint: 'refresh_token' },
    }),
    // A person withdrew the consent of an agent, and a client ended a node (#1736).
    [agentTreeRevoked.type]: event(agentTreeRevoked.type, {
      data: { treeId: TREE, endedBy: 'user', reason: 'consent_revoked' },
    }),
    [agentNodeRevoked.type]: event(agentNodeRevoked.type, {
      actor: { type: 'client', id: 'claude-code' },
      data: {
        treeId: TREE,
        jti: NODE_TOKEN,
        endedBy: 'client',
        reason: 'client_revocation',
      },
    }),
    // A client's credential events reach the client's own stream only: the
    // receiver here.
    [clientSecretRotated.type]: event(clientSecretRotated.type, {
      subject: { type: 'client', id: 'receiver' },
      client: { id: 'receiver' },
    }),
    [clientSecretAdded.type]: event(clientSecretAdded.type, {
      subject: { type: 'client', id: 'receiver' },
      client: { id: 'receiver' },
      data: { secretId: '0192a000-0000-7000-8000-0000000000c1' },
    }),
    [clientSecretRetired.type]: event(clientSecretRetired.type, {
      subject: { type: 'client', id: 'receiver' },
      client: { id: 'receiver' },
      data: { secretId: '0192a000-0000-7000-8000-0000000000c1' },
    }),
    [apiKeyCreated.type]: event(apiKeyCreated.type, {
      subject: { type: 'api_key', id: '0192a000-0000-7000-8000-0000000000a1' },
      client: { id: 'receiver' },
    }),
    [apiKeyRevoked.type]: event(apiKeyRevoked.type, {
      subject: { type: 'api_key', id: '0192a000-0000-7000-8000-0000000000a1' },
      client: { id: 'receiver' },
    }),
    [walletLinked.type]: event(walletLinked.type, {
      data: {
        credentialId: 'cred-1',
        subjectSource: 'issuer_scoped_claim',
        rebound: false,
        verifierProfile: 'haip-1.0',
      },
    }),
    [keyEmergencyRetired.type]: event(keyEmergencyRetired.type, {
      category: 'admin',
      actor: { type: 'operator_cli', id: 'root' },
      subject: undefined,
      data: { keyId: 'kid-7', purpose: 'token_signing' },
    }),
    [adminBreakGlassUsed.type]: event(adminBreakGlassUsed.type, {
      category: 'admin',
      actor: { type: 'operator_cli', id: 'root' },
      subject: undefined,
      data: { command: 'enrol-admin' },
    }),
    // A host run of `keys:rewrap`, in each realm that holds a key (#1137).
    [keyKekRotated.type]: event(keyKekRotated.type, {
      category: 'admin',
      actor: { type: 'operator_cli', id: 'root' },
      subject: undefined,
      data: {
        fromKekRef: '3f1c0b2a9d8e7f60',
        toKekRef: 'a1b2c3d4e5f60718',
        operatingSystemUser: 'root',
        approvalId: '0192a000-0000-7000-8000-0000000000e1',
      },
    }),
  };

  /** Deliver `delivered` and return the claims the route asked the signer to sign. */
  function sampleOf(type: string): EventEnvelope {
    const sample = SAMPLES[type];
    if (sample === undefined) throw new Error(`No sample of ${type}`);
    return sample;
  }

  async function signed(
    delivered: EventEnvelope,
    streamOverrides: Partial<SsfDeliveryStream> = {},
    options: { hasSubject?: boolean } = {}
  ) {
    const { route, signer, context, requests, streams } = setup({
      stream: stream(streamOverrides),
      ...options,
    });
    const outcome = await route.deliver(delivery, delivered, context);
    const claims = signer.signEventToken.mock.calls[0]?.[0].claims as
      | Record<string, unknown>
      | undefined;
    return {
      outcome,
      claims,
      signer,
      requests,
      hasSubject: streams.hasSubject,
    };
  }

  it('sends a sign-out as CAEP session-revoked about the user, iss_sub under the realm issuer', async () => {
    const { outcome, claims, hasSubject } = await signed(
      sampleOf(userSignedOut.type)
    );
    expect(outcome).toEqual({ ok: true, statusCode: 202 });
    // Sent once the stream was found to have the user still.
    expect(hasSubject).toHaveBeenCalledWith(STREAM, { type: 'user', id: USER });
    expect(claims).toEqual({
      jti: EVENT_ID,
      iat: SECONDS,
      aud: 'receiver',
      sub_id: { format: 'iss_sub', iss: ISSUER, sub: USER },
      events: {
        [CAEP_SESSION_REVOKED]: {
          event_timestamp: SECONDS,
          initiating_entity: 'user',
        },
      },
    });
  });

  // A sign-out at the end-session endpoint ends one session and names it
  // beside the user (SSF 1.0 §3.3, #675): a receiver ends that session alone.
  it('sends a sign-out that ended one session about the user and the session, as a complex subject', async () => {
    const SID = '0192a000-0000-7000-8000-0000000000d1';
    const { outcome, claims, hasSubject } = await signed(
      event(userSignedOut.type, { data: { sid: SID } })
    );
    expect(outcome).toEqual({ ok: true, statusCode: 202 });
    // Matched on the user: a stream that added the user receives it.
    expect(hasSubject).toHaveBeenCalledWith(STREAM, { type: 'user', id: USER });
    expect(claims).toMatchObject({
      sub_id: {
        format: 'complex',
        user: { format: 'iss_sub', iss: ISSUER, sub: USER },
        session: { format: 'opaque', id: SID },
      },
      events: {
        [CAEP_SESSION_REVOKED]: {
          event_timestamp: SECONDS,
          initiating_entity: 'user',
        },
      },
    });
    // The SET's subject is one a receiver could add itself.
    expect(subjectIdentifierSchema.safeParse(claims?.['sub_id']).success).toBe(
      true
    );
  });

  it('sends nothing about a session, a tree or a token for a realm with no issuer', async () => {
    for (const delivered of [
      event(userSignedOut.type, {
        data: { sid: '0192a000-0000-7000-8000-0000000000d1' },
      }),
      sampleOf(agentTreeRevoked.type),
      sampleOf(agentNodeRevoked.type),
    ]) {
      const { outcome } = await signed(delivered, { issuer: null });
      expect(outcome, delivered.type).toEqual({
        ok: false,
        errorClass: 'event_not_offered',
        retry: false,
      });
    }
  });

  it('sends the end of an Authority Tree as session-revoked about the user and the tree, whose id is in the session alone (#1736)', async () => {
    const { outcome, claims, hasSubject } = await signed(
      sampleOf(agentTreeRevoked.type)
    );
    expect(outcome).toEqual({ ok: true, statusCode: 202 });
    expect(hasSubject).toHaveBeenCalledWith(STREAM, { type: 'user', id: USER });
    expect(claims).toEqual({
      jti: EVENT_ID,
      iat: SECONDS,
      aud: 'receiver',
      sub_id: {
        format: 'complex',
        user: { format: 'iss_sub', iss: ISSUER, sub: USER },
        session: { format: 'opaque', id: TREE },
      },
      events: {
        [CAEP_SESSION_REVOKED]: {
          event_timestamp: SECONDS,
          initiating_entity: 'user',
          reason_admin: {
            en: 'The consent the session started from was withdrawn.',
          },
        },
      },
    });
  });

  it('sends the end of a node as session-revoked about its token, matched on the user, and names no tree (#1736)', async () => {
    const { outcome, claims, hasSubject } = await signed(
      sampleOf(agentNodeRevoked.type)
    );
    expect(outcome).toEqual({ ok: true, statusCode: 202 });
    expect(hasSubject).toHaveBeenCalledWith(STREAM, { type: 'user', id: USER });
    expect(claims).toEqual({
      jti: EVENT_ID,
      iat: SECONDS,
      aud: 'receiver',
      sub_id: { format: 'jwt_id', iss: ISSUER, jti: NODE_TOKEN },
      events: {
        [CAEP_SESSION_REVOKED]: {
          event_timestamp: SECONDS,
          initiating_entity: 'system',
          reason_admin: {
            en: 'The client of a token of the agent revoked it.',
          },
        },
      },
    });
  });

  it('sends nothing about a node whose event names no token, rather than one about the whole user (#1736)', async () => {
    const { outcome } = await signed(
      event(agentNodeRevoked.type, {
        data: {
          treeId: TREE,
          endedBy: 'client',
          reason: 'client_revocation',
        },
      })
    );
    expect(outcome).toMatchObject({ errorClass: 'event_not_offered' });
  });

  it('sends an operator’s switch of an account as RISC account-disabled and account-enabled about the user (#748)', async () => {
    for (const [type, uri] of [
      [userDisabled.type, RISC_ACCOUNT_DISABLED],
      [userEnabled.type, RISC_ACCOUNT_ENABLED],
    ] as const) {
      const { outcome, claims, hasSubject } = await signed(sampleOf(type));
      expect(outcome, type).toEqual({ ok: true, statusCode: 202 });
      expect(hasSubject).toHaveBeenCalledWith(STREAM, {
        type: 'user',
        id: USER,
      });
      expect(claims, type).toEqual({
        jti: EVENT_ID,
        iat: SECONDS,
        aud: 'receiver',
        sub_id: { format: 'iss_sub', iss: ISSUER, sub: USER },
        // No `reason`: RISC 1.0 names only hijacking and bulk-account.
        events: {
          [uri]: { event_timestamp: SECONDS, initiating_entity: 'admin' },
        },
      });
    }
  });

  it("sends an admin's deletion of an account as RISC account-purged about the user, by an admin (#681)", async () => {
    const { outcome, claims, hasSubject } = await signed(
      sampleOf(userDeleted.type)
    );
    expect(outcome).toEqual({ ok: true, statusCode: 202 });
    expect(hasSubject).toHaveBeenCalledWith(STREAM, { type: 'user', id: USER });
    expect(claims).toEqual({
      jti: EVENT_ID,
      iat: SECONDS,
      aud: 'receiver',
      sub_id: { format: 'iss_sub', iss: ISSUER, sub: USER },
      events: {
        [RISC_ACCOUNT_PURGED]: {
          event_timestamp: SECONDS,
          initiating_entity: 'admin',
        },
      },
    });
  });

  it("sends a person's deletion of their own account as RISC account-purged about the user, by the user (#692)", async () => {
    const { outcome, claims } = await signed({
      ...sampleOf(userDeleted.type),
      actor: { type: 'user', id: USER },
    });
    expect(outcome).toEqual({ ok: true, statusCode: 202 });
    expect(claims).toMatchObject({
      sub_id: { format: 'iss_sub', iss: ISSUER, sub: USER },
      events: {
        [RISC_ACCOUNT_PURGED]: {
          event_timestamp: SECONDS,
          initiating_entity: 'user',
        },
      },
    });
  });

  it('sends the end of an unclaimed account as RISC account-purged about the ended account, never its successor (#641)', async () => {
    const { outcome, claims, hasSubject } = await signed(
      sampleOf(userUnclaimedEnded.type)
    );
    expect(outcome).toEqual({ ok: true, statusCode: 202 });
    expect(hasSubject).toHaveBeenCalledWith(STREAM, { type: 'user', id: USER });
    expect(claims).toEqual({
      jti: EVENT_ID,
      iat: SECONDS,
      aud: 'receiver',
      sub_id: { format: 'iss_sub', iss: ISSUER, sub: USER },
      events: {
        [RISC_ACCOUNT_PURGED]: {
          event_timestamp: SECONDS,
          initiating_entity: 'user',
        },
      },
    });
    expect(JSON.stringify(claims)).not.toContain(
      '0192a000-0000-7000-8000-0000000000b2'
    );
  });

  it('sends the owner’s password reset as CAEP credential-change about the user, by the user (#642)', async () => {
    const { outcome, claims, hasSubject } = await signed(
      sampleOf(userPasswordReset.type)
    );
    expect(outcome).toEqual({ ok: true, statusCode: 202 });
    expect(hasSubject).toHaveBeenCalledWith(STREAM, { type: 'user', id: USER });
    expect(claims).toEqual({
      jti: EVENT_ID,
      iat: SECONDS,
      aud: 'receiver',
      sub_id: { format: 'iss_sub', iss: ISSUER, sub: USER },
      events: {
        [CAEP_CREDENTIAL_CHANGE]: {
          credential_type: 'password',
          change_type: 'update',
          event_timestamp: SECONDS,
          initiating_entity: 'user',
        },
      },
    });
  });

  it('sends a password change on the account page as CAEP credential-change about the user, by the user (#844)', async () => {
    const { outcome, claims, hasSubject } = await signed(
      sampleOf(userPasswordChanged.type)
    );
    expect(outcome).toEqual({ ok: true, statusCode: 202 });
    expect(hasSubject).toHaveBeenCalledWith(STREAM, { type: 'user', id: USER });
    expect(claims).toEqual({
      jti: EVENT_ID,
      iat: SECONDS,
      aud: 'receiver',
      sub_id: { format: 'iss_sub', iss: ISSUER, sub: USER },
      events: {
        [CAEP_CREDENTIAL_CHANGE]: {
          credential_type: 'password',
          change_type: 'update',
          event_timestamp: SECONDS,
          initiating_entity: 'user',
        },
      },
    });
  });

  it('sends a bound passkey or authenticator app as CAEP credential-change create, and a removed one as delete (#1064)', async () => {
    const added = await signed(sampleOf(userCredentialAdded.type));
    expect(added.outcome).toEqual({ ok: true, statusCode: 202 });
    expect(added.hasSubject).toHaveBeenCalledWith(STREAM, {
      type: 'user',
      id: USER,
    });
    expect(added.claims).toEqual({
      jti: EVENT_ID,
      iat: SECONDS,
      aud: 'receiver',
      sub_id: { format: 'iss_sub', iss: ISSUER, sub: USER },
      events: {
        [CAEP_CREDENTIAL_CHANGE]: {
          credential_type: 'fido2-roaming',
          change_type: 'create',
          event_timestamp: SECONDS,
          initiating_entity: 'user',
        },
      },
    });
    const removed = await signed(sampleOf(userCredentialRemoved.type));
    expect(removed.claims).toMatchObject({
      events: {
        [CAEP_CREDENTIAL_CHANGE]: {
          credential_type: 'app',
          change_type: 'delete',
        },
      },
    });
  });

  it('sends an admin’s removal of a credential and of a consent as an admin’s, though both are user events (#1842)', async () => {
    for (const [type, uri] of [
      [userCredentialRemoved.type, CAEP_CREDENTIAL_CHANGE],
      [consentRevoked.type, CAEP_TOKEN_CLAIMS_CHANGE],
    ] as const) {
      const own = await signed(sampleOf(type));
      expect(own.claims, type).toMatchObject({
        events: { [uri]: { initiating_entity: 'user' } },
      });
      const byAdmin = await signed({
        ...sampleOf(type),
        actor: { type: 'user', id: '0192a000-0000-7000-8000-0000000000a9' },
      });
      expect(byAdmin.outcome, type).toEqual({ ok: true, statusCode: 202 });
      expect(byAdmin.claims, type).toMatchObject({
        sub_id: { format: 'iss_sub', iss: ISSUER, sub: USER },
        events: { [uri]: { initiating_entity: 'admin' } },
      });
    }
  });

  it('sends no credential-change for a binding recorded without its authenticator, as an older release recorded it', async () => {
    const { outcome } = await signed(
      event(userCredentialAdded.type, {
        data: {
          type: 'passkey',
          credentialId: '0192a000-0000-7000-8000-0000000000d3',
        },
      })
    );
    expect(outcome).toEqual({
      ok: false,
      errorClass: 'event_not_offered',
      retry: false,
    });
  });

  it('sends an API key change as CAEP credential-change about the key’s client, by its administrator', async () => {
    const { claims } = await signed(sampleOf(apiKeyRevoked.type));
    expect(claims).toMatchObject({
      sub_id: { format: 'opaque', id: 'receiver' },
      events: {
        [CAEP_CREDENTIAL_CHANGE]: {
          credential_type: 'api-key',
          change_type: 'revoke',
          event_timestamp: SECONDS,
          initiating_entity: 'admin',
        },
      },
    });
  });

  it('sends a client’s credential change to that client’s own stream only', async () => {
    for (const type of [clientSecretRotated.type, apiKeyRevoked.type]) {
      const other = await signed(
        event(type, {
          subject:
            type === clientSecretRotated.type
              ? { type: 'client', id: 'notes-app' }
              : { type: 'api_key', id: '0192a000-0000-7000-8000-0000000000a1' },
          client: { id: 'notes-app' },
        })
      );
      expect(other.outcome, type).toEqual({
        ok: false,
        errorClass: 'event_not_offered',
        retry: false,
      });
      expect(other.requests).toHaveLength(0);
    }
  });

  it('sends nothing for a client-subject event without a client', async () => {
    const { outcome, requests } = await signed(
      event(apiKeyRevoked.type, {
        subject: {
          type: 'api_key',
          id: '0192a000-0000-7000-8000-0000000000a1',
        },
      })
    );
    expect(outcome).toEqual({
      ok: false,
      errorClass: 'event_not_offered',
      retry: false,
    });
    expect(requests).toHaveLength(0);
  });

  it('names a client whose client_id is a URL by uri', async () => {
    const url = 'https://agent.example.com/client.json';
    const { claims } = await signed(
      event(clientSecretRotated.type, {
        subject: { type: 'client', id: url },
        client: { id: url },
      }),
      { audience: url }
    );
    expect(claims?.['sub_id']).toEqual({ format: 'uri', uri: url });
  });

  it('sends a withdrawn consent as CAEP token-claims-change, to the consent’s own client only', async () => {
    const { claims } = await signed(sampleOf(consentRevoked.type));
    expect(claims?.['events']).toEqual({
      [CAEP_TOKEN_CLAIMS_CHANGE]: {
        claims: { scope: '' },
        event_timestamp: SECONDS,
        initiating_entity: 'user',
      },
    });
    const other = await signed(
      event(consentRevoked.type, {
        client: { id: 'another-client' },
        data: { consentId: '0192a000-0000-7000-8000-0000000000c1' },
      })
    );
    expect(other.outcome).toEqual({
      ok: false,
      errorClass: 'event_not_offered',
      retry: false,
    });
    expect(other.requests).toHaveLength(0);
  });

  it('sends each session a disablement ended as session-revoked about the user and the session, by an admin (#893)', async () => {
    const { outcome, claims, hasSubject } = await signed(
      sampleOf(userSessionRevoked.type)
    );
    expect(outcome).toEqual({ ok: true, statusCode: 202 });
    // Matched on the user: a stream that added the user receives it.
    expect(hasSubject).toHaveBeenCalledWith(STREAM, { type: 'user', id: USER });
    expect(claims).toEqual({
      jti: EVENT_ID,
      iat: SECONDS,
      aud: 'receiver',
      sub_id: {
        format: 'complex',
        user: { format: 'iss_sub', iss: ISSUER, sub: USER },
        session: {
          format: 'opaque',
          id: '0192a000-0000-7000-8000-0000000000d3',
        },
      },
      events: {
        [CAEP_SESSION_REVOKED]: {
          reason_admin: {
            en: 'The account was disabled; every session it held was revoked.',
          },
          event_timestamp: SECONDS,
          initiating_entity: 'admin',
        },
      },
    });
    expect(subjectIdentifierSchema.safeParse(claims?.['sub_id']).success).toBe(
      true
    );
  });

  it('sends an RFC 7009 revocation as the QAuth-defined token-revoked event', async () => {
    const { claims } = await signed(sampleOf(tokenRevoked.type));
    expect(QAUTH_TOKEN_REVOKED).toMatch(
      /^urn:qauth:secevent:token-revoked:v1(-rc\.\d+)?$/
    );
    expect(claims?.['events']).toEqual({
      [QAUTH_TOKEN_REVOKED]: {
        token_type_hint: 'refresh_token',
        event_timestamp: SECONDS,
      },
    });
  });

  it('sends a replay’s family revocation as session-revoked by policy, with the reason', async () => {
    const { claims } = await signed(sampleOf(tokenFamilyRevoked.type));
    expect(claims?.['events']).toEqual({
      [CAEP_SESSION_REVOKED]: {
        reason_admin: { en: expect.stringContaining('refresh token') },
        event_timestamp: SECONDS,
        initiating_entity: 'policy',
      },
    });
  });

  it('sends an emergency key retirement about the key, naming its kid', async () => {
    const { claims } = await signed(sampleOf(keyEmergencyRetired.type));
    expect(claims).toMatchObject({
      sub_id: { format: 'opaque', id: 'kid-7' },
      events: {
        [QAUTH_KEY_EMERGENCY_RETIRED]: {
          kid: 'kid-7',
          purpose: 'token_signing',
          initiating_entity: 'admin',
        },
      },
    });
  });

  it('sends a break-glass use about the realm, named by its issuer, and nothing for a realm with none', async () => {
    const { claims } = await signed(sampleOf(adminBreakGlassUsed.type));
    expect(claims).toMatchObject({
      sub_id: { format: 'uri', uri: ISSUER },
      events: {
        [QAUTH_BREAK_GLASS_USED]: {
          command: 'enrol-admin',
          initiating_entity: 'admin',
        },
      },
    });
    const noIssuer = await signed(sampleOf(adminBreakGlassUsed.type), {
      issuer: null,
    });
    expect(noIssuer.outcome).toEqual({
      ok: false,
      errorClass: 'event_not_offered',
      retry: false,
    });
    expect(noIssuer.requests).toHaveLength(0);
  });

  it('sends a host KEK rotation about the realm, naming both references and the operator, and nothing for a realm with no issuer', async () => {
    const { claims } = await signed(sampleOf(keyKekRotated.type));
    expect(claims).toMatchObject({
      sub_id: { format: 'uri', uri: ISSUER },
      events: {
        [QAUTH_KEK_ROTATED]: {
          from_kek_ref: '3f1c0b2a9d8e7f60',
          to_kek_ref: 'a1b2c3d4e5f60718',
          operating_system_user: 'root',
          initiating_entity: 'admin',
          event_timestamp: SECONDS,
        },
      },
    });
    // The approval id stays in the event's data: the SET does not carry it.
    expect(JSON.stringify(claims)).not.toContain(
      '0192a000-0000-7000-8000-0000000000e1'
    );
    const noIssuer = await signed(sampleOf(keyKekRotated.type), {
      issuer: null,
    });
    expect(noIssuer.outcome).toEqual({
      ok: false,
      errorClass: 'event_not_offered',
      retry: false,
    });
    expect(noIssuer.requests).toHaveLength(0);
  });

  // A delivery waits in the queue: held while its stream is paused, retried
  // for hours. It is sent as the stream is at the attempt, not as it was at
  // the fan-out.
  it('sends nothing the receiver stopped requesting since the fan-out', async () => {
    const dropped = await signed(sampleOf(userSignedOut.type), {
      eventsRequested: [CAEP_CREDENTIAL_CHANGE],
    });
    expect(dropped.outcome).toEqual({
      ok: false,
      errorClass: 'event_not_offered',
      retry: false,
    });
    expect(dropped.requests).toHaveLength(0);
    expect(dropped.signer.signEventToken).not.toHaveBeenCalled();
    // A stream that still requests the event gets it.
    const kept = await signed(sampleOf(userSignedOut.type), {
      eventsRequested: [CAEP_SESSION_REVOKED],
    });
    expect(kept.outcome).toEqual({ ok: true, statusCode: 202 });
  });

  it('sends nothing about a subject the receiver removed since the fan-out', async () => {
    for (const [type, subject] of [
      [userSignedOut.type, { type: 'user', id: USER }],
      [tokenRevoked.type, { type: 'user', id: USER }],
      // A client's credential event was matched on its client.
      [apiKeyRevoked.type, { type: 'client', id: 'receiver' }],
      [clientSecretRotated.type, { type: 'client', id: 'receiver' }],
    ] as const) {
      const removed = await signed(sampleOf(type), {}, { hasSubject: false });
      expect(removed.outcome, type).toEqual({
        ok: false,
        errorClass: 'event_not_offered',
        retry: false,
      });
      expect(removed.hasSubject, type).toHaveBeenCalledWith(STREAM, subject);
      expect(removed.requests, type).toHaveLength(0);
      expect(removed.signer.signEventToken, type).not.toHaveBeenCalled();
    }
  });

  it('sends a key or realm event whatever subjects the stream has', async () => {
    for (const type of [
      keyEmergencyRetired.type,
      adminBreakGlassUsed.type,
      keyKekRotated.type,
    ]) {
      const { outcome, hasSubject } = await signed(
        sampleOf(type),
        {},
        { hasSubject: false }
      );
      expect(outcome, type).toEqual({ ok: true, statusCode: 202 });
      expect(hasSubject, type).not.toHaveBeenCalled();
    }
  });

  it('sends nothing for an event without the subject its mapping names', async () => {
    const noSubject = await signed(
      event(tokenRevoked.type, {
        subject: undefined,
        client: { id: 'receiver' },
      })
    );
    expect(noSubject.outcome).toEqual({
      ok: false,
      errorClass: 'event_not_offered',
      retry: false,
    });
    const noIssuer = await signed(sampleOf(userSignedOut.type), {
      issuer: null,
    });
    expect(noIssuer.outcome).toEqual({
      ok: false,
      errorClass: 'event_not_offered',
      retry: false,
    });
    expect([...noSubject.requests, ...noIssuer.requests]).toHaveLength(0);
  });

  it('lists each stream with the rules its mapped types need', async () => {
    const streams: SsfStreamSource = {
      listDestinations: async () => [
        {
          id: STREAM,
          realmId: REALM,
          audience: 'receiver',
          eventsRequested: [
            CAEP_SESSION_REVOKED,
            CAEP_CREDENTIAL_CHANGE,
            QAUTH_KEY_EMERGENCY_RETIRED,
            QAUTH_BREAK_GLASS_USED,
            QAUTH_KEK_ROTATED,
          ],
          subjects: [{ type: 'user', id: USER }],
        },
      ],
      findForDelivery: async () => stream(),
      hasSubject: async () => true,
    };
    const route = createSsfDeliveryRoute({
      streams,
      pollSets: { isFull: async () => false, store: async () => true },
      egress: { request: vi.fn() },
    });
    const [listed] = await route.destinations();
    assert.isDefined(listed);
    expect(listed.types).toEqual(
      expect.arrayContaining([
        userSignedOut.type,
        tokenFamilyRevoked.type,
        apiKeyRevoked.type,
        keyEmergencyRetired.type,
        adminBreakGlassUsed.type,
        keyKekRotated.type,
      ])
    );
    expect(listed.typeRules).toEqual({
      [tokenFamilyRevoked.type]: { clientId: 'receiver' },
      [clientSecretRotated.type]: { clientId: 'receiver' },
      [clientSecretAdded.type]: { clientId: 'receiver' },
      [clientSecretRetired.type]: { clientId: 'receiver' },
      [apiKeyCreated.type]: { subjectFrom: 'client', clientId: 'receiver' },
      [apiKeyRevoked.type]: { subjectFrom: 'client', clientId: 'receiver' },
      [keyEmergencyRetired.type]: { subjectFrom: 'none' },
      [adminBreakGlassUsed.type]: { subjectFrom: 'none' },
      [keyKekRotated.type]: { subjectFrom: 'none' },
    });
  });

  // RFC 8417 §2.2 and §2.3, and SSF 1.0 §4.1: what every SET carries. The
  // signer adds `iss` (its own tests show it); the route builds the rest.
  describe('RFC 8417 §2.2 — the claims of every mapped type’s SET', () => {
    const mapped = EVENT_TYPES.filter(
      (definition) => typeof definition.ssf === 'object'
    );

    it.each(mapped.map((definition) => [definition.type] as const))(
      '%s carries iat, jti and one event object, and no sub or exp (§2.2, §2.3)',
      async (type) => {
        const { claims, signer } = await signed(sampleOf(type));
        expect(claims, `no SET for ${type}`).toBeDefined();
        expect(signer.signEventToken.mock.calls[0]?.[0].typ).toBe(
          'secevent+jwt'
        );
        expect(claims?.['iat']).toBe(SECONDS);
        expect(claims?.['jti']).toBe(EVENT_ID);
        const events = claims?.['events'] as Record<string, unknown>;
        expect(Object.keys(events)).toHaveLength(1);
        const [member] = Object.values(events);
        expect(member).toBeTypeOf('object');
        expect(Array.isArray(member)).toBe(false);
        expect(claims).not.toHaveProperty('sub');
        expect(claims).not.toHaveProperty('exp');
        expect(claims).not.toHaveProperty('iss');
      }
    );

    // #1890: the approvals are for the realm's admins, never for a receiver.
    it.each(
      mapped
        .filter((definition) =>
          Object.hasOwn(definition.data.shape, 'approvals')
        )
        .map((definition) => [definition.type] as const)
    )('%s tells a receiver nothing of the approvals', async (type) => {
      const sample = sampleOf(type);
      const approved: EventEnvelope = {
        ...sample,
        data: {
          ...sample.data,
          approvals: [
            {
              approverId: '0192a000-0000-7000-8000-0000000000a7',
              credentialId: 'approver-passkey',
              approverCreatedBy: { type: 'system' },
              approvedAt: TIME,
            },
          ],
        },
      };
      const { claims } = await signed(approved);
      expect(claims).toBeDefined();
      expect(claims).toEqual((await signed(sample)).claims);
      expect(JSON.stringify(claims)).not.toContain('approver');
    });

    it('has a sample of every mapped type', () => {
      expect(Object.keys(SAMPLES).sort()).toEqual(
        mapped.map((definition) => definition.type).sort()
      );
    });
  });
});
