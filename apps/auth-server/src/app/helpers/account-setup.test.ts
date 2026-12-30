import { WebAuthnRejection } from '@qauth-labs/fastify-plugin-federation';
import { UniqueConstraintError } from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import {
  testPolicyStore,
  testSignInPolicy,
} from '../../testing/realm-policies';
import { testRealm } from '../../testing/request-realm';
import {
  ACCOUNT_SETUP_STEP,
  type AccountSetupResult,
  decideAccountSetup,
  startAccountSetup,
} from './account-setup';

const { startAccountSetupInteraction } = vi.hoisted(() => ({
  startAccountSetupInteraction: vi.fn(),
}));
// The interaction store is `interaction.test.ts`'s: here only what a start hands it.
vi.mock('./interaction', () => ({ startAccountSetupInteraction }));

/**
 * THE SET-UP OF AN ACCOUNT AN ADMIN CREATED (#1388), with its repositories,
 * the password ports, the WebAuthn provider and the interaction store faked:
 * what opening a link reads and refuses, what an answer stores and in which
 * transaction. The integration suite
 * (`account-setup.integration.test.ts`) runs it end to end.
 */

const REALM_ID = '44444444-4444-4444-8444-444444444444';
const LINK_ID = '55555555-5555-4555-8555-555555555555';
const USER_ID = '66666666-6666-4666-8666-666666666666';
const CREDENTIAL_ID = '77777777-7777-4777-8777-777777777777';
const OTHER_USER_ID = '88888888-8888-4888-8888-888888888888';
const REALM = testRealm({ id: REALM_ID, webauthnRpId: null } as never);
const TOKEN = Buffer.alloc(32, 0xab).toString('base64url');
const HANDLE = Buffer.alloc(32, 0x11).toString('base64url');
const CEREMONY = Buffer.alloc(32, 0x22).toString('base64url');
const ADDRESS = 'new.person@example.com';
const TX = Object.freeze({ tx: true });
const GOOD_PASSWORD = 'correct horse battery staple';
const mailer = { sendUncounted: vi.fn() };

function fakeProvider() {
  let n = 0;
  return {
    startRegistration: vi.fn(async () => ({
      rp: { id: 'auth.example.com', name: 'master' },
      user: { id: HANDLE, name: ADDRESS, displayName: ADDRESS },
      challenge: `challenge-${(n += 1)}`,
      pubKeyCredParams: [{ type: 'public-key', alg: -8 }],
      timeout: 300_000,
      excludeCredentials: [],
      authenticatorSelection: {
        residentKey: 'required',
        requireResidentKey: true,
        userVerification: 'required',
      },
      attestation: 'none',
      extensions: { credProps: true },
    })),
    finishRegistration: vi.fn(async () => ({
      externalSub: 'credential-id',
      rpId: 'auth.example.com',
      purpose: 'sign-in',
      attestationFormat: 'none',
      credentialData: { public_key: 'key', user_handle: HANDLE },
    })),
  };
}

function fakePasswords() {
  return {
    updates: {
      minLength: vi.fn(async () => 12),
      check: vi.fn(async ({ password }: { password: string }) =>
        password === GOOD_PASSWORD
          ? {
              kind: 'accepted' as const,
              password,
              normalization: 'nfc' as const,
            }
          : { kind: 'rejected' as const, reasons: ['too_short' as const] }
      ),
      replace: vi.fn(),
      hash: vi.fn(),
    },
    breachCheck: {
      check: vi.fn(async () => ({ kind: 'not_listed' as const })),
    },
  };
}

interface LinkShape {
  readonly address?: string | null;
  readonly delivery?: 'mail' | 'copy';
}

function fakeServer(link: LinkShape = {}, passkeySignIn = true) {
  const redeemable = {
    id: LINK_ID,
    userId: USER_ID,
    address: link.address === undefined ? ADDRESS : link.address,
    delivery: link.delivery ?? 'mail',
    createdAt: 1_000,
    expiresAt: 3_601_000,
  };
  const repositories = {
    realms: {
      findById: vi.fn(async () => REALM),
      lockRpIdForEnrolment: vi.fn(async () => ({
        rpId: 'auth.example.com',
        lockedAt: 1,
        lockedNow: true,
      })),
    },
    users: {
      findById: vi.fn(
        async () =>
          ({ id: USER_ID, enabled: true, isServiceAccount: false }) as Record<
            string,
            unknown
          >
      ),
      ownContactAddress: vi.fn(async (): Promise<string | null> => ADDRESS),
      findRedeemableSetupLink: vi.fn(
        async () => redeemable as typeof redeemable | undefined
      ),
      redeemSetupLink: vi.fn(
        async () =>
          ({
            id: LINK_ID,
            address: redeemable.address,
            delivery: redeemable.delivery,
          }) as Record<string, unknown> | undefined
      ),
      redeemResetLink: vi.fn(
        async () =>
          ({ id: LINK_ID, delivery: redeemable.delivery }) as
            | Record<string, unknown>
            | undefined
      ),
    },
    userCredentials: {
      findAllByUserId: vi.fn(async () => [] as Record<string, unknown>[]),
      findAllByUserIdAndType: vi.fn(
        async () => [] as Record<string, unknown>[]
      ),
      findByRealmProviderSub: vi.fn(
        async () => undefined as Record<string, unknown> | undefined
      ),
      create: vi.fn(async (input: Record<string, unknown>) => ({
        id: CREDENTIAL_ID,
        ...input,
      })),
    },
    userAttributes: {
      upsertMany: vi.fn(async () => []),
      findVerifiedByUserIdAndKey: vi.fn(
        async () => [] as Record<string, unknown>[]
      ),
    },
    events: { emit: vi.fn(async () => 'event-id') },
    adminGrants: {
      recordSecurityChange: vi.fn(async () => 0),
      listLive: vi.fn(async () => [] as unknown[]),
    },
    userRequiredActions: { listForUser: vi.fn(async () => [] as unknown[]) },
  };
  const fastify = {
    passkeySignIn,
    policyStore: testPolicyStore({}),
    log: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
    db: {
      transaction: vi.fn(async (work: (tx: unknown) => Promise<unknown>) =>
        work(TX)
      ),
    },
    passwordHasher: { hashPassword: vi.fn(async () => 'argon2-hash') },
    repositories,
  };
  const log = { info: vi.fn(), warn: vi.fn() };
  const request = {
    id: 'req-1',
    ip: '203.0.113.9',
    headers: {},
    realm: REALM,
    server: fastify,
    log,
  };
  return {
    fastify: fastify as unknown as FastifyInstance,
    request: request as unknown as FastifyRequest,
    repositories,
    log,
  };
}

const reply = {} as FastifyReply;

/** The interaction state an answer to the step is decided in. */
function stateOf(held: Record<string, unknown> = {}) {
  return {
    purpose: 'account_setup' as const,
    request: {
      linkId: LINK_ID,
      userId: USER_ID,
      delivery: 'mail' as const,
      address: ADDRESS,
      ceremony: CEREMONY,
      userHandle: HANDLE,
      ...held,
    },
    step: { name: ACCOUNT_SETUP_STEP, params: {}, alternatives: [] },
    personal: {},
    transaction: { amr: [] },
    signInTransaction: null,
    revision: 0,
  } as never;
}

/** The event types emitted, in order. */
function emitted(
  repositories: ReturnType<typeof fakeServer>['repositories']
): string[] {
  return repositories.events.emit.mock.calls.map(
    (call) => ((call as unknown[])[1] as { type: string }).type
  );
}

beforeEach(() => {
  startAccountSetupInteraction.mockReset();
  startAccountSetupInteraction.mockResolvedValue({
    id: 'I'.repeat(43),
    expiresAt: 0,
  });
});

describe('opening a set-up link (startAccountSetup)', () => {
  it('starts the step with a password and a passkey, spending nothing', async () => {
    const { fastify, request, repositories } = fakeServer();
    const provider = fakeProvider();

    const started = await startAccountSetup(fastify, request, reply, TOKEN, {
      passwords: fakePasswords(),
      provider: provider as never,
    });

    expect(started).toEqual({ kind: 'started', id: 'I'.repeat(43) });
    expect(repositories.users.redeemSetupLink).not.toHaveBeenCalled();
    expect(repositories.userCredentials.create).not.toHaveBeenCalled();
    const input = startAccountSetupInteraction.mock.calls[0]?.[2] as {
      request: Record<string, unknown>;
      step: { name: string; params: Record<string, Record<string, unknown>> };
      personal: Record<string, unknown>;
      expiresAt: number;
    };
    expect(input.request).toMatchObject({
      linkId: LINK_ID,
      userId: USER_ID,
      delivery: 'mail',
      address: ADDRESS,
    });
    expect(input.expiresAt).toBe(3_601_000);
    expect(input.step.name).toBe(ACCOUNT_SETUP_STEP);
    expect(input.step.params['password']).toEqual({
      min_length: 12,
      max_length: 256,
    });
    expect(input.step.params['options']).toMatchObject({
      challenge: 'challenge-1',
    });
    expect(input.personal).toMatchObject({
      identifier: ADDRESS,
      user: { id: HANDLE },
    });
    // The token is a secret: it never reaches the interaction or a log.
    expect(JSON.stringify(input)).not.toContain(TOKEN);
  });

  it('offers only a password while passkey sign-in is off', async () => {
    const { fastify, request } = fakeServer({}, false);

    await startAccountSetup(fastify, request, reply, TOKEN, {
      passwords: fakePasswords(),
    });

    const input = startAccountSetupInteraction.mock.calls[0]?.[2] as {
      request: Record<string, unknown>;
      step: { params: Record<string, unknown> };
    };
    expect(Object.keys(input.step.params)).toEqual(['password']);
    expect(input.request['ceremony']).toBeUndefined();
  });

  it.each([
    [
      'a password, while the realm allows no passkey',
      ['password'],
      ['password'],
    ],
    [
      'a passkey, while the realm allows no password',
      ['passkey', 'upstream'],
      ['options'],
    ],
  ] as const)('offers only %s (#1504)', async (_, methods, offered) => {
    const { fastify, request } = fakeServer();
    fastify.signInPolicy = testSignInPolicy({ methods });

    await startAccountSetup(fastify, request, reply, TOKEN, {
      passwords: fakePasswords(),
      provider: fakeProvider() as never,
    });

    const input = startAccountSetupInteraction.mock.calls[0]?.[2] as {
      step: { params: Record<string, unknown> };
    };
    expect(Object.keys(input.step.params)).toEqual(offered);
  });

  it('opens nothing while the realm allows neither, nor a reset while it allows no password (#1504)', async () => {
    const neither = fakeServer();
    neither.fastify.signInPolicy = testSignInPolicy({ methods: ['upstream'] });
    expect(
      await startAccountSetup(neither.fastify, neither.request, reply, TOKEN, {
        passwords: fakePasswords(),
        provider: fakeProvider() as never,
      })
    ).toEqual({ kind: 'refused' });

    const reset = fakeServer({ delivery: 'copy' });
    reset.fastify.signInPolicy = testSignInPolicy({ methods: ['passkey'] });
    reset.repositories.userCredentials.findAllByUserId.mockResolvedValue([
      { realmId: REALM_ID, providerType: 'password', externalSub: ADDRESS },
    ]);
    expect(
      await startAccountSetup(reset.fastify, reset.request, reply, TOKEN, {
        passwords: fakePasswords(),
      })
    ).toEqual({ kind: 'refused' });
    expect(startAccountSetupInteraction).not.toHaveBeenCalled();
  });

  it.each([
    ['a password', ['passkey'], { new_password: GOOD_PASSWORD }, {}],
    ['a passkey', ['password'], { webauthn_response: '{}' }, {}],
    ['a reset', ['passkey'], { new_password: GOOD_PASSWORD }, { reset: true }],
  ] as const)(
    'stores nothing for %s the realm turned off since the link was opened, and leaves the link unspent (#1504)',
    async (_, methods, answer, held) => {
      const { fastify, request, repositories } = fakeServer();
      fastify.signInPolicy = testSignInPolicy({ methods });
      const provider = fakeProvider();
      const answered = vi.fn();
      const resets = { resetThroughLink: vi.fn() };

      expect(
        await decideAccountSetup(
          fastify,
          request,
          stateOf(held),
          answer,
          answered,
          {
            passwords: fakePasswords(),
            provider: provider as never,
            resets: resets as never,
          }
        )
      ).toEqual({ kind: 'finished' });

      expect(answered).toHaveBeenCalledExactlyOnceWith({ kind: 'refused' });
      expect(provider.finishRegistration).not.toHaveBeenCalled();
      expect(resets.resetThroughLink).not.toHaveBeenCalled();
      expect(repositories.userCredentials.create).not.toHaveBeenCalled();
      expect(repositories.users.redeemSetupLink).not.toHaveBeenCalled();
    }
  );

  it('offers only a passkey when another account signs in with the address', async () => {
    const { fastify, request, repositories } = fakeServer();
    repositories.userCredentials.findByRealmProviderSub.mockResolvedValue({
      userId: OTHER_USER_ID,
    });

    await startAccountSetup(fastify, request, reply, TOKEN, {
      passwords: fakePasswords(),
      provider: fakeProvider() as never,
    });

    const input = startAccountSetupInteraction.mock.calls[0]?.[2] as {
      request: Record<string, unknown>;
      step: { params: Record<string, unknown> };
    };
    expect(Object.keys(input.step.params)).toEqual(['options']);
    expect(input.request['address']).toBeUndefined();
  });

  it("reuses the handle of the account's passkeys", async () => {
    const { fastify, request, repositories } = fakeServer({ delivery: 'copy' });
    const other = Buffer.alloc(32, 0x33).toString('base64url');
    repositories.userCredentials.findAllByUserIdAndType.mockResolvedValue([
      {
        realmId: REALM_ID,
        credentialData: {
          public_key: 'k',
          algorithm: -8,
          sign_count: 0,
          transports: [],
          backup_eligible: true,
          backed_up: true,
          aaguid: '00000000-0000-0000-0000-000000000000',
          rp_id: 'auth.example.com',
          user_handle: other,
          nickname: null,
          created_at: 1,
          last_used_at: null,
          sign_counter_regressed_at: null,
        },
      },
    ]);

    await startAccountSetup(fastify, request, reply, TOKEN, {
      passwords: fakePasswords(),
      provider: fakeProvider() as never,
    });

    const input = startAccountSetupInteraction.mock.calls[0]?.[2] as {
      request: Record<string, unknown>;
    };
    expect(input.request['userHandle']).toBe(other);
  });

  type Case = readonly [
    string,
    (server: ReturnType<typeof fakeServer>) => void,
    unknown,
  ];
  const refusals: readonly Case[] = [
    ['no token', () => undefined, undefined],
    [
      'a token no link names',
      (server) =>
        server.repositories.users.findRedeemableSetupLink.mockResolvedValue(
          undefined
        ),
      TOKEN,
    ],
    [
      'a deleted account',
      (server) =>
        server.repositories.users.findById.mockResolvedValue(
          undefined as never
        ),
      TOKEN,
    ],
    [
      'a disabled account',
      (server) =>
        server.repositories.users.findById.mockResolvedValue({
          id: USER_ID,
          enabled: false,
        }),
      TOKEN,
    ],
    [
      'a service account',
      (server) =>
        server.repositories.users.findById.mockResolvedValue({
          id: USER_ID,
          enabled: true,
          isServiceAccount: true,
        }),
      TOKEN,
    ],
    [
      'an account whose password names no address',
      (server) =>
        server.repositories.userCredentials.findAllByUserId.mockResolvedValue([
          { realmId: REALM_ID, providerType: 'password' },
        ]),
      TOKEN,
    ],
    [
      'a mailed link of an account that holds a passkey',
      (server) =>
        server.repositories.userCredentials.findAllByUserId.mockResolvedValue([
          { realmId: REALM_ID, providerType: 'webauthn' },
        ]),
      TOKEN,
    ],
  ];

  it.each(refusals)(
    'refuses %s alike, starting nothing',
    async (_label, arrange, token) => {
      const server = fakeServer();
      arrange(server);

      const started = await startAccountSetup(
        server.fastify,
        server.request,
        reply,
        token,
        {
          passwords: fakePasswords(),
          provider: fakeProvider() as never,
        }
      );

      expect(started).toEqual({ kind: 'refused' });
      expect(startAccountSetupInteraction).not.toHaveBeenCalled();
      expect(JSON.stringify(server.log.info.mock.calls)).not.toContain(TOKEN);
    }
  );

  it('refuses a link with no address while passkey sign-in is off: nothing to offer', async () => {
    const { fastify, request } = fakeServer({ address: null }, false);

    const started = await startAccountSetup(fastify, request, reply, TOKEN, {
      passwords: fakePasswords(),
    });

    expect(started).toEqual({ kind: 'refused' });
  });

  it('names a passkey by its handle, and offers no password, for an address a sign-in cannot take', async () => {
    const long = `${'a'.repeat(250)}@example.com`;
    const { fastify, request } = fakeServer({ address: long });
    const provider = fakeProvider();

    await startAccountSetup(fastify, request, reply, TOKEN, {
      passwords: fakePasswords(),
      provider: provider as never,
    });

    const input = startAccountSetupInteraction.mock.calls[0]?.[2] as {
      request: Record<string, unknown>;
      step: { params: Record<string, unknown> };
      personal: Record<string, unknown>;
    };
    expect(Object.keys(input.step.params)).toEqual(['options']);
    expect(input.request['address']).toBeUndefined();
    expect(input.personal['identifier']).toBeUndefined();
    const { user } = (
      provider.startRegistration.mock.calls[0] as unknown[]
    )[0] as {
      user: { name: string; displayName: string };
    };
    expect(user.name).not.toContain('@');
    expect(user.name.length).toBeLessThanOrEqual(64);
    expect(user.displayName).toBe(user.name);
  });

  it('names a passkey by the first 64 units of an address the grammar cannot show whole', async () => {
    const address = `${'b'.repeat(70)}@example.com`;
    const { fastify, request } = fakeServer({ address });
    const provider = fakeProvider();

    await startAccountSetup(fastify, request, reply, TOKEN, {
      passwords: fakePasswords(),
      provider: provider as never,
    });

    const input = startAccountSetupInteraction.mock.calls[0]?.[2] as {
      personal: Record<string, unknown>;
    };
    expect(input.personal['identifier']).toBe(address);
    const { user } = (
      provider.startRegistration.mock.calls[0] as unknown[]
    )[0] as {
      user: { name: string };
    };
    expect(user.name).toBe(address.slice(0, 64));
  });

  it('lets a copied link add to an account that holds a passkey and no password', async () => {
    const { fastify, request, repositories } = fakeServer({ delivery: 'copy' });
    repositories.userCredentials.findAllByUserId.mockResolvedValue([
      { realmId: REALM_ID, providerType: 'webauthn' },
    ]);

    const started = await startAccountSetup(fastify, request, reply, TOKEN, {
      passwords: fakePasswords(),
      provider: fakeProvider() as never,
    });

    expect(started.kind).toBe('started');
  });
});

describe('answering the set-up step (decideAccountSetup)', () => {
  beforeEach(() => {
    mailer.sendUncounted.mockReset();
  });

  const decide = async (
    server: ReturnType<typeof fakeServer>,
    answer: Record<string, string>,
    held: Record<string, unknown> = {},
    provider = fakeProvider()
  ) => {
    const results: Exclude<AccountSetupResult, { kind: 'cancelled' }>[] = [];
    const decision = await decideAccountSetup(
      server.fastify,
      server.request,
      stateOf(held),
      answer,
      (result) => results.push(result),
      { passwords: fakePasswords(), provider: provider as never, mailer }
    );
    return { decision, results, provider };
  };

  it('stores a password, spends the link with it and proves a mailed address, in one transaction', async () => {
    const server = fakeServer();

    const { decision, results } = await decide(server, {
      new_password: GOOD_PASSWORD,
    });

    expect(decision).toEqual({ kind: 'finished' });
    expect(results).toEqual([{ kind: 'set_up', loginHint: ADDRESS }]);
    const [created, createdTx] = server.repositories.userCredentials.create.mock
      .calls[0] as unknown as [Record<string, unknown>, unknown];
    expect(created).toMatchObject({
      realmId: REALM_ID,
      userId: USER_ID,
      providerType: 'password',
      externalSub: ADDRESS,
      credentialData: { password_hash: 'argon2-hash', email_verified: true },
    });
    expect(createdTx).toBe(TX);
    expect(server.repositories.users.redeemSetupLink).toHaveBeenCalledWith(
      REALM_ID,
      LINK_ID,
      USER_ID,
      expect.any(Number),
      CREDENTIAL_ID,
      TX
    );
    expect(server.repositories.userAttributes.upsertMany).toHaveBeenCalledWith(
      USER_ID,
      [
        expect.objectContaining({
          attrKey: 'email',
          attrValue: ADDRESS,
          verified: true,
        }),
      ],
      TX
    );
    expect(emitted(server.repositories)).toEqual([
      'urn:qauth:event:user.account_set_up:v1-rc.0',
    ]);
    const event = (
      server.repositories.events.emit.mock.calls[0] as unknown[]
    )[1] as {
      data: Record<string, unknown>;
    };
    expect(event.data).toEqual({
      method: 'password',
      credentialId: CREDENTIAL_ID,
      delivery: 'mail',
    });
  });

  it('proves no address through a copied link', async () => {
    const server = fakeServer({ delivery: 'copy' });

    await decide(server, { new_password: GOOD_PASSWORD }, { delivery: 'copy' });

    const [created] = server.repositories.userCredentials.create.mock
      .calls[0] as [Record<string, unknown>];
    expect(created).toMatchObject({
      credentialData: { email_verified: false },
    });
    expect(server.repositories.userAttributes.upsertMany).toHaveBeenCalledWith(
      USER_ID,
      [expect.objectContaining({ verified: false })],
      TX
    );
  });

  it('keeps the proof an address already has through a copied link', async () => {
    const server = fakeServer({ delivery: 'copy' });
    server.repositories.userAttributes.findVerifiedByUserIdAndKey.mockResolvedValue(
      [
        {
          source: 'self_reported',
          attrKey: 'email',
          attrValue: ADDRESS,
          expiresAt: null,
        },
      ]
    );

    await decide(server, { new_password: GOOD_PASSWORD }, { delivery: 'copy' });

    const [created] = server.repositories.userCredentials.create.mock
      .calls[0] as [Record<string, unknown>];
    expect(created).toMatchObject({ credentialData: { email_verified: true } });
    expect(server.repositories.userAttributes.upsertMany).toHaveBeenCalledWith(
      USER_ID,
      [expect.objectContaining({ attrValue: ADDRESS, verified: true })],
      TX
    );
  });

  it("does not take another address's proof, or another source's, through a copied link", async () => {
    const server = fakeServer({ delivery: 'copy' });
    server.repositories.userAttributes.findVerifiedByUserIdAndKey.mockResolvedValue(
      [
        {
          source: 'self_reported',
          attrKey: 'email',
          attrValue: 'old@example.com',
          expiresAt: null,
        },
        {
          source: 'upstream:idp',
          attrKey: 'email',
          attrValue: ADDRESS,
          expiresAt: null,
        },
      ]
    );

    await decide(server, { new_password: GOOD_PASSWORD }, { delivery: 'copy' });

    const [created] = server.repositories.userCredentials.create.mock
      .calls[0] as [Record<string, unknown>];
    expect(created).toMatchObject({
      credentialData: { email_verified: false },
    });
  });

  it('shows the step again with the reasons of a refused password, storing nothing', async () => {
    const server = fakeServer();

    const { decision, results } = await decide(server, {
      new_password: 'short',
    });

    expect(decision).toMatchObject({
      kind: 'step',
      step: {
        name: ACCOUNT_SETUP_STEP,
        error: 'password_rejected',
        params: {
          password: { min_length: 12, max_length: 256, reasons: ['too_short'] },
        },
      },
    });
    expect(results).toEqual([]);
    expect(server.repositories.userCredentials.create).not.toHaveBeenCalled();
    expect(server.repositories.users.redeemSetupLink).not.toHaveBeenCalled();
  });

  it('refuses the set-up when the link was spent meanwhile, and keeps nothing', async () => {
    const server = fakeServer();
    server.repositories.users.redeemSetupLink.mockResolvedValue(undefined);

    const { decision, results } = await decide(server, {
      new_password: GOOD_PASSWORD,
    });

    expect(decision).toEqual({ kind: 'finished' });
    expect(results).toEqual([{ kind: 'refused' }]);
    expect(server.repositories.events.emit).not.toHaveBeenCalled();
    expect(
      server.repositories.userAttributes.upsertMany
    ).not.toHaveBeenCalled();
  });

  it("refuses the set-up when the link's address changed meanwhile", async () => {
    const server = fakeServer();
    server.repositories.users.redeemSetupLink.mockResolvedValue({
      id: LINK_ID,
      address: 'someone.else@example.com',
      delivery: 'mail',
    });

    const { results } = await decide(server, { new_password: GOOD_PASSWORD });

    expect(results).toEqual([{ kind: 'refused' }]);
  });

  it('refuses the set-up when another account took the address meanwhile', async () => {
    const server = fakeServer();
    server.repositories.userCredentials.create.mockRejectedValue(
      new UniqueConstraintError('taken')
    );

    const { decision, results } = await decide(server, {
      new_password: GOOD_PASSWORD,
    });

    expect(decision).toEqual({ kind: 'finished' });
    expect(results).toEqual([{ kind: 'refused' }]);
  });

  it('stores a passkey, spends the link with it and records both events', async () => {
    const server = fakeServer();

    const { decision, results } = await decide(server, {
      webauthn_response: '{"id":"x"}',
      nickname: 'Laptop',
    });

    expect(decision).toEqual({ kind: 'finished' });
    expect(results).toEqual([{ kind: 'set_up' }]);
    expect(server.repositories.users.redeemSetupLink).toHaveBeenCalledWith(
      REALM_ID,
      LINK_ID,
      USER_ID,
      expect.any(Number),
      CREDENTIAL_ID,
      TX
    );
    expect(emitted(server.repositories)).toEqual([
      'urn:qauth:event:user.credential_added:v1-rc.0',
      'urn:qauth:event:user.account_set_up:v1-rc.0',
    ]);
    // The account is told, as of any passkey added (#693).
    expect(server.repositories.users.ownContactAddress).toHaveBeenCalledWith(
      REALM_ID,
      USER_ID
    );
    expect(mailer.sendUncounted).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ id: REALM_ID }),
      ADDRESS,
      { template: 'passkey_added', by: 'link' }
    );
  });

  it('shows the step again with a new ceremony for a refused passkey', async () => {
    const server = fakeServer();
    const provider = fakeProvider();
    provider.finishRegistration.mockRejectedValue(
      new WebAuthnRejection('user-not-verified')
    );

    const { decision, results } = await decide(
      server,
      { webauthn_response: '{"id":"x"}' },
      {},
      provider
    );

    expect(decision).toMatchObject({
      kind: 'step',
      step: {
        error: 'invalid_credentials',
        params: { options: { challenge: 'challenge-1' } },
      },
    });
    expect(results).toEqual([]);
    expect(server.repositories.users.redeemSetupLink).not.toHaveBeenCalled();
  });

  it('shows a refused answer the step again without a method the realm turned off (#1504)', async () => {
    const passkeyRefused = fakeServer();
    passkeyRefused.fastify.signInPolicy = testSignInPolicy({
      methods: ['passkey'],
    });
    const provider = fakeProvider();
    provider.finishRegistration.mockRejectedValue(
      new WebAuthnRejection('user-not-verified')
    );
    const again = await decide(
      passkeyRefused,
      { webauthn_response: '{"id":"x"}' },
      {},
      provider
    );
    expect(again.decision).toMatchObject({
      kind: 'step',
      step: { error: 'invalid_credentials' },
    });
    expect(
      Object.keys((again.decision as { step: { params: object } }).step.params)
    ).toEqual(['options']);

    const passwordRefused = fakeServer();
    passwordRefused.fastify.signInPolicy = testSignInPolicy({
      methods: ['password'],
    });
    const retry = await decide(passwordRefused, { new_password: 'short' });
    expect(retry.decision).toMatchObject({
      kind: 'step',
      step: { error: 'password_rejected' },
    });
    expect(
      Object.keys((retry.decision as { step: { params: object } }).step.params)
    ).toEqual(['password']);
  });

  it.each([
    ['nothing', {}, {}],
    ['both', { new_password: GOOD_PASSWORD, webauthn_response: '{}' }, {}],
    [
      'a password the step does not offer',
      { new_password: GOOD_PASSWORD },
      { address: undefined },
    ],
    [
      'a passkey the step does not offer',
      { webauthn_response: '{}' },
      { ceremony: undefined, userHandle: undefined },
    ],
  ])('refuses an answer that sets %s', async (_label, answer, held) => {
    const server = fakeServer();

    await expect(
      decide(server, answer as Record<string, string>, held)
    ).rejects.toThrow(/account set-up/);
    expect(server.repositories.userCredentials.create).not.toHaveBeenCalled();
  });
});

describe('a reset link: an account that holds a password', () => {
  const RESET_ADDRESS = 'ada@example.com';
  const NOW = Date.now();
  const password = {
    id: CREDENTIAL_ID,
    userId: USER_ID,
    realmId: REALM_ID,
    providerType: 'password',
    externalSub: RESET_ADDRESS,
    credentialData: { password_hash: 'old-hash', email_verified: true },
  };
  const passkey = (newUntil: number | null = null) => ({
    id: OTHER_USER_ID,
    userId: USER_ID,
    realmId: REALM_ID,
    providerType: 'webauthn',
    credentialData: {},
    newUntil,
  });
  const totp = {
    id: OTHER_USER_ID,
    userId: USER_ID,
    realmId: REALM_ID,
    providerType: 'totp',
    credentialData: {},
    newUntil: null,
  };
  const serverWith = (
    delivery: 'mail' | 'copy',
    credentials: Record<string, unknown>[]
  ) => {
    const server = fakeServer({ delivery, address: null });
    server.repositories.userCredentials.findAllByUserId.mockResolvedValue(
      credentials
    );
    return server;
  };
  const start = (server: ReturnType<typeof fakeServer>) =>
    startAccountSetup(server.fastify, server.request, reply, TOKEN, {
      passwords: fakePasswords(),
      provider: fakeProvider() as never,
    });
  const held = (delivery: 'mail' | 'copy') => ({
    linkId: LINK_ID,
    userId: USER_ID,
    delivery,
    address: RESET_ADDRESS,
    reset: true,
  });
  /** A reset write that runs the redemption in its transaction, as the engine's does. */
  const fakeResets = (server: ReturnType<typeof fakeServer>) => ({
    resetThroughLink: vi.fn(
      async (input: {
        redeem: (credentialId: string, tx: never) => Promise<void>;
      }) => {
        await input.redeem(CREDENTIAL_ID, TX as never);
        return { kind: 'reset' as const, epoch: 2 };
      }
    ),
    server,
  });
  const decideReset = async (
    server: ReturnType<typeof fakeServer>,
    answer: Record<string, string>,
    delivery: 'mail' | 'copy'
  ) => {
    const resets = fakeResets(server);
    const results: Exclude<AccountSetupResult, { kind: 'cancelled' }>[] = [];
    const decision = await decideAccountSetup(
      server.fastify,
      server.request,
      {
        ...(stateOf() as object),
        request: held(delivery),
        step: {
          name: 'urn:qauth:step:new_password:v1-rc.0',
          params: {},
          alternatives: [],
        },
      } as never,
      answer,
      (result) => results.push(result),
      { passwords: fakePasswords(), resets: resets as never }
    );
    return { decision, results, resets };
  };

  it('starts a reset at the new-password step for the address the password signs in with', async () => {
    const server = serverWith('copy', [password, passkey()]);

    const started = await start(server);

    expect(started.kind).toBe('started');
    const input = startAccountSetupInteraction.mock.calls[0]?.[2] as {
      request: Record<string, unknown>;
      step: { name: string; params: Record<string, unknown> };
      personal: Record<string, unknown>;
    };
    expect(input.request).toEqual(held('copy'));
    expect(input.step.name).toContain(':new_password:');
    expect(input.step.params).toEqual({
      purpose: 'reset',
      min_length: 12,
      max_length: 256,
    });
    expect(input.personal).toEqual({ identifier: RESET_ADDRESS });
    expect(server.repositories.users.redeemResetLink).not.toHaveBeenCalled();
  });

  it('starts a mailed reset of an account with no factor beyond its password', async () => {
    expect((await start(serverWith('mail', [password]))).kind).toBe('started');
  });

  it('starts a mailed reset when the only other factor is new, as the engine reads it', async () => {
    expect(
      (await start(serverWith('mail', [password, passkey(NOW + 3_600_000)])))
        .kind
    ).toBe('started');
  });

  it.each([
    ['a passkey', passkey()],
    ['an authenticator app', totp],
  ])(
    'refuses a mailed reset of an account that holds %s, alike',
    async (_label, factor) => {
      const server = serverWith('mail', [password, factor]);

      expect(await start(server)).toEqual({ kind: 'refused' });
      expect(startAccountSetupInteraction).not.toHaveBeenCalled();
      expect(server.log.info).toHaveBeenCalledWith(
        { accountSetupRefused: 'stronger_factor' },
        expect.any(String)
      );
    }
  );

  it.each([
    ['mailed', 'mail'],
    ['copied', 'copy'],
  ] as const)(
    'replaces the password through the reset write, spending the %s link in it',
    async (_label, delivery) => {
      const server = serverWith(delivery, [password]);

      const { decision, results, resets } = await decideReset(
        server,
        { new_password: GOOD_PASSWORD },
        delivery
      );

      expect(decision).toEqual({ kind: 'finished' });
      expect(results).toEqual([{ kind: 'set_up', loginHint: RESET_ADDRESS }]);
      expect(resets.resetThroughLink).toHaveBeenCalledWith(
        expect.objectContaining({
          realmId: REALM_ID,
          userId: USER_ID,
          identifier: RESET_ADDRESS,
          password: GOOD_PASSWORD,
          normalization: 'nfc',
          addressProved: delivery === 'mail',
        })
      );
      expect(server.repositories.users.redeemResetLink).toHaveBeenCalledWith(
        REALM_ID,
        LINK_ID,
        USER_ID,
        expect.any(Number),
        CREDENTIAL_ID,
        TX
      );
      // Nothing of a set-up: no credential is created.
      expect(server.repositories.userCredentials.create).not.toHaveBeenCalled();
    }
  );

  it('asks again with the reasons of a refused password, writing nothing', async () => {
    const server = serverWith('copy', [password]);

    const { decision, results, resets } = await decideReset(
      server,
      { new_password: 'short' },
      'copy'
    );

    expect(decision).toMatchObject({
      kind: 'step',
      step: {
        error: 'password_rejected',
        params: {
          purpose: 'reset',
          min_length: 12,
          max_length: 256,
          reasons: ['too_short'],
        },
      },
      personal: { identifier: RESET_ADDRESS },
    });
    expect(results).toEqual([]);
    expect(resets.resetThroughLink).not.toHaveBeenCalled();
  });

  it('refuses a reset whose link could not be spent: the write rolls back', async () => {
    const server = serverWith('copy', [password]);
    server.repositories.users.redeemResetLink.mockResolvedValue(undefined);

    const { decision, results } = await decideReset(
      server,
      { new_password: GOOD_PASSWORD },
      'copy'
    );

    expect(decision).toEqual({ kind: 'finished' });
    expect(results).toEqual([{ kind: 'refused' }]);
  });

  it('refuses a mailed reset when the account bound a passkey since the link was opened', async () => {
    const server = serverWith('mail', [password, passkey()]);

    const { results, resets } = await decideReset(
      server,
      { new_password: GOOD_PASSWORD },
      'mail'
    );

    expect(results).toEqual([{ kind: 'refused' }]);
    expect(resets.resetThroughLink).not.toHaveBeenCalled();
  });

  it('refuses an answer that is not a new password', async () => {
    const server = serverWith('copy', [password]);

    await expect(
      decideReset(server, { webauthn_response: '{}' }, 'copy')
    ).rejects.toThrow(/new password/);
  });
});
