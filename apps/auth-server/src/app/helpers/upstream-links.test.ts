import { UniqueConstraintError } from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { testSignInPolicy } from '../../testing/realm-policies';
import type { EngineMailer } from './engine-mail';
import {
  finishHeldUpstreamLink,
  labelsVerifiedAddress,
  linkUpstreamIdentity,
  shortenedAccount,
  unlinkUpstreamIdentity,
  upstreamAccountLabel,
} from './upstream-links';
import { upstreamProviderTrustOf } from './upstream-provider-trust';
import { emitUserEvent } from './user-events';

vi.mock('./user-events', () => ({
  emitUserEvent: vi.fn(async () => undefined),
}));
vi.mock('./upstream-providers', () => ({
  upstreamProviderCatalog: () => ({
    offered: async () => [],
    describe: async (_realmId: string, type: string) =>
      type === 'oidc_corp'
        ? { entry: { provider: type, name: 'Corp' } }
        : undefined,
  }),
}));

/**
 * The upstream account links (#670): the account a link joins is the one the
 * person just signed in to, named by the caller, and the identity is found by
 * the provider's type and subject alone. No call reads an email address or
 * an attribute to find either: the only address read is the owner's own,
 * by the owner's id, for the notice once the link is made.
 */

const REALM = {
  id: 'realm-1',
  name: 'master',
  displayName: null,
} as never as Parameters<typeof linkUpstreamIdentity>[2]['realm'];
const REALM_ID = 'realm-1';
const OWNER = '0190f0e0-0000-7000-8000-000000000001';
const OTHER = '0190f0e0-0000-7000-8000-000000000002';
const EMAIL = 'ada@example.com';
const IDENTITY = {
  provider: 'oidc_corp',
  externalSub: 'corp-user-1',
  iss: 'https://idp.example',
};
const TX = { transaction: 'tx' };
/** The realm's row of the provider (#714): what an identity it proved stands on. */
const PROVIDER_ROW = {
  id: 'provider-1',
  enabled: true,
  config: { issuer: 'https://idp.example' },
};
const HELD: Record<string, (...args: never[]) => unknown> = {
  'realmUpstreamProviders.lockTrust': async () => undefined,
  'realmUpstreamProviders.find': async () => PROVIDER_ROW,
};

/** One repository call: `<repository>.<method>` and its arguments. */
interface Call {
  readonly name: string;
  readonly args: readonly unknown[];
}

/**
 * A server whose repositories record every call and answer only the calls
 * `answers` names: any other read fails the test, so the calls a path makes
 * are exactly the ones listed.
 */
function recordingServer(given: Record<string, (...args: never[]) => unknown>) {
  const answers = { ...HELD, ...given };
  const calls: Call[] = [];
  const repositories = new Proxy(
    {},
    {
      get: (_target, repository) =>
        typeof repository !== 'string'
          ? undefined
          : new Proxy(
              {},
              {
                get: (_inner, method) =>
                  typeof method !== 'string'
                    ? undefined
                    : (...args: unknown[]) => {
                        const name = `${repository}.${method}`;
                        calls.push({ name, args });
                        const answer = answers[name] as
                          | ((...args: unknown[]) => unknown)
                          | undefined;
                        if (answer === undefined)
                          throw new Error(
                            `unexpected repository call: ${name}`
                          );
                        return answer(...args);
                      },
              }
            ),
    }
  );
  const server = {
    repositories,
    db: {
      transaction: async (work: (tx: unknown) => Promise<unknown>) => work(TX),
    },
    log: { error: vi.fn(), warn: vi.fn(), info: vi.fn() },
    metrics: { securityNotices: { inc: vi.fn() } },
    redis: {
      time: async () => ['1798000000', '0'],
      set: async () => void calls.push({ name: 'cutoff', args: [] }),
    },
    sessionService: {
      revoke: async (input: unknown) => {
        calls.push({ name: 'session', args: [input] });
        return { outcome: 'not_found' };
      },
    },
  } as unknown as FastifyInstance;
  return { server, calls };
}

function mailer() {
  const sendUncounted = vi.fn();
  return {
    mailer: { sendUncounted } as unknown as EngineMailer,
    sendUncounted,
  };
}

const request = {
  id: 'req-670',
  log: { error: vi.fn() },
} as unknown as FastifyRequest;

/** The account's own contact address. */
const contactAddress = async () => EMAIL;

describe('linkUpstreamIdentity (#670)', () => {
  beforeEach(() => {
    vi.mocked(emitUserEvent).mockClear();
  });

  it('joins the account it is given and finds the identity by provider type and subject alone, reading no address to do so', async () => {
    const { server, calls } = recordingServer({
      'userCredentials.lockUser': async () => true,
      'users.findById': async (_realm: string, id: string) => ({
        id,
        enabled: true,
        notValidBefore: null,
      }),
      'userCredentials.findByRealmProviderSub': async () => undefined,
      'userCredentials.findAllByUserIdAndType': async () => [],
      'userCredentials.create': async (data: Record<string, unknown>) => ({
        id: 'cred-upstream',
        ...data,
      }),
      'users.ownContactAddress': contactAddress,
    });
    const { mailer: notices, sendUncounted } = mailer();

    const result = await linkUpstreamIdentity(server, request, {
      realm: REALM,
      userId: OWNER,
      identity: IDENTITY,
      providerName: 'Corp',
      clientId: 'portal',
      mailer: notices,
    });

    expect(result).toEqual({
      kind: 'linked',
      credentialId: 'cred-upstream',
      created: true,
    });
    expect(calls).toEqual([
      // What the provider trusts, held before any row is locked (#714).
      {
        name: 'realmUpstreamProviders.lockTrust',
        args: [REALM_ID, 'oidc_corp', 'use', TX],
      },
      {
        name: 'realmUpstreamProviders.find',
        args: [REALM_ID, 'oidc_corp', TX],
      },
      { name: 'userCredentials.lockUser', args: [REALM_ID, OWNER, TX] },
      { name: 'users.findById', args: [REALM_ID, OWNER, TX] },
      {
        name: 'userCredentials.findByRealmProviderSub',
        args: [REALM_ID, 'oidc_corp', 'corp-user-1', TX],
      },
      {
        name: 'userCredentials.findAllByUserIdAndType',
        args: [OWNER, 'oidc_corp', TX],
      },
      {
        name: 'userCredentials.create',
        args: [
          {
            userId: OWNER,
            realmId: REALM_ID,
            providerType: 'oidc_corp',
            externalSub: 'corp-user-1',
            credentialData: {
              kind: 'upstream',
              iss: 'https://idp.example',
              verified: true,
            },
          },
          TX,
        ],
      },
      // The notice, once the link is made: the owner's own address, by the owner's id.
      { name: 'users.ownContactAddress', args: [REALM_ID, OWNER] },
    ]);
    expect(calls.some((call) => call.name.startsWith('userAttributes.'))).toBe(
      false
    );
    expect(JSON.stringify(calls.slice(0, -1))).not.toContain('@');
    expect(sendUncounted).toHaveBeenCalledWith(REALM, EMAIL, {
      template: 'upstream_linked',
      providerName: 'Corp',
    });
    expect(vi.mocked(emitUserEvent)).toHaveBeenCalledWith(
      request,
      'urn:qauth:event:user.upstream_linked:v1-rc.0',
      { provider: 'oidc_corp', credentialId: 'cred-upstream' },
      expect.objectContaining({
        tx: TX,
        realmId: REALM_ID,
        userId: OWNER,
        actor: 'user',
      })
    );
  });

  it.each([
    [
      'an address the provider verified',
      { labelVerified: true },
      'a…@example.com',
    ],
    ['any other', {}, 'a…'],
  ])(
    'names the account at the provider in the notice, shortened: %s',
    async (_, how, account) => {
      const { server } = recordingServer({
        'userCredentials.lockUser': async () => true,
        'users.findById': async (_realm: string, id: string) => ({
          id,
          enabled: true,
          notValidBefore: null,
        }),
        'userCredentials.findByRealmProviderSub': async () => undefined,
        'userCredentials.findAllByUserIdAndType': async () => [],
        'userCredentials.create': async (data: Record<string, unknown>) => ({
          id: 'cred-upstream',
          ...data,
        }),
        'users.ownContactAddress': contactAddress,
      });
      const { mailer: notices, sendUncounted } = mailer();
      await linkUpstreamIdentity(server, request, {
        realm: REALM,
        userId: OWNER,
        identity: { ...IDENTITY, label: 'ada.byron@example.com', ...how },
        providerName: 'Corp',
        clientId: 'portal',
        mailer: notices,
      });
      expect(sendUncounted).toHaveBeenCalledWith(REALM, EMAIL, {
        template: 'upstream_linked',
        providerName: 'Corp',
        account,
      });
    }
  );

  /** The answers a refused link differs in, by what it is refused for. */
  type Answers = Record<string, (...args: never[]) => unknown>;
  const refusals: readonly (readonly [string, Answers, string])[] = [
    [
      'an identity another account holds',
      {
        'userCredentials.findByRealmProviderSub': async () => ({
          id: 'cred-held',
          userId: OTHER,
        }),
      },
      'already_linked',
    ],
    [
      'a second identity of the provider for the account',
      {
        'userCredentials.findByRealmProviderSub': async () => undefined,
        'userCredentials.findAllByUserIdAndType': async () => [
          { id: 'cred-earlier' },
        ],
      },
      'provider_linked',
    ],
    [
      'an identity another account took between the read and the insert',
      {
        'userCredentials.findByRealmProviderSub': async () => undefined,
        'userCredentials.findAllByUserIdAndType': async () => [],
        'userCredentials.create': async () => {
          throw new UniqueConstraintError(
            'user_credentials_realm_provider_sub_unique'
          );
        },
      },
      'already_linked',
    ],
    [
      'a disabled account',
      {
        'users.findById': async (_realm: string, id: string) => ({
          id,
          enabled: false,
          notValidBefore: Date.now(),
        }),
      },
      'account_unavailable',
    ],
  ];

  it.each(refusals)(
    'refuses %s, records it, and mails nobody',
    async (_label, answers, reason) => {
      const { server, calls } = recordingServer({
        'userCredentials.lockUser': async () => true,
        'users.findById': async (_realm: string, id: string) => ({
          id,
          enabled: true,
          notValidBefore: null,
        }),
        ...answers,
      });
      const { mailer: notices, sendUncounted } = mailer();

      const result = await linkUpstreamIdentity(server, request, {
        realm: REALM,
        userId: OWNER,
        identity: IDENTITY,
        providerName: 'Corp',
        clientId: 'portal',
        mailer: notices,
      });

      expect(result).toEqual({ kind: 'refused', reason });
      expect(sendUncounted).not.toHaveBeenCalled();
      expect(
        calls.some((call) => call.name === 'users.ownContactAddress')
      ).toBe(false);
      expect(vi.mocked(emitUserEvent)).toHaveBeenCalledWith(
        request,
        'urn:qauth:event:user.upstream_link_failed:v1-rc.0',
        { provider: 'oidc_corp', reason },
        expect.objectContaining({ realmId: REALM_ID, userId: OWNER })
      );
    }
  );

  it.each([
    [
      'the provider trusts another key set since it proved the identity (#714)',
      {
        ...PROVIDER_ROW,
        config: {
          issuer: 'https://idp.example',
          endpoints: {
            jwks: 'https://a.example/jwks',
            token: 'https://a.example/token',
          },
        },
      },
    ],
    [
      'the provider was deleted and created again (#714)',
      { ...PROVIDER_ROW, id: 'provider-2' },
    ],
    ['the provider was turned off (#714)', { ...PROVIDER_ROW, enabled: false }],
    ['the provider was deleted (#714)', undefined],
  ])('attaches nothing once %s', async (_change, row) => {
    const { server, calls } = recordingServer({
      'realmUpstreamProviders.find': async () => row,
    });
    const { mailer: notices, sendUncounted } = mailer();

    expect(
      await linkUpstreamIdentity(server, request, {
        realm: REALM,
        userId: OWNER,
        identity: { ...IDENTITY, trust: upstreamProviderTrustOf(PROVIDER_ROW) },
        providerName: 'Corp',
        clientId: 'portal',
        mailer: notices,
      })
    ).toEqual({ kind: 'refused', reason: 'account_unavailable' });

    expect(calls.some((call) => call.name.startsWith('userCredentials.'))).toBe(
      false
    );
    expect(sendUncounted).not.toHaveBeenCalled();
  });

  it('links an account that was disabled once and enabled again, since its sign-in just proved it', async () => {
    const { server } = recordingServer({
      'userCredentials.lockUser': async () => true,
      'users.findById': async (_realm: string, id: string) => ({
        id,
        enabled: true,
        notValidBefore: Date.now() - 60_000,
      }),
      'userCredentials.findByRealmProviderSub': async () => undefined,
      'userCredentials.findAllByUserIdAndType': async () => [],
      'userCredentials.create': async () => ({ id: 'cred-upstream' }),
      'users.ownContactAddress': contactAddress,
    });

    const result = await linkUpstreamIdentity(server, request, {
      realm: REALM,
      userId: OWNER,
      identity: IDENTITY,
      providerName: 'Corp',
      clientId: null,
      mailer: mailer().mailer,
    });

    expect(result).toEqual({
      kind: 'linked',
      credentialId: 'cred-upstream',
      created: true,
    });
  });

  it('attaches nothing once the realm allows no upstream sign-in (#1504)', async () => {
    const { server, calls } = recordingServer({
      'userCredentials.lockUser': async () => true,
      'users.findById': async () => ({ id: OWNER, enabled: true }),
    });
    server.signInPolicy = testSignInPolicy({
      methods: ['password', 'passkey'],
    });
    const { mailer: notices, sendUncounted } = mailer();

    expect(
      await linkUpstreamIdentity(server, request, {
        realm: REALM,
        userId: OWNER,
        identity: IDENTITY,
        providerName: 'Corp',
        clientId: 'portal',
        mailer: notices,
      })
    ).toEqual({ kind: 'refused', reason: 'account_unavailable' });

    expect(calls.some((call) => call.name === 'userCredentials.create')).toBe(
      false
    );
    expect(sendUncounted).not.toHaveBeenCalled();
  });

  it('answers linked, with nothing written or mailed, when the account already holds the identity', async () => {
    const { server, calls } = recordingServer({
      'userCredentials.lockUser': async () => true,
      'users.findById': async (_realm: string, id: string) => ({
        id,
        enabled: true,
        notValidBefore: null,
      }),
      'userCredentials.findByRealmProviderSub': async () => ({
        id: 'cred-held',
        userId: OWNER,
      }),
    });
    const { mailer: notices, sendUncounted } = mailer();

    const result = await linkUpstreamIdentity(server, request, {
      realm: REALM,
      userId: OWNER,
      identity: IDENTITY,
      providerName: 'Corp',
      clientId: 'portal',
      mailer: notices,
    });

    expect(result).toEqual({
      kind: 'linked',
      credentialId: 'cred-held',
      created: false,
    });
    expect(calls.some((call) => call.name === 'userCredentials.create')).toBe(
      false
    );
    expect(sendUncounted).not.toHaveBeenCalled();
    expect(vi.mocked(emitUserEvent)).not.toHaveBeenCalled();
  });
});

describe('upstreamAccountLabel (#1507)', () => {
  /** The attributes a provider gave, as the sign-in holds them. */
  const given = (values: Record<string, string>) =>
    Object.entries(values).map(([attrKey, attrValue]) => ({
      attrKey,
      attrValue,
    }));
  it('is the address at the provider, else the username, else the name', () => {
    const all = given({
      name: 'Ada Lovelace',
      preferred_username: 'ada',
      email: 'ada@corp.example',
    });
    expect(upstreamAccountLabel(all)).toEqual({ label: 'ada@corp.example' });
    expect(
      upstreamAccountLabel(
        given({ preferred_username: 'ada', name: 'Ada Lovelace' })
      )
    ).toEqual({
      label: 'ada',
    });
    expect(upstreamAccountLabel(given({ name: 'Ada Lovelace' }))).toEqual({
      label: 'Ada Lovelace',
    });
  });

  it('is absent when the provider said nothing a page can show: never the subject', () => {
    expect(upstreamAccountLabel(given({}))).toEqual({});
    expect(
      upstreamAccountLabel(given({ email: '', name: 'a'.repeat(255) }))
    ).toEqual({});
    // A control character or a direction override is no display text.
    expect(upstreamAccountLabel(given({ name: 'Ada\u202egnp.exe' }))).toEqual(
      {}
    );
    expect(
      upstreamAccountLabel(
        given({ email: 'a\u0000b@corp.example', name: 'Ada' })
      )
    ).toEqual({
      label: 'Ada',
    });
  });
});

/**
 * What the provider's claim mappers gave the sign-in (#713) is written to
 * the account the identity joined, once it did: a refused link writes
 * nothing to it.
 */
describe('finishHeldUpstreamLink, the mapped attributes (#713)', () => {
  const field = (name: string) => ({
    name,
    label: name,
    help: null,
    type: 'text',
    required: false,
    editor: 'user',
    validators: [],
  });
  const free = {
    'userCredentials.lockUser': async () => true,
    'users.findById': async (_realm: string, id: string) => ({
      id,
      enabled: true,
    }),
    'userCredentials.findByRealmProviderSub': async (): Promise<unknown> =>
      undefined,
    'userCredentials.findAllByUserIdAndType': async () => [],
    'userCredentials.create': async () => ({ id: 'cred-upstream' }),
    'users.ownContactAddress': async () => null,
    'userAttributes.upsertMany': async (): Promise<unknown> => [],
  };

  function finish(
    answers: Record<string, (...args: never[]) => unknown>,
    mapped?: readonly { readonly attribute: string; readonly value: string }[]
  ) {
    const { server, calls } = recordingServer(answers);
    const error = vi.fn();
    const outcome = finishHeldUpstreamLink(
      {
        ...server,
        policyStore: {
          get: async () => ({
            policies: { userProfile: { fields: [field('department')] } },
          }),
        },
      } as unknown as Parameters<typeof finishHeldUpstreamLink>[0],
      { id: 'req-713', log: { error } } as unknown as FastifyRequest,
      {
        realm: REALM as never,
        link: {
          state: 'signing_in',
          name: 'Corp',
          ...IDENTITY,
          ...(mapped === undefined ? {} : { mapped: [...mapped] }),
        },
        transaction: { userId: OWNER },
        clientId: 'portal',
        mailer: mailer().mailer,
      }
    );
    const written = () =>
      calls.filter((call) => call.name === 'userAttributes.upsertMany');
    return { outcome, calls, written, error };
  }

  const MAPPED = [
    { attribute: 'department', value: 'Research' },
    // Left the realm's profile schema since the provider answered.
    { attribute: 'nickname', value: 'Grace' },
  ];

  it('writes them to the account the identity joined, those the profile schema still takes', async () => {
    const { outcome, calls, written } = finish(free, MAPPED);
    await expect(outcome).resolves.toEqual({ kind: 'linked' });
    expect(written()).toEqual([
      {
        name: 'userAttributes.upsertMany',
        args: [
          OWNER,
          [
            {
              source: 'oidc_corp',
              attrKey: 'department',
              attrValue: 'Research',
              verified: false,
              expiresAt: null,
              provenance: null,
            },
          ],
          // Outside a transaction: the link is committed.
          undefined,
        ],
      },
    ]);
    // After the credential: the account was found by its sign-in alone.
    expect(calls.at(-1)?.name).toBe('userAttributes.upsertMany');
  });

  it('writes nothing where the link is refused, or where the mappers gave nothing', async () => {
    const taken = finish(
      {
        ...free,
        'userCredentials.findByRealmProviderSub': async () => ({
          id: 'c',
          userId: OTHER,
        }),
      },
      MAPPED
    );
    await expect(taken.outcome).resolves.toMatchObject({ kind: 'refused' });
    expect(taken.written()).toEqual([]);

    const none = finish(free);
    await expect(none.outcome).resolves.toEqual({ kind: 'linked' });
    expect(none.written()).toEqual([]);
  });

  it('keeps the link where they cannot be written, and logs it', async () => {
    const { outcome, error } = finish(
      {
        ...free,
        'userAttributes.upsertMany': async () => {
          throw new Error('no database');
        },
      },
      MAPPED
    );
    await expect(outcome).resolves.toEqual({ kind: 'linked' });
    expect(error).toHaveBeenCalledOnce();
  });
});

describe('unlinkUpstreamIdentity (#670)', () => {
  const upstream = {
    id: 'cred-upstream',
    userId: OWNER,
    realmId: REALM_ID,
    providerType: 'oidc_corp',
    externalSub: 'corp-user-1',
    credentialData: {
      kind: 'upstream',
      iss: 'https://idp.example',
      verified: true,
    },
  };
  const password = {
    id: 'cred-password',
    userId: OWNER,
    realmId: REALM_ID,
    providerType: 'password',
    externalSub: EMAIL,
    credentialData: { hash: '$argon2id$...' },
  };
  const totp = {
    id: 'cred-totp',
    userId: OWNER,
    realmId: REALM_ID,
    providerType: 'totp',
    externalSub: OWNER,
    credentialData: { secret: 'sealed', last_step: 0 },
  };

  beforeEach(() => {
    vi.mocked(emitUserEvent).mockClear();
  });

  function unlink(
    server: FastifyInstance,
    credentialId: string,
    notices: EngineMailer
  ) {
    return unlinkUpstreamIdentity(server, request, {
      realm: REALM,
      userId: OWNER,
      credentialId,
      exceptSid: 'the-callers-session',
      mailer: notices,
    });
  }

  /** What the endings of a removal read and write, with nothing to end. */
  const endings = {
    'authorizationCodes.invalidateForUserAndUpstream': async () => 0,
    'refreshTokens.revokeAllForUserAndUpstream': async () => 0,
    'sessions.listActiveForUser': async () => [],
  };

  it('removes the identity under the lock, records it with the delete, and tells the owner', async () => {
    const { server, calls } = recordingServer({
      'userCredentials.lockUser': async () => true,
      'userCredentials.findAllByUserId': async () => [password, upstream],
      'userCredentials.deleteById': async () => upstream,
      'users.ownContactAddress': contactAddress,
      ...endings,
      'sessions.listActiveForUser': async () => [
        { id: 'through-it', upstream: 'oidc_corp' },
        { id: 'the-callers-session', upstream: 'oidc_corp' },
        { id: 'by-password', upstream: null },
        { id: 'through-another', upstream: 'oidc_other' },
      ],
    });
    const { mailer: notices, sendUncounted } = mailer();

    expect(await unlink(server, upstream.id, notices)).toEqual({
      kind: 'unlinked',
    });

    expect(calls.map((call) => call.name)).toEqual([
      'userCredentials.lockUser',
      'userCredentials.findAllByUserId',
      'userCredentials.deleteById',
      'authorizationCodes.invalidateForUserAndUpstream',
      'refreshTokens.revokeAllForUserAndUpstream',
      // In the removal's transaction, and after it.
      'cutoff',
      'cutoff',
      'sessions.listActiveForUser',
      'session',
      'authorizationCodes.invalidateForUserAndUpstream',
      'refreshTokens.revokeAllForUserAndUpstream',
      'users.ownContactAddress',
    ]);
    expect(calls[2]?.args).toEqual([REALM_ID, upstream.id, TX]);
    expect(calls[3]?.args).toEqual([OWNER, 'oidc_corp', TX]);
    expect(calls[8]?.args).toEqual([
      {
        realmId: REALM_ID,
        sid: 'through-it',
        reason: 'reset',
        userId: OWNER,
        actor: { type: 'user', id: OWNER },
      },
    ]);
    expect(vi.mocked(emitUserEvent)).toHaveBeenCalledWith(
      request,
      'urn:qauth:event:user.upstream_unlinked:v1-rc.0',
      { provider: 'oidc_corp', credentialId: upstream.id },
      expect.objectContaining({
        tx: TX,
        realmId: REALM_ID,
        userId: OWNER,
        actor: 'user',
      })
    );
    expect(sendUncounted).toHaveBeenCalledWith(REALM, EMAIL, {
      template: 'upstream_unlinked',
      providerName: 'Corp',
    });
  });

  it('refuses the last way to sign in, an authenticator app notwithstanding, and deletes nothing', async () => {
    const { server, calls } = recordingServer({
      'userCredentials.lockUser': async () => true,
      'userCredentials.findAllByUserId': async () => [upstream, totp],
    });
    const { mailer: notices, sendUncounted } = mailer();

    expect(await unlink(server, upstream.id, notices)).toEqual({
      kind: 'last_credential',
    });

    expect(
      calls.some((call) => call.name === 'userCredentials.deleteById')
    ).toBe(false);
    expect(vi.mocked(emitUserEvent)).not.toHaveBeenCalled();
    expect(sendUncounted).not.toHaveBeenCalled();
  });

  it('counts no enterprise ID-JAG subject’s link as a way in (#432)', async () => {
    const enterprise = {
      ...upstream,
      id: 'cred-enterprise',
      providerType: 'oidc_https://idp.example.com',
      externalSub: 'employee-1',
      credentialData: { kind: 'id_jag' },
    };
    const { server, calls } = recordingServer({
      'userCredentials.lockUser': async () => true,
      'userCredentials.findAllByUserId': async () => [upstream, enterprise],
    });

    expect(await unlink(server, upstream.id, mailer().mailer)).toEqual({
      kind: 'last_credential',
    });
    expect(
      calls.some((call) => call.name === 'userCredentials.deleteById')
    ).toBe(false);
  });

  it('counts neither a marked credential nor the identity of a provider switched off as a way in (#844)', async () => {
    const gone = {
      ...upstream,
      id: 'cred-gone',
      providerType: 'oidc_gone',
      externalSub: 'gone-1',
    };
    const marked = { ...password, disabledAt: 1_700_000_000_000 };
    const { server, calls } = recordingServer({
      'userCredentials.lockUser': async () => true,
      'userCredentials.findAllByUserId': async () => [
        upstream,
        gone,
        marked,
        totp,
      ],
    });

    expect(await unlink(server, upstream.id, mailer().mailer)).toEqual({
      kind: 'last_credential',
    });
    expect(
      calls.some((call) => call.name === 'userCredentials.deleteById')
    ).toBe(false);

    // The identity of a provider that is on is one: the other may go.
    const kept = recordingServer({
      'userCredentials.lockUser': async () => true,
      'userCredentials.findAllByUserId': async () => [upstream, gone],
      'userCredentials.deleteById': async () => gone,
      'users.ownContactAddress': async () => null,
      ...endings,
    });
    expect(await unlink(kept.server, gone.id, mailer().mailer)).toEqual({
      kind: 'unlinked',
    });
  });

  it.each([
    ['a credential that is no upstream identity (the password)', password.id],
    ['an id the account does not hold', 'cred-elsewhere'],
  ])('answers not_found for %s', async (_label, credentialId) => {
    const { server, calls } = recordingServer({
      'userCredentials.lockUser': async () => true,
      'userCredentials.findAllByUserId': async () => [password, upstream],
    });

    expect(await unlink(server, credentialId, mailer().mailer)).toEqual({
      kind: 'not_found',
    });
    expect(
      calls.some((call) => call.name === 'userCredentials.deleteById')
    ).toBe(false);
  });

  it('answers not_found for an account that is gone', async () => {
    const { server } = recordingServer({
      'userCredentials.lockUser': async () => false,
    });

    expect(await unlink(server, upstream.id, mailer().mailer)).toEqual({
      kind: 'not_found',
    });
  });
});

describe('shortenedAccount', () => {
  it.each([
    ['ada@example.com', 'a…@example.com'],
    ['a@example.com', 'a…@example.com'],
    // Whatever the provider says it verified, only a domain is shown after the `@`.
    ['Ali @ Acme, Ankara office', 'A…'],
    ['x@ verify at https://evil.example', 'x…'],
    ['x@evil.example/verify', 'x…'],
    ['@handle', '@…'],
    ['😀smile@example.com', '😀…@example.com'],
  ])('shows the verified address %j as %j', (label, account) => {
    expect(shortenedAccount(label, true)).toEqual({ account });
  });

  it.each([
    ['ada@example.com', 'a…'],
    ['Grace Hopper', 'G…'],
    ['😀smile@example.com', '😀…'],
  ])(
    'shows no domain of %j, which the provider did not verify: %j',
    (label, account) => {
      expect(shortenedAccount(label, false)).toEqual({ account });
    }
  );

  it('shows nothing for an identity with no label', () => {
    expect(shortenedAccount(undefined, false)).toEqual({});
  });

  it('never grows past what the page and the notice take', () => {
    expect(shortenedAccount(`a@${'x'.repeat(248)}.com`, true)).toEqual({});
  });
});

describe('labelsVerifiedAddress', () => {
  const attribute = (
    attrKey: string,
    attrValue: string,
    verified: boolean
  ) => ({
    attrKey,
    attrValue,
    verified,
  });

  it.each([
    ['a verified email', [attribute('email', 'ada@example.com', true)], true],
    [
      'an email the provider did not verify',
      [attribute('email', 'ada@example.com', false)],
      false,
    ],
    [
      'a user name shaped as an address',
      [attribute('preferred_username', 'a@example.com', true)],
      false,
    ],
    [
      'a user name beside an email no label can show',
      [
        attribute('email', 'a\u202e@example.com', true),
        attribute('preferred_username', 'a@example.com', true),
      ],
      false,
    ],
    ['no attribute', [], false],
  ])('says of %s: %j', (_, attributes, verified) => {
    expect(labelsVerifiedAddress(attributes)).toBe(verified);
  });
});
