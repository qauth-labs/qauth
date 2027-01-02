import { randomBytes, randomUUID } from 'node:crypto';

import * as contract from '@qauth-labs/shared-account-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import {
  flowWalks,
  type WalkEvent,
} from '@qauth-labs/shared-testing/flow-walk';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import { signTestAccessToken } from '../testing/access-tokens';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  registerPasswordAccount,
  signedInSession,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { before, failOnce } from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';

/**
 * The walks of `account.delete-own-account` (#692), `account.unlink-upstream` (#670) and
 * `account.unlink-wallet` (#1507): one operation of the account API each, on the real server with Postgres
 * and Redis, called with a token as the code exchange mints it. What a removal ends and records is checked
 * by account-deletion, upstream-link and wallet-federation.integration.test.ts.
 */

const deletion = flowWalks('account/delete-own-account');
const unlinks = [
  {
    flow: flowWalks('account/unlink-upstream'),
    path: 'linked-accounts',
    missing: 'not_found.linked_account',
    credential: {
      providerType: 'oidc_acme',
      credentialData: {
        kind: 'upstream',
        iss: 'https://idp.acme.example',
        verified: true,
      },
    },
  },
  {
    flow: flowWalks('account/unlink-wallet'),
    path: 'wallets',
    missing: 'not_found.wallet',
    credential: {
      providerType: 'wallet',
      credentialData: {
        credential_format: 'dc+sd-jwt',
        credential_type: 'https://credentials.example.com/identity',
        issuer: 'https://issuer.example.com',
        wallet_binding: 'binding',
        subject_resolution: 'asserted',
        enrolled_at: 1,
      },
    },
  },
] as const;

type Given = Readonly<Record<string, string>>;
type Fault = { readonly failed: () => boolean };

/** What the token of a walk says of its sign-in. */
interface SignIn {
  readonly secondsAgo?: number;
  readonly amr?: readonly string[];
  readonly act?: { readonly sub: string };
}

/** What the guard of every operation refuses, before the operation runs. */
const GUARDED: readonly {
  readonly given: Given;
  readonly ends: string;
  readonly signIn: SignIn;
}[] = [
  {
    given: { token: 'delegated' },
    ends: 'delegated_token_refused.act_chain',
    signIn: { act: { sub: 'support-agent' } },
  },
  {
    given: { signIn: 'stale' },
    ends: 'insufficient_user_authentication.too_old',
    signIn: { secondsAgo: 600 },
  },
  {
    given: { factor: 'weaker' },
    ends: 'insufficient_user_authentication.strongest_factor',
    signIn: { amr: ['otp'] },
  },
];

// outside replay: a token of each kind, and what a store or another request does at one moment
describe('the account API’s guarded operations, on the real server', () => {
  let infra: E2eInfrastructure | undefined;
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let realmId: string;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    server = await bootAuthServer(
      baseEnvironment(infra, await generateJwtPem())
    );
    app = server.app;
    realmId = defined(
      await app.repositories.realms.findByName(E2E_REALM_NAME)
    ).id;
  }, 240_000);

  afterAll(async () => {
    await server?.close();
    await infra?.teardown();
  });

  beforeEach((context) => {
    if (server === undefined) context.skip();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  const person = () =>
    registerPasswordAccount(app, `operations-${randomUUID()}@example.test`);

  /** A token of the account's sign-in, and the browser session it names. */
  async function signedIn(
    userId: string,
    { secondsAgo = 5, amr = ['pwd'], act }: SignIn = {}
  ): Promise<{ readonly bearer: string; readonly sid: string }> {
    const authTime = (Math.floor(Date.now() / 1000) - secondsAgo) * 1000;
    const sid = await signedInSession(app, realmId, userId, { authTime, amr });
    const bearer = await signTestAccessToken(
      app,
      { id: realmId },
      {
        sub: userId,
        clientId: 'account-console',
        aud: contract.ACCOUNT_API_AUDIENCE,
        scope: 'qauth:account:read qauth:account:write',
        authTime,
        amr,
        ...{ sid, ...(act === undefined ? {} : { act }) },
      }
    );
    return { bearer, sid };
  }

  const endSession = (sid: string) =>
    app.repositories.sessions.revoke(realmId, sid, 'sign_out');

  const credentialsOf = async (userId: string) =>
    (
      await app.dbPool.query<{ id: string }>(
        'SELECT id FROM user_credentials WHERE user_id = $1',
        [userId]
      )
    ).rows.map(({ id }) => id);

  /** An authenticator app: a factor a sign-in proves, and no way in on its own. */
  async function bindAuthenticatorApp(userId: string): Promise<void> {
    const { totpSecretContext } = await import('./helpers/totp-sign-in');
    const bound = await app.repositories.userCredentials.upsertTotp({
      realmId,
      userId,
      credentialData: {
        secret: await app.signer.encrypt('api', {
          realmId,
          plaintext: new Uint8Array(randomBytes(20)),
          context: totpSecretContext(realmId, userId),
        }),
        last_step: 0,
      },
      at: Date.now(),
    });
    expect(bound).toBeDefined();
  }

  /**
   * The walks every operation shares: what its guard refuses, and the stores the guard reads. `call` makes
   * the request for a new person, and holds that nothing of theirs is gone.
   */
  async function guards(
    reaches: (
      given: Given,
      ends: string,
      run: () => Promise<LightMyRequestResponse>,
      events?: readonly WalkEvent[]
    ) => Promise<void>,
    request: string,
    call: (
      signIn: SignIn,
      meanwhile?: (sid: string) => unknown
    ) => Promise<LightMyRequestResponse>
  ): Promise<void> {
    for (const { given, ends, signIn } of GUARDED)
      await reaches(given, ends, () => call(signIn));
    await reaches(
      { session: 'ended' },
      'insufficient_user_authentication.session_ended',
      () => call({}, endSession)
    );
    const { sessions, userCredentials } = app.repositories;
    for (const [passed, fails] of [
      [[], () => failOnce(sessions, 'findById')],
      [['DONE'], () => failOnce(userCredentials, 'findAllByUserId')],
    ] as const) {
      let fault: Fault | undefined;
      await reaches(
        {},
        'service_unavailable.factors',
        () =>
          call({}, () => {
            fault = fails();
          }),
        [request, ...passed, 'FAIL.unavailable']
      );
      expect(fault?.failed()).toBe(true);
    }
  }

  // --- The deletion -----------------------------------------------------------------------------------

  describe(deletion.id, () => {
    const reaches = (
      given: Given,
      ends: string,
      run: () => Promise<LightMyRequestResponse>,
      events: readonly WalkEvent[] = ['DELETE']
    ) =>
      deletion.walk({ given, events, ends }, async () =>
        httpAnswer(await run())
      );

    const exists = async (userId: string) =>
      (await app.repositories.users.findById(realmId, userId)) !== undefined;

    const remove = (
      bearer: string,
      body: unknown = { confirmation: contract.DELETION_CONFIRMATION }
    ) =>
      app.inject({
        method: 'POST',
        url: `${contract.ACCOUNT_API_PREFIX}/deletion`,
        headers: {
          authorization: `Bearer ${bearer}`,
          'content-type': 'application/json',
        },
        payload: JSON.stringify(body),
      });

    /** A deletion that is refused: the account is still there. */
    async function refused(
      signIn: SignIn = {},
      meanwhile?: (sid: string, userId: string) => unknown,
      body?: unknown
    ): Promise<LightMyRequestResponse> {
      const userId = await person();
      const { bearer, sid } = await signedIn(userId, signIn);
      await meanwhile?.(sid, userId);
      const response = await remove(bearer, body);
      expect(await exists(userId)).toBe(true);
      return response;
    }

    it('deletes the account, and tells its address when it has one', async () => {
      const mailed = vi.spyOn(app.emailService, 'sendEngineMail');
      await reaches({ address: 'set' }, 'deleted', async () => {
        const userId = await person();
        const response = await remove((await signedIn(userId)).bearer);
        expect(await exists(userId)).toBe(false);
        await expect
          .poll(() => mailed.mock.calls.map(([, , mail]) => mail.template))
          .toEqual(['account_deleted']);
        return response;
      });
      mailed.mockClear();
      await reaches({ address: 'none' }, 'deleted', async () => {
        const { id: userId } = await app.repositories.users.create(
          { realmId },
          {
            providerType: 'webauthn',
            externalSub: `b3BlcmF0aW9ucw${randomUUID()}`,
            credentialData: {
              public_key: 'pQECAyYgASFYIK_voW-Xypst',
              algorithm: -7,
              sign_count: 0,
              transports: ['internal'],
              backup_eligible: true,
              backed_up: true,
              aaguid: '00000000-0000-0000-0000-000000000000',
              rp_id: 'auth.example.com',
              user_handle: `dXNlci1oYW5kbGU${randomUUID()}`,
              nickname: null,
              created_at: Date.now(),
              last_used_at: null,
              sign_counter_regressed_at: null,
            },
          }
        );
        const { bearer } = await signedIn(userId, { amr: ['pop', 'mfa'] });
        const response = await remove(bearer);
        expect(await exists(userId)).toBe(false);
        expect(mailed).not.toHaveBeenCalled();
        return response;
      });
    });

    it('deletes nothing for a token that may not', () =>
      guards(reaches, 'DELETE', refused));

    it('deletes nothing unconfirmed, or where the realm or the account is an admin’s', async () => {
      await reaches(
        { confirmation: 'missing' },
        'validation_error.confirmation',
        () => refused({}, undefined, { confirmation: 'yes' })
      );
      await reaches(
        { account: 'administrator' },
        'conflict.only_an_admin',
        () =>
          refused({}, (_sid, userId) =>
            app.dbPool.query(
              `INSERT INTO admin_grants (user_id, built_in_role, target_realm_id) VALUES ($1, 'viewer', $2)`,
              [userId, realmId]
            )
          )
      );
      await reaches(
        { account: 'activeAgentOwner' },
        'active_agents.to_deactivate',
        () =>
          refused({}, (_sid, userId) =>
            app.repositories.agents.create(realmId, {
              handle: `bot-${randomUUID().slice(0, 8)}`,
              displayName: 'Release bot',
              ownerUserId: userId,
            })
          )
      );
      const allow = async (allowSelfDeletion: boolean) => {
        const { version } = defined(await app.policyStore.get(realmId));
        await app.policyStore.update(
          realmId,
          { accounts: { allowSelfDeletion } },
          { expectedVersion: version }
        );
        app.realmHostCache.clear();
      };
      await allow(false);
      try {
        await reaches(
          { selfDeletion: 'off' },
          'disabled_by_realm.self_deletion',
          () => refused()
        );
      } finally {
        await allow(true);
      }
    });

    it('decides under the account’s lock', async () => {
      const { users } = app.repositories;
      await reaches(
        { session: 'endedMeanwhile' },
        'insufficient_user_authentication.session_ended',
        () =>
          refused({}, (sid) =>
            before(users, 'lockForDeletion', () => endSession(sid))
          )
      );
      await reaches(
        { account: 'gone' },
        'unauthorized.account_gone',
        async () => {
          const userId = await person();
          const { bearer } = await signedIn(userId);
          const other = await signedIn(userId);
          let first: LightMyRequestResponse | undefined;
          before(users, 'lockForDeletion', async () => {
            first = await remove(other.bearer);
          });
          const response = await remove(bearer);
          expect(first?.statusCode, first?.body).toBe(204);
          return response;
        }
      );
      let fault: Fault | undefined;
      await reaches(
        {},
        'server_error.store',
        () =>
          refused({}, () => {
            fault = failOnce(users, 'deleteOwnAccount');
          }),
        ['DELETE', 'DONE', 'DONE', 'FAIL.server']
      );
      expect(fault?.failed()).toBe(true);
    });
  });

  // --- The unlinks ------------------------------------------------------------------------------------

  describe.each(unlinks)('$flow.id', ({ flow, path, missing, credential }) => {
    const reaches = (
      given: Given,
      ends: string,
      run: () => Promise<LightMyRequestResponse>,
      events: readonly WalkEvent[] = ['UNLINK']
    ) =>
      flow.walk({ given, events, ends }, async () => httpAnswer(await run()));

    const identity = () => ({
      ...credential,
      externalSub: `linked-${randomUUID()}`,
    });
    const link = async (userId: string) =>
      (
        await app.repositories.userCredentials.create({
          userId,
          realmId,
          ...identity(),
        })
      ).id;
    const unlink = (bearer: string, id: string) =>
      app.inject({
        method: 'DELETE',
        url: `${contract.ACCOUNT_API_PREFIX}/${path}/${id}`,
        headers: { authorization: `Bearer ${bearer}` },
      });

    /** An unlink that is refused: the credential is still there. */
    async function refused(
      signIn: SignIn = {},
      meanwhile?: (sid: string) => unknown
    ): Promise<LightMyRequestResponse> {
      const userId = await person();
      const id = await link(userId);
      const { bearer, sid } = await signedIn(userId, signIn);
      await meanwhile?.(sid);
      const response = await unlink(bearer, id);
      expect(await credentialsOf(userId)).toContain(id);
      return response;
    }

    it('takes the credential off the account', () =>
      reaches({}, 'unlinked', async () => {
        const userId = await person();
        const id = await link(userId);
        const response = await unlink((await signedIn(userId)).bearer, id);
        expect(await credentialsOf(userId)).not.toContain(id);
        return response;
      }));

    it('takes nothing for a token that may not', () =>
      guards(reaches, 'UNLINK', refused));

    it('takes no credential of another account', () =>
      reaches({ target: 'missing' }, missing, async () => {
        const other = await person();
        const theirs = await link(other);
        const response = await unlink(
          (await signedIn(await person())).bearer,
          theirs
        );
        expect(await credentialsOf(other)).toContain(theirs);
        return response;
      }));

    it('leaves the last way to sign in', () =>
      reaches({ otherWayIn: 'none' }, 'last_credential', async () => {
        const { id: userId, primaryCredential } =
          await app.repositories.users.create({ realmId }, identity());
        const { id } = primaryCredential;
        await bindAuthenticatorApp(userId);
        const { bearer } = await signedIn(userId, { amr: ['otp', 'mfa'] });
        const response = await unlink(bearer, id);
        expect(await credentialsOf(userId)).toContain(id);
        return response;
      }));

    it('takes nothing while the database fails', () =>
      reaches(
        {},
        'server_error.store',
        async () => {
          let fault: Fault | undefined;
          const response = await refused({}, () => {
            fault = failOnce(app.repositories.events, 'emit');
          });
          expect(fault?.failed()).toBe(true);
          return response;
        },
        ['UNLINK', 'DONE', 'DONE', 'FAIL.server']
      ));
  });
});
