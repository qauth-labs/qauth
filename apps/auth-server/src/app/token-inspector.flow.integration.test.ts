import { randomUUID } from 'node:crypto';

import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import type { LightMyRequestResponse } from 'fastify';
import { decodeJwt, decodeProtectedHeader, importPKCS8, SignJWT } from 'jose';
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

import {
  ADMIN_LISTENER_ENVIRONMENT,
  adminCallHeaders,
  type AdminCallOptions,
  dpopTestKey,
  signBoundAccessToken,
} from '../testing/admin-dpop';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  type E2eInfrastructure,
  generateJwtPem,
  provisionRealmKeys,
  resetE2eState,
  rotateRealmKeys,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { failOnce, keyHolds } from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';
import { operatorRealm } from '../testing/qauth-cli';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * The admin API's part of `admin.token-inspector` (graphs/flows/admin/token-inspector): POST
 * /admin/v1-rc.0/realms/<realmId>/tokens/inspect against a real Postgres and Redis. The console's page and
 * action are walked in apps/admin-console; what no answer holds of the token is proved by
 * search-token-inspector.integration.test.ts.
 */

const { id: flowId, walk } = flowWalks('admin/token-inspector');

/** The most inspections one admin makes in a window here. */
const PER_ADMIN = 2;
const READ_SCOPE = 'qauth:admin:read';

interface TestRealm {
  readonly id: string;
  readonly name: string;
}

// outside replay: the admin API has no page, and its answers to a token, a key and a store that fail are the server's
describe(`${flowId}, the admin API`, () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let realm: TestRealm;
  let operator: { readonly id: string };

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, await generateJwtPem()),
        ...ADMIN_LISTENER_ENVIRONMENT,
        TOKEN_INSPECT_RATE_LIMIT: String(PER_ADMIN),
      },
      // The server's own operation registry and admin routes.
      { adminListener: async () => ({}) }
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  const app = () => defined(booted).app;

  /** A realm of its own, with its keys: no walk sees the keys of another. */
  async function newRealm(tokenSigningKeyPem?: string): Promise<TestRealm> {
    const name = `tenant-${randomUUID().slice(0, 8)}`;
    const host = `${name}.example.com`;
    const created = await app().repositories.realms.createWithPrimaryHost(
      { name, issuer: `https://${host}`, enabled: true },
      host
    );
    await provisionRealmKeys(
      app(),
      name,
      tokenSigningKeyPem === undefined ? {} : { tokenSigningKeyPem }
    );
    return { id: created.realm.id, name };
  }

  beforeEach(async (context) => {
    if (booted === undefined) return context.skip();
    await resetE2eState(app());
    operator = await operatorRealm(app());
    realm = await newRealm();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  /** The realm an admin of `of` acts on: their own, or the walk's for an admin of the operator realm. */
  const realmOf = (of: { readonly id: string }) =>
    of.id === operator.id ? realm.id : of.id;

  /** An admin's token: of the walk's realm, with every admin scope, unless `than` says otherwise. */
  async function adminToken({
    of = realm,
    role = 'viewer',
    ...than
  }: {
    readonly of?: { readonly id: string };
    readonly role?: 'viewer' | 'account-closer';
    readonly aud?: string;
    readonly scope?: string;
    readonly expiresInOverride?: number;
  } = {}): Promise<string> {
    const { id: userId } = await app().repositories.users.create(
      { realmId: of.id },
      testPrimaryCredential()
    );
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: role },
      targetRealmId: realmOf(of),
      createdBy: null,
    });
    return signBoundAccessToken(app(), of, {
      sub: userId,
      clientId: 'admin-console',
      aud: API_FAMILY_AUDIENCES.admin,
      scope: ADMIN_SCOPE_LIST.join(' '),
      ...than,
    });
  }

  /** An access token `of` a realm issued to an app, in a session of its own when `sid` names one. */
  async function issued(of = realm, sid?: string): Promise<string> {
    // Imported after the boot, so it reads the configuration the server has.
    const { issueAccessToken } = await import('./helpers/hybrid-token');
    return issueAccessToken(app(), of, {
      sub: randomUUID(),
      clientId: 'notes-web',
      aud: 'https://api.example.com',
      scope: 'openid notes:read',
      ...(sid === undefined ? {} : { sid }),
    });
  }

  /** A live session of the realm. */
  async function session(): Promise<string> {
    const { id: userId } = await app().repositories.users.create(
      { realmId: realm.id },
      testPrimaryCredential()
    );
    const created = await app().repositories.sessions.create({
      realmId: realm.id,
      userId,
      authTime: Date.now(),
      amr: ['pwd'],
      expiresAt: Date.now() + 3_600_000,
    });
    return created.id;
  }

  const PATH = () => `/admin/v1-rc.0/realms/${realm.id}/tokens/inspect`;

  async function post(
    headers: Readonly<Record<string, string>>,
    payload: string | object
  ): Promise<LightMyRequestResponse> {
    return defined(defined(booted).admin).inject({
      method: 'POST',
      url: PATH(),
      headers: { 'content-type': 'application/json', ...headers },
      payload,
    });
  }

  /** Inspects `pasted` as the admin of `token`, with a proof made for this call. */
  async function inspect(
    pasted: string | undefined,
    token?: string,
    proof?: AdminCallOptions
  ) {
    const caller = token ?? (await adminToken());
    return post(await adminCallHeaders(caller, 'POST', PATH(), proof), {
      token: pasted,
    });
  }

  const CALLED = {
    token: 'valid',
    caller: 'inspector',
    body: 'valid',
    inspections: 'underLimit',
  };
  const READ = { ...CALLED, pasted: 'realmToken' };

  describe('the caller', () => {
    it('is refused with no token', () =>
      walk(
        {
          given: { ...CALLED, token: 'none' },
          events: ['CALL'],
          ends: 'invalid_token.no_token',
        },
        async () => httpAnswer(await post({}, { token: await issued() }))
      ));

    it.each([
      [
        'under the Bearer scheme',
        async () =>
          post(
            { authorization: `Bearer ${await adminToken()}` },
            { token: 'a.b.c' }
          ),
      ],
      [
        'for another audience',
        async () =>
          inspect(
            'a.b.c',
            await adminToken({ aud: 'https://api.example.com' })
          ),
      ],
      [
        'of an account that is no longer active',
        async () => {
          const token = await adminToken();
          await app().dbPool.query(
            'UPDATE users SET enabled = false WHERE id = $1',
            [decodeJwt(token).sub]
          );
          return inspect('a.b.c', token);
        },
      ],
      [
        'whose proof is made with another key',
        async () =>
          inspect('a.b.c', await adminToken(), { key: await dpopTestKey() }),
      ],
    ])('is refused with a token %s', (_what, answered) =>
      walk(
        {
          given: { ...CALLED, token: 'refused' },
          events: ['CALL'],
          ends: 'invalid_token.refused',
        },
        async () => httpAnswer(await answered())
      )
    );

    it('is refused with a token that has expired', () =>
      walk(
        {
          given: { ...CALLED, token: 'expired' },
          events: ['CALL'],
          ends: 'invalid_token.expired',
        },
        async () => {
          const token = await adminToken({ expiresInOverride: 1 });
          let answer = await inspect('a.b.c', token);
          await expect
            .poll(
              async () => {
                answer = await inspect('a.b.c', token);
                return answer.statusCode;
              },
              { timeout: 10_000 }
            )
            .toBe(401);
          return httpAnswer(answer);
        }
      ));

    it.each([
      ['missing', undefined],
      ['for another method', { claims: { htm: 'GET' } }],
      ['for another address', { baseUrl: 'https://other.example' }],
      ['used before', { claims: { jti: 'used-before' } }],
    ] as const)('is refused with a proof that is %s', (_what, made) =>
      walk(
        {
          given: { ...CALLED, token: 'badProof' },
          events: ['CALL'],
          ends: 'invalid_dpop_proof.refused',
        },
        async () => {
          const token = await adminToken();
          if (made === undefined)
            return httpAnswer(
              await post({ authorization: `DPoP ${token}` }, { token: 'a.b.c' })
            );
          if ('claims' in made && 'jti' in made.claims)
            expect((await inspect('a.b.c', token, made)).statusCode).toBe(200);
          return httpAnswer(await inspect('a.b.c', token, made));
        }
      )
    );

    it('finds no realm outside their grants, and that realm’s audit chain says nothing', () =>
      walk(
        {
          given: { ...CALLED, caller: 'otherRealmAdmin' },
          events: ['CALL'],
          ends: 'not_found.realm_outside_grants',
        },
        async () => {
          const other = await adminToken({ of: await newRealm() });
          const answer = await inspect(await issued(), other);
          const { rows } = await app().dbPool.query(
            'SELECT 1 FROM admin_audit_log WHERE realm_id = $1',
            [realm.id]
          );
          expect(rows).toEqual([]);
          return httpAnswer(answer);
        }
      ));

    it('needs a role that holds clients.read', () =>
      walk(
        {
          given: { ...CALLED, caller: 'noPermission' },
          events: ['CALL'],
          ends: 'forbidden.no_permission',
        },
        async () => {
          const answer = await inspect(
            await issued(),
            await adminToken({ role: 'account-closer' })
          );
          // No scope would lift it, so none is named.
          expect(answer.headers['www-authenticate']).not.toContain('scope=');
          return httpAnswer(answer);
        }
      ));

    it('needs the read scope in the token', () =>
      walk(
        {
          given: { ...CALLED, caller: 'readScopeMissing' },
          events: ['CALL'],
          ends: 'insufficient_scope.no_read_scope',
        },
        async () => {
          const scope = ADMIN_SCOPE_LIST.filter(
            (value) => value !== READ_SCOPE
          ).join(' ');
          const answer = await inspect(
            await issued(),
            await adminToken({ scope })
          );
          expect(answer.headers['www-authenticate']).toContain(
            `error="insufficient_scope", scope="${READ_SCOPE}"`
          );
          return httpAnswer(answer);
        }
      ));

    it('is refused past their limit, with nothing read', () =>
      walk(
        {
          given: { ...CALLED, inspections: 'overLimit' },
          events: ['CALL'],
          ends: 'too_many_requests.inspections',
        },
        async () => {
          const [token, pasted] = [await adminToken(), await issued()];
          for (let i = 0; i < PER_ADMIN; i += 1)
            expect((await inspect(pasted, token)).statusCode).toBe(200);
          const read = vi.spyOn(
            app().repositories.realmPublicKeys,
            'listByRealm'
          );
          const answer = await inspect(pasted, token);
          expect(read.mock.calls.filter(([, tx]) => tx !== undefined)).toEqual(
            []
          );
          expect(Number(answer.headers['retry-after'])).toBeGreaterThan(0);
          return httpAnswer(answer);
        }
      ));
  });

  it.each([
    ['with no token', {}],
    ['with an empty token', { token: '' }],
    ['with a token that is too long', { token: 'a'.repeat(16_385) }],
  ])('refuses a body %s', (_what, payload) =>
    walk(
      {
        given: { ...CALLED, body: 'malformed' },
        events: ['CALL'],
        ends: 'validation_error.body',
      },
      async () =>
        httpAnswer(
          await post(
            await adminCallHeaders(await adminToken(), 'POST', PATH()),
            payload
          )
        )
    )
  );

  it('refuses a body that is not JSON', () =>
    walk(
      {
        given: { ...CALLED, body: 'notJson' },
        events: ['CALL'],
        ends: 'bad_request.not_json',
      },
      async () =>
        httpAnswer(
          await post(
            await adminCallHeaders(await adminToken(), 'POST', PATH()),
            '{'
          )
        )
    ));

  /** `token` with other members in its header or its claims, under the signature it had. */
  const altered = (token: string, part: 0 | 1, members: object) => {
    const parts = token.split('.');
    const read = JSON.parse(
      Buffer.from(defined(parts[part]), 'base64url').toString('utf8')
    ) as object;
    parts[part] = Buffer.from(JSON.stringify({ ...read, ...members })).toString(
      'base64url'
    );
    return parts.join('.');
  };

  describe('a token the realm did not issue', () => {
    it.each([
      ['a text', async () => 'not a token'],
      [
        'a token of two parts',
        async () => (await issued()).split('.').slice(0, 2).join('.'),
      ],
      ['three parts that hold no JSON', async () => 'AAAA.AAAA.AAAA'],
      [
        'a token of an algorithm the realm never signs with',
        async () => altered(await issued(), 0, { alg: 'HS256' }),
      ],
      [
        'a token whose key id is no text',
        async () => altered(await issued(), 0, { kid: 7 }),
      ],
    ])('says so of %s, and reads no key', (_what, pasted) =>
      walk(
        {
          given: { ...CALLED, pasted: 'notJwt' },
          events: ['CALL'],
          ends: 'not_issued.not_a_jwt',
        },
        async () => {
          const [token, text] = [await adminToken(), await pasted()];
          const read = vi.spyOn(
            app().repositories.realmPublicKeys,
            'listByRealm'
          );
          const answer = await inspect(text, token);
          expect(read.mock.calls.filter(([, tx]) => tx !== undefined)).toEqual(
            []
          );
          expect(answer.json()).toEqual({ issuedByRealm: false });
          return httpAnswer(answer);
        }
      )
    );

    it.each([
      ['another realm’s', async () => issued(await newRealm())],
      [
        'one whose claims were changed',
        async () => altered(await issued(), 1, { sub: randomUUID() }),
      ],
      [
        'one that names no key of the realm',
        async () => altered(await issued(), 0, { kid: 'no-key-of-the-realm' }),
      ],
      [
        'one that names no key at all',
        async () => altered(await issued(), 0, { kid: undefined }),
      ],
    ])('says so of %s', (_what, pasted) =>
      walk(
        {
          given: { ...CALLED, pasted: 'unverified' },
          events: ['CALL', 'DONE'],
          ends: 'not_issued.unverified',
        },
        async () => {
          const answer = await inspect(await pasted());
          expect(answer.json()).toEqual({ issuedByRealm: false });
          return httpAnswer(answer);
        }
      )
    );

    it('says so of one its key signed for an issuer that is not its own', () =>
      walk(
        {
          given: { ...CALLED, pasted: 'otherIssuer' },
          events: ['CALL', 'DONE'],
          ends: 'not_issued.other_issuer',
        },
        async () => {
          // A realm whose token key the test holds, so it can sign what the realm never would.
          const { privateKey } = await generateJwtPem();
          realm = await newRealm(privateKey);
          const { kid } = defined(
            (
              await app().repositories.realmPublicKeys.listByRealm(realm.id)
            ).find(
              (key) =>
                key.purpose === 'token_signing' && key.algorithm === 'EdDSA'
            )
          );
          const signs = async (issuer: string) =>
            new SignJWT({ client_id: 'notes-web' })
              .setProtectedHeader({ alg: 'EdDSA', typ: 'at+jwt', kid })
              .setIssuer(issuer)
              .setSubject(randomUUID())
              .setAudience('https://api.example.com')
              .setIssuedAt()
              .setExpirationTime('5 minutes')
              .sign(await importPKCS8(privateKey, 'EdDSA'));
          const token = await adminToken();
          // The key is the realm's: under the realm's own issuer its token is read.
          const own = await inspect(
            await signs(defined(decodeJwt(token).iss)),
            token
          );
          expect(own.json()).toMatchObject({ issuedByRealm: true });
          const answer = await inspect(
            await signs('https://another-issuer.example.com'),
            token
          );
          expect(answer.json()).toEqual({ issuedByRealm: false });
          return httpAnswer(answer);
        }
      ));
  });

  describe('a token of the realm', () => {
    const algorithmOf = (token: string) =>
      decodeProtectedHeader(token).alg as 'EdDSA' | 'ES384' | 'RS256';

    /** Rotates the key that signed `token` out; without a window, it verifies nothing from now on. */
    const rotated = (token: string, windowed: boolean) =>
      rotateRealmKeys(app(), realm.name, {
        algorithm: algorithmOf(token),
        ...(windowed ? {} : { retiredRetentionMs: 0 }),
      });

    /** Moves the key that signed `token` to a status in the table; no signer signs with a `next` key. */
    const moved = (token: string, status: 'next' | 'compromised') =>
      app().dbPool.query(
        status === 'next'
          ? `UPDATE realm_keys SET status = 'next', activate_at = NULL
              WHERE realm_id = $1 AND kid = $2`
          : `UPDATE realm_keys SET status = 'compromised', compromised_at = $3
              WHERE realm_id = $1 AND kid = $2`,
        [
          realm.id,
          decodeProtectedHeader(token).kid,
          ...(status === 'next' ? [] : [Date.now()]),
        ]
      );

    it.each([
      ['active', 'active', async () => undefined],
      ['retired', 'retired', (token: string) => rotated(token, true)],
      ['retiredPast', 'retired', (token: string) => rotated(token, false)],
      ['next', 'next', (token: string) => moved(token, 'next')],
      [
        'compromised',
        'compromised',
        (token: string) => moved(token, 'compromised'),
      ],
    ] as const)('is read when its key is %s', (keyState, state, change) =>
      walk(
        {
          given: { ...READ, keyState },
          events: ['CALL', 'DONE', 'DONE'],
          ends: ['active', 'retired'].includes(keyState)
            ? 'token_read.key_current'
            : 'token_read.key_ended',
        },
        async () => {
          const sid = await session();
          const pasted = await issued(realm, sid);
          // An operator's token: the change takes nothing from the caller's own.
          const token = await adminToken({ of: operator });
          await change(pasted);
          const answer = await inspect(pasted, token);
          expect(answer.json()).toMatchObject({
            tokenType: 'access_token',
            key: { kid: decodeProtectedHeader(pasted).kid, state },
            client_id: 'notes-web',
            scopes: ['openid', 'notes:read'],
            jti: decodeJwt(pasted).jti,
            sid,
            expired: false,
            revocation: { token: false, session: false },
          });
          return httpAnswer(answer);
        }
      )
    );

    it('cannot be read while the realm’s keys cannot', () =>
      walk(
        {
          given: READ,
          events: ['CALL', 'FAIL.server'],
          ends: 'server_error.keys',
        },
        async () => {
          const [token, pasted] = [await adminToken(), await issued()];
          const { failed } = failOnce(
            app().repositories.realmPublicKeys,
            'listByRealm',
            // The call's own read, in its transaction: the guard reads the keys outside one.
            { when: (_realm, tx) => tx !== undefined }
          );
          const answer = await inspect(pasted, token);
          expect(failed()).toBe(true);
          return httpAnswer(answer);
        }
      ));

    it.each(['the denylist', 'the sessions'] as const)(
      'cannot be read while %s cannot',
      (store) =>
        walk(
          {
            given: READ,
            events: ['CALL', 'DONE', 'FAIL.server'],
            ends: 'server_error.revocation',
          },
          async () => {
            const token = await adminToken();
            const sid = await session();
            const pasted = await issued(realm, sid);
            const { failed } =
              store === 'the denylist'
                ? failOnce(app().redis, 'exists', {
                    when: keyHolds(defined(decodeJwt(pasted).jti)),
                  })
                : failOnce(app().repositories.sessions, 'findById', {
                    when: (_realm, id) => id === sid,
                  });
            const answer = await inspect(pasted, token);
            expect(failed()).toBe(true);
            return httpAnswer(answer);
          }
        )
    );
  });
});
