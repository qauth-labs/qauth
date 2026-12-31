import { NotFoundError } from '@qauth-labs/shared-errors';
import { getEventType } from '@qauth-labs/shared-events';
import type { FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../config/env', () => ({
  env: {
    DYNAMIC_CLIENT_BADGE_DAYS: 30,
    SESSION_COOKIE_TTL: 86_400,
    NODE_ENV: 'test',
  },
}));

const { readAccount } = vi.hoisted(() => ({ readAccount: vi.fn() }));
vi.mock('./accounts', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./accounts')>()),
  readAccount,
}));

import {
  OPERATION_REGISTRY,
  type RenderInput,
} from '../../helpers/admin-operations';
import { RESERVED_OPERATIONS } from '../../helpers/admin-operations-reserved';
import {
  adminConsentOf,
  adminUserExportSchema,
  type DataServer,
  type DataTransaction,
  exportAccount,
  linkedAccountsOf,
  pageAccountConsentsForAdmin,
  pageAccountSessionsForAdmin,
  pageLinkedAccountsForAdmin,
  requireEndableAccount,
  USER_EXPORT_FORMAT,
} from './account-data';
import {
  ACCOUNT_DATA_OPERATION_DEFINITIONS,
  ACCOUNT_DATA_OPERATION_IDS,
  SIGN_OUT_EFFECT,
} from './account-data-operations';
import type { AccountState } from './accounts';

/**
 * An account's sessions, consents, linked accounts and export in the admin
 * API (#699): what each operation is, what the approver of a sign-out
 * everywhere is shown, and what each read shows, in the call's transaction.
 */

const REALM = '0190f0a0-0000-7000-8000-0000000000aa';
const USER = '0190f0a0-0000-7000-8000-000000000001';
const SID = '0190f0a0-0000-7000-8000-0000000000c1';
const OTHER_SID = '0190f0a0-0000-7000-8000-0000000000c2';
const CLIENT_ROW = '0190f0a0-0000-7000-8000-0000000000d1';
const GONE_CLIENT_ROW = '0190f0a0-0000-7000-8000-0000000000d2';
const UPSTREAM = '0190f0a0-0000-7000-8000-000000000003';
const WALLET = '0190f0a0-0000-7000-8000-000000000004';
const CONSENT = '0190f0a0-0000-7000-8000-0000000000e1';
const TX = { the: 'admin transaction' } as unknown as DataTransaction;

const STATE: AccountState = {
  userId: USER,
  createdAt: Date.UTC(2026, 0, 2),
  enabled: true,
  firstName: 'Ada',
  lastName: 'Lovelace',
  serviceAccount: false,
  administrator: false,
  operatorVerifiedAt: null,
  notValidBefore: null,
  credentials: [
    {
      id: 'pw',
      type: 'password',
      primary: true,
      disabled: false,
      identifier: 'ada@example.com',
    },
  ],
  invitation: null,
  recoveryCodes: null,
};

const definition = (id: string) => {
  const found = ACCOUNT_DATA_OPERATION_DEFINITIONS.find(
    (operation) => operation.id === id
  );
  if (found === undefined) throw new Error(`no ${id}`);
  return found;
};

describe('the operations on an account’s sessions, consents, links and data (#699)', () => {
  it('makes the lists and the export reads, one end and one revocation writes, and the sign-out everywhere a bulk revocation', () => {
    expect(
      ACCOUNT_DATA_OPERATION_DEFINITIONS.map((operation) => operation.id)
    ).toEqual(Object.values(ACCOUNT_DATA_OPERATION_IDS));
    const classes = Object.fromEntries(
      ACCOUNT_DATA_OPERATION_DEFINITIONS.map((operation) => [
        operation.id,
        [operation.class, operation.effects, operation.permissions],
      ])
    );
    expect(classes).toEqual({
      'users.sessions.list': ['read', [], ['users.read']],
      'users.sessions.delete': ['write', [], ['users.write']],
      'users.sessions.revokeAll': [
        'security',
        ['bulk-revocation'],
        ['users.security'],
      ],
      'users.consents.list': ['read', [], ['users.read']],
      'users.consents.delete': ['write', [], ['users.write']],
      'users.linkedAccounts.list': ['read', [], ['users.read']],
      'users.export': ['read', [], ['users.read']],
    });
    // Every request of the sign-out needs its declaration: nothing classifies it lower.
    const revokeAll = definition(ACCOUNT_DATA_OPERATION_IDS.sessionsRevokeAll);
    expect(revokeAll.classify).toBeUndefined();
    expect(revokeAll.loadState).toBeTypeOf('function');
    expect(revokeAll.stateVersion).toBeTypeOf('function');
    expect(revokeAll.render).toBeTypeOf('function');
  });

  it('takes the reserved entry of the sign-out everywhere, which no later change may file under qauth:admin:write', () => {
    const reserved = RESERVED_OPERATIONS.find(
      (entry) => entry.id === 'users.sessions.revokeAll'
    );
    expect(reserved).toMatchObject({ effects: ['bulk-revocation'] });
    expect(reserved?.requestDependent).toBeUndefined();
    expect(OPERATION_REGISTRY.get('users.sessions.revokeAll')).toMatchObject({
      class: 'security',
      effects: ['bulk-revocation'],
    });
  });

  it('records an admin’s end of one session and of every one as user.session_revoked reasons', () => {
    const type = getEventType('urn:qauth:event:user.session_revoked:v1-rc.0');
    for (const reason of ['admin_revoked', 'admin_signed_out']) {
      expect(type?.data.safeParse({ sid: SID, reason }).success, reason).toBe(
        true
      );
    }
  });

  it('shows the approver of a sign-out everywhere the account and what it ends', () => {
    const render = definition(
      ACCOUNT_DATA_OPERATION_IDS.sessionsRevokeAll
    ).render;
    const rendered = render?.({
      params: { userId: USER },
      body: null,
      state: STATE,
    } as RenderInput);
    expect(rendered?.title).toBe('Sign an account out everywhere');
    const fields = Object.fromEntries(
      (rendered?.fields ?? []).map((f) => [f.label, f.value])
    );
    expect(fields).toMatchObject({
      account: USER,
      now: 'enabled',
      effect: SIGN_OUT_EFFECT,
    });
    // The address masked, never whole.
    expect(fields['contact address']).not.toContain('ada@example.com');
    expect(() =>
      render?.({
        params: { userId: USER },
        body: null,
        state: undefined,
      } as RenderInput)
    ).toThrow();
  });
});

describe('the account a sign-out everywhere is filed against (#699)', () => {
  const request = {
    server: {},
    adminPipeline: {
      authority: { targetRealm: { id: REALM } },
      transaction: TX,
    },
  } as unknown as FastifyRequest;
  const load = (params: Record<string, unknown>) => {
    const loadState = definition(
      ACCOUNT_DATA_OPERATION_IDS.sessionsRevokeAll
    ).loadState;
    if (loadState === undefined) throw new Error('loads nothing');
    return loadState(request, { params } as never);
  };

  beforeEach(() => {
    readAccount.mockReset();
    readAccount.mockResolvedValue({ state: STATE, user: {} });
  });

  it('reads the account in the caller’s realm, in the pipeline’s transaction', async () => {
    await expect(load({ userId: USER })).resolves.toBe(STATE);
    expect(readAccount).toHaveBeenCalledWith(request.server, REALM, USER, TX);
  });

  it('takes an admin’s account and a service account’s as any: a sign-out changes no grant', async () => {
    for (const state of [
      { ...STATE, administrator: true },
      { ...STATE, serviceAccount: true },
    ]) {
      readAccount.mockResolvedValueOnce({ state, user: {} });
      await expect(load({ userId: USER })).resolves.toBe(state);
    }
  });

  it('names nothing without a user id, and passes on the 404 of an account the realm does not hold', async () => {
    await expect(load({})).rejects.toBeInstanceOf(NotFoundError);
    readAccount.mockRejectedValueOnce(new NotFoundError('User', USER));
    await expect(load({ userId: USER })).rejects.toBeInstanceOf(NotFoundError);
  });
});

/** A consent row as the repository joins it to its client. */
const consentRow = (extra: Record<string, unknown> = {}) => ({
  id: CONSENT,
  realmId: REALM,
  userId: USER,
  oauthClientId: CLIENT_ROW,
  scopes: ['openid', 'profile'],
  resourceScopes: { 'https://api.example.com': ['profile'] },
  grantedAt: Date.UTC(2026, 1, 1),
  revokedAt: null,
  clientClientId: 'https://notes.example.com/client.json',
  clientName: 'Notes\u202e',
  clientMetadata: { registrationType: 'cimd' },
  clientDynamicRegisteredAt: null,
  clientCreatedAt: Date.UTC(2020, 0, 1),
  clientProvisionedByOperator: false,
  clientVerifiedDomain: null,
  ...extra,
});

describe('a consent as the admin API shows it (#699)', () => {
  it('names its client by the display rules: what the server verified first, the declared name stripped', () => {
    const consent = adminConsentOf(consentRow() as never);
    expect(consent).toEqual({
      id: CONSENT,
      client: {
        client_id: 'https://notes.example.com/client.json',
        kind: 'cimd',
        verifiedDomain: {
          host: 'notes.example.com',
          registrableDomain: 'example.com',
          sharedHosting: false,
        },
        declaredName: 'Notes',
        newClient: false,
      },
      scopes: ['openid', 'profile'],
      resourceScopes: { 'https://api.example.com': ['profile'] },
      grantedAt: '2026-02-01T00:00:00.000Z',
    });
  });

  it('marks a CIMD client the realm stored a short while ago as new (#1870)', () => {
    const consent = adminConsentOf(
      consentRow({ clientCreatedAt: Date.now() - 60_000 }) as never
    );
    expect(consent.client.newClient).toBe(true);
  });

  it('shows a client nothing verified as unverified, with no verified domain', () => {
    const consent = adminConsentOf(
      consentRow({
        clientClientId: 'app',
        clientName: 'Bank of Example',
        clientMetadata: null,
        clientVerifiedDomain: 'bank.example',
      }) as never
    );
    expect(consent.client).toEqual({
      client_id: 'app',
      kind: 'unverified',
      declaredName: 'Bank of Example',
      newClient: false,
    });
  });
});

describe('an account’s linked accounts (#699)', () => {
  const credentials = [
    {
      id: WALLET,
      type: 'wallet',
      primary: false,
      disabled: false,
      createdAt: '2026-01-04T00:00:00.000Z',
    },
    {
      id: 'pw',
      type: 'password',
      primary: true,
      disabled: false,
      createdAt: '2026-01-01T00:00:00.000Z',
    },
    {
      id: 'pk',
      type: 'webauthn',
      primary: false,
      disabled: false,
      createdAt: '2026-01-02T00:00:00.000Z',
    },
    {
      id: 'tp',
      type: 'totp',
      primary: false,
      disabled: false,
      createdAt: '2026-01-02T00:00:00.000Z',
    },
    {
      id: 'jag',
      type: 'oidc_https://idp.example.com',
      primary: false,
      disabled: false,
      createdAt: '2026-01-02T00:00:00.000Z',
    },
    {
      id: UPSTREAM,
      type: 'oidc_example',
      primary: false,
      disabled: true,
      createdAt: '2026-01-03T00:00:00.000Z',
    },
    {
      id: '0190f0a0-0000-7000-8000-000000000005',
      type: 'oidc_gone',
      primary: false,
      disabled: false,
      createdAt: '2026-01-05T00:00:00.000Z',
    },
  ];
  const names = new Map([['oidc_example', 'Example ID']]);

  it('lists the upstream identities and wallet bindings by id, each with its provider’s name, and nothing else', () => {
    expect(linkedAccountsOf(credentials, names)).toEqual([
      {
        id: UPSTREAM,
        kind: 'upstream',
        provider: 'oidc_example',
        providerName: 'Example ID',
        primary: false,
        disabled: true,
        createdAt: '2026-01-03T00:00:00.000Z',
      },
      {
        id: WALLET,
        kind: 'wallet',
        provider: 'wallet',
        providerName: null,
        primary: false,
        disabled: false,
        createdAt: '2026-01-04T00:00:00.000Z',
      },
      {
        id: '0190f0a0-0000-7000-8000-000000000005',
        kind: 'upstream',
        provider: 'oidc_gone',
        providerName: null,
        primary: false,
        disabled: false,
        createdAt: '2026-01-05T00:00:00.000Z',
      },
    ]);
  });
});

/** A session row as `listLiveForUser` returns it. */
const sessionRow = (
  id: string,
  lastSeenAt: number,
  clients: Record<string, unknown>[] = []
) => ({
  session: {
    id,
    realmId: REALM,
    userId: USER,
    kind: 'browser',
    authTime: Date.UTC(2026, 2, 1),
    amr: ['pwd', 'otp'],
    assuranceLevel: null,
    ipAddress: '203.0.113.7',
    userAgent: 'Mozilla/5.0',
    expiresAt: Date.UTC(2026, 2, 2),
    createdAt: Date.UTC(2026, 2, 1),
    lastSeenAt,
    revokedAt: null,
    revokedReason: null,
  },
  clients,
});

/**
 * A server whose repositories answer from fixtures, and record every call:
 * each one must name the admin call's transaction.
 */
function serverWith(options: {
  readonly user?: boolean;
  readonly sessions?: ReturnType<typeof sessionRow>[];
  readonly consents?: ReturnType<typeof consentRow>[];
  readonly credentials?: Record<string, unknown>[];
  readonly adminGrants?: { readonly revokedAt: Date | null }[];
}) {
  const calls: { readonly method: string; readonly args: unknown[] }[] = [];
  const record =
    <T>(method: string, answer: (...args: never[]) => T) =>
    (...args: never[]) => {
      calls.push({ method, args });
      return Promise.resolve(answer(...args));
    };
  const server = {
    authMethodPluginDescriptions: { installed: [] },
    repositories: {
      users: {
        findById: record('users.findById', () =>
          options.user === false ? undefined : { id: USER }
        ),
      },
      adminGrants: {
        listByUser: record(
          'adminGrants.listByUser',
          () => options.adminGrants ?? []
        ),
      },
      sessions: {
        listLiveForUser: record(
          'sessions.listLiveForUser',
          (...args: never[]) => {
            const page = args[2] as unknown as {
              limit: number;
              after?: { id: string };
            };
            const rows = options.sessions ?? [];
            const start =
              page.after === undefined
                ? 0
                : rows.findIndex((row) => row.session.id === page.after?.id) +
                  1;
            return rows.slice(start, start + page.limit);
          }
        ),
      },
      oauthClients: {
        findById: record('oauthClients.findById', (...args: never[]) =>
          (args[1] as unknown) === CLIENT_ROW
            ? {
                id: CLIENT_ROW,
                clientId: 'notes',
                name: 'Notes',
                metadata: null,
                dynamicRegisteredAt: null,
                provisionedByOperator: true,
                verifiedDomain: 'notes.example.com',
              }
            : undefined
        ),
      },
      oauthConsents: {
        pageActiveForUserWithClient: record(
          'oauthConsents.pageActiveForUserWithClient',
          () => options.consents ?? []
        ),
        listActiveForUserWithClient: record(
          'oauthConsents.listActiveForUserWithClient',
          () => options.consents ?? []
        ),
      },
      userCredentials: {
        listSummariesByUserIds: record(
          'userCredentials.listSummariesByUserIds',
          () => options.credentials ?? []
        ),
      },
      userAttributes: {
        listForAccount: record('userAttributes.listForAccount', () => [
          {
            key: 'email',
            value: 'ada@example.com',
            source: 'self',
            verified: true,
            expiresAt: null,
          },
        ]),
      },
      realmUpstreamProviders: {
        listByRealm: record('realmUpstreamProviders.listByRealm', () => [
          { type: 'oidc_example', displayName: 'Example ID', enabled: false },
        ]),
      },
    },
    policyStore: {
      get: record('policyStore.get', () => ({
        policies: {
          userProfile: {
            fields: [
              {
                name: 'nickname',
                label: 'Nickname',
                help: null,
                type: 'text',
                required: false,
                editor: 'user',
                validators: [],
              },
            ],
          },
        },
      })),
    },
  } as unknown as DataServer;
  return { server, calls };
}

/** Every repository call named the admin call's transaction. */
function expectEveryCallInTransaction(
  calls: readonly { method: string; args: unknown[] }[]
) {
  expect(calls.length).toBeGreaterThan(0);
  for (const call of calls) expect(call.args, call.method).toContain(TX);
}

describe('the account a write ends a session or a consent of (#699)', () => {
  it('is the realm’s, and holds no live admin grant', async () => {
    const plain = serverWith({});
    await expect(
      requireEndableAccount(plain.server, REALM, USER, TX)
    ).resolves.toBeUndefined();
    expectEveryCallInTransaction(plain.calls);

    const missing = serverWith({ user: false });
    await expect(
      requireEndableAccount(missing.server, REALM, USER, TX)
    ).rejects.toBeInstanceOf(NotFoundError);

    const administrator = serverWith({ adminGrants: [{ revokedAt: null }] });
    await expect(
      requireEndableAccount(administrator.server, REALM, USER, TX)
    ).rejects.toMatchObject({
      statusCode: 409,
      refusal: 'administrator_sessions',
    });

    // A revoked grant leaves an account an admin no longer.
    const former = serverWith({
      adminGrants: [{ revokedAt: new Date('2026-11-01T00:00:00Z') }],
    });
    await expect(
      requireEndableAccount(former.server, REALM, USER, TX)
    ).resolves.toBeUndefined();
  });
});

describe('an account’s sessions in the admin API (#699)', () => {
  const page = {
    list: `admin.users.${USER}.sessions`,
    limit: 1,
    cursor: undefined,
    defaultMaxLifespanSeconds: 86_400,
    now: Date.UTC(2026, 2, 1, 12),
  };

  it('pages the live sessions, most recently used first, naming each client by the display rules', async () => {
    const { server, calls } = serverWith({
      sessions: [
        sessionRow(SID, 20, [
          {
            sessionId: SID,
            oauthClientId: GONE_CLIENT_ROW,
            firstSeenAt: 15,
            clientId: 'old',
            clientName: 'Old App',
          },
          {
            sessionId: SID,
            oauthClientId: CLIENT_ROW,
            firstSeenAt: 10,
            clientId: 'notes',
            clientName: 'Notes',
          },
        ]),
        sessionRow(OTHER_SID, 10),
      ],
    });
    const first = await pageAccountSessionsForAdmin(
      server,
      { realmId: REALM, userId: USER },
      page,
      TX
    );
    expect(first.items).toEqual([
      {
        sessionId: SID,
        kind: 'browser',
        signedInAt: '2026-03-01T00:00:00.000Z',
        createdAt: '2026-03-01T00:00:00.000Z',
        lastSeenAt: '1970-01-01T00:00:00.020Z',
        expiresAt: '2026-03-02T00:00:00.000Z',
        methods: ['pwd', 'otp'],
        assuranceLevel: null,
        ipAddress: '203.0.113.7',
        userAgent: 'Mozilla/5.0',
        clients: [
          {
            client_id: 'notes',
            kind: 'admin_registered',
            verifiedDomain: {
              host: 'notes.example.com',
              registrableDomain: 'example.com',
              sharedHosting: false,
            },
            declaredName: 'Notes',
            newClient: false,
            firstSeenAt: '1970-01-01T00:00:00.010Z',
          },
          // Deleted since: what the registry row named, verified by nothing.
          {
            client_id: 'old',
            kind: 'unverified',
            declaredName: 'Old App',
            newClient: false,
            firstSeenAt: '1970-01-01T00:00:00.015Z',
          },
        ],
      },
    ]);
    expect(first.nextCursor).toEqual(expect.any(String));
    const listed = calls.find(
      (call) => call.method === 'sessions.listLiveForUser'
    );
    expect(listed?.args.slice(0, 3)).toEqual([
      REALM,
      USER,
      { limit: 2, now: page.now, defaultMaxLifespanMs: 86_400_000 },
    ]);
    expectEveryCallInTransaction(calls);

    const second = await pageAccountSessionsForAdmin(
      server,
      { realmId: REALM, userId: USER },
      { ...page, cursor: first.nextCursor ?? undefined },
      TX
    );
    expect(second.items.map((item) => item.sessionId)).toEqual([OTHER_SID]);
    expect(second.nextCursor).toBeNull();
  });

  it('refuses an account the realm does not hold, another realm’s included, with 404', async () => {
    const { server, calls } = serverWith({
      user: false,
      sessions: [sessionRow(SID, 1)],
    });
    await expect(
      pageAccountSessionsForAdmin(
        server,
        { realmId: REALM, userId: USER },
        page,
        TX
      )
    ).rejects.toBeInstanceOf(NotFoundError);
    expect(calls.map((call) => call.method)).toEqual(['users.findById']);
  });
});

describe('an account’s consents and linked accounts in the admin API (#699)', () => {
  const page = {
    list: `admin.users.${USER}.consents`,
    limit: 50,
    cursor: undefined,
  };

  it('pages the consents in the call’s transaction', async () => {
    const { server, calls } = serverWith({ consents: [consentRow()] });
    const listed = await pageAccountConsentsForAdmin(
      server,
      { realmId: REALM, userId: USER },
      page,
      TX
    );
    expect(listed.items.map((item) => item.id)).toEqual([CONSENT]);
    expectEveryCallInTransaction(calls);
  });

  it('pages the linked accounts, naming a switched-off provider too', async () => {
    const { server, calls } = serverWith({
      credentials: [
        {
          id: 'pw',
          providerType: 'password',
          isPrimary: true,
          disabledAt: null,
          createdAt: 1,
        },
        {
          id: UPSTREAM,
          providerType: 'oidc_example',
          isPrimary: false,
          disabledAt: null,
          createdAt: 2,
        },
      ],
    });
    const listed = await pageLinkedAccountsForAdmin(
      server,
      { realmId: REALM, userId: USER },
      { ...page, list: `admin.users.${USER}.linkedAccounts` },
      TX
    );
    expect(listed.items).toEqual([
      {
        id: UPSTREAM,
        kind: 'upstream',
        provider: 'oidc_example',
        providerName: 'Example ID',
        primary: false,
        disabled: false,
        createdAt: '1970-01-01T00:00:00.002Z',
      },
    ]);
    expectEveryCallInTransaction(calls);
  });

  it('refuses an account the realm does not hold with 404', async () => {
    const { server } = serverWith({ user: false });
    await expect(
      pageAccountConsentsForAdmin(
        server,
        { realmId: REALM, userId: USER },
        page,
        TX
      )
    ).rejects.toBeInstanceOf(NotFoundError);
    await expect(
      pageLinkedAccountsForAdmin(
        server,
        { realmId: REALM, userId: USER },
        page,
        TX
      )
    ).rejects.toBeInstanceOf(NotFoundError);
  });
});

describe('an account’s export (#699)', () => {
  beforeEach(() => {
    readAccount.mockReset();
  });

  it('gathers the account, its attributes, consents and linked accounts, in the format it names', async () => {
    readAccount.mockResolvedValue({
      state: STATE,
      user: {
        id: USER,
        enabled: true,
        firstName: 'Ada',
        lastName: 'Lovelace',
        serviceAccount: false,
        operatorVerifiedAt: null,
        createdAt: '2026-01-02T00:00:00.000Z',
        updatedAt: '2026-01-02T00:00:00.000Z',
        lastSignInAt: null,
        credentials: [
          {
            id: '0190f0a0-0000-7000-8000-000000000002',
            type: 'password',
            primary: true,
            disabled: false,
            identifier: 'ada@example.com',
            importedHashFormat: 'pbkdf2-sha256',
            createdAt: '2026-01-02T00:00:00.000Z',
          },
          {
            id: UPSTREAM,
            type: 'oidc_example',
            primary: false,
            disabled: false,
            identifier: null,
            importedHashFormat: null,
            createdAt: '2026-01-03T00:00:00.000Z',
          },
        ],
        invitation: null,
      },
      recoveryCodes: { issuedAt: '2026-01-02T00:00:00.000Z', unused: 9 },
      attributes: [
        {
          key: 'email',
          value: 'ada@example.com',
          source: 'self',
          verified: true,
          expiresAt: null,
        },
        {
          key: 'nickname',
          value: 'Countess',
          source: 'self_reported',
          verified: false,
          expiresAt: null,
        },
      ],
    });
    const { server, calls } = serverWith({ consents: [consentRow()] });
    const exported = await exportAccount(
      server,
      { realmId: REALM, userId: USER },
      TX,
      Date.UTC(2026, 3, 1)
    );
    expect(adminUserExportSchema.parse(exported)).toEqual(exported);
    expect(exported).toMatchObject({
      format: USER_EXPORT_FORMAT,
      exportedAt: '2026-04-01T00:00:00.000Z',
      realmId: REALM,
      account: {
        id: USER,
        recoveryCodes: { issuedAt: '2026-01-02T00:00:00.000Z', unused: 9 },
        attributes: [
          { key: 'email', value: 'ada@example.com', verified: true },
          {
            key: 'nickname',
            value: 'Countess',
            source: 'self_reported',
            verified: false,
          },
        ],
        // The realm's profile schema, each field with the account's value (#697).
        profile: [
          {
            name: 'nickname',
            editor: 'user',
            value: 'Countess',
            source: 'self_reported',
          },
        ],
      },
      consents: [{ id: CONSENT, client: { kind: 'cimd' } }],
      linkedAccounts: [{ id: UPSTREAM, providerName: 'Example ID' }],
    });
    expect(USER_EXPORT_FORMAT).toBe('qauth-user-export/1-rc.0');
    expect(readAccount).toHaveBeenCalledWith(server, REALM, USER, TX);
    expectEveryCallInTransaction(calls);
  });

  it('carries no member a secret could sit in', async () => {
    const shape = JSON.stringify(
      adminUserExportSchema.toJSONSchema({ unrepresentable: 'any' })
    );
    for (const member of [
      'credentialData',
      'passwordHash',
      'hash',
      'secret',
      'totpSecret',
      'publicKey',
      'privateKey',
      'jwk',
      'token',
      'code',
    ]) {
      expect(shape, member).not.toContain(`"${member}"`);
    }
  });

  it('passes on the 404 of an account the realm does not hold', async () => {
    readAccount.mockRejectedValue(new NotFoundError('User', USER));
    const { server } = serverWith({});
    await expect(
      exportAccount(server, { realmId: REALM, userId: USER }, TX, 0)
    ).rejects.toBeInstanceOf(NotFoundError);
  });
});
