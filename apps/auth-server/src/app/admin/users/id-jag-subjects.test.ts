import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const { readAccount, ENV, findProofsByUserId } = vi.hoisted(() => ({
  readAccount: vi.fn(),
  ENV: { ID_JAG_ENABLED: false, ID_JAG_TRUSTED_ISSUERS: [] as string[] },
  /** The proofs of an account's credentials: by default its password's address is proved. */
  findProofsByUserId: vi.fn(),
}));
vi.mock('./accounts', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./accounts')>()),
  readAccount,
}));
vi.mock('../../../config/env', () => ({ env: ENV }));

import type {
  AdminOperationDefinition,
  RenderedField,
  RenderInput,
} from '../../helpers/admin-operations';
import { RESERVED_OPERATIONS } from '../../helpers/admin-operations-reserved';
import { idJagCredentialProviderType } from '../../helpers/id-jag';
import { type AccountState, accountStateVersion } from './accounts';
import {
  importApprovalFields,
  linkableIssuer,
  linkLine,
  MAX_IMPORT_LINKS,
  planIdJagSubjectImport,
} from './id-jag-subject-import';
import {
  ID_JAG_SUBJECT_OPERATION_DEFINITIONS,
  ID_JAG_SUBJECT_OPERATION_IDS,
} from './id-jag-subject-operations';

/**
 * The admin API's operations on an account's enterprise ID-JAG subjects
 * (#432; ADR-011 gate 14): what each is, which issuer a link may name, the
 * plan of an import, and what the approver sees.
 */

const REALM = '0190f0a0-0000-7000-8000-0000000000aa';
const ADA = '0190f0a0-0000-7000-8000-000000000001';
const GRACE = '0190f0a0-0000-7000-8000-000000000002';
const LINK = '0190f0a0-0000-7000-8000-000000000003';
const IDP = 'https://idp.example.com';

const stateOf = (
  userId: string,
  overrides: Partial<AccountState> = {}
): AccountState => ({
  userId,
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
  ...overrides,
});

const ADA_STATE = stateOf(ADA, {
  credentials: [
    {
      id: 'pw',
      type: 'password',
      primary: true,
      disabled: false,
      identifier: 'ada@example.com',
    },
    {
      id: LINK,
      type: `oidc_${IDP}`,
      primary: false,
      disabled: false,
      identifier: 'employee-1',
    },
  ],
});

const definition = (id: string): AdminOperationDefinition => {
  const found = ID_JAG_SUBJECT_OPERATION_DEFINITIONS.find(
    (operation) => operation.id === id
  );
  if (found === undefined) throw new Error(`no ${id}`);
  return found;
};

const fieldsOf = (fields: readonly RenderedField[]) =>
  Object.fromEntries(fields.map((field) => [field.label, field]));

/** A server whose realm holds `links`, by `(provider type, sub)`. */
function serverWith(
  links: readonly {
    id: string;
    userId: string;
    providerType: string;
    externalSub: string;
  }[]
) {
  const findIdJagSubjectLinks = vi.fn(
    async (
      _realmId: string,
      pairs: readonly { providerType: string; externalSub: string }[]
    ) =>
      links
        .filter((link) =>
          pairs.some(
            (pair) =>
              pair.providerType === link.providerType &&
              pair.externalSub === link.externalSub
          )
        )
        .map((link) => ({ ...link, createdAt: 0 }))
  );
  return {
    server: {
      repositories: {
        userCredentials: { findIdJagSubjectLinks, findProofsByUserId },
      },
    } as never,
    findIdJagSubjectLinks,
  };
}

const PROVED = [
  {
    id: 'pw',
    providerType: 'password',
    isPrimary: true,
    disabledAt: null,
    identifier: 'ada@example.com',
    proofData: { email_verified: true },
  },
];

beforeEach(() => {
  findProofsByUserId.mockReset();
  findProofsByUserId.mockResolvedValue(PROVED);
  ENV.ID_JAG_ENABLED = false;
  ENV.ID_JAG_TRUSTED_ISSUERS = [IDP];
  readAccount.mockReset();
  readAccount.mockImplementation(
    async (_server: unknown, _realm: string, userId: string) => {
      if (userId === ADA) return { state: ADA_STATE, user: {} };
      if (userId === GRACE) return { state: stateOf(GRACE), user: {} };
      throw new NotFoundError('User', userId);
    }
  );
});

describe('the enterprise subject operations (#432)', () => {
  it('makes every one but the dry run a security operation on the credential path, as reserved', () => {
    expect(
      ID_JAG_SUBJECT_OPERATION_DEFINITIONS.map((operation) => operation.id)
    ).toEqual(Object.values(ID_JAG_SUBJECT_OPERATION_IDS));
    expect(definition(ID_JAG_SUBJECT_OPERATION_IDS.planImport)).toMatchObject({
      class: 'read',
      effects: [],
      permissions: ['users.read'],
    });
    for (const id of [
      ID_JAG_SUBJECT_OPERATION_IDS.create,
      ID_JAG_SUBJECT_OPERATION_IDS.delete,
      ID_JAG_SUBJECT_OPERATION_IDS.applyImport,
    ]) {
      const operation = definition(id);
      // qauth:admin:write reaches none: users.security is a security permission.
      expect(operation, id).toMatchObject({
        class: 'security',
        effects: ['credential-path'],
      });
      expect(operation.permissions, id).toContain('users.security');
      expect(operation.permissions, id).not.toContain('users.write');
      expect(operation.loadState, id).toBeTypeOf('function');
      expect(operation.render, id).toBeTypeOf('function');
      expect(
        RESERVED_OPERATIONS.find((entry) => entry.id === id)?.effects,
        id
      ).toEqual(['credential-path']);
    }
  });
});

describe('the issuer a link may name (#432)', () => {
  it('is one ID_JAG_TRUSTED_ISSUERS lists, canonical, whether the grant is on or not', async () => {
    await expect(linkableIssuer(IDP)).resolves.toEqual({ issuer: IDP });
    await expect(linkableIssuer(`${IDP}/`)).resolves.toEqual({ issuer: IDP });
    await expect(linkableIssuer('https://evil.example.com')).resolves.toEqual({
      refusal: 'not_listed',
    });
    ENV.ID_JAG_TRUSTED_ISSUERS = [];
    await expect(linkableIssuer(IDP)).resolves.toEqual({
      refusal: 'not_listed',
    });
  });

  it('is an http or https URL: a listed entry that is none is refused', async () => {
    ENV.ID_JAG_TRUSTED_ISSUERS = ['idp.example.com'];
    await expect(linkableIssuer('idp.example.com')).resolves.toEqual({
      refusal: 'not_a_url',
    });
  });

  it('gives the link the type the jwt-bearer grant looks the subject up by', async () => {
    // The grant resolves `resolved.identifier`, the canonical identifier.
    const linkable = await linkableIssuer(`${IDP}/`);
    if (!('issuer' in linkable)) throw new Error('refused');
    const { server, findIdJagSubjectLinks } = serverWith([]);
    await planIdJagSubjectImport(server, REALM, [
      { userId: ADA, issuer: `${IDP}/`, subject: 'employee-9' },
    ]);
    expect(findIdJagSubjectLinks.mock.calls[0]?.[1]).toEqual([
      {
        providerType: idJagCredentialProviderType(linkable.issuer),
        externalSub: 'employee-9',
      },
    ]);
  });
});

describe('the plan of an import of enterprise subjects (#432)', () => {
  it('links what is new, keeps what is in place, and digests the realm, the links and each account', async () => {
    const { server } = serverWith([
      {
        id: LINK,
        userId: ADA,
        providerType: `oidc_${IDP}`,
        externalSub: 'employee-1',
      },
    ]);
    const { plan, accounts } = await planIdJagSubjectImport(server, REALM, [
      { userId: GRACE, issuer: IDP, subject: 'employee-2' },
      { userId: ADA, issuer: `${IDP}/`, subject: 'employee-1' },
      { userId: ADA, issuer: IDP, subject: 'employee-3' },
    ]);
    expect(plan.changes).toEqual([
      { userId: ADA, issuer: IDP, subject: 'employee-3' },
      { userId: GRACE, issuer: IDP, subject: 'employee-2' },
    ]);
    expect(plan.unchanged).toEqual([
      { userId: ADA, issuer: IDP, subject: 'employee-1', credentialId: LINK },
    ]);
    expect(plan.digest).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect([...accounts.keys()]).toEqual([ADA, GRACE]);

    // The same links in another order are the same plan; an account that
    // changed is another.
    const again = await planIdJagSubjectImport(server, REALM, [
      { userId: ADA, issuer: IDP, subject: 'employee-3' },
      { userId: GRACE, issuer: IDP, subject: 'employee-2' },
      { userId: ADA, issuer: IDP, subject: 'employee-1' },
    ]);
    expect(again.plan.digest).toBe(plan.digest);
    readAccount.mockImplementation(
      async (_server: unknown, _realm: string, userId: string) => ({
        state:
          userId === ADA ? { ...ADA_STATE, enabled: false } : stateOf(GRACE),
        user: {},
      })
    );
    const moved = await planIdJagSubjectImport(server, REALM, [
      { userId: ADA, issuer: IDP, subject: 'employee-3' },
      { userId: GRACE, issuer: IDP, subject: 'employee-2' },
    ]);
    expect(moved.plan.digest).not.toBe(plan.digest);
    expect(accountStateVersion(ADA_STATE)).not.toBe(
      accountStateVersion({ ...ADA_STATE, enabled: false })
    );
  });

  it('refuses each link at fault by its pointer, and reads no address or assertion', async () => {
    readAccount.mockImplementation(
      async (_server: unknown, _realm: string, userId: string) => {
        if (userId === ADA) return { state: ADA_STATE, user: {} };
        if (userId === GRACE)
          return { state: stateOf(GRACE, { administrator: true }), user: {} };
        throw new NotFoundError('User', userId);
      }
    );
    const { server } = serverWith([
      {
        id: LINK,
        userId: ADA,
        providerType: `oidc_${IDP}`,
        externalSub: 'employee-1',
      },
    ]);
    const service = '0190f0a0-0000-7000-8000-000000000009';
    const refused = planIdJagSubjectImport(server, REALM, [
      { userId: ADA, issuer: 'https://evil.example.com', subject: 'x' },
      { userId: ADA, issuer: IDP, subject: 'employee-5' },
      { userId: GRACE, issuer: IDP, subject: 'employee-5' },
      { userId: GRACE, issuer: IDP, subject: 'employee-6' },
      { userId: service, issuer: IDP, subject: 'employee-7' },
      { userId: GRACE.replace('2', '8'), issuer: IDP, subject: 'employee-1' },
    ]);
    await expect(refused).rejects.toMatchObject({
      statusCode: 422,
      fields: [
        {
          pointer: '/links/0/issuer',
          message: expect.stringContaining('ID_JAG_TRUSTED_ISSUERS'),
        },
        {
          pointer: '/links/2',
          message: expect.stringContaining('as /links/1'),
        },
        {
          pointer: '/links/3/userId',
          message: expect.stringContaining('admin grant'),
        },
        {
          pointer: '/links/4/userId',
          message: 'names no account of the realm',
        },
        {
          pointer: '/links/5/userId',
          message: 'names no account of the realm',
        },
      ],
    });
  });

  it('refuses a subject another account holds', async () => {
    const { server } = serverWith([
      {
        id: LINK,
        userId: ADA,
        providerType: `oidc_${IDP}`,
        externalSub: 'employee-1',
      },
    ]);
    await expect(
      planIdJagSubjectImport(server, REALM, [
        { userId: GRACE, issuer: IDP, subject: 'employee-1' },
      ])
    ).rejects.toMatchObject({
      statusCode: 422,
      fields: [
        {
          pointer: '/links/0',
          message: expect.stringContaining(`account ${ADA}`),
        },
      ],
    });
  });

  it('refuses an unclaimed account, and one whose mailed invitation is open', async () => {
    readAccount.mockImplementation(
      async (_server: unknown, _realm: string, userId: string) => {
        if (userId === ADA) return { state: ADA_STATE, user: {} };
        return {
          state: stateOf(GRACE, {
            credentials: [],
            invitation: {
              address: 'grace@example.com',
              delivery: 'mail',
              expiresAt: Date.now() + 60_000,
              usedAt: null,
            },
          }),
          user: {},
        };
      }
    );
    findProofsByUserId.mockResolvedValue([
      { ...PROVED[0], proofData: { email_verified: false } },
    ]);
    const { server } = serverWith([]);
    await expect(
      planIdJagSubjectImport(server, REALM, [
        { userId: ADA, issuer: IDP, subject: 'employee-5' },
        { userId: GRACE, issuer: IDP, subject: 'employee-6' },
      ])
    ).rejects.toMatchObject({
      statusCode: 422,
      fields: [
        {
          pointer: '/links/0/userId',
          message: expect.stringContaining('users.verify'),
        },
        {
          pointer: '/links/1/userId',
          message: expect.stringContaining('invitation'),
        },
      ],
    });
  });

  it('links an unproved account an operator verified, and one whose invitation was copied', async () => {
    readAccount.mockImplementation(
      async (_server: unknown, _realm: string, userId: string) => ({
        state:
          userId === ADA
            ? { ...ADA_STATE, operatorVerifiedAt: Date.UTC(2026, 0, 3) }
            : stateOf(GRACE, {
                credentials: [],
                invitation: {
                  address: null,
                  delivery: 'copy',
                  expiresAt: Date.now() + 60_000,
                  usedAt: null,
                },
              }),
        user: {},
      })
    );
    findProofsByUserId.mockResolvedValue([
      { ...PROVED[0], proofData: { email_verified: false } },
    ]);
    const { server } = serverWith([]);
    const { plan } = await planIdJagSubjectImport(server, REALM, [
      { userId: ADA, issuer: IDP, subject: 'employee-5' },
      { userId: GRACE, issuer: IDP, subject: 'employee-6' },
    ]);
    expect(plan.changes).toHaveLength(2);
    expect(findProofsByUserId).not.toHaveBeenCalled();
  });

  it('shows the approver every link whole, within the display’s 50 lines', async () => {
    const { server } = serverWith([]);
    const links = Array.from({ length: MAX_IMPORT_LINKS }, (_, index) => ({
      userId: index % 2 === 0 ? ADA : GRACE,
      issuer: IDP,
      subject: `employee-${String(index).padStart(3, '0')} "quoted"`,
    }));
    const { plan } = await planIdJagSubjectImport(server, REALM, links);
    const fields = importApprovalFields(plan);
    expect(fields.length).toBeLessThanOrEqual(50);
    const shown = fields
      .filter((field) => field.label === 'link')
      .map((field) => field.value);
    expect(shown).toHaveLength(MAX_IMPORT_LINKS);
    expect(shown).toContain(
      linkLine({ userId: ADA, issuer: IDP, subject: 'employee-000 "quoted"' })
    );
    expect(shown[0]).toBe(
      `account ${ADA}: issuer "${IDP}", subject "employee-000 \\"quoted\\""`
    );
  });
});

describe('what the approver sees of a single link or unlink (#432)', () => {
  const request = {
    server: { repositories: { userCredentials: { findProofsByUserId } } },
    adminPipeline: {
      authority: { targetRealm: { id: REALM } },
      transaction: undefined,
    },
  } as unknown as FastifyRequest;

  it('files a link against the account, its issuer canonical, and refuses an issuer not listed', async () => {
    const create = definition(ID_JAG_SUBJECT_OPERATION_IDS.create);
    const state = await create.loadState?.(request, {
      method: 'POST',
      params: { userId: ADA },
      query: {},
      body: { issuer: `${IDP}/`, subject: 'employee-4' },
    });
    expect(state).toEqual({ account: ADA_STATE, issuer: IDP });
    expect(create.stateVersion?.(state)).toBe(accountStateVersion(ADA_STATE));
    const shown = fieldsOf(
      create.render?.({
        params: { userId: ADA },
        body: { issuer: `${IDP}/`, subject: 'employee-4' },
        state,
      } as RenderInput).fields ?? []
    );
    expect(shown['issuer']?.value).toBe(IDP);
    expect(shown['subject']?.value).toBe('employee-4');
    expect(shown['effect']?.value).toContain('jwt-bearer grant');

    await expect(
      create.loadState?.(request, {
        method: 'POST',
        params: { userId: ADA },
        query: {},
        body: { issuer: 'https://evil.example.com', subject: 'employee-4' },
      })
    ).rejects.toMatchObject({
      statusCode: 422,
      fields: [{ pointer: '/issuer' }],
    });
  });

  it('refuses an unclaimed account before an approval can be filed for it', async () => {
    findProofsByUserId.mockResolvedValue([
      { ...PROVED[0], proofData: { email_verified: false } },
    ]);
    await expect(
      definition(ID_JAG_SUBJECT_OPERATION_IDS.create).loadState?.(request, {
        method: 'POST',
        params: { userId: ADA },
        query: {},
        body: { issuer: IDP, subject: 'employee-4' },
      })
    ).rejects.toMatchObject({ statusCode: 409, refusal: 'account_unclaimed' });
  });

  it("refuses an admin's account before an approval can be filed for it", async () => {
    readAccount.mockResolvedValue({
      state: { ...ADA_STATE, administrator: true },
      user: {},
    });
    await expect(
      definition(ID_JAG_SUBJECT_OPERATION_IDS.create).loadState?.(request, {
        method: 'POST',
        params: { userId: ADA },
        query: {},
        body: { issuer: IDP, subject: 'employee-4' },
      })
    ).rejects.toMatchObject({ refusal: 'administrator_credentials' });
  });

  it('unlinks only an enterprise subject the account holds, whatever its issuer', async () => {
    const remove = definition(ID_JAG_SUBJECT_OPERATION_IDS.delete);
    const load = (credentialId: string) =>
      remove.loadState?.(request, {
        method: 'DELETE',
        params: { userId: ADA, credentialId },
        query: {},
        body: null,
      });
    // The allowlist no longer lists the issuer: the link still goes.
    ENV.ID_JAG_TRUSTED_ISSUERS = [];
    await expect(load(LINK)).resolves.toBe(ADA_STATE);
    await expect(load('pw')).rejects.toMatchObject({ statusCode: 404 });
    const shown = fieldsOf(
      remove.render?.({
        params: { userId: ADA, credentialId: LINK },
        body: null,
        state: ADA_STATE,
      } as RenderInput).fields ?? []
    );
    expect(shown['removes']?.value).toBe(LINK);
    expect(shown['issuer']?.value).toBe(IDP);
    expect(shown['subject']?.value).toBe('employee-1');
  });
});

describe('the apply of an import refuses a caller that lacks a permission (#432)', () => {
  const requestWith = (
    permissions: string[],
    rolePermissions: string[],
    scope: string
  ) =>
    ({
      server: {},
      jwtPayload: { scope },
      adminPipeline: {
        authority: {
          targetRealm: { id: REALM },
          permissions: new Set(permissions),
          rolePermissions: new Set(rolePermissions),
        },
        transaction: undefined,
      },
    }) as unknown as FastifyRequest;
  const input = {
    method: 'POST',
    params: {},
    query: {},
    body: { mode: 'apply', planDigest: 'A'.repeat(43), links: [] },
  };

  it('names the scope a wider token needs when only the token withholds the permission', async () => {
    const apply = definition(ID_JAG_SUBJECT_OPERATION_IDS.applyImport);
    await expect(
      apply.loadState?.(
        requestWith(
          ['users.read'],
          ['users.read', 'users.security'],
          'qauth:admin:read qauth:admin:write'
        ),
        input
      )
    ).rejects.toMatchObject({
      statusCode: 403,
      requiredScope: 'qauth:admin:security',
    });
  });

  it('names no scope when no role holds the permission, and reads no account', async () => {
    const apply = definition(ID_JAG_SUBJECT_OPERATION_IDS.applyImport);
    const refused = apply.loadState?.(
      requestWith(
        ['users.read'],
        ['users.read'],
        'qauth:admin:read qauth:admin:security'
      ),
      input
    );
    await expect(refused).rejects.toMatchObject({
      statusCode: 403,
      requiredScope: undefined,
    });
    expect(readAccount).not.toHaveBeenCalled();
  });
});
