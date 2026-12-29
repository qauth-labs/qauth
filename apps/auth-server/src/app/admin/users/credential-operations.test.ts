import type { FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const { readAccount } = vi.hoisted(() => ({ readAccount: vi.fn() }));
vi.mock('./accounts', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./accounts')>()),
  readAccount,
}));

import type {
  AdminOperationDefinition,
  RenderedField,
  RenderInput,
} from '../../helpers/admin-operations';
import type { AccountState } from './accounts';
import {
  COPIED_LINK_MINUTES,
  CREDENTIAL_OPERATION_DEFINITIONS,
  CREDENTIAL_OPERATION_IDS,
  isLinkedCredentialType,
  linkKindOf,
  refuseCredentialChange,
} from './credential-operations';

/**
 * The admin API's operations on a user's credentials (#1323): what each is,
 * the account it is filed against, and what the approver sees.
 */

const USER = '0190f0a0-0000-7000-8000-000000000001';
const PASSKEY = '0190f0a0-0000-7000-8000-000000000002';
const UPSTREAM = '0190f0a0-0000-7000-8000-000000000003';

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
    {
      id: PASSKEY,
      type: 'webauthn',
      primary: false,
      disabled: false,
      identifier: null,
    },
    {
      id: 'totp',
      type: 'totp',
      primary: false,
      disabled: false,
      identifier: null,
    },
    {
      id: UPSTREAM,
      type: 'oidc_example',
      primary: false,
      disabled: false,
      identifier: null,
    },
  ],
  invitation: null,
  recoveryCodes: { issuedAt: Date.UTC(2026, 0, 3) },
};

const definition = (id: string): AdminOperationDefinition => {
  const found = CREDENTIAL_OPERATION_DEFINITIONS.find(
    (operation) => operation.id === id
  );
  if (found === undefined) throw new Error(`no ${id}`);
  return found;
};

const render = (id: string, input: Partial<RenderInput>) => {
  const operation = definition(id);
  if (operation.render === undefined) throw new Error(`${id} renders nothing`);
  const rendered = operation.render({
    params: { userId: USER },
    body: null,
    state: STATE,
    ...input,
  } as RenderInput);
  return { ...rendered, fields: rendered.fields ?? [] };
};

const fieldsOf = (rendered: { readonly fields: readonly RenderedField[] }) =>
  Object.fromEntries(rendered.fields.map((field) => [field.label, field]));

describe('the credential operations (#1323)', () => {
  it('makes the send a write and every other one a security operation on the credential path', () => {
    expect(
      CREDENTIAL_OPERATION_DEFINITIONS.map((operation) => operation.id)
    ).toEqual(Object.values(CREDENTIAL_OPERATION_IDS));
    const send = definition(CREDENTIAL_OPERATION_IDS.sendLink);
    expect(send).toMatchObject({
      class: 'write',
      effects: [],
      permissions: ['users.write'],
    });
    expect(send.loadState).toBeUndefined();
    for (const operation of CREDENTIAL_OPERATION_DEFINITIONS.filter(
      (one) => one !== send
    )) {
      expect(operation, operation.id).toMatchObject({
        class: 'security',
        effects: ['credential-path'],
        permissions: ['users.security'],
      });
      expect(operation.loadState, operation.id).toBeTypeOf('function');
      expect(operation.stateVersion, operation.id).toBeTypeOf('function');
      expect(operation.render, operation.id).toBeTypeOf('function');
    }
  });

  it("refuses a service account's account and an admin's, whose credentials change elsewhere", () => {
    expect(() => refuseCredentialChange(STATE)).not.toThrow();
    expect(() =>
      refuseCredentialChange({ ...STATE, serviceAccount: true })
    ).toThrow(expect.objectContaining({ refusal: 'service_account' }));
    expect(() =>
      refuseCredentialChange({ ...STATE, administrator: true })
    ).toThrow(
      expect.objectContaining({ refusal: 'administrator_credentials' })
    );
  });

  it('resets an account with a password and sets up any other', () => {
    expect(linkKindOf(STATE)).toBe('reset');
    expect(
      linkKindOf({
        ...STATE,
        credentials: STATE.credentials.filter((one) => one.type !== 'password'),
      })
    ).toBe('setup');
  });

  it('counts every credential but a password, a passkey, the app and an enterprise subject as a linked account', () => {
    expect(
      ['password', 'webauthn', 'totp', 'oidc_https://idp.example.com'].map(
        isLinkedCredentialType
      )
    ).toEqual([false, false, false, false]);
    expect(isLinkedCredentialType('wallet')).toBe(true);
    expect(isLinkedCredentialType('oidc_example')).toBe(true);
  });
});

describe('the account a credential operation is filed against', () => {
  const request = {
    server: {},
    adminPipeline: {
      authority: { targetRealm: { id: 'realm-1' } },
      transaction: undefined,
    },
  } as unknown as FastifyRequest;
  const load = (id: string, params: Record<string, unknown>) => {
    const loadState = definition(id).loadState;
    if (loadState === undefined) throw new Error(`${id} loads nothing`);
    return loadState(request, { params } as never);
  };

  beforeEach(() => {
    readAccount.mockReset();
    readAccount.mockResolvedValue({ state: STATE, user: {} });
  });

  it('reads the account in the caller’s realm and holds the credential the path names', async () => {
    await expect(
      load(CREDENTIAL_OPERATION_IDS.deletePasskey, {
        userId: USER,
        credentialId: PASSKEY,
      })
    ).resolves.toBe(STATE);
    expect(readAccount).toHaveBeenCalledWith(
      request.server,
      'realm-1',
      USER,
      undefined
    );
    await expect(
      load(CREDENTIAL_OPERATION_IDS.deleteLinkedAccount, {
        userId: USER,
        credentialId: UPSTREAM,
      })
    ).resolves.toBe(STATE);
    await expect(
      load(CREDENTIAL_OPERATION_IDS.deleteTotp, { userId: USER })
    ).resolves.toBe(STATE);
    await expect(
      load(CREDENTIAL_OPERATION_IDS.deleteRecoveryCodes, { userId: USER })
    ).resolves.toBe(STATE);
  });

  it('answers 404 for a credential the account does not hold, or one of another type', async () => {
    // A passkey's id named as a linked account, and a linked account's as a passkey.
    await expect(
      load(CREDENTIAL_OPERATION_IDS.deleteLinkedAccount, {
        userId: USER,
        credentialId: PASSKEY,
      })
    ).rejects.toMatchObject({ statusCode: 404 });
    await expect(
      load(CREDENTIAL_OPERATION_IDS.deletePasskey, {
        userId: USER,
        credentialId: UPSTREAM,
      })
    ).rejects.toMatchObject({ statusCode: 404 });
    readAccount.mockResolvedValue({
      state: {
        ...STATE,
        credentials: STATE.credentials.slice(0, 2),
        recoveryCodes: null,
      },
      user: {},
    });
    await expect(
      load(CREDENTIAL_OPERATION_IDS.deleteTotp, { userId: USER })
    ).rejects.toMatchObject({
      statusCode: 404,
    });
    await expect(
      load(CREDENTIAL_OPERATION_IDS.deleteRecoveryCodes, { userId: USER })
    ).rejects.toMatchObject({ statusCode: 404 });
  });

  it("refuses an admin's account before an approval can be filed for it", async () => {
    readAccount.mockResolvedValue({
      state: { ...STATE, administrator: true },
      user: {},
    });
    await expect(
      load(CREDENTIAL_OPERATION_IDS.copyLink, { userId: USER })
    ).rejects.toMatchObject({
      refusal: 'administrator_credentials',
    });
  });
});

describe('what the approver sees of a credential operation', () => {
  it('shows a copied link by its kind and lifetime, never a link', () => {
    const shown = fieldsOf(
      render(CREDENTIAL_OPERATION_IDS.copyLink, {
        body: { expiresInMinutes: 15 },
      })
    );
    expect(shown['link']?.value).toBe('reset, one use, for 15 minutes');
    expect(shown['contact address']?.value).toBe('a***m');
    const byDefault = fieldsOf(render(CREDENTIAL_OPERATION_IDS.copyLink, {}));
    expect(byDefault['link']?.value).toBe(
      `reset, one use, for ${String(COPIED_LINK_MINUTES.default)} minutes`
    );
  });

  it('shows the new address of a change whole, and the old one masked', () => {
    const shown = fieldsOf(
      render(CREDENTIAL_OPERATION_IDS.updateIdentifier, {
        body: { email: 'Grace@Example.com' },
      })
    );
    expect(shown['email']).toMatchObject({
      value: 'grace@example.com',
      before: 'a***m',
    });
    // Nothing else of the display holds an address whole.
    expect(JSON.stringify({ ...shown, email: undefined })).not.toContain(
      'example.com'
    );
  });

  it('marks the credential a removal takes, and the recovery set a removal of the codes takes', () => {
    const passkey = render(CREDENTIAL_OPERATION_IDS.deletePasskey, {
      params: { userId: USER, credentialId: PASSKEY },
    });
    expect(fieldsOf(passkey)['removes']?.value).toBe(PASSKEY);
    expect(
      passkey.fields.some(
        (field) => field.label === 'credential webauthn (removed)'
      )
    ).toBe(true);
    const totp = render(CREDENTIAL_OPERATION_IDS.deleteTotp, {});
    expect(fieldsOf(totp)['removes']?.value).toBe('totp');
    const codes = fieldsOf(
      render(CREDENTIAL_OPERATION_IDS.deleteRecoveryCodes, {})
    );
    expect(codes['recovery codes']?.value).toBe(
      'a set issued 2026-01-03T00:00:00.000Z'
    );
  });

  it('shows at most 40 credentials and says how many more there are', () => {
    const many = Array.from({ length: 45 }, (_, index) => ({
      id: `cred-${String(index)}`,
      type: 'webauthn',
      primary: false,
      disabled: false,
      identifier: null,
    }));
    const rendered = render(CREDENTIAL_OPERATION_IDS.copyLink, {
      state: { ...STATE, credentials: many },
    });
    expect(
      rendered.fields.filter((field) => field.label.startsWith('credential '))
    ).toHaveLength(40);
    expect(fieldsOf(rendered)['and more']?.value).toBe(
      '5 more credentials, not shown'
    );
  });
});
