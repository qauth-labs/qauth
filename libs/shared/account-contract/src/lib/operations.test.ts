import { describe, expect, it } from 'vitest';

import {
  ACCOUNT_API_AUDIENCE,
  ACT_CHAIN_RULES,
  APPROVAL_RULES,
  FRESH_AUTHENTICATION_MAX_AGE_SECONDS,
  FRESH_AUTHENTICATION_RULES,
} from './identifiers';
import { ACCOUNT_OPENAPI, ACCOUNT_SECURITY, tokenSentence } from './openapi';
import {
  ACCOUNT_OPERATIONS,
  operationCodes,
  operationNamed,
  operationStability,
} from './operations';

/**
 * The acceptance criterion "each operation names its token audience, whether
 * it needs fresh authentication, and whether it refuses an act-chain token",
 * and the rules of ADR-019 Decision 7 and ADR-017 Decision 8 behind the
 * answers.
 */

const paths = (
  ACCOUNT_OPENAPI as { paths: Record<string, Record<string, Operation>> }
).paths;

interface Operation {
  operationId: string;
  description: string;
  security: unknown;
  parameters?: Array<{
    name: string;
    in: string;
    required: boolean;
    schema?: { default?: unknown };
  }>;
  requestBody?: { content: Record<string, unknown> };
  responses: Record<
    string,
    { headers?: Record<string, unknown>; 'x-qauth-problem-codes'?: string[] }
  >;
  'x-qauth-audience': string;
  'x-qauth-fresh-authentication': string;
  'x-qauth-act-chain': string;
  'x-qauth-approval': string;
  'x-qauth-class': string;
  'x-qauth-permission': string;
  'x-qauth-stability': string;
}

const published = Object.values(paths).flatMap((item) => Object.values(item));
const publishedNamed = (id: string) => {
  const operation = published.find((candidate) => candidate.operationId === id);
  if (operation === undefined) throw new Error(`no published ${id}`);
  return operation;
};

/**
 * What each operation asks of the token: `[fresh authentication, act-chain]`.
 * Written out, so a change to either is a visible change to this table.
 *
 * ADR-019 Decision 7: an act-chain token is refused on every operation that
 * changes a credential (password, passkeys, TOTP, recovery codes), an
 * identifier or the contact address (the address change), or a linked
 * account, and on deletion. The security log's "this wasn't me" refuses one
 * too: only the person may disown a sign-in, and the report forces a new
 * password at the next sign-in. ADR-017 Decision 8: the same changes need
 * fresh authentication with the strongest factor; the rebind after a lost
 * second factor (removing it, binding a new authenticator app) also takes a
 * recovery-code sign-in. Renaming a passkey changes no credential, so it
 * needs no fresh authentication (ADR-020 §3), but its record is still the
 * person's to change. Ending sessions and revoking a consent only take access
 * away, so they need neither.
 */
const EXPECTED: Record<string, readonly [string, string]> = {
  'account.profile.get': ['none', 'accepted'],
  'account.profile.update': ['none', 'accepted'],
  'account.signInMethods.get': ['none', 'accepted'],
  'account.password.change': ['strongest-factor', 'refused'],
  'account.passkeys.list': ['none', 'accepted'],
  'account.passkeys.get': ['none', 'accepted'],
  'account.passkeys.update': ['none', 'refused'],
  'account.passkeys.delete': ['strongest-factor-or-recovery-code', 'refused'],
  'account.totp.enrollment.create': [
    'strongest-factor-or-recovery-code',
    'refused',
  ],
  'account.totp.enrollment.confirm': [
    'strongest-factor-or-recovery-code',
    'refused',
  ],
  'account.totp.delete': ['strongest-factor-or-recovery-code', 'refused'],
  'account.recoveryCodes.get': ['none', 'accepted'],
  'account.recoveryCodes.regenerate': ['strongest-factor', 'refused'],
  'account.linkedAccounts.list': ['none', 'accepted'],
  // ADR-019 Decision 7: a linked account is a way into the account.
  'account.linkedAccounts.delete': ['strongest-factor', 'refused'],
  'account.wallets.list': ['none', 'accepted'],
  // As a linked account is: a wallet is a way into the account (#1507).
  'account.wallets.delete': ['strongest-factor', 'refused'],
  'account.sessions.list': ['none', 'accepted'],
  'account.sessions.delete': ['none', 'accepted'],
  'account.sessions.endAll': ['none', 'accepted'],
  'account.securityLog.list': ['none', 'accepted'],
  'account.securityLog.report': ['none', 'refused'],
  'account.addresses.get': ['none', 'accepted'],
  'account.addressChange.create': ['strongest-factor', 'refused'],
  'account.addressChange.confirm': ['strongest-factor', 'refused'],
  'account.consents.list': ['none', 'accepted'],
  'account.consents.delete': ['none', 'accepted'],
  // ADR-015 Decision 3: nothing that acts for the person reads or changes the
  // agents they own.
  'account.agents.list': ['none', 'refused'],
  'account.agents.create': ['strongest-factor', 'refused'],
  'account.agents.get': ['none', 'refused'],
  'account.agents.update': ['none', 'refused'],
  'account.agents.deactivate': ['none', 'refused'],
  'account.agents.reactivate': ['none', 'refused'],
  // Nor the sessions in which agents act for them. Ending one takes access away,
  // and must not wait for a sign-in.
  'account.agentSessions.list': ['none', 'refused'],
  'account.agentSessions.get': ['none', 'refused'],
  'account.agentSessions.nodeTokens.list': ['none', 'refused'],
  'account.agentSessions.revoke': ['none', 'refused'],
  'account.agentSessions.revokeAll': ['none', 'refused'],
  'account.agentTokens.revoke': ['none', 'refused'],
  // Nobody asks for an approval in the person's name (#1665): the approval is the
  // proof, so filing one asks for no fresh sign-in.
  'account.approvals.create': ['none', 'refused'],
  'account.approvals.get': ['none', 'refused'],
  'account.approvals.withdraw': ['none', 'refused'],
  'account.deletion.get': ['none', 'accepted'],
  'account.deletion.create': ['strongest-factor', 'refused'],
  'account.notificationPreferences.get': ['none', 'accepted'],
  'account.textOverrides.get': ['none', 'accepted'],
};

describe('the operations', () => {
  it('cover the resources of the issue, one table entry each', () => {
    expect(ACCOUNT_OPERATIONS.map((operation) => operation.id).sort()).toEqual(
      Object.keys(EXPECTED).sort()
    );
    const tags = new Set(ACCOUNT_OPERATIONS.map((operation) => operation.tag));
    expect([...tags].sort()).toEqual(
      [
        'Account',
        'Addresses',
        'Agent sessions',
        'Agents',
        'Approvals',
        'Connected apps',
        'Linked accounts',
        'Notifications',
        'Profile',
        'Security log',
        'Sessions',
        'Sign-in methods',
        'Texts',
        'Wallets',
      ].sort()
    );
  });

  it.each(Object.entries(EXPECTED))(
    '%s asks %j of the token',
    (id, [fresh, act]) => {
      const operation = operationNamed(id);
      expect([operation.freshAuthentication, operation.actChain]).toEqual([
        fresh,
        act,
      ]);
    }
  );

  it.each(ACCOUNT_OPERATIONS.map((operation) => [operation.id] as const))(
    '%s names its audience, fresh authentication and act-chain rule in the document',
    (id) => {
      const operation = publishedNamed(id);
      expect(operation['x-qauth-audience']).toBe(ACCOUNT_API_AUDIENCE);
      expect(FRESH_AUTHENTICATION_RULES).toContain(
        operation['x-qauth-fresh-authentication']
      );
      expect(ACT_CHAIN_RULES).toContain(operation['x-qauth-act-chain']);
      expect(operation['x-qauth-fresh-authentication']).toBe(EXPECTED[id]?.[0]);
      expect(operation['x-qauth-act-chain']).toBe(EXPECTED[id]?.[1]);
      expect(
        operation.description.endsWith(tokenSentence(operationNamed(id)))
      ).toBe(true);
      expect(operation.security).toEqual(ACCOUNT_SECURITY);
    }
  );

  it('refuses an act-chain token wherever fresh authentication is needed', () => {
    for (const operation of ACCOUNT_OPERATIONS) {
      if (operation.freshAuthentication !== 'none') {
        expect(operation.actChain, operation.id).toBe('refused');
      }
    }
  });

  it('asks for a passkey approval of no operation yet, and says so of each (#1665)', () => {
    for (const operation of published) {
      expect(APPROVAL_RULES, operation.operationId).toContain(
        operation['x-qauth-approval']
      );
      expect(operation['x-qauth-approval'], operation.operationId).toBe('none');
    }
  });

  it('marks the operations only a switch registers as experimental, and every other as stable', () => {
    const experimental = ACCOUNT_OPERATIONS.filter(
      (operation) => operationStability(operation) === 'experimental'
    ).map((operation) => operation.id);
    expect(experimental).toEqual(
      Object.keys(EXPECTED).filter((id) =>
        /^account\.(?:agent(?:s|Sessions|Tokens)|approvals)\./.test(id)
      )
    );
    for (const operation of published) {
      expect(operation['x-qauth-stability'], operation.operationId).toBe(
        experimental.includes(operation.operationId) ? 'experimental' : 'stable'
      );
    }
  });

  it('asks nothing of a read beyond the token, but for the person’s agents, their sessions and the approvals, which no act-chain token reads', () => {
    for (const operation of ACCOUNT_OPERATIONS.filter(
      (entry) => entry.method === 'get'
    )) {
      expect(
        [operation.class, operation.freshAuthentication, operation.actChain],
        operation.id
      ).toEqual([
        'read',
        'none',
        ['Agents', 'Agent sessions', 'Approvals'].includes(operation.tag)
          ? 'refused'
          : 'accepted',
      ]);
    }
  });

  it('answers the fresh-authentication challenge exactly where it is needed, with its header', () => {
    for (const operation of ACCOUNT_OPERATIONS) {
      const codes = operationCodes(operation);
      expect(
        codes.includes('insufficient_user_authentication'),
        operation.id
      ).toBe(operation.freshAuthentication !== 'none');
      expect(codes.includes('delegated_token_refused'), operation.id).toBe(
        operation.actChain === 'refused'
      );
      // The document offers DPoP-bound tokens, so every operation may refuse a proof.
      expect(codes, operation.id).toContain('invalid_dpop_proof');
      const unauthorized = publishedNamed(operation.id).responses['401'];
      expect(unauthorized?.headers?.['WWW-Authenticate'], operation.id).toEqual(
        {
          $ref: '#/components/headers/Challenge',
        }
      );
    }
    expect(FRESH_AUTHENTICATION_MAX_AGE_SECONDS).toBe(300);
    // RFC 6750 §3: a 401 always carries its challenge.
    const headers = (
      ACCOUNT_OPENAPI as {
        components: { headers: Record<string, { required?: boolean }> };
      }
    ).components.headers;
    expect(headers['Challenge']?.required).toBe(true);
  });

  it('pages every list by cursor and conditions every update on If-Match', () => {
    for (const operation of ACCOUNT_OPERATIONS) {
      const names = (publishedNamed(operation.id).parameters ?? []).map(
        (parameter) => `${parameter.in}:${parameter.name}`
      );
      expect(names.includes('query:cursor'), operation.id).toBe(
        operation.list !== undefined
      );
      expect(names.includes('header:If-Match'), operation.id).toBe(
        operation.method === 'patch'
      );
      expect(Boolean(operation.conditional), operation.id).toBe(
        operation.method === 'patch'
      );
      if (operation.method === 'patch') {
        expect(operation.body?.mediaType, operation.id).toBe(
          'application/merge-patch+json'
        );
      }
    }
  });

  it('says the size of a page where a list has another than 50', () => {
    const sizes = Object.fromEntries(
      ACCOUNT_OPERATIONS.flatMap(({ id }) =>
        (publishedNamed(id).parameters ?? [])
          .filter(({ name }) => name === 'limit')
          .map(({ schema }) => [id, schema?.default] as const)
      ).filter(([, size]) => size !== 50)
    );
    expect(sizes).toEqual({
      'account.agentSessions.get': 200,
      'account.agentSessions.nodeTokens.list': 20,
    });
  });

  it('marks what only the person may read of a node as not for logs (ADR-015 Decision 3)', () => {
    const { schemas } = (
      ACCOUNT_OPENAPI as {
        components: {
          schemas: Record<
            string,
            { properties?: Record<string, Record<string, unknown>> }
          >;
        };
      }
    ).components;
    const marked = Object.entries(schemas).flatMap(([name, schema]) =>
      Object.entries(schema.properties ?? {})
        .filter(([, member]) => member['x-qauth-not-for-logs'] === true)
        .map(([member]) => `${name}.${member}`)
    );
    expect(marked).toEqual([
      'AgentNode.keyThumbprint',
      'AgentNode.scopes',
      'AgentNode.authorizationDetails',
    ]);
  });

  it('keeps the served consent operations where they are', () => {
    expect(paths['/account/v1-rc.1/consents']?.['get']?.operationId).toBe(
      'account.consents.list'
    );
    expect(
      paths['/account/v1-rc.1/consents/{consentId}']?.['delete']?.operationId
    ).toBe('account.consents.delete');
    expect(operationNamed('account.consents.list').permission).toBe(
      'consents.read'
    );
    expect(operationNamed('account.consents.delete').permission).toBe(
      'consents.write'
    );
  });

  it('gives each write a permission of its own resource, and each read a .read one', () => {
    for (const operation of ACCOUNT_OPERATIONS) {
      if (operation.class === 'read')
        expect(operation.permission, operation.id).toMatch(/\.read$/);
      else expect(operation.permission, operation.id).not.toMatch(/\.read$/);
    }
  });
});
