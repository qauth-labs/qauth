import { describe, expect, it } from 'vitest';

import {
  CanonicalRequestError,
  newApprovalNonce,
  opHashOf,
} from '../approvals/op-hash';
import {
  ACCOUNT_APPROVAL_PURPOSE,
  type AccountCanonicalInput,
  accountCanonicalRequest,
} from './canonical-request';

const INPUT: AccountCanonicalInput = {
  operationId: 'account.agents.rootCeiling.raise',
  method: 'put',
  params: { agentId: 'agent-1' },
  query: { dryRun: 'false' },
  body: { scopes: ['widgets:write'], note: null },
  realmId: 'realm-1',
  userId: 'ada',
  version: '7',
};

const NONCE = newApprovalNonce();
const hashOf = (change: Partial<AccountCanonicalInput> = {}) =>
  opHashOf(accountCanonicalRequest({ ...INPUT, ...change }), NONCE).toString(
    'hex'
  );

describe('what an approval of an account operation is bound to (#1665)', () => {
  it('is the same call, however it is written', () => {
    expect(hashOf({ method: 'PUT' })).toBe(hashOf());
    expect(hashOf({ body: { note: null, scopes: ['widgets:write'] } })).toBe(
      hashOf()
    );
    expect(hashOf({ body: undefined })).toBe(hashOf({ body: null }));
    expect(hashOf({ query: undefined })).toBe(hashOf({ query: {} }));
  });

  it.each<[string, Partial<AccountCanonicalInput>]>([
    ['the operation', { operationId: 'account.agents.update' }],
    ['the method', { method: 'POST' }],
    ['a path parameter', { params: { agentId: 'agent-2' } }],
    ['the query', { query: { dryRun: 'true' } }],
    ['one more member of the query', { query: { dryRun: 'false', x: '1' } }],
    ['the body', { body: { scopes: ['widgets:write', 'x'], note: null } }],
    ['a member left out', { body: { scopes: ['widgets:write'] } }],
    ['the realm', { realmId: 'realm-2' }],
    ['the person', { userId: 'bob' }],
    ['the version of the row', { version: '8' }],
  ])('differs with %s', (_what, change) => {
    expect(hashOf(change)).not.toBe(hashOf());
  });

  it('refuses what has no canonical form, and quotes none of it', () => {
    const secret = 'the-key-of-the-request';
    for (const change of [
      { body: { key: Buffer.from(secret) } },
      { body: { at: new Date(0), secret } },
      { body: { count: Number.NaN, secret } },
      { params: [secret] },
      { query: new Map([['key', secret]]) },
    ]) {
      const attempt = () => accountCanonicalRequest({ ...INPUT, ...change });
      expect(attempt).toThrow(CanonicalRequestError);
      expect(attempt).not.toThrow(new RegExp(secret));
    }
  });

  it('has a challenge purpose of its own', () => {
    expect(ACCOUNT_APPROVAL_PURPOSE).toBe('qauth-account-approval');
  });
});
