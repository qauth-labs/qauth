import { describe, expect, it } from 'vitest';

import {
  adminCreateBodySchema,
  credentialsUpdateBodySchema,
  grantCreateBodySchema,
  roleCreateBodySchema,
  serviceAccountCreateBodySchema,
} from './representation';

/**
 * The request bodies of the administration of admins (#1320): what each
 * takes and refuses before an approval is filed or a route runs, since
 * filing parses a body with its route's own schema.
 */

const REALM = '0199fa20-0000-7000-8000-00000000bbbb';
const PUBLIC_KEY = {
  kty: 'EC',
  crv: 'P-256',
  x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
  y: 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
  kid: 'ci-1',
};

describe('a service account’s keys (#1320)', () => {
  const body = (keys: unknown[]) => ({
    name: 'ci-import',
    client_id: 'ci-import',
    jwks: { keys },
  });

  it('takes public keys', () => {
    expect(
      serviceAccountCreateBodySchema.safeParse(body([PUBLIC_KEY])).success
    ).toBe(true);
  });

  it('refuses a key with any private member, naming why', () => {
    for (const member of [
      'd',
      'p',
      'q',
      'dp',
      'dq',
      'qi',
      'oth',
      'k',
      'priv',
    ]) {
      const parsed = serviceAccountCreateBodySchema.safeParse(
        body([PUBLIC_KEY, { ...PUBLIC_KEY, kid: 'ci-2', [member]: 'c2VjcmV0' }])
      );
      expect(parsed.success, member).toBe(false);
      expect(JSON.stringify(parsed.error?.issues), member).toContain(
        'private member'
      );
    }
  });

  it('takes its keys as jwks or as an https jwksUri, one of the two', () => {
    const { jwks: _jwks, ...named } = body([PUBLIC_KEY]);
    expect(serviceAccountCreateBodySchema.safeParse(named).success).toBe(false);
    expect(
      serviceAccountCreateBodySchema.safeParse({
        ...named,
        jwksUri: 'https://ci.example.com/jwks',
      }).success
    ).toBe(true);
    expect(
      serviceAccountCreateBodySchema.safeParse({
        ...named,
        jwksUri: 'http://ci.example.com/jwks',
      }).success
    ).toBe(false);
    expect(
      serviceAccountCreateBodySchema.safeParse({
        ...body([PUBLIC_KEY]),
        jwksUri: 'https://ci.example.com/jwks',
      }).success
    ).toBe(false);
  });

  it('refuses a URL or a client_id too long to show an approver in full', () => {
    const { jwks: _jwks, ...named } = body([PUBLIC_KEY]);
    const at = (length: number) =>
      'https://ci.example.com/'.padEnd(length, 'a');
    const parse = (value: unknown) =>
      serviceAccountCreateBodySchema.safeParse(value).success;
    expect(parse({ ...named, jwksUri: at(1000) })).toBe(true);
    expect(parse({ ...named, jwksUri: at(1001) })).toBe(false);
    expect(
      parse({ ...body([PUBLIC_KEY]), client_id: '\u202e'.repeat(200) })
    ).toBe(false);
  });

  it('names its client by the OAuth client_id, and refuses a name outside the grammar', () => {
    const { client_id: _clientId, ...unnamed } = body([PUBLIC_KEY]);
    expect(
      serviceAccountCreateBodySchema.safeParse({
        ...unnamed,
        clientId: 'ci-import',
      }).success
    ).toBe(false);
    expect(
      serviceAccountCreateBodySchema.safeParse({
        ...body([PUBLIC_KEY]),
        name: 'CI Import',
      }).success
    ).toBe(false);
  });
});

describe('where a grant applies (#1320)', () => {
  const role = { builtIn: 'viewer' };

  it('takes one realm, every realm by name, or neither', () => {
    for (const schema of [adminCreateBodySchema, grantCreateBodySchema]) {
      expect(schema.safeParse({ role }).success).toBe(true);
      expect(schema.safeParse({ role, targetRealmId: REALM }).success).toBe(
        true
      );
      expect(schema.safeParse({ role, everyRealm: true }).success).toBe(true);
    }
  });

  it('never reads every realm from a null, a star or a false', () => {
    for (const schema of [adminCreateBodySchema, grantCreateBodySchema]) {
      expect(schema.safeParse({ role, targetRealmId: null }).success).toBe(
        false
      );
      expect(schema.safeParse({ role, targetRealmId: '*' }).success).toBe(
        false
      );
      expect(schema.safeParse({ role, everyRealm: false }).success).toBe(false);
      expect(
        schema.safeParse({ role, targetRealmId: REALM, everyRealm: true })
          .success
      ).toBe(false);
    }
  });

  it('refuses a member it does not know', () => {
    expect(
      grantCreateBodySchema.safeParse({ role, expiresInMinutes: 5 }).success
    ).toBe(false);
    expect(
      adminCreateBodySchema.safeParse({ role, password: 'x' }).success
    ).toBe(false);
  });
});

describe('the other bodies (#1320)', () => {
  it('changes credentials by removing some, issuing an enrolment link, or both, never neither', () => {
    const id = '0199fa20-5e1a-7000-8000-0000000000c1';
    expect(credentialsUpdateBodySchema.safeParse({}).success).toBe(false);
    expect(
      credentialsUpdateBodySchema.safeParse({ remove: [id] }).success
    ).toBe(true);
    expect(
      credentialsUpdateBodySchema.safeParse({ remove: [id, id] }).success
    ).toBe(false);
    expect(
      credentialsUpdateBodySchema.safeParse({ enrolment: {} }).success
    ).toBe(true);
    expect(
      credentialsUpdateBodySchema.safeParse({
        enrolment: { expiresInMinutes: 1441 },
      }).success
    ).toBe(false);
  });

  it('names a custom role in the grammar of the catalog', () => {
    expect(
      roleCreateBodySchema.safeParse({
        name: 'auditor',
        permissions: ['events.read'],
      }).success
    ).toBe(true);
    expect(
      roleCreateBodySchema.safeParse({
        name: 'Auditor',
        permissions: ['events.read'],
      }).success
    ).toBe(false);
  });
});
