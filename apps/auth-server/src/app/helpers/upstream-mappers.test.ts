import type { FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import {
  mappedAttributeRows,
  stillAcceptedAttributes,
} from './upstream-mapped-attributes';
import { mappedUpstreamAttributes } from './upstream-mappers';

/**
 * What an upstream provider's claim mappers give a sign-in (#713): the
 * realm's profile schema decides which attributes and which values are
 * taken, and every row is the provider's own and unverified. The language is
 * tested in `@qauth-labs/shared-claim-mappers`, the writes in
 * `upstream-sign-in.test.ts` and `upstream-sign-in.integration.test.ts`.
 */

const REALM = 'realm-1';
const CORP = { providerType: 'oidc_corp' } as const;

const field = (name: string, extra: Record<string, unknown> = {}) => ({
  name,
  label: name,
  help: null,
  type: 'text',
  required: false,
  editor: 'user',
  validators: [],
  ...extra,
});

const FIELDS = [
  field('department', { validators: [{ kind: 'length', min: 2, max: 10 }] }),
  field('name'),
  field('birthdate', { type: 'date' }),
];

function server(
  definitions: readonly unknown[],
  fields: readonly unknown[] | null = FIELDS
) {
  const listByProvider = vi.fn(async () =>
    definitions.map((definition) => ({ definition }))
  );
  const get = vi.fn(async () =>
    fields === null ? undefined : { policies: { userProfile: { fields } } }
  );
  return {
    fastify: {
      repositories: { upstreamProviderMappers: { listByProvider } },
      policyStore: { get },
    } as unknown as FastifyInstance,
    listByProvider,
    get,
  };
}

const DEPARTMENT = {
  claim: ['org', 'unit'],
  attribute: 'department',
  transform: 'trim',
};

describe('mappedUpstreamAttributes (#713)', () => {
  const claims = {
    name: 'Ada Lovelace',
    given_name: 'Ada',
    org: { unit: ' Research ' },
    birthdate: '1815-12-10',
  };

  it("applies the provider's own mappers, then the default ones the schema has a field for", async () => {
    const { fastify, listByProvider } = server([
      DEPARTMENT,
      { claim: ['birthdate'], attribute: 'birthdate' },
    ]);
    expect(
      await mappedUpstreamAttributes(fastify, {
        realmId: REALM,
        provider: CORP,
        claims,
      })
    ).toEqual([
      { attribute: 'department', value: 'Research' },
      { attribute: 'birthdate', value: '1815-12-10' },
      // `givenName` is no field of this realm's schema.
      { attribute: 'name', value: 'Ada Lovelace' },
    ]);
    expect(listByProvider).toHaveBeenCalledExactlyOnceWith(REALM, CORP);
  });

  it('gives no value the field refuses, and none for a claim that is not there', async () => {
    const { fastify } = server([
      DEPARTMENT,
      { claim: ['born'], attribute: 'birthdate' },
    ]);
    const give = (sent: Record<string, unknown>) =>
      mappedUpstreamAttributes(fastify, {
        realmId: REALM,
        provider: CORP,
        claims: sent,
      });
    expect(
      await give({
        org: { unit: 'Research and Development' },
        born: 'yesterday',
      })
    ).toEqual([]);
    expect(await give({})).toEqual([]);
  });

  it('gives nothing outside the schema, whatever a stored mapper says', async () => {
    const stored = [
      { claim: ['name'], attribute: 'costCentre' },
      { claim: ['name'], attribute: 'sub' },
      { claim: ['name'], attribute: 'emailVerified' },
    ];
    const permissive = [field('sub'), field('emailVerified')];
    expect(
      await mappedUpstreamAttributes(server(stored, permissive).fastify, {
        realmId: REALM,
        provider: CORP,
        claims,
      })
    ).toEqual([]);
    // A realm with no stored policies has no schema.
    expect(
      await mappedUpstreamAttributes(server([DEPARTMENT], null).fastify, {
        realmId: REALM,
        provider: CORP,
        claims,
      })
    ).toEqual([]);
  });
});

describe('stillAcceptedAttributes (#713)', () => {
  it("keeps what the realm's schema takes now, read in the transaction", async () => {
    const { fastify, get } = server([]);
    const tx = {} as never;
    expect(
      await stillAcceptedAttributes(
        fastify,
        REALM,
        [
          { attribute: 'department', value: 'Research' },
          { attribute: 'department', value: 'a value now too long' },
          { attribute: 'nickname', value: 'Ada' },
        ],
        tx
      )
    ).toEqual([{ attribute: 'department', value: 'Research' }]);
    expect(get).toHaveBeenCalledExactlyOnceWith(REALM, tx);
  });

  it('reads nothing for nothing', async () => {
    const { fastify, get } = server([]);
    expect(await stillAcceptedAttributes(fastify, REALM, [])).toEqual([]);
    expect(get).not.toHaveBeenCalled();
  });
});

describe('mappedAttributeRows (#713)', () => {
  it("writes the provider's type as the source, and never a verified value", () => {
    expect(
      mappedAttributeRows({}, 'oidc_corp', [
        { attribute: 'department', value: 'Research' },
      ])
    ).toEqual([
      {
        source: 'oidc_corp',
        attrKey: 'department',
        attrValue: 'Research',
        verified: false,
        expiresAt: null,
        provenance: null,
      },
    ]);
  });
});
