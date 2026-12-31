import { describe, expect, it, vi } from 'vitest';

// The route helpers import `config/env`, which validates required env at
// module load; stub it so the unit run needs no real environment. The badge
// window is the only key the representation reads.
vi.mock('../../config/env', () => ({
  env: {
    NODE_ENV: 'test',
    DATABASE_URL: 'postgresql://test:test@localhost:5432/test',
    EMAIL_FROM_ADDRESS: 'noreply@example.com',
    EMAIL_BASE_URL: 'http://localhost:3000',
    DEFAULT_REALM_NAME: 'master',
    DYNAMIC_CLIENT_BADGE_DAYS: 30,
  },
}));

import { familyConsentSchema } from '../schemas/family-consents';
import type { ConsentWithClient } from './consent-management';
import { toFamilyConsent } from './family-consents';

/**
 * The account API's representation of a consent names its client by the
 * client display rules (#915, #691), the rules the consent screen uses (#593,
 * ADR-019 Decision 6). The account console's connected apps render that
 * member, so a name the client declared about itself is only ever its labelled declared
 * name, never the app's identity.
 */

const GRANTED_AT = Date.parse('2026-11-02T10:00:00.000Z');

/** One active consent with its client, as the repository reads it. */
function row(client: Partial<ConsentWithClient> = {}): ConsentWithClient {
  return {
    id: '0199fa10-5c6d-7e8f-9a0b-1c2d3e4f5a6b',
    userId: '0199f9a0-11aa-7b22-8c33-4d44e55f6601',
    oauthClientId: '0199f9b2-3c4d-7e5f-8a6b-7c8d9e0f1a2b',
    realmId: '0199f99e-4a5b-7c6d-8e7f-8091a2b3c4d5',
    scopes: ['openid'],
    resourceScopes: {},
    grantedAt: GRANTED_AT,
    revokedAt: null,
    clientClientId: 'https://notes.example.com/client.json',
    clientName: 'Example Notes',
    clientMetadata: { registrationType: 'cimd' },
    clientDynamicRegisteredAt: null,
    clientCreatedAt: Date.now() - 400 * 24 * 60 * 60 * 1000,
    clientProvisionedByOperator: false,
    clientVerifiedDomain: null,
    ...client,
  };
}

/** `toFamilyConsent`, checked against the route's response schema on every call. */
function represent(consent: ConsentWithClient) {
  const result = toFamilyConsent(consent);
  expect(familyConsentSchema.safeParse(result).success).toBe(true);
  return result;
}

describe('toFamilyConsent (#915, #691)', () => {
  it("names the grant's client by its display data", () => {
    expect(represent(row())).toEqual({
      id: '0199fa10-5c6d-7e8f-9a0b-1c2d3e4f5a6b',
      client_id: 'https://notes.example.com/client.json',
      client_name: 'Example Notes',
      scopes: ['openid'],
      grantedAt: '2026-11-02T10:00:00.000Z',
      client: {
        kind: 'cimd',
        verifiedDomain: {
          host: 'notes.example.com',
          registrableDomain: 'example.com',
          sharedHosting: false,
        },
        declaredName: 'Example Notes',
        newClient: false,
      },
    });
  });

  it('shows a declared name with bidi controls that imitates a verified domain only as the declared name', () => {
    // A self-registered client names itself after another app's verified
    // domain, with a right-to-left override that would reverse what follows
    // it and a lookalike digit for the `l`.
    const declared = '‮moc.elpmaxe‬ notes.examp1e.com⁦';
    const { client } = represent(
      row({
        clientClientId: '01890f4e-7a3b-7c1d-8e2f-000000000001',
        clientName: declared,
        clientMetadata: { registrationType: 'dynamic' },
        clientDynamicRegisteredAt: Date.now() - 60_000,
      })
    );

    expect(client.kind).toBe('unverified');
    expect(client).not.toHaveProperty('verifiedDomain');
    expect(client.newClient).toBe(true);
    // Stripped of every bidi control, and carried only as the declared name.
    expect(client.declaredName).toBe('moc.elpmaxe notes.examp1e.com');
    expect(client.declaredName).not.toMatch(/[‪-‮⁦-⁩]/u);
    const { declaredName, ...verified } = client;
    expect(declaredName).toBeDefined();
    expect(JSON.stringify(verified)).not.toContain('examp');
  });

  it('names a CIMD client by the host it was fetched from, whatever domain its declared name claims', () => {
    // The metadata document is served from a lookalike host, and the name in
    // it claims the domain the lookalike imitates, inside an embedding.
    const { client } = represent(
      row({
        clientClientId: 'https://notes.exampie.com/client.json',
        clientName: '‫notes.example.com‬',
      })
    );

    expect(client).toEqual({
      kind: 'cimd',
      verifiedDomain: {
        host: 'notes.exampie.com',
        registrableDomain: 'exampie.com',
        sharedHosting: false,
      },
      declaredName: 'notes.example.com',
      newClient: false,
    });
  });

  it('marks a CIMD client the realm stored a short while ago as new (#1870)', () => {
    expect(
      represent(row({ clientCreatedAt: Date.now() - 60_000 })).client.newClient
    ).toBe(true);
    expect(represent(row()).client.newClient).toBe(false);
  });

  it('names an operator-provisioned client by the domain an admin set', () => {
    const { client } = represent(
      row({
        clientClientId: 'notes',
        clientName: 'notes.example.com',
        clientMetadata: null,
        clientProvisionedByOperator: true,
        clientVerifiedDomain: 'exampie.com',
      })
    );

    expect(client).toMatchObject({
      kind: 'admin_registered',
      verifiedDomain: { host: 'exampie.com', registrableDomain: 'exampie.com' },
      declaredName: 'notes.example.com',
    });
  });

  it('describes a client with a verified domain that no operator vouches for as unverified', () => {
    const { client } = represent(
      row({
        clientClientId: 'notes',
        clientMetadata: null,
        clientProvisionedByOperator: false,
        clientVerifiedDomain: 'notes.example.com',
      })
    );

    expect(client).toEqual({
      kind: 'unverified',
      declaredName: 'Example Notes',
      newClient: false,
    });
  });

  it('leaves the declared name out when nothing showable is left of it', () => {
    const { client, client_name } = represent(row({ clientName: '‮​ ' }));

    expect(client).not.toHaveProperty('declaredName');
    expect(client.kind).toBe('cimd');
    // `client_name` keeps the raw value for the callers that read it.
    expect(client_name).toBe('‮​ ');
  });

  it('never carries a redirect, a logo or federation data', () => {
    const { client } = represent(
      row({
        clientMetadata: {
          registrationType: 'cimd',
          logo_uri: 'https://cdn.example.net/l.png',
        },
      })
    );

    expect(Object.keys(client).sort()).toEqual([
      'declaredName',
      'kind',
      'newClient',
      'verifiedDomain',
    ]);
  });
});
