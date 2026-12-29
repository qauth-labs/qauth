import { dataJsonSchema, getEventType } from '@qauth-labs/shared-events';
import { describe, expect, it } from 'vitest';

import {
  DEFAULT_KEY_PREPUBLISH_DAYS,
  DEFAULT_KEY_RETIRED_RETENTION_DAYS,
  DEFAULT_KEY_ROTATION_PERIOD_DAYS,
  defaultAlgorithmOf,
  defaultCompanionOf,
  getKeyPurpose,
  hybridCompanionsOf,
  isHybridCompanion,
  isKeyPurpose,
  isLeadAlgorithm,
  KEY_ALGORITHM_KINDS,
  KEY_ALGORITHMS,
  KEY_PURPOSES,
  type KeyPurposeDefinition,
  leadAlgorithmsOf,
  leadsHybridSet,
  shareKeyPlace,
  STANDARD_REALM_KEY_PURPOSES,
} from './key-purposes';

/** ADR-019 Decision 9's list, with the two purposes added on 2026-10-10 and ADR-014/016's pair. */
const ADR_019_PURPOSES = [
  'token_signing',
  // #1241: the keys of plain ML-DSA tokens, apart from the hybrid pairs'.
  'ml_dsa_token_signing',
  'event_signing',
  'federation_entity',
  'trust_anchor',
  'oid4vp_request_signing',
  'oid4vp_response_encryption',
  'data_at_rest',
  'cookie_hmac',
  'webhook_signing',
  'upstream_client_assertion',
  'agent_upstream_identity',
  'agent_wrap',
];

/** `realm_keys.purpose` and `realm_keys.algorithm` are varchar(64) and varchar(32). */
const PURPOSE_COLUMN_LENGTH = 64;
const ALGORITHM_COLUMN_LENGTH = 32;

const entries = Object.entries(KEY_PURPOSES) as [
  string,
  KeyPurposeDefinition,
][];

describe('KEY_PURPOSES', () => {
  it('holds exactly the purposes of ADR-019 Decision 9', () => {
    expect(Object.keys(KEY_PURPOSES).sort()).toEqual(
      [...ADR_019_PURPOSES].sort()
    );
  });

  describe.each(entries)('%s', (name, definition) => {
    it('has a description, a kind, algorithms, a scoped flag, a published flag and a rotation default', () => {
      expect(typeof definition.description).toBe('string');
      expect(definition.description.length).toBeGreaterThan(0);
      expect(['signing', 'encryption', 'symmetric']).toContain(definition.kind);
      expect(Array.isArray(definition.algorithms)).toBe(true);
      expect(definition.algorithms.length).toBeGreaterThan(0);
      expect(typeof definition.scoped).toBe('boolean');
      expect(typeof definition.published).toBe('boolean');
      expect(definition.rotation).toBeDefined();
      if (definition.rotation.mode === 'automatic') {
        expect(Number.isInteger(definition.rotation.periodDays)).toBe(true);
        expect(definition.rotation.periodDays).toBeGreaterThan(0);
      } else {
        expect(definition.rotation).toEqual({ mode: 'manual' });
      }
    });

    it('lists only known algorithms of its own kind, without repeats', () => {
      for (const algorithm of definition.algorithms) {
        expect(KEY_ALGORITHMS).toContain(algorithm);
        expect(KEY_ALGORITHM_KINDS[algorithm]).toBe(definition.kind);
      }
      expect(new Set(definition.algorithms).size).toBe(
        definition.algorithms.length
      );
    });

    it('defaults to one of its algorithms', () => {
      expect(definition.algorithms).toContain(definition.defaultAlgorithm);
    });

    it('is never published when it is symmetric', () => {
      if (definition.kind === 'symmetric')
        expect(definition.published).toBe(false);
    });

    it('names a hybrid companion only among its own algorithms, beside an ES384 default (#1195)', () => {
      if (definition.hybridCompanion === undefined) {
        expect(definition.hybridCompanions).toBeUndefined();
        return;
      }
      expect(definition.algorithms).toContain(definition.hybridCompanion);
      expect(definition.defaultAlgorithm).toBe('ES384');
      expect(definition.hybridCompanion).not.toBe(definition.defaultAlgorithm);
      // The default companion is one of the companions a realm may choose.
      expect(hybridCompanionsOf(definition)).toContain(
        definition.hybridCompanion
      );
      for (const companion of hybridCompanionsOf(definition)) {
        expect(definition.algorithms).toContain(companion);
        expect(companion).not.toBe(definition.defaultAlgorithm);
      }
    });

    it('fits the purpose and algorithm columns of realm_keys', () => {
      expect(name.length).toBeLessThanOrEqual(PURPOSE_COLUMN_LENGTH);
      expect(name).toMatch(/^[a-z][a-z0-9_]*$/);
      for (const algorithm of definition.algorithms) {
        expect(algorithm.length).toBeLessThanOrEqual(ALGORITHM_COLUMN_LENGTH);
      }
    });

    it('cannot be changed at run time', () => {
      expect(Object.isFrozen(definition)).toBe(true);
      expect(Object.isFrozen(definition.algorithms)).toBe(true);
      if (definition.hybridCompanions !== undefined) {
        expect(Object.isFrozen(definition.hybridCompanions)).toBe(true);
      }
      if (definition.leadAlgorithms !== undefined) {
        expect(Object.isFrozen(definition.leadAlgorithms)).toBe(true);
      }
    });

    it('counts its default algorithm among its leads, its own signing algorithms (#1245)', () => {
      const leads = leadAlgorithmsOf(definition);
      expect(leads).toContain(definition.defaultAlgorithm);
      for (const lead of leads) {
        expect(definition.algorithms).toContain(lead);
        expect(isHybridCompanion(definition, lead)).toBe(false);
      }
    });
  });

  it('cannot gain or lose a purpose at run time', () => {
    expect(Object.isFrozen(KEY_PURPOSES)).toBe(true);
  });

  it('scopes webhook signing, upstream client assertions and upstream app identities, and nothing else', () => {
    const scoped = entries
      .filter(([, definition]) => definition.scoped)
      .map(([name]) => name);
    expect(scoped.sort()).toEqual([
      'agent_upstream_identity',
      'upstream_client_assertion',
      'webhook_signing',
    ]);
  });

  it('pairs token and event signing for hybrid signing, with ML-DSA-87 by default (ADR-005, #1195, #1235)', () => {
    const hybrid = entries.filter(
      ([, definition]) => definition.hybridCompanion !== undefined
    );
    expect(
      hybrid.map(([name, definition]) => [name, definition.hybridCompanion])
    ).toEqual([
      ['token_signing', 'ML-DSA-87'],
      ['event_signing', 'ML-DSA-87'],
    ]);
    expect(KEY_PURPOSES.event_signing.hashBasedCompanion).toBe(
      'SLH-DSA-SHA2-128f'
    );
  });

  it('lets every classical token and event key lead a set of its own, RS256 included (#1235)', () => {
    for (const purpose of ['token_signing', 'event_signing'] as const) {
      const definition = KEY_PURPOSES[purpose];
      for (const algorithm of ['EdDSA', 'ES384', 'RS256']) {
        expect(leadsHybridSet(definition, algorithm)).toBe(true);
      }
      for (const algorithm of [
        'ML-DSA-65',
        'ML-DSA-87',
        'SLH-DSA-SHA2-128f',
        'ES256',
      ]) {
        expect(leadsHybridSet(definition, algorithm)).toBe(false);
      }
      // RS256 is a key place of its own, beside the lead place.
      expect(shareKeyPlace(definition, 'RS256', 'ES384')).toBe(false);
    }
    // No other purpose pairs its keys.
    for (const [name, definition] of entries) {
      if (name === 'token_signing' || name === 'event_signing') continue;
      for (const algorithm of definition.algorithms) {
        expect(leadsHybridSet(definition, algorithm)).toBe(false);
      }
    }
  });

  it('lets a realm pair its token keys with ML-DSA-87 instead (#1198)', () => {
    const definition = KEY_PURPOSES.token_signing;
    expect(KEY_ALGORITHMS).toContain('ML-DSA-87');
    expect(KEY_ALGORITHM_KINDS['ML-DSA-87']).toBe('signing');
    expect(hybridCompanionsOf(definition)).toEqual(['ML-DSA-65', 'ML-DSA-87']);
    expect(isHybridCompanion(definition, 'ML-DSA-87')).toBe(true);
    expect(isHybridCompanion(definition, 'ML-DSA-65')).toBe(true);
    expect(isHybridCompanion(definition, 'EdDSA')).toBe(false);
    // The event key's sets take the same companions (#1235).
    expect(isHybridCompanion(KEY_PURPOSES.event_signing, 'ML-DSA-65')).toBe(
      true
    );
    expect(hybridCompanionsOf(KEY_PURPOSES.event_signing)).toEqual([
      'ML-DSA-65',
      'ML-DSA-87',
    ]);
  });

  it('signs tokens and events with EdDSA or ES384, one at a time (#1245)', () => {
    // ES384 is the token key's default since #1195, and the event key's
    // since it moves with its post-quantum partners (ADR-022 §7, step 5).
    expect(KEY_PURPOSES.token_signing.defaultAlgorithm).toBe('ES384');
    expect(KEY_PURPOSES.event_signing.defaultAlgorithm).toBe('ES384');
    for (const purpose of ['token_signing', 'event_signing'] as const) {
      const definition = KEY_PURPOSES[purpose];
      expect(definition.algorithms).toContain('ES384');
      expect(leadAlgorithmsOf(definition)).toEqual(['EdDSA', 'ES384']);
      expect(isLeadAlgorithm(definition, 'ES384')).toBe(true);
      expect(isLeadAlgorithm(definition, 'RS256')).toBe(false);
      // EdDSA and ES384 take one place: a realm holds one active key of either.
      expect(shareKeyPlace(definition, 'EdDSA', 'ES384')).toBe(true);
      expect(shareKeyPlace(definition, 'ES384', 'RS256')).toBe(false);
    }
    expect(KEY_ALGORITHM_KINDS.ES384).toBe('signing');
    // Only the two purposes whose keys the mode chooses take ES384.
    expect(
      entries
        .filter(([, definition]) =>
          (definition.algorithms as readonly string[]).includes('ES384')
        )
        .map(([name]) => name)
    ).toEqual(['token_signing', 'event_signing']);
    // A purpose with one lead keeps its algorithms apart.
    expect(shareKeyPlace(KEY_PURPOSES.cookie_hmac, 'HS256', 'HS256')).toBe(
      true
    );
    expect(leadAlgorithmsOf(KEY_PURPOSES.cookie_hmac)).toEqual(['HS256']);
  });

  it.each([
    // A list without an ML-DSA set falls back to the default, ML-DSA-87 (#1195).
    [['EdDSA', 'ES384'], 'EdDSA', 'ML-DSA-87'],
    [['ES384', 'EdDSA'], 'ES384', 'ML-DSA-87'],
    [['EdDSA', 'ML-DSA-65', 'ML-DSA-87', 'ES384'], 'EdDSA', 'ML-DSA-65'],
    [['ES384', 'ML-DSA-65', 'ML-DSA-87', 'EdDSA'], 'ES384', 'ML-DSA-65'],
    [['ES384', 'ML-DSA-87', 'ML-DSA-65', 'EdDSA'], 'ES384', 'ML-DSA-87'],
    [['EdDSA'], 'EdDSA', 'ML-DSA-87'],
  ])(
    'takes the default key and companion from the mode %j (#1245)',
    (enabled, algorithm, companion) => {
      expect(defaultAlgorithmOf(KEY_PURPOSES.token_signing, enabled)).toBe(
        algorithm
      );
      expect(defaultCompanionOf(KEY_PURPOSES.token_signing, enabled)).toBe(
        companion
      );
      // Every other purpose keeps its own default.
      expect(
        defaultAlgorithmOf(KEY_PURPOSES.oid4vp_request_signing, enabled)
      ).toBe('ES256');
      expect(defaultAlgorithmOf(KEY_PURPOSES.cookie_hmac, enabled)).toBe(
        'HS256'
      );
    }
  );

  it('gives the federation purposes no post-quantum key until OpenID Federation signs (#1198)', () => {
    // ML-DSA-87 joins them as the second key of a hybrid pair with the work
    // that makes either purpose sign anything; until then their keys are
    // classical, and no pair is made for them.
    for (const purpose of ['federation_entity', 'trust_anchor'] as const) {
      const definition = KEY_PURPOSES[purpose];
      expect(definition.algorithms).not.toContain('ML-DSA-87');
      expect(definition.algorithms).not.toContain('ML-DSA-65');
      expect(hybridCompanionsOf(definition)).toEqual([]);
    }
  });

  it('keeps the trust anchor, and only it, to federation-operator deployments', () => {
    const operatorOnly = entries
      .filter(([, definition]) => definition.federationOperatorOnly === true)
      .map(([name]) => name);
    expect(operatorOnly).toEqual(['trust_anchor']);
  });

  it('rotates every automatic purpose on the 90-day default', () => {
    for (const [, definition] of entries) {
      if (definition.rotation.mode === 'automatic') {
        expect(definition.rotation.periodDays).toBe(
          DEFAULT_KEY_ROTATION_PERIOD_DAYS
        );
      }
    }
    expect(DEFAULT_KEY_ROTATION_PERIOD_DAYS).toBe(90);
  });

  it('rotates manually every purpose whose key or public half a party outside the deployment holds', () => {
    const manual = entries
      .filter(([, definition]) => definition.rotation.mode === 'manual')
      .map(([name]) => name);
    expect(manual.sort()).toEqual([
      'agent_upstream_identity',
      'federation_entity',
      'oid4vp_request_signing',
      'trust_anchor',
      'upstream_client_assertion',
      'webhook_signing',
    ]);
  });

  it('shows the secret of webhook signing once, and of no other purpose', () => {
    const shown = entries.filter(
      ([, definition]) => definition.secretShownOnce === true
    );

    expect(shown.map(([name]) => name)).toEqual(['webhook_signing']);
    for (const [, definition] of shown) {
      expect(definition).toMatchObject({
        kind: 'symmetric',
        scoped: true,
        published: false,
      });
    }
  });

  it('defaults the rotation windows to ADR-019: 7 days published before signing, 14 after', () => {
    expect(DEFAULT_KEY_PREPUBLISH_DAYS).toBe(7);
    expect(DEFAULT_KEY_RETIRED_RETENTION_DAYS).toBe(14);
    expect(DEFAULT_KEY_PREPUBLISH_DAYS).toBeLessThan(
      DEFAULT_KEY_ROTATION_PERIOD_DAYS
    );
  });

  it('pins the algorithms the wire depends on', () => {
    expect(KEY_PURPOSES.oid4vp_request_signing.algorithms).toEqual(['ES256']);
    expect(KEY_PURPOSES.oid4vp_response_encryption.algorithms).toEqual([
      'ECDH-ES',
    ]);
    expect(KEY_PURPOSES.token_signing.defaultAlgorithm).toBe('ES384');
    expect(KEY_PURPOSES.token_signing.algorithms).toContain('EdDSA');
    expect(KEY_PURPOSES.token_signing.algorithms).toContain('RS256');
  });
});

// `key.emergency_retired` (#540) names the retired key's purpose, one of the
// purposes whose keys QAuth publishes: a verifier outside QAuth holds only
// those. The event contract lists them by hand, since the shared layer cannot
// import this table; this keeps the two lists equal.
describe('the purposes key.emergency_retired names', () => {
  it('are exactly the published purposes', () => {
    const definition = getEventType(
      'urn:qauth:event:key.emergency_retired:v1-rc.0'
    );
    if (definition === undefined)
      throw new Error('key.emergency_retired is not registered');
    const purpose = (
      dataJsonSchema(definition)['properties'] as Record<string, unknown>
    )['purpose'] as Record<string, unknown>;
    const published = Object.entries(KEY_PURPOSES)
      .filter(([, rule]) => rule.published)
      .map(([name]) => name);
    expect(published.length).toBeGreaterThan(0);
    expect([...(purpose['x-extensible-enum'] as string[])].sort()).toEqual(
      published.sort()
    );
  });
});

describe('STANDARD_REALM_KEY_PURPOSES', () => {
  it('names the four keys every new realm gets', () => {
    expect(STANDARD_REALM_KEY_PURPOSES).toEqual([
      'token_signing',
      'event_signing',
      'cookie_hmac',
      'data_at_rest',
    ]);
  });

  it('names only unscoped purposes any deployment may create', () => {
    for (const purpose of STANDARD_REALM_KEY_PURPOSES) {
      const definition = getKeyPurpose(purpose);
      expect(definition.scoped).toBe(false);
      expect(definition.federationOperatorOnly).not.toBe(true);
    }
  });
});

describe('isKeyPurpose', () => {
  it('accepts every registered purpose', () => {
    for (const name of ADR_019_PURPOSES) expect(isKeyPurpose(name)).toBe(true);
  });

  it('refuses unknown names and inherited object members', () => {
    for (const name of [
      '',
      'TOKEN_SIGNING',
      'token-signing',
      'constructor',
      'toString',
    ]) {
      expect(isKeyPurpose(name)).toBe(false);
    }
  });
});
