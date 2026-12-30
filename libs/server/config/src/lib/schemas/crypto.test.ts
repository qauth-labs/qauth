import { describe, expect, it } from 'vitest';

import {
  cryptoEnvSchema,
  DEFAULT_CLASSICAL_SIGNING_ALGORITHM_MODE,
  DEFAULT_HYBRID_SIGNING_ALGORITHM_MODE,
  defaultPqcHbsSigningThreads,
  HASH_BASED_SIGNING_ALGORITHM_MODES,
  HYBRID_SIGNING_ALGORITHM_MODES,
  LEGACY_SIGNING_ALGORITHM_MODES,
  MAX_PQC_HBS_SIGNING_THREADS,
  SIGNING_ALGORITHM_MODES,
  signingModeWarnings,
} from './crypto';

describe('cryptoEnvSchema (SIGNING_ALGORITHM_MODE)', () => {
  it('defaults to the P-384, ML-DSA-87 and SLH-DSA-SHA2-128f set when unset (#1195)', () => {
    const parsed = cryptoEnvSchema.parse({});
    expect(parsed.SIGNING_ALGORITHM_MODE).toBe(
      'ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f'
    );
    expect(parsed.SIGNING_ALGORITHM_MODE).toBe(
      DEFAULT_HYBRID_SIGNING_ALGORITHM_MODE
    );
    expect(parsed.configuredSigningAlgorithmMode).toBeUndefined();
    // ES384 first: a realm's new keys are P-384, with ML-DSA-87 and SLH-DSA.
    expect(parsed.enabledSignatureAlgorithms).toEqual([
      'ES384',
      'ML-DSA-87',
      'SLH-DSA-SHA2-128f',
      'ML-DSA-65',
      'ML-DSA-44',
      'EdDSA',
    ]);
  });

  it('follows the switch when unset: ecdsa-p384 with HYBRID_SIGNING_ENABLED=false (#1195)', () => {
    for (const off of ['false', '0']) {
      const parsed = cryptoEnvSchema.parse({ HYBRID_SIGNING_ENABLED: off });
      expect(parsed.HYBRID_SIGNING_ENABLED).toBe(false);
      expect(parsed.SIGNING_ALGORITHM_MODE).toBe('ecdsa-p384');
      expect(parsed.SIGNING_ALGORITHM_MODE).toBe(
        DEFAULT_CLASSICAL_SIGNING_ALGORITHM_MODE
      );
      expect(parsed.enabledSignatureAlgorithms).toEqual(['ES384', 'EdDSA']);
    }
  });

  // ADR-005, the 2026-12-05 amendment: the values of before stay accepted,
  // and no longer hold a realm on Ed25519.
  it.each([
    ['ed25519', 'false', 'ecdsa-p384'],
    ['ed25519+ml-dsa-65', 'true', 'ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f'],
    ['ed25519+ml-dsa-65', undefined, 'ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f'],
  ] as const)('reads %s (switch %s) as %s (#1195)', (value, hybrid, mode) => {
    const parsed = cryptoEnvSchema.parse({
      SIGNING_ALGORITHM_MODE: value,
      ...(hybrid === undefined ? {} : { HYBRID_SIGNING_ENABLED: hybrid }),
    });
    expect(parsed.SIGNING_ALGORITHM_MODE).toBe(mode);
    expect(parsed.configuredSigningAlgorithmMode).toBe(value);
    expect(parsed.enabledSignatureAlgorithms).toEqual(
      SIGNING_ALGORITHM_MODES[mode]
    );
    // No value names EdDSA first any more: a realm's new keys are P-384.
    expect(parsed.enabledSignatureAlgorithms[0]).toBe('ES384');
  });

  it('reads every value of before as a mode, and names no Ed25519 mode itself (#1195)', () => {
    expect(Object.keys(LEGACY_SIGNING_ALGORITHM_MODES)).toEqual([
      'ed25519',
      'ed25519+ml-dsa-65',
    ]);
    for (const mode of Object.keys(SIGNING_ALGORITHM_MODES)) {
      expect(mode.startsWith('ed25519'), mode).toBe(false);
    }
  });

  // #1245: the mode's own classical algorithm and ML-DSA set come first among
  // their kind, because a realm's new keys get the first of each.
  it.each([
    ['ecdsa-p384', ['ES384', 'EdDSA']],
    [
      'ecdsa-p384+ml-dsa-65',
      [
        'ES384',
        'ML-DSA-65',
        'ML-DSA-87',
        'ML-DSA-44',
        'EdDSA',
        'SLH-DSA-SHA2-128f',
      ],
    ],
    [
      'ecdsa-p384+ml-dsa-87',
      [
        'ES384',
        'ML-DSA-87',
        'ML-DSA-65',
        'ML-DSA-44',
        'EdDSA',
        'SLH-DSA-SHA2-128f',
      ],
    ],
    // #1248: a mode that names the hash-based set lists it right after its
    // ML-DSA set; every other hybrid mode lists it last.
    [
      'ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f',
      [
        'ES384',
        'ML-DSA-87',
        'SLH-DSA-SHA2-128f',
        'ML-DSA-65',
        'ML-DSA-44',
        'EdDSA',
      ],
    ],
    [
      'ecdsa-p384+ml-dsa-65+slh-dsa-sha2-128f',
      [
        'ES384',
        'ML-DSA-65',
        'SLH-DSA-SHA2-128f',
        'ML-DSA-87',
        'ML-DSA-44',
        'EdDSA',
      ],
    ],
  ] as const)(
    'enables %s with its own algorithms first (#1245, #1248)',
    (mode, enabled) => {
      // A mode that names no ML-DSA set takes the switch off (#1195).
      const hybrid = (
        HYBRID_SIGNING_ALGORITHM_MODES as readonly string[]
      ).includes(mode);
      const parsed = cryptoEnvSchema.parse({
        SIGNING_ALGORITHM_MODE: mode,
        HYBRID_SIGNING_ENABLED: String(hybrid),
      });
      expect(parsed.SIGNING_ALGORITHM_MODE).toBe(mode);
      expect(parsed.enabledSignatureAlgorithms).toEqual(enabled);
    }
  );

  it('enables both classical algorithms in every mode, and both ML-DSA sets in every hybrid one', () => {
    for (const [mode, enabled] of Object.entries(SIGNING_ALGORITHM_MODES) as [
      string,
      readonly string[],
    ][]) {
      expect(enabled, mode).toEqual(expect.arrayContaining(['EdDSA', 'ES384']));
      const hybrid = (
        HYBRID_SIGNING_ALGORITHM_MODES as readonly string[]
      ).includes(mode);
      expect(enabled.includes('ML-DSA-65'), mode).toBe(hybrid);
      expect(enabled.includes('ML-DSA-87'), mode).toBe(hybrid);
      // #1241: ML-DSA-44 signs plain ML-DSA tokens only, under the same modes.
      expect(enabled.includes('ML-DSA-44'), mode).toBe(hybrid);
      // #1248: the hash-based set too, so a realm keeps its sets either way.
      expect(enabled.includes('SLH-DSA-SHA2-128f'), mode).toBe(hybrid);
    }
  });

  // ADR-022, the 2026-12-05 amendment: no mode names an SLH-DSA key without an
  // ML-DSA key, or with an Ed25519 key, and the names say which do.
  it('names the hash-based set only in its two P-384 modes, right after the ML-DSA set (#1248)', () => {
    for (const [mode, enabled] of Object.entries(SIGNING_ALGORITHM_MODES) as [
      string,
      readonly string[],
    ][]) {
      const names = (
        HASH_BASED_SIGNING_ALGORITHM_MODES as readonly string[]
      ).includes(mode);
      expect(mode.endsWith('+slh-dsa-sha2-128f'), mode).toBe(names);
      if (!enabled.includes('SLH-DSA-SHA2-128f')) continue;
      const firstMlDsa = enabled.findIndex((algorithm) =>
        algorithm.startsWith('ML-DSA-')
      );
      expect(enabled[firstMlDsa + 1] === 'SLH-DSA-SHA2-128f', mode).toBe(names);
      if (names) {
        expect(enabled[0], mode).toBe('ES384');
        expect(
          (HYBRID_SIGNING_ALGORITHM_MODES as readonly string[]).includes(mode),
          mode
        ).toBe(true);
      } else {
        expect(enabled.at(-1), mode).toBe('SLH-DSA-SHA2-128f');
      }
    }
  });

  it('names the hash-based set by default (#1195, ADR-022)', () => {
    const parsed = cryptoEnvSchema.parse({});
    expect(
      (HASH_BASED_SIGNING_ALGORITHM_MODES as readonly string[]).includes(
        parsed.SIGNING_ALGORITHM_MODE
      )
    ).toBe(true);
  });

  it('rejects an unknown mode at parse time', () => {
    expect(() =>
      cryptoEnvSchema.parse({ SIGNING_ALGORITHM_MODE: 'ml-dsa-only' })
    ).toThrow();
  });
});

describe('cryptoEnvSchema (HYBRID_SIGNING_ENABLED coupling — #245)', () => {
  const SEED = Buffer.alloc(32, 7).toString('base64url'); // a valid 32-byte seed

  it('is on by default (ADR-018 §3 as amended by #1191), with no ML-DSA key required (#1195)', () => {
    const parsed = cryptoEnvSchema.parse({});
    expect(parsed.HYBRID_SIGNING_ENABLED).toBe(true);
    expect(parsed.JWT_MLDSA_PRIVATE_KEY).toBeUndefined();
  });

  // The rule of before stands: a switch that is on, set or by default, with
  // a mode that names no ML-DSA set stops the boot, and says both ways out.
  it.each([
    ['ed25519', 'true'],
    ['ecdsa-p384', 'true'],
    ['ed25519', undefined],
    ['ecdsa-p384', undefined],
  ] as const)(
    'stops with %s and the switch %s: the mode names no ML-DSA set (fail-fast)',
    (mode, hybrid) => {
      expect(() =>
        cryptoEnvSchema.parse({
          ...(hybrid === undefined ? {} : { HYBRID_SIGNING_ENABLED: hybrid }),
          SIGNING_ALGORITHM_MODE: mode,
          JWT_MLDSA_PRIVATE_KEY: SEED,
        })
      ).toThrow(
        `HYBRID_SIGNING_ENABLED is true (its default since 0.2.11 when unset), which requires a SIGNING_ALGORITHM_MODE that names an ML-DSA set, but SIGNING_ALGORITHM_MODE=${mode} names none. To sign classical tokens only, set HYBRID_SIGNING_ENABLED=false. To sign hybrid tokens, remove SIGNING_ALGORITHM_MODE, whose default is then 'ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f', or set one of 'ecdsa-p384+ml-dsa-65', 'ecdsa-p384+ml-dsa-87', 'ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f', 'ecdsa-p384+ml-dsa-65+slh-dsa-sha2-128f'.`
      );
    }
  );

  it.each(['ed25519', 'ecdsa-p384'])(
    'signs classical tokens with %s and the switch off',
    (mode) => {
      const parsed = cryptoEnvSchema.parse({
        HYBRID_SIGNING_ENABLED: 'false',
        SIGNING_ALGORITHM_MODE: mode,
      });
      expect(parsed.HYBRID_SIGNING_ENABLED).toBe(false);
      expect(parsed.SIGNING_ALGORITHM_MODE).toBe('ecdsa-p384');
    }
  );

  it.each([
    'ed25519+ml-dsa-65',
    'ecdsa-p384+ml-dsa-65',
    'ecdsa-p384+ml-dsa-87',
    'ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f',
    'ecdsa-p384+ml-dsa-65+slh-dsa-sha2-128f',
  ])('enables hybrid signing with %s', (mode) => {
    const parsed = cryptoEnvSchema.parse({
      HYBRID_SIGNING_ENABLED: 'true',
      SIGNING_ALGORITHM_MODE: mode,
    });
    expect(parsed.HYBRID_SIGNING_ENABLED).toBe(true);
  });

  it('enabling needs no ML-DSA key variable: the key store holds the pair (#491)', () => {
    const parsed = cryptoEnvSchema.parse({
      HYBRID_SIGNING_ENABLED: 'true',
      SIGNING_ALGORITHM_MODE: 'ed25519+ml-dsa-65',
    });
    expect(parsed.HYBRID_SIGNING_ENABLED).toBe(true);
    expect(parsed.JWT_MLDSA_PRIVATE_KEY).toBeUndefined();
  });

  it('accepts a fully-coherent hybrid configuration', () => {
    const parsed = cryptoEnvSchema.parse({
      HYBRID_SIGNING_ENABLED: 'true',
      SIGNING_ALGORITHM_MODE: 'ed25519+ml-dsa-65',
      JWT_MLDSA_PRIVATE_KEY: SEED,
      JWT_MLDSA_KID: 'k1-mldsa',
    });
    expect(parsed.HYBRID_SIGNING_ENABLED).toBe(true);
    expect(parsed.JWT_MLDSA_PRIVATE_KEY).toBe(SEED);
    expect(parsed.JWT_MLDSA_KID).toBe('k1-mldsa');
  });
});

// The delivery of a hybrid token's ML-DSA-65 signature is not configured:
// PQC_TOKEN_DELIVERY (#1232) and PQC_SELF_CONTAINED_ACK (#875) are removed keys,
// refused before this schema runs (registry/removed.ts).
describe('cryptoEnvSchema (the PQC delivery is not a setting — #875, #1232)', () => {
  const hybridBase = {
    HYBRID_SIGNING_ENABLED: 'true' as const,
    SIGNING_ALGORITHM_MODE: 'ed25519+ml-dsa-65' as const,
    JWT_MLDSA_PRIVATE_KEY: Buffer.alloc(32, 7).toString('base64url'),
  };

  it.each(['PQC_TOKEN_DELIVERY', 'PQC_SELF_CONTAINED_ACK'])(
    'reads no %s: the key is removed',
    (name) => {
      const parsed = cryptoEnvSchema.parse({
        ...hybridBase,
        [name]: 'reference',
      });
      expect(parsed).not.toHaveProperty(name);
    }
  );
});

describe('cryptoEnvSchema (ML-DSA seed validation — #248 F8)', () => {
  const VALID_SEED = Buffer.alloc(32, 7).toString('base64url');
  const HYBRID_ON = {
    HYBRID_SIGNING_ENABLED: 'true',
    SIGNING_ALGORITHM_MODE: 'ed25519+ml-dsa-65',
  } as const;

  it('accepts a base64url seed that decodes to exactly 32 bytes', () => {
    const parsed = cryptoEnvSchema.parse({
      ...HYBRID_ON,
      JWT_MLDSA_PRIVATE_KEY: VALID_SEED,
    });
    expect(parsed.JWT_MLDSA_PRIVATE_KEY).toBe(VALID_SEED);
  });

  it('rejects a seed that decodes to fewer than 32 bytes (truncated key)', () => {
    expect(() =>
      cryptoEnvSchema.parse({
        ...HYBRID_ON,
        JWT_MLDSA_PRIVATE_KEY: Buffer.alloc(31, 7).toString('base64url'),
      })
    ).toThrow(/decodes to 31 bytes, expected exactly 32/);
  });

  it('rejects a seed that decodes to more than 32 bytes', () => {
    expect(() =>
      cryptoEnvSchema.parse({
        ...HYBRID_ON,
        JWT_MLDSA_PRIVATE_KEY: Buffer.alloc(64, 7).toString('base64url'),
      })
    ).toThrow(/decodes to 64 bytes, expected exactly 32/);
  });

  it('rejects standard base64 (+ / =) — base64url is the required encoding', () => {
    // `Buffer.from(_, 'base64url')` would happily decode this to ~32 bytes, so
    // the alphabet has to be checked explicitly or the length check is a lie.
    const standardBase64 = Buffer.alloc(32, 251).toString('base64');
    expect(standardBase64).toMatch(/[+/=]/);
    expect(() =>
      cryptoEnvSchema.parse({
        ...HYBRID_ON,
        JWT_MLDSA_PRIVATE_KEY: standardBase64,
      })
    ).toThrow(/not unpadded base64url/);
  });

  it('rejects a seed containing characters outside the base64url alphabet', () => {
    expect(() =>
      cryptoEnvSchema.parse({
        ...HYBRID_ON,
        JWT_MLDSA_PRIVATE_KEY: `${VALID_SEED.slice(0, -2)}!!`,
      })
    ).toThrow(/not unpadded base64url/);
  });

  it('validates a CONFIGURED seed even while hybrid signing is off', () => {
    // Staging the key before flipping the flag must surface a bad seed now,
    // not at the moment PQC signing is enabled in production.
    expect(() =>
      cryptoEnvSchema.parse({
        HYBRID_SIGNING_ENABLED: 'false',
        JWT_MLDSA_PRIVATE_KEY: Buffer.alloc(16, 7).toString('base64url'),
      })
    ).toThrow(/expected exactly 32/);
  });

  it('stays silent when no seed is configured at all', () => {
    expect(() => cryptoEnvSchema.parse({})).not.toThrow();
  });

  it('never echoes the seed value into the error message', () => {
    const badSeed = Buffer.alloc(31, 9).toString('base64url');
    const error = (() => {
      try {
        cryptoEnvSchema.parse({ ...HYBRID_ON, JWT_MLDSA_PRIVATE_KEY: badSeed });
        return null;
      } catch (e: unknown) {
        return e as Error;
      }
    })();
    expect(error).not.toBeNull();
    expect(error?.message).not.toContain(badSeed);
  });

  it('reports the PATH field when the bad seed came from a file', async () => {
    const { mkdtemp, writeFile } = await import('node:fs/promises');
    const { join } = await import('node:path');
    const { tmpdir } = await import('node:os');
    const dir = await mkdtemp(join(tmpdir(), 'qauth-mldsa-'));
    const file = join(dir, 'seed');
    await writeFile(file, Buffer.alloc(8, 3).toString('base64url'), 'utf-8');

    const error = (() => {
      try {
        cryptoEnvSchema.parse({
          ...HYBRID_ON,
          JWT_MLDSA_PRIVATE_KEY_PATH: file,
        });
        return null;
      } catch (e: unknown) {
        return e as Error;
      }
    })();
    expect(error?.message).toContain('JWT_MLDSA_PRIVATE_KEY_PATH');
  });
});

describe('cryptoEnvSchema (PQC_HBS_SIGNING_THREADS — #1248)', () => {
  it('defaults to the available parallelism minus one, at least one', () => {
    const parsed = cryptoEnvSchema.parse({});
    expect(parsed.PQC_HBS_SIGNING_THREADS).toBe(defaultPqcHbsSigningThreads());
    expect(defaultPqcHbsSigningThreads(1)).toBe(1);
    expect(defaultPqcHbsSigningThreads(2)).toBe(1);
    expect(defaultPqcHbsSigningThreads(4)).toBe(3);
    expect(defaultPqcHbsSigningThreads(1024)).toBe(MAX_PQC_HBS_SIGNING_THREADS);
  });

  it('takes a whole number of threads from 1 to the maximum', () => {
    expect(
      cryptoEnvSchema.parse({ PQC_HBS_SIGNING_THREADS: '6' })
        .PQC_HBS_SIGNING_THREADS
    ).toBe(6);
    for (const value of [
      '0',
      '-1',
      '1.5',
      'many',
      String(MAX_PQC_HBS_SIGNING_THREADS + 1),
    ]) {
      expect(
        () => cryptoEnvSchema.parse({ PQC_HBS_SIGNING_THREADS: value }),
        value
      ).toThrow();
    }
  });
});

describe('signingModeWarnings (#1195)', () => {
  const warningsOf = (env: Record<string, string>) =>
    signingModeWarnings(cryptoEnvSchema.parse(env)).map(
      (warning) => warning.message
    );

  it('says nothing about the defaults, or about a mode of now with its hash-based set', () => {
    expect(warningsOf({})).toEqual([]);
    expect(warningsOf({ HYBRID_SIGNING_ENABLED: 'false' })).toEqual([]);
    expect(
      warningsOf({
        SIGNING_ALGORITHM_MODE: 'ecdsa-p384+ml-dsa-65+slh-dsa-sha2-128f',
      })
    ).toEqual([]);
    expect(
      warningsOf({
        HYBRID_SIGNING_ENABLED: 'false',
        SIGNING_ALGORITHM_MODE: 'ecdsa-p384',
      })
    ).toEqual([]);
  });

  it('warns about a value of before, pointing to the ADR-005 amendment', () => {
    const [classical] = warningsOf({
      HYBRID_SIGNING_ENABLED: 'false',
      SIGNING_ALGORITHM_MODE: 'ed25519',
    });
    expect(classical).toContain(
      "SIGNING_ALGORITHM_MODE=ed25519 is a value of before 0.2.11, read as 'ecdsa-p384'"
    );
    expect(classical).toContain('a new P-384 key,');
    expect(classical).toContain(
      'https://docs.qauth.dev/reference/records/adr/005-pqc-hybrid-signing/'
    );

    const hybrid = warningsOf({
      HYBRID_SIGNING_ENABLED: 'true',
      SIGNING_ALGORITHM_MODE: 'ed25519+ml-dsa-65',
    });
    // Read as the default mode, which names the hash-based set: one warning.
    expect(hybrid).toHaveLength(1);
    expect(hybrid[0]).toContain(
      "SIGNING_ALGORITHM_MODE=ed25519+ml-dsa-65 is a value of before 0.2.11, read as 'ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f'"
    );
    expect(hybrid[0]).toContain('a new P-384 hybrid key set');
  });

  it.each(['ecdsa-p384+ml-dsa-87', 'ecdsa-p384+ml-dsa-65'])(
    'warns about the hybrid mode %s without the hash-based set, pointing to the ADR-022 amendment',
    (mode) => {
      const warnings = signingModeWarnings(
        cryptoEnvSchema.parse({ SIGNING_ALGORITHM_MODE: mode })
      );
      expect(warnings).toEqual([
        {
          variable: 'SIGNING_ALGORITHM_MODE',
          message: expect.stringContaining(
            `SIGNING_ALGORITHM_MODE=${mode} names no hash-based set`
          ),
        },
      ]);
      expect(warnings[0]?.message).toContain(
        'A realm whose set has one keeps it'
      );
      expect(warnings[0]?.message).toContain(`Use '${mode}+slh-dsa-sha2-128f'`);
      expect(warnings[0]?.message).toContain(
        'https://docs.qauth.dev/reference/records/adr/022-pqc-signature-delivery/'
      );
      // The value it names is a mode the setting takes.
      expect(Object.keys(SIGNING_ALGORITHM_MODES)).toContain(
        `${mode}+slh-dsa-sha2-128f`
      );
    }
  );
});
