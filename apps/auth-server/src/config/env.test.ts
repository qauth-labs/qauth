import {
  ACR_VALUE_STYLES,
  ATTACK_POTENTIAL_RESISTANCE_ORDER,
  DEFAULT_KEY_STORAGE_ATTACK_POTENTIAL,
  SUBJECT_RESOLUTION_STRATEGY_IDS,
  VERIFIER_PROFILE_IDS,
} from '@qauth-labs/fastify-plugin-federation';
import {
  assuranceEnvSchema,
  DEV_SESSION_COOKIE_SECRET_DEFAULT,
  federationEnvSchema,
  keyAttestationEnvSchema,
  PUBLISHED_SESSION_COOKIE_SECRETS,
} from '@qauth-labs/server-config';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

/**
 * Env-schema parsing tests for config fields added in the env-hardening
 * batch. Covers the REQUIRE_VERIFIED_ACCOUNT `z.coerce.boolean()` footgun
 * (F-08) and its deprecated REQUIRE_EMAIL_VERIFIED alias, the
 * SESSION_COOKIE_SECRET production guard (F-12), the boot refusal of the
 * removed private-address SSRF switches (#481), EGRESS_ALLOWLIST_PATH, and the
 * ENABLE_SWAGGER default (F-07). Without these, a future refactor could
 * silently re-introduce the bug.
 *
 * It is also where the OID4VP_VERIFIER_PROFILE ↔ VerifierProfile cross-lib pin
 * lives (#299) — see the last describe block for why this file, of all files.
 */

const JWT_PRIVATE_KEY =
  '-----BEGIN PRIVATE KEY-----\nMEECAQAwEwYHKoZIzj0CAQYIKoZIzj0DAQcEJzAlBgkqhkiG9w0BBw0BAgMEBQQE\nBicqAwQBZw==\n-----END PRIVATE KEY-----';

const PROD_SECRET = 'a-strong-secret-of-at-least-32-characters-xxxxxxxxxxxxxxx';

const BASE: Record<string, string | undefined> = {
  DATABASE_URL: 'postgresql://u:p@localhost:5431/qauth',
  EMAIL_FROM_ADDRESS: 'noreply@example.com',
  EMAIL_BASE_URL: 'http://localhost:3000',
  JWT_ISSUER: 'http://localhost:3000',
  JWT_PRIVATE_KEY,
};

function setEnv(overrides: Record<string, string | undefined>) {
  // Clear env, then re-apply the merged map via isStubbed process.env.
  // Avoid Object.defineProperty on process.env (Node rejects non-enumerable).
  for (const k of Object.keys(process.env)) {
    if (!(k in BASE) && !(k in overrides)) continue;
    delete process.env[k];
  }
  for (const [k, v] of Object.entries({ ...BASE, ...overrides })) {
    if (v === undefined) {
      delete process.env[k];
    } else {
      process.env[k] = v;
    }
  }
  vi.resetModules();
}

beforeEach(() => {
  // Both names of the verified-account gate are cleared here, because a case
  // that leaves an invalid value behind would fail every later import. The
  // removed private-address switches too, and the two removed PQC delivery
  // settings (#875, #1232): one left set fails every later import. And DB_POOL_MAX, which a pool of one refuses.
  setEnv({
    NODE_ENV: 'development',
    REQUIRE_VERIFIED_ACCOUNT: undefined,
    REQUIRE_EMAIL_VERIFIED: undefined,
    CIMD_ALLOW_PRIVATE_ADDRESSES: undefined,
    ID_JAG_ALLOW_PRIVATE_ADDRESSES: undefined,
    PQC_TOKEN_DELIVERY: undefined,
    PQC_SELF_CONTAINED_ACK: undefined,
    EGRESS_ALLOWLIST_PATH: undefined,
    DB_POOL_MAX: undefined,
    WEBAUTHN_ENABLED: undefined,
    DPOP_ENABLED: undefined,
    ID_JAG_JWKS_CACHE_TTL: undefined,
  });
});

/**
 * `setEnv` only deletes keys it is told about, so both names of the gate are
 * cleared EXPLICITLY. A value left behind by an earlier case would otherwise
 * turn a later one into a conflict.
 */
function setGateEnv(gate: {
  REQUIRE_VERIFIED_ACCOUNT?: string;
  REQUIRE_EMAIL_VERIFIED?: string;
}) {
  setEnv({
    NODE_ENV: 'development',
    REQUIRE_VERIFIED_ACCOUNT: gate.REQUIRE_VERIFIED_ACCOUNT,
    REQUIRE_EMAIL_VERIFIED: gate.REQUIRE_EMAIL_VERIFIED,
  });
}

describe('REQUIRE_VERIFIED_ACCOUNT parsing (F-08 footgun guard)', () => {
  it('"false" string → false (NOT true — the z.coerce.boolean footgun)', async () => {
    setGateEnv({ REQUIRE_VERIFIED_ACCOUNT: 'false' });
    const mod = await import('./env');
    expect(mod.env.REQUIRE_VERIFIED_ACCOUNT).toBe(false);
  });

  it('rejects a non-true/false value (strict enum, not silent coercion)', async () => {
    setGateEnv({ REQUIRE_VERIFIED_ACCOUNT: '0' });
    await expect(import('./env')).rejects.toThrow(/REQUIRE_VERIFIED_ACCOUNT/);
  });

  it('"true" string → true', async () => {
    setGateEnv({ REQUIRE_VERIFIED_ACCOUNT: 'true' });
    const mod = await import('./env');
    expect(mod.env.REQUIRE_VERIFIED_ACCOUNT).toBe(true);
  });

  // Default true since 2026-10-19 (ANT-2026-SPEMY9GU): an unverified account
  // must not sign in, or register-then-login tells free addresses from taken.
  it('unset → true (the default), with no deprecation warning', async () => {
    setGateEnv({});
    const mod = await import('./env');
    expect(mod.env.REQUIRE_VERIFIED_ACCOUNT).toBe(true);
    expect(mod.envDeprecationWarnings).toEqual([]);
  });

  it('blank → true, as `${REQUIRE_VERIFIED_ACCOUNT:-}` in docker-compose.yml expands to', async () => {
    setGateEnv({ REQUIRE_VERIFIED_ACCOUNT: '', REQUIRE_EMAIL_VERIFIED: '' });
    const mod = await import('./env');
    expect(mod.env.REQUIRE_VERIFIED_ACCOUNT).toBe(true);
    expect(mod.envDeprecationWarnings).toEqual([]);
  });
});

/**
 * REQUIRE_EMAIL_VERIFIED is the deprecated name of the same gate (renamed
 * 2026-10-09). It keeps working through the 1.x deprecation window. The
 * behaviour does not change: for a password account, the proof of a verified
 * account is still the confirmed address.
 */
describe('REQUIRE_EMAIL_VERIFIED deprecated alias', () => {
  it.each([
    ['true', true],
    ['false', false],
  ])('the old name alone still sets the gate (%s)', async (raw, expected) => {
    setGateEnv({ REQUIRE_EMAIL_VERIFIED: raw });
    const mod = await import('./env');
    expect(mod.env.REQUIRE_VERIFIED_ACCOUNT).toBe(expected);
  });

  it('the old name alone produces one boot deprecation warning', async () => {
    setGateEnv({ REQUIRE_EMAIL_VERIFIED: 'true' });
    const mod = await import('./env');
    expect(mod.envDeprecationWarnings).toEqual([
      {
        variable: 'REQUIRE_EMAIL_VERIFIED',
        replacement: 'REQUIRE_VERIFIED_ACCOUNT',
        message: expect.stringContaining(
          'Rename it to REQUIRE_VERIFIED_ACCOUNT'
        ),
      },
    ]);
  });

  it('the new name alone produces no deprecation warning', async () => {
    setGateEnv({ REQUIRE_VERIFIED_ACCOUNT: 'true' });
    const mod = await import('./env');
    expect(mod.envDeprecationWarnings).toEqual([]);
  });

  it('the old name never reaches the app env, so no reader can bypass the resolved gate', async () => {
    setGateEnv({ REQUIRE_EMAIL_VERIFIED: 'true' });
    const mod = await import('./env');
    expect(mod.env).not.toHaveProperty('REQUIRE_EMAIL_VERIFIED');
  });

  it('both names set to the same value boot, and still warn about the old one', async () => {
    setGateEnv({
      REQUIRE_VERIFIED_ACCOUNT: 'true',
      REQUIRE_EMAIL_VERIFIED: 'true',
    });
    const mod = await import('./env');
    expect(mod.env.REQUIRE_VERIFIED_ACCOUNT).toBe(true);
    expect(mod.envDeprecationWarnings).toHaveLength(1);
  });

  it.each([
    ['true', 'false'],
    ['false', 'true'],
  ])(
    'fails the boot when REQUIRE_VERIFIED_ACCOUNT=%s and REQUIRE_EMAIL_VERIFIED=%s disagree',
    async (current, alias) => {
      setGateEnv({
        REQUIRE_VERIFIED_ACCOUNT: current,
        REQUIRE_EMAIL_VERIFIED: alias,
      });
      await expect(import('./env')).rejects.toThrow(
        `REQUIRE_VERIFIED_ACCOUNT=${current} and REQUIRE_EMAIL_VERIFIED=${alias} disagree`
      );
    }
  );

  it('rejects a non-true/false value under the old name too', async () => {
    setGateEnv({ REQUIRE_EMAIL_VERIFIED: '0' });
    await expect(import('./env')).rejects.toThrow(/REQUIRE_EMAIL_VERIFIED/);
  });
});

describe('service roles and key material (#495)', () => {
  /** A process without the signer: no private key of its own. */
  function setApiEnv(overrides: Record<string, string | undefined> = {}) {
    setEnv({
      NODE_ENV: 'development',
      SERVICE_ROLES: 'api',
      JWT_PRIVATE_KEY: undefined,
      JWT_PRIVATE_KEY_PATH: undefined,
      HYBRID_SIGNING_ENABLED: undefined,
      SIGNING_ALGORITHM_MODE: undefined,
      ...overrides,
    });
  }

  afterEach(() => {
    setEnv({
      SERVICE_ROLES: undefined,
      JWT_PRIVATE_KEY_PATH: undefined,
      HYBRID_SIGNING_ENABLED: undefined,
      SIGNING_ALGORITHM_MODE: undefined,
      KEK: undefined,
    });
  });

  it('parses a process without the signer and without a private key', async () => {
    setApiEnv();
    const mod = await import('./env');
    expect(mod.env.SERVICE_ROLES).toEqual(['api']);
    expect(mod.env.JWT_PRIVATE_KEY).toBeUndefined();
  });

  it('refuses a key file by name before reading it', async () => {
    // The file does not exist: the refusal must name the variable, not the
    // missing file the JWT schema would report if it read it first.
    setApiEnv({ JWT_PRIVATE_KEY_PATH: '/nonexistent/qauth-ed25519.pem' });
    const refused = import('./env');
    await expect(refused).rejects.toThrow(
      /JWT_PRIVATE_KEY_PATH is set, but SERVICE_ROLES=api does not hold the signer role/
    );
    await expect(refused).rejects.not.toThrow(/not found/);
  });

  it('refuses the KEK by name', async () => {
    setApiEnv({ KEK: Buffer.alloc(32, 1).toString('base64') });
    await expect(import('./env')).rejects.toMatchObject({
      name: 'ServiceRoleBootError',
      problems: [expect.objectContaining({ variable: 'KEK' })],
    });
  });

  it('parses hybrid signing without the signer: the process verifies hybrid tokens (#491)', async () => {
    setApiEnv({
      HYBRID_SIGNING_ENABLED: 'true',
      SIGNING_ALGORITHM_MODE: 'ed25519+ml-dsa-65',
    });
    const mod = await import('./env');
    expect(mod.env.HYBRID_SIGNING_ENABLED).toBe(true);
    expect(mod.env.SERVICE_ROLES).toEqual(['api']);
  });
});

describe('SESSION_COOKIE_SECRET production guard (F-12)', () => {
  it('refuses every published value when NODE_ENV=production, on every role', async () => {
    expect(PUBLISHED_SESSION_COOKIE_SECRETS).toEqual([
      DEV_SESSION_COOKIE_SECRET_DEFAULT,
      // What `.env.docker.example` shipped before #493.
      'change-me-to-a-strong-secret-at-least-32-characters',
    ]);
    try {
      // A published value around whitespace, as a secrets file often ends, is
      // just as public.
      for (const secret of PUBLISHED_SESSION_COOKIE_SECRETS.flatMap((value) => [
        value,
        `${value}\n`,
        ` ${value} `,
      ])) {
        for (const roles of [
          'all',
          'web',
          'api',
          'signer',
          'signer,delivery',
        ]) {
          setEnv({
            NODE_ENV: 'production',
            SESSION_COOKIE_SECRET: secret,
            SERVICE_ROLES: roles,
            // A process without the signer refuses a key variable first.
            JWT_PRIVATE_KEY:
              roles.includes('signer') || roles === 'all'
                ? JWT_PRIVATE_KEY
                : undefined,
          });
          await expect(import('./env'), `${roles} ${secret}`).rejects.toThrow(
            /SESSION_COOKIE_SECRET is set to a value QAuth's examples published/
          );
        }
      }
    } finally {
      setEnv({ SERVICE_ROLES: undefined });
    }
  });

  it('accepts the published development value outside production, where it is never imported', async () => {
    setEnv({
      NODE_ENV: 'development',
      SESSION_COOKIE_SECRET: DEV_SESSION_COOKIE_SECRET_DEFAULT,
    });
    const mod = await import('./env');
    expect(mod.env.SESSION_COOKIE_SECRET).toBe(
      DEV_SESSION_COOKIE_SECRET_DEFAULT
    );
  });

  it('leaves it unset when unset or blank: the realm key store holds the cookie key (#493)', async () => {
    for (const value of [undefined, '', '   ']) {
      setEnv({ NODE_ENV: 'development', SESSION_COOKIE_SECRET: value });
      const mod = await import('./env');
      expect(
        mod.env.SESSION_COOKIE_SECRET,
        JSON.stringify(value)
      ).toBeUndefined();
    }
  });

  it('does not ask for it in production, on any role: the signer supplies the cookie key (#493)', async () => {
    try {
      for (const roles of [
        'all',
        'web',
        'api',
        'web,signer',
        'signer,delivery',
      ]) {
        setEnv({
          NODE_ENV: 'production',
          SESSION_COOKIE_SECRET: undefined,
          SERVICE_ROLES: roles,
          // A process without the signer refuses a key variable first.
          JWT_PRIVATE_KEY:
            roles.includes('signer') || roles === 'all'
              ? JWT_PRIVATE_KEY
              : undefined,
        });
        try {
          const mod = await import('./env');
          expect(mod.env.SESSION_COOKIE_SECRET).toBeUndefined();
        } catch (error) {
          // Production asks other things of a bare test environment (a
          // process without the signer needs SIGNER_URL); the session secret
          // must not be among them.
          expect(String(error), roles).not.toMatch(/SESSION_COOKIE_SECRET/);
        }
      }
    } finally {
      setEnv({ SERVICE_ROLES: undefined });
    }
  });

  it('still refuses a secret shorter than 32 characters', async () => {
    setEnv({ NODE_ENV: 'development', SESSION_COOKIE_SECRET: 'too-short' });
    await expect(import('./env')).rejects.toThrow(/at least 32 characters/);
  });

  it('accepts a strong secret when NODE_ENV=production', async () => {
    setEnv({ NODE_ENV: 'production', SESSION_COOKIE_SECRET: PROD_SECRET });
    const mod = await import('./env');
    expect(mod.env.SESSION_COOKIE_SECRET).toBe(PROD_SECRET);
  });
});

/**
 * The removed private-address switches (#481).
 *
 * `CIMD_ALLOW_PRIVATE_ADDRESSES` and `ID_JAG_ALLOW_PRIVATE_ADDRESSES` turned
 * the SSRF guard off on outbound fetches. The egress allowlist
 * (`EGRESS_ALLOWLIST_PATH`) and the test-only egress client replace them, so a
 * deployment that still sets one must not boot, whatever the value and the
 * NODE_ENV, and the error must name the replacement.
 */
describe('the removed private-address switches stop the boot (#481)', () => {
  const SWITCHES = [
    'CIMD_ALLOW_PRIVATE_ADDRESSES',
    'ID_JAG_ALLOW_PRIVATE_ADDRESSES',
  ] as const;

  it.each(
    SWITCHES.flatMap((name) =>
      (['production', 'development', 'test'] as const).flatMap((nodeEnv) =>
        ['true', 'false'].map((value) => [name, value, nodeEnv] as const)
      )
    )
  )(
    '%s=%s fails the boot when NODE_ENV=%s, naming the replacement',
    async (name, value, nodeEnv) => {
      setEnv({
        NODE_ENV: nodeEnv,
        SESSION_COOKIE_SECRET: PROD_SECRET,
        [name]: value,
      });

      const boot = import('./env');
      await expect(boot).rejects.toThrow(
        `${name} was removed in 0.2.0 and is set.`
      );
      await expect(boot).rejects.toThrow('EGRESS_ALLOWLIST_PATH');
    }
  );

  it('names both variables when both are set', async () => {
    setEnv({
      NODE_ENV: 'production',
      SESSION_COOKIE_SECRET: PROD_SECRET,
      CIMD_ALLOW_PRIVATE_ADDRESSES: 'true',
      ID_JAG_ALLOW_PRIVATE_ADDRESSES: 'true',
    });

    const boot = import('./env');
    await expect(boot).rejects.toThrow(
      'CIMD_ALLOW_PRIVATE_ADDRESSES was removed'
    );
    await expect(boot).rejects.toThrow(
      'ID_JAG_ALLOW_PRIVATE_ADDRESSES was removed'
    );
  });

  it('boots when they are blank, as docker-compose forwards an unset variable', async () => {
    setEnv({
      NODE_ENV: 'production',
      SESSION_COOKIE_SECRET: PROD_SECRET,
      CIMD_ALLOW_PRIVATE_ADDRESSES: '',
      ID_JAG_ALLOW_PRIVATE_ADDRESSES: '',
    });
    const mod = await import('./env');

    expect(mod.env).not.toHaveProperty('CIMD_ALLOW_PRIVATE_ADDRESSES');
    expect(mod.env).not.toHaveProperty('ID_JAG_ALLOW_PRIVATE_ADDRESSES');
  });
});

/**
 * PQC delivery (#875, #1232). The server only ever delivered a hybrid token's
 * ML-DSA-65 signature by reference, so `PQC_TOKEN_DELIVERY=self-contained` and
 * its acknowledgement `PQC_SELF_CONTAINED_ACK` were accepted and did nothing;
 * #875 made them stop the boot. Since #1232 every way a verifier gets the
 * signature is always on, and `PQC_TOKEN_DELIVERY` is a removed key too.
 */
describe('PQC delivery settings, removed keys, stop the boot (#875, #1232)', () => {
  it.each(['reference', 'self-contained'])(
    'refuses PQC_TOKEN_DELIVERY=%s, naming the ways that apply',
    async (value) => {
      setEnv({
        NODE_ENV: 'production',
        SESSION_COOKIE_SECRET: PROD_SECRET,
        PQC_TOKEN_DELIVERY: value,
      });

      const boot = import('./env');
      await expect(boot).rejects.toThrow(
        'PQC_TOKEN_DELIVERY was removed in 0.2.11 and is set.'
      );
      await expect(boot).rejects.toThrow('GET /pqc/signature');
    }
  );

  it('refuses PQC_SELF_CONTAINED_ACK, a removed key, naming the delivery that applies', async () => {
    setEnv({
      NODE_ENV: 'production',
      SESSION_COOKIE_SECRET: PROD_SECRET,
      PQC_SELF_CONTAINED_ACK: 'false',
    });

    const boot = import('./env');
    await expect(boot).rejects.toThrow(
      'PQC_SELF_CONTAINED_ACK was removed in 0.2.4 and is set.'
    );
    await expect(boot).rejects.toThrow('GET /pqc/signature');
  });

  it('boots with both blank, as docker-compose forwards an unset variable', async () => {
    setEnv({
      NODE_ENV: 'production',
      SESSION_COOKIE_SECRET: PROD_SECRET,
      PQC_TOKEN_DELIVERY: '',
      PQC_SELF_CONTAINED_ACK: '',
    });
    const mod = await import('./env');

    expect(mod.env).not.toHaveProperty('PQC_TOKEN_DELIVERY');
    expect(mod.env).not.toHaveProperty('PQC_SELF_CONTAINED_ACK');
  });
});

/** EGRESS_ALLOWLIST_PATH (#481): a path, read by the egress plugin at boot. */
describe('EGRESS_ALLOWLIST_PATH', () => {
  it('is unset by default, and blank is unset', async () => {
    setEnv({ EGRESS_ALLOWLIST_PATH: '' });
    const mod = await import('./env');

    expect(mod.env.EGRESS_ALLOWLIST_PATH).toBeUndefined();
  });

  it('carries the path as written', async () => {
    setEnv({ EGRESS_ALLOWLIST_PATH: '/etc/qauth/egress-allowlist.json' });
    const mod = await import('./env');

    expect(mod.env.EGRESS_ALLOWLIST_PATH).toBe(
      '/etc/qauth/egress-allowlist.json'
    );
  });
});

/**
 * The ceiling on the ID-JAG issuer key cache (#433). A TTL above an hour would
 * keep a key the issuer has withdrawn usable for that long, so it fails the
 * boot instead of being clamped, and the error names the variable.
 */
describe('ID_JAG_JWKS_CACHE_TTL above its ceiling is refused at boot (#433)', () => {
  it('ID_JAG_JWKS_CACHE_TTL=3601 fails the boot, naming the variable', async () => {
    setEnv({ ID_JAG_JWKS_CACHE_TTL: '3601' });

    await expect(import('./env')).rejects.toThrow('ID_JAG_JWKS_CACHE_TTL');
  });

  it('ID_JAG_JWKS_CACHE_TTL=3600 boots, with the refresh bounds at their defaults', async () => {
    setEnv({ ID_JAG_JWKS_CACHE_TTL: '3600' });
    const mod = await import('./env');

    expect(mod.env.ID_JAG_JWKS_CACHE_TTL).toBe(3600);
    expect(mod.env.ID_JAG_JWKS_REFRESH_COOLDOWN).toBe(30);
    expect(mod.env.ID_JAG_JWKS_NEGATIVE_CACHE_TTL).toBe(30);
  });
});

/**
 * WEBAUTHN_ENABLED (ADR-017 phase F2b, #467). #467 refused the switch until
 * F2b was complete; #655, which completes it, lifts the refusal.
 */
describe('WEBAUTHN_ENABLED turns passkeys on (#467, #655)', () => {
  it('WEBAUTHN_ENABLED=true boots with passkeys on, in production too', async () => {
    setEnv({ NODE_ENV: 'development', WEBAUTHN_ENABLED: 'true' });
    expect((await import('./env')).env.WEBAUTHN_ENABLED).toBe(true);

    setEnv({
      NODE_ENV: 'production',
      SESSION_COOKIE_SECRET: PROD_SECRET,
      WEBAUTHN_ENABLED: 'true',
    });
    expect((await import('./env')).env.WEBAUTHN_ENABLED).toBe(true);
  });

  it('unset or false boots with passkeys off, in production too', async () => {
    setEnv({
      NODE_ENV: 'production',
      SESSION_COOKIE_SECRET: PROD_SECRET,
      WEBAUTHN_ENABLED: undefined,
    });
    expect((await import('./env')).env.WEBAUTHN_ENABLED).toBe(false);

    setEnv({
      NODE_ENV: 'production',
      SESSION_COOKIE_SECRET: PROD_SECRET,
      WEBAUTHN_ENABLED: 'false',
    });
    expect((await import('./env')).env.WEBAUTHN_ENABLED).toBe(false);
  });
});

/**
 * DPOP_ENABLED (ADR-014 §3, ADR-017 phase F3, #479). #479 refused the switch
 * until the token endpoint bound tokens to a DPoP key; #480 does, and lifts
 * the refusal.
 */
describe('DPOP_ENABLED (#479, #480)', () => {
  it('DPOP_ENABLED=true boots with DPoP on, in production too', async () => {
    setEnv({
      NODE_ENV: 'production',
      SESSION_COOKIE_SECRET: PROD_SECRET,
      DPOP_ENABLED: 'true',
    });
    expect((await import('./env')).env.DPOP_ENABLED).toBe(true);
  });

  it('unset or false boots with DPoP off, in production too', async () => {
    setEnv({
      NODE_ENV: 'production',
      SESSION_COOKIE_SECRET: PROD_SECRET,
      DPOP_ENABLED: undefined,
    });
    expect((await import('./env')).env.DPOP_ENABLED).toBe(false);

    setEnv({
      NODE_ENV: 'production',
      SESSION_COOKIE_SECRET: PROD_SECRET,
      DPOP_ENABLED: 'false',
    });
    expect((await import('./env')).env.DPOP_ENABLED).toBe(false);
  });
});

describe('ENABLE_SWAGGER defaults (F-07)', () => {
  it('defaults to true in development', async () => {
    setEnv({ NODE_ENV: 'development', ENABLE_SWAGGER: undefined });
    const mod = await import('./env');
    expect(mod.env.ENABLE_SWAGGER).toBe(true);
  });

  it('defaults to false in production', async () => {
    setEnv({
      NODE_ENV: 'production',
      ENABLE_SWAGGER: undefined,
      SESSION_COOKIE_SECRET: PROD_SECRET,
    });
    const mod = await import('./env');
    expect(mod.env.ENABLE_SWAGGER).toBe(false);
  });

  it('"true" string → true even in production (explicit opt-in)', async () => {
    setEnv({
      NODE_ENV: 'production',
      ENABLE_SWAGGER: 'true',
      SESSION_COOKIE_SECRET: PROD_SECRET,
    });
    const mod = await import('./env');
    expect(mod.env.ENABLE_SWAGGER).toBe(true);
  });

  it('"false" string → false in development (explicit opt-out)', async () => {
    setEnv({ NODE_ENV: 'development', ENABLE_SWAGGER: 'false' });
    const mod = await import('./env');
    expect(mod.env.ENABLE_SWAGGER).toBe(false);
  });
});

/**
 * `OID4VP_TRUSTED_ISSUERS` reaches the running server (#236).
 *
 * The variable existed in `server-config`'s schema but was never spread into
 * this app's env, never listed in `.env.example` and never forwarded by
 * `docker-compose.yml` — so an operator could configure a per-realm issuer
 * allowlist, restart, and have the server read an empty map: every realm
 * trusting nobody, with the configuration apparently accepted. These tests pin
 * the wiring, including the "blank means unset" handling that keeps the
 * `${VAR:-}` compose form from taking a deployment down at boot.
 */
describe('OID4VP_TRUSTED_ISSUERS reaches the app env (#236)', () => {
  it('unset → an empty map, not undefined (fail-closed: no realm trusts anyone)', async () => {
    setEnv({ NODE_ENV: 'development', OID4VP_TRUSTED_ISSUERS: undefined });
    const mod = await import('./env');

    expect(mod.env.OID4VP_TRUSTED_ISSUERS).toEqual({});
  });

  it.each([
    ['an empty string', ''],
    ['whitespace', '   '],
  ])('%s is read as unset and does NOT fail the boot', async (_label, raw) => {
    // This is what `${OID4VP_TRUSTED_ISSUERS:-}` in docker-compose.yml expands
    // to. `parseEnv` validates the whole composed env in one `.parse()` at
    // module import, so throwing here would take down password login,
    // /authorize and /token for a deployment with no interest in wallets.
    setEnv({ NODE_ENV: 'development', OID4VP_TRUSTED_ISSUERS: raw });
    const mod = await import('./env');

    expect(mod.env.OID4VP_TRUSTED_ISSUERS).toEqual({});
  });

  it('a configured allowlist arrives as a per-realm map', async () => {
    setEnv({
      NODE_ENV: 'development',
      OID4VP_TRUSTED_ISSUERS: '{"master":["https://issuer.example"],"acme":[]}',
    });
    const mod = await import('./env');

    expect(mod.env.OID4VP_TRUSTED_ISSUERS).toEqual({
      master: ['https://issuer.example'],
      acme: [],
    });
  });

  it.each([
    ['malformed JSON', '{not json'],
    [
      'a bare array with no realm to attach trust to',
      '["https://issuer.example"]',
    ],
    ['a plain-http issuer', '{"master":["http://issuer.example"]}'],
  ])(
    'fails the boot on %s rather than degrading to "trusts nothing"',
    async (_label, raw) => {
      // "Trusts nothing" is also the legitimate default, so a typo that degraded
      // to it silently would be indistinguishable from a correct empty config.
      setEnv({ NODE_ENV: 'development', OID4VP_TRUSTED_ISSUERS: raw });

      await expect(import('./env')).rejects.toThrow(/OID4VP_TRUSTED_ISSUERS/);
    }
  );
});

/**
 * `OID4VP_ISSUER_ASSURANCE` and `ACR_VALUE_STYLE` reach the running server
 * (#237).
 *
 * Same wiring pin as `OID4VP_TRUSTED_ISSUERS` above, and for the same failure:
 * a variable that exists in `server-config`'s schema but is never spread into
 * this app's env is configuration an operator can write, restart, and have the
 * server ignore — here the symptom would be an ID token that silently never
 * carries an `acr` claim.
 */
describe('OID4VP_ISSUER_ASSURANCE / ACR_VALUE_STYLE reach the app env (#237)', () => {
  /**
   * `setEnv` only deletes keys it is told about, so every wallet-federation
   * variable this block does not set has to be cleared EXPLICITLY — otherwise a
   * deliberately-invalid `OID4VP_TRUSTED_ISSUERS` left behind by the previous
   * describe fails this block's imports for a reason that has nothing to do
   * with assurance.
   */
  function setAssuranceEnv(overrides: Record<string, string | undefined>) {
    setEnv({
      NODE_ENV: 'development',
      OID4VP_TRUSTED_ISSUERS: undefined,
      OID4VP_ISSUER_ASSURANCE: undefined,
      ACR_VALUE_STYLE: undefined,
      ...overrides,
    });
  }

  it('unset → an empty map, not undefined (fail-closed: no realm assures anyone)', async () => {
    setAssuranceEnv({});
    const mod = await import('./env');

    expect(mod.env.OID4VP_ISSUER_ASSURANCE).toEqual({});
  });

  it.each([
    ['an empty string', ''],
    ['whitespace', '   '],
  ])('%s is read as unset and does NOT fail the boot', async (_label, raw) => {
    setAssuranceEnv({ OID4VP_ISSUER_ASSURANCE: raw });
    const mod = await import('./env');

    expect(mod.env.OID4VP_ISSUER_ASSURANCE).toEqual({});
  });

  it('a configured policy arrives as a per-realm, per-issuer map', async () => {
    setAssuranceEnv({
      OID4VP_ISSUER_ASSURANCE:
        '{"master":{"https://issuer.example":{"level":"high"}}}',
    });
    const mod = await import('./env');

    expect(mod.env.OID4VP_ISSUER_ASSURANCE).toEqual({
      master: { 'https://issuer.example': { level: 'high' } },
    });
  });

  it.each([
    ['malformed JSON', '{not json'],
    [
      'a bare array with no realm to attach a policy to',
      '["https://issuer.example"]',
    ],
    [
      'a plain-http issuer',
      '{"master":{"http://issuer.example":{"level":"high"}}}',
    ],
    ['a level of low', '{"master":{"https://issuer.example":{"level":"low"}}}'],
  ])(
    'fails the boot on %s rather than degrading to "assures nothing"',
    async (_label, raw) => {
      setAssuranceEnv({ OID4VP_ISSUER_ASSURANCE: raw });

      await expect(import('./env')).rejects.toThrow(/OID4VP_ISSUER_ASSURANCE/);
    }
  );

  it('ACR_VALUE_STYLE defaults to the eIDAS URI form', async () => {
    setAssuranceEnv({});
    const mod = await import('./env');

    expect(mod.env.ACR_VALUE_STYLE).toBe('eidas-uri');
  });

  it('ACR_VALUE_STYLE accepts an explicit vocabulary', async () => {
    setAssuranceEnv({ ACR_VALUE_STYLE: 'loa-name' });
    const mod = await import('./env');

    expect(mod.env.ACR_VALUE_STYLE).toBe('loa-name');
  });

  it('ACR_VALUE_STYLE fails the boot on an unknown vocabulary', async () => {
    setAssuranceEnv({ ACR_VALUE_STYLE: 'eidas-saml' });

    await expect(import('./env')).rejects.toThrow(/ACR_VALUE_STYLE/);
  });
});

/**
 * Cross-lib pin: `ACR_VALUE_STYLE` ↔ the shipped `acr` vocabularies (#237).
 *
 * Identical layering problem to the profile pin below: `server-config` spells
 * the enum out as a literal because it may not depend on `server-federation`,
 * and a duplicated list drifts. A vocabulary added to the federation table but
 * not to the enum is one no operator can select; an enum value with no table
 * behind it silently renders as the default. This app is the only place both
 * lists are visible at once.
 */
describe('ACR_VALUE_STYLE ↔ ACR_VALUE_STYLES cross-lib pin (#237)', () => {
  function acceptedStyles(): readonly string[] {
    const result = assuranceEnvSchema.safeParse({
      ACR_VALUE_STYLE: '__not-an-acr-style__',
    });

    expect(result.success).toBe(false);
    const issue = result.error?.issues.find(
      (candidate) => candidate.path[0] === 'ACR_VALUE_STYLE'
    );
    expect(issue?.code).toBe('invalid_value');

    return issue !== undefined && issue.code === 'invalid_value'
      ? issue.values.map((value) => String(value))
      : [];
  }

  it('accepts exactly the shipped vocabularies — no more, no fewer', () => {
    expect([...acceptedStyles()].sort()).toEqual([...ACR_VALUE_STYLES].sort());
  });

  it.each(ACR_VALUE_STYLES)(
    'parses %s and hands it back unchanged',
    (style) => {
      expect(
        assuranceEnvSchema.parse({ ACR_VALUE_STYLE: style }).ACR_VALUE_STYLE
      ).toBe(style);
    }
  );
});

/**
 * Cross-lib pin: `OID4VP_VERIFIER_PROFILE` ↔ the shipped VerifierProfile table
 * (#299).
 *
 * `server-config` spells its enum out as a literal instead of importing
 * `VerifierProfileId`, because config is the workspace's lowest layer and must
 * not depend on `server-federation` — a deployment that only wants a database
 * URL should not pull in OID4VP. The price of that layering is a duplicated
 * list, and a duplicated list drifts: adding `haip-1.1` to the profile table
 * without widening the enum ships a profile no operator can select, and the
 * symptom is a `ZodError` that takes the whole process down at boot on a value
 * the release notes say is valid.
 *
 * `apps/auth-server` is the only place the two lists are simultaneously visible.
 * It composes `federationEnvSchema.shape` into its env, and it reaches the
 * profile table through `@qauth-labs/fastify-plugin-federation` (app code may
 * not import `scope:server` libs beyond `server-config`, so the plugin
 * re-exports `VERIFIER_PROFILE_IDS` for exactly this purpose). Neither lib's own
 * test can see the other list, so neither of them fails when the two drift.
 * This one does.
 */
describe('OID4VP_VERIFIER_PROFILE ↔ VERIFIER_PROFILE_IDS cross-lib pin (#299)', () => {
  /**
   * The values the env schema actually accepts, read off the schema's own
   * refusal rather than its internals.
   *
   * Zod v4 reports an unmatched enum as an `invalid_value` issue carrying the
   * full option list, which is the accepted set BY CONSTRUCTION — no reaching
   * into `_zod.def`, and no second transcription of the list inside this test
   * that could itself drift.
   */
  function acceptedProfileValues(): readonly string[] {
    const result = federationEnvSchema.safeParse({
      OID4VP_VERIFIER_PROFILE: '__not-a-verifier-profile__',
    });

    expect(result.success).toBe(false);
    const issue = result.error?.issues.find(
      (candidate) => candidate.path[0] === 'OID4VP_VERIFIER_PROFILE'
    );
    expect(issue?.code).toBe('invalid_value');

    return issue !== undefined && issue.code === 'invalid_value'
      ? issue.values.map((value) => String(value))
      : [];
  }

  it('accepts exactly the shipped profile ids — no more, no fewer', () => {
    // Fails in BOTH drift directions: a profile added to the table but not to
    // the enum (unselectable), and an enum value with no profile behind it
    // (accepted at parse time, then refused at boot as "no profile selected").
    expect([...acceptedProfileValues()].sort()).toEqual(
      [...VERIFIER_PROFILE_IDS].sort()
    );
  });

  it.each(VERIFIER_PROFILE_IDS)(
    'parses %s and hands it back unchanged',
    (profileId) => {
      // The pin above compares lists; this proves the enum genuinely accepts each
      // id and does not normalise, alias or default it into something the
      // federation gate would then fail to recognise.
      const parsed = federationEnvSchema.parse({
        OID4VP_VERIFIER_PROFILE: profileId,
      });

      expect(parsed.OID4VP_VERIFIER_PROFILE).toBe(profileId);
    }
  );
});

/**
 * Cross-lib pin: `OID4VP_SUBJECT_RESOLUTION` ↔ the shipped strategy table
 * (#300).
 *
 * The same drift hazard as the profile pin above, with one extra edge that makes
 * it worth its own block. The enum deliberately accepts strategies a deployment
 * may NOT select — `session-binding`, `key-thumbprint` and `rp-pseudonym` — so
 * that the refusal an operator sees is
 * `assertSubjectResolutionStrategySelectable`'s explanation of the actual gate
 * (ADR-009 §§3–5) rather than a `ZodError` listing strings. A future edit that
 * "tidies" the enum down to the selectable ids would silently replace a useful
 * message with a useless one, and this pin fails when it does.
 */
describe('OID4VP_SUBJECT_RESOLUTION ↔ SUBJECT_RESOLUTION_STRATEGY_IDS cross-lib pin (#300)', () => {
  function acceptedStrategyValues(): readonly string[] {
    const result = federationEnvSchema.safeParse({
      OID4VP_SUBJECT_RESOLUTION: '__not-a-subject-resolution-strategy__',
    });

    expect(result.success).toBe(false);
    const issue = result.error?.issues.find(
      (candidate) => candidate.path[0] === 'OID4VP_SUBJECT_RESOLUTION'
    );
    expect(issue?.code).toBe('invalid_value');

    return issue !== undefined && issue.code === 'invalid_value'
      ? issue.values.map((value) => String(value))
      : [];
  }

  it('accepts exactly the strategies ADR-009 names — reserved ones included', () => {
    expect([...acceptedStrategyValues()].sort()).toEqual(
      [...SUBJECT_RESOLUTION_STRATEGY_IDS].sort()
    );
  });

  it.each(SUBJECT_RESOLUTION_STRATEGY_IDS)(
    'parses %s and hands it back unchanged',
    (strategy) => {
      const parsed = federationEnvSchema.parse({
        OID4VP_SUBJECT_RESOLUTION: strategy,
      });

      expect(parsed.OID4VP_SUBJECT_RESOLUTION).toBe(strategy);
    }
  );

  it('treats a blank value as unset, not as a bad value', () => {
    // `${OID4VP_SUBJECT_RESOLUTION:-}` is how an orchestrator materialises an
    // absent variable. Unset means "use the profile default", which is a real
    // answer — unlike OID4VP_VERIFIER_PROFILE, where unset is a refusal.
    expect(
      federationEnvSchema.parse({ OID4VP_SUBJECT_RESOLUTION: '   ' })
        .OID4VP_SUBJECT_RESOLUTION
    ).toBeUndefined();
  });

  it('splits and trims the binding claim list, and refuses an entry with whitespace', () => {
    expect(
      federationEnvSchema.parse({
        OID4VP_SUBJECT_BINDING_CLAIMS: ' family_name , given_name ',
      }).OID4VP_SUBJECT_BINDING_CLAIMS
    ).toEqual(['family_name', 'given_name']);

    expect(
      federationEnvSchema.safeParse({
        OID4VP_SUBJECT_BINDING_CLAIMS: 'family name',
      }).success
    ).toBe(false);
  });
});

/**
 * The cross-lib pin three schemas' TSDoc promises (#308/#379).
 *
 * `server-config` DUPLICATES two `server-federation` vocabularies as Zod enums —
 * `AttackPotentialResistance` (OID4VCI Appendix D §D.2) in both
 * `schemas/assurance.ts` and `schemas/key-attestation.ts`, and
 * `AssuredKeyStorage` in `schemas/assurance.ts` — rather than importing them,
 * because config is the lowest server layer and carries no dependency on
 * `server-federation`. Those three TSDoc blocks each say the duplication is
 * "pinned by `apps/auth-server`'s `src/config/env.test.ts`".
 *
 * This is that pin. Without it the claim was decoration: a grade added to the
 * §D.2 order would be accepted by `translateKeyStorageAssurance` and REJECTED by
 * the env schema, so an operator could write the new grade, fail the boot, and
 * find nothing in either library that said the two disagreed.
 *
 * Asserted behaviourally rather than by comparing arrays: what matters is not
 * that two lists look alike but that a grade the runtime understands is a grade
 * an operator can actually configure.
 */
describe('the §D.2 vocabulary agrees across server-config and server-federation (#308/#379)', () => {
  it('accepts every grade the runtime orders, in OID4VP_ATTESTING_ISSUERS', () => {
    for (const grade of ATTACK_POTENTIAL_RESISTANCE_ORDER) {
      const parsed = keyAttestationEnvSchema.parse({
        OID4VP_ATTESTING_ISSUERS: JSON.stringify({
          'https://pid.issuer.example': grade,
        }),
      });

      expect(parsed.OID4VP_ATTESTING_ISSUERS).toEqual({
        'https://pid.issuer.example': grade,
      });
    }
  });

  it('accepts every grade the runtime orders, as an OID4VP_ISSUER_ASSURANCE floor', () => {
    for (const grade of ATTACK_POTENTIAL_RESISTANCE_ORDER) {
      const parsed = assuranceEnvSchema.parse({
        OID4VP_ISSUER_ASSURANCE: JSON.stringify({
          master: {
            'https://issuer.example': {
              level: 'high',
              requiresKeyStorage: 'hardware',
              requiresKeyStorageAttackPotential: grade,
            },
          },
        }),
      });

      expect(
        parsed.OID4VP_ISSUER_ASSURANCE?.['master']?.['https://issuer.example']
          ?.requiresKeyStorageAttackPotential
      ).toBe(grade);
    }
  });

  it('the default floor is a grade the env schema accepts', () => {
    // `DEFAULT_KEY_STORAGE_ATTACK_POTENTIAL` is what an entry gets when it
    // states no floor. If config could not express it, an operator could never
    // write the default down explicitly to see what they were already getting.
    expect(ATTACK_POTENTIAL_RESISTANCE_ORDER).toContain(
      DEFAULT_KEY_STORAGE_ATTACK_POTENTIAL
    );

    const parsed = keyAttestationEnvSchema.parse({
      OID4VP_ATTESTING_ISSUERS: JSON.stringify({
        'https://pid.issuer.example': DEFAULT_KEY_STORAGE_ATTACK_POTENTIAL,
      }),
    });

    expect(parsed.OID4VP_ATTESTING_ISSUERS).toBeDefined();
  });

  it('rejects a grade the runtime does not order', () => {
    // The other direction: config must not accept a value the runtime would
    // then fail to recognise, which fails closed to "no assurance" silently.
    expect(
      keyAttestationEnvSchema.safeParse({
        OID4VP_ATTESTING_ISSUERS:
          '{"https://pid.issuer.example":"iso_18045_beyond-high"}',
      }).success
    ).toBe(false);
  });
});

/**
 * `OID4VP_ATTESTING_ISSUERS` reaches the app env (#308/#379).
 *
 * The same wiring pin `OID4VP_TRUSTED_ISSUERS` and `OID4VP_ISSUER_ASSURANCE`
 * already carry, and for the same failure: a variable that exists in
 * `server-config`'s schema but is never spread into this app's env is
 * configuration an operator can write, restart, and have the server ignore.
 * Here the symptom is silent rather than loud — every credential resolves to
 * `assurance: 'none'`, so an entry demanding hardware key storage grants `'low'`
 * to a wallet that satisfies it.
 */
describe('OID4VP_ATTESTING_ISSUERS reaches the app env (#308/#379)', () => {
  /**
   * `setEnv` only deletes keys it is told about, so every wallet-federation
   * variable this block does not set must be cleared EXPLICITLY — including
   * `ACR_VALUE_STYLE`, which the assurance block above leaves behind and which
   * fails this block's import for a reason that has nothing to do with
   * attesting issuers. The same footgun that block documents.
   */
  function setAttestingEnv(overrides: Record<string, string | undefined>) {
    setEnv({
      NODE_ENV: 'development',
      OID4VP_TRUSTED_ISSUERS: undefined,
      OID4VP_ISSUER_ASSURANCE: undefined,
      OID4VP_ATTESTING_ISSUERS: undefined,
      ACR_VALUE_STYLE: undefined,
      ...overrides,
    });
  }

  it('unset → nothing recorded, and the boot still succeeds', async () => {
    setAttestingEnv({});
    const mod = await import('./env');

    expect(mod.env.OID4VP_ATTESTING_ISSUERS).toEqual({});
  });

  it('a configured map arrives as issuer → grade', async () => {
    setAttestingEnv({
      OID4VP_ATTESTING_ISSUERS:
        '{"https://pid.issuer.example":"iso_18045_high"}',
    });
    const mod = await import('./env');

    expect(mod.env.OID4VP_ATTESTING_ISSUERS).toEqual({
      'https://pid.issuer.example': 'iso_18045_high',
    });
  });
});

/**
 * The pool floor of the background jobs (#452). A running job holds one pool
 * connection for its advisory lock, so a pool of one would starve requests
 * while it runs. The boot refuses it and says why, in every NODE_ENV.
 */
describe('DB_POOL_MAX leaves room for the job lock (#452)', () => {
  it.each(['development', 'production'] as const)(
    'DB_POOL_MAX=1 fails the boot when NODE_ENV=%s',
    async (nodeEnv) => {
      setEnv({
        NODE_ENV: nodeEnv,
        SESSION_COOKIE_SECRET: PROD_SECRET,
        DB_POOL_MAX: '1',
      });

      const boot = import('./env');
      await expect(boot).rejects.toThrow('DB_POOL_MAX must be at least 2');
      await expect(boot).rejects.toThrow(
        'hold one pool connection for their locks'
      );
    }
  );

  it.each(['2', '20'])('DB_POOL_MAX=%s boots', async (value) => {
    setEnv({ DB_POOL_MAX: value });
    const mod = await import('./env');

    expect(mod.env.DB_POOL_MAX).toBe(Number(value));
  });

  it('the default boots', async () => {
    const mod = await import('./env');

    expect(mod.env.DB_POOL_MAX).toBe(20);
  });
});
