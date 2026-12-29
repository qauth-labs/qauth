import { generateKeyPairSync } from 'node:crypto';

import type { RealmRsaKeyInUse } from '@qauth-labs/infra-db';
import type { RealmKeysBootResult } from '@qauth-labs/server-keys/custody';
import { describe, expect, it, vi } from 'vitest';

import {
  MAX_SHORT_RSA_KEY_WARNINGS,
  shortRsaKeyWarning,
  warnShortRsaKeys,
} from './realm-keys';

const JWK_2048 = rsaJwk(2048);
const JWK_3072 = rsaJwk(3072);

function rsaJwk(modulusLength: number): Record<string, unknown> {
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength });
  return publicKey.export({ format: 'jwk' }) as Record<string, unknown>;
}

function row(
  kid: string,
  publicJwk: Record<string, unknown>,
  realmName = 'master'
): RealmRsaKeyInUse {
  return {
    kid,
    realmId: '00000000-0000-4000-8000-000000000001',
    realmName,
    purpose: 'token_signing',
    algorithm: 'RS256',
    status: 'active',
    publicJwk: { ...publicJwk, kid, alg: 'RS256', use: 'sig' },
    publishAt: 0,
    unpublishAt: null,
    pairId: null,
  };
}

function bootResult(
  kid: string,
  variables: readonly string[]
): RealmKeysBootResult {
  return {
    imported: [],
    replaced: [],
    alreadyStored: [
      { purpose: 'token_signing', algorithm: 'RS256', kid, variables },
    ],
    inactive: [],
    generated: [],
    move: undefined,
    setMoves: [],
  };
}

function deps(rows: RealmRsaKeyInUse[] | Error) {
  const warn = vi.fn();
  const listShortRsaKeysInUse = vi.fn(async () => {
    if (rows instanceof Error) throw rows;
    return rows;
  });
  return {
    warn,
    listShortRsaKeysInUse,
    deps: { realmPublicKeys: { listShortRsaKeysInUse }, log: { warn } },
  };
}

describe('warnShortRsaKeys (#1251)', () => {
  it('reads the keys of fewer than 3072 bits', async () => {
    const { deps: d, listShortRsaKeysInUse } = deps([]);
    await warnShortRsaKeys(d);
    expect(listShortRsaKeysInUse).toHaveBeenCalledWith(3071);
  });

  it('warns once for a 2048-bit stored key, naming it, and not for a 3072-bit one', async () => {
    const { deps: d, warn } = deps([
      row('old', JWK_2048, 'tenant'),
      row('new', JWK_3072, 'tenant'),
    ]);

    await expect(warnShortRsaKeys(d)).resolves.toBe(1);

    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn).toHaveBeenCalledWith(
      {
        realm: 'tenant',
        purpose: 'token_signing',
        algorithm: 'RS256',
        kid: 'old',
        status: 'active',
        bits: 2048,
      },
      shortRsaKeyWarning(2048)
    );
    expect(shortRsaKeyWarning(2048)).toContain('rotate it');
    expect(shortRsaKeyWarning(2048)).toContain(
      'https://github.com/qauth-labs/qauth/issues/1251'
    );
  });

  it('names the variables of a configured key of the booted realm', async () => {
    const variables = ['JWT_RS256_PRIVATE_KEY', 'JWT_RS256_KID'];
    const { deps: d, warn } = deps([
      row('rsa-2026', JWK_2048),
      row('rsa-2026', JWK_2048, 'tenant'),
    ]);

    await warnShortRsaKeys(d, {
      realmName: 'master',
      result: bootResult('rsa-2026', variables),
    });

    expect(warn).toHaveBeenNthCalledWith(
      1,
      expect.objectContaining({
        realm: 'master',
        kid: 'rsa-2026',
        bits: 2048,
        variables,
      }),
      shortRsaKeyWarning(2048, variables)
    );
    // The same kid in another realm is that realm's own key.
    expect(warn).toHaveBeenNthCalledWith(
      2,
      expect.not.objectContaining({ variables }),
      shortRsaKeyWarning(2048)
    );
    expect(shortRsaKeyWarning(2048, variables)).toContain(
      'The RSA key that JWT_RS256_PRIVATE_KEY and JWT_RS256_KID set has 2048 bits'
    );
  });

  it(`logs at most ${MAX_SHORT_RSA_KEY_WARNINGS} keys, and one line counts the rest`, async () => {
    const rows = Array.from(
      { length: MAX_SHORT_RSA_KEY_WARNINGS + 3 },
      (_, i) => row(`k${i}`, JWK_2048)
    );
    const { deps: d, warn } = deps(rows);

    await expect(warnShortRsaKeys(d)).resolves.toBe(
      MAX_SHORT_RSA_KEY_WARNINGS + 3
    );

    expect(warn).toHaveBeenCalledTimes(MAX_SHORT_RSA_KEY_WARNINGS + 1);
    expect(warn).toHaveBeenLastCalledWith(
      {
        shortRsaKeys: MAX_SHORT_RSA_KEY_WARNINGS + 3,
        logged: MAX_SHORT_RSA_KEY_WARNINGS,
      },
      expect.stringContaining(
        '3 more RSA keys in use are shorter than 3072 bits'
      )
    );
  });

  it('logs a failed read and lets the boot go on', async () => {
    const { deps: d, warn } = deps(new Error('connection lost'));

    await expect(warnShortRsaKeys(d)).resolves.toBe(0);
    expect(warn).toHaveBeenCalledWith(
      { err: expect.any(Error) },
      'The sizes of the stored RSA keys could not be read.'
    );
  });
});
