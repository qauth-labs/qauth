import { createHash } from 'node:crypto';

import { calculateJwkThumbprint, CompactSign } from 'jose';
import { beforeAll, describe, expect, it } from 'vitest';

import {
  fakeReplayStore,
  rawJws,
  signProof,
  TEST_METHOD,
  TEST_URL,
  type TestKey,
  testKey,
} from '../testing/proofs';
import {
  MAX_SPAWN_ASSERTION_LENGTH,
  SPAWN_ASSERTION_REPLAY_SECONDS,
  SPAWN_ASSERTION_TYP,
  type SpawnAssertionCheck,
  SpawnAssertionError,
  type SpawnAssertionOptions,
  type SpawnAssertionRejectionReason,
  TOKEN_TYPE_SPAWN_ASSERTION,
  verifySpawnAssertion,
} from './spawn-assertion';
import { createDpopVerifier, MAX_DPOP_JTI_LENGTH } from './verifier';

/**
 * The spawn assertion (ADR-014 §4(b), #1694), one failing case for each check,
 * and the other JWTs the same key signs.
 */

const NOW_MS = Date.UTC(2027, 0, 1, 12, 0, 0);
const NOW = NOW_MS / 1000;
const ISSUER = 'https://auth.example.com';
const TOKEN = 'the.parents.token';
const ATH = createHash('sha256').update(TOKEN).digest('base64url');
const CHILD_KEY = 'c'.repeat(43);

let key: TestKey;
let otherKey: TestKey;
let thumbprint: string;

beforeAll(async () => {
  key = await testKey('ES256');
  otherKey = await testKey('ES256');
  thumbprint = await calculateJwkThumbprint(key.publicJwk, 'sha256');
});

interface Parts {
  readonly header?: Record<string, unknown>;
  readonly claims?: Record<string, unknown>;
  /** Signs; the `jwk` stays what the header says. */
  readonly by?: TestKey;
}

const present = (members: Record<string, unknown>) =>
  Object.fromEntries(
    Object.entries(members).filter(([, value]) => value !== undefined)
  );

/** An assertion that holds, but for what `parts` says; `undefined` leaves a member out. */
function assertion({ header, claims, by = key }: Parts = {}): Promise<string> {
  const payload = present({
    iss: 'lead',
    sub: 'reviewer',
    aud: ISSUER,
    iat: NOW,
    exp: NOW + 60,
    jti: 'jti-0001',
    ath: ATH,
    cnf: { jkt: CHILD_KEY },
    scope: 'read:notes write:notes',
    ...claims,
  });
  return new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader(
      present({
        typ: SPAWN_ASSERTION_TYP,
        alg: by.alg,
        jwk: key.publicJwk,
        ...header,
      }) as { alg: string }
    )
    .sign(by.privateKey);
}

const verify = (
  value: string,
  check: Partial<SpawnAssertionCheck> = {},
  options: SpawnAssertionOptions = {}
) =>
  verifySpawnAssertion(
    {
      assertion: value,
      issuer: ISSUER,
      parent: { clientId: 'lead', thumbprint, accessToken: TOKEN },
      child: { clientId: 'reviewer', thumbprint: CHILD_KEY },
      ...check,
    },
    { now: () => NOW_MS, ...options }
  );

async function expectRefused(
  promise: Promise<unknown>,
  reason: SpawnAssertionRejectionReason
): Promise<void> {
  const error = await promise.then(
    () => undefined,
    (refusal: unknown) => refusal
  );
  expect(error).toBeInstanceOf(SpawnAssertionError);
  expect((error as SpawnAssertionError).reason).toBe(reason);
  expect((error as SpawnAssertionError).message).toBe(
    'The spawn assertion was refused'
  );
}

describe('an assertion that holds', () => {
  it('returns its claims, its scopes and the key that signed it', async () => {
    expect(await verify(await assertion())).toEqual({
      thumbprint,
      claims: {
        iss: 'lead',
        sub: 'reviewer',
        aud: ISSUER,
        iat: NOW,
        exp: NOW + 60,
        jti: 'jti-0001',
        ath: ATH,
        cnf: { jkt: CHILD_KEY },
        scope: 'read:notes write:notes',
      },
      scopes: ['read:notes', 'write:notes'],
      targets: [],
    });
  });

  it('hands on its authorization_details as they were written, whatever they are (#1710)', async () => {
    for (const authorization_details of [
      [{ type: 'https://example.com/a', actions: ['read'], more: { a: 1 } }],
      [],
      'text',
      null,
    ]) {
      const { claims } = await verify(
        await assertion({ claims: { authorization_details } })
      );
      expect(claims.authorization_details).toEqual(authorization_details);
    }
    expect((await verify(await assertion())).claims).not.toHaveProperty(
      'authorization_details'
    );
  });

  it('joins its resources and audiences, each once, and keeps both as they were written', async () => {
    const claims = {
      resource: 'https://api.example.com/notes',
      audience: ['reviewer', 'https://api.example.com/notes'],
    };
    const verified = await verify(await assertion({ claims }));

    expect(verified.claims).toMatchObject(claims);
    expect(verified.targets).toEqual([
      'https://api.example.com/notes',
      'reviewer',
    ]);
  });

  it('may grant no scope, and a scope twice counts once', async () => {
    const scopesOf = async (scope: string) =>
      (await verify(await assertion({ claims: { scope } }))).scopes;
    expect(await scopesOf('')).toEqual([]);
    expect(await scopesOf('a b a')).toEqual(['a', 'b']);
  });

  it.each(['ES256', 'ES384', 'Ed25519', 'PS256'])(
    'may be signed with %s, as a proof may',
    async (alg) => {
      const signer = await testKey(alg);
      const value = await assertion({
        by: signer,
        header: { jwk: signer.publicJwk },
      });
      const parent = {
        clientId: 'lead',
        thumbprint: await calculateJwkThumbprint(signer.publicJwk, 'sha256'),
        accessToken: TOKEN,
      };
      expect((await verify(value, { parent })).claims.jti).toBe('jti-0001');
    }
  );

  it('takes a list with the issuer alone as its audience', async () => {
    const value = await assertion({ claims: { aud: [ISSUER] } });
    expect((await verify(value)).claims.aud).toEqual([ISSUER]);
  });

  it('takes a clock that is a minute off either way, and is remembered for a minute longer than it may be taken', async () => {
    const value = await assertion();
    for (const now of [NOW - 60, NOW + 119])
      await verify(value, {}, { now: () => now * 1000 });
    for (const now of [NOW - 61, NOW + 120])
      await expectRefused(
        verify(value, {}, { now: () => now * 1000 }),
        'lifetime'
      );
    // From a clock a minute behind the signer's to the last second it is taken: 180.
    expect(SPAWN_ASSERTION_REPLAY_SECONDS).toBe(180 + 60);
  });

  it('has a token type of its own, which is a release candidate', () => {
    expect(TOKEN_TYPE_SPAWN_ASSERTION).toBe(
      'https://schemas.qauth.dev/token-type/spawn-assertion/v1-rc.0'
    );
  });
});

describe('an assertion that does not', () => {
  it.each(['', 'a.b', 'not a jwt', 'a.b.c.d', 'a.b.'])(
    'is refused as malformed: "%s"',
    async (value) => {
      await expectRefused(verify(value), 'malformed');
    }
  );

  it('is refused when it is too long, before it is read', async () => {
    const value = await assertion({
      claims: { jti: 'x'.repeat(MAX_SPAWN_ASSERTION_LENGTH) },
    });
    await expectRefused(verify(value), 'malformed');
  });

  it('is refused when a part is no JSON object, or asks for an extension', async () => {
    const header = {
      typ: SPAWN_ASSERTION_TYP,
      alg: 'ES256',
      jwk: key.publicJwk,
    };
    for (const value of [
      rawJws(header, 'a string'),
      rawJws(header, ['a list']),
      `${Buffer.from('not json').toString('base64url')}.e30.c2ln`,
      rawJws({ ...header, crit: ['b64'], b64: false }, {}),
      rawJws({ ...header, b64: true }, {}),
    ])
      await expectRefused(verify(value), 'malformed');
  });

  it.each([
    undefined,
    'JWT',
    'dpop+jwt',
    'Spawn-Assertion+JWT',
    'application/spawn-assertion+jwt',
  ])('is refused when its typ is %s', async (typ) => {
    await expectRefused(verify(await assertion({ header: { typ } })), 'typ');
  });

  it('is refused under an algorithm no proof may use here', async () => {
    const { publicJwk } = key;
    for (const alg of ['none', 'HS256', 'RS256', 'made-up', undefined])
      await expectRefused(
        verify(rawJws({ typ: SPAWN_ASSERTION_TYP, alg, jwk: publicJwk }, {})),
        'alg'
      );
    await expectRefused(
      verify(await assertion(), {}, { algorithms: ['EdDSA'] }),
      'alg'
    );
  });

  it('is refused when its jwk is private or symmetric', async () => {
    for (const jwk of [key.privateJwk, { kty: 'oct', k: 'c2VjcmV0' }])
      await expectRefused(
        verify(await assertion({ header: { jwk } })),
        'private-key'
      );
  });

  it('is refused when its jwk is missing, for another algorithm or not canonical', async () => {
    const { publicJwk } = key;
    const ed25519 = await testKey('Ed25519');
    for (const jwk of [
      undefined,
      'a string',
      ed25519.publicJwk,
      { ...publicJwk, x: `${publicJwk.x}=` },
    ])
      await expectRefused(verify(await assertion({ header: { jwk } })), 'jwk');
  });

  it('is refused under an RSA key that is too short to trust', async () => {
    // A fixed 1024-bit public key: only its length matters, so none is made here.
    const jwk = {
      kty: 'RSA',
      n: 'rQVKqQUIB8p_ZPKTmL8pd5FLUMI5NHsR_66h9WTk9k8Wg3xKqMIeIJ2mtIKp0B9IY7w1_wmhPnQeHuBtgHe0yOfpTgE_EooMrUHTH29JIhdh3jx2w2waS-mWmdq5SXY_NV-mLawQS05K_dNt51q68Xa65OOL96oLRiS6ci4P3Bs',
      e: 'AQAB',
    };
    expect(Buffer.from(jwk.n, 'base64url')).toHaveLength(128);
    await expectRefused(
      verify(
        rawJws(
          { typ: SPAWN_ASSERTION_TYP, alg: 'PS256', jwk },
          JSON.parse(
            Buffer.from(
              (await assertion()).split('.')[1] as string,
              'base64url'
            ).toString()
          )
        ),
        {
          parent: {
            clientId: 'lead',
            thumbprint: await calculateJwkThumbprint(jwk, 'sha256'),
            accessToken: TOKEN,
          },
        }
      ),
      'jwk'
    );
  });

  it("is refused under another key than the parent token's", async () => {
    await expectRefused(
      verify(
        await assertion({ by: otherKey, header: { jwk: otherKey.publicJwk } })
      ),
      'key-mismatch'
    );
  });

  it('is refused when another key signed it, or its claims were changed since', async () => {
    await expectRefused(verify(await assertion({ by: otherKey })), 'signature');
    const [header, , signature] = (await assertion()).split('.');
    const [, wider] = (await assertion({ claims: { scope: 'admin' } })).split(
      '.'
    );
    await expectRefused(
      verify([header, wider, signature].join('.')),
      'signature'
    );
  });

  const CLAIMS: readonly [
    SpawnAssertionRejectionReason,
    string,
    Record<string, unknown>,
  ][] = [
    ['iss', 'another parent', { iss: 'tester' }],
    ['iss', 'no parent', { iss: undefined }],
    ['sub', 'another child', { sub: 'tester' }],
    ['sub', 'no child', { sub: undefined }],
    ['aud', 'another server', { aud: 'https://other.example.com' }],
    ['aud', 'a second audience', { aud: [ISSUER, 'https://o.example.com'] }],
    ['aud', 'the issuer twice', { aud: [ISSUER, ISSUER] }],
    ['aud', 'no audience', { aud: undefined }],
    ['lifetime', 'no iat', { iat: undefined }],
    ['lifetime', 'no exp', { exp: undefined }],
    ['lifetime', 'an exp that is no number', { exp: String(NOW + 60) }],
    ['lifetime', '61 seconds', { exp: NOW + 61 }],
    ['lifetime', 'an exp before its iat', { exp: NOW - 1 }],
    ['jti', 'no jti', { jti: undefined }],
    ['jti', 'an empty jti', { jti: '' }],
    ['jti', 'a long jti', { jti: 'j'.repeat(MAX_DPOP_JTI_LENGTH + 1) }],
    ['jti', 'a jti no database stores', { jti: 'a\u0000b' }],
    ['ath', 'the hash of another token', { ath: 'h'.repeat(43) }],
    ['ath', 'no hash', { ath: undefined }],
    ['cnf', 'another key', { cnf: { jkt: 'o'.repeat(43) } }],
    ['cnf', 'a second way to confirm', { cnf: { jkt: CHILD_KEY, kid: 'k' } }],
    ['cnf', 'no key', { cnf: undefined }],
    ['scope', 'no scope', { scope: undefined }],
    ['scope', 'a list of scopes', { scope: ['read:notes'] }],
    ['scope', 'two spaces', { scope: 'a  b' }],
    ['scope', 'a quote in a scope', { scope: 'a"b' }],
    ['target', 'an empty list of resources', { resource: [] }],
    ['target', 'an audience that is no text', { audience: [1] }],
    ['target', 'an empty audience', { audience: '' }],
    ['target', 'a long resource', { resource: `urn:${'r'.repeat(2045)}` }],
  ];
  it.each(CLAIMS)(
    'is refused for its %s: %s',
    async (reason, _what, claims) => {
      await expectRefused(verify(await assertion({ claims })), reason);
    }
  );

  it.each(['nbf', 'events', 'htm', 'act', '__proto__'])(
    'is refused for the claim %s, which nothing checks',
    async (name) => {
      const claims = JSON.parse(`{${JSON.stringify(name)}: []}`) as object;
      await expectRefused(
        verify(
          await new CompactSign(
            new TextEncoder().encode(
              `${Buffer.from(
                (await assertion()).split('.')[1] as string,
                'base64url'
              )
                .toString()
                .slice(0, -1)},${JSON.stringify(claims).slice(1)}`
            )
          )
            .setProtectedHeader({
              typ: SPAWN_ASSERTION_TYP,
              alg: 'ES256',
              jwk: key.publicJwk,
            })
            .sign(key.privateKey)
        ),
        'claims-not-allowed'
      );
    }
  );

  it('is refused with a subject token that names no client', async () => {
    await expectRefused(
      verify(await assertion(), {
        parent: { clientId: undefined, thumbprint, accessToken: TOKEN },
      }),
      'iss'
    );
  });
});

describe('the other JWTs the same key signs (ADR-014 §4)', () => {
  const dpop = () =>
    createDpopVerifier({
      replayStore: fakeReplayStore(() => NOW_MS),
      now: () => NOW_MS,
    });
  const asProof = (proof: string) =>
    dpop().verify({ proof, method: TEST_METHOD, url: TEST_URL });

  it('passes for no DPoP proof, by its typ and by its claims', async () => {
    await expect(asProof(await assertion())).rejects.toMatchObject({
      reason: 'typ',
    });
    // Nor with the type of a proof and all a proof says.
    await expect(
      asProof(
        await assertion({
          header: { typ: 'dpop+jwt' },
          claims: { htm: TEST_METHOD, htu: TEST_URL },
        })
      )
    ).rejects.toMatchObject({ reason: 'claims-not-allowed' });
  });

  it('takes no proof, no client assertion and no security event token for one', async () => {
    const proof = await signProof({ key, iat: NOW });
    await asProof(proof);
    await expectRefused(verify(proof), 'typ');

    for (const typ of ['client-authentication+jwt', 'JWT', 'secevent+jwt'])
      await expectRefused(verify(await assertion({ header: { typ } })), 'typ');

    // Each under the type of a spawn assertion, with its own claims.
    const typed = { typ: SPAWN_ASSERTION_TYP };
    await expectRefused(
      verify(await signProof({ key, iat: NOW, header: typed })),
      'claims-not-allowed'
    );
    await expectRefused(
      verify(
        await assertion({
          claims: {
            sub: 'lead',
            ath: undefined,
            cnf: undefined,
            scope: undefined,
          },
        })
      ),
      'sub'
    );
    await expectRefused(
      verify(
        await assertion({ claims: { events: { 'urn:example:event': {} } } })
      ),
      'claims-not-allowed'
    );
  });
});
