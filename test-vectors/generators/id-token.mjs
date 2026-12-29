// Writes test-vectors/client/id-token.json: the checks a client runs on the ID
// token of a redirect login (OpenID Connect Core 1.0 §3.1.3.7), each a
// pre-signed token with the JWKS, the clock and the request values to check it
// against. Run by hand when a case is added
// (`node test-vectors/generators/id-token.mjs`); no test runs it, and the tests
// read the committed file.
//
// Deterministic: the throwaway Ed25519 keys come from fixed seeds, Ed25519 and
// HMAC signatures carry no randomness, so a re-run writes the same bytes. Only
// public keys go into the file.
import { execFileSync } from 'node:child_process';
import {
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  sign,
} from 'node:crypto';
import { writeFileSync } from 'node:fs';

const OUT = 'test-vectors/client/id-token.json';

/** An Ed25519 key whose 32-byte seed is SHA-256 of a label that says it is a test key. */
function throwawayKey(label) {
  const seed = createHash('sha256')
    .update(`qauth test-vectors throwaway ${label}`)
    .digest();
  const pkcs8 = Buffer.concat([
    Buffer.from('302e020100300506032b657004220420', 'hex'),
    seed,
  ]);
  const privateKey = createPrivateKey({
    key: pkcs8,
    format: 'der',
    type: 'pkcs8',
  });
  return {
    privateKey,
    jwk: createPublicKey(privateKey).export({ format: 'jwk' }),
  };
}

const KID = 'throwaway-test-id-token-ed25519-1';
const signingKey = throwawayKey('id-token ed25519 key 1');
const otherKey = throwawayKey('id-token ed25519 key 2');
const JWKS = {
  keys: [{ ...signingKey.jwk, kid: KID, alg: 'EdDSA', use: 'sig' }],
};

const NOW = 1767225600; // 2026-01-01T00:00:00Z
const ISSUER = 'https://as.example.com';
const CLIENT_ID = 's6BhdRkqt3';
const NONCE = 'n-0S6_WzA2Mj';
const ALGORITHMS = ['EdDSA'];

const b64url = (value) =>
  Buffer.from(JSON.stringify(value)).toString('base64url');

/** The claims of a good ID token; `claims` overrides or, with `undefined`, removes members. */
function claimsWith(claims = {}) {
  const payload = {
    iss: ISSUER,
    sub: 'user-0001',
    aud: CLIENT_ID,
    iat: NOW - 60,
    exp: NOW + 840,
    auth_time: NOW - 120,
    nonce: NONCE,
    sid: 'session-0001',
    ...claims,
  };
  for (const [name, value] of Object.entries(payload)) {
    if (value === undefined) delete payload[name];
  }
  return payload;
}

/** A compact JWS of `claims`, signed with Ed25519 unless `alg` says otherwise. */
function idToken({ header = {}, claims = {}, key = signingKey } = {}) {
  const fullHeader = { alg: 'EdDSA', typ: 'JWT', kid: KID, ...header };
  const payload = claimsWith(claims);
  const input = `${b64url(fullHeader)}.${b64url(payload)}`;
  let signature;
  if (fullHeader.alg === 'none') signature = '';
  else if (fullHeader.alg === 'HS256') {
    signature = createHmac(
      'sha256',
      'qauth throwaway test id-token hmac secret'
    )
      .update(input)
      .digest('base64url');
  } else
    signature = sign(null, Buffer.from(input), key.privateKey).toString(
      'base64url'
    );
  return { token: `${input}.${signature}`, payload };
}

const good = idToken();
const cases = [
  {
    id: 'valid',
    token: good.token,
    expected: { valid: true, claims: good.payload },
    notes:
      'Passes every check. claims is the whole verified payload, sid included.',
  },
  (() => {
    const token = idToken({ claims: { aud: [CLIENT_ID] } });
    return {
      id: 'valid-audience-array',
      token: token.token,
      expected: { valid: true, claims: token.payload },
      notes: 'aud as an array whose one element is the client.',
    };
  })(),
  (() => {
    const token = idToken({ claims: { azp: CLIENT_ID } });
    return {
      id: 'valid-azp',
      token: token.token,
      expected: { valid: true, claims: token.payload },
      notes: 'azp present and equal to the client.',
    };
  })(),
  (() => {
    const token = idToken({ header: { typ: undefined } });
    return {
      id: 'valid-without-typ',
      token: token.token,
      expected: { valid: true, claims: token.payload },
      notes: 'No typ in the header: an ID token need not carry one.',
    };
  })(),
  (() => {
    const token = idToken({ claims: { auth_time: NOW - 1200 } });
    return {
      id: 'valid-max-age',
      token: token.token,
      max_age: 3600,
      expected: { valid: true, claims: token.payload },
      notes: 'max_age 3600 was sent; the user signed in 1200 seconds ago.',
    };
  })(),
  (() => {
    const token = idToken({ claims: { auth_time: NOW - 86400 } });
    return {
      id: 'valid-old-auth-time-without-max-age',
      token: token.token,
      expected: { valid: true, claims: token.payload },
      notes: 'No max_age was sent, so an old auth_time is not checked.',
    };
  })(),
  {
    id: 'malformed',
    token: 'not-a-compact-jws',
    expected: { valid: false, reason: 'malformed' },
    notes: 'Not three base64url parts.',
  },
  {
    id: 'alg-none',
    token: idToken({ header: { alg: 'none' } }).token,
    expected: { valid: false, reason: 'alg' },
    notes: 'An unsigned token is never accepted.',
  },
  {
    id: 'alg-hs256',
    token: idToken({ header: { alg: 'HS256' } }).token,
    expected: { valid: false, reason: 'alg' },
    algorithms: ['EdDSA', 'HS256'],
    notes:
      'An HMAC algorithm is refused even when listed: this client verifies with the issuer keys alone.',
  },
  {
    id: 'alg-not-accepted',
    token: good.token,
    algorithms: ['ES384'],
    expected: { valid: false, reason: 'alg' },
    notes: 'A good EdDSA token, but the client accepts ES384 alone.',
  },
  {
    id: 'typ-access-token',
    token: idToken({ header: { typ: 'at+jwt' } }).token,
    expected: { valid: false, reason: 'typ' },
    notes: 'The type of a JWT access token, not of an ID token.',
  },
  {
    id: 'bad-signature',
    token: idToken({ key: otherKey }).token,
    expected: { valid: false, reason: 'signature' },
    notes:
      'Signed by another key under the same kid, so the JWKS key does not verify it.',
  },
  {
    id: 'unknown-kid',
    token: idToken({ header: { kid: 'throwaway-test-id-token-unknown' } })
      .token,
    expected: { valid: false, reason: 'signature' },
    notes: 'The JWKS has no key of this kid.',
  },
  {
    id: 'wrong-issuer',
    token: idToken({ claims: { iss: 'https://attacker.example.com' } }).token,
    expected: { valid: false, reason: 'iss' },
    notes: 'OpenID Connect Core §3.1.3.7 step 2.',
  },
  {
    id: 'issuer-compared-exactly',
    token: idToken({ claims: { iss: `${ISSUER}/` } }).token,
    expected: { valid: false, reason: 'iss' },
    notes: 'A trailing slash makes another issuer identifier.',
  },
  {
    id: 'wrong-audience',
    token: idToken({ claims: { aud: 'another-client' } }).token,
    expected: { valid: false, reason: 'aud' },
    notes:
      'OpenID Connect Core §3.1.3.7 step 3: the client is not an audience.',
  },
  {
    id: 'untrusted-extra-audience',
    token: idToken({
      claims: { aud: [CLIENT_ID, 'another-client'], azp: CLIENT_ID },
    }).token,
    expected: { valid: false, reason: 'aud' },
    notes:
      'OpenID Connect Core §3.1.3.7 step 3: an audience the client does not trust.',
  },
  {
    id: 'azp-mismatch',
    token: idToken({ claims: { azp: 'another-client' } }).token,
    expected: { valid: false, reason: 'azp' },
    notes: 'OpenID Connect Core §3.1.3.7 step 5: azp names another client.',
  },
  {
    id: 'expired',
    token: idToken({ claims: { iat: NOW - 1500, exp: NOW - 600 } }).token,
    expected: { valid: false, reason: 'exp' },
    notes:
      'OpenID Connect Core §3.1.3.7 step 9: expired ten minutes before now.',
  },
  {
    id: 'exp-missing',
    token: idToken({ claims: { exp: undefined } }).token,
    expected: { valid: false, reason: 'exp' },
    notes: 'An ID token without exp never expires, so it is refused.',
  },
  {
    id: 'iat-missing',
    token: idToken({ claims: { iat: undefined } }).token,
    expected: { valid: false, reason: 'iat' },
    notes: 'iat is a required claim of an ID token.',
  },
  {
    id: 'sub-missing',
    token: idToken({ claims: { sub: undefined } }).token,
    expected: { valid: false, reason: 'sub' },
    notes: 'sub is a required claim of an ID token.',
  },
  {
    id: 'nonce-mismatch',
    token: idToken({ claims: { nonce: 'a-different-nonce' } }).token,
    expected: { valid: false, reason: 'nonce' },
    notes: 'OpenID Connect Core §3.1.3.7 step 11.',
  },
  {
    id: 'nonce-missing',
    token: idToken({ claims: { nonce: undefined } }).token,
    expected: { valid: false, reason: 'nonce' },
    notes: 'A nonce was sent, so the claim must be present.',
  },
  {
    id: 'max-age-auth-time-missing',
    token: idToken({ claims: { auth_time: undefined } }).token,
    max_age: 3600,
    expected: { valid: false, reason: 'auth_time' },
    notes:
      'max_age was sent, so auth_time must be present (OpenID Connect Core §3.1.2.1).',
  },
  {
    id: 'max-age-exceeded',
    token: idToken({ claims: { auth_time: NOW - 1800 } }).token,
    max_age: 600,
    expected: { valid: false, reason: 'auth_time' },
    notes:
      'max_age 600 was sent, and the user signed in 1800 seconds ago (OpenID Connect Core §3.1.3.7 step 13).',
  },
];

const file = {
  schema: 'qauth-vectors/1-rc.0',
  id: 'client/id-token',
  description:
    'The checks a client runs on the ID token the token endpoint returns for the code of a redirect login (OpenID Connect Core 1.0 §3.1.3.7). input.id_token is the token, a compact JWS. input.issuer is the issuer identifier of the authorization server, as its metadata gives it; input.client_id is the client\'s identifier; input.nonce is the nonce the client sent with the authentication request; input.max_age, when present, is the max_age it sent; input.algorithms lists the signing algorithms the client accepts; input.jwks is the issuer\'s JWKS; input.now is the current time in Unix seconds. The checks, in this order: input.id_token must be three base64url parts whose first two decode to JSON objects, or the reason is "malformed". The header alg must be one of input.algorithms, and is never "none" or an HMAC algorithm (HS256, HS384, HS512) even when listed, or "alg". The header typ, when present, must be "JWT" (case-insensitive, with or without the "application/" prefix), or "typ". The signature must verify with the key of input.jwks whose kid is the header\'s kid, or "signature" (no such key included). Then the claims: iss must equal input.issuer, compared as strings, or "iss"; sub must be present, or "sub"; aud, a string or an array of strings, must contain input.client_id and no other value, or "aud"; azp, when present, must equal input.client_id, or "azp"; exp must be present and later than input.now, or "exp"; iat must be present, or "iat"; nonce must be present and equal input.nonce, or "nonce"; when input.max_age is present, auth_time must be present and input.now minus auth_time must not exceed input.max_age, or "auth_time". A token that passes is {"valid": true, "claims": <its verified payload>}; one that fails is {"valid": false, "reason": <the reason>}. Each case is wrong in at most one way, so the order of the claim checks does not change an outcome, and every case gives the same result with any clock tolerance from 0 to 300 seconds. The JWKS holds a throwaway test key, generated from a fixed seed for this file; the HS256 case is signed with a throwaway test secret that is not in the file.',
  source:
    'OpenID Connect Core 1.0 §3.1.3.7 (ID token validation), §3.1.2.1 (max_age and auth_time) and §2 (the required claims); the at+jwt type is that of QAuth access tokens. Generated by test-vectors/generators/id-token.mjs with Node.js node:crypto (#598).',
  cases: cases.map(({ id, token, max_age, algorithms, expected, notes }) => ({
    id,
    input: {
      id_token: token,
      issuer: ISSUER,
      client_id: CLIENT_ID,
      nonce: NONCE,
      ...(max_age === undefined ? {} : { max_age }),
      algorithms: algorithms ?? ALGORITHMS,
      jwks: JWKS,
      now: NOW,
    },
    expected,
    notes,
  })),
};

writeFileSync(OUT, `${JSON.stringify(file, null, 2)}\n`);
execFileSync('pnpm', ['exec', 'oxfmt', OUT], {
  stdio: 'inherit',
});
console.log(`wrote ${OUT} (${file.cases.length} cases)`);
