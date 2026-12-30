// Writes test-vectors/client/logout-token.json: the checks a client runs on
// the logout token an authorization server sends to its back-channel logout
// URI (OpenID Connect Back-Channel Logout 1.0 §2.6), each a pre-signed token
// with the JWKS, the clock and the values to check it against. Run by hand
// when a case is added (`node test-vectors/generators/logout-token.mjs`); no
// test runs it, and the tests read the committed file.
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

const OUT = 'test-vectors/client/logout-token.json';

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

const KID = 'throwaway-test-logout-token-ed25519-1';
const signingKey = throwawayKey('logout-token ed25519 key 1');
const otherKey = throwawayKey('logout-token ed25519 key 2');
const JWKS = {
  keys: [{ ...signingKey.jwk, kid: KID, alg: 'EdDSA', use: 'sig' }],
};

const NOW = 1767225600; // 2026-01-01T00:00:00Z
const ISSUER = 'https://as.example.com';
const CLIENT_ID = 's6BhdRkqt3';
const ALGORITHMS = ['EdDSA'];
const EVENT = 'http://schemas.openid.net/event/backchannel-logout';

const b64url = (value) =>
  Buffer.from(JSON.stringify(value)).toString('base64url');

/** The claims of a good logout token; `claims` overrides or, with `undefined`, removes members. */
function claimsWith(claims = {}) {
  const payload = {
    iss: ISSUER,
    aud: CLIENT_ID,
    iat: NOW - 10,
    exp: NOW + 110,
    jti: 'bWJq-logout-0001',
    events: { [EVENT]: {} },
    sub: 'user-0001',
    sid: 'session-0001',
    ...claims,
  };
  for (const [name, value] of Object.entries(payload)) {
    if (value === undefined) delete payload[name];
  }
  return payload;
}

/** A compact JWS of `claims`, signed with Ed25519 unless `alg` says otherwise. */
function logoutToken({ header = {}, claims = {}, key = signingKey } = {}) {
  const fullHeader = { alg: 'EdDSA', typ: 'logout+jwt', kid: KID, ...header };
  for (const [name, value] of Object.entries(fullHeader)) {
    if (value === undefined) delete fullHeader[name];
  }
  const payload = claimsWith(claims);
  const input = `${b64url(fullHeader)}.${b64url(payload)}`;
  let signature;
  if (fullHeader.alg === 'none') signature = '';
  else if (fullHeader.alg === 'HS256') {
    signature = createHmac(
      'sha256',
      'qauth throwaway test logout-token hmac secret'
    )
      .update(input)
      .digest('base64url');
  } else
    signature = sign(null, Buffer.from(input), key.privateKey).toString(
      'base64url'
    );
  return { token: `${input}.${signature}`, payload };
}

/** A case that passes, with its whole payload as the claims. */
function valid(id, options, notes) {
  const { token, payload } = logoutToken(options);
  return { id, token, expected: { valid: true, claims: payload }, notes };
}

/** A case that fails with `reason`. */
function invalid(id, options, reason, notes, extra = {}) {
  return {
    id,
    token: logoutToken(options).token,
    expected: { valid: false, reason },
    notes,
    ...extra,
  };
}

const cases = [
  valid('valid', {}, 'Passes every check, with both sub and sid.'),
  valid(
    'valid-sid-only',
    { claims: { sub: undefined } },
    'A sid alone: one session of the user ends.'
  ),
  valid(
    'valid-sub-only',
    { claims: { sid: undefined } },
    'A sub alone: §2.4 lets a token name the user and no session.'
  ),
  valid(
    'valid-without-typ',
    { header: { typ: undefined } },
    'No typ in the header: §2.4 recommends logout+jwt but does not require a type.'
  ),
  valid(
    'valid-typ-media-type',
    { header: { typ: 'application/logout+jwt' } },
    'The typ as a full media type: the "application/" prefix may be left on.'
  ),
  valid(
    'valid-audience-array',
    { claims: { aud: [CLIENT_ID] } },
    'aud as an array whose one element is the client.'
  ),
  valid(
    'valid-event-with-members',
    { claims: { events: { [EVENT]: { reason: 'sign_out' } } } },
    'The event value is an object; members in it are not checked.'
  ),
  {
    id: 'malformed',
    token: 'not-a-compact-jws',
    expected: { valid: false, reason: 'malformed' },
    notes: 'Not three base64url parts.',
  },
  invalid(
    'alg-none',
    { header: { alg: 'none' } },
    'alg',
    '§2.6 step 3: an unsigned token is never accepted.'
  ),
  invalid(
    'alg-hs256',
    { header: { alg: 'HS256' } },
    'alg',
    'An HMAC algorithm is refused even when listed: the token is verified with the issuer keys alone.',
    { algorithms: ['EdDSA', 'HS256'] }
  ),
  invalid(
    'alg-not-accepted',
    {},
    'alg',
    'A good EdDSA token, but the client accepts ES384 alone.',
    { algorithms: ['ES384'] }
  ),
  invalid(
    'typ-id-token',
    { header: { typ: 'JWT' } },
    'typ',
    'The type of an ID token: a logout token that claims to be another kind of JWT is refused (§4.1).'
  ),
  invalid(
    'typ-access-token',
    { header: { typ: 'at+jwt' } },
    'typ',
    'The type of a JWT access token.'
  ),
  invalid(
    'bad-signature',
    { key: otherKey },
    'signature',
    'Signed by another key under the same kid, so the JWKS key does not verify it.'
  ),
  invalid(
    'unknown-kid',
    { header: { kid: 'throwaway-test-logout-token-unknown' } },
    'signature',
    'The JWKS has no key of this kid.'
  ),
  invalid(
    'wrong-issuer',
    { claims: { iss: 'https://attacker.example.com' } },
    'iss',
    '§2.6 step 4: iss as for an ID token.'
  ),
  invalid(
    'wrong-audience',
    { claims: { aud: 'another-client' } },
    'aud',
    '§2.6 step 4: the client is not an audience.'
  ),
  invalid(
    'untrusted-extra-audience',
    { claims: { aud: [CLIENT_ID, 'another-client'] } },
    'aud',
    'An audience the client does not trust, as for an ID token.'
  ),
  invalid(
    'iat-missing',
    { claims: { iat: undefined } },
    'iat',
    '§2.4: iat is required.'
  ),
  invalid(
    'expired',
    { claims: { iat: NOW - 730, exp: NOW - 610 } },
    'exp',
    '§2.4: exp is required, and this one passed ten minutes before now.'
  ),
  invalid(
    'exp-missing',
    { claims: { exp: undefined } },
    'exp',
    '§2.4: exp is required.'
  ),
  invalid(
    'jti-missing',
    { claims: { jti: undefined } },
    'jti',
    '§2.4: jti is required.'
  ),
  invalid(
    'events-missing',
    { claims: { events: undefined } },
    'events',
    '§2.6 step 6: no events claim.'
  ),
  invalid(
    'events-other-event',
    { claims: { events: { 'https://schemas.example.com/event/other': {} } } },
    'events',
    '§2.6 step 6: events lacks the back-channel logout member.'
  ),
  invalid(
    'events-value-not-object',
    { claims: { events: { [EVENT]: 'logout' } } },
    'events',
    '§2.4: the member value is a JSON object.'
  ),
  invalid(
    'sub-and-sid-missing',
    { claims: { sub: undefined, sid: undefined } },
    'sub_or_sid',
    '§2.6 step 5: neither sub nor sid.'
  ),
  invalid(
    'sid-not-string',
    { claims: { sid: 42 } },
    'sub_or_sid',
    'A sid that is not a string names no session.'
  ),
  invalid(
    'nonce-present',
    { claims: { nonce: 'n-0S6_WzA2Mj' } },
    'nonce',
    '§2.6 step 7: a nonce is prohibited, so an ID token is never taken for a logout token.'
  ),
];

const file = {
  schema: 'qauth-vectors/1-rc.0',
  id: 'client/logout-token',
  description:
    'The checks a client runs on the logout token an authorization server POSTs to its back-channel logout URI (OpenID Connect Back-Channel Logout 1.0 §2.6). input.logout_token is the token, a compact JWS. input.issuer is the issuer identifier of the authorization server, as its metadata gives it; input.client_id is the client\'s identifier; input.algorithms lists the signing algorithms the client accepts for its ID tokens; input.jwks is the issuer\'s JWKS; input.now is the current time in Unix seconds. The checks, in this order: input.logout_token must be three base64url parts whose first two decode to JSON objects, or the reason is "malformed"; an empty third part is an unsigned token, whose reason is "alg". The header alg must be one of input.algorithms, and is never "none" or an HMAC algorithm (HS256, HS384, HS512) even when listed, or "alg". The header typ, when present, must be "logout+jwt" (case-insensitive, with or without the "application/" prefix), or "typ"; a token without typ passes this check. The signature must verify with the key of input.jwks whose kid is the header\'s kid, or "signature" (no such key included). Then the claims: iss must equal input.issuer, compared as strings, or "iss"; aud, a string or a non-empty array of strings, must contain input.client_id and no other value, or "aud"; iat must be a number, or "iat"; exp must be a number later than input.now, or "exp"; jti must be a non-empty string, or "jti"; events must be an object with a member "http://schemas.openid.net/event/backchannel-logout" whose value is an object, or "events"; sub and sid, each a non-empty string when present, must not both be absent, or "sub_or_sid"; nonce must be absent, or "nonce". A token that passes is {"valid": true, "claims": <its verified payload>}; one that fails is {"valid": false, "reason": <the reason>}. Each case is wrong in at most one way, so the order of the claim checks does not change an outcome, and every case gives the same result with any clock tolerance from 0 to 300 seconds. Whether a jti was seen before (§2.6 step 8) is the receiver\'s state, not part of this family. The JWKS holds a throwaway test key, generated from a fixed seed for this file; the HS256 case is signed with a throwaway test secret that is not in the file.',
  source:
    'OpenID Connect Back-Channel Logout 1.0 §2.4 (the logout token), §2.6 (its validation) and §4.1 (cross-JWT confusion, explicit typing). Generated by test-vectors/generators/logout-token.mjs with Node.js node:crypto (#676).',
  cases: cases.map(({ id, token, algorithms, expected, notes }) => ({
    id,
    input: {
      logout_token: token,
      issuer: ISSUER,
      client_id: CLIENT_ID,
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
