// Writes test-vectors/client/dpop-proof.json: the DPoP proof a client builds
// for one request (RFC 9449 §4.2), which an SDK's adapter has the SDK sign.
// Run by hand when a case is added (`node test-vectors/generators/client-dpop-proof.mjs`);
// no test runs it, and the tests read the committed file.
//
// Deterministic: the throwaway keys come from fixed texts (SHA-256 of a text
// as the P-256 private scalar or the Ed25519 seed), and the file holds no
// signature: the adapter has the SDK sign, and checks the signature itself.
import { execFileSync } from 'node:child_process';
import {
  createECDH,
  createHash,
  createPrivateKey,
  createPublicKey,
} from 'node:crypto';
import { writeFileSync } from 'node:fs';

const OUT = 'test-vectors/client/dpop-proof.json';
const NOW = 1767225600;

const seedOf = (label) =>
  createHash('sha256').update(`qauth test-vectors throwaway ${label}`).digest();

/** A P-256 key whose private scalar is SHA-256 of a label that says it is a test key. */
function es256Key(label, kid) {
  const d = seedOf(label);
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(d);
  const point = ecdh.getPublicKey(null, 'uncompressed');
  const publicJwk = {
    kty: 'EC',
    crv: 'P-256',
    x: point.subarray(1, 33).toString('base64url'),
    y: point.subarray(33, 65).toString('base64url'),
  };
  return {
    alg: 'ES256',
    jwk: { ...publicJwk, d: d.toString('base64url'), kid },
    publicJwk,
  };
}

/** An Ed25519 key whose seed is SHA-256 of a label that says it is a test key. */
function ed25519Key(label, kid) {
  const seed = seedOf(label);
  const pkcs8 = Buffer.concat([
    Buffer.from('302e020100300506032b657004220420', 'hex'),
    seed,
  ]);
  const privateKey = createPrivateKey({
    key: pkcs8,
    format: 'der',
    type: 'pkcs8',
  });
  const { kty, crv, x } = createPublicKey(privateKey).export({ format: 'jwk' });
  return {
    alg: 'EdDSA',
    jwk: { kty, crv, x, d: seed.toString('base64url'), kid },
    publicJwk: { kty, crv, x },
  };
}

/** The RFC 7638 SHA-256 thumbprint of a public JWK, base64url. */
function thumbprint(publicJwk) {
  const members =
    publicJwk.kty === 'EC' ? ['crv', 'kty', 'x', 'y'] : ['crv', 'kty', 'x'];
  const canonical = JSON.stringify(
    Object.fromEntries(members.map((m) => [m, publicJwk[m]]))
  );
  return createHash('sha256').update(canonical).digest('base64url');
}

const ES256 = es256Key(
  'client dpop p-256 key 1',
  'throwaway-test-client-dpop-es256-1'
);
const ED25519 = ed25519Key(
  'client dpop ed25519 key 1',
  'throwaway-test-client-dpop-ed25519-1'
);

const TOKEN_ENDPOINT = 'https://as.example.com/oauth/token';
const RESOURCE =
  'https://admin.example.com/admin/v1-rc.0/realms/0199f2b4-0000-7000-8000-000000000001/realms';
const ACCESS_TOKEN = 'throwaway-test-access-token-0001';
const ATH = createHash('sha256')
  .update(ACCESS_TOKEN, 'ascii')
  .digest('base64url');

const proofCase = ({
  id,
  key,
  method,
  url,
  htu,
  accessToken,
  nonce,
  jti,
  notes,
}) => ({
  id,
  input: {
    key: { alg: key.alg, jwk: key.jwk },
    method,
    url,
    now: NOW,
    jti,
    ...(accessToken === undefined ? {} : { access_token: accessToken }),
    ...(nonce === undefined ? {} : { nonce }),
  },
  expected: {
    header: {
      typ: 'dpop+jwt',
      alg: key.alg,
      jwk_members: Object.keys(key.publicJwk).sort(),
      jwk_thumbprint: thumbprint(key.publicJwk),
    },
    claims: {
      jti,
      htm: method,
      htu: htu ?? url,
      iat: NOW,
      ...(accessToken === undefined ? {} : { ath: ATH }),
      ...(nonce === undefined ? {} : { nonce }),
    },
    signature: 'valid',
  },
  ...(notes === undefined ? {} : { notes }),
});

const refusal = ({ id, key, notes }) => ({
  id,
  input: {
    key,
    method: 'POST',
    url: TOKEN_ENDPOINT,
    now: NOW,
    jti: '0199f2b4-0000-7000-8000-0000000000ff',
  },
  expected: { error: 'unsupported_alg' },
  notes,
});

const cases = [
  proofCase({
    id: 'es256-token-request',
    key: ES256,
    method: 'POST',
    url: TOKEN_ENDPOINT,
    jti: '0199f2b4-0000-7000-8000-000000000101',
    notes: 'The proof of a token request: no access token yet, so no ath.',
  }),
  proofCase({
    id: 'eddsa-token-request',
    key: ED25519,
    method: 'POST',
    url: TOKEN_ENDPOINT,
    jti: '0199f2b4-0000-7000-8000-000000000102',
  }),
  proofCase({
    id: 'resource-request-with-ath',
    key: ES256,
    method: 'GET',
    url: RESOURCE,
    accessToken: ACCESS_TOKEN,
    jti: '0199f2b4-0000-7000-8000-000000000103',
    notes:
      'RFC 9449 §4.2: a request with an access token carries ath, its base64url SHA-256.',
  }),
  proofCase({
    id: 'query-and-fragment-left-out',
    key: ES256,
    method: 'GET',
    url: `${RESOURCE}?limit=2&cursor=c-1#top`,
    htu: RESOURCE,
    accessToken: ACCESS_TOKEN,
    jti: '0199f2b4-0000-7000-8000-000000000104',
    notes:
      'RFC 9449 §4.2: htu is the request URL without its query and fragment.',
  }),
  proofCase({
    id: 'server-nonce',
    key: ED25519,
    method: 'DELETE',
    url: RESOURCE,
    accessToken: ACCESS_TOKEN,
    nonce: 'eyJ7S_zG.eyJH0-Z.HX4w-7v',
    jti: '0199f2b4-0000-7000-8000-000000000105',
    notes:
      'RFC 9449 §8 and §9: the nonce the server gave, as given (Figure 20).',
  }),
  refusal({
    id: 'alg-none-refused',
    key: { alg: 'none' },
    notes: 'An unsigned proof proves no key.',
  }),
  refusal({
    id: 'alg-hs256-refused',
    key: {
      alg: 'HS256',
      jwk: {
        kty: 'oct',
        k: Buffer.from('throwaway test dpop hmac key 0001').toString(
          'base64url'
        ),
        kid: 'throwaway-test-client-dpop-hs256-1',
      },
    },
    notes:
      'RFC 9449 §4.2: a proof is signed with an asymmetric algorithm, never a MAC.',
  }),
];

const file = {
  schema: 'qauth-vectors/1-rc.0',
  id: 'client/dpop-proof',
  description:
    'The DPoP proof a client builds for one request (RFC 9449 §4.2): at the token endpoint, and at a resource with an access token. input.key is the client\'s DPoP key: its alg and, as jwk, the private key itself, a throwaway test key whose kid says so (absent for "none"). input.method is the HTTP method of the request and input.url its absolute URL; input.access_token, when present, is the access token the request presents; input.nonce, when present, is the nonce the server gave (RFC 9449 §8, §9). input.now is the current time in Unix seconds, and input.jti the identifier of this proof: a client makes a fresh, unpredictable one for each proof, and the adapter fixes this one the way it fixes any random value (test-vectors/SDKS.md, "The adapter"). The adapter has the SDK build a proof with that key for that request, and returns what the SDK produced: its protected header and its claims set, each decoded from its base64url JSON, and whether its signature verifies with the public half of key.jwk under the header\'s alg, checked with a JOSE implementation other than the SDK\'s own where there is one. In the header it returns, the jwk header parameter is replaced by jwk_members, the names of the jwk\'s members sorted, and jwk_thumbprint, its RFC 7638 SHA-256 thumbprint, base64url: this file holds no key a proof carries, only the keys a case signs with. expected.header is {"typ": "dpop+jwt", "alg": key.alg, "jwk_members": [...], "jwk_thumbprint": the thumbprint of key.jwk}, and no other member: the jwk holds exactly the public members of key.jwk (crv, kty, x and, for EC, y), never d, never kid and never another parameter. expected.claims is {"jti": jti, "htm": method, "htu": url without its query and fragment, "iat": now}, with "ath" (the base64url SHA-256 of the ASCII bytes of access_token) when access_token is present and "nonce" when nonce is present, and no other member. expected.signature is "valid" ("invalid" when it does not verify). The algorithms are ES256 and EdDSA, those the QAuth admin API and the shared verifier accept: for any other key.alg, none and HMAC algorithms included, no proof is built, and expected is {"error": "unsupported_alg"}.',
  source:
    'RFC 9449 §4.2, §8 and §9, Figure 20 (the nonce); RFC 7638 §3 (the thumbprint); generated by test-vectors/generators/client-dpop-proof.mjs. The P-256 private scalar is SHA-256 of "qauth test-vectors throwaway client dpop p-256 key 1", the Ed25519 seed SHA-256 of "qauth test-vectors throwaway client dpop ed25519 key 1".',
  cases,
};

writeFileSync(OUT, `${JSON.stringify(file, null, 2)}\n`);
execFileSync('pnpm', ['exec', 'oxfmt', OUT], { stdio: 'inherit' });
console.log(`wrote ${OUT} (${file.cases.length} cases)`);
