// Writes test-vectors/resource/jwks-cache.json: the JWKS cache rule a resource
// server follows for QAuth's keys (ADR-019 Decision 9, #668), as scripted
// steps on a fake clock: what the JWKS endpoint serves, which kid is denied,
// and which token is verified when.
// Run by hand when a case is added (`node test-vectors/generators/jwks-cache.mjs`);
// no test runs it, and the tests read the committed file.
//
// Deterministic: the throwaway Ed25519 keys come from fixed seeds and Ed25519
// signatures carry no randomness, so a re-run writes the same bytes. Only
// public keys go into the file.
import { execFileSync } from 'node:child_process';
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign,
} from 'node:crypto';
import { writeFileSync } from 'node:fs';

const OUT = 'test-vectors/resource/jwks-cache.json';

/** An Ed25519 key whose 32-byte seed is SHA-256 of a label that says it is a test key. */
function throwawayKey(label, kid) {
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
  const jwk = createPublicKey(privateKey).export({ format: 'jwk' });
  return { kid, privateKey, jwk: { ...jwk, kid, alg: 'EdDSA', use: 'sig' } };
}

const K1 = throwawayKey(
  'jwks-cache ed25519 key 1',
  'throwaway-test-ed25519-jwks-1'
);
const K2 = throwawayKey(
  'jwks-cache ed25519 key 2',
  'throwaway-test-ed25519-jwks-2'
);
/** The kid of a hybrid token's ML-DSA-65 key; no key of it is in the file. */
const PQC_KID = 'throwaway-test-ml-dsa-65-jwks-1';

const T0 = 1767225600; // 2026-01-01T00:00:00Z
const ISSUER = 'https://as.example.com';
const AUDIENCE = 'https://rs.example.com';

const b64url = (value) =>
  Buffer.from(JSON.stringify(value)).toString('base64url');

/** An access token valid from T0 - 60 for an hour, signed by `key`, with `header` added. */
function token(key, header = {}) {
  const fullHeader = { alg: 'EdDSA', typ: 'at+jwt', kid: key.kid, ...header };
  const payload = {
    iss: ISSUER,
    sub: 'user-0001',
    aud: AUDIENCE,
    client_id: 'client-0001',
    scope: 'notes:read',
    iat: T0 - 60,
    exp: T0 + 3540,
    jti: `0199f2b4-0000-7000-8000-${key.kid.slice(-1).padStart(12, '0')}`,
  };
  const input = `${b64url(fullHeader)}.${b64url(payload)}`;
  return `${input}.${sign(null, Buffer.from(input), key.privateKey).toString('base64url')}`;
}

const jwks = (...keys) => ({ keys: keys.map((key) => key.jwk) });
const serve = (at, ...keys) => ({ at: T0 + at, serve: jwks(...keys) });
const verify = (at, compact) => ({ at: T0 + at, verify: compact });
const deny = (at, kid) => ({ at: T0 + at, deny: kid });
const valid = (fetches) => ({ valid: true, fetches });
const invalid = (reason, fetches) => ({ valid: false, reason, fetches });

const byK1 = token(K1);
const byK2 = token(K2);
const hybrid = token(K1, { pqc_kid: PQC_KID });

const cases = [
  {
    id: 'cache-expires-at-five-minutes',
    steps: [
      serve(0, K1),
      verify(0, byK1),
      verify(299, byK1),
      verify(300, byK1),
    ],
    expected: [valid(1), valid(1), valid(2)],
    notes:
      'The set fetched at T0 is used until T0 + 299; at T0 + 300 it has expired, and the token makes the resource server fetch first.',
  },
  {
    id: 'unlisted-key-dropped-at-next-fetch',
    steps: [
      serve(0, K1, K2),
      verify(0, byK2),
      serve(10, K1),
      verify(299, byK2),
      verify(300, byK2),
      verify(301, byK1),
    ],
    expected: [valid(1), valid(1), invalid('unknown_kid', 2), valid(2)],
    notes:
      'The endpoint stops listing key 2 at T0 + 10. The cached set still holds it until it expires; the fetch at T0 + 300 replaces the whole set, so key 2 is gone, and no second fetch follows within the minute. Key 1 still verifies.',
  },
  {
    id: 'unknown-kid-refetch-at-most-once-a-minute',
    steps: [
      serve(0, K1),
      verify(0, byK1),
      verify(60, byK2),
      verify(90, byK2),
      serve(100, K1, K2),
      verify(110, byK2),
      verify(120, byK2),
    ],
    expected: [
      valid(1),
      invalid('unknown_kid', 2),
      invalid('unknown_kid', 2),
      invalid('unknown_kid', 2),
      valid(3),
    ],
    notes:
      'At T0 + 60 a minute has passed since the last fetch, so the unknown kid fetches again, and finds nothing. The tokens at T0 + 90 and T0 + 110 come within a minute of that fetch and are refused without one, though the endpoint lists key 2 from T0 + 100; the fetch at T0 + 120 finds it.',
  },
  {
    id: 'unknown-kid-on-a-cold-cache-fetches-once',
    steps: [serve(0, K1), verify(0, byK2), verify(59, byK2), verify(60, byK2)],
    expected: [
      invalid('unknown_kid', 1),
      invalid('unknown_kid', 1),
      invalid('unknown_kid', 2),
    ],
    notes:
      'The first token finds no cached set: the fetch it makes counts as the last fetch, so its unknown kid fetches nothing more, and neither does the next token within the minute.',
  },
  {
    id: 'denied-kid-refused-at-once',
    steps: [
      serve(0, K1),
      verify(0, byK1),
      deny(10, K1.kid),
      verify(11, byK1),
      verify(400, byK1),
      verify(401, byK2),
    ],
    expected: [
      valid(1),
      invalid('denied_kid', 1),
      invalid('denied_kid', 1),
      invalid('unknown_kid', 2),
    ],
    notes:
      'Key 1 is denied at T0 + 10, while the cached set and the endpoint still list it: its token is refused at once, and at T0 + 400, past the set’s lifetime, before any fetch. The token of key 2 at T0 + 401 fetches the expired set as usual.',
  },
  {
    id: 'denied-kid-before-any-fetch',
    steps: [serve(0, K1), deny(0, K1.kid), verify(1, byK1)],
    expected: [invalid('denied_kid', 0)],
    notes: 'A kid denied before the first token is refused without a fetch.',
  },
  {
    id: 'denied-pqc-kid',
    steps: [
      serve(0, K1),
      verify(0, hybrid),
      deny(5, PQC_KID),
      verify(6, hybrid),
    ],
    expected: [valid(1), invalid('denied_kid', 1)],
    notes:
      'A hybrid token names its ML-DSA-65 key in pqc_kid beside the Ed25519 key in kid. Denying the ML-DSA-65 key refuses the token, though its Ed25519 key is not denied: the two keys of a pair retire together, and their retirement events may arrive apart.',
  },
];

const file = {
  schema: 'qauth-vectors/1-rc.0',
  id: 'resource/jwks-cache',
  description:
    'The JWKS cache rule a resource server follows for QAuth\'s keys, and its kid deny-list (ADR-019 Decision 9). Run each case on a fresh resource server with the rule\'s numbers: a fetched JWKS is used for at most 300 seconds, and a fetch for an unknown kid comes at most 60 seconds after the last fetch. input.issuer and input.audience are the expected iss and aud. Run input.steps in order, with the clock reading the step\'s at (Unix seconds) for that step. A step is one of: {"at", "serve": <JWKS>}, from now on the JWKS endpoint answers this key set, and nothing is fetched; {"at", "deny": <kid>}, the resource server puts kid on its deny-list, as a verified key-retirement event does; {"at", "verify": <compact JWS>}, the resource server validates the access token. To validate: (1) refuse the token as "denied_kid" when its header\'s kid, or a hybrid token\'s header pqc_kid, is on the deny-list, before any fetch; (2) fetch the JWKS when no set is cached or the cached one was fetched 300 seconds or more before; (3) select the key by the header\'s kid and alg together from the cached set, leaving out denied keys; when none matches and no fetch began in the 60 seconds before now (a fetch in step 2 counts), fetch the JWKS and select again; when still none matches, refuse the token as "unknown_kid"; (4) verify the token as jwt/access-token does. Every fetch replaces the whole cached set. expected.results holds one entry per verify step, in order: {"valid": true, "fetches": n} or {"valid": false, "reason": r, "fetches": n}, where r is "denied_kid" or "unknown_kid", and n is how many times the JWKS endpoint has been fetched since the case began, counted after the step. Every token is otherwise valid: signed with EdDSA (Ed25519) by the key its kid names, typ at+jwt, the expected iss and aud, and valid at every step\'s time. The keys are throwaway test keys, generated from fixed seeds for this file.',
  source:
    'ADR-019 Decision 9, "Relying parties\' JWKS caches"; generated by test-vectors/generators/jwks-cache.mjs with Node.js node:crypto (#668)',
  cases: cases.map(({ id, steps, expected, notes }) => ({
    id,
    input: { issuer: ISSUER, audience: AUDIENCE, steps },
    expected: { results: expected },
    notes,
  })),
};

writeFileSync(OUT, `${JSON.stringify(file, null, 2)}\n`);
execFileSync('pnpm', ['exec', 'oxfmt', OUT], {
  stdio: 'inherit',
});
console.log(`wrote ${OUT} (${file.cases.length} cases)`);
