/**
 * The vector adapter of `@qauth-labs/resource-guard` (#597): one function per
 * vector family this SDK claims in `claims.json`, each taking a case's
 * `input` and returning the outcome the SDK computes, in the shape the
 * family's file describes. The shared runner (`libs/shared/test-vectors`)
 * imports this module by path and compares every outcome with the case's
 * `expected`; `test-vectors/SDKS.md` states the contract.
 *
 * It drives the package through its public entry point only, so the vectors
 * test what a host gets. Test code: nothing here ships (`files` in
 * package.json is `dist` only, and the npm build compiles `src/` alone).
 */
import { createHash } from 'node:crypto';

import {
  calculateJwkThumbprint,
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  type JWK,
  SignJWT,
} from 'jose';
import { vi } from 'vitest';

import {
  DEFAULT_MAX_ACT_DEPTH,
  DpopProofError,
  DpopProofVerifier,
  InsufficientScopeError,
  InvalidTokenError,
  MemoryDpopReplayStore,
  MissingTokenError,
  parseScopes,
  readActChain,
  ResourceGuard,
  type ResourceGuardConfig,
  ResourceGuardConfigError,
  type ValidatedToken,
} from '../src/index.js';

type JsonObject = Record<string, unknown>;

/** The authorization server the families that need none are configured with. */
const UNUSED_ISSUER = 'https://as.example.com';

/** A `fetch` for families that must never reach the network. */
const noNetwork: NonNullable<ResourceGuardConfig['fetch']> = async () => {
  throw new Error('this vector family makes no network call');
};

/** The `www_authenticate` and `status` of a refusal, as the guard answers it. */
function refusalOf(guard: ResourceGuard, error: unknown): JsonObject {
  if (
    error instanceof MissingTokenError ||
    error instanceof InvalidTokenError ||
    error instanceof InsufficientScopeError
  ) {
    return {
      status: error.statusCode,
      www_authenticate: guard.challengeHeader(error),
    };
  }
  throw error;
}

/** A validated token holding exactly `scopes`, for the scope checks. */
function tokenWithScopes(scopes: string[]): ValidatedToken {
  return { scopes, audience: [], raw: {}, pqcVerified: false, actors: [] };
}

/** jwt/access-token: RFC 9068 §4 checks, through `ResourceGuard.authenticate`. */
async function accessToken(input: JsonObject): Promise<JsonObject> {
  const jwks = input['jwks'];
  const guard = new ResourceGuard({
    resource: input['audience'] as string,
    authorizationServer: input['issuer'] as string,
    jwksUri: 'https://jwks.vectors.invalid/jwks.json',
    requireAccessTokenTyp: true,
    fetch: async () => ({
      ok: true,
      status: 200,
      json: async () => jwks,
      text: async () => JSON.stringify(jwks),
    }),
  });
  vi.setSystemTime((input['now'] as number) * 1000);
  try {
    const token = await guard.authenticate(
      `Bearer ${input['token'] as string}`
    );
    return { valid: true, claims: token.raw };
  } catch (error) {
    if (!(error instanceof InvalidTokenError)) throw error;
    return { valid: false, reason: reasonOf(error.reason) };
  } finally {
    vi.useRealTimers();
  }
}

/** Which RFC 9068 §4 check an `InvalidTokenError` reason stands for. */
function reasonOf(reason: string): string {
  if (reason.includes('at+jwt')) return 'typ';
  if (reason.includes('issuer')) return 'iss';
  if (reason.includes('audience')) return 'aud';
  if (reason.includes('expired')) return 'exp';
  if (reason.includes('signature')) return 'signature';
  return `unclassified: ${reason}`;
}

/**
 * resource/jwks-cache: the JWKS cache rule and the deny-list, step by step on
 * the guard's defaults, with the clock at each step's `at` and a JWKS
 * endpoint that serves what the last `serve` step gave and counts fetches.
 */
async function jwksCache(input: JsonObject): Promise<JsonObject> {
  let served: unknown = { keys: [] };
  let fetches = 0;
  const guard = new ResourceGuard({
    resource: input['audience'] as string,
    authorizationServer: input['issuer'] as string,
    jwksUri: 'https://jwks.vectors.invalid/jwks.json',
    requireAccessTokenTyp: true,
    fetch: async () => {
      fetches += 1;
      const body = structuredClone(served);
      return {
        ok: true,
        status: 200,
        json: async () => body,
        text: async () => JSON.stringify(body),
      };
    },
  });
  const results: JsonObject[] = [];
  try {
    for (const step of input['steps'] as JsonObject[]) {
      vi.setSystemTime((step['at'] as number) * 1000);
      if ('serve' in step) {
        served = step['serve'];
      } else if ('deny' in step) {
        guard.denyKid(step['deny'] as string);
      } else if ('verify' in step) {
        try {
          await guard.authenticate(`Bearer ${step['verify'] as string}`);
          results.push({ valid: true, fetches });
        } catch (error) {
          if (!(error instanceof InvalidTokenError)) throw error;
          results.push({
            valid: false,
            reason: keyReasonOf(error.reason),
            fetches,
          });
        }
      } else {
        throw new Error(`unknown step ${JSON.stringify(step)}`);
      }
    }
  } finally {
    vi.useRealTimers();
  }
  return { results };
}

/** Which refusal of resource/jwks-cache an `InvalidTokenError` reason stands for. */
function keyReasonOf(reason: string): string {
  if (reason === 'signing key is denied') return 'denied_kid';
  if (reason === 'no matching signing key') return 'unknown_kid';
  return `unclassified: ${reason}`;
}

/** The issuer and audience to point a guard at for a case that checks neither: those the token names. */
function issuerAndAudienceOf(token: string): {
  issuer: string;
  audience: string;
} {
  const payload = JSON.parse(
    Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8')
  ) as JsonObject;
  return { issuer: String(payload['iss']), audience: String(payload['aud']) };
}

/** The members of a case's input the AS delivers beside a token: its detached signatures and their algorithms. */
const DELIVERED_MEMBERS = [
  'pqc_signature',
  'pqc_alg',
  'pqc_hbs_signature',
  'pqc_hbs_alg',
] as const;

/** Whether a case's key set has a `kty: AKP` SLH-DSA key. */
function publishesSlhDsaKey(jwks: unknown): boolean {
  const keys = (jwks as { keys?: unknown } | undefined)?.keys;
  return (
    Array.isArray(keys) &&
    keys.some(
      (key: JsonObject) =>
        key['kty'] === 'AKP' &&
        typeof key['alg'] === 'string' &&
        key['alg'].startsWith('SLH-DSA-')
    )
  );
}

/**
 * The guard's `pqc` option for a case's verifier policy: `required` for
 * `require_pqc` or `require_pqc_hbs`, else `accept`. The guard requires the
 * hash-based signature under `required` exactly while the key set publishes
 * an SLH-DSA key, and never under `accept` (#1249), so a policy it cannot
 * express is refused rather than run under another.
 */
function pqcModeOf(input: JsonObject): 'required' | 'accept' {
  const requiresHbs = input['require_pqc_hbs'] === true;
  const mode =
    input['require_pqc'] === true || requiresHbs ? 'required' : 'accept';
  if (
    requiresHbs !== (mode === 'required' && publishesSlhDsaKey(input['jwks']))
  ) {
    throw new Error(
      `the guard has no option for require_pqc ${String(input['require_pqc'])} and require_pqc_hbs ${String(requiresHbs)} with this key set`
    );
  }
  return mode;
}

/**
 * pqc/parallel-hybrid-jws: the signatures of a hybrid token, through
 * `ResourceGuard.authenticate`. The detached signatures reach the guard as
 * QAuth delivers them, with the case's `pqc_alg` and `pqc_hbs_alg` beside
 * them: in the introspection response, and from the reference endpoint by
 * the digest of the token's signing input (ADR-022 §2), `404` when the case
 * has no ML-DSA signature; `require_pqc` and `require_pqc_hbs` are the `pqc`
 * option ({@link pqcModeOf}). Run in both validation modes and, in `jwt`
 * mode, with no credentials, so by reference; and by reference again with
 * `@noble/post-quantum` verifying the SLH-DSA signature, as on a runtime
 * whose `node:crypto` has none (#1249): all four must agree.
 */
async function parallelHybridJws(input: JsonObject): Promise<JsonObject> {
  const outcomes: Record<string, JsonObject> = {
    jwt: await parallelHybridOutcome(input, 'jwt'),
    introspection: await parallelHybridOutcome(input, 'introspection'),
    reference: await parallelHybridOutcome(input, 'jwt', { byReference: true }),
  };
  const builtin = process.getBuiltinModule.bind(process);
  vi.spyOn(process, 'getBuiltinModule').mockImplementation(((id: string) =>
    id === 'node:crypto'
      ? undefined
      : builtin(id)) as typeof process.getBuiltinModule);
  try {
    outcomes['reference, @noble/post-quantum'] = await parallelHybridOutcome(
      input,
      'jwt',
      {
        byReference: true,
      }
    );
  } finally {
    vi.restoreAllMocks();
  }
  const { jwt, ...others } = outcomes;
  for (const [name, outcome] of Object.entries(others)) {
    if (JSON.stringify(jwt) !== JSON.stringify(outcome)) {
      throw new Error(
        `the deliveries disagree: jwt ${JSON.stringify(jwt)}, ${name} ${JSON.stringify(outcome)}`
      );
    }
  }
  return jwt as JsonObject;
}

async function parallelHybridOutcome(
  input: JsonObject,
  validationMode: 'jwt' | 'introspection',
  options: { readonly byReference?: boolean } = {}
): Promise<JsonObject> {
  const token = input['token'] as string;
  const jwks = input['jwks'];
  const { issuer, audience } = issuerAndAudienceOf(token);
  const introspectionEndpoint =
    'https://introspection.vectors.invalid/introspect';
  const referenceEndpoint = `${issuer}/pqc/signature?`;
  const delivered = Object.fromEntries(
    DELIVERED_MEMBERS.filter((member) => input[member] !== undefined).map(
      (member) => [member, input[member]]
    )
  );
  const digest = createHash('sha256')
    .update(token.slice(0, token.lastIndexOf('.')), 'ascii')
    .digest('base64url');
  const guard = new ResourceGuard({
    resource: audience,
    authorizationServer: issuer,
    validationMode,
    jwksUri: 'https://jwks.vectors.invalid/jwks.json',
    introspectionEndpoint,
    ...(options.byReference === true
      ? {}
      : {
          introspectionClient: { clientId: 'vectors', clientSecret: 'vectors' },
        }),
    requireAccessTokenTyp: true,
    pqc: pqcModeOf(input),
    logger: { warn: () => undefined, error: () => undefined },
    fetch: async (url) => {
      const href = String(url);
      let status = 200;
      let body: unknown = jwks;
      if (href === introspectionEndpoint) {
        body = {
          active: true,
          iss: issuer,
          aud: audience,
          token_type: 'Bearer',
          ...delivered,
        };
      } else if (href.startsWith(referenceEndpoint)) {
        // The endpoint keeps the signatures under the digest they were signed
        // for, and answers only for a token it holds the ML-DSA signature of.
        const found =
          new URL(href).searchParams.get('digest') === digest &&
          input['pqc_signature'] !== undefined;
        status = found ? 200 : 404;
        body = found ? delivered : {};
      } else if (href !== 'https://jwks.vectors.invalid/jwks.json') {
        status = 404;
        body = {};
      }
      return {
        ok: status === 200,
        status,
        json: async () => structuredClone(body),
        text: async () => JSON.stringify(body),
      };
    },
  });
  vi.setSystemTime((input['now'] as number) * 1000);
  try {
    const validated = await guard.authenticate(`Bearer ${token}`);
    // A token that asserts a post-quantum signature is valid only with it verified.
    if (validated.pqcVerified !== hasPqcHeader(token)) {
      throw new Error(
        `pqcVerified is ${String(validated.pqcVerified)} for a valid token`
      );
    }
    return { valid: true };
  } catch (error) {
    if (!(error instanceof InvalidTokenError)) throw error;
    return { valid: false, reason: hybridReasonOf(error.reason) };
  } finally {
    vi.useRealTimers();
  }
}

/** Whether a token's header carries any of the hybrid carrier's members. */
function hasPqcHeader(token: string): boolean {
  const header = JSON.parse(
    Buffer.from(token.split('.')[0] ?? '', 'base64url').toString('utf8')
  ) as JsonObject;
  return ['pqc_ver', 'pqc_alg', 'pqc_kid', 'pqc_hbs_alg', 'pqc_hbs_kid'].some(
    (member) => member in header
  );
}

/** Which check of pqc/parallel-hybrid-jws an `InvalidTokenError` reason stands for. */
function hybridReasonOf(reason: string): string {
  switch (reason) {
    // 'no matching signing key': no key of the set has the header kid and fits
    // the header alg, check (1) of the family's description (#1245).
    case 'token expired':
    case 'signature verification failed':
    case 'no matching signing key':
      return 'classical';
    case 'token carries no post-quantum signature, which this resource requires':
      return 'pqc-required';
    case 'unsupported post-quantum carrier version':
      return 'version';
    case 'unsupported post-quantum algorithm':
      return 'algorithm';
    case 'post-quantum signature unavailable':
      return 'signature-missing';
    case 'post-quantum algorithm reported with the signature does not match the token':
      return 'transport-alg';
    case 'no matching post-quantum key':
      return 'key';
    case 'post-quantum signature verification failed':
      return 'pqc-signature';
    case 'token carries no hash-based signature, which this resource requires':
      return 'hbs-required';
    case 'unsupported hash-based algorithm':
      return 'hbs-algorithm';
    case 'hash-based signature unavailable':
      return 'hbs-signature-missing';
    case 'hash-based algorithm reported with the signature does not match the token':
      return 'hbs-transport-alg';
    case 'no matching hash-based key':
      return 'hbs-key';
    case 'hash-based signature verification failed':
      return 'hbs-signature';
    default:
      return `unclassified: ${reason}`;
  }
}

/** resource/bearer-challenge: the status and `WWW-Authenticate` of a refusal. */
async function bearerChallenge(input: JsonObject): Promise<JsonObject> {
  const guard = new ResourceGuard({
    resource: input['resource'] as string,
    authorizationServer: UNUSED_ISSUER,
    requiredScopes: input['required_scopes'] as string[],
    ...(input['scopes_supported'] === undefined
      ? {}
      : { scopesSupported: input['scopes_supported'] as string[] }),
    fetch: noNetwork,
  });
  const operationScopes = input['operation_scopes'] as string[];
  const refusal = input['refusal'] as JsonObject;
  try {
    switch (refusal['kind']) {
      case 'no_token':
        await guard.authenticate(
          refusal['authorization'] as string | null,
          operationScopes
        );
        break;
      case 'invalid_token':
        throw new InvalidTokenError(refusal['error_description'] as string);
      case 'insufficient_scope':
        guard.assertScopes(
          tokenWithScopes(refusal['token_scopes'] as string[]),
          operationScopes
        );
        break;
      default:
        throw new Error(`unknown refusal kind ${String(refusal['kind'])}`);
    }
  } catch (error) {
    return refusalOf(guard, error);
  }
  return { refused: false };
}

/** resource/metadata: the RFC 9728 document, its path and its URL. */
async function metadata(input: JsonObject): Promise<JsonObject> {
  let guard: ResourceGuard;
  try {
    guard = new ResourceGuard({
      resource: input['resource'] as string,
      authorizationServer: input['authorization_server'] as string,
      requiredScopes: input['required_scopes'] as string[],
      ...(input['scopes_supported'] === undefined
        ? {}
        : { scopesSupported: input['scopes_supported'] as string[] }),
      fetch: noNetwork,
    });
  } catch (error) {
    if (
      error instanceof ResourceGuardConfigError &&
      error.message.includes('scopesSupported')
    ) {
      return { error: 'required_scope_not_supported' };
    }
    throw error;
  }
  return {
    path: guard.getMetadataPath(),
    url: guard.getMetadataUrl(),
    document: guard.getProtectedResourceMetadata(),
  };
}

/** resource/scope-check: `assertScopes` on a token holding the case's scope claim. */
async function scopeCheck(input: JsonObject): Promise<JsonObject> {
  const guard = new ResourceGuard({
    resource: 'https://rs.example.com',
    authorizationServer: UNUSED_ISSUER,
    requiredScopes: input['required_scopes'] as string[],
    fetch: noNetwork,
  });
  const token = tokenWithScopes(
    parseScopes(input['token_scope'] as string | undefined)
  );
  try {
    guard.assertScopes(token, input['operation_scopes'] as string[]);
    return { allowed: true };
  } catch (error) {
    if (!(error instanceof InsufficientScopeError)) throw error;
    return {
      allowed: false,
      status: error.statusCode,
      error: error.bearerError,
      required: error.requiredScopes,
      missing: error.missingScopes,
    };
  }
}

/**
 * dpop/proof: the guard's proof verifier, with the case's clock, the vector
 * allowlist (ES256 and EdDSA), a fresh replay store, and the case's nonces.
 * A request's `jkt` is the thumbprint its access token is bound to, which the
 * guard checks the proof's key against (#667).
 */
async function dpopProof(input: JsonObject): Promise<JsonObject> {
  const nonce = input['nonce'] as { accepted: string[] } | undefined;
  const verifier = new DpopProofVerifier({
    algorithms: ['ES256', 'EdDSA'],
    replayStore: new MemoryDpopReplayStore(),
    nonces:
      nonce === undefined
        ? undefined
        : {
            current: () => nonce.accepted[0] as string,
            accepts: (value) => nonce.accepted.includes(value),
          },
  });
  vi.setSystemTime((input['now'] as number) * 1000);
  const results: JsonObject[] = [];
  try {
    for (const request of input['requests'] as JsonObject[]) {
      const proof = request['dpop'] as string[];
      const accessToken = request['access_token'] as string | undefined;
      try {
        const verified = await verifier.verify({
          proof,
          method: request['method'] as string,
          url: request['url'] as string,
          accessToken,
          expectedThumbprint:
            (request['jkt'] as string | undefined) ??
            (accessToken === undefined
              ? undefined
              : await ownThumbprint(proof)),
        });
        results.push({ valid: true, jkt: verified.thumbprint });
      } catch (error) {
        if (!(error instanceof DpopProofError)) throw error;
        results.push({ valid: false, error: error.bearerError });
      }
    }
  } finally {
    vi.useRealTimers();
  }
  return { results };
}

/**
 * The thumbprint of a proof's own key. The guard's verifier takes an access
 * token only with the thumbprint it is bound to; a case that names a token and
 * no binding checks `ath` alone, so the proof's own key stands in, and the key
 * check passes as it does for the server's verifier, which skips it. A proof
 * whose key cannot be read is refused before that check, whatever stands in.
 */
async function ownThumbprint(proof: readonly string[]): Promise<string> {
  try {
    const header = decodeProtectedHeader(proof[0] as string);
    return await calculateJwkThumbprint(header.jwk as JWK, 'sha256');
  } catch {
    return 'no-key';
  }
}

/** A guard with its own throwaway signing key, to present tokens with a given `act`. */
interface ActChainGuard {
  readonly guard: ResourceGuard;
  sign(act: unknown): Promise<string>;
}

let actChainGuard: Promise<ActChainGuard> | undefined;

/** The one guard the act-chain cases share, with the guard's default delegation policy. */
function actChainGuardOnce(): Promise<ActChainGuard> {
  actChainGuard ??= (async () => {
    const pair = await generateKeyPair('EdDSA', { extractable: true });
    const jwk = {
      ...(await exportJWK(pair.publicKey)),
      alg: 'EdDSA',
      kid: 'throwaway-test-act-chain-1',
    };
    const resource = 'https://rs.vectors.invalid';
    const guard = new ResourceGuard({
      resource,
      authorizationServer: UNUSED_ISSUER,
      jwksUri: 'https://jwks.vectors.invalid/jwks.json',
      fetch: async () => ({
        ok: true,
        status: 200,
        json: async () => ({ keys: [jwk] }),
        text: async () => JSON.stringify({ keys: [jwk] }),
      }),
    });
    const sign = (act: unknown) =>
      new SignJWT(act === undefined ? {} : { act })
        .setProtectedHeader({ alg: 'EdDSA', kid: jwk.kid, typ: 'at+jwt' })
        .setSubject('user-1')
        .setIssuer(UNUSED_ISSUER)
        .setAudience(resource)
        .setIssuedAt()
        .setExpirationTime('300s')
        .sign(pair.privateKey);
    return { guard, sign };
  })();
  return actChainGuard;
}

/**
 * agent/act-chain: `readActChain` reads the chain and its depth by the
 * family's rule. The guard enforces the cap on every token it validates
 * (`maxActDepth`, 4 by default), and refuses a link that names no actor
 * rather than skip it; so for a chain whose every link names one, a token
 * carrying it is presented to the guard too, which must accept it with that
 * chain exactly when the case says it is within the cap.
 */
async function actChain(input: JsonObject): Promise<JsonObject> {
  const act = input['act'];
  const { actors, depth } = readActChain(act);
  const withinCap = depth <= DEFAULT_MAX_ACT_DEPTH;
  const readsWhole =
    readActChain(act, Number.POSITIVE_INFINITY).actors.length === depth;
  if (readsWhole) {
    const { guard, sign } = await actChainGuardOnce();
    let accepted: boolean;
    try {
      const token = await guard.authenticate(`Bearer ${await sign(act)}`);
      if (JSON.stringify(token.actors) !== JSON.stringify(actors)) {
        throw new Error('the guard listed another chain than readActChain');
      }
      accepted = true;
    } catch (error) {
      if (
        !(error instanceof InvalidTokenError) ||
        !error.reason.includes('deeper')
      )
        throw error;
      accepted = false;
    }
    if (accepted !== withinCap) {
      throw new Error(
        `the guard ${accepted ? 'accepted' : 'refused'} a chain of depth ${depth}`
      );
    }
  }
  return {
    chain: actors.map((actor) => actor.sub),
    depth,
    within_cap: withinCap,
  };
}

/** One function per family claimed in `claims.json`, and no other. */
export const adapters: Readonly<
  Record<string, (input: JsonObject) => Promise<JsonObject>>
> = {
  'agent/act-chain': actChain,
  'dpop/proof': dpopProof,
  'jwt/access-token': accessToken,
  'pqc/parallel-hybrid-jws': parallelHybridJws,
  'resource/bearer-challenge': bearerChallenge,
  'resource/jwks-cache': jwksCache,
  'resource/metadata': metadata,
  'resource/scope-check': scopeCheck,
};
