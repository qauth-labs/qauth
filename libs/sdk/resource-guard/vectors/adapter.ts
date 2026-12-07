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
import { vi } from 'vitest';

import {
  InsufficientScopeError,
  InvalidTokenError,
  MissingTokenError,
  parseScopes,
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
    return { status: error.statusCode, www_authenticate: guard.challengeHeader(error) };
  }
  throw error;
}

/** A validated token holding exactly `scopes`, for the scope checks. */
function tokenWithScopes(scopes: string[]): ValidatedToken {
  return { scopes, audience: [], raw: {}, pqcVerified: false };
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
    const token = await guard.authenticate(`Bearer ${input['token'] as string}`);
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
          results.push({ valid: false, reason: keyReasonOf(error.reason), fetches });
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
        await guard.authenticate(refusal['authorization'] as string | null, operationScopes);
        break;
      case 'invalid_token':
        throw new InvalidTokenError(refusal['error_description'] as string);
      case 'insufficient_scope':
        guard.assertScopes(tokenWithScopes(refusal['token_scopes'] as string[]), operationScopes);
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
    if (error instanceof ResourceGuardConfigError && error.message.includes('scopesSupported')) {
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
  const token = tokenWithScopes(parseScopes(input['token_scope'] as string | undefined));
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

/** One function per family claimed in `claims.json`, and no other. */
export const adapters: Readonly<Record<string, (input: JsonObject) => Promise<JsonObject>>> = {
  'jwt/access-token': accessToken,
  'resource/bearer-challenge': bearerChallenge,
  'resource/jwks-cache': jwksCache,
  'resource/metadata': metadata,
  'resource/scope-check': scopeCheck,
};
