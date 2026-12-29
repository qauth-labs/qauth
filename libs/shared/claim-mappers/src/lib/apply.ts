import { type ClaimPath, isJsonObject } from './claim-path';
import { isReservedClaim } from './reserved-claims';
import {
  checkTokenMapper,
  type ClaimMapper,
  copyConstantValue,
  TOKEN_TARGETS,
  type TokenMapperContext,
  type TokenTarget,
} from './token-mappers';
import { applyClaimTransform } from './transforms';

/**
 * APPLYING TOKEN MAPPERS (issue #703): the claims and audiences a token gets
 * from the mappers of its client and of its granted scopes, for one account.
 * The claim step of the auth server calls it once per grant, and once per
 * userinfo request, after the server's own claims are known; the token
 * builders then add what it gives only where the server set nothing.
 *
 * Each stored mapper is checked again first ({@link checkTokenMapper}), with
 * the realm's registry as it is now: a mapper that names a reserved claim
 * (the list may have grown since it was saved), a resource no longer
 * registered or any other fault adds nothing, and is reported in
 * {@link MapperOutput.skipped}. The grant goes on: a fault in a mapper costs
 * its claim, never the token.
 *
 * Mappers apply in the order given. A mapper only adds: a claim an earlier
 * mapper wrote is kept, except that two lists at one path are joined, the
 * earlier one's items first, each item once. A value is never written through
 * a member that holds something other than an object.
 */

/** What the mappers read of the account the token names. */
export interface MapperSubject {
  /**
   * The value of the account's attribute `name`, a field of the realm's user
   * profile schema; `undefined` when it has none, or when the schema has no
   * such field.
   */
  attribute(name: string): string | undefined;
  /** The names of the realm roles it holds, directly or through a group. */
  realmRoles(): readonly string[];
  /** The names of the roles of the client `clientId` it holds, directly or through a group. */
  clientRoles(clientId: string): readonly string[];
  /** The names of the groups it belongs to. */
  groups(): readonly string[];
}

/** A mapper as it is stored: its id, for a report, and its document. */
export interface StoredTokenMapper {
  readonly id: string;
  /** The mapper's document, checked again before it is applied. */
  readonly definition: unknown;
}

/** Why a stored mapper added nothing. */
export type SkippedMapperReason =
  | 'reserved_claim'
  | 'unregistered_resource'
  | 'invalid'
  | 'claim_taken';

/** A stored mapper that added nothing, and why. */
export interface SkippedMapper {
  readonly id: string;
  readonly reason: SkippedMapperReason;
}

/** What the mappers give one token, its ID token and its userinfo response. */
export interface MapperOutput {
  /** The claims each target gets, each a fresh object. */
  readonly claims: Readonly<Record<TokenTarget, Record<string, unknown>>>;
  /** The registered resources to add to the access token's `aud`, each once. */
  readonly audiences: readonly string[];
  /** The mappers that added nothing because of a fault, or a claim already set. */
  readonly skipped: readonly SkippedMapper[];
}

/** Whether any of `mappers` reads the account's roles or groups. */
export function readsAccess(mappers: readonly StoredTokenMapper[]): boolean {
  return mappers.some((mapper) => {
    const type = isJsonObject(mapper.definition)
      ? mapper.definition['type']
      : undefined;
    return type === 'role' || type === 'group';
  });
}

/** The value a claim mapper writes for `subject`, or `undefined` for none. */
function valueOf(mapper: ClaimMapper, subject: MapperSubject): unknown {
  switch (mapper.type) {
    case 'attribute':
      return applyClaimTransform(
        subject.attribute(mapper.attribute),
        mapper.transform
      );
    case 'role': {
      const names =
        mapper.client === undefined
          ? subject.realmRoles()
          : subject.clientRoles(mapper.client);
      return names.length > 0 ? [...new Set(names)].sort() : undefined;
    }
    case 'group': {
      const names = subject.groups();
      return names.length > 0 ? [...new Set(names)].sort() : undefined;
    }
    case 'constant':
      return copyConstantValue(mapper.value);
  }
}

/** A deep copy of a JSON value, so no two targets share an object or a list. */
function copy(value: unknown): unknown {
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

/** `incoming` joined onto `existing`, in place, each item once. */
function join(existing: unknown[], incoming: readonly unknown[]): void {
  const seen = new Set(existing.map((item) => JSON.stringify(item)));
  for (const item of incoming) {
    const key = JSON.stringify(item);
    if (!seen.has(key)) {
      seen.add(key);
      existing.push(item);
    }
  }
}

/**
 * Write `value` at `path` in `claims` if nothing is there, or join two lists:
 * whether it was written.
 */
function writeAt(
  claims: Record<string, unknown>,
  path: ClaimPath,
  value: unknown
): boolean {
  if (isReservedClaim(path[0] as string)) return false;
  let node = claims;
  for (const name of path.slice(0, -1)) {
    if (!Object.prototype.hasOwnProperty.call(node, name)) node[name] = {};
    const next = node[name];
    if (!isJsonObject(next)) return false;
    node = next;
  }
  const leaf = path[path.length - 1] as string;
  if (!Object.prototype.hasOwnProperty.call(node, leaf)) {
    node[leaf] = value;
    return true;
  }
  const existing = node[leaf];
  if (Array.isArray(existing) && Array.isArray(value)) {
    join(existing, value);
    return true;
  }
  return false;
}

/**
 * The claims and audiences `mappers` give a token of `subject`, in order,
 * each mapper checked again against `context` before it applies.
 */
export function applyTokenMappers(
  mappers: readonly StoredTokenMapper[],
  subject: MapperSubject,
  context: TokenMapperContext
): MapperOutput {
  const claims = Object.fromEntries(
    TOKEN_TARGETS.map((target) => [target, {}])
  ) as Record<TokenTarget, Record<string, unknown>>;
  const audiences: string[] = [];
  const skipped: SkippedMapper[] = [];

  for (const stored of mappers) {
    const check = checkTokenMapper(stored.definition, context);
    if (!check.ok) {
      const codes = new Set(check.problems.map((problem) => problem.code));
      skipped.push({
        id: stored.id,
        reason: codes.has('reserved_claim')
          ? 'reserved_claim'
          : codes.has('unregistered_resource')
            ? 'unregistered_resource'
            : 'invalid',
      });
      continue;
    }
    const mapper = check.mapper;
    if (mapper.type === 'audience') {
      if (!audiences.includes(mapper.resource)) audiences.push(mapper.resource);
      continue;
    }
    const value = valueOf(mapper, subject);
    if (value === undefined) continue;
    let taken = false;
    for (const target of mapper.tokens) {
      if (!writeAt(claims[target], mapper.claim, copy(value))) taken = true;
    }
    if (taken) skipped.push({ id: stored.id, reason: 'claim_taken' });
  }

  return { claims, audiences, skipped };
}

/**
 * `mapped` added to `claims`, the claims the server already set, at the top
 * level only: a name `claims` holds, or a reserved one, is skipped. What the
 * token builders and the userinfo response do last, so a mapper never
 * replaces a claim of the server's.
 *
 * @returns the names it skipped
 */
export function addMappedClaims(
  claims: Record<string, unknown>,
  mapped: Readonly<Record<string, unknown>> | undefined
): string[] {
  const skipped: string[] = [];
  if (mapped === undefined) return skipped;
  for (const [name, value] of Object.entries(mapped)) {
    if (
      value === undefined ||
      isReservedClaim(name) ||
      Object.prototype.hasOwnProperty.call(claims, name)
    ) {
      skipped.push(name);
      continue;
    }
    claims[name] = value;
  }
  return skipped;
}
