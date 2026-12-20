import { type ClaimPath, isClaimPath, isJsonObject, readClaimPath } from './claim-path';
import { isReservedClaim } from './reserved-claims';
import { ATTRIBUTE_NAME_PATTERN } from './token-mappers';
import { applyClaimTransform, type ClaimTransform, isClaimTransform } from './transforms';

/**
 * THE MAPPER LANGUAGE IN THE OTHER DIRECTION (ADR-020 fork E, issue #703, for
 * the identity-provider mappers of #713): an upstream provider's claim, read
 * at a {@link ClaimPath}, written as an account's attribute, changed by an
 * optional transform of the same fixed list. The token mappers read an
 * attribute and write a claim; these read a claim and write an attribute.
 *
 * This module holds the language: the mapper's shape and what it gives for one
 * set of upstream claims. Which attributes a provider's mapper may write (the
 * realm's profile schema, never `sub`, a role, a group or a verified flag)
 * and the source the value is stored under are the provider API's rules
 * (#713). No mapper output is used to find or match an account: the account
 * was already found by the provider and the upstream subject.
 */
export interface UpstreamClaimMapper {
  /** Where the value is in the upstream claims. */
  readonly claim: ClaimPath;
  /** The attribute it is written to: a profile field name. */
  readonly attribute: string;
  /** How the value is changed before it is written, if at all. */
  readonly transform?: ClaimTransform;
}

/** The longest attribute value an upstream mapper writes, as a profile value is (#697). */
export const MAX_UPSTREAM_VALUE_LENGTH = 255;

/** Why an upstream mapper, or one of its members, is refused. */
export type UpstreamClaimMapperProblemCode =
  | 'not_a_mapper'
  | 'unknown_member'
  | 'missing'
  | 'invalid_claim'
  | 'invalid_attribute'
  | 'reserved_attribute'
  | 'invalid_transform';

/** One problem: the member it is in and why. */
export interface UpstreamClaimMapperProblem {
  readonly path: readonly (string | number)[];
  readonly code: UpstreamClaimMapperProblemCode;
}

/** A mapper that passed, in its canonical form, or every problem found. */
export type UpstreamClaimMapperCheck =
  | { readonly ok: true; readonly mapper: UpstreamClaimMapper }
  | { readonly ok: false; readonly problems: readonly UpstreamClaimMapperProblem[] };

const MEMBERS = ['claim', 'attribute', 'transform'];

/** Every structural problem of `input` as an upstream mapper, or the mapper. */
export function checkUpstreamClaimMapper(input: unknown): UpstreamClaimMapperCheck {
  const problems: UpstreamClaimMapperProblem[] = [];
  if (!isJsonObject(input)) return { ok: false, problems: [{ path: [], code: 'not_a_mapper' }] };
  for (const name of Object.keys(input)) {
    if (!MEMBERS.includes(name)) problems.push({ path: [name], code: 'unknown_member' });
  }
  const { claim, attribute, transform } = input;
  if (claim === undefined) problems.push({ path: ['claim'], code: 'missing' });
  else if (!isClaimPath(claim)) problems.push({ path: ['claim'], code: 'invalid_claim' });
  if (attribute === undefined) problems.push({ path: ['attribute'], code: 'missing' });
  else if (typeof attribute !== 'string' || !ATTRIBUTE_NAME_PATTERN.test(attribute)) {
    problems.push({ path: ['attribute'], code: 'invalid_attribute' });
  } else if (isReservedClaim(attribute)) {
    // An attribute the server reads itself (`email`, `emailVerified`, ...):
    // no upstream claim writes one, so no mapper output reaches the
    // attributes an account is found or trusted by.
    problems.push({ path: ['attribute'], code: 'reserved_attribute' });
  }
  if (transform !== undefined && !isClaimTransform(transform)) {
    problems.push({ path: ['transform'], code: 'invalid_transform' });
  }
  if (problems.length > 0) return { ok: false, problems };
  return {
    ok: true,
    mapper: {
      claim: [...(claim as ClaimPath)],
      attribute: attribute as string,
      ...(transform === undefined ? {} : { transform: transform as ClaimTransform }),
    },
  };
}

/**
 * The attribute value `mapper` reads from `claims`, an upstream provider's
 * claims: a string of 1 to {@link MAX_UPSTREAM_VALUE_LENGTH} characters, a
 * number or a boolean written as text; `undefined` for a missing claim, a
 * list or an object the transform leaves as one, an empty string or a longer
 * one. A value is never cut short.
 */
export function applyUpstreamClaimMapper(
  claims: unknown,
  mapper: UpstreamClaimMapper
): string | undefined {
  const value = applyClaimTransform(readClaimPath(claims, mapper.claim), mapper.transform);
  const text =
    typeof value === 'string'
      ? value
      : typeof value === 'boolean' || (typeof value === 'number' && Number.isFinite(value))
        ? String(value)
        : undefined;
  if (text === undefined || text.length === 0) return undefined;
  return [...text].length <= MAX_UPSTREAM_VALUE_LENGTH ? text : undefined;
}
