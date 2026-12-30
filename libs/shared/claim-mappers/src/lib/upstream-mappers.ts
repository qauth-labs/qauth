import {
  type ClaimPath,
  isClaimPath,
  isJsonObject,
  readClaimPath,
} from './claim-path';
import { foldClaimName, isReservedClaim } from './reserved-claims';
import { ATTRIBUTE_NAME_PATTERN } from './token-mappers';
import {
  applyClaimTransform,
  CLAIM_TRANSFORMS,
  type ClaimTransform,
  isClaimTransform,
} from './transforms';

/**
 * THE MAPPER LANGUAGE IN THE OTHER DIRECTION (ADR-020 fork E, issue #703, for
 * the identity-provider mappers of #713): an upstream provider's claim, read
 * at a {@link ClaimPath}, written as an account's attribute, changed by an
 * optional transform of the same fixed list. The token mappers read an
 * attribute and write a claim; these read a claim and write an attribute.
 *
 * This module holds the language: the mapper's shape, the attributes none may
 * write ({@link isReservedAttribute}: `sub`, `email`, a role, a group, a
 * verified flag), the mappers every provider starts with
 * ({@link DEFAULT_UPSTREAM_CLAIM_MAPPERS}) and what a provider's mappers give
 * for one set of upstream claims ({@link mapUpstreamClaims}). That an
 * attribute is a field of the realm's profile schema, and the source and the
 * unverified flag its value is stored with, are the auth server's rules
 * (`helpers/upstream-mappers.ts`). No mapper output is used to find or match
 * an account: the account was already found by the provider and the upstream
 * subject.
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
  | 'unknown_attribute'
  | 'invalid_transform';

/** One problem: the member it is in, why, and what it says to an admin. */
export interface UpstreamClaimMapperProblem {
  readonly path: readonly (string | number)[];
  readonly code: UpstreamClaimMapperProblemCode;
  /** The rule, to be read after the member's name. */
  readonly message: string;
}

/** A mapper that passed, in its canonical form, or every problem found. */
export type UpstreamClaimMapperCheck =
  | { readonly ok: true; readonly mapper: UpstreamClaimMapper }
  | {
      readonly ok: false;
      readonly problems: readonly UpstreamClaimMapperProblem[];
    };

const MESSAGES: Readonly<Record<UpstreamClaimMapperProblemCode, string>> = {
  not_a_mapper:
    'is a mapper: an object with claim, attribute and, optionally, transform',
  unknown_member: 'is not a member of a mapper',
  missing: 'is required',
  invalid_claim:
    'is a claim path: a list of member names, each printable ASCII with no space, quote, angle bracket, backslash or backquote',
  invalid_attribute:
    'is an attribute: a field name of the user profile schema, in lower camelCase',
  reserved_attribute:
    'is an attribute no upstream claim writes: an identifier such as sub or email, a role, a group or a verified flag',
  unknown_attribute:
    'is an attribute: a field the realm’s user profile schema holds',
  invalid_transform: `is one of ${CLAIM_TRANSFORMS.join(', ')}`,
};

const MEMBERS = ['claim', 'attribute', 'transform'];

/**
 * The attributes that would name a role or a group (#713): roles and groups
 * come only from QAuth's own records, so an upstream claim writes none, not
 * even as an attribute of that name.
 */
const ROLE_AND_GROUP_ATTRIBUTES: ReadonlySet<string> = new Set(
  [
    'role',
    'roles',
    'realmRole',
    'realmRoles',
    'clientRole',
    'clientRoles',
    'realmAccess',
    'resourceAccess',
    'group',
    'groups',
  ].map(foldClaimName)
);

/**
 * Whether no upstream claim may be written to the attribute `name`, in any
 * spelling ({@link foldClaimName}):
 *
 * - one the server sets or reads itself (`sub`, `email` and the rest of
 *   `RESERVED_CLAIMS`), so no mapper output reaches the attributes an account
 *   is found or trusted by. The address keeps its own rule at the sign-in
 *   that creates the account (#639). `name` is the exception: it is reserved
 *   as a claim, which the server derives, and the standard `name` claim of a
 *   provider is an ordinary attribute;
 * - a role or a group;
 * - a verified flag: any name that says `verified`.
 */
export function isReservedAttribute(name: string): boolean {
  const folded = foldClaimName(name);
  return (
    (folded !== 'name' && isReservedClaim(name)) ||
    ROLE_AND_GROUP_ATTRIBUTES.has(folded) ||
    folded.includes('verified')
  );
}

/** What a check of an upstream mapper reads of the realm. */
export interface UpstreamClaimMapperContext {
  /**
   * The names of the fields of the realm's user profile schema: a mapper to
   * any other attribute is refused. Left out, that is not checked, which only
   * a check made before the realm is known may do.
   */
  readonly profileFields?: ReadonlySet<string>;
}

/** Every problem of `input` as an upstream mapper, or the mapper. */
export function checkUpstreamClaimMapper(
  input: unknown,
  context: UpstreamClaimMapperContext = {}
): UpstreamClaimMapperCheck {
  const problems: UpstreamClaimMapperProblem[] = [];
  const add = (
    path: readonly (string | number)[],
    code: UpstreamClaimMapperProblemCode
  ) => problems.push({ path, code, message: MESSAGES[code] });
  if (!isJsonObject(input)) {
    add([], 'not_a_mapper');
    return { ok: false, problems };
  }
  for (const name of Object.keys(input)) {
    if (!MEMBERS.includes(name)) add([name], 'unknown_member');
  }
  const { claim, attribute, transform } = input;
  if (claim === undefined) add(['claim'], 'missing');
  else if (!isClaimPath(claim)) add(['claim'], 'invalid_claim');
  if (attribute === undefined) add(['attribute'], 'missing');
  else if (
    typeof attribute !== 'string' ||
    !ATTRIBUTE_NAME_PATTERN.test(attribute)
  ) {
    add(['attribute'], 'invalid_attribute');
  } else if (isReservedAttribute(attribute)) {
    add(['attribute'], 'reserved_attribute');
  } else if (
    context.profileFields !== undefined &&
    !context.profileFields.has(attribute)
  ) {
    add(['attribute'], 'unknown_attribute');
  }
  if (transform !== undefined && !isClaimTransform(transform)) {
    add(['transform'], 'invalid_transform');
  }
  if (problems.length > 0) return { ok: false, problems };
  return {
    ok: true,
    mapper: {
      claim: [...(claim as ClaimPath)],
      attribute: attribute as string,
      ...(transform === undefined
        ? {}
        : { transform: transform as ClaimTransform }),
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
  const value = applyClaimTransform(
    readClaimPath(claims, mapper.claim),
    mapper.transform
  );
  const text =
    typeof value === 'string'
      ? value
      : typeof value === 'boolean' ||
          (typeof value === 'number' && Number.isFinite(value))
        ? String(value)
        : undefined;
  if (text === undefined || text.length === 0) return undefined;
  return Array.from(text).length <= MAX_UPSTREAM_VALUE_LENGTH
    ? text
    : undefined;
}

/** The most mappers one upstream provider holds, the defaults not counted. */
export const MAX_UPSTREAM_MAPPERS_PER_PROVIDER = 50;

/**
 * The mappers every upstream provider starts with: the standard claims of
 * OpenID Connect that describe a person, to the profile fields named after
 * them. One applies only where the realm's profile schema has the field, and
 * a provider's own mapper to the same attribute takes its place.
 */
export const DEFAULT_UPSTREAM_CLAIM_MAPPERS: readonly UpstreamClaimMapper[] =
  Object.freeze(
    (
      [
        { claim: ['name'], attribute: 'name', transform: 'trim' },
        { claim: ['given_name'], attribute: 'givenName', transform: 'trim' },
        { claim: ['family_name'], attribute: 'familyName', transform: 'trim' },
        { claim: ['picture'], attribute: 'picture' },
        { claim: ['locale'], attribute: 'locale' },
      ] satisfies UpstreamClaimMapper[]
    ).map((mapper) =>
      Object.freeze({ ...mapper, claim: Object.freeze([...mapper.claim]) })
    )
  );

/** One attribute a provider's mappers give a sign-in. */
export interface MappedAttribute {
  readonly attribute: string;
  readonly value: string;
}

/** Whether the realm takes `value` as the attribute: its profile schema's word. */
export type AcceptsAttribute = (attribute: string, value: string) => boolean;

/**
 * The attributes a provider's mappers give for `claims`, each once, in the
 * order the mappers apply. `definitions` are the provider's own mappers as
 * they are stored: each is checked again, and one that fails, because the
 * reserved list grew since it was saved, gives nothing.
 *
 * Of several mappers to one attribute, the first that gives a value `accepts`
 * takes wins. A default mapper applies only to an attribute none of the
 * provider's own mappers names. A missing claim gives nothing: the attribute
 * is left out, never emptied.
 */
export function mapUpstreamClaims(
  claims: unknown,
  definitions: readonly unknown[],
  accepts: AcceptsAttribute
): MappedAttribute[] {
  const own = definitions.flatMap((definition) => {
    const check = checkUpstreamClaimMapper(definition);
    return check.ok ? [check.mapper] : [];
  });
  const named = new Set(own.map((mapper) => mapper.attribute));
  const defaults = DEFAULT_UPSTREAM_CLAIM_MAPPERS.filter(
    (mapper) => !named.has(mapper.attribute)
  );
  const mapped = new Map<string, string>();
  for (const mapper of [...own, ...defaults]) {
    if (mapped.has(mapper.attribute)) continue;
    const value = applyUpstreamClaimMapper(claims, mapper);
    if (value !== undefined && accepts(mapper.attribute, value)) {
      mapped.set(mapper.attribute, value);
    }
  }
  return [...mapped].map(([attribute, value]) => ({ attribute, value }));
}
