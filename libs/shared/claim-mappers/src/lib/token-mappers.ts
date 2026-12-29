import {
  type ClaimPath,
  isClaimName,
  isClaimPath,
  isJsonObject,
} from './claim-path';
import { isReservedClaim } from './reserved-claims';
import {
  CLAIM_TRANSFORMS,
  type ClaimTransform,
  isClaimTransform,
} from './transforms';

/**
 * THE TOKEN MAPPERS (ADR-020 fork E, issue #703): what turns an account's data
 * into the claims of its tokens. A realm attaches a mapper to a client, which
 * applies it to every token of the client, or to a scope of its catalog, which
 * applies it only to a token that scope was granted to. Five types, each a
 * plain document, never code: there are no script mappers, because a script
 * would run an administrator's code in the process that signs tokens.
 *
 * - `attribute`: the value of the account's attribute, a field of the realm's
 *   user profile schema, as the claim, changed by an optional transform.
 * - `role`: the names of the account's realm roles, or of its roles of one
 *   client, held directly or through a group, as a list.
 * - `group`: the names of the account's groups, as a list.
 * - `constant`: one JSON value, the same in every token.
 * - `audience`: a resource the realm registered, added to the access token's
 *   `aud`. It names no claim.
 *
 * Every mapper but the audience mapper names the tokens it writes to:
 * `access_token`, `id_token`, `userinfo` (the userinfo response), or more
 * than one. A mapper only adds: it never writes a claim the server sets
 * ({@link isReservedClaim}), and the claim step skips a claim the server or an
 * earlier mapper already set. No mapper output is used to find or match an
 * account: every claim QAuth reads back from a token it verifies is reserved.
 */
export const TOKEN_MAPPER_TYPES = Object.freeze([
  'attribute',
  'role',
  'group',
  'constant',
  'audience',
] as const);

/** One of {@link TOKEN_MAPPER_TYPES}. */
export type TokenMapperType = (typeof TOKEN_MAPPER_TYPES)[number];

/** Where a claim mapper writes: the access token, the ID token or the userinfo response. */
export const TOKEN_TARGETS = Object.freeze([
  'access_token',
  'id_token',
  'userinfo',
] as const);

/** One of {@link TOKEN_TARGETS}. */
export type TokenTarget = (typeof TOKEN_TARGETS)[number];

/** The most mappers one client or one scope holds. */
export const MAX_TOKEN_MAPPERS_PER_ATTACHMENT = 50;

/** The longest constant value, as JSON text. */
export const MAX_CONSTANT_VALUE_LENGTH = 1024;

/** The deepest a constant value nests lists and objects. */
export const MAX_CONSTANT_VALUE_DEPTH = 4;

/** The longest `client_id` a role mapper names, and the longest resource. */
export const MAX_IDENTIFIER_LENGTH = 2048;

/**
 * An attribute's name: a field name of the user profile schema (#697), lower
 * camelCase, a letter first, at most 64 characters.
 */
export const ATTRIBUTE_NAME_PATTERN = /^[a-z][a-zA-Z0-9]{0,63}$/;

/** A JSON value a constant mapper writes: no `null`. */
export type ConstantValue =
  | string
  | number
  | boolean
  | readonly ConstantValue[]
  | { readonly [name: string]: ConstantValue };

/** What every mapper that writes a claim names. */
interface ClaimMapperBase {
  /** Where the value goes. Its first name is never a reserved claim. */
  readonly claim: ClaimPath;
  /** The tokens it writes to, each once, in {@link TOKEN_TARGETS} order. */
  readonly tokens: readonly TokenTarget[];
}

/** The account's attribute `attribute` as the claim. */
export interface AttributeMapper extends ClaimMapperBase {
  readonly type: 'attribute';
  /** A field of the realm's user profile schema. */
  readonly attribute: string;
  /** How the value is changed before it is written, if at all. */
  readonly transform?: ClaimTransform;
}

/** The names of the account's realm roles, or of its roles of `client`, as a list. */
export interface RoleMapper extends ClaimMapperBase {
  readonly type: 'role';
  /** The `client_id` whose client roles are written; absent, the realm roles. */
  readonly client?: string;
}

/** The names of the account's groups, as a list. */
export interface GroupMapper extends ClaimMapperBase {
  readonly type: 'group';
}

/** One JSON value, the same in every token. */
export interface ConstantMapper extends ClaimMapperBase {
  readonly type: 'constant';
  readonly value: ConstantValue;
}

/** A resource the realm registered, added to the access token's `aud`. */
export interface AudienceMapper {
  readonly type: 'audience';
  /** The resource indicator (RFC 8707) of a resource the realm registered. */
  readonly resource: string;
}

/** A token mapper, as it is stored and applied. */
export type TokenMapper =
  | AttributeMapper
  | RoleMapper
  | GroupMapper
  | ConstantMapper
  | AudienceMapper;

/** A mapper that writes a claim: every type but the audience mapper. */
export type ClaimMapper = Exclude<TokenMapper, AudienceMapper>;

/** Why a mapper, or one of its members, is refused. */
export type TokenMapperProblemCode =
  | 'not_a_mapper'
  | 'unknown_type'
  | 'unknown_member'
  | 'missing'
  | 'invalid_claim'
  | 'reserved_claim'
  | 'invalid_tokens'
  | 'invalid_attribute'
  | 'reserved_attribute'
  | 'invalid_transform'
  | 'invalid_client'
  | 'invalid_value'
  | 'invalid_resource'
  | 'reserved_audience'
  | 'unregistered_resource';

/** One problem: where it is (a path into the mapper) and why. */
export interface TokenMapperProblem {
  /** The path into the mapper: `['claim', 0]`. */
  readonly path: readonly (string | number)[];
  readonly code: TokenMapperProblemCode;
  /** The problem in English words, for an API's answer. */
  readonly message: string;
}

const MESSAGES: Readonly<Record<TokenMapperProblemCode, string>> = {
  not_a_mapper: 'is a mapper: an object with its type',
  unknown_type: `is one of ${TOKEN_MAPPER_TYPES.join(', ')}`,
  unknown_member: 'is not a member of a mapper of this type',
  missing: 'is required',
  invalid_claim:
    'is a claim path: a list of 1 to 4 names, each 1 to 128 printable ASCII characters with no space, quote, angle bracket, backslash or backquote',
  reserved_claim:
    'names a claim the server sets itself, which no mapper writes',
  invalid_tokens: `is a list of distinct tokens, each one of ${TOKEN_TARGETS.join(', ')}`,
  invalid_attribute:
    'is an attribute name: lower camelCase, a letter first, at most 64 characters',
  reserved_attribute:
    'names an attribute the server reads itself, which no mapper copies',
  invalid_transform: `is one of ${CLAIM_TRANSFORMS.join(', ')}`,
  invalid_client: `is a client_id: 1 to ${MAX_IDENTIFIER_LENGTH} printable ASCII characters with no space`,
  invalid_value: `is a JSON value other than null, at most ${MAX_CONSTANT_VALUE_LENGTH} characters as JSON, nesting at most ${MAX_CONSTANT_VALUE_DEPTH} lists or objects, each object member named as a claim is`,
  invalid_resource: `is a resource indicator: an absolute URI with no fragment, at most ${MAX_IDENTIFIER_LENGTH} characters`,
  reserved_audience: 'names an audience of a QAuth API, which no mapper adds',
  unregistered_resource:
    'names a resource the realm has not registered and approved',
};

/** The members each type takes, its required ones first. */
const MEMBERS: Readonly<
  Record<TokenMapperType, { required: string[]; optional: string[] }>
> = {
  attribute: {
    required: ['type', 'claim', 'tokens', 'attribute'],
    optional: ['transform'],
  },
  role: { required: ['type', 'claim', 'tokens'], optional: ['client'] },
  group: { required: ['type', 'claim', 'tokens'], optional: [] },
  constant: { required: ['type', 'claim', 'tokens', 'value'], optional: [] },
  audience: { required: ['type', 'resource'], optional: [] },
};

/** What a mapper is checked against beside its own document. */
export interface TokenMapperContext {
  /**
   * The resource indicators the realm registered and approved: an audience
   * mapper may add only one of them. The save path and the claim step read
   * them from the realm's registry every time.
   */
  readonly registeredResources: ReadonlySet<string>;
}

/** A mapper that passed, in its canonical form, or every problem found. */
export type TokenMapperCheck =
  | { readonly ok: true; readonly mapper: TokenMapper }
  | { readonly ok: false; readonly problems: readonly TokenMapperProblem[] };

/** Whether `value` is one of {@link TOKEN_MAPPER_TYPES}. */
export function isTokenMapperType(value: unknown): value is TokenMapperType {
  return TOKEN_MAPPER_TYPES.some((type) => type === value);
}

/** Whether `value` is one of {@link TOKEN_TARGETS}. */
export function isTokenTarget(value: unknown): value is TokenTarget {
  return TOKEN_TARGETS.some((target) => target === value);
}

const PRINTABLE = /^[\x21-\x7e]+$/;

/** Whether `value` is a QAuth API audience (`urn:qauth:aud:…`), in any case. */
export function isQauthAudience(value: string): boolean {
  return value.toLowerCase().startsWith('urn:qauth:');
}

/** Whether `value` is a resource indicator (RFC 8707 §2): an absolute URI with no fragment. */
export function isResourceIndicator(value: unknown): value is string {
  if (typeof value !== 'string' || value.length > MAX_IDENTIFIER_LENGTH)
    return false;
  if (!PRINTABLE.test(value) || value.includes('#')) return false;
  if (!/^[A-Za-z][A-Za-z0-9+.-]*:/.test(value)) return false;
  try {
    new URL(value);
    return true;
  } catch {
    return false;
  }
}

/** Whether `value` is a constant value within its limits. */
function isConstantValue(value: unknown): value is ConstantValue {
  const within = (item: unknown, depth: number): boolean => {
    if (typeof item === 'string' || typeof item === 'boolean') return true;
    if (typeof item === 'number') return Number.isFinite(item);
    if (depth >= MAX_CONSTANT_VALUE_DEPTH) return false;
    if (Array.isArray(item))
      return item.every((entry) => within(entry, depth + 1));
    if (
      isJsonObject(item) &&
      Object.getPrototypeOf(item) === Object.prototype
    ) {
      return Object.entries(item).every(
        ([name, entry]) => isClaimName(name) && within(entry, depth + 1)
      );
    }
    return false;
  };
  if (!within(value, 0)) return false;
  return JSON.stringify(value).length <= MAX_CONSTANT_VALUE_LENGTH;
}

/** A deep copy of a checked JSON value, its objects plain and fresh. */
export function copyConstantValue(value: ConstantValue): ConstantValue {
  return JSON.parse(JSON.stringify(value)) as ConstantValue;
}

/**
 * Every problem of `input` as a token mapper, or the mapper in its canonical
 * form: its members in a fixed order, its tokens each once in
 * {@link TOKEN_TARGETS} order, and a constant value copied.
 *
 * The save path calls it before it writes a mapper, and the claim step again
 * before it applies one, each with the realm's registry as it is then.
 */
export function checkTokenMapper(
  input: unknown,
  context: TokenMapperContext
): TokenMapperCheck {
  const problems: TokenMapperProblem[] = [];
  const problem = (
    path: readonly (string | number)[],
    code: TokenMapperProblemCode
  ) => problems.push({ path, code, message: MESSAGES[code] });

  if (!isJsonObject(input)) {
    problem([], 'not_a_mapper');
    return { ok: false, problems };
  }
  const type = input['type'];
  if (!isTokenMapperType(type)) {
    problem(['type'], type === undefined ? 'missing' : 'unknown_type');
    return { ok: false, problems };
  }

  const members = MEMBERS[type];
  for (const name of Object.keys(input)) {
    if (!members.required.includes(name) && !members.optional.includes(name)) {
      problem([name], 'unknown_member');
    }
  }
  for (const name of members.required) {
    if (input[name] === undefined) problem([name], 'missing');
  }

  if (type === 'audience') {
    const resource = input['resource'];
    if (resource !== undefined) {
      if (!isResourceIndicator(resource))
        problem(['resource'], 'invalid_resource');
      else if (isQauthAudience(resource))
        problem(['resource'], 'reserved_audience');
      else if (!context.registeredResources.has(resource)) {
        problem(['resource'], 'unregistered_resource');
      }
    }
    if (problems.length > 0) return { ok: false, problems };
    return { ok: true, mapper: { type, resource: resource as string } };
  }

  const claim = input['claim'];
  if (claim !== undefined) {
    if (!isClaimPath(claim)) problem(['claim'], 'invalid_claim');
    else if (isReservedClaim(claim[0] as string))
      problem(['claim', 0], 'reserved_claim');
  }
  const tokens = input['tokens'];
  if (tokens !== undefined) {
    if (
      !Array.isArray(tokens) ||
      tokens.length === 0 ||
      !tokens.every(isTokenTarget) ||
      new Set(tokens).size !== tokens.length
    ) {
      problem(['tokens'], 'invalid_tokens');
    }
  }

  const base = () => ({
    claim: [...(claim as ClaimPath)],
    tokens: TOKEN_TARGETS.filter((target) =>
      (tokens as unknown[]).includes(target)
    ),
  });

  switch (type) {
    case 'attribute': {
      const attribute = input['attribute'];
      if (attribute !== undefined) {
        if (
          typeof attribute !== 'string' ||
          !ATTRIBUTE_NAME_PATTERN.test(attribute)
        ) {
          problem(['attribute'], 'invalid_attribute');
        } else if (isReservedClaim(attribute)) {
          problem(['attribute'], 'reserved_attribute');
        }
      }
      const transform = input['transform'];
      if (transform !== undefined && !isClaimTransform(transform)) {
        problem(['transform'], 'invalid_transform');
      }
      if (problems.length > 0) return { ok: false, problems };
      return {
        ok: true,
        mapper: {
          type,
          ...base(),
          attribute: attribute as string,
          ...(transform === undefined
            ? {}
            : { transform: transform as ClaimTransform }),
        },
      };
    }
    case 'role': {
      const client = input['client'];
      if (
        client !== undefined &&
        (typeof client !== 'string' ||
          client.length > MAX_IDENTIFIER_LENGTH ||
          !PRINTABLE.test(client))
      ) {
        problem(['client'], 'invalid_client');
      }
      if (problems.length > 0) return { ok: false, problems };
      return {
        ok: true,
        mapper: {
          type,
          ...base(),
          ...(client === undefined ? {} : { client: client as string }),
        },
      };
    }
    case 'group':
      if (problems.length > 0) return { ok: false, problems };
      return { ok: true, mapper: { type, ...base() } };
    case 'constant': {
      const value = input['value'];
      if (value !== undefined && !isConstantValue(value))
        problem(['value'], 'invalid_value');
      if (problems.length > 0) return { ok: false, problems };
      return {
        ok: true,
        mapper: {
          type,
          ...base(),
          value: copyConstantValue(value as ConstantValue),
        },
      };
    }
  }
}
