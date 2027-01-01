import {
  cimdClientSpecSchema,
  clientSpecSchema,
  environmentEnum,
  publicJwkSchema,
  resourceSpecSchema,
} from '@qauth-labs/infra-db/seed-manifest';
import { systemClientSpecSchema } from '@qauth-labs/infra-db/system-client';
import {
  CLIENT_SIGN_IN_POLICY_SCHEMA,
  isSetDirection,
  REALM_POLICY_REGISTRY,
} from '@qauth-labs/server-realm-policy';
import {
  checkTokenMapper,
  CLAIM_TRANSFORMS,
  MAX_CLAIM_NAME_LENGTH,
  MAX_CLAIM_PATH_DEPTH,
  MAX_CONSTANT_VALUE_DEPTH,
  MAX_CONSTANT_VALUE_LENGTH,
  MAX_IDENTIFIER_LENGTH,
  TOKEN_TARGETS,
} from '@qauth-labs/shared-claim-mappers';
import {
  ANY_CLIENT,
  catalogScopeClientsSchema,
  catalogScopeNameProblem,
  catalogScopeTextSchema,
  GROUP_ROLES_MAX,
  groupAttributesSchema,
  groupNameSchema,
  isSystemScope,
  roleDescriptionSchema,
  roleNameSchema,
  SCOPE_CATALOG_LIMITS,
} from '@qauth-labs/shared-validation';
import { z } from 'zod';

import { realmFileIdentityProviderSchema } from './identity-providers';

/**
 * The sections of the realm file (ADR-018 §5, #515): every top-level key but
 * `format` and `realm`.
 *
 * A section is added with its schema, its natural key and its diff rules
 * (the import plan, #518, adds the diff to each), and as an optional member:
 * a file without it says nothing about what it describes. A server that does
 * not know a section refuses the file and names the section; it never skips
 * one. `clients`, `cimd_clients`, `resources` and `system_client` are the
 * seed manifest's sections, with the manifest's own schemas, so that a
 * manifest is a realm file as it is (ADR-018 §5: the seed manifest becomes a
 * subset of the realm file). The file refuses three mistakes the seed lets
 * pass: a `client_id` listed twice, a member of `jwks` beside `keys`, and a
 * URL with a user name or password (`./credentials`).
 */

/** The values of a client's `environment` (ADR-008), from the laxest to the strictest. */
export const CLIENT_ENVIRONMENTS = environmentEnum.enumValues;

/**
 * A client's key set, `jwks`: its public keys, and no other member. Stricter
 * than the seed manifest's, which drops a member beside `keys` without a
 * word: in a realm file a misspelt `keys` or a key set of private keys under
 * another name is refused. Each key is the manifest's public JWK, which
 * refuses private key material.
 */
const realmFileKeySetSchema = z.strictObject({
  keys: z.array(publicJwkSchema).min(1).max(20),
});

/**
 * A `resources` entry (#1087): the seed manifest's protected resource, as it
 * is. A resource server a developer registers (#605) is never one: a realm
 * file never names an account.
 */
export const realmFileResourceSchema = resourceSpecSchema;

const { methods, mfa, passkeyFirst, stepUp } =
  CLIENT_SIGN_IN_POLICY_SCHEMA.shape;

/**
 * A client's own sign-in policy (ADR-020 §2 B, #1511), in the names of a
 * client entry. A member left out is one the client leaves to its realm.
 */
export const realmFileClientSignInPolicySchema = z.strictObject({
  methods: methods
    .unwrap()
    .optional()
    .describe(
      'The only methods that sign a person in to this client, each one the realm allows. Left out: every method the realm allows.'
    ),
  mfa: mfa
    .unwrap()
    .optional()
    .describe(
      'Who needs a second factor to sign in to this client. Left out: as the realm asks.'
    ),
  passkey_first: passkeyFirst
    .unwrap()
    .optional()
    .describe(
      'Whether a sign-in to this client starts at a passkey. Left out: as the realm asks.'
    ),
  step_up: z
    .strictObject({
      fresh_sign_in_seconds: stepUp.shape.freshSignInSeconds
        .unwrap()
        .optional()
        .describe(
          'How many seconds a sign-in counts as fresh when this client asks for a dangerous scope or for a new sign-in. Left out: as the realm asks.'
        ),
    })
    .optional(),
});

/** A `client_id` as a role names its client: a client of the realm. */
const roleClientIdSchema = z
  .string()
  .min(1)
  .max(255)
  .describe(
    "The client_id of the client of a client role, a client of the realm; left out for a realm role. A client the realm does not hold, and the file's clients section does not create, is refused."
  );

/**
 * A role as a group or a client that holds it names it: its name, and its
 * client's `client_id` for a client role.
 */
export const realmFileRoleReferenceSchema = z.strictObject({
  role: roleNameSchema,
  client_id: roleClientIdSchema.optional(),
});

/**
 * The key a role is matched by: its name for a realm role, and
 * `<client_id>/<name>` for a client role. A role's name holds no `/`, so the
 * last `/` splits the two.
 */
export function roleKeyOf(role: {
  readonly role: string;
  readonly client_id?: string;
}): string {
  return role.client_id === undefined
    ? role.role
    : `${role.client_id}/${role.role}`;
}

/** Refuse a role listed twice: a list of roles holds each once. */
function refuseRepeatedRoles(
  roles: readonly { readonly role: string; readonly client_id?: string }[],
  ctx: z.RefinementCtx
): void {
  const seen = new Set<string>();
  roles.forEach((role, index) => {
    const key = roleKeyOf(role);
    if (seen.has(key)) {
      ctx.addIssue({
        code: 'custom',
        path: [index],
        message: `names the role ${key} once: it is listed already`,
      });
    }
    seen.add(key);
  });
}

/**
 * A `clients` entry: a seed-manifest client, with its OAuth metadata names
 * (RFC 7591), and what the manifest does not set: its ADR-008 environment,
 * its own sign-in policy and the roles its service account holds (#1511).
 * Strict, like the manifest's: a member it does not name is refused, a secret
 * among them, and so is a member of `jwks` beside `keys`.
 */
export const realmFileClientSchema = clientSpecSchema.safeExtend({
  jwks: realmFileKeySetSchema.optional(),
  environment: z
    .enum(CLIENT_ENVIRONMENTS)
    .optional()
    .describe(
      "The client's environment profile (ADR-008): development, staging or production. Left out, the client is production, the fail-safe default; the realm's posture.maxEnvironmentLaxity caps it. A sandbox realm's client says staging here."
    ),
  sign_in_policy: realmFileClientSignInPolicySchema
    .optional()
    .describe(
      "The client's own sign-in policy, never looser than the realm's: every sign-in to the client is held to the stricter of the two. Left out, the client sets none."
    ),
  suspended: z
    .boolean()
    .optional()
    .describe(
      'Whether the client is created suspended, so that it obtains no token until clients.enable lifts it: an export says so of a client that is suspended or switched off. Read only when an import creates the client; the suspension of a client the realm holds stays as it is. Left out: false.'
    ),
  service_account_roles: z
    .array(realmFileRoleReferenceSchema)
    .max(GROUP_ROLES_MAX)
    .superRefine(refuseRepeatedRoles)
    .optional()
    .describe(
      'The roles the client holds as itself, each a role of the realm or of the roles section: a role mapper puts them in its client_credentials tokens. A role is added only to a client with that grant. Left out: none.'
    ),
});

/**
 * The `system_client` section: the system client as the migration runner
 * provisions it, with the key set of a realm file, which refuses a member
 * beside `keys`.
 */
export const realmFileSystemClientSchema = systemClientSpecSchema.safeExtend({
  jwks: realmFileKeySetSchema.optional(),
});

/**
 * A `roles` entry (ADR-020 §2 D, #1324): a realm role, or a client role of a
 * client of the realm. Matched by its name and its client: {@link roleKeyOf}.
 * No role names another: there are no composite roles. Which account holds
 * it is never in a file.
 */
export const realmFileRoleSchema = z.strictObject({
  role: roleNameSchema.describe(
    "The role's name: unique among the realm roles, or among its client's roles. A mapper carries it into tokens as a claim value."
  ),
  client_id: roleClientIdSchema.optional(),
  description: roleDescriptionSchema
    .optional()
    .describe('What the role is for; never in a token.'),
});

/**
 * A `groups` entry (ADR-020 §2 D, #1324): a flat group, with its attributes,
 * whether it is a default group, and the roles it carries, each a role of
 * the realm or of the file's `roles` section. No group names another: there
 * is no group hierarchy. Its members are never in a file.
 */
export const realmFileGroupSchema = z.strictObject({
  group: groupNameSchema.describe("The group's name, unique in the realm."),
  description: roleDescriptionSchema
    .optional()
    .describe('What the group is for; never in a token.'),
  default: z
    .boolean()
    .optional()
    .describe(
      'Whether every account created in the realm joins the group as it is created. Left out: false.'
    ),
  attributes: groupAttributesSchema
    .optional()
    .describe(
      'Each a name and one string, at most 20; a mapper may carry one into the tokens of the members. Left out: none.'
    ),
  roles: z
    .array(realmFileRoleReferenceSchema)
    .max(GROUP_ROLES_MAX)
    .superRefine(refuseRepeatedRoles)
    .optional()
    .describe(
      'The roles the group carries, which every member holds, each a role of the realm or of the roles section. Left out: none.'
    ),
});

/**
 * A `scopes` entry (ADR-020 §3, #702): a scope of the realm's catalog, with
 * its consent text by locale, whether the realm flags it as sensitive, and
 * the clients it is open to. Matched by its value, exactly: there are no
 * parameterized scopes. A system scope (`openid`, `profile`, `email`,
 * `offline_access`, the agent modes) may be listed to set its text, and
 * keeps its meaning: never sensitive, open to every client. No other scope
 * of QAuth's own, and none of the reserved `qauth:` namespace.
 */
export const realmFileScopeSchema = z
  .strictObject({
    scope: z
      .string()
      .max(SCOPE_CATALOG_LIMITS.scopeMaxLength)
      .describe(
        'The scope value, matched exactly against what a client asks for: a system scope, or a scope of the realm (RFC 6749 §3.3 characters, no *, { or }, none of QAuth’s own and no qauth: scope).'
      ),
    text: catalogScopeTextSchema.describe(
      'The consent text by BCP 47 locale; en is always among them, and shown when no other locale matches.'
    ),
    sensitive: z
      .boolean()
      .optional()
      .describe(
        'Whether the realm flags the scope as sensitive: the consent step marks it. Left out: false. A system scope never is.'
      ),
    clients: catalogScopeClientsSchema
      .optional()
      .describe(
        'The clients the scope is open to: any_client, or the client_ids listed. A client gets it only when its own scopes list it too. Left out: any_client, which a system scope always is.'
      ),
  })
  .superRefine((entry, ctx) => {
    if (isSystemScope(entry.scope)) {
      if (entry.sensitive === true) {
        ctx.addIssue({
          code: 'custom',
          path: ['sensitive'],
          message: `${entry.scope} is a system scope, which keeps its meaning: it is never sensitive`,
        });
      }
      if (entry.clients !== undefined && entry.clients !== ANY_CLIENT) {
        ctx.addIssue({
          code: 'custom',
          path: ['clients'],
          message: `${entry.scope} is a system scope, which keeps its meaning: it is open to any_client`,
        });
      }
      return;
    }
    const problem = catalogScopeNameProblem(entry.scope);
    if (problem !== undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['scope'],
        message: `the scope ${problem}`,
      });
    }
  });

/** The longest name of a mapper, as `token_mappers.name` holds it. */
export const MAPPER_NAME_MAX_LENGTH = 100;

/** A code point that is no part of one line of text: a control, or a line or paragraph separator. */
const isLineBreaking = (character: string): boolean => {
  const code = character.codePointAt(0) ?? 0;
  return (
    code < 0x20 ||
    (code >= 0x7f && code <= 0x9f) ||
    code === 0x2028 ||
    code === 0x2029
  );
};

/** A claim path, as a mapper's `claim` names it. */
const mapperClaimSchema = z
  .array(z.string().min(1).max(MAX_CLAIM_NAME_LENGTH))
  .min(1)
  .max(MAX_CLAIM_PATH_DEPTH)
  .describe(
    `Where the value goes: 1 to ${MAX_CLAIM_PATH_DEPTH} member names, each 1 to ${MAX_CLAIM_NAME_LENGTH} printable ASCII characters with no space, quote, angle bracket, backslash or backquote. ["roles"] writes the claim roles; ["resource_access", "notes-web", "roles"] the member roles of the member notes-web of the claim resource_access. Its first name is never a claim the server sets itself.`
  );

/** The tokens a claim mapper writes to. */
const mapperTokensSchema = z
  .array(z.enum(TOKEN_TARGETS))
  .min(1)
  .max(TOKEN_TARGETS.length)
  .describe(
    'The tokens the mapper writes to, each once: access_token, id_token, userinfo (the userinfo response). A set.'
  );

const attributeMapperSchema = z.strictObject({
  type: z.literal('attribute'),
  claim: mapperClaimSchema,
  tokens: mapperTokensSchema,
  attribute: z
    .string()
    .min(1)
    .max(64)
    .describe(
      "A field of the realm's user profile schema, in lower camelCase: its value is the claim. Never email."
    ),
  transform: z
    .enum(CLAIM_TRANSFORMS)
    .optional()
    .describe(
      'How the value is changed before it is written: trim, lowercase, uppercase, or first, the first item of a list. Left out: as it is.'
    ),
});

const roleMapperSchema = z.strictObject({
  type: z.literal('role'),
  claim: mapperClaimSchema,
  tokens: mapperTokensSchema,
  client: z
    .string()
    .min(1)
    .max(MAX_IDENTIFIER_LENGTH)
    .optional()
    .describe(
      'The client_id whose client roles are written. Left out: the realm roles.'
    ),
});

const groupMapperSchema = z.strictObject({
  type: z.literal('group'),
  claim: mapperClaimSchema,
  tokens: mapperTokensSchema,
});

const constantMapperSchema = z.strictObject({
  type: z.literal('constant'),
  claim: mapperClaimSchema,
  tokens: mapperTokensSchema,
  value: z
    .union(
      [
        z.string(),
        z.number(),
        z.boolean(),
        z.array(z.unknown()),
        z.record(z.string(), z.unknown()),
      ],
      {
        error: (issue) =>
          issue.input === undefined
            ? 'is required'
            : 'is one JSON value other than null: a string, a number, a boolean, a list or an object',
      }
    )
    .describe(
      `One JSON value, the same in every token: a string, a number, a boolean, a list or an object, at most ${MAX_CONSTANT_VALUE_LENGTH} characters as JSON and nesting at most ${MAX_CONSTANT_VALUE_DEPTH} lists or objects. null is not a value.`
    ),
});

const audienceMapperSchema = z.strictObject({
  type: z.literal('audience'),
  resource: z
    .string()
    .min(1)
    .max(MAX_IDENTIFIER_LENGTH)
    .describe(
      "The resource indicator (RFC 8707) of a resource the realm registers and approves once the file is applied: it is added to the access token's aud. Never a QAuth API's audience."
    ),
});

/**
 * A registry that holds every resource: the format leaves whether a resource
 * is registered and approved to the import, which reads the realm.
 */
const ANY_RESOURCE: ReadonlySet<string> = new (class extends Set<string> {
  override has(): boolean {
    return true;
  }
})();

/**
 * A mapper's `definition` (#703, #704): one of the five types of the mapper
 * language, told apart by `type`, with the members each type takes. The
 * shape is the schema's; the mapper language's own check
 * (`checkTokenMapper`) holds the rest, a claim the server sets itself among
 * it, and each problem it finds is an issue at its member. Whether an
 * audience mapper's resource is registered and approved only the realm
 * says: the import checks it against the realm as the file leaves it.
 */
export const realmFileMapperDefinitionSchema = z
  .discriminatedUnion('type', [
    attributeMapperSchema,
    roleMapperSchema,
    groupMapperSchema,
    constantMapperSchema,
    audienceMapperSchema,
  ])
  .superRefine((definition, ctx) => {
    const check = checkTokenMapper(definition, {
      registeredResources: ANY_RESOURCE,
    });
    if (check.ok) return;
    for (const problem of check.problems) {
      ctx.addIssue({
        code: 'custom',
        path: [...problem.path],
        message: problem.message,
      });
    }
  })
  .describe(
    'The mapper, a document of the mapper language, never code: attribute, role, group, constant or audience (the token mappers reference page).'
  );

/**
 * A `mappers` entry (ADR-020 §2 E, #704): a token mapper attached to a
 * client of the realm, by its `client_id`, or to a scope of its catalog, by
 * its value, exactly one of the two, with its name and its definition.
 * Matched by what it is attached to and its name: {@link mapperKeyOf}.
 */
export const realmFileMapperSchema = z
  .strictObject({
    client_id: roleClientIdSchema
      .optional()
      .describe(
        "The client_id of the client the mapper is attached to: it applies to every token of the client that names an account. A client the operator manages, or one the file's clients section creates. Exactly one of client_id and scope."
      ),
    scope: z
      .string()
      .min(1)
      .max(SCOPE_CATALOG_LIMITS.scopeMaxLength)
      .optional()
      .describe(
        "The scope of the realm's catalog the mapper is attached to, or one the file's scopes section adds: it applies only to a token that scope was granted to, of any client. Exactly one of client_id and scope."
      ),
    name: z
      .string()
      .min(1)
      .max(MAPPER_NAME_MAX_LENGTH)
      .refine(
        (name) =>
          name.trim() === name && !Array.from(name).some(isLineBreaking),
        {
          message: 'is one line of text, with no white space around it',
        }
      )
      .describe(
        `What an admin calls the mapper: 1 to ${MAPPER_NAME_MAX_LENGTH} characters of one line, with no white space around it, unique among the mappers of its client or its scope. Never in a token.`
      ),
    definition: realmFileMapperDefinitionSchema,
  })
  .superRefine((entry, ctx) => {
    if ((entry.client_id === undefined) === (entry.scope === undefined)) {
      ctx.addIssue({
        code: 'custom',
        path: entry.client_id === undefined ? [] : ['scope'],
        message:
          'a mapper is attached to exactly one client (client_id) or one scope of the catalog (scope)',
      });
    }
  });

/** A JSON Pointer reference token (RFC 6901 §3): `~` written `~0` and `/` written `~1`. */
const pointerToken = (value: string): string =>
  value.replaceAll('~', '~0').replaceAll('/', '~1');

/**
 * The key a mapper is matched by: what it is attached to and its name,
 * `client:<client_id>/<name>` or `scope:<scope>/<name>`. The `client_id` or
 * scope is written as a JSON Pointer reference token, `/` as `~1` and `~`
 * as `~0`, so the first `/` after it splits it from the name, which may hold
 * any character of one line.
 */
export function mapperKeyOf(mapper: {
  readonly client_id?: string | null;
  readonly scope?: string | null;
  readonly name: string;
}): string {
  const attachment =
    typeof mapper.client_id === 'string'
      ? `client:${pointerToken(mapper.client_id)}`
      : `scope:${pointerToken(mapper.scope ?? '')}`;
  return `${attachment}/${mapper.name}`;
}

/** One section of the realm file. */
export interface RealmFileSection {
  /** Its top-level key. */
  readonly name: string;
  /** One value (`object`), or a list of entries (`list`). */
  readonly kind: 'object' | 'list';
  /**
   * The member that names the item of the realm the value or an entry
   * describes, which an import matches the realm's state by: never an id the
   * server generates. A natural key names one item across every section that
   * has it, so a `client_id` appears once in a file. `undefined` for
   * `policies`, whose fields are matched by their path.
   */
  readonly naturalKey: string | undefined;
  /**
   * The key an entry is matched by, when the natural key alone does not name
   * it: a client role is named by its client and its name
   * ({@link roleKeyOf}), a mapper by what it is attached to and its name
   * ({@link mapperKeyOf}). The natural key's value by default.
   */
  readonly entryKey?: (entry: Record<string, unknown>) => string | undefined;
  /** One sentence on what it holds, for the JSON Schema and the docs page. */
  readonly summary: string;
  /** The schema of its value, or of one entry of a list. */
  readonly schema: () => z.ZodType;
  /** Its value in canonical order: every set sorted, every list of entries sorted by its natural key. */
  readonly canonical: (value: unknown) => unknown;
}

/** Strings in UTF-16 code unit order, as RFC 8785 orders object members. */
export const byCodeUnit = (a: string, b: string): number =>
  a < b ? -1 : a > b ? 1 : 0;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const isStringList = (value: unknown): value is string[] =>
  Array.isArray(value) && value.every((member) => typeof member === 'string');

/** A list of strings that is a set: each value once, in code unit order. */
const sortedSet = (values: readonly string[]): string[] =>
  [...new Set(values)].sort(byCodeUnit);

/** Entries sorted by `key`, each in its canonical order. */
function sortedEntries(
  value: unknown,
  key: string,
  canonicalEntry: (entry: unknown) => unknown
): unknown {
  if (!Array.isArray(value)) return structuredClone(value);
  return value
    .map((entry) => canonicalEntry(entry))
    .sort((a, b) => {
      const left = isRecord(a) ? String(a[key]) : '';
      const right = isRecord(b) ? String(b[key]) : '';
      return byCodeUnit(left, right);
    });
}

/**
 * A key set (`jwks`) in canonical order: its keys in the order written, each
 * key's members in code unit order, since a JWK keeps members the format does
 * not name, in the order the file gives them. A member's value is left as
 * written: a JWK's `x5c` is a certificate chain, in the order its RFC gives it.
 */
function canonicalKeySet(value: unknown): unknown {
  if (!isRecord(value) || !Array.isArray(value['keys']))
    return structuredClone(value);
  const keys: unknown[] = value['keys'];
  return {
    ...structuredClone(value),
    keys: keys.map((key) =>
      isRecord(key)
        ? Object.fromEntries(
            Object.keys(key)
              .sort(byCodeUnit)
              .map((member) => [member, structuredClone(key[member])])
          )
        : structuredClone(key)
    ),
  };
}

/**
 * The registered rights of an agent type in canonical order: a map the file
 * keys by credential adapter, in code unit order, each list of it a set. An
 * object keeps the names that are whole numbers first, by value, whatever order
 * they were put in.
 */
function canonicalRights(value: unknown): unknown {
  if (!isRecord(value)) return structuredClone(value);
  return Object.fromEntries(
    Object.keys(value)
      .sort(byCodeUnit)
      .map((adapter) => [adapter, canonicalClient(value[adapter])])
  );
}

/**
 * A client entry in canonical order. Every list of strings of a client is a
 * set (its grant types, scopes, audience, redirect URIs, origins and flows),
 * its own and those of a nested object such as `first_party_policy`. Its key
 * set is in the order of {@link canonicalKeySet}, the roles it holds are by
 * role key, and its registered rights are by the name of their adapter.
 */
function canonicalClient(entry: unknown): unknown {
  if (!isRecord(entry)) return structuredClone(entry);
  const canonical: Record<string, unknown> = {};
  for (const [member, value] of Object.entries(entry)) {
    if (isStringList(value)) canonical[member] = sortedSet(value);
    else if (member === 'jwks') canonical[member] = canonicalKeySet(value);
    else if (member === 'service_account_roles')
      canonical[member] = sortedRoles(value);
    else if (member === 'registered_rights')
      canonical[member] = canonicalRights(value);
    else if (isRecord(value)) canonical[member] = canonicalClient(value);
    else canonical[member] = structuredClone(value);
  }
  return canonical;
}

/**
 * A scope of a protected resource in canonical order: its consent texts, a
 * map the file keys by locale, with the locales in code unit order. Every
 * other object of a file has the members of its schema, in the schema's
 * order; this map, a group's attributes and an agent type's registered rights
 * are the format's only ones whose keys the file chooses.
 */
function canonicalScope(entry: unknown): unknown {
  if (!isRecord(entry)) return structuredClone(entry);
  const canonical: Record<string, unknown> = {};
  for (const [member, value] of Object.entries(entry)) {
    canonical[member] =
      member === 'text' && isRecord(value)
        ? Object.fromEntries(
            Object.entries(value)
              .sort(([left], [right]) => byCodeUnit(left, right))
              .map(([locale, text]) => [locale, structuredClone(text)])
          )
        : structuredClone(value);
  }
  return canonical;
}

/** A protected resource in canonical order: its scopes by scope, its clients sorted. */
function canonicalResource(entry: unknown): unknown {
  if (!isRecord(entry)) return structuredClone(entry);
  const canonical: Record<string, unknown> = {};
  for (const [member, value] of Object.entries(entry)) {
    if (member === 'scopes')
      canonical[member] = sortedEntries(value, 'scope', canonicalScope);
    else if (isStringList(value)) canonical[member] = sortedSet(value);
    else canonical[member] = structuredClone(value);
  }
  return canonical;
}

/**
 * A scope of the catalog in canonical order: its consent texts by locale in
 * code unit order, and the clients it is open to sorted, a set.
 */
function canonicalCatalogScope(entry: unknown): unknown {
  if (!isRecord(entry)) return structuredClone(entry);
  const canonical = canonicalScope(entry) as Record<string, unknown>;
  if (isStringList(canonical['clients']))
    canonical['clients'] = sortedSet(canonical['clients']);
  return canonical;
}

/** A role's key, from an entry that may not be one. */
function roleEntryKey(entry: unknown): string {
  if (!isRecord(entry) || typeof entry['role'] !== 'string') return '';
  const clientId =
    typeof entry['client_id'] === 'string' ? entry['client_id'] : undefined;
  return roleKeyOf({
    role: entry['role'],
    ...(clientId === undefined ? {} : { client_id: clientId }),
  });
}

/** Entries sorted by their role key, each copied. */
function sortedRoles(value: unknown): unknown {
  if (!Array.isArray(value)) return structuredClone(value);
  return value
    .map((entry) => structuredClone(entry))
    .sort((a, b) => byCodeUnit(roleEntryKey(a), roleEntryKey(b)));
}

/**
 * A group in canonical order: its roles by role key, its attributes, a map
 * the file keys by attribute name, in code unit order.
 */
function canonicalGroup(entry: unknown): unknown {
  if (!isRecord(entry)) return structuredClone(entry);
  const canonical: Record<string, unknown> = {};
  for (const [member, value] of Object.entries(entry)) {
    if (member === 'roles') canonical[member] = sortedRoles(value);
    else if (member === 'attributes' && isRecord(value)) {
      canonical[member] = Object.fromEntries(
        Object.entries(value)
          .sort(([left], [right]) => byCodeUnit(left, right))
          .map(([name, text]) => [name, structuredClone(text)])
      );
    } else canonical[member] = structuredClone(value);
  }
  return canonical;
}

/** A mapper's key, from an entry that may not be one. */
function mapperEntryKey(entry: unknown): string {
  if (!isRecord(entry) || typeof entry['name'] !== 'string') return '';
  const clientId =
    typeof entry['client_id'] === 'string' ? entry['client_id'] : undefined;
  const scope = typeof entry['scope'] === 'string' ? entry['scope'] : undefined;
  if (clientId === undefined && scope === undefined) return '';
  return mapperKeyOf({ client_id: clientId, scope, name: entry['name'] });
}

/**
 * A constant value in canonical order: each object's members in code unit
 * order, at any depth, since an object of a constant is a map whose keys the
 * file chooses; a list's items stay in the order written, which the claim
 * keeps.
 */
function canonicalConstant(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalConstant);
  if (!isRecord(value)) return structuredClone(value);
  return Object.fromEntries(
    Object.keys(value)
      .sort(byCodeUnit)
      .map((member) => [member, canonicalConstant(value[member])])
  );
}

/**
 * A mapper in canonical order: its definition's `tokens`, a set, sorted, and
 * a constant's value by {@link canonicalConstant}. A claim path stays as
 * written: its order is the path.
 */
function canonicalMapper(entry: unknown): unknown {
  if (!isRecord(entry)) return structuredClone(entry);
  const canonical: Record<string, unknown> = {};
  for (const [member, value] of Object.entries(entry)) {
    if (member !== 'definition' || !isRecord(value)) {
      canonical[member] = structuredClone(value);
      continue;
    }
    const definition: Record<string, unknown> = {};
    for (const [field, item] of Object.entries(value)) {
      if (field === 'tokens' && isStringList(item))
        definition[field] = sortedSet(item);
      else if (field === 'value') definition[field] = canonicalConstant(item);
      else definition[field] = structuredClone(item);
    }
    canonical[member] = definition;
  }
  return canonical;
}

/** Mappers sorted by their key, each in canonical order. */
function sortedMappers(value: unknown): unknown {
  if (!Array.isArray(value)) return structuredClone(value);
  return value
    .map((entry) => canonicalMapper(entry))
    .sort((a, b) => byCodeUnit(mapperEntryKey(a), mapperEntryKey(b)));
}

/**
 * An identity provider in canonical order: its scopes and its ID token
 * algorithms, each a set, sorted. Its mappers stay as written: their order is
 * the one they apply in.
 */
function canonicalIdentityProvider(entry: unknown): unknown {
  if (!isRecord(entry)) return structuredClone(entry);
  return Object.fromEntries(
    Object.entries(entry).map(([member, value]) => [
      member,
      isStringList(value) ? sortedSet(value) : structuredClone(value),
    ])
  );
}

/** The policies in canonical order: every field the registry declares a set, sorted. */
function canonicalPolicies(value: unknown): unknown {
  const canonical = structuredClone(value);
  for (const { segments, field } of REALM_POLICY_REGISTRY.fields()) {
    if (!isSetDirection(field.direction)) continue;
    let parent: unknown = canonical;
    for (const segment of segments.slice(0, -1)) {
      parent = isRecord(parent) ? parent[segment] : undefined;
    }
    const last = segments.at(-1);
    if (last === undefined || !isRecord(parent)) continue;
    const list = parent[last];
    if (isStringList(list)) parent[last] = sortedSet(list);
  }
  return canonical;
}

/** The sections, in the order a file written by QAuth gives them. */
export const REALM_FILE_SECTIONS: readonly RealmFileSection[] = Object.freeze([
  {
    name: 'policies',
    kind: 'object',
    naturalKey: undefined,
    summary:
      "The realm's policies, in the shape of the policies of the admin API's realm representation, without the <name>Set flag of a secret field: groups of camelCase fields, each matched by its path. A field left out takes its default.",
    schema: () => REALM_POLICY_REGISTRY.schema('document'),
    canonical: canonicalPolicies,
  },
  {
    name: 'clients',
    kind: 'list',
    naturalKey: 'client_id',
    summary:
      'The operator-managed OAuth clients, each a seed-manifest client with its OAuth metadata names (RFC 7591) an optional environment and an optional sign-in policy, matched by client_id.',
    schema: () => realmFileClientSchema,
    canonical: (value) => sortedEntries(value, 'client_id', canonicalClient),
  },
  {
    name: 'cimd_clients',
    kind: 'list',
    naturalKey: 'client_id',
    summary:
      "The operator's grants to Client ID Metadata Document clients: the scopes each may receive, those the client_credentials grant may issue it and its audience, matched by client_id. Its document owns every other field.",
    schema: () => cimdClientSpecSchema,
    canonical: (value) => sortedEntries(value, 'client_id', canonicalClient),
  },
  {
    name: 'resources',
    kind: 'list',
    naturalKey: 'resource',
    summary:
      "The realm's protected resources the operator registers: each one's resource indicator (RFC 8707), the scopes it defines with their consent texts, who may ask for them, the algorithm of its access tokens when it is not the realm's own, its name and its approval status, matched by resource. A resource server a developer registered is never in a file.",
    schema: () => realmFileResourceSchema,
    canonical: (value) => sortedEntries(value, 'resource', canonicalResource),
  },
  {
    name: 'scopes',
    kind: 'list',
    naturalKey: 'scope',
    summary:
      "The realm's scope catalog (ADR-020 §3): each scope's consent text by locale, whether it is sensitive and the clients it is open to, matched by scope. A system scope is listed only to set its text, and is never removed; no parameterized scopes.",
    schema: () => realmFileScopeSchema,
    canonical: (value) => sortedEntries(value, 'scope', canonicalCatalogScope),
  },
  {
    name: 'roles',
    kind: 'list',
    naturalKey: 'role',
    entryKey: roleEntryKey,
    summary:
      "The realm's roles (ADR-020 §2 D): realm roles, and client roles of clients of the realm, matched by name, and a client role by its client_id and name. No composite roles; which account holds a role is never in a file.",
    schema: () => realmFileRoleSchema,
    canonical: sortedRoles,
  },
  {
    name: 'groups',
    kind: 'list',
    naturalKey: 'group',
    summary:
      "The realm's flat groups (ADR-020 §2 D): each one's attributes, whether it is a default group every new account joins, and the roles it carries, matched by name. No group hierarchy; a group's members are never in a file.",
    schema: () => realmFileGroupSchema,
    canonical: (value) => sortedEntries(value, 'group', canonicalGroup),
  },
  {
    name: 'mappers',
    kind: 'list',
    naturalKey: 'name',
    entryKey: mapperEntryKey,
    summary:
      "The realm's token mappers (ADR-020 §2 E): each one attached to a client the operator manages, by client_id, or to a scope of the catalog, by scope, with its name and its definition in the mapper language, matched by what it is attached to and its name. No script mappers; a mapper of a client no realm file names is never in a file.",
    schema: () => realmFileMapperSchema,
    canonical: sortedMappers,
  },
  {
    name: 'identityProviders',
    kind: 'list',
    naturalKey: 'alias',
    summary:
      "The realm's generic OpenID Connect providers (ADR-020 §3): each one's issuer, client id, authentication method, scopes and endpoints, its button's name, built-in icon and place, whether it is on, hidden and marks accounts verified, and its mappers, matched by alias. Never a client secret or an uploaded icon; no plugin, whose config is its own.",
    schema: () => realmFileIdentityProviderSchema,
    canonical: (value) =>
      sortedEntries(value, 'alias', canonicalIdentityProvider),
  },
  {
    name: 'system_client',
    kind: 'object',
    naturalKey: 'client_id',
    summary:
      "The developer portal's system client, as the migration runner provisions it: its redirect URIs, its public keys and its first-party reason, matched by client_id.",
    schema: () => realmFileSystemClientSchema,
    canonical: canonicalClient,
  },
]);

/** The section named `name`, if the format has one. */
export function realmFileSection(name: string): RealmFileSection | undefined {
  return REALM_FILE_SECTIONS.find((section) => section.name === name);
}
