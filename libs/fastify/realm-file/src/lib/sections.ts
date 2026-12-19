import {
  cimdClientSpecSchema,
  clientSpecSchema,
  environmentEnum,
  publicJwkSchema,
  resourceSpecSchema,
} from '@qauth-labs/infra-db/seed-manifest';
import { systemClientSpecSchema } from '@qauth-labs/infra-db/system-client';
import { isSetDirection, REALM_POLICY_REGISTRY } from '@qauth-labs/server-realm-policy';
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

/**
 * A `clients` entry: a seed-manifest client, with its OAuth metadata names
 * (RFC 7591), and its ADR-008 environment, which the manifest does not set.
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
});

/**
 * The `system_client` section: the system client as the migration runner
 * provisions it, with the key set of a realm file, which refuses a member
 * beside `keys`.
 */
export const realmFileSystemClientSchema = systemClientSpecSchema.safeExtend({
  jwks: realmFileKeySetSchema.optional(),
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
  description: roleDescriptionSchema.optional().describe('What the role is for; never in a token.'),
});

/** A role as a group names it: its name, and its client's `client_id` for a client role. */
export const realmFileRoleReferenceSchema = z.strictObject({
  role: roleNameSchema,
  client_id: roleClientIdSchema.optional(),
});

/**
 * The key a role is matched by: its name for a realm role, and
 * `<client_id>/<name>` for a client role. A role's name holds no `/`, so the
 * last `/` splits the two.
 */
export function roleKeyOf(role: { readonly role: string; readonly client_id?: string }): string {
  return role.client_id === undefined ? role.role : `${role.client_id}/${role.role}`;
}

/**
 * A `groups` entry (ADR-020 §2 D, #1324): a flat group, with its attributes,
 * whether it is a default group, and the roles it carries, each a role of
 * the realm or of the file's `roles` section. No group names another: there
 * is no group hierarchy. Its members are never in a file.
 */
export const realmFileGroupSchema = z
  .strictObject({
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
      .optional()
      .describe(
        'The roles the group carries, which every member holds, each a role of the realm or of the roles section. Left out: none.'
      ),
  })
  .superRefine((group, ctx) => {
    const seen = new Set<string>();
    (group.roles ?? []).forEach((role, index) => {
      const key = roleKeyOf(role);
      if (seen.has(key)) {
        ctx.addIssue({
          code: 'custom',
          path: ['roles', index],
          message: `the group carries the role ${key} once: it is listed already`,
        });
      }
      seen.add(key);
    });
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
      ctx.addIssue({ code: 'custom', path: ['scope'], message: `the scope ${problem}` });
    }
  });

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
   * ({@link roleKeyOf}). The natural key's value by default.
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
export const byCodeUnit = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const isStringList = (value: unknown): value is string[] =>
  Array.isArray(value) && value.every((member) => typeof member === 'string');

/** A list of strings that is a set: each value once, in code unit order. */
const sortedSet = (values: readonly string[]): string[] => [...new Set(values)].sort(byCodeUnit);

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
  if (!isRecord(value) || !Array.isArray(value['keys'])) return structuredClone(value);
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
 * A client entry in canonical order. Every list of strings of a client is a
 * set (its grant types, scopes, audience, redirect URIs, origins and flows),
 * its own and those of a nested object such as `first_party_policy`. Its key
 * set is in the order of {@link canonicalKeySet}.
 */
function canonicalClient(entry: unknown): unknown {
  if (!isRecord(entry)) return structuredClone(entry);
  const canonical: Record<string, unknown> = {};
  for (const [member, value] of Object.entries(entry)) {
    if (isStringList(value)) canonical[member] = sortedSet(value);
    else if (member === 'jwks') canonical[member] = canonicalKeySet(value);
    else if (isRecord(value)) canonical[member] = canonicalClient(value);
    else canonical[member] = structuredClone(value);
  }
  return canonical;
}

/**
 * A scope of a protected resource in canonical order: its consent texts, a
 * map the file keys by locale, with the locales in code unit order. Every
 * other object of a file has the members of its schema, in the schema's
 * order; this map and a group's attributes are the format's only ones whose
 * keys the file chooses.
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
    if (member === 'scopes') canonical[member] = sortedEntries(value, 'scope', canonicalScope);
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
  if (isStringList(canonical['clients'])) canonical['clients'] = sortedSet(canonical['clients']);
  return canonical;
}

/** A role's key, from an entry that may not be one. */
function roleEntryKey(entry: unknown): string {
  if (!isRecord(entry) || typeof entry['role'] !== 'string') return '';
  const clientId = typeof entry['client_id'] === 'string' ? entry['client_id'] : undefined;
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

/** The policies in canonical order: every field the registry declares a set, sorted. */
function canonicalPolicies(value: unknown): unknown {
  const canonical = structuredClone(value);
  for (const { segments, field } of REALM_POLICY_REGISTRY.fields()) {
    if (!isSetDirection(field.direction)) continue;
    let parent: unknown = canonical;
    for (const segment of segments.slice(0, -1)) {
      parent = isRecord(parent) ? parent[segment] : undefined;
    }
    const last = segments[segments.length - 1];
    if (isRecord(parent) && isStringList(parent[last])) parent[last] = sortedSet(parent[last]);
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
      'The operator-managed OAuth clients, each a seed-manifest client with its OAuth metadata names (RFC 7591) and an optional environment, matched by client_id.',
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
      "The realm's protected resources the operator registers: each one's resource indicator (RFC 8707), the scopes it defines with their consent texts, who may ask for them, and the algorithm of its access tokens when it is not the realm's own, matched by resource. A resource server a developer registered is never in a file, and neither is a resource server's name or approval status.",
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
