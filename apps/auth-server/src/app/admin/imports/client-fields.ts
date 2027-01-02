import { isDeepStrictEqual } from 'node:util';

import {
  type ClientSignInPolicy,
  clientSignInPolicyDirection,
  storedClientSignInPolicy,
} from '@qauth-labs/fastify-plugin-realm-policy';
import {
  type RealmFile,
  type RealmFileClient,
  roleKeyOf,
} from '@qauth-labs/realm-file';
import {
  ADMIN_API_AUDIENCE,
  type AgentRights,
  firstPartyPolicySchema,
  isAgentType,
  isLoopbackHost,
  type SecurityEffect,
} from '@qauth-labs/shared-validation';

import type { Classification } from '../../helpers/admin-operations';
import { ENVIRONMENTS } from '../../helpers/environment-policy';
import { AGENT_MODES } from '../../helpers/scope-modes';
import type { ChangeDirection } from '../change-preview';
import {
  ADMIN_CLIENT_PERMISSION,
  classificationOfClientChange,
  type ClientFieldName,
  declinesDpopDefault,
  holdsAdminScope,
  listDirection,
} from '../clients/fields';
import {
  type AdminClient,
  shownFirstPartyPolicy,
} from '../clients/representation';

/**
 * THE FIELDS OF A `clients` ENTRY, AS AN IMPORT COMPARES THEM (ADR-019
 * Decision 11, issue #518): every member of a realm file's client but its
 * natural key, `client_id`, with the value it stores, which way a change of
 * it moves, and what the change needs.
 *
 * - **What it stores.** A member the entry leaves out stores what the seed
 *   manifest stored for it before the seed applied it through the import
 *   (#533; `seed-golden/` holds those rows, and the seed's golden test keeps
 *   them): an entry is the whole client, as a manifest's is.
 *   Every list that is a set is compared as one, sorted (RFC 8785's order).
 * - **What a change needs.** Each change is authorized as the single
 *   operation it equals (ADR-019 Decision 11): a member the admin API's
 *   client representation holds is classified as `clients.update` classifies
 *   its change (`classificationOfClientChange`, the client field table of
 *   #632, with its rules for a scope that widens `client_credentials` and a
 *   client that holds an admin scope). The roles the client holds as itself
 *   (#1511) are `clients.serviceAccountRoles.assign`'s and `.remove`'s: a
 *   security change needing `roles.security`. A member no admin operation writes
 *   yet (the audience, the agent types an agent type may start and the rights
 *   it may hold, the resources a client may report about, the ID-JAG targets, the
 *   passkey origins, the hosted flows, the registration challenge, the management
 *   API's allowlist) fails closed: every
 *   change of it is a security change with the effect `token-content`, needing
 *   `clients.security`.
 * - **Which way it moves.** The directions of #518's table: a list tightens
 *   with fewer entries and loosens with one added; the rights of an agent type
 *   do so adapter by adapter, and loosen when a list of places is taken off; a
 *   requirement tightens when it is switched on; how the client authenticates
 *   ranks `private_key_jwt`, then the two secret methods, then `none`; being an
 *   agent and the agent mode loosen as they rise; an environment loosens
 *   toward `development`; a key set, a key set's URL and the first-party and
 *   domain fields have no known direction, so any change loosens; the name
 *   and the description are neutral; a client's own sign-in policy moves
 *   as `clients.update` judges it, member by member (#1511); a role the
 *   client holds as itself loosens when it is added.
 *
 * {@link IMPORT_CLIENT_FIELDS} is typed by the realm file's client, so a
 * member the seed manifest adds fails the build until it has an entry here.
 */

/** A member of a `clients` entry an import compares: every one but its natural key. */
export type ImportClientFieldName = Exclude<keyof RealmFileClient, 'client_id'>;

/** One member and how an import judges a change of it. */
export interface ImportClientField {
  /**
   * The member of the admin API's client representation it is, whose change
   * `clients.update` classifies; absent for a member another operation
   * writes ({@link operation}) or none does yet.
   */
  readonly admin?: ClientFieldName;
  /**
   * What a change of it needs, for a member an operation other than
   * `clients.update` writes. A member with neither is one no admin operation
   * writes yet: every change of it is a security change, and an import
   * through the admin API refuses it.
   */
  readonly operation?: Classification;
  /** The value an entry stores for it: the seed manifest's default when the entry leaves it out. */
  readonly stored: (entry: RealmFileClient) => unknown;
  /** Which way a change from `before` to `after`, two stored values, moves. */
  readonly direction: (before: unknown, after: unknown) => ChangeDirection;
  /**
   * Whether a change describes the environment the client runs in, which a
   * sandbox promotion leaves out unless it is selected (ADR-019 Decision 11).
   */
  readonly environmentBound?: (before: unknown, after: unknown) => boolean;
  /**
   * Whether an import writes it only on a client it creates: a client the
   * realm holds keeps its own value, and no update lists a change of it.
   */
  readonly createOnly?: true;
}

/** Strings in UTF-16 code unit order, as RFC 8785 orders object members. */
const byCodeUnit = (a: string, b: string): number =>
  a < b ? -1 : a > b ? 1 : 0;

/** A list that is a set: each value once, sorted. */
export const sortedSet = (values: readonly string[]): string[] =>
  [...new Set(values)].sort(byCodeUnit);

/** A list a member may leave out, stored as the empty list. */
const listOrEmpty = (values: readonly string[] | null | undefined): string[] =>
  sortedSet(values ?? []);

/**
 * A key set with each key's members in code unit order and the keys as
 * written: the order the realm file's canonical form keeps (#515).
 */
function canonicalKeySet(jwks: {
  readonly keys: readonly Record<string, unknown>[];
}): unknown {
  return {
    keys: jwks.keys.map((key) =>
      Object.fromEntries(
        Object.keys(key)
          .sort(byCodeUnit)
          .map((member) => [member, structuredClone(key[member])])
      )
    ),
  };
}

/** The first-party policy a `native_backend` entry stores: its own, or the defaults. */
function storedFirstPartyPolicyOf(entry: RealmFileClient): unknown {
  if (entry.first_party_profile !== 'native_backend') return null;
  const policy = entry.first_party_policy ?? firstPartyPolicySchema.parse({});
  return { ...policy, flows: sortedSet(policy.flows) };
}

/** A client's sign-in policy as an entry gives it, in the names the column stores; `null` for none. */
export function signInPolicyOfEntry(
  policy: RealmFileClient['sign_in_policy'] | null
): ClientSignInPolicy | null {
  if (policy === undefined || policy === null) return null;
  return storedClientSignInPolicy({
    methods: policy.methods ?? null,
    mfa: policy.mfa ?? null,
    passkeyFirst: policy.passkey_first ?? null,
    stepUp: {
      freshSignInSeconds: policy.step_up?.fresh_sign_in_seconds ?? null,
    },
  });
}

/** {@link signInPolicyOfEntry} undone: only the members the client sets, `null` when it sets none. */
export function entrySignInPolicyOf(
  policy: ClientSignInPolicy | null
): NonNullable<RealmFileClient['sign_in_policy']> | null {
  const stored = policy === null ? null : storedClientSignInPolicy(policy);
  if (stored === null) return null;
  const { methods, mfa, passkeyFirst, stepUp } = stored;
  return {
    ...(methods === null
      ? {}
      : { methods: sortedSet(methods) as typeof methods }),
    ...(mfa === null ? {} : { mfa }),
    ...(passkeyFirst === null ? {} : { passkey_first: passkeyFirst }),
    ...(stepUp.freshSignInSeconds === null
      ? {}
      : { step_up: { fresh_sign_in_seconds: stepUp.freshSignInSeconds } }),
  };
}

/** A role a client holds as itself, as the plan compares it. */
export interface StoredServiceAccountRole {
  readonly role: string;
  readonly client_id?: string;
}

/** The roles a client holds as itself, each once, by role key. */
export const storedServiceAccountRoles = (
  roles: readonly StoredServiceAccountRole[] | undefined
): StoredServiceAccountRole[] =>
  [...(roles ?? [])]
    .map((role) => ({
      role: role.role,
      ...(role.client_id === undefined ? {} : { client_id: role.client_id }),
    }))
    .sort((a, b) => byCodeUnit(roleKeyOf(a), roleKeyOf(b)));

/** A stored client's `service_account_roles`. */
export const serviceAccountRolesOf = (
  client: StoredClient
): readonly StoredServiceAccountRole[] =>
  client.service_account_roles as readonly StoredServiceAccountRole[];

/** The keys of a list of roles a client holds as itself. */
const roleKeysOf = (roles: unknown): string[] =>
  Array.isArray(roles)
    ? (roles as StoredServiceAccountRole[]).map(roleKeyOf)
    : [];

/** No change moves. */
const neutral = (): ChangeDirection => 'neutral';

/** A change whose direction is not known: it counts as loosening. */
const unknownDirection = (before: unknown, after: unknown): ChangeDirection =>
  isDeepStrictEqual(before, after) ? 'neutral' : 'loosening';

/** A list of entries, `null` for none: fewer tighten, one added loosens. */
function entriesDirection(before: unknown, after: unknown): ChangeDirection {
  const was = new Set(Array.isArray(before) ? before.map(String) : []);
  const now = new Set(Array.isArray(after) ? after.map(String) : []);
  if ([...now].some((value) => !was.has(value))) return 'loosening';
  return [...was].some((value) => !now.has(value)) ? 'tightening' : 'neutral';
}

/** The rights of an agent type with every list as the set it is, adapter by adapter. */
const storedAgentRights = (rights: AgentRights | undefined): AgentRights =>
  Object.fromEntries(
    Object.entries(rights ?? {})
      .sort(([left], [right]) => byCodeUnit(left, right))
      .map(([adapter, { actions, locations }]) => [
        adapter,
        {
          actions: sortedSet(actions),
          ...(locations === undefined
            ? {}
            : { locations: sortedSet(locations) }),
        },
      ])
  );

/**
 * The rights of an agent type (ADR-014 §5): they tighten when each adapter
 * left had every action and every place it has now, where an entry without
 * `locations` has every place. Any other change loosens.
 */
function agentRightsDirection(
  before: unknown,
  after: unknown
): ChangeDirection {
  if (isDeepStrictEqual(before, after)) return 'neutral';
  const was = new Map(Object.entries(before as AgentRights));
  const within = Object.entries(after as AgentRights).every(
    ([adapter, { actions, locations }]) => {
      const held = was.get(adapter);
      return (
        held !== undefined &&
        entriesDirection(held.actions, actions) !== 'loosening' &&
        (held.locations === undefined ||
          (locations !== undefined &&
            entriesDirection(held.locations, locations) !== 'loosening'))
      );
    }
  );
  return within ? 'tightening' : 'loosening';
}

/**
 * Which way a value moves on a scale from the laxest to the strictest. An
 * unknown value ranks -1, below every known one, so moving to it loosens,
 * and so does a move between two unknown values; two known values of one
 * rank (the two secret methods) are as strict as each other.
 */
const rankedDirection =
  (rank: (value: unknown) => number) =>
  (before: unknown, after: unknown): ChangeDirection => {
    const was = rank(before);
    const now = rank(after);
    if (now === was) {
      return now === -1 && !isDeepStrictEqual(before, after)
        ? 'loosening'
        : 'neutral';
    }
    return now > was ? 'tightening' : 'loosening';
  };

/** A requirement: on is the stricter. */
const requirementDirection = rankedDirection((value) =>
  value === true ? 1 : value === false ? 0 : -1
);

/** A capability: off is the stricter. */
const capabilityDirection = rankedDirection((value) =>
  value === false ? 1 : value === true ? 0 : -1
);

/** How a client authenticates, by strictness: `private_key_jwt`, then a secret, then `none`. */
const AUTH_METHOD_RANK: Readonly<Record<string, number>> = Object.freeze({
  none: 0,
  client_secret_basic: 1,
  client_secret_post: 1,
  private_key_jwt: 2,
});

const authMethodDirection = rankedDirection((value) => {
  const known =
    typeof value === 'string' && Object.hasOwn(AUTH_METHOD_RANK, value);
  return (known ? AUTH_METHOD_RANK[value] : undefined) ?? -1;
});

/** The agent mode, by strictness: no mode (deny) the strictest, `exec` the laxest. */
const agentModeDirection = rankedDirection((value) => {
  if (value === null) return AGENT_MODES.length;
  const index = AGENT_MODES.indexOf(value as (typeof AGENT_MODES)[number]);
  return index === -1 ? -1 : AGENT_MODES.length - 1 - index;
});

/** The environment, by strictness (ADR-008): `development` the laxest. */
const environmentDirection = rankedDirection((value) =>
  ENVIRONMENTS.indexOf(value as (typeof ENVIRONMENTS)[number])
);

/** Setting or changing where logout tokens go loosens; removing it tightens. */
const destinationDirection = (
  before: unknown,
  after: unknown
): ChangeDirection => {
  if (isDeepStrictEqual(before, after)) return 'neutral';
  return after === null ? 'tightening' : 'loosening';
};

/**
 * Whether a redirect URI describes the environment its client runs in
 * (ADR-019 Decision 11, #555): one that uses `http`, or whose host is a
 * loopback one (`localhost`, `127.0.0.0/8`, `::1`), which only an app on the
 * same machine receives. A URI that does not parse is not.
 */
export function isEnvironmentBoundUri(uri: string): boolean {
  if (/^http:/i.test(uri)) return true;
  try {
    return isLoopbackHost(new URL(uri).hostname);
  } catch {
    return false;
  }
}

/** The members of a list of URIs that describe the environment, each once. */
export const environmentBoundUris = (value: unknown): string[] =>
  Array.isArray(value)
    ? [
        ...new Set(
          value.filter(
            (uri): uri is string =>
              typeof uri === 'string' && isEnvironmentBoundUri(uri)
          )
        ),
      ]
    : [];

/**
 * The URIs that describe the environment and are in one of two lists but not
 * the other, in code unit order: what a change from `before` to `after` adds
 * or removes of them.
 */
export function changedEnvironmentBoundUris(
  before: unknown,
  after: unknown
): string[] {
  const was = new Set(environmentBoundUris(before));
  const now = new Set(environmentBoundUris(after));
  return [
    ...[...now].filter((uri) => !was.has(uri)),
    ...[...was].filter((uri) => !now.has(uri)),
  ].sort(byCodeUnit);
}

/** A change of a list of redirect URIs describes the environment when it adds or removes such a URI. */
const uriListBound = (before: unknown, after: unknown): boolean =>
  changedEnvironmentBoundUris(before, after).length > 0;

const alwaysBound = (): boolean => true;

/**
 * Every member of a `clients` entry but `client_id`, in the order of the
 * seed manifest's schema. The order is the plan's: an update lists its
 * changes in it.
 */
export const IMPORT_CLIENT_FIELDS = Object.freeze({
  name: { admin: 'name', stored: (entry) => entry.name, direction: neutral },
  description: {
    admin: 'description',
    stored: (entry) => entry.description ?? null,
    direction: neutral,
  },
  grant_types: {
    admin: 'grantTypes',
    stored: (entry) => sortedSet(entry.grant_types),
    direction: listDirection,
  },
  response_types: {
    admin: 'responseTypes',
    stored: (entry) => sortedSet(entry.response_types ?? ['code']),
    direction: listDirection,
  },
  scopes: {
    admin: 'scopes',
    stored: (entry) => listOrEmpty(entry.scopes),
    direction: listDirection,
  },
  client_credentials_scopes: {
    admin: 'clientCredentialsScopes',
    // Left out, the grant may issue any scope of `scopes`: `null`, every value.
    stored: (entry) =>
      entry.client_credentials_scopes === undefined
        ? null
        : sortedSet(entry.client_credentials_scopes),
    direction: listDirection,
  },
  audience: {
    // An empty list or none: the token endpoint names the client itself.
    stored: (entry) =>
      entry.audience === undefined ||
      entry.audience === null ||
      entry.audience.length === 0
        ? null
        : sortedSet(entry.audience),
    direction: entriesDirection,
  },
  redirect_uris: {
    admin: 'redirectUris',
    stored: (entry) => listOrEmpty(entry.redirect_uris),
    direction: listDirection,
    environmentBound: uriListBound,
  },
  post_logout_redirect_uris: {
    admin: 'postLogoutRedirectUris',
    stored: (entry) => listOrEmpty(entry.post_logout_redirect_uris),
    direction: listDirection,
    environmentBound: uriListBound,
  },
  backchannel_logout_uri: {
    admin: 'backchannelLogoutUri',
    stored: (entry) => entry.backchannel_logout_uri ?? null,
    direction: destinationDirection,
    environmentBound: alwaysBound,
  },
  backchannel_logout_session_required: {
    admin: 'backchannelLogoutSessionRequired',
    stored: (entry) => entry.backchannel_logout_session_required ?? false,
    direction: neutral,
  },
  id_token_signed_response_alg: {
    admin: 'idTokenSignedResponseAlg',
    stored: (entry) => entry.id_token_signed_response_alg ?? null,
    direction: neutral,
  },
  require_pkce: {
    admin: 'requirePkce',
    stored: (entry) => entry.require_pkce ?? true,
    direction: requirementDirection,
  },
  token_endpoint_auth_method: {
    admin: 'tokenEndpointAuthMethod',
    stored: (entry) =>
      entry.token_endpoint_auth_method ?? 'client_secret_basic',
    direction: authMethodDirection,
  },
  is_agent: {
    admin: 'isAgent',
    stored: (entry) => entry.is_agent ?? false,
    direction: capabilityDirection,
  },
  max_agent_mode: {
    admin: 'maxAgentMode',
    stored: (entry) => entry.max_agent_mode ?? null,
    direction: agentModeDirection,
  },
  spawn_allowlist: {
    // No admin operation writes it yet (#1741), so every change fails closed.
    stored: (entry) => listOrEmpty(entry.spawn_allowlist),
    direction: entriesDirection,
  },
  registered_rights: {
    // No admin operation writes it yet (#1741), so every change fails closed.
    stored: (entry) => storedAgentRights(entry.registered_rights),
    direction: agentRightsDirection,
  },
  event_audiences: {
    // No admin operation writes it yet (#1741), so every change fails closed. An
    // empty list or none: the client reports nothing.
    stored: (entry) =>
      entry.event_audiences === undefined || entry.event_audiences.length === 0
        ? null
        : sortedSet(entry.event_audiences),
    direction: entriesDirection,
  },
  id_jag_targets: {
    stored: (entry) => listOrEmpty(entry.id_jag_targets),
    direction: entriesDirection,
  },
  jwks: {
    admin: 'jwks',
    stored: (entry) =>
      entry.jwks === undefined ? null : canonicalKeySet(entry.jwks),
    direction: unknownDirection,
  },
  jwks_uri: {
    admin: 'jwksUri',
    stored: (entry) => entry.jwks_uri ?? null,
    direction: unknownDirection,
  },
  webauthn_allowed_origins: {
    stored: (entry) => listOrEmpty(entry.webauthn_allowed_origins),
    direction: entriesDirection,
  },
  dpop_bound_access_tokens: {
    admin: 'dpopBoundAccessTokens',
    // DPoP is on by default for a `native_backend` client (ADR-017 question
    // 24, #716), and off for any other: the operator writes the other value.
    // For an agent type of the Authority Tree, see `withBoundAgentTypes`.
    stored: (entry) =>
      entry.dpop_bound_access_tokens ??
      entry.first_party_profile === 'native_backend',
    direction: requirementDirection,
  },
  verified_domain: {
    admin: 'verifiedDomain',
    stored: (entry) => entry.verified_domain ?? null,
    direction: unknownDirection,
  },
  first_party_profile: {
    admin: 'firstPartyProfile',
    stored: (entry) => entry.first_party_profile ?? null,
    direction: unknownDirection,
  },
  first_party_policy: {
    admin: 'firstPartyPolicy',
    stored: storedFirstPartyPolicyOf,
    direction: unknownDirection,
  },
  first_party_reason: {
    admin: 'firstPartyReason',
    stored: (entry) =>
      entry.first_party_profile === undefined
        ? null
        : (entry.first_party_reason ?? null),
    direction: unknownDirection,
  },
  hosted_flows: {
    stored: (entry) =>
      entry.hosted_flows === undefined || entry.hosted_flows.length === 0
        ? null
        : sortedSet(entry.hosted_flows),
    direction: entriesDirection,
  },
  registration_challenge: {
    stored: (entry) => entry.registration_challenge === true,
    direction: requirementDirection,
  },
  management_api_access: {
    // The management API's allowlist (#656): `true` lists the client, so
    // its tokens manage a developer's clients. Being listed loosens.
    stored: (entry) => entry.management_api_access === true,
    direction: capabilityDirection,
  },
  environment: {
    admin: 'environment',
    stored: (entry) => entry.environment ?? 'production',
    direction: environmentDirection,
    environmentBound: alwaysBound,
  },
  sign_in_policy: {
    admin: 'signInPolicy',
    // In the entry's own names, one that sets nothing as none.
    stored: (entry) =>
      entrySignInPolicyOf(signInPolicyOfEntry(entry.sign_in_policy)),
    direction: (before, after): ChangeDirection =>
      clientSignInPolicyDirection(
        signInPolicyOfEntry(before as RealmFileClient['sign_in_policy'] | null),
        signInPolicyOfEntry(after as RealmFileClient['sign_in_policy'] | null)
      ),
  },
  suspended: {
    // As `clients.disable` is classified: a file neither suspends a client
    // the realm holds nor lifts a suspension, which an operator placed there.
    operation: {
      class: 'security',
      effects: ['token-content'],
      permissions: ['clients.security'],
    },
    createOnly: true,
    stored: (entry) => entry.suspended === true,
    direction: requirementDirection,
  },
  service_account_roles: {
    // As `clients.serviceAccountRoles.assign` and `.remove` are classified.
    operation: {
      class: 'security',
      effects: ['token-content'],
      permissions: ['roles.security'],
    },
    stored: (entry) => storedServiceAccountRoles(entry.service_account_roles),
    direction: (before, after): ChangeDirection =>
      entriesDirection(roleKeysOf(before), roleKeysOf(after)),
  },
} satisfies Record<ImportClientFieldName, ImportClientField>);

/** The members, in table order. */
export const IMPORT_CLIENT_FIELD_NAMES: readonly ImportClientFieldName[] =
  Object.freeze(Object.keys(IMPORT_CLIENT_FIELDS) as ImportClientFieldName[]);

/** An entry as it stores: every member of the table with its value. */
export type StoredClient = Readonly<Record<ImportClientFieldName, unknown>> & {
  readonly client_id: string;
};

/**
 * `file` with `dpop_bound_access_tokens: true` on each agent type that does not
 * name the member: its default while the Authority Tree is on (ADR-014 §3,
 * #1691), when the server binds the tokens of an agent type whatever it says.
 * An import and the seed command put it in before they plan, so that the plan,
 * the checks and what is stored agree. An entry that says `false` keeps it, and
 * the tree's rules refuse it.
 */
export function withBoundAgentTypes(file: RealmFile): RealmFile {
  if (file.clients === undefined) return file;
  return {
    ...file,
    clients: file.clients.map((entry) =>
      entry.dpop_bound_access_tokens === undefined &&
      isAgentType({
        isAgent: entry.is_agent,
        maxAgentMode: entry.max_agent_mode,
      })
        ? { ...entry, dpop_bound_access_tokens: true }
        : entry
    ),
  };
}

/** What `entry` stores, member by member. */
export function storedClientOf(entry: RealmFileClient): StoredClient {
  const stored: Record<string, unknown> = { client_id: entry.client_id };
  for (const name of IMPORT_CLIENT_FIELD_NAMES) {
    stored[name] = (IMPORT_CLIENT_FIELDS[name] as ImportClientField).stored(
      entry
    );
  }
  return stored as StoredClient;
}

/**
 * The admin API's client representation of a stored entry, as far as the
 * client field table reads it: every member the table maps, the first-party
 * policy and the sign-in policy in the representation's member names. The read-only members, which
 * no change touches, are left at placeholders. The apply (#531) checks a
 * client it writes through it, as `clients.create` and `clients.update` check
 * theirs.
 */
export function adminViewOf(client: StoredClient): AdminClient {
  const view: Record<string, unknown> = {
    id: '00000000-0000-0000-0000-000000000000',
    client_id: client.client_id,
    developerId: null,
    provisionedByOperator: true,
    dynamicallyRegistered: false,
    metadataDocument: null,
    enabled: true,
    suspended: false,
    suspendedAt: null,
    backchannelLogoutUriSource:
      client.backchannel_logout_uri === null ? null : 'admin',
    accessTokenLifespanSeconds: null,
    refreshTokenLifespanSeconds: null,
    introspectionRateLimit: null,
    createdAt: '1970-01-01T00:00:00.000Z',
    updatedAt: '1970-01-01T00:00:00.000Z',
    lastUsedAt: null,
  };
  for (const name of IMPORT_CLIENT_FIELD_NAMES) {
    const admin = (IMPORT_CLIENT_FIELDS[name] as ImportClientField).admin;
    if (admin === undefined) continue;
    if (name === 'first_party_policy')
      view[admin] = shownFirstPartyPolicy(client[name]);
    else if (name === 'sign_in_policy') {
      view[admin] = signInPolicyOfEntry(
        client[name] as RealmFileClient['sign_in_policy'] | null
      );
    } else view[admin] = client[name];
  }
  return view as AdminClient;
}

/** What a change of a member no admin operation writes needs: a security change, failed closed. */
function unmappedClassification(
  name: ImportClientFieldName,
  before: StoredClient,
  after: StoredClient
): Classification {
  const effects: SecurityEffect[] = ['token-content'];
  const namesAdminAudience = (client: StoredClient) =>
    Array.isArray(client.audience) &&
    client.audience.includes(ADMIN_API_AUDIENCE);
  if (
    holdsAdminScope({ scopes: before.scopes as string[] }) ||
    holdsAdminScope({ scopes: after.scopes as string[] }) ||
    (name === 'audience' &&
      (namesAdminAudience(before) || namesAdminAudience(after)))
  ) {
    effects.push('administration');
    return {
      class: 'security',
      effects,
      permissions: ['clients.security', ADMIN_CLIENT_PERMISSION],
    };
  }
  return { class: 'security', effects, permissions: ['clients.security'] };
}

/** One changed member of a client the file and the realm both hold. */
export interface ClientFieldChange {
  readonly name: ImportClientFieldName;
  readonly before: unknown;
  readonly after: unknown;
  readonly direction: ChangeDirection;
  readonly classification: Classification;
  readonly environmentBound: boolean;
}

/**
 * The members `after` stores differently from `before`, in table order, each
 * with its direction and the classification of the single operation it
 * equals; and `dpop_bound_access_tokens` where a client becomes
 * `native_backend` without it, though the stored value may stay `false`
 * (`declinesDpopDefault`).
 */
export function clientFieldChanges(
  before: StoredClient,
  after: StoredClient
): ClientFieldChange[] {
  const state = adminViewOf(before);
  const client = adminViewOf(after);
  const changes: ClientFieldChange[] = [];
  for (const name of IMPORT_CLIENT_FIELD_NAMES) {
    const field: ImportClientField = IMPORT_CLIENT_FIELDS[name];
    if (field.createOnly === true) continue;
    const was = before[name];
    const now = after[name];
    const declined =
      name === 'dpop_bound_access_tokens' && declinesDpopDefault(state, client);
    if (isDeepStrictEqual(was, now) && !declined) continue;
    changes.push({
      name,
      before: was,
      after: now,
      direction: declined ? 'loosening' : field.direction(was, now),
      classification:
        field.admin !== undefined
          ? classificationOfClientChange(field.admin, state, client)
          : (field.operation ?? unmappedClassification(name, before, after)),
      environmentBound: field.environmentBound?.(was, now) ?? false,
    });
  }
  return changes;
}

/**
 * The members of a `clients` entry whose redirect URIs a promotion weighs one
 * by one (#555): a URI that describes the environment is withheld alone, and
 * the others are promoted.
 */
export const URI_LIST_MEMBERS: readonly ImportClientFieldName[] = Object.freeze(
  ['redirect_uris', 'post_logout_redirect_uris']
);

/**
 * Why a stored client describes the environment it runs in (ADR-019 Decision
 * 11), each reason a phrase; empty when it does not: an environment other
 * than `production`, a back-channel logout URI, or a redirect URI that uses
 * `http` or a loopback host.
 */
export function environmentBoundReasons(client: StoredClient): string[] {
  const reasons: string[] = [];
  if (client.environment !== 'production') {
    reasons.push(`its environment is ${String(client.environment)}`);
  }
  if (client.backchannel_logout_uri !== null)
    reasons.push('it has a back-channel logout URI');
  if (
    URI_LIST_MEMBERS.some(
      (member) => environmentBoundUris(client[member]).length > 0
    )
  ) {
    reasons.push('it has a redirect URI that uses http or a loopback host');
  }
  return reasons;
}

/** Whether a stored client describes the environment it runs in (ADR-019 Decision 11). */
export function isEnvironmentBoundClient(client: StoredClient): boolean {
  return environmentBoundReasons(client).length > 0;
}

/** The ways a client authenticates with a secret, which the realm keeps and a file never holds. */
const SECRET_METHODS: ReadonlySet<unknown> = new Set([
  'client_secret_basic',
  'client_secret_post',
]);

/** Whether a stored client authenticates with a client secret. */
export const authenticatesWithSecret = (client: StoredClient): boolean =>
  SECRET_METHODS.has(client.token_endpoint_auth_method);
