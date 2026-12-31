import { isDeepStrictEqual } from 'node:util';

import {
  sameUpstreamOidcTrust,
  upstreamClientSecretDestination,
  type UpstreamOidcSettings,
  upstreamOidcTrust,
} from '@qauth-labs/fastify-plugin-federation';
import {
  type RealmFile,
  type RealmFileIdentityProvider,
  realmFileIdentityProviderSchema,
} from '@qauth-labs/realm-file';
import { checkUpstreamClaimMapper } from '@qauth-labs/shared-claim-mappers';

import type { ChangeDirection } from '../change-preview';
import { MAX_GENERIC_PROVIDERS } from '../upstream-providers/provider-operations';
import {
  type AdminUpstreamProviderOidc,
  oidcViewOf,
  providerNameSchema,
} from '../upstream-providers/provider-representation';
import { checkOidcDocument } from '../upstream-providers/provider-settings';
import {
  defineSection,
  type EnvironmentBoundPath,
  type ImportChangeDraft,
  ImportPlanError,
  type ImportPlanIssue,
  type ImportSectionContext,
  type ImportSectionDiff,
  type ImportState,
  promotionPath,
  promotionPathSegments,
  type RealmOnlyItem,
  realmOnlyItems,
} from './section';

/**
 * THE `identityProviders` SECTION OF AN IMPORT (ADR-020 §3, issue #714): the
 * generic OpenID Connect providers of the realm, matched by their alias.
 * Every change of it is a security change with the effect `credential-path`,
 * as the provider operations are: a provider decides who signs in.
 *
 * - A provider the file lists and the realm lacks is created, as
 *   `upstreamProviders.create` does, but with no client secret: a file holds
 *   none. The plan names the secret in `secretsToSet`, and the provider signs
 *   nobody in until an admin sets it (`upstreamProviders.update`).
 * - A provider both hold is compared member by member. A new issuer, or a new
 *   token endpoint set by hand, drops the stored secret, which was given for
 *   another place (#601): the change needs a secret too.
 * - **While accounts are linked to a provider, a change of what it trusts is
 *   refused**: its issuer, its key set or token endpoint set by hand, or a
 *   switch between discovery and endpoints set by hand. A file has no way to
 *   say that the accounts lose their link, which `upstreamProviders.update`
 *   asks for (`unlinkCredentials`).
 * - A provider the realm has and the file leaves out stays, unless the import
 *   prunes: then it is deleted, and every account linked to it loses its
 *   link, as with `upstreamProviders.delete`. The plan warns how many.
 * - Its mappers are changes of their own, each named by the mapper: the list
 *   of an entry is the whole of them, in the order they apply. One that
 *   stands in another place among the mappers kept is removed and added again,
 *   since a mapper's place is when it was added.
 *
 * A provider whose stored settings this release cannot read is described by
 * no file: the realm is not exported while it has one, a file that lists its
 * alias is refused, and a pruning import never deletes it. An AuthMethod plugin's config is its
 * own, and no file holds it.
 *
 * The issuer, the client id and the endpoints describe the environment a
 * provider was set up in (ADR-019 Decision 11): a promotion withholds each,
 * and a provider created or deleted whole, unless the admin selects it.
 */

/** Strings in UTF-16 code unit order. */
const byCodeUnit = (a: string, b: string): number =>
  a < b ? -1 : a > b ? 1 : 0;

/** What the plan shows for an icon an admin uploaded, which no file holds. */
export const UPLOADED_ICON = 'uploaded';

/** A provider of the realm, as the import reads it. */
export interface ImportIdentityProvider {
  /** The provider as a file lists it: every member but an uploaded icon. */
  readonly entry: RealmFileIdentityProvider;
  /** Whether its icon is one an admin uploaded. */
  readonly uploadedIcon: boolean;
  /** Whether a client secret is stored that its settings send. */
  readonly clientSecretSet: boolean;
  /** How many accounts are linked to it. */
  readonly linkedCredentials: number;
}

/** A provider's endpoints as the plan compares them. */
interface StoredEndpoints {
  readonly authorization: string;
  readonly token: string;
  readonly jwks: string;
  readonly userinfo: string | null;
  readonly iss_parameter_supported: boolean;
}

/** A provider as the plan compares it: every member but its mappers, each default filled. */
export interface StoredIdentityProvider {
  readonly alias: string;
  readonly display_name: string;
  readonly icon: string | null;
  readonly order: number;
  readonly hidden: boolean;
  readonly enabled: boolean;
  readonly marks_verified: boolean;
  readonly issuer: string;
  readonly client_id: string;
  readonly token_endpoint_auth_method: AdminUpstreamProviderOidc['token_endpoint_auth_method'];
  readonly token_endpoint_auth_signing_alg: AdminUpstreamProviderOidc['token_endpoint_auth_signing_alg'];
  readonly scopes: readonly string[];
  readonly endpoints: StoredEndpoints | null;
  readonly response_mode: AdminUpstreamProviderOidc['responseMode'];
  readonly id_token_signing_algorithms: AdminUpstreamProviderOidc['idTokenSigningAlgorithms'];
  readonly fetch_userinfo: boolean;
}

/** A mapper of a provider as the plan compares it, its definition in canonical form. */
export interface StoredProviderMapper {
  readonly name: string;
  readonly definition: unknown;
}

/** The members of a provider a change names by its path, in the plan's order. */
export const IDENTITY_PROVIDER_CHANGE_MEMBERS = Object.freeze([
  'display_name',
  'icon',
  'order',
  'hidden',
  'enabled',
  'marks_verified',
  'issuer',
  'client_id',
  'token_endpoint_auth_method',
  'token_endpoint_auth_signing_alg',
  'scopes',
  'endpoints',
  'response_mode',
  'id_token_signing_algorithms',
  'fetch_userinfo',
] as const);

export type IdentityProviderChangeMember =
  (typeof IDENTITY_PROVIDER_CHANGE_MEMBERS)[number];

/** The members the stored settings hold; the others are columns of the provider. */
export const IDENTITY_PROVIDER_SETTINGS: ReadonlySet<string> = new Set([
  'issuer',
  'client_id',
  'token_endpoint_auth_method',
  'token_endpoint_auth_signing_alg',
  'scopes',
  'endpoints',
  'response_mode',
  'id_token_signing_algorithms',
  'fetch_userinfo',
]);

/** The members that describe the environment the provider was set up in. */
const ENVIRONMENT_MEMBERS: ReadonlySet<string> = new Set([
  'issuer',
  'client_id',
  'endpoints',
]);

/** The members that decide where the client secret goes, or whether one does. */
const SECRET_MEMBERS: ReadonlySet<string> = new Set([
  'issuer',
  'endpoints',
  'token_endpoint_auth_method',
]);

/** The path of a mapper's change begins with this; its name follows. */
export const MAPPER_PATH_PREFIX = 'mappers.';

/** The file's name of a member the settings' check names in the API's form. */
const FILE_MEMBER: Readonly<Record<string, string>> = Object.freeze({
  responseMode: 'response_mode',
  idTokenSigningAlgorithms: 'id_token_signing_algorithms',
  fetchUserinfo: 'fetch_userinfo',
  issParameterSupported: 'iss_parameter_supported',
});

const filePointer = (pointer: string): string =>
  pointer
    .split('/')
    .map((part) => FILE_MEMBER[part] ?? part)
    .join('/');

/**
 * The settings of a file's entry, checked with the upstream OpenID Connect
 * client's own schema, or what it refuses, each problem at its member under
 * `at`.
 */
export function settingsOfEntry(
  entry: Omit<RealmFileIdentityProvider, 'alias' | 'display_name'>,
  at = ''
): ReturnType<typeof checkOidcDocument> {
  const { endpoints } = entry;
  const check = checkOidcDocument(
    {
      issuer: entry.issuer,
      client_id: entry.client_id,
      token_endpoint_auth_method: entry.token_endpoint_auth_method,
      token_endpoint_auth_signing_alg: entry.token_endpoint_auth_signing_alg,
      scopes: entry.scopes,
      endpoints:
        endpoints === undefined
          ? undefined
          : {
              authorization: endpoints.authorization,
              token: endpoints.token,
              jwks: endpoints.jwks,
              userinfo: endpoints.userinfo,
              issParameterSupported: endpoints.iss_parameter_supported,
            },
      responseMode: entry.response_mode,
      idTokenSigningAlgorithms: entry.id_token_signing_algorithms,
      fetchUserinfo: entry.fetch_userinfo,
    },
    at
  );
  return check.ok
    ? check
    : {
        ok: false,
        problems: check.problems.map(({ pointer, message }) => ({
          pointer: filePointer(pointer),
          message,
        })),
      };
}

/** A provider's settings as the members of a stored provider. */
export function settingsMembers(settings: UpstreamOidcSettings) {
  const view = oidcViewOf(settings, false);
  return {
    issuer: view.issuer,
    client_id: view.client_id,
    token_endpoint_auth_method: view.token_endpoint_auth_method,
    token_endpoint_auth_signing_alg: view.token_endpoint_auth_signing_alg,
    scopes: [...view.scopes].sort(byCodeUnit),
    endpoints:
      view.endpoints === null
        ? null
        : {
            authorization: view.endpoints.authorization,
            token: view.endpoints.token,
            jwks: view.endpoints.jwks,
            userinfo: view.endpoints.userinfo,
            iss_parameter_supported: view.endpoints.issParameterSupported,
          },
    response_mode: view.responseMode,
    id_token_signing_algorithms: [...view.idTokenSigningAlgorithms].sort(
      byCodeUnit
    ),
    fetch_userinfo: view.fetchUserinfo,
  };
}

/**
 * A provider of a file or of the state, as the plan compares it.
 * `uploadedIcon` says the realm's provider has an icon an admin uploaded,
 * which an entry that names no icon keeps.
 *
 * @throws {Error} for an entry whose settings the client refuses: the plan
 *   checks a file's before, and the state holds none
 */
export function storedIdentityProviderOf(
  entry: RealmFileIdentityProvider,
  uploadedIcon: boolean
): StoredIdentityProvider {
  const check = settingsOfEntry(entry);
  if (!check.ok) {
    throw new Error(
      `The identity provider ${entry.alias} has settings the client refuses: ${check.problems
        .map(({ pointer }) => pointer)
        .join(', ')}`
    );
  }
  return {
    alias: entry.alias,
    display_name: entry.display_name,
    icon: entry.icon ?? (uploadedIcon ? UPLOADED_ICON : null),
    order: entry.order ?? 0,
    hidden: entry.hidden ?? false,
    enabled: entry.enabled ?? true,
    marks_verified: entry.marks_verified ?? true,
    ...settingsMembers(check.settings),
  };
}

/** A stored provider as a file lists it, without its mappers: every member with a value. */
export function realmFileIdentityProviderOf(
  stored: StoredIdentityProvider
): RealmFileIdentityProvider {
  const {
    icon,
    token_endpoint_auth_signing_alg: signingAlg,
    endpoints,
    ...rest
  } = stored;
  return {
    ...rest,
    scopes: [...stored.scopes],
    id_token_signing_algorithms: [...stored.id_token_signing_algorithms],
    ...(icon === null || icon === UPLOADED_ICON
      ? {}
      : { icon: icon as RealmFileIdentityProvider['icon'] }),
    ...(signingAlg === null
      ? {}
      : { token_endpoint_auth_signing_alg: signingAlg }),
    ...(endpoints === null
      ? {}
      : {
          endpoints: {
            authorization: endpoints.authorization,
            token: endpoints.token,
            jwks: endpoints.jwks,
            ...(endpoints.userinfo === null
              ? {}
              : { userinfo: endpoints.userinfo }),
            iss_parameter_supported: endpoints.iss_parameter_supported,
          },
        }),
  };
}

/**
 * A mapper's definition in the mapper language's canonical form, or a copy of
 * it as it is when the language refuses it: a row an earlier release wrote may
 * fail today's check, and then compares unequal to any file's.
 */
export function canonicalProviderMapper(
  mapper: StoredProviderMapper
): StoredProviderMapper {
  const check = checkUpstreamClaimMapper(mapper.definition);
  return {
    name: mapper.name,
    definition: check.ok ? check.mapper : structuredClone(mapper.definition),
  };
}

const mappersOf = (entry: RealmFileIdentityProvider): StoredProviderMapper[] =>
  (entry.mappers ?? []).map(canonicalProviderMapper);

/** The endpoints a stored provider trusts, as the client's rules read them. */
const trustOf = (stored: StoredIdentityProvider) =>
  upstreamOidcTrust({ issuer: stored.issuer, endpoints: stored.endpoints });

/** Whether `after` trusts another provider than `before`: every link to it would end. */
export const trustChanges = (
  before: StoredIdentityProvider,
  after: StoredIdentityProvider
): boolean => !sameUpstreamOidcTrust(trustOf(before), trustOf(after));

/** Whether a provider authenticates with a client secret. */
const sendsSecret = (stored: StoredIdentityProvider): boolean =>
  stored.token_endpoint_auth_method !== 'private_key_jwt';

const destinationOf = (stored: StoredIdentityProvider): string =>
  upstreamClientSecretDestination({
    issuer: stored.issuer,
    ...(stored.endpoints === null ? {} : { endpoints: stored.endpoints }),
  });

/** Whether `after` sends a client secret the realm does not hold for it. */
function lacksSecret(
  current: ImportIdentityProvider | undefined,
  before: StoredIdentityProvider | undefined,
  after: StoredIdentityProvider
): boolean {
  if (!sendsSecret(after)) return false;
  return (
    current === undefined ||
    before === undefined ||
    !current.clientSecretSet ||
    destinationOf(before) !== destinationOf(after)
  );
}

/** Which way a change of a member of a provider moves. */
function directionOf(
  member: IdentityProviderChangeMember,
  after: StoredIdentityProvider
): ChangeDirection {
  switch (member) {
    case 'display_name':
    case 'icon':
    case 'order':
    case 'hidden':
      return 'neutral';
    case 'enabled':
      return after.enabled ? 'loosening' : 'tightening';
    case 'marks_verified':
      return after.marks_verified ? 'loosening' : 'tightening';
    default:
      // Who answers for the people who sign in, and how: never known here.
      return 'loosening';
  }
}

/** A security change of a provider, as the provider operations declare it. */
const securityChange = (
  draft: Pick<
    ImportChangeDraft,
    'key' | 'path' | 'op' | 'before' | 'after' | 'direction'
  >,
  flags: Partial<
    Pick<ImportChangeDraft, 'environmentBound' | 'needsSecret'>
  > = {}
): ImportChangeDraft => ({
  ...draft,
  class: 'security',
  effects: ['credential-path'],
  secret: false,
  environmentBound: flags.environmentBound ?? false,
  needsSecret: flags.needsSecret ?? false,
});

/**
 * The changes of one provider both hold, member by member, in
 * {@link IDENTITY_PROVIDER_CHANGE_MEMBERS}' order; `needsSecret` says the
 * realm holds no client secret for it as it will be.
 */
export function identityProviderUpdateDrafts(
  before: StoredIdentityProvider,
  after: StoredIdentityProvider,
  needsSecret: boolean
): ImportChangeDraft[] {
  return IDENTITY_PROVIDER_CHANGE_MEMBERS.filter(
    (member) => !isDeepStrictEqual(before[member], after[member])
  ).map((member) =>
    securityChange(
      {
        key: before.alias,
        path: member,
        op: 'update',
        before: before[member],
        after: after[member],
        direction: directionOf(member, after),
      },
      {
        environmentBound: ENVIRONMENT_MEMBERS.has(member),
        needsSecret: needsSecret && SECRET_MEMBERS.has(member),
      }
    )
  );
}

/** A change of one mapper of the provider `alias`: created, deleted, or its definition replaced. */
const mapperChange = (
  alias: string,
  before: StoredProviderMapper | null,
  after: StoredProviderMapper | null
): ImportChangeDraft =>
  securityChange({
    key: alias,
    path: `${MAPPER_PATH_PREFIX}${(after ?? before)?.name ?? ''}`,
    op: before === null ? 'create' : after === null ? 'delete' : 'update',
    before,
    after,
    // What an attribute means is the realm's: never known here.
    direction: 'loosening',
  });

/**
 * The changes that make a provider's mappers `after`, in the order they are
 * made: those removed, those changed, those added. A mapper's place is when it
 * was added, so the mappers kept are those that stand in the file's order from
 * the first on; one after them is removed and added again.
 */
export function providerMapperDrafts(
  alias: string,
  before: readonly StoredProviderMapper[],
  after: readonly StoredProviderMapper[]
): ImportChangeDraft[] {
  const wanted = new Set(after.map(({ name }) => name));
  const left = before.filter(({ name }) => wanted.has(name));
  const kept = new Map<string, StoredProviderMapper>();
  for (const [index, mapper] of left.entries()) {
    if (after[index]?.name !== mapper.name) break;
    kept.set(mapper.name, mapper);
  }
  return [
    ...before
      .filter(({ name }) => !kept.has(name))
      .map((mapper) => mapperChange(alias, mapper, null)),
    ...after.flatMap((mapper) => {
      const was = kept.get(mapper.name);
      return was === undefined ||
        isDeepStrictEqual(was.definition, mapper.definition)
        ? []
        : [mapperChange(alias, was, mapper)];
    }),
    ...after
      .filter(({ name }) => !kept.has(name))
      .map((mapper) => mapperChange(alias, null, mapper)),
  ];
}

/** The names of the realm's profile fields once the file's policies are applied. */
function profileFieldsAfter(
  state: ImportState,
  file: RealmFile
): ReadonlySet<string> {
  const policies = (file.policies ?? state.policies) as {
    readonly userProfile?: {
      readonly fields?: readonly { readonly name: string }[];
    };
  };
  return new Set((policies.userProfile?.fields ?? []).map(({ name }) => name));
}

/** The name of the client secret of a provider, as `secretsToSet` gives it. */
export const providerSecretPath = (alias: string): string =>
  `identityProviders.${alias}.client_secret`;

/** Every reason an entry of the file cannot be planned, whatever the realm holds of it. */
function entryIssues(
  { state }: ImportSectionContext,
  entry: RealmFileIdentityProvider,
  at: string
): ImportPlanIssue[] {
  const unmanaged = state.unmanagedIdentityProviders.get(entry.alias);
  if (unmanaged !== undefined) {
    return [
      {
        pointer: `${at}/alias`,
        message: `names an identity provider of the realm that no realm file describes (${unmanaged}): set its settings again with upstreamProviders.update first`,
      },
    ];
  }
  const issues: ImportPlanIssue[] = [];
  const name = providerNameSchema.safeParse(entry.display_name);
  if (!name.success) {
    issues.push({
      pointer: `${at}/display_name`,
      message: name.error.issues.map(({ message }) => message).join('; '),
    });
  }
  const check = settingsOfEntry(entry, at);
  if (!check.ok) issues.push(...check.problems);
  return issues;
}

/** The mappers the import writes that name an attribute the realm will not hold. */
function attributeIssues(
  drafts: readonly ImportChangeDraft[],
  entry: RealmFileIdentityProvider,
  profileFields: ReadonlySet<string>,
  at: string
): ImportPlanIssue[] {
  return drafts.flatMap(({ after }) => {
    if (after === null) return [];
    const { name, definition } = after as StoredProviderMapper;
    const check = checkUpstreamClaimMapper(definition, { profileFields });
    if (check.ok) return [];
    const index = (entry.mappers ?? []).findIndex(
      (mapper) => mapper.name === name
    );
    return check.problems.map((problem) => ({
      pointer: [
        `${at}/mappers/${index}/definition`,
        ...problem.path.map(String),
      ].join('/'),
      message:
        problem.code === 'unknown_attribute'
          ? "names no field of the realm's user profile schema once the import is applied: add it to policies.userProfile.fields, or name another"
          : problem.message,
    }));
  });
}

/**
 * The generic providers of the realm that the file's `identityProviders`
 * leaves out, each a value of the realm's environment as a whole. Never one
 * whose stored settings this release cannot read.
 */
function providersOnlyInRealm({
  state,
  file,
}: Pick<ImportSectionContext, 'state' | 'file'>): RealmOnlyItem[] {
  if (file.identityProviders === undefined) return [];
  return realmOnlyItems(
    state.identityProviders.map(({ entry }) => entry),
    file.identityProviders,
    (entry) => entry.alias,
    () => true
  );
}

function diffIdentityProviders(
  context: ImportSectionContext
): ImportSectionDiff {
  const { state, file, prune } = context;
  if (file.identityProviders === undefined) return { changes: [] };
  const issues: ImportPlanIssue[] = [];
  const pointers = new Map<string, string>();
  file.identityProviders.forEach((entry, index) => {
    const at = `/identityProviders/${index}`;
    pointers.set(entry.alias, at);
    issues.push(...entryIssues(context, entry, at));
  });
  if (issues.length > 0) throw new ImportPlanError(issues);

  const current = new Map(
    state.identityProviders.map((held) => [held.entry.alias, held] as const)
  );
  const wanted = new Map(
    file.identityProviders.map((entry) => [entry.alias, entry] as const)
  );
  const total = prune
    ? wanted.size
    : new Set([...current.keys(), ...wanted.keys()]).size;
  const unmanaged = state.unmanagedIdentityProviders.size;
  if (total + unmanaged > MAX_GENERIC_PROVIDERS) {
    throw new ImportPlanError([
      {
        pointer: '/identityProviders',
        message: `the realm would hold ${total + unmanaged} generic providers once the import is applied, more than the ${MAX_GENERIC_PROVIDERS} one holds`,
      },
    ]);
  }

  const profileFields = profileFieldsAfter(state, file);
  const changes: ImportChangeDraft[] = [];
  const secretsToSet: string[] = [];
  const warnings: string[] = [];
  const keys = [
    ...wanted.keys(),
    ...(prune ? providersOnlyInRealm(context).map(({ key }) => key) : []),
  ].sort(byCodeUnit);
  for (const alias of keys) {
    const held = current.get(alias);
    const entry = wanted.get(alias);
    const before =
      held === undefined
        ? undefined
        : storedIdentityProviderOf(held.entry, held.uploadedIcon);
    if (entry === undefined) {
      if (held === undefined || before === undefined) continue;
      changes.push(
        securityChange(
          {
            key: alias,
            path: '',
            op: 'delete',
            before,
            after: null,
            direction: 'tightening',
          },
          { environmentBound: true }
        )
      );
      if (held.linkedCredentials > 0) {
        warnings.push(
          `deleting the identity provider ${alias} unlinks every account linked to it (${held.linkedCredentials}): none of them signs in through it any more`
        );
      }
      continue;
    }
    const at = pointers.get(alias) ?? '/identityProviders';
    const after = storedIdentityProviderOf(entry, held?.uploadedIcon ?? false);
    const needsSecret = lacksSecret(held, before, after);
    if (needsSecret) secretsToSet.push(providerSecretPath(alias));
    if (before === undefined) {
      changes.push(
        securityChange(
          {
            key: alias,
            path: '',
            op: 'create',
            before: null,
            after,
            direction: 'loosening',
          },
          { environmentBound: true, needsSecret }
        )
      );
    } else {
      if (trustChanges(before, after) && (held?.linkedCredentials ?? 0) > 0) {
        issues.push({
          pointer:
            before.issuer === after.issuer ? `${at}/endpoints` : `${at}/issuer`,
          message: `the provider has linked accounts (${held?.linkedCredentials}), and an import unlinks none: change its issuer, its key set or token endpoint, or how its endpoints are set with upstreamProviders.update and unlinkCredentials, or keep them as they are`,
        });
      }
      changes.push(...identityProviderUpdateDrafts(before, after, needsSecret));
    }
    const mappers = providerMapperDrafts(
      alias,
      held === undefined ? [] : mappersOf(held.entry),
      mappersOf(entry)
    );
    issues.push(...attributeIssues(mappers, entry, profileFields, at));
    changes.push(...mappers);
  }
  if (issues.length > 0) throw new ImportPlanError(issues);
  return { changes, secretsToSet, warnings };
}

/** Why a change's value describes the environment, a sentence for the plan's reader. */
function environmentReason(change: ImportChangeDraft): string {
  if (change.op === 'create') {
    return `adds the identity provider ${change.key}, whose issuer, client id and endpoints are the sandbox's`;
  }
  if (change.op === 'delete') {
    return `deletes the identity provider ${change.key}, which the sandbox does not have`;
  }
  return `the ${change.path} of the identity provider ${change.key} is the one of its environment`;
}

/** Each provider created or deleted whole, and each issuer, client id and endpoints that differ. */
function environmentBoundProviders(
  context: ImportSectionContext
): EnvironmentBoundPath[] {
  // What a promotion may withhold is asked of the sandbox's whole file,
  // before anything of it is withheld: a trust that linked accounts keep the
  // import from changing is offered like any other, and refused only when it
  // is selected, by the plan.
  const unlinked: ImportSectionContext = {
    ...context,
    state: {
      ...context.state,
      identityProviders: context.state.identityProviders.map((held) => ({
        ...held,
        linkedCredentials: 0,
      })),
    },
  };
  return diffIdentityProviders(unlinked)
    .changes.filter((change) => change.environmentBound && change.key !== null)
    .map((change) => ({
      path: promotionPath(
        'identityProviders',
        change.key as string,
        ...(change.path === '' ? [] : [change.path])
      ),
      reason: environmentReason(change),
    }));
}

/**
 * The file's providers with each withheld path as the realm holds it: a
 * provider the realm lacks is left out, one only the realm holds is kept, and
 * a withheld member takes the realm's value.
 */
function withheldProviders(
  { state, file }: ImportSectionContext,
  withheld: ReadonlySet<string>
): RealmFileIdentityProvider[] | undefined {
  if (file.identityProviders === undefined) return undefined;
  const held = new Map(
    state.identityProviders.map(({ entry }) => [entry.alias, entry] as const)
  );
  const entries = new Map(
    file.identityProviders.map(
      (entry) => [entry.alias, structuredClone(entry)] as const
    )
  );
  for (const path of withheld) {
    const [section, alias, member, ...rest] = promotionPathSegments(path) ?? [];
    if (
      section !== 'identityProviders' ||
      alias === undefined ||
      rest.length > 0
    )
      continue;
    const realm = held.get(alias);
    if (member === undefined) {
      if (realm === undefined) entries.delete(alias);
      else entries.set(alias, structuredClone(realm));
      continue;
    }
    const entry = entries.get(alias);
    if (
      entry === undefined ||
      realm === undefined ||
      !ENVIRONMENT_MEMBERS.has(member)
    )
      continue;
    const next: Record<string, unknown> = { ...entry };
    const value = realm[member as 'issuer' | 'client_id' | 'endpoints'];
    if (value === undefined) delete next[member];
    else next[member] = structuredClone(value);
    entries.set(alias, next as unknown as RealmFileIdentityProvider);
  }
  return [...entries.values()];
}

/** The `identityProviders` section. */
export const IDENTITY_PROVIDERS_SECTION = defineSection({
  name: 'identityProviders',
  schema: () => realmFileIdentityProviderSchema,
  naturalKey: 'alias',
  diff: diffIdentityProviders,
  onlyInRealm: providersOnlyInRealm,
  export: (state) =>
    state.identityProviders
      .map(({ entry }) => structuredClone(entry))
      .sort((a, b) => byCodeUnit(a.alias, b.alias)),
  // As the operations need them: a mapper's change has a permission of its own.
  permissionsFor: (change) => [
    change.path.startsWith(MAPPER_PATH_PREFIX)
      ? 'upstreamProviders.mappers.security'
      : 'upstreamProviders.security',
  ],
  environmentBound: environmentBoundProviders,
  withhold: withheldProviders,
});
