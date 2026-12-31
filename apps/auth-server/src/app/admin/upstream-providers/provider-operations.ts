import type {
  RealmAuthMethodPlugin,
  RealmUpstreamProvider,
} from '@qauth-labs/fastify-plugin-db';
import { isEgressError } from '@qauth-labs/fastify-plugin-egress';
import {
  type DescribedAuthMethodPlugin,
  UPSTREAM_OIDC_PURPOSES,
  UPSTREAM_OIDC_TYPE_PATTERN,
  type UpstreamOidcSettings,
} from '@qauth-labs/fastify-plugin-federation';
import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import type {
  AdminOperationDefinition,
  ClassifyInput,
  RenderedOperation,
  RenderInput,
} from '../../helpers/admin-operations';
import { UnprocessableContentError } from '../../helpers/api-request-errors';
import { authMethodPluginStateMismatch } from '../../helpers/auth-method-plugins';
import { UPSTREAM_PROVIDER_ENTITY } from './operations';
import {
  type ProviderChangeLines,
  providerOrderLines,
  providerSubjectLines,
} from './provider-lines';
import {
  type AdminUpstreamProvider,
  type AdminUpstreamProviderDetail,
  type AdminUpstreamProviderOidc,
  adminUpstreamProviderVersion,
  genericProviderOf,
  inOrder,
  pluginProviderOf,
  providerOrderVersion,
  type ProviderRealm,
} from './provider-representation';
import {
  applyProviderPatch,
  assertProviderOrder,
  assertProviderUpdate,
  createLinesOf,
  patchLinesOf,
  type ProviderCreateBody,
  type ProviderProblem,
} from './provider-settings';

/**
 * THE UPSTREAM PROVIDER OPERATIONS OF THE ADMIN API (ADR-020 §3, ADR-019
 * Decisions 7 and 12, issue #714): list and read the identity providers of a
 * realm, add a generic OpenID Connect one, change, order, turn on and off,
 * test and remove any. The operations on a provider's claim mappers are in
 * `./operations.ts` (#713).
 *
 * A provider decides which credentials sign an account in, so every write is
 * a security operation with the effect `credential-path`, most of them
 * reserved in `admin-operations-reserved.ts`: each request needs
 * `upstreamProviders.security`, so `qauth:admin:security`, and an approval.
 * `qauth:admin:write` reaches none of them, whatever role holds it.
 *
 * - `upstreamProviders.list`, `.get` and `.test` are reads
 *   (`upstreamProviders.read`). A test reads the stored provider only, so
 *   nobody makes this server call an address no approval put there.
 * - `.create` adds a generic provider. An installed AuthMethod plugin becomes
 *   a provider of the realm when `plugins.update` first configures it (#600):
 *   its config and its secrets are the plugin operations', and its name,
 *   icon, place, verified switch, on and off, and removal are these.
 * - `.update` takes a JSON Merge Patch (`./provider-settings.ts`). With
 *   accounts linked, a change of what the provider trusts is refused unless
 *   the request unlinks them; a new issuer or token endpoint needs the client
 *   secret again.
 * - `.delete` removes the provider with its mappers, its icon and every link
 *   to it, so a later provider of its alias signs none of them in.
 * - `.update`, `.enable`, `.disable` and `.delete` read the provider
 *   (`loadState`): its row version is its `ETag`, which the request names in
 *   `If-Match`, and an approval approves the request against that version
 *   only. `.reorder` reads the whole order, whose version the list gives.
 *
 * A provider of another realm is 404, as one that does not exist.
 */

/** The ids of the upstream provider operations. */
export const UPSTREAM_PROVIDER_OPERATION_IDS = Object.freeze({
  list: 'upstreamProviders.list',
  get: 'upstreamProviders.get',
  create: 'upstreamProviders.create',
  update: 'upstreamProviders.update',
  enable: 'upstreamProviders.enable',
  disable: 'upstreamProviders.disable',
  reorder: 'upstreamProviders.reorder',
  test: 'upstreamProviders.test',
  delete: 'upstreamProviders.delete',
} as const);

/**
 * The most generic providers of a realm. The sign-in page lists 16; the rest
 * are for `qauth_upstream`.
 */
export const MAX_GENERIC_PROVIDERS = 32;

type StateServer = Pick<
  FastifyInstance,
  'repositories' | 'authMethodPluginDescriptions'
>;
type Transaction = Parameters<
  FastifyInstance['repositories']['realmUpstreamProviders']['listByRealm']
>[1];

/** The realm whose providers are read: its id, and the issuer their URLs stand on. */
export interface ProviderRealmRef extends ProviderRealm {
  readonly id: string;
}

/** A provider with the row that holds it. */
export type StoredProvider =
  | {
      readonly kind: 'oidc';
      readonly row: RealmUpstreamProvider;
      readonly shown: AdminUpstreamProvider;
    }
  | {
      readonly kind: 'plugin';
      readonly plugin: DescribedAuthMethodPlugin;
      readonly row: RealmAuthMethodPlugin;
      readonly shown: AdminUpstreamProvider;
    };

const genericProvider = (
  realm: ProviderRealmRef,
  row: RealmUpstreamProvider
): StoredProvider => ({
  kind: 'oidc',
  row,
  shown: genericProviderOf(realm, row),
});

/** The provider an installed plugin is in the realm, or `undefined` when the realm holds no state of its. */
function pluginProvider(
  realm: ProviderRealmRef,
  plugin: DescribedAuthMethodPlugin,
  row: RealmAuthMethodPlugin | undefined
): StoredProvider | undefined {
  // A type of the generic client's form is the generic client's alone.
  if (
    row === undefined ||
    UPSTREAM_OIDC_TYPE_PATTERN.test(plugin.type) ||
    authMethodPluginStateMismatch(plugin, row) !== null
  ) {
    return undefined;
  }
  return {
    kind: 'plugin',
    plugin,
    row,
    shown: pluginProviderOf(realm, plugin, row),
  };
}

/** Every provider of the realm, generic ones and plugins, in the realm's order. */
export async function listProviders(
  server: StateServer,
  realm: ProviderRealmRef,
  tx?: Transaction
): Promise<StoredProvider[]> {
  const { installed } = server.authMethodPluginDescriptions;
  const rows = await server.repositories.realmUpstreamProviders.listByRealm(
    realm.id,
    tx
  );
  const states =
    installed.length === 0
      ? []
      : await server.repositories.realmAuthMethodPlugins.listByRealm(
          realm.id,
          tx
        );
  const providers = [
    ...rows.map((row) => genericProvider(realm, row)),
    ...installed.flatMap(
      (plugin) =>
        pluginProvider(
          realm,
          plugin,
          states.find((state) => state.pluginId === plugin.id)
        ) ?? []
    ),
  ];
  const byType = new Map(
    providers.map((provider) => [provider.shown.provider, provider])
  );
  return inOrder(providers.map(({ shown }) => shown)).flatMap(
    ({ provider }) => byType.get(provider) ?? []
  );
}

/**
 * The provider of `type` in the realm, on or off.
 *
 * @throws NotFoundError when the realm has none
 */
export async function findProvider(
  server: StateServer,
  realm: ProviderRealmRef,
  type: string,
  tx?: Transaction
): Promise<StoredProvider> {
  let provider: StoredProvider | undefined;
  if (UPSTREAM_OIDC_TYPE_PATTERN.test(type)) {
    const row = await server.repositories.realmUpstreamProviders.find(
      realm.id,
      type,
      tx
    );
    provider = row === undefined ? undefined : genericProvider(realm, row);
  } else {
    const plugin = server.authMethodPluginDescriptions.installed.find(
      (installed) => installed.type === type
    );
    provider =
      plugin === undefined
        ? undefined
        : pluginProvider(
            realm,
            plugin,
            await server.repositories.realmAuthMethodPlugins.find(
              realm.id,
              plugin.id,
              tx
            )
          );
  }
  if (provider === undefined)
    throw new NotFoundError(UPSTREAM_PROVIDER_ENTITY, type);
  return provider;
}

/** `provider` with how many accounts are linked to it. */
export async function providerDetail(
  server: StateServer,
  realmId: string,
  provider: StoredProvider,
  tx?: Transaction
): Promise<AdminUpstreamProviderDetail> {
  return {
    ...provider.shown,
    linkedCredentials:
      await server.repositories.realmUpstreamProviders.countLinks(
        realmId,
        provider.shown.provider,
        tx
      ),
  };
}

/** The message of a provider address the egress client refused. */
const ADDRESS_REFUSED_MESSAGE =
  'An address of the upstream provider was refused.';

/** The addresses of `settings` this server calls or sends a browser to, by their place in the body. */
function addressesOf(
  settings: UpstreamOidcSettings
): [string, string, string][] {
  const { endpoints } = settings;
  if (endpoints === undefined) {
    return [
      ['/oidc/issuer', settings.issuer, UPSTREAM_OIDC_PURPOSES.discovery],
    ];
  }
  return [
    [
      '/oidc/endpoints/authorization',
      endpoints.authorization,
      UPSTREAM_OIDC_PURPOSES.authorization,
    ],
    ['/oidc/endpoints/token', endpoints.token, UPSTREAM_OIDC_PURPOSES.token],
    ['/oidc/endpoints/jwks', endpoints.jwks, UPSTREAM_OIDC_PURPOSES.jwks],
    ...(endpoints.userinfo === undefined
      ? []
      : ([
          [
            '/oidc/endpoints/userinfo',
            endpoints.userinfo,
            UPSTREAM_OIDC_PURPOSES.userinfo,
          ],
        ] as [string, string, string][])),
  ];
}

/** The addresses a provider had, which a change need not check again. */
function addressesBefore(
  before: AdminUpstreamProviderOidc | null
): ReadonlySet<string> {
  if (before === null) return new Set();
  const { endpoints } = before;
  return new Set(
    endpoints === null
      ? [before.issuer]
      : [
          endpoints.authorization,
          endpoints.token,
          endpoints.jwks,
          endpoints.userinfo ?? '',
        ]
  );
}

/**
 * Check each address `settings` sets anew as a destination an admin of
 * `realmName` names, through the egress client (ADR-019 Decision 8): `https`,
 * and a host whose every address is public, unless the deployment's allowlist
 * opens it for the realm. Nothing is sent, and the client checks again at
 * every call.
 *
 * @throws UnprocessableContentError naming each address it refuses
 */
export async function assertProviderAddresses(
  server: Pick<FastifyInstance, 'egress'>,
  settings: UpstreamOidcSettings,
  before: AdminUpstreamProviderOidc | null,
  realmName: string
): Promise<void> {
  const known = addressesBefore(before);
  const problems: ProviderProblem[] = [];
  for (const [pointer, url, purpose] of addressesOf(settings)) {
    if (known.has(url)) continue;
    try {
      await server.egress.validateDestination(url, {
        purpose,
        source: 'admin',
        realm: realmName,
      });
    } catch (error) {
      if (!isEgressError(error)) throw error;
      // As for a webhook: whether the name did not resolve or resolved to a
      // private address stays in the server's log, since this is asked
      // before anyone approves the address.
      problems.push({
        pointer,
        message: `${pointer.slice(pointer.lastIndexOf('/') + 1)} must name a host that resolves, and only to public addresses, unless the deployment egress allowlist opens it for this realm`,
      });
    }
  }
  if (problems.length > 0)
    throw new UnprocessableContentError(problems, ADDRESS_REFUSED_MESSAGE);
}

/** The realm the authority stage resolved, read off the pipeline's state. */
function pipelineRealm(request: FastifyRequest, operationId: string) {
  // Not through the pipeline module, which imports the registry.
  const caller = request.adminPipeline?.authority;
  if (caller === undefined) {
    throw new Error(
      `${operationId} reads its provider only behind the admin pipeline`
    );
  }
  return caller.targetRealm;
}

/** The provider the request's path names, in the caller's realm, with its links. */
async function providerOfRequest(
  request: FastifyRequest,
  input: ClassifyInput,
  operationId: string
): Promise<AdminUpstreamProviderDetail> {
  const realm = pipelineRealm(request, operationId);
  const { provider } = (input.params ?? {}) as { provider?: unknown };
  if (typeof provider !== 'string') {
    throw new NotFoundError(UPSTREAM_PROVIDER_ENTITY, String(provider));
  }
  // Inside a handler, the
  // read takes the handler's transaction (#887).
  const tx = request.adminPipeline?.transaction;
  return providerDetail(
    request.server,
    realm.id,
    await findProvider(request.server, realm, provider, tx),
    tx
  );
}

/**
 * The update's `loadState`: the provider the path names, once the patch is
 * checked against it. One it refuses is 422 and is never filed.
 */
async function loadUpdateState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<AdminUpstreamProviderDetail> {
  const state = await providerOfRequest(
    request,
    input,
    UPSTREAM_PROVIDER_OPERATION_IDS.update
  );
  const { settings } = assertProviderUpdate(state, input.body);
  if (settings !== undefined) {
    await assertProviderAddresses(
      request.server,
      settings,
      state.oidc,
      pipelineRealm(request, UPSTREAM_PROVIDER_OPERATION_IDS.update).name
    );
  }
  return state;
}

/**
 * Refuse to turn on a generic provider that could sign nobody in.
 *
 * @throws UnprocessableContentError
 */
export function assertProviderCanBeEnabled(state: AdminUpstreamProvider): void {
  if (state.kind === 'plugin') return;
  const problem =
    state.oidc === null
      ? 'the stored settings of the provider cannot be read: set them again first'
      : state.oidc.token_endpoint_auth_method === 'private_key_jwt'
        ? 'nothing makes the signing key of private_key_jwt yet: authenticate with a client secret'
        : !state.oidc.clientSecretSet
          ? 'the provider has no client secret: set it first'
          : undefined;
  if (problem !== undefined) {
    throw new UnprocessableContentError(
      [{ pointer: '', message: problem }],
      'The upstream provider cannot be turned on.'
    );
  }
}

async function loadEnableState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<AdminUpstreamProviderDetail> {
  const state = await providerOfRequest(
    request,
    input,
    UPSTREAM_PROVIDER_OPERATION_IDS.enable
  );
  assertProviderCanBeEnabled(state);
  return state;
}

/** The reorder's `loadState`: every provider of the realm in its order, once the new one names each. */
async function loadOrderState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<AdminUpstreamProvider[]> {
  const realm = pipelineRealm(request, UPSTREAM_PROVIDER_OPERATION_IDS.reorder);
  const state = (
    await listProviders(
      request.server,
      realm,
      request.adminPipeline?.transaction
    )
  ).map(({ shown }) => shown);
  assertProviderOrder(state, input.body);
  return state;
}

const providerStateVersion = (state: unknown): string =>
  adminUpstreamProviderVersion(state as AdminUpstreamProvider);

const orderStateVersion = (state: unknown): string =>
  providerOrderVersion(state as readonly AdminUpstreamProvider[]);

/** The provider a request was filed against. */
function stateOf(
  input: RenderInput,
  what: string
): AdminUpstreamProviderDetail {
  const state = input.state as AdminUpstreamProviderDetail | undefined;
  if (state === undefined) {
    throw new Error(
      `${what} is shown against the provider it was filed against`
    );
  }
  return state;
}

/**
 * The lines of a change, or an error: the body schema refuses a creation that
 * cannot be shown in full, and the state check an update, before either is
 * filed, so a renderer meets none.
 */
function shownLines(lines: ProviderChangeLines): ProviderChangeLines['fields'] {
  if (lines.problems.length > 0) {
    throw new Error(lines.problems.map(({ message }) => message).join('; '));
  }
  return lines.fields;
}

function renderCreate(input: RenderInput): RenderedOperation {
  return {
    title:
      'Add an identity provider: people can sign in to the realm through it',
    fields: [
      {
        label: 'effect',
        value:
          'Whoever answers at these addresses decides who signs in through the provider. A sign-in through it opens a new account, or joins the account of a person who proves that they hold it.',
      },
      ...shownLines(createLinesOf(input.body as ProviderCreateBody)),
    ],
  };
}

function renderUpdate(input: RenderInput): RenderedOperation {
  const state = stateOf(input, 'A provider update');
  const { update } = applyProviderPatch(state, input.body);
  return {
    title: update.trustChanges
      ? 'Change an identity provider, and whom it trusts to say who a person is'
      : 'Change an identity provider',
    fields: [
      { label: 'provider', value: `${state.provider} (${state.displayName})` },
      ...shownLines(patchLinesOf(state, update)),
    ],
  };
}

/** How many accounts a change unlinks: the links there are when it runs, not when it was filed. */
const unlinkedText = (count: number): string =>
  `every account linked to it when this runs (${count} now)`;

/** `count` accounts, as a line says it. */
const accounts = (count: number): string =>
  count === 1 ? '1 account' : `${count} accounts`;

function renderEnable(input: RenderInput): RenderedOperation {
  const state = stateOf(input, 'An enable');
  return {
    title: 'Turn on an identity provider',
    fields: [
      ...providerSubjectLines(state),
      { label: 'enabled', value: 'yes', before: state.enabled ? 'yes' : 'no' },
      {
        label: 'effect',
        value: `People can sign in through the provider, the ${accounts(state.linkedCredentials)} linked to it included.`,
      },
    ],
  };
}

function renderDisable(input: RenderInput): RenderedOperation {
  const state = stateOf(input, 'A disable');
  return {
    title: 'Turn off an identity provider',
    fields: [
      ...providerSubjectLines(state),
      { label: 'enabled', value: 'no', before: state.enabled ? 'yes' : 'no' },
      {
        label: 'effect',
        value: `Nobody signs in through the provider until it is turned on again, but for a sign-in it already proved, which goes on. The ${accounts(state.linkedCredentials)} linked to it stay linked, and sessions already open stay open.`,
      },
    ],
  };
}

function renderDelete(input: RenderInput): RenderedOperation {
  const state = stateOf(input, 'A deletion');
  return {
    title: 'Remove an identity provider, and every link to it',
    fields: [
      ...providerSubjectLines(state),
      {
        label: 'accounts unlinked',
        value: unlinkedText(state.linkedCredentials),
      },
      {
        label: 'effect',
        value:
          'The provider goes with its settings, its client secret, its claim mappers and its icon. Every account linked to it loses that link: one with no other way to sign in cannot sign in until an admin sends it a link. The values it stored on accounts and the sessions already open stay.',
      },
    ],
  };
}

function renderReorder(input: RenderInput): RenderedOperation {
  const state = input.state as readonly AdminUpstreamProvider[] | undefined;
  if (state === undefined)
    throw new Error('An order is shown against the one it replaces');
  return {
    title: 'Change the order of the identity providers on the sign-in page',
    fields: providerOrderLines(
      state,
      (input.body as { providers: string[] }).providers
    ),
  };
}

const READ = {
  class: 'read',
  effects: [],
  permissions: ['upstreamProviders.read'],
} as const;
const SECURITY = {
  class: 'security',
  effects: ['credential-path'],
  permissions: ['upstreamProviders.security'],
} as const;

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const UPSTREAM_PROVIDER_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: UPSTREAM_PROVIDER_OPERATION_IDS.list,
      ...READ,
      description:
        'List the upstream identity providers of the realm, generic ones and configured plugins, in the order the sign-in page shows them, one page at a time.',
    },
    {
      id: UPSTREAM_PROVIDER_OPERATION_IDS.get,
      ...READ,
      description:
        'Read an upstream identity provider of the realm: its settings, whether its client secret is set, how many accounts are linked to it, its redirect URI and its ETag.',
    },
    {
      id: UPSTREAM_PROVIDER_OPERATION_IDS.test,
      ...READ,
      description:
        'Test an upstream OpenID Connect provider of the realm: read its discovery document through the egress client and report what fails. It signs nobody in and sends no secret.',
    },
    {
      id: UPSTREAM_PROVIDER_OPERATION_IDS.create,
      ...SECURITY,
      changes: 'upstream_provider',
      description:
        'Add an upstream OpenID Connect provider to the realm, its client secret sealed: people can sign in through it.',
      secretMembers: ['/clientSecret'],
      render: renderCreate,
    },
    {
      id: UPSTREAM_PROVIDER_OPERATION_IDS.update,
      ...SECURITY,
      changes: 'upstream_provider',
      description:
        'Change an upstream identity provider with a JSON Merge Patch against the version it names. A change of what it trusts unlinks every account linked to it, and is refused unless the request says so.',
      secretMembers: ['/clientSecret'],
      loadState: loadUpdateState,
      stateVersion: providerStateVersion,
      render: renderUpdate,
    } as AdminOperationDefinition,
    {
      id: UPSTREAM_PROVIDER_OPERATION_IDS.enable,
      ...SECURITY,
      changes: 'upstream_provider',
      description:
        'Turn on an upstream identity provider against the version it names.',
      loadState: loadEnableState,
      stateVersion: providerStateVersion,
      render: renderEnable,
    } as AdminOperationDefinition,
    {
      id: UPSTREAM_PROVIDER_OPERATION_IDS.disable,
      ...SECURITY,
      changes: 'upstream_provider',
      description:
        'Turn off an upstream identity provider against the version it names: nobody signs in through it, and its links stay.',
      loadState: (request: FastifyRequest, input: ClassifyInput) =>
        providerOfRequest(
          request,
          input,
          UPSTREAM_PROVIDER_OPERATION_IDS.disable
        ),
      stateVersion: providerStateVersion,
      render: renderDisable,
    } as AdminOperationDefinition,
    {
      id: UPSTREAM_PROVIDER_OPERATION_IDS.reorder,
      ...SECURITY,
      changes: 'upstream_provider',
      description:
        'Set the order of all the upstream identity providers of the realm, against the order it names.',
      loadState: loadOrderState,
      stateVersion: orderStateVersion,
      render: renderReorder,
    } as AdminOperationDefinition,
    {
      id: UPSTREAM_PROVIDER_OPERATION_IDS.delete,
      ...SECURITY,
      changes: 'upstream_provider',
      // It ends the links of admins too, which no other operation removes.
      selfProtecting: true,
      description:
        'Remove an upstream identity provider against the version it names, with its claim mappers, its icon and every account link to it.',
      loadState: (request: FastifyRequest, input: ClassifyInput) =>
        providerOfRequest(
          request,
          input,
          UPSTREAM_PROVIDER_OPERATION_IDS.delete
        ),
      stateVersion: providerStateVersion,
      render: renderDelete,
    } as AdminOperationDefinition,
  ]);
