import type {
  RealmAuthMethodPlugin,
  RealmUpstreamProvider,
  RealmUpstreamProviderSummary,
  UpstreamMapperProvider,
} from '@qauth-labs/fastify-plugin-db';
import {
  type AuthMethod,
  type AuthMethodContext,
  createAuthMethodContext,
  createUpstreamOidcMethod,
  openUpstreamOidcConfig,
  UPSTREAM_OIDC_TYPE_PATTERN,
  upstreamClientSecretMissing,
} from '@qauth-labs/fastify-plugin-federation';
import type {
  UpstreamProviderDirectory,
  UpstreamProviderEntry,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import {
  AUTH_METHOD_PLUGIN_SIGNER_CALLER,
  authMethodPluginContext,
  type AuthMethodPluginRuntime,
  authMethodPluginStateMismatch,
  enabledAuthMethodPluginState,
} from './auth-method-plugins';
import { realmIssuer } from './realm-url';
import { requestRealm } from './request-realm';
import { signInMethodAllowed, type SignInScope } from './sign-in-policy';
import {
  buttonName,
  compareUpstreamProviders,
  showable,
  type UpstreamProviderPlace,
} from './upstream-provider-display';
import {
  type UpstreamProviderIconColumns,
  upstreamProviderIconUrl,
} from './upstream-provider-icons';
import {
  pluginProviderTrustOf,
  upstreamProviderTrustOf,
} from './upstream-provider-trust';

/**
 * THE REALM'S UPSTREAM IDENTITY PROVIDERS (#639): who a person may sign in
 * through, as the `upstream` step lists them and the routing parameter
 * (`qauth_upstream`) names them.
 *
 * - A generic OpenID Connect provider (#601) is a row of
 *   `realm_upstream_providers`: its `oidc_<alias>` type, the name and order
 *   of its button, whether the sign-in page hides it, whether it is on, and
 *   whether an account it creates counts as verified (`marks_verified`). Its
 *   method is built per type, and its config opened with the signer at each
 *   use, its client secret included.
 * - An AuthMethod plugin (#600) the realm has enabled is a provider too. The
 *   realm's state of it holds the same display settings (#714), and its name
 *   is the plugin's own until an admin sets one.
 *
 * The admin API sets them (#714, `admin/upstream-providers/`). Both kinds
 * stand in one order ({@link compareUpstreamProviders}). A hidden provider is
 * never listed; only the routing parameter reaches it. A provider that is
 * off, or authenticates with a client secret it does not hold yet, is neither
 * listed nor reachable. The account API names providers without reading a
 * config, so it sees only whether one is on ({@link UpstreamProviderCatalog.linkable},
 * {@link UpstreamProviderCatalog.describe}).
 */

/** The most providers the `upstream` step lists: its schema's bound. */
export const MAX_OFFERED_UPSTREAM_PROVIDERS = 16;

/** A provider name the `upstream` step can carry: its schema's pattern. */
const STEP_PROVIDER_PATTERN = /^[a-z][a-z0-9_]{0,62}$/;

/** One provider of a realm: what names it, and what the realm says of it. */
export interface UpstreamProviderDescription {
  /** What the step lists of it. */
  readonly entry: UpstreamProviderEntry;
  /** Its AuthMethod: the generic OpenID Connect client's for its type, or the plugin's. */
  readonly method: AuthMethod;
  /** Whether the sign-in page leaves it out: only the routing parameter reaches it. */
  readonly hidden: boolean;
  /**
   * Whether an account it creates counts as verified, and its verified
   * `email` attribute with it (the per-provider verified switch).
   */
  readonly marksVerified: boolean;
  /**
   * The provider as its claim mappers are stored with it (#713): a generic
   * OpenID Connect provider by its type, a plugin by its id.
   */
  readonly mapperKey: UpstreamMapperProvider;
}

/** One provider of a realm, as the flow starts and completes it. */
export interface RealmUpstreamProviderOf extends UpstreamProviderDescription {
  /**
   * What a link to it stands on as it was read (`upstream-provider-trust.ts`,
   * #714): whoever writes a credential of it checks that it still does.
   */
  readonly trust: string;
  /** Its context for the request's realm: config, egress, signer, logger. */
  context(request: FastifyRequest): Promise<AuthMethodContext>;
}

/** What the catalog reads: the repositories, the plugins, the signer and the egress client. */
export type UpstreamProviderServer = Pick<
  FastifyInstance,
  'repositories' | 'authMethodPlugins' | 'signer' | 'egress'
>;

/** The realm's providers: the listed ones, and any one by its type. */
export interface UpstreamProviderCatalog {
  /** The providers the step lists, in the realm's order ({@link compareUpstreamProviders}). */
  offered(realmId: string): Promise<UpstreamProviderEntry[]>;
  /**
   * The same list by name alone (#1507), for the account API, which offers to
   * link an account at each. It reads no config, which the `api` role's
   * database user may not read, so it also names a provider that signs nobody
   * in yet because QAuth holds nothing to authenticate with: the link then
   * ends at the sign-in, which reaches no such provider.
   */
  linkable(realmId: string): Promise<UpstreamProviderEntry[]>;
  /** The provider of `type`, hidden or not, while it is on; `undefined` otherwise. */
  find(
    realmId: string,
    type: string
  ): Promise<RealmUpstreamProviderOf | undefined>;
  /**
   * {@link find} without the context (#1507): for who names a provider and
   * never speaks to it. It reads no config, which the `api` role's database
   * user may not read.
   */
  describe(
    realmId: string,
    type: string
  ): Promise<UpstreamProviderDescription | undefined>;
}

/**
 * The generic OpenID Connect methods of this process, one per type: a
 * method keeps the provider's discovery document and keys (per realm host
 * and issuer), so one per type serves every realm.
 */
const oidcMethods = new Map<string, AuthMethod>();

/** The generic OpenID Connect method of `type` (`oidc_<alias>`). */
export function upstreamOidcMethod(type: string): AuthMethod {
  let method = oidcMethods.get(type);
  if (method === undefined) {
    // The button's name is the realm's row's, never the method's.
    method = createUpstreamOidcMethod({
      type,
      display: { name: type },
    }) as unknown as AuthMethod;
    oidcMethods.set(type, method);
  }
  return method;
}

/**
 * The routes every generic OpenID Connect provider declares (the callback
 * and its `form_post` bounce), for the family mount under `/upstream/:type`:
 * each request runs the routes of its own provider's method.
 */
export function upstreamOidcRoutes(): AuthMethod['routes'] {
  return createUpstreamOidcMethod({
    type: 'oidc_routes',
    display: { name: 'routes' },
  }).routes as AuthMethod['routes'];
}

/**
 * The context of a generic OpenID Connect provider for the request's realm:
 * its stored config opened with the signer as `api`, as the plugin runtime
 * opens a plugin's secrets (#600), its client secret kept out of the egress
 * labels and the log lines.
 */
async function oidcContext(
  fastify: UpstreamProviderServer,
  request: FastifyRequest,
  method: AuthMethod,
  row: RealmUpstreamProvider
): Promise<AuthMethodContext> {
  const realm = requestRealm(request);
  if (row.realmId !== realm.id) {
    throw new Error('an upstream provider of another realm');
  }
  const config = await openUpstreamOidcConfig(
    fastify.signer,
    {
      realmId: realm.id,
      providerId: row.type,
      caller: AUTH_METHOD_PLUGIN_SIGNER_CALLER,
    },
    row.config
  );
  const secrets = new Map<string, string>();
  const authentication = config.clientAuthentication;
  if ('clientSecret' in authentication) {
    secrets.set(
      'clientAuthentication.clientSecret',
      authentication.clientSecret
    );
  }
  return createAuthMethodContext(method, {
    config,
    secrets,
    // The callback answers on the realm's host, at its root.
    origin: new URL(realmIssuer(realm)).origin,
    realmName: realm.name,
    realmId: realm.id,
    providerId: row.type,
    signerCaller: AUTH_METHOD_PLUGIN_SIGNER_CALLER,
    egress: fastify.egress,
    signer: fastify.signer,
    log: request.log.child({ upstreamProvider: row.type }),
  });
}

/** The AuthMethod plugins this process loaded; none on a process that loads none. */
function installedPlugins(
  fastify: Pick<UpstreamProviderServer, 'authMethodPlugins'>
): AuthMethodPluginRuntime['installed'] {
  return (
    (fastify.authMethodPlugins as AuthMethodPluginRuntime | undefined)
      ?.installed ?? []
  );
}

/** One listed provider, before the realm's issuer makes its icon a URL. */
interface ListedProvider extends UpstreamProviderPlace {
  readonly name: string;
  readonly icon: UpstreamProviderIconColumns;
}

/**
 * The `upstream` step's entries of `listed`. The realm is read only when a
 * provider has an icon, whose URL is on its issuer. A realm served over plain
 * `http` (a development one) shows none: the step takes an `https` URL alone,
 * and an entry it refuses would take the provider off the page.
 */
async function entriesOf(
  fastify: Pick<UpstreamProviderServer, 'repositories'>,
  realmId: string,
  listed: readonly ListedProvider[]
): Promise<UpstreamProviderEntry[]> {
  const withIcon = listed.some(
    ({ icon }) => icon.iconName != null || icon.iconSha256 != null
  );
  const issuer = withIcon
    ? (await fastify.repositories.realms.findById(realmId))?.issuer
    : undefined;
  return listed.map(({ type, name, icon }) => {
    const url = issuer?.startsWith('https://')
      ? upstreamProviderIconUrl(issuer, type, icon)
      : undefined;
    return {
      provider: type,
      name,
      ...(url === undefined ? {} : { icon: url }),
    };
  });
}

/**
 * Whether QAuth holds nothing to authenticate with at a generic provider, so
 * nobody can sign in through it: its client secret is not set, or it is to
 * sign with a key (`private_key_jwt`), which no operation makes yet (#714).
 * The sign-in page lists no such provider, no sign-in reaches it, and it
 * cannot be turned on.
 */
export function upstreamClientCredentialMissing(config: unknown): boolean {
  if (upstreamClientSecretMissing(config)) return true;
  const { clientAuthentication } = (config ?? {}) as {
    readonly clientAuthentication?: { readonly method?: unknown } | null;
  };
  return clientAuthentication?.method === 'private_key_jwt';
}

/** What `row` says of a generic OpenID Connect provider. */
function describeOidc(
  row: RealmUpstreamProviderSummary
): UpstreamProviderDescription {
  return {
    entry: Object.freeze({
      provider: row.type,
      name: buttonName(row.displayName),
    }),
    method: upstreamOidcMethod(row.type),
    hidden: row.hidden,
    marksVerified: row.marksVerified,
    mapperKey: Object.freeze({ providerType: row.type }),
  };
}

/** An AuthMethod plugin the realm has on, and the realm's state of it. */
interface EnabledPlugin {
  readonly plugin: AuthMethodPluginRuntime['installed'][number];
  readonly state: RealmAuthMethodPlugin;
}

/** The AuthMethod plugin of `type`, while the realm has it on; `undefined` otherwise. */
async function enabledPlugin(
  fastify: UpstreamProviderServer,
  realmId: string,
  type: string
): Promise<EnabledPlugin | undefined> {
  if (!STEP_PROVIDER_PATTERN.test(type)) return undefined;
  const plugin = installedPlugins(fastify).find(
    (installed) => installed.type === type
  );
  if (plugin === undefined) return undefined;
  const state = await enabledAuthMethodPluginState(fastify, realmId, plugin);
  return state === undefined ? undefined : { plugin, state };
}

/** What an AuthMethod plugin the realm has on is as a provider. */
function describePlugin({
  plugin,
  state,
}: EnabledPlugin): UpstreamProviderDescription {
  return {
    entry: Object.freeze({
      provider: plugin.type,
      name: buttonName(state.displayName ?? plugin.method.display.name),
    }),
    method: plugin.method,
    hidden: state.hidden,
    // Loose: a row read from before migration 0124 has no such column.
    marksVerified: state.marksVerified ?? true,
    mapperKey: Object.freeze({ pluginId: plugin.id }),
  };
}

/** The icon a row names; none for a summary, which leaves it out. */
const iconOf = (
  row: Partial<UpstreamProviderIconColumns>
): UpstreamProviderIconColumns => ({
  iconName: row.iconName ?? null,
  iconSha256: row.iconSha256 ?? null,
});

/**
 * The providers among `rows` and the realm's plugins that are on, shown and
 * can be named, in the realm's order, as many as the `upstream` step takes.
 */
async function listedProviders(
  fastify: UpstreamProviderServer,
  realmId: string,
  rows: readonly (RealmUpstreamProviderSummary &
    Partial<UpstreamProviderIconColumns>)[]
): Promise<ListedProvider[]> {
  const listed: ListedProvider[] = [];
  for (const row of rows) {
    if (
      !row.enabled ||
      row.hidden ||
      !UPSTREAM_OIDC_TYPE_PATTERN.test(row.type)
    )
      continue;
    const name = buttonName(row.displayName);
    if (showable(name)) {
      listed.push({
        type: row.type,
        name,
        order: row.displayOrder ?? 0,
        icon: iconOf(row),
      });
    }
  }
  for (const plugin of installedPlugins(fastify)) {
    if (
      !STEP_PROVIDER_PATTERN.test(plugin.type) ||
      UPSTREAM_OIDC_TYPE_PATTERN.test(plugin.type)
    ) {
      continue;
    }
    const state = await enabledAuthMethodPluginState(fastify, realmId, plugin);
    if (state === undefined || state.hidden) continue;
    const name = buttonName(state.displayName ?? plugin.method.display.name);
    if (showable(name)) {
      listed.push({
        type: plugin.type,
        name,
        order: state.displayOrder ?? 0,
        icon: iconOf(state),
      });
    }
  }
  return listed
    .sort(compareUpstreamProviders)
    .slice(0, MAX_OFFERED_UPSTREAM_PROVIDERS);
}

/** The realm's upstream providers over the server's repositories and plugins. */
export function upstreamProviderCatalog(
  fastify: UpstreamProviderServer
): UpstreamProviderCatalog {
  return Object.freeze({
    async offered(realmId: string): Promise<UpstreamProviderEntry[]> {
      const rows =
        await fastify.repositories.realmUpstreamProviders.listByRealm(realmId);
      const usable = rows.filter(
        (row) => !upstreamClientCredentialMissing(row.config)
      );
      return entriesOf(
        fastify,
        realmId,
        await listedProviders(fastify, realmId, usable)
      );
    },

    async linkable(realmId: string): Promise<UpstreamProviderEntry[]> {
      const rows =
        await fastify.repositories.realmUpstreamProviders.listSummaries(
          realmId
        );
      const listed = await listedProviders(fastify, realmId, rows);
      return listed.map(({ type, name }) => ({ provider: type, name }));
    },

    async find(
      realmId: string,
      type: string
    ): Promise<RealmUpstreamProviderOf | undefined> {
      if (UPSTREAM_OIDC_TYPE_PATTERN.test(type)) {
        const row = await fastify.repositories.realmUpstreamProviders.find(
          realmId,
          type
        );
        if (
          row === undefined ||
          !row.enabled ||
          upstreamClientCredentialMissing(row.config)
        ) {
          return undefined;
        }
        const described = describeOidc(row);
        return Object.freeze({
          ...described,
          trust: upstreamProviderTrustOf(row),
          context: (request: FastifyRequest) =>
            oidcContext(fastify, request, described.method, row),
        });
      }
      const enabled = await enabledPlugin(fastify, realmId, type);
      if (enabled === undefined) return undefined;
      const { plugin, state } = enabled;
      return Object.freeze({
        ...describePlugin(enabled),
        trust: pluginProviderTrustOf(state),
        context: (request: FastifyRequest) =>
          authMethodPluginContext(fastify, request, plugin.method),
      });
    },

    async describe(
      realmId: string,
      type: string
    ): Promise<UpstreamProviderDescription | undefined> {
      if (UPSTREAM_OIDC_TYPE_PATTERN.test(type)) {
        const row =
          await fastify.repositories.realmUpstreamProviders.findSummary(
            realmId,
            type
          );
        return row === undefined || !row.enabled
          ? undefined
          : Object.freeze(describeOidc(row));
      }
      const enabled = await enabledPlugin(fastify, realmId, type);
      return enabled === undefined
        ? undefined
        : Object.freeze(describePlugin(enabled));
    },
  });
}

/**
 * The name of each upstream provider type the realm knows, as a button shows
 * it, switched on or off, hidden or listed: its generic OpenID Connect
 * providers' display names, read in `tx`, and for the deployment's AuthMethod
 * plugins the name the realm set (#714) or else the one their manifests give
 * (#699, #950). An admin's list of an account's linked
 * accounts names each link's provider by it; a type it does not hold, such
 * as a provider since removed, is left out, and the list shows the type.
 */
export async function upstreamProviderNames(
  fastify: Pick<
    FastifyInstance,
    'repositories' | 'authMethodPluginDescriptions'
  >,
  realmId: string,
  tx?: Parameters<
    FastifyInstance['repositories']['realmUpstreamProviders']['listByRealm']
  >[1]
): Promise<ReadonlyMap<string, string>> {
  const names = new Map<string, string>();
  const { installed } = fastify.authMethodPluginDescriptions;
  const states =
    installed.length === 0
      ? []
      : await fastify.repositories.realmAuthMethodPlugins.listByRealm(
          realmId,
          tx
        );
  for (const plugin of installed) {
    const state = states.find(
      (row) =>
        row.pluginId === plugin.id &&
        authMethodPluginStateMismatch(plugin, row) === null
    );
    const name = buttonName(state?.displayName ?? plugin.displayName);
    if (showable(name)) names.set(plugin.type, name);
  }
  const rows =
    tx === undefined
      ? await fastify.repositories.realmUpstreamProviders.listByRealm(realmId)
      : await fastify.repositories.realmUpstreamProviders.listByRealm(
          realmId,
          tx
        );
  for (const row of rows) {
    const name = buttonName(row.displayName);
    if (showable(name)) names.set(row.type, name);
  }
  return names;
}

/** `entries`, or none while the policy of `scope` allows no upstream sign-in (`signIn.methods`, #1504). */
async function whileUpstreamAllowed(
  fastify: UpstreamProviderServer & Pick<FastifyInstance, 'signInPolicy'>,
  scope: SignInScope,
  entries: UpstreamProviderEntry[]
): Promise<UpstreamProviderEntry[]> {
  if (entries.length === 0) return entries;
  return (await signInMethodAllowed(fastify, scope, 'upstream')) ? entries : [];
}

/**
 * The providers a sign-in's first step lists (#639), as {@link
 * UpstreamProviderCatalog.offered}: none while the realm, or the client the
 * sign-in is to (#1511), does not allow upstream sign-in (`signIn.methods`,
 * #1504). The sign-in engine applies the same rule itself on its own rounds.
 */
export async function offeredUpstreamProviders(
  fastify: UpstreamProviderServer & Pick<FastifyInstance, 'signInPolicy'>,
  scope: Exclude<SignInScope, string>
): Promise<UpstreamProviderEntry[]> {
  return whileUpstreamAllowed(
    fastify,
    scope,
    await upstreamProviderCatalog(fastify).offered(scope.realmId)
  );
}

/**
 * The providers the account API offers to link an account at (#1507), as
 * {@link UpstreamProviderCatalog.linkable}, under the same policy.
 */
export async function linkableUpstreamProviders(
  fastify: UpstreamProviderServer & Pick<FastifyInstance, 'signInPolicy'>,
  realmId: string
): Promise<UpstreamProviderEntry[]> {
  return whileUpstreamAllowed(
    fastify,
    realmId,
    await upstreamProviderCatalog(fastify).linkable(realmId)
  );
}

/**
 * The provider of `type` a sign-in or a link may use now: one the realm has
 * on, while the realm, and the client of `scope` (#1511), allow upstream
 * sign-in (#1504). A provider they do not allow behaves as one that is
 * switched off. {@link
 * UpstreamProviderCatalog.find} still names it, for the lists of what an
 * account has linked.
 */
export async function allowedUpstreamProvider(
  fastify: Pick<FastifyInstance, 'signInPolicy'>,
  catalog: Pick<UpstreamProviderCatalog, 'find'>,
  scope: Exclude<SignInScope, string>,
  type: string
): Promise<RealmUpstreamProviderOf | undefined> {
  const provider = await catalog.find(scope.realmId, type);
  if (provider === undefined) return undefined;
  return (await signInMethodAllowed(fastify, scope, 'upstream'))
    ? provider
    : undefined;
}

/** The sign-in engine's provider directory (#639): the realm's listed providers. */
export function upstreamProviderDirectory(
  fastify: UpstreamProviderServer
): UpstreamProviderDirectory {
  const catalog = upstreamProviderCatalog(fastify);
  const directory: UpstreamProviderDirectory = {
    offered: ({ realmId }) => catalog.offered(realmId),
  };
  return Object.freeze(directory);
}
