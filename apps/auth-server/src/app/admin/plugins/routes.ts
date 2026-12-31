import { isDeepStrictEqual } from 'node:util';

import type {
  RealmAuthMethodPlugin,
  RealmAuthMethodPluginState,
  UpstreamProviderMapperRecord,
} from '@qauth-labs/fastify-plugin-db';
import {
  configMemberAt,
  configSpellsMemberOf,
  type DescribedAuthMethodPlugin,
  withoutConfigMembers,
} from '@qauth-labs/fastify-plugin-federation';
import {
  BadRequestError,
  NotFoundError,
  PreconditionFailedError,
} from '@qauth-labs/shared-errors';
import { boundedRecord } from '@qauth-labs/shared-validation';
import type {
  FastifyInstance,
  FastifyPluginAsync,
  FastifyReply,
  FastifyRequest,
} from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import {
  ifMatchAllows,
  ifMatchHeadersSchema,
} from '../../api-conventions/conditional-requests';
import { pageQuerySchema, pageSchema } from '../../api-conventions/paging';
import {
  type AdminOperation,
  operationSchemaExtensions,
} from '../../helpers/admin-operations';
import { InvalidCursorError } from '../../helpers/api-request-errors';
import {
  AUTH_METHOD_PLUGIN_STATE_MISMATCHES,
  authMethodPluginSecretCipher,
  authMethodPluginStateBinding,
  authMethodPluginStateMismatch,
} from '../../helpers/auth-method-plugins';
import { pathIdSchema } from '../path-id';
import {
  ADMIN_SECURITY_SCHEME,
  type AdminChange,
  adminTransaction,
  recordAdminChange,
  recordUnchanged,
  requestAdminCaller,
} from '../pipeline';
import { openRequestSealedValue } from '../secrets/sealed-values';
import { memberPointer, SEALED_VALUE_SCHEMA } from '../secrets/secret-members';
import { PLUGIN_OPERATION_IDS } from './operations';
import {
  assertionClientOf,
  disabledPluginState,
  enabledPluginState,
  requireValidConfig,
  stateOf,
  storedSecrets,
  versionOf,
} from './state';

/**
 * THE PLUGIN ROUTES OF THE ADMIN API (ADR-019 Decisions 7, 10 and 12, issue
 * #600), under `/admin/v1-rc.0/realms/{realmId}/plugins`:
 *
 * - `GET  …/plugins` lists the installed plugins with the realm's state of
 *   each (`plugins.list`), one page at a time;
 * - `GET  …/plugins/{plugin}` reads one (`plugins.get`), with its `ETag`;
 * - `POST …/plugins/{plugin}/config` replaces its config and sets or clears
 *   its secret members (`plugins.update`), naming the version it replaces;
 * - `POST …/plugins/{plugin}/enable` and `…/disable` turn it on and off
 *   (`plugins.enable`, `plugins.disable`).
 *
 * `{plugin}` is the plugin's name, its AuthMethod id.
 *
 * THE MANIFEST, NEVER THE CODE (#950). What these routes know of a plugin is
 * its manifest, `qauth-plugin.json`: its name, its type, the JSON Schema of
 * its config and which members are secret. They run none of its code: they
 * open the realm's secrets, in a process that also holds the KEK and every
 * signing key when it runs the signer role. So a config is checked against
 * the manifest alone: its JSON Schema, no member the schema does not name,
 * and, for an upstream provider preset, no secret repeated in a plain member
 * (#1840, `requireValidConfig`). A rule the plugin's code adds to its schema
 * (a refinement) is no part of it: a config that breaks one is stored, and
 * refused each time a sign-in reads it.
 *
 * The three writes are security operations: each runs only with an approval
 * filed for exactly that request. Each names the version of the state it
 * acts on in its body (`version`), so the approval binds it and the approver
 * sees it, and a write over a state that moved since is refused with 412:
 * two approved configures never overwrite each other unseen, and an approved
 * enable never runs against a config its approver never saw. A configure and an
 * enable name the state's `ETag` in `If-Match` too (428 without it), since the
 * approver is shown what they change in it; a disable may. Every write is conditional on the version it read in its
 * transaction.
 *
 * SECRETS. A plugin's config schema marks its secret members
 * (`writeOnly`). A secret's value reaches the server in one place only: the
 * body of `secrets.seal` (#984), which encrypts it with the realm's
 * `data_at_rest` key, under a context bound to `plugins.update` and the
 * member `/secrets/<path>`, and answers the ciphertext; it stores nothing and
 * records no value. A configure request then names each secret member apart
 * from the plain ones, under `secrets`, by path: `{ sealed }` sets one to a
 * sealed value, `null` clears it, and one it does not name keeps its value.
 * `plugins.update` declares `/secrets/*` its secret members, so the admin
 * listener boots its route only with the sealed-value schema there. So the
 * request an approval stores, and the digest it is bound by, hold a
 * ciphertext, never the value (a value in an approval would sit in the clear
 * until the approval closes, and a digest over it could be guessed offline).
 * The handler opens each sealed value for its own operation, that member and
 * this realm, and seals it again for the store under the plugin's own context
 * (bound to the plugin, its package and type, and the member): what the
 * approval bound is never what is stored. The body schema refuses any
 * installed plugin's secret member under `config`, however it is spelled. A configure that keeps a stored secret while a member that holds
 * a URL is added or changes origin is refused: the secret must be sealed
 * again, so it never follows a destination it was not set for. A plugin that
 * names the members that decide where its secrets go
 * (`secretDestinationMembers`, #1031, #950) is held to that too: a
 * configure that keeps a stored secret while one of them changes is
 * refused. No response, audit row or log line holds a value: the
 * representation says only which secret members hold one.
 *
 * THE PLUGIN THAT WROTE THE STATE (#949). Every write records the package and
 * the type of the installed plugin it writes for, and a sealed value is bound
 * to both. A realm's state that another package wrote, or this package under
 * another type, is not this plugin's: it reads as off and as holding no
 * secret, `mismatch` says why, an enable is refused with 400, and its stored
 * secrets are never opened. A configure writes it again under the installed
 * plugin, off, with the secrets it seals again; an approved enable then turns
 * it on. A disable only turns the stored switch off and keeps the rest. A new
 * version of the same package, under the same type, keeps the state.
 *
 * The admin API never uploads, replaces or edits plugin code.
 */

const PLUGINS_PATH = '/admin/v1-rc.0/realms/:realmId/plugins';

/** The name the cursors of the plugin list carry. */
const PLUGIN_LIST = 'admin.plugins';

/** The most plain members a config may set at its top level, and the most secret ones. */
const MAX_CONFIG_MEMBERS = 64;

/** The largest config a request may set, as JSON. */
const MAX_CONFIG_BYTES = 16 * 1024;

/** A secret member's path, as a request names it. */
const secretPathSchema = z.string().min(1).max(260);

/** The member of a configure's body a plugin secret's sealed value sits at: `/secrets/<path>`. */
export function pluginSecretMember(path: string): string {
  return memberPointer(['secrets', path]);
}

/**
 * A plugin's name in this API: its AuthMethod id, as the contract defines it
 * (`AUTH_METHOD_ID_PATTERN`). A stable name, not a UUID, so the API calls it
 * `name` and never `id`.
 */
const pluginNameSchema = z
  .string()
  .regex(/^[a-z][a-z0-9_-]{0,62}$/)
  .meta({
    description: "The plugin's name: its AuthMethod id, such as `corp-sso`.",
  });

const realmParams = z.object({ realmId: pathIdSchema });
const pluginParams = z.object({
  realmId: pathIdSchema,
  plugin: pluginNameSchema,
});

/**
 * The path parameters of a configure: a plugin this process loaded, so an
 * approval is never filed, with a body checked against no plugin's secret
 * members, for a plugin this node does not have (a rolling upgrade).
 */
export function installedPluginParams(
  installed: readonly DescribedAuthMethodPlugin[]
) {
  const names = new Set(installed.map((plugin) => plugin.id));
  return z.object({
    realmId: pathIdSchema,
    plugin: pluginNameSchema.refine((name) => names.has(name), {
      message: 'names no plugin this server loaded',
    }),
  });
}

/** A plugin as the admin API shows it in a realm. */
const pluginSchema = z
  .object({
    name: z.string().meta({
      description:
        "The plugin's AuthMethod id: the name this API and its path give it.",
    }),
    type: z.string().meta({
      description:
        "The method's type: its sign-in routes answer under `/upstream/{type}` on the realm host.",
    }),
    package: z
      .string()
      .meta({ description: 'The npm package the deployment loaded it from.' }),
    firstParty: z.boolean().meta({
      description:
        "One of QAuth's first-party plugins. Any other runs on the experimental plugin API (`plugin-api`).",
    }),
    contract: z.string().meta({
      description: 'The AuthMethod contract version it is written against.',
    }),
    displayName: z
      .string()
      .meta({ description: "The plugin's default display name." }),
    enabled: z.boolean().meta({
      description:
        'The realm offers it. Always `false` while `mismatch` is set, whatever the stored state says.',
    }),
    config: z.record(z.string(), z.unknown()).meta({
      description:
        "The realm's config of the plugin: its plain members, never a secret one. While `mismatch` is set, the members the state another plugin wrote holds; a configure replaces them.",
    }),
    secrets: z.array(z.object({ path: z.string(), set: z.boolean() })).meta({
      description:
        "Each secret member of the plugin's config, by path, and whether it holds a value. Its value is never shown. While `mismatch` is set, none holds one: a secret sealed for another package or type never opens for this plugin.",
    }),
    configuredBy: z
      .object({
        package: z.string().meta({
          description: 'The npm package of the plugin that wrote it.',
        }),
        type: z
          .string()
          .meta({ description: 'The AuthMethod type it was written under.' }),
      })
      .nullable()
      .meta({
        description:
          "The plugin the realm's state was written for. `null` before it was first written, or for a state written before QAuth recorded it.",
      }),
    mismatch: z.enum(AUTH_METHOD_PLUGIN_STATE_MISMATCHES).nullable().meta({
      description:
        "Why the realm's state is not this plugin's, or `null` when it is: `package_unrecorded` (written before QAuth recorded which package wrote it), `package_changed` (another package wrote it under this name), `type_changed` (this package wrote it under another type). Such a state is off and holds none of this plugin's secrets until a configure writes it again for this plugin, sealing its secrets again, and an enable is approved.",
    }),
    version: z.int().min(0).meta({
      description:
        "The version of the realm's state of the plugin; `0` before it was first configured. Its ETag.",
    }),
  })
  .meta({
    description: "An installed AuthMethod plugin and the realm's state of it.",
  });

type PluginResource = z.infer<typeof pluginSchema>;

/** The representation of `plugin` in a realm whose row is `row`. */
export function pluginResource(
  plugin: DescribedAuthMethodPlugin,
  row: RealmAuthMethodPlugin | undefined
): PluginResource {
  const state = stateOf(plugin, row);
  return {
    name: plugin.id,
    type: plugin.type,
    package: plugin.package,
    firstParty: plugin.firstParty,
    contract: plugin.contract,
    displayName: plugin.displayName,
    enabled: state.enabled,
    // A member the plugin marks secret is never shown, even one an earlier
    // version of the plugin stored as plain.
    config: withoutConfigMembers(state.config, plugin.secretPaths),
    secrets: plugin.secretPaths.map((path) => ({
      path,
      set: Object.hasOwn(state.secrets, path),
    })),
    configuredBy: row === undefined ? null : authMethodPluginStateBinding(row),
    mismatch: state.mismatch,
    version: state.version,
  };
}

/** The entity tag of a plugin's state in a realm. */
function entityTag(row: RealmAuthMethodPlugin | undefined): string {
  return `"${versionOf(row)}"`;
}

/**
 * What the audit row records of a change: the representation, which holds
 * no secret value, and on the side after a configure, which secret members
 * the request set or cleared, so a rotation shows in the diff. A configure
 * that takes over another package's or type's state shows the claim mappers
 * it removed (#713).
 */
function auditSide(
  resource: PluginResource,
  beside: {
    readonly secretsChanged?: readonly string[];
    readonly mappers?: readonly RemovedMapper[];
  } = {}
): NonNullable<AdminChange['change']['after']> {
  return JSON.parse(JSON.stringify({ ...resource, ...beside })) as NonNullable<
    AdminChange['change']['after']
  >;
}

/** A claim mapper a configure removed (#713), as the audit row keeps it. */
type RemovedMapper = Pick<
  UpstreamProviderMapperRecord,
  'id' | 'name' | 'definition'
>;

/**
 * The claim mappers (#713) a configure under `plugin` removes with the state
 * it replaces: every one of the realm's, when another package or type wrote
 * that state (#949), and none otherwise. Read in the handler's transaction,
 * before the write that removes them.
 */
async function mappersRemovedWith(
  request: FastifyRequest,
  plugin: DescribedAuthMethodPlugin,
  row: RealmAuthMethodPlugin | undefined
): Promise<RemovedMapper[]> {
  if (row === undefined || authMethodPluginStateMismatch(plugin, row) === null)
    return [];
  const mappers =
    await request.server.repositories.upstreamProviderMappers.listByProvider(
      requestAdminCaller(request).targetRealm.id,
      { pluginId: plugin.id },
      adminTransaction(request)
    );
  return mappers.map(({ id, name, definition }) => ({ id, name, definition }));
}

/** The version of the realm's state of a plugin that a write names: what the approval binds. */
function stateVersionSchema(what: string) {
  return z
    .int()
    .min(0)
    .max(2_147_483_647)
    .meta({
      description: `The version of the realm's state of the plugin ${what}, as its read gave it (\`0\` before it was first configured). The approval binds it; a state that moved since answers 412.`,
    });
}

/**
 * The body of `plugins.enable` or `plugins.disable` (#600): the version of
 * the state it acts on, so an approved enable never runs against a config
 * its approver never saw, nor a disable against a state that moved.
 */
export function pluginStateBodySchema(action: 'enable' | 'disable') {
  return z
    .strictObject({ version: stateVersionSchema(`this ${action} acts on`) })
    .meta({
      description: `The state of the plugin ${action === 'enable' ? 'an enable' : 'a disable'} acts on.`,
    });
}

/**
 * The body of `plugins.update`, for the plugins `installed` (#600): the
 * plain members under `config`, the secret members under `secrets`. A
 * `config` that holds a secret member of any installed plugin is refused,
 * so a secret is never sent where an approval or a renderer would read it as
 * a plain value.
 */
export function pluginConfigBodySchema(
  installed: readonly DescribedAuthMethodPlugin[]
) {
  const secretPaths = [
    ...new Set(installed.flatMap((plugin) => plugin.secretPaths)),
  ];
  return z
    .strictObject({
      version: stateVersionSchema('this configure replaces'),
      config: boundedRecord(
        z.record(z.string().min(1).max(64), z.unknown()),
        MAX_CONFIG_MEMBERS,
        `config sets at most ${MAX_CONFIG_MEMBERS} members`
      )
        .refine(
          (config) =>
            Buffer.byteLength(JSON.stringify(config) ?? '', 'utf8') <=
            MAX_CONFIG_BYTES,
          { message: `config is at most ${MAX_CONFIG_BYTES} bytes as JSON` }
        )
        .refine((config) => !configSpellsMemberOf(config, secretPaths), {
          message:
            'config holds a secret member: seal it with secrets.seal and send it under secrets',
        })
        .meta({
          description:
            "The plugin's plain config members: the whole config, replaced.",
        }),
      secrets: boundedRecord(
        z.record(secretPathSchema, SEALED_VALUE_SCHEMA.nullable()),
        MAX_CONFIG_MEMBERS
      )
        .optional()
        .meta({
          description:
            'Secret members to set to a sealed value (`{ sealed }`, from secrets.seal for plugins.update and the member `/secrets/<path>`) or clear (`null`), by path. One not named keeps its value.',
        }),
    })
    .meta({
      description: "An AuthMethod plugin's configuration in the realm.",
    });
}

/** The origin of an absolute http(s) URL, or `undefined`. */
function urlOriginOf(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return undefined;
  }
  return url.protocol === 'https:' || url.protocol === 'http:'
    ? url.origin
    : undefined;
}

/** A member name the paths of {@link urlMemberOrigins} write as it is. */
const PLAIN_NAME = /^[\w-]+$/;

/**
 * The origin of each http(s) URL among a plain config's members, by member
 * path. A name that is not plain is quoted, so no two members share a path.
 */
function urlMemberOrigins(config: unknown): Map<string, string> {
  const origins = new Map<string, string>();
  const walk = (value: unknown, path: string, depth: number): void => {
    const origin = urlOriginOf(value);
    if (origin !== undefined) {
      origins.set(path, origin);
      return;
    }
    if (typeof value !== 'object' || value === null || depth > 32) return;
    for (const [key, item] of Object.entries(value)) {
      const step = Array.isArray(value)
        ? `[${key}]`
        : PLAIN_NAME.test(key)
          ? `.${key}`
          : `[${JSON.stringify(key)}]`;
      walk(item, `${path}${step}`, depth + 1);
    }
  };
  walk(config, '', 0);
  return origins;
}

/**
 * The plain members of `after` that send somewhere `before` did not: each
 * member whose value is an http(s) URL and that is new, or whose origin is
 * not the one `before` holds at the same path (review of #939). A secret
 * kept across such a configure would go to the new destination, as
 * `UpstreamClientSecretDestinationChangedError` refuses for the upstream
 * OpenID Connect client (#938).
 */
export function newUrlDestinations(
  before: Readonly<Record<string, unknown>>,
  after: Readonly<Record<string, unknown>>
): string[] {
  const old = urlMemberOrigins(before);
  return [...urlMemberOrigins(after)]
    .filter(([path, origin]) => old.get(path) !== origin)
    .map(([path]) => path.replace(/^\./, ''));
}

/**
 * The stored secrets a configure keeps: those the realm's state of the
 * plugin holds that the request neither sets nor clears. A state another
 * package or type wrote holds none of this plugin's (#949).
 */
function keptSecretPaths(
  plugin: DescribedAuthMethodPlugin,
  row: RealmAuthMethodPlugin | undefined,
  changes: Readonly<Record<string, unknown>>
): string[] {
  const { secrets } = stateOf(plugin, row);
  return plugin.secretPaths.filter(
    (path) => Object.hasOwn(secrets, path) && !Object.hasOwn(changes, path)
  );
}

/**
 * The 400 of a configure that would carry the kept secrets to a new
 * destination, `why` saying how it is new. It names the secrets to seal
 * again; it echoes no member value.
 */
function keptSecretsMoved(
  kept: readonly string[],
  why: string
): BadRequestError {
  const names = kept.map((path) => JSON.stringify(path)).join(', ');
  return new BadRequestError(
    `The configuration sends the plugin to a new destination (${why}), and the stored secret ${names} was set for the old one: seal ${kept.length === 1 ? 'it' : 'each'} again with secrets.seal and send ${kept.length === 1 ? 'it' : 'them'} under secrets`
  );
}

/**
 * Refuse, with 400, a configure that keeps a stored secret (one it neither
 * sets nor clears) while it sends the plugin to a new destination: a member
 * whose value is an http(s) URL is added or changes origin. So an admin who
 * cannot read a write-only secret cannot send it elsewhere by changing, say,
 * `tokenEndpoint`.
 *
 * Every plugin is held to it. This rule reads no member that is not a URL,
 * and no URL's path, so a plugin that names the members its destination
 * hangs on (`secretDestinationMembers`, #1031) is held to those too
 * ({@link requireKeptSecretsAtDestination}): naming them adds a refusal,
 * and never lifts this one.
 */
export function requireKeptSecretsStay(
  plugin: DescribedAuthMethodPlugin,
  row: RealmAuthMethodPlugin | undefined,
  config: Readonly<Record<string, unknown>>,
  changes: Readonly<Record<string, unknown>>
): void {
  const kept = keptSecretPaths(plugin, row, changes);
  if (kept.length === 0) return;
  const before = withoutConfigMembers(
    stateOf(plugin, row).config,
    plugin.secretPaths
  );
  if (newUrlDestinations(before, config).length === 0) return;
  throw keptSecretsMoved(
    kept,
    'a member that holds a URL is new or names another origin'
  );
}

/** Whether the request sets the secret member `path`, or clears one the state holds. */
function changesSecret(
  path: string,
  stored: Readonly<Record<string, unknown>>,
  changes: Readonly<Record<string, unknown>>
): boolean {
  return (
    Object.hasOwn(changes, path) &&
    (changes[path] !== null || Object.hasOwn(stored, path))
  );
}

/**
 * Whether a configure changes a member that decides where the plugin sends
 * its secrets, as its manifest names them (`secretDestinationMembers`,
 * #1031, #950). A member is compared as it is stored and sent, defaults not
 * filled in: one the new config writes out that the stored one left to its
 * default counts as changed. A secret member counts as changed when the
 * request sets it, or clears one the state holds.
 *
 * A plugin that names none leaves it to its kind. A plain AuthMethod has
 * the URL rule alone ({@link requireKeptSecretsStay}). The server's client
 * runs a preset, and sends its secret to the issuer and the token endpoint
 * the preset's code makes of the config, which nothing here can tell from
 * the config: any change counts.
 */
function movesSecretDestination(
  plugin: DescribedAuthMethodPlugin,
  state: ReturnType<typeof stateOf>,
  config: Readonly<Record<string, unknown>>,
  changes: Readonly<Record<string, unknown>>
): boolean {
  const before = withoutConfigMembers(state.config, plugin.secretPaths);
  const members = plugin.secretDestinationMembers;
  if (members === undefined) {
    return (
      plugin.kind === 'upstream-oidc-preset' &&
      (!isDeepStrictEqual(before, config) ||
        plugin.secretPaths.some((path) =>
          changesSecret(path, state.secrets, changes)
        ))
    );
  }
  return members.some(
    (member) =>
      !isDeepStrictEqual(
        configMemberAt(before, member),
        configMemberAt(config, member)
      ) ||
      plugin.secretPaths.some(
        (path) =>
          (path === member || path.startsWith(`${member}.`)) &&
          changesSecret(path, state.secrets, changes)
      )
  );
}

/**
 * Refuse, with 400, a configure that keeps a stored secret while it changes
 * a member that decides where the plugin sends its secrets
 * ({@link movesSecretDestination}): one that shapes an issuer's path, such as
 * a tenant, or a token endpoint's path, moves the secret as surely as another
 * host does. So does a secret member the plugin routes by, replaced or
 * cleared while another is kept (review of #1056).
 */
export function requireKeptSecretsAtDestination(
  plugin: DescribedAuthMethodPlugin,
  row: RealmAuthMethodPlugin | undefined,
  config: Readonly<Record<string, unknown>>,
  changes: Readonly<Record<string, unknown>>
): void {
  const kept = keptSecretPaths(plugin, row, changes);
  if (kept.length === 0) return;
  if (!movesSecretDestination(plugin, stateOf(plugin, row), config, changes))
    return;
  throw keptSecretsMoved(
    kept,
    'a member that decides where the plugin sends its secrets changes'
  );
}

/**
 * What a value sealed for a configure is bound to beside the plugin the path
 * names (#984): the npm package and the type of the plugin installed under
 * that name, as its stored secrets are (#949). A value sealed while one
 * package is installed never opens once another is, so the secret is never
 * handed to code it was not set for; `undefined` for a name no plugin is
 * installed under.
 */
export function pluginSealScope(
  plugins: {
    find(
      name: string
    ): Pick<DescribedAuthMethodPlugin, 'package' | 'type'> | undefined;
  },
  params: Readonly<Record<string, unknown>>
): string | undefined {
  const plugin =
    typeof params['plugin'] === 'string'
      ? plugins.find(params['plugin'])
      : undefined;
  return plugin === undefined
    ? undefined
    : JSON.stringify([plugin.package, plugin.type]);
}

/** The installed plugin of the path, or 404. */
function installedPlugin(
  fastify: FastifyInstance,
  name: string
): DescribedAuthMethodPlugin {
  const plugin = fastify.authMethodPluginDescriptions.find(name);
  if (plugin === undefined) throw new NotFoundError('Plugin', name);
  return plugin;
}

/**
 * Refuse, with 412, a write whose body names another version of the state
 * than `row`'s: the body is what the approval binds, so an approved write
 * runs only over the state its approver saw.
 */
function requireNamedVersion(
  version: number,
  operationId: string,
  row: RealmAuthMethodPlugin | undefined
): void {
  if (version !== versionOf(row))
    throw new PreconditionFailedError({ operation: operationId });
}

/** Refuse a write named against another version of the state than `row`'s. */
function requireCurrent(
  request: FastifyRequest,
  operationId: string,
  row: RealmAuthMethodPlugin | undefined
): void {
  if (!ifMatchAllows(request.headers['if-match'], String(versionOf(row)))) {
    throw new PreconditionFailedError({ operation: operationId });
  }
}

/**
 * The plaintext of the sealed value a configure sets `path` to, opened for
 * `plugins.update`, the member `/secrets/<path>`, the plugin of the path and
 * its installed package and type, and the request's realm (#984): one sealed
 * for another operation, member, plugin, package, type or realm, or changed,
 * is refused with 400. Any other failure (the signer unreachable) is thrown
 * on, and the request fails.
 */
function openSealed(
  request: FastifyRequest,
  path: string,
  sealed: string
): Promise<string> {
  return openRequestSealedValue(
    request,
    pluginSecretMember(path),
    sealed,
    `the secret member ${JSON.stringify(path)}`
  );
}

/** The plugin's row in the request's realm, in the handler's transaction. */
async function rowOf(
  request: FastifyRequest,
  plugin: DescribedAuthMethodPlugin
): Promise<RealmAuthMethodPlugin | undefined> {
  return request.server.repositories.realmAuthMethodPlugins.find(
    requestAdminCaller(request).targetRealm.id,
    plugin.id,
    adminTransaction(request)
  );
}

/**
 * Write a new state over `row`, conditional on its version; 412 when it
 * moved. `state.binding` names the plugin it is written for (#949): the
 * installed plugin's package and type, or the row's own for a write that
 * keeps them.
 */
async function writeState(
  request: FastifyRequest,
  operationId: string,
  plugin: DescribedAuthMethodPlugin,
  row: RealmAuthMethodPlugin | undefined,
  state: RealmAuthMethodPluginState
): Promise<RealmAuthMethodPlugin> {
  const written = await request.server.repositories.realmAuthMethodPlugins.save(
    requestAdminCaller(request).targetRealm.id,
    plugin.id,
    state,
    row?.version ?? null,
    adminTransaction(request)
  );
  if (written === undefined)
    throw new PreconditionFailedError({ operation: operationId });
  return written;
}

/** Answer a plugin's representation with its `ETag`, and record the change. */
function answer(
  request: FastifyRequest,
  reply: FastifyReply,
  plugin: DescribedAuthMethodPlugin,
  before: RealmAuthMethodPlugin | undefined,
  after: RealmAuthMethodPlugin | undefined,
  configured: {
    readonly secretsChanged?: readonly string[];
    readonly mappersRemoved?: readonly RemovedMapper[];
  } = {}
): PluginResource {
  const resource = pluginResource(plugin, after);
  const { secretsChanged, mappersRemoved = [] } = configured;
  if (before === after) {
    recordUnchanged(request);
  } else {
    const removed = mappersRemoved.length > 0;
    recordAdminChange(request, plugin.id, {
      change: {
        before:
          before === undefined
            ? null
            : auditSide(
                pluginResource(plugin, before),
                removed ? { mappers: mappersRemoved } : undefined
              ),
        after: auditSide(resource, {
          ...(secretsChanged === undefined ? {} : { secretsChanged }),
          ...(removed ? { mappers: [] } : {}),
        }),
      },
      annotations: {},
    });
  }
  reply.header('etag', entityTag(after));
  return resource;
}

type PluginOperations = Record<
  keyof typeof PLUGIN_OPERATION_IDS,
  AdminOperation
>;

/**
 * The plugin operations in the pipeline's registry, or `undefined` when it
 * defines none of them: a test registry built from fixture operations alone,
 * on which the listener serves no plugin route. The server's own registry
 * (`OPERATION_REGISTRY`) defines all of them.
 *
 * @throws {Error} when it defines some and not others
 */
function pluginOperations(
  fastify: FastifyInstance
): PluginOperations | undefined {
  const { registry } = fastify.adminApi;
  const entries = Object.entries(PLUGIN_OPERATION_IDS).map(
    ([key, id]) => [key, registry.get(id)] as const
  );
  const missing = entries.filter(([, operation]) => operation === undefined);
  if (missing.length === entries.length) return undefined;
  if (missing.length > 0) {
    throw new Error(
      `The admin operation registry holds only some plugin operations; it lacks ${missing.map(([key]) => PLUGIN_OPERATION_IDS[key as keyof typeof PLUGIN_OPERATION_IDS]).join(', ')}`
    );
  }
  return Object.fromEntries(entries) as PluginOperations;
}

/** The position after which a page of the installed list starts, from its cursor. */
function pageStart(
  installed: readonly DescribedAuthMethodPlugin[],
  cursor: string | undefined
) {
  if (cursor === undefined) return 0;
  let after: unknown;
  try {
    if (!/^[A-Za-z0-9_-]+$/.test(cursor)) throw new Error('not base64url');
    after = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
  } catch {
    throw new InvalidCursorError();
  }
  const { l, i } = (after ?? {}) as { l?: unknown; i?: unknown };
  const index = installed.findIndex((plugin) => plugin.id === i);
  if (l !== PLUGIN_LIST || index < 0) throw new InvalidCursorError();
  return index + 1;
}

/** Register the plugin routes behind the admin pipeline. */
export const pluginRoutes: FastifyPluginAsync = async (fastify) => {
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const operations = pluginOperations(fastify);
  if (operations === undefined) return;
  const configBody = pluginConfigBodySchema(
    fastify.authMethodPluginDescriptions.installed
  );
  const configParams = installedPluginParams(
    fastify.authMethodPluginDescriptions.installed
  );
  const common = {
    'x-qauth-stability': 'experimental' as const,
    // A DPoP-bound admin token (#520).
    security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
  };

  typed.get(
    PLUGINS_PATH,
    {
      config: { operation: operations.list.id },
      schema: {
        ...operationSchemaExtensions(operations.list),
        ...common,
        summary:
          "List the installed AuthMethod plugins and the realm's state of each",
        'x-qauth-errors': [400, 401, 403, 404],
        params: realmParams,
        querystring: pageQuerySchema,
        response: { 200: pageSchema(pluginSchema) },
      },
    },
    async (request) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const { installed } = fastify.authMethodPluginDescriptions;
      const start = pageStart(installed, request.query.cursor);
      const page = installed.slice(start, start + request.query.limit);
      const rows = new Map(
        (
          await request.server.repositories.realmAuthMethodPlugins.listByRealm(
            realmId,
            adminTransaction(request)
          )
        ).map((row) => [row.pluginId, row])
      );
      const last = page.at(-1);
      return {
        items: page.map((plugin) =>
          pluginResource(plugin, rows.get(plugin.id))
        ),
        nextCursor:
          last !== undefined && start + page.length < installed.length
            ? Buffer.from(
                JSON.stringify({ l: PLUGIN_LIST, i: last.id }),
                'utf8'
              ).toString('base64url')
            : null,
      };
    }
  );

  typed.get(
    `${PLUGINS_PATH}/:plugin`,
    {
      config: { operation: operations.get.id },
      schema: {
        ...operationSchemaExtensions(operations.get),
        ...common,
        summary:
          "Read an installed AuthMethod plugin and the realm's state of it",
        'x-qauth-errors': [400, 401, 403, 404],
        params: pluginParams,
        response: { 200: pluginSchema },
      },
    },
    async (request, reply) => {
      const plugin = installedPlugin(fastify, request.params.plugin);
      const row = await rowOf(request, plugin);
      reply.header('etag', entityTag(row));
      return pluginResource(plugin, row);
    }
  );

  typed.post(
    `${PLUGINS_PATH}/:plugin/config`,
    {
      config: {
        operation: operations.update.id,
        sealScope: (params) =>
          pluginSealScope(fastify.authMethodPluginDescriptions, params),
      },
      schema: {
        ...operationSchemaExtensions(operations.update),
        ...common,
        summary: "Replace an AuthMethod plugin's configuration in the realm",
        description:
          'Names the version of the state it replaces in its body (412 when the state moved), and its ETag in If-Match (428 without it). An approver is shown every member it adds, changes or removes, whole, so a configuration too large to show is refused (422). Secret members are named under secrets with values secrets.seal sealed for plugins.update, the member /secrets/<path> (the path escaped as a JSON Pointer token) and the params { plugin }, never in the clear.',
        'x-qauth-errors': [400, 401, 403, 404, 412, 422, 428],
        params: configParams,
        headers: ifMatchHeadersSchema,
        body: configBody,
        response: { 200: pluginSchema },
      },
    },
    async (request, reply) => {
      const plugin = installedPlugin(fastify, request.params.plugin);
      const realmId = requestAdminCaller(request).targetRealm.id;
      const row = await rowOf(request, plugin);
      // A configure replaces the whole config: it names, in the body the
      // approval binds, the version it replaces, so an approved change never
      // overwrites another unseen.
      requireNamedVersion(request.body.version, operations.update.id, row);
      requireCurrent(request, operations.update.id, row);
      const { config, secrets: changes = {} } = request.body;

      const named = Object.keys(changes);
      const unknown = named.filter(
        (path) => !plugin.secretPaths.includes(path)
      );
      if (unknown.length > 0) {
        // The name is not echoed: a client that swapped a path and its value
        // would get the value back, and the log would keep it.
        throw new BadRequestError(
          'secrets names a member that is no secret member of the plugin'
        );
      }
      if (configSpellsMemberOf(config, plugin.secretPaths)) {
        throw new BadRequestError(
          'config holds a secret member: seal it with secrets.seal and send it under secrets'
        );
      }
      // A kept secret never follows a changed destination: by the URL rule,
      // for every plugin, and by the members the plugin names (#1031).
      requireKeptSecretsStay(plugin, row, config, changes);
      requireKeptSecretsAtDestination(plugin, row, config, changes);

      // The secrets the realm will hold: those kept, and those set; a value
      // this request replaces or clears is never opened. A state another
      // package or type wrote keeps none (#949): its secrets were sealed for
      // that plugin, and are never opened for this one.
      const state = stateOf(plugin, row);
      const stored = state.secrets;
      const plaintexts = await storedSecrets(
        fastify,
        plugin,
        realmId,
        stored,
        new Set(named)
      );
      const ciphertexts: Record<string, string> = {};
      for (const path of plugin.secretPaths) {
        const ciphertext = plaintexts.has(path) ? stored[path] : undefined;
        if (ciphertext !== undefined) ciphertexts[path] = ciphertext;
      }
      const opened = new Map<string, string>();
      for (const [path, change] of Object.entries(changes)) {
        if (change === null) continue;
        opened.set(path, await openSealed(request, path, change.sealed));
      }
      for (const [path, plaintext] of opened) plaintexts.set(path, plaintext);
      const whole = requireValidConfig(plugin, config, plaintexts);
      const assertionClient = assertionClientOf(plugin, whole);
      const cipher = authMethodPluginSecretCipher(fastify);
      // Each secret set is stored sealed again, under the plugin's own
      // context: the value sealed for the approval never opens as a stored
      // secret, nor a stored secret as a sealed value.
      for (const [path, plaintext] of opened) {
        ciphertexts[path] = await cipher.seal(realmId, plugin, path, plaintext);
      }

      const mappersRemoved = await mappersRemovedWith(request, plugin, row);
      const written = await writeState(
        request,
        operations.update.id,
        plugin,
        row,
        {
          // A state another package or type wrote stays off until an approved
          // enable turns it on for this plugin (#949).
          enabled: state.enabled,
          config,
          secrets: ciphertexts,
          binding: { package: plugin.package, type: plugin.type },
          assertionClient,
        }
      );
      return answer(request, reply, plugin, row, written, {
        secretsChanged: named,
        mappersRemoved,
      });
    }
  );

  typed.post(
    `${PLUGINS_PATH}/:plugin/enable`,
    {
      config: { operation: operations.enable.id },
      schema: {
        ...operationSchemaExtensions(operations.enable),
        ...common,
        summary: 'Enable an AuthMethod plugin in the realm',
        description:
          'Names the version of the state it enables in its body (412 when the state moved), and its ETag in If-Match (428 without it), so an approved enable never runs against a config its approver never saw. An approver is shown the whole config it turns on, so one too large to show is refused (422).',
        'x-qauth-errors': [400, 401, 403, 404, 412, 422, 428],
        params: pluginParams,
        headers: ifMatchHeadersSchema,
        body: pluginStateBodySchema('enable'),
        response: { 200: pluginSchema },
      },
    },
    async (request, reply) => {
      const plugin = installedPlugin(fastify, request.params.plugin);
      const realmId = requestAdminCaller(request).targetRealm.id;
      const row = await rowOf(request, plugin);
      requireNamedVersion(request.body.version, operations.enable.id, row);
      requireCurrent(request, operations.enable.id, row);
      const state = await enabledPluginState(fastify, plugin, realmId, row);
      if (state === undefined) return answer(request, reply, plugin, row, row);
      const written = await writeState(
        request,
        operations.enable.id,
        plugin,
        row,
        state
      );
      return answer(request, reply, plugin, row, written);
    }
  );

  typed.post(
    `${PLUGINS_PATH}/:plugin/disable`,
    {
      config: { operation: operations.disable.id },
      schema: {
        ...operationSchemaExtensions(operations.disable),
        ...common,
        summary: 'Disable an AuthMethod plugin in the realm',
        description:
          'Names the version of the state it disables in its body (412 when the state moved).',
        'x-qauth-errors': [400, 401, 403, 404, 412],
        params: pluginParams,
        body: pluginStateBodySchema('disable'),
        response: { 200: pluginSchema },
      },
    },
    async (request, reply) => {
      const plugin = installedPlugin(fastify, request.params.plugin);
      const row = await rowOf(request, plugin);
      requireNamedVersion(request.body.version, operations.disable.id, row);
      requireCurrent(request, operations.disable.id, row);
      // The stored switch, which a state another package or type wrote may
      // hold on: disabling it turns it off, so the state stays off should
      // that plugin return (#949).
      if (row === undefined || !row.enabled)
        return answer(request, reply, plugin, row, row);
      const written = await writeState(
        request,
        operations.disable.id,
        plugin,
        row,
        disabledPluginState(plugin, row)
      );
      return answer(request, reply, plugin, row, written);
    }
  );
};
