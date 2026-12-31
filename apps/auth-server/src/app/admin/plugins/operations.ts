import type { DescribedAuthMethodPlugin } from '@qauth-labs/fastify-plugin-federation';
import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyRequest } from 'fastify';

import type {
  AdminOperationDefinition,
  ClassifyInput,
  RenderedOperation,
  RenderInput,
} from '../../helpers/admin-operations';
import { UnprocessableContentError } from '../../helpers/api-request-errors';
import {
  type PluginApprovalState,
  pluginApprovalState,
  type PluginChangeLines,
  pluginEnableLines,
  pluginUpdateLines,
} from './approval-lines';
import { requireNamedMembers } from './state';

/**
 * THE PLUGIN OPERATIONS OF THE ADMIN API (ADR-019 Decisions 7 and 12, issue
 * #600): list the AuthMethod plugins installed in the deployment with a
 * realm's state of each, read one, and enable, configure and disable one in
 * the realm.
 *
 * Enabling, configuring and disabling a plugin change which upstream
 * credentials can sign users in to the realm: each is a security operation
 * with the effect `credential-path`, so each needs `qauth:admin:security`
 * (the permission `plugins.security`) and an approval, and
 * `qauth:admin:write` reaches none of them. `plugins.enable` and
 * `plugins.update` are reserved as such in `admin-operations-reserved.ts`;
 * disabling is one by the same effect, as `upstreamProviders.disable` is.
 *
 * A configure (`plugins.update`) takes a plugin's secret members only sealed,
 * under `secrets` (#984): it declares `/secrets/*` its secret members, so the
 * admin listener holds each to the sealed-value schema, and a value is sealed
 * for it with `secrets.seal` (`admin/secrets/`), for `plugins.update` and the
 * member `/secrets/<path>`. So the request an approval binds never holds a
 * secret in the clear. (`plugins.secrets.seal`, the plugin operations' own
 * seal, and its permission `plugins.write` gave way to `secrets.seal`.)
 *
 * A configure and an enable read the realm's state of the plugin
 * (`loadState`): the approver is shown each member they change with the value
 * it replaces, or all the enable turns on, whole (`./approval-lines.ts`), and
 * the request names the state's `ETag` in `If-Match`. A configure with a
 * member the plugin's schema does not name is refused there already (#1840),
 * since an approval keeps every value it shows.
 *
 * No operation uploads, replaces or edits plugin code: the code is what the
 * operator installed with the deployment, and the operations set only data
 * the plugin's own config schema accepts.
 */

/** The ids of the plugin operations. */
export const PLUGIN_OPERATION_IDS = Object.freeze({
  list: 'plugins.list',
  get: 'plugins.get',
  update: 'plugins.update',
  enable: 'plugins.enable',
  disable: 'plugins.disable',
} as const);

/** The plugin a stored request's path names. */
function pluginOf(request: Pick<RenderInput, 'params'>): string {
  const { plugin } = (request.params ?? {}) as { plugin?: unknown };
  return typeof plugin === 'string' ? plugin : '(unknown)';
}

/**
 * The realm's state of the plugin the request's path names, checked for the
 * lines its approver would be shown (`./approval-lines.ts`): a request that
 * cannot be shown whole is 422 and is never filed. `check` refuses a request
 * by its body before that.
 */
function loadPluginState(
  operationId: string,
  linesOf: (state: PluginApprovalState, body: unknown) => PluginChangeLines,
  check?: (plugin: DescribedAuthMethodPlugin, body: unknown) => void
) {
  return async (
    request: FastifyRequest,
    input: ClassifyInput
  ): Promise<PluginApprovalState> => {
    // Not through the pipeline module, which imports the registry.
    const caller = request.adminPipeline?.authority;
    if (caller === undefined) {
      throw new Error(
        `${operationId} reads its plugin only behind the admin pipeline`
      );
    }
    const name = pluginOf(input);
    const plugin = request.server.authMethodPluginDescriptions.find(name);
    if (plugin === undefined) throw new NotFoundError('Plugin', name);
    check?.(plugin, input.body);
    const state = pluginApprovalState(
      plugin,
      await request.server.repositories.realmAuthMethodPlugins.find(
        caller.targetRealm.id,
        plugin.id,
        request.adminPipeline?.transaction
      )
    );
    const { problems } = linesOf(state, input.body);
    if (problems.length > 0) {
      throw new UnprocessableContentError(
        problems,
        'The change of the plugin cannot be shown to an approver in full.'
      );
    }
    return state;
  };
}

/**
 * Refuse a configure with a member the plugin's schema does not name (#1840)
 * before its approval keeps and shows the value: it may be a secret under a
 * mistyped name.
 */
function requireNamedConfig(
  plugin: DescribedAuthMethodPlugin,
  body: unknown
): void {
  const { config } = (body ?? {}) as { config?: unknown };
  if (typeof config !== 'object' || config === null) return;
  requireNamedMembers(plugin, config as Readonly<Record<string, unknown>>);
}

/** The version of the state, which is also the plugin's `ETag`. */
const pluginStateVersion = (state: unknown): string =>
  String((state as PluginApprovalState).version);

/** What an approver is shown of a request, from the state it was filed against. */
function renderFrom(
  title: string,
  end: string,
  linesOf: (state: PluginApprovalState, body: unknown) => PluginChangeLines
) {
  return (request: RenderInput): RenderedOperation => {
    const state = request.state as PluginApprovalState | undefined;
    if (state === undefined) {
      throw new Error(
        `${title} is shown against the state it was filed against`
      );
    }
    return {
      title: `${title} ${pluginOf(request)} ${end}`,
      fields: [...linesOf(state, request.body).fields],
    };
  };
}

/**
 * What an approver is shown of a disable: the plugin, and the version of the
 * realm's state of it the request acts on, which the approval binds.
 */
function renderDisable(request: RenderInput): RenderedOperation {
  const { version } = (request.body ?? {}) as { version?: unknown };
  return {
    title: `Disable the sign-in plugin ${pluginOf(request)} in the realm`,
    fields: [
      {
        label: 'acts on the state of version',
        value: JSON.stringify(version) ?? 'null',
      },
    ],
  };
}

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const PLUGIN_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: PLUGIN_OPERATION_IDS.list,
      class: 'read',
      effects: [],
      permissions: ['plugins.read'],
      description:
        "List the AuthMethod plugins installed in the deployment, with the realm's state of each: on or off, its config, and which secret members hold a value.",
    },
    {
      id: PLUGIN_OPERATION_IDS.get,
      class: 'read',
      effects: [],
      permissions: ['plugins.read'],
      description:
        "Read one installed AuthMethod plugin with the realm's state of it; secret members show only whether they hold a value, and a state another package or type wrote says so.",
    },
    {
      id: PLUGIN_OPERATION_IDS.update,
      class: 'security',
      changes: 'auth_method_plugin',
      effects: ['credential-path'],
      permissions: ['plugins.security'],
      description:
        "Replace an AuthMethod plugin's configuration in a realm, set or clear its secret members, checked against the plugin's config schema, and record the installed package and type it is written for; it never changes plugin code.",
      loadState: loadPluginState(
        PLUGIN_OPERATION_IDS.update,
        pluginUpdateLines,
        requireNamedConfig
      ),
      stateVersion: pluginStateVersion,
      render: renderFrom(
        'Replace the configuration of the sign-in plugin',
        'in the realm',
        pluginUpdateLines
      ),
      // Each secret member, by its path, as `{ sealed }` (or `null` to clear it).
      secretMembers: ['/secrets/*'],
    },
    {
      id: PLUGIN_OPERATION_IDS.enable,
      class: 'security',
      changes: 'auth_method_plugin',
      effects: ['credential-path'],
      permissions: ['plugins.security'],
      description:
        "Enable an AuthMethod plugin in a realm, so its sign-in routes answer there; its configuration must pass the plugin's config schema and have been written for the installed package and type, and the request names the version of the state it enables.",
      loadState: loadPluginState(
        PLUGIN_OPERATION_IDS.enable,
        pluginEnableLines
      ),
      stateVersion: pluginStateVersion,
      render: renderFrom(
        'Enable the sign-in plugin',
        'in the realm',
        pluginEnableLines
      ),
    },
    {
      id: PLUGIN_OPERATION_IDS.disable,
      class: 'security',
      changes: 'auth_method_plugin',
      effects: ['credential-path'],
      permissions: ['plugins.security'],
      description:
        'Disable an AuthMethod plugin in a realm: its sign-in routes answer 404 there, and its configuration is kept; the request names the version of the state it disables.',
      render: renderDisable,
    },
  ]);
