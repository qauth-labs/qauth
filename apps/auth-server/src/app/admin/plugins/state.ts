import type {
  RealmAuthMethodPlugin,
  RealmAuthMethodPluginAssertionClient,
  RealmAuthMethodPluginState,
} from '@qauth-labs/fastify-plugin-db';
import {
  configJsonSchemaIssues,
  configWithSchemaDefaults,
  declaredUpstreamAssertionClient,
  type DescribedAuthMethodPlugin,
  repeatedSecretMembers,
  unknownConfigMembers,
  withConfigMembers,
  withoutConfigMembers,
} from '@qauth-labs/fastify-plugin-federation';
import { BadRequestError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';

import {
  authMethodPluginSecretCipher,
  authMethodPluginStateBinding,
  type AuthMethodPluginStateMismatch,
  authMethodPluginStateMismatch,
} from '../../helpers/auth-method-plugins';

/**
 * A REALM'S STATE OF AN AUTHMETHOD PLUGIN, as the admin API acts on it (#600):
 * what the plugin operations (`./routes.ts`) and the upstream provider
 * operations (#714, `../upstream-providers/`) turn on and off, by one rule.
 */

/** The version of the realm's state of a plugin: `0` before it was first written. */
export function versionOf(row: RealmAuthMethodPlugin | undefined): number {
  return row?.version ?? 0;
}

/**
 * The realm's state of `plugin` as the admin API acts on it: that of a
 * plugin the realm never configured when it has no row, and, for a state
 * another package or type wrote (#949), off and holding no secret of the
 * plugin, with why.
 */
export function stateOf(
  plugin: DescribedAuthMethodPlugin,
  row: RealmAuthMethodPlugin | undefined
) {
  const mismatch =
    row === undefined ? null : authMethodPluginStateMismatch(plugin, row);
  return {
    mismatch,
    enabled: mismatch === null && row?.enabled === true,
    config: row?.config ?? {},
    secrets: mismatch === null ? (row?.secrets ?? {}) : {},
    version: versionOf(row),
  };
}

/** How the refusal of an enable names a mismatch (#949). */
const MISMATCH_TEXT: Readonly<Record<AuthMethodPluginStateMismatch, string>> =
  Object.freeze({
    package_unrecorded: 'before QAuth recorded which package wrote it',
    package_changed:
      'by another package than the one installed under this name',
    type_changed: 'by this package under another type',
  });

/**
 * The plaintext of each secret the row holds, but those in `skip`, opened as
 * `api` (`authMethodPluginSecretCipher`), for a schema check only: a request
 * that replaces or clears a secret needs no look at the value it replaces,
 * so a stored value that no longer opens never blocks the update that would
 * replace it.
 */
export async function storedSecrets(
  fastify: Pick<FastifyInstance, 'signer'>,
  plugin: DescribedAuthMethodPlugin,
  realmId: string,
  ciphertexts: Readonly<Record<string, string>>,
  skip: ReadonlySet<string> = new Set()
): Promise<Map<string, string>> {
  const cipher = authMethodPluginSecretCipher(fastify);
  const plaintexts = new Map<string, string>();
  for (const path of plugin.secretPaths) {
    const ciphertext = Object.hasOwn(ciphertexts, path)
      ? ciphertexts[path]
      : undefined;
    if (ciphertext === undefined || skip.has(path)) continue;
    plaintexts.set(path, await cipher.open(realmId, plugin, path, ciphertext));
  }
  return plaintexts;
}

/** How many faults of a config one refusal names at most. */
const MAX_NAMED_FAULTS = 16;

/** The refusal of a config that fails the plugin's schema, naming `issues`. */
function schemaRefusal(issues: readonly string[]): BadRequestError {
  return new BadRequestError(
    `The configuration does not pass the plugin's config schema (${issues.slice(0, MAX_NAMED_FAULTS).join('; ')})`
  );
}

/**
 * Refuse, with 400, a config with a member the JSON Schema of the plugin's
 * manifest names nowhere, in the object where it stands (#1840). The plugin
 * ignores such a member, and it would be stored, shown and recorded in the
 * clear, as a secret under a mistyped name would. The refusal names the
 * object alone. It needs no secret, so a configure runs it before its
 * approval is filed too: an approval keeps what it shows.
 */
export function requireNamedMembers(
  plugin: DescribedAuthMethodPlugin,
  config: Readonly<Record<string, unknown>>
): void {
  const unknown = unknownConfigMembers(plugin.configSchema, config);
  if (unknown.length > 0) throw schemaRefusal(unknown);
}

/**
 * Refuse, with 400, a config the plugin's manifest says is wrong: what a
 * configure and an enable both check. Three faults, none of which needs the
 * plugin's code:
 *
 * - a member the schema does not name ({@link requireNamedMembers});
 * - for an upstream OpenID Connect preset, a plain member that contains the
 *   value of a secret one (#1840). It is looked for in the opened secrets, so
 *   it runs only in a handler, after the approval, and only in members the
 *   schema names: it is no way to test guesses of a stored secret;
 * - a member the JSON Schema of the config refuses (#950).
 *
 * The refusal names each failing member, or the object that holds it, and
 * never a value. Answers the config with its secrets in it: never stored,
 * logged or answered.
 */
export function requireValidConfig(
  plugin: DescribedAuthMethodPlugin,
  config: Readonly<Record<string, unknown>>,
  secrets: ReadonlyMap<string, string>
): Record<string, unknown> {
  const plain = withoutConfigMembers(config, plugin.secretPaths);
  requireNamedMembers(plugin, plain);
  // Before the schema: its issues may name a member by a name the request
  // made up, such as a record's, which may hold the secret.
  const repeated =
    plugin.kind === 'upstream-oidc-preset'
      ? repeatedSecretMembers(plugin.configSchema, plain, secrets)
      : [];
  if (repeated.length > 0) {
    throw new BadRequestError(
      `The configuration repeats a secret in the clear (${repeated
        .slice(0, MAX_NAMED_FAULTS)
        .map(
          ({ member, secret }) => `${member} contains the value of ${secret}`
        )
        .join('; ')})`
    );
  }
  const whole = withConfigMembers(plain, secrets);
  const issues = configJsonSchemaIssues(plugin.configSchema, whole);
  if (issues.length > 0) throw schemaRefusal(issues);
  return whole;
}

/**
 * Whose client the plugin's client assertions speak for under `config`
 * (#1073), as the realm's state stores it for the signer: `null` for a
 * plugin the signer signs nothing for. It is read from the members the
 * manifest names (`clientAssertions`, #950), and only the client id, the
 * assertion issuer and the algorithm: neither member may be a secret one, so
 * no secret reaches the stored record. A preset whose code makes another
 * client of the config signs no one in: its method refuses the config.
 *
 * @throws BadRequestError when the config names no client the signer could
 *   sign for
 */
export function assertionClientOf(
  plugin: DescribedAuthMethodPlugin,
  config: Readonly<Record<string, unknown>>
): RealmAuthMethodPluginAssertionClient | null {
  let client: ReturnType<typeof declaredUpstreamAssertionClient>;
  try {
    client = declaredUpstreamAssertionClient(
      plugin.clientAssertions ?? [],
      configWithSchemaDefaults(plugin.configSchema, config)
    );
  } catch (error) {
    if (!(error instanceof TypeError)) throw error;
    throw new BadRequestError(
      `The configuration names no client the signer can sign for: ${error.message}`
    );
  }
  if (client === undefined) return null;
  return {
    clientId: client.clientId,
    ...(client.assertionIssuer === undefined
      ? {}
      : { assertionIssuer: client.assertionIssuer }),
    algorithm: client.algorithm,
  };
}

/**
 * The state that turns `plugin` on in the realm whose state of it is `row`,
 * or `undefined` when it is on already. A plugin is turned on only with a
 * config its manifest accepts ({@link requireValidConfig}), its stored
 * secrets included.
 *
 * @throws BadRequestError for a state another package or type wrote, which a
 *   configure writes again for this plugin first (#949), and for a config the
 *   manifest refuses
 */
export async function enabledPluginState(
  fastify: Pick<FastifyInstance, 'signer'>,
  plugin: DescribedAuthMethodPlugin,
  realmId: string,
  row: RealmAuthMethodPlugin | undefined
): Promise<RealmAuthMethodPluginState | undefined> {
  const state = stateOf(plugin, row);
  if (state.mismatch !== null) {
    throw new BadRequestError(
      `The realm's state of the plugin was written ${MISMATCH_TEXT[state.mismatch]} (${state.mismatch}): configure it again for the installed plugin, sealing its secrets again, before enabling it`
    );
  }
  if (state.enabled) return undefined;
  const whole = requireValidConfig(
    plugin,
    state.config,
    await storedSecrets(fastify, plugin, realmId, state.secrets)
  );
  return {
    enabled: true,
    // A member the plugin now marks secret leaves the plain config.
    config: withoutConfigMembers(state.config, plugin.secretPaths),
    secrets: state.secrets,
    binding: { package: plugin.package, type: plugin.type },
    // Read again from the config it enables, by the installed plugin's
    // manifest (#1073).
    assertionClient: assertionClientOf(plugin, whole),
  };
}

/** The state that turns the plugin off, everything else of `row` kept. */
export function disabledPluginState(
  plugin: DescribedAuthMethodPlugin,
  row: RealmAuthMethodPlugin
): RealmAuthMethodPluginState {
  const own = authMethodPluginStateMismatch(plugin, row) === null;
  return {
    enabled: false,
    // A member the plugin now marks secret leaves the plain config; the
    // config of a state another plugin wrote is kept as it is.
    config: own
      ? withoutConfigMembers(row.config, plugin.secretPaths)
      : row.config,
    secrets: row.secrets,
    binding: authMethodPluginStateBinding(row),
  };
}
