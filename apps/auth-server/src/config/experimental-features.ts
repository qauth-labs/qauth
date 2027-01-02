import {
  enabledExperimentalItems,
  experimentalBootWarning,
  type ExperimentalItem,
  type ExperimentalSwitches,
} from '@qauth-labs/shared-stability';

import { env } from './env';

/**
 * The experimental items of ADR-018 §4 that this deployment turns on, read
 * from its parsed configuration. The registry (`@qauth-labs/shared-stability`)
 * lists the items; this file says how the auth server reads each built one's
 * switch.
 */

/** The settings the switches below read. A new item adds the keys it reads. */
export type ExperimentalSwitchConfig = Pick<
  typeof env,
  | 'WALLET_FEDERATION_ENABLED'
  | 'OID4VP_VERIFIER_PROFILE'
  | 'PLUGIN_API_ENABLED'
  | 'FIRST_PARTY_LOGIN_ENABLED'
>;

/**
 * One reader per built server item. The type names every built server item
 * of the registry, so building one without a reader here fails to compile.
 */
export const EXPERIMENTAL_SWITCHES: ExperimentalSwitches<ExperimentalSwitchConfig> =
  {
    // The authorization challenge endpoint (#646): on, its route is registered
    // and discovery lists it.
    'fipa-challenge-endpoint': (config) => config.FIRST_PARTY_LOGIN_ENABLED,
    // The base profile runs only when wallet sign-in is on; with it off, no
    // verifier runs, whatever the profile says.
    'oid4vp-1.0-base': (config) =>
      config.WALLET_FEDERATION_ENABLED &&
      config.OID4VP_VERIFIER_PROFILE === 'oid4vp-1.0-base',
    // The plugin API (#600): on, a plugin outside the first-party list loads, and a
    // credential adapter (#1716).
    // First-party plugins load whatever it says, so it is on only by its switch.
    'plugin-api': (config) => config.PLUGIN_API_ENABLED,
  };

/**
 * The experimental items this deployment turns on, in registry order. The
 * server-info screen of the admin console lists them.
 */
export function listEnabledExperimental(
  config: ExperimentalSwitchConfig = env
): readonly ExperimentalItem[] {
  return enabledExperimentalItems(config, EXPERIMENTAL_SWITCHES);
}

/**
 * The boot line of a process that loads plugin code beside the signer's keys
 * (#600): with `PLUGIN_API_ENABLED` on, a plugin is third-party code, and it
 * runs in the process that holds the signing keys and the KEK.
 */
export const PLUGIN_CODE_BESIDE_SIGNER_WARNING =
  'Experimental feature plugin-api is on in a process that holds the signer role: plugin code runs beside the signing keys and the KEK, so load only plugins you trust as much as the server';

/** The settings that say whether the `api` role imports a credential adapter. */
type CredentialAdapterConfig = Partial<
  Pick<typeof env, 'AUTHORITY_TREE_ENABLED' | 'AGENT_CREDENTIAL_ADAPTERS'>
>;

/** Whether it does, with the plugin API on. */
const loadsCredentialAdapters = ({
  AUTHORITY_TREE_ENABLED = false,
  AGENT_CREDENTIAL_ADAPTERS = [],
}: CredentialAdapterConfig): boolean =>
  AUTHORITY_TREE_ENABLED && AGENT_CREDENTIAL_ADAPTERS.length > 0;

/**
 * Log one `warn` line per experimental item that is on (ADR-018 §5), with the
 * item's id and its docs link. `app.ts` calls it once per boot.
 *
 * With the plugin API on, a process whose `roles` hold `signer` and load
 * plugin code logs one more line ({@link PLUGIN_CODE_BESIDE_SIGNER_WARNING}):
 * `web`, as `app.ts` loads the sign-in plugins, and `api` where it loads a credential
 * adapter (#1716). The admin API reads manifests alone (#950).
 */
export function logExperimentalFeatures(
  log: { warn(object: object, message: string): void },
  config: ExperimentalSwitchConfig & CredentialAdapterConfig = env,
  roles: readonly string[] = []
): void {
  for (const item of listEnabledExperimental(config)) {
    const warning = experimentalBootWarning(item);
    log.warn(
      { experimentalFeature: warning.id, docs: warning.docs },
      warning.message
    );
    if (
      warning.id === 'plugin-api' &&
      roles.includes('signer') &&
      (roles.includes('web') ||
        (roles.includes('api') && loadsCredentialAdapters(config)))
    ) {
      log.warn(
        {
          experimentalFeature: warning.id,
          docs: warning.docs,
          besideSigner: true,
        },
        PLUGIN_CODE_BESIDE_SIGNER_WARNING
      );
    }
  }
}
