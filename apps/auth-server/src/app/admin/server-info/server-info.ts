import type { ConfigKey } from '@qauth-labs/server-config';
import {
  experimentalDocsUrl,
  type ExperimentalItem,
} from '@qauth-labs/shared-stability';

/**
 * WHAT THE SERVER-INFO OPERATION ANSWERS (#677, ADR-020 §3): the release the
 * deployment runs, its deployment switches and the experimental features it
 * turns on, read from this process's own configuration. Apart from the route
 * so it is built from plain values, which a unit test hands it.
 *
 * Installed plugins and role health are not answered yet: the console shows
 * an empty state for each until the work that reports them lands.
 */

/** One deployment switch, as the screen shows it: read-only. */
export interface DeploymentSwitch {
  /** The configuration key, such as `WEBAUTHN_ENABLED`. */
  readonly name: string;
  /** Whether this process runs with it on. */
  readonly enabled: boolean;
  /** Whether it is on when the deployment does not set it. */
  readonly enabledByDefault: boolean;
  /** The configuration page's sentence for it. */
  readonly description: string;
}

/** One experimental feature this deployment turns on (ADR-018 §4). */
export interface EnabledExperimentalFeature {
  /** The item's id, such as `plugin-api`. */
  readonly feature: string;
  readonly title: string;
  readonly description: string;
  /** Its section of the experimental-features page on docs.qauth.dev. */
  readonly docs: string;
}

/** The answer of `serverInfo.get`. */
export interface ServerInfo {
  /** The QAuth release this server was built from, or `0.0.0-dev` for a build that is none. */
  readonly version: string;
  /** Every deployment switch, in the configuration registry's order. */
  readonly switches: DeploymentSwitch[];
  /**
   * `AGENT_BEARER_LEAF_RESOURCES` (ADR-014 §3, #1741): the resources at which an
   * agent's token is bound to no key. No switch and no setting of a client, so
   * an operator who reads what an agent type may do finds it here.
   */
  readonly agentBearerLeafResources: string[];
  /** The experimental features this deployment turns on, in the registry's order. */
  readonly experimental: EnabledExperimentalFeature[];
}

/** A switch's name: an on/off key of the deployment, `<SOMETHING>_ENABLED`. */
const SWITCH_NAME = /^[A-Z][A-Z0-9_]*_ENABLED$/;

/**
 * Whether `key` is a deployment switch the screen lists: a `deployment` key
 * named `*_ENABLED` whose default is `true` or `false`. A secret, a key of a
 * development stack and a realm seed are never listed: the realm row owns a
 * seed's value once the realm exists, and the screen shows no secret.
 */
export function isDeploymentSwitch(key: ConfigKey): boolean {
  return (
    key.role === 'deployment' &&
    !key.secret &&
    !key.developmentOnly &&
    SWITCH_NAME.test(key.name) &&
    (key.default === 'true' || key.default === 'false')
  );
}

/**
 * The deployment switches of `registry`, with the values this process parsed
 * (`config`, the server's `env`). A key the parsed configuration does not
 * hold as a boolean is left out: it is not a switch of this server.
 */
export function deploymentSwitches(
  registry: readonly ConfigKey[],
  config: Readonly<Record<string, unknown>>
): DeploymentSwitch[] {
  const seen = new Set<string>();
  const switches: DeploymentSwitch[] = [];
  for (const key of registry) {
    if (!isDeploymentSwitch(key) || seen.has(key.name)) continue;
    const value = config[key.name];
    if (typeof value !== 'boolean') continue;
    seen.add(key.name);
    switches.push({
      name: key.name,
      enabled: value,
      enabledByDefault: key.default === 'true',
      description: key.docs,
    });
  }
  return switches;
}

/** The answer of `serverInfo.get`, from this process's version, configuration and experimental items. */
export function buildServerInfo(input: {
  readonly version: string;
  readonly registry: readonly ConfigKey[];
  readonly config: Readonly<Record<string, unknown>>;
  readonly experimental: readonly ExperimentalItem[];
  readonly agentBearerLeafResources: readonly string[];
}): ServerInfo {
  return {
    version: input.version,
    switches: deploymentSwitches(input.registry, input.config),
    agentBearerLeafResources: [...input.agentBearerLeafResources],
    experimental: input.experimental.map((item) => ({
      feature: item.id,
      title: item.title,
      description: item.description,
      docs: experimentalDocsUrl(item),
    })),
  };
}
