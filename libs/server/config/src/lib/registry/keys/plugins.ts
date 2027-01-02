import { defineKeys } from '../types';

/**
 * AuthMethod plugins (ADR-019 Decision 12, ADR-018 §4, issue #600) and credential
 * adapters (ADR-014 §9, #1716): the keys of `pluginsEnvSchema`.
 *
 * `AUTH_METHOD_PLUGINS` and `AGENT_CREDENTIAL_ADAPTERS` are `advanced`: the plugin runtime is new and its
 * surface may still change in a minor release. `PLUGIN_API_ENABLED` is
 * `experimental`: it is the switch of the experimental item `plugin-api`,
 * which warns at boot while it is on.
 */
export const PLUGIN_KEYS = defineKeys([
  {
    name: 'AUTH_METHOD_PLUGINS',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    // Loaded only where the sign-in pages mount them or the admin API
    // configures them.
    digestRoles: ['web', 'admin'],
    owner: 'plugins',
    default: '',
    since: '0.2.0',
    docs: 'The AuthMethod plugin packages to load at boot, by npm package name, comma-separated; the operator installs them with the deployment, and a package that is not a valid plugin stops the boot.',
  },
  {
    name: 'AGENT_CREDENTIAL_ADAPTERS',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    // Loaded only where the credential service's route is.
    digestRoles: ['api'],
    owner: 'plugins',
    default: '',
    since: '0.4.5',
    docs: 'The credential adapter packages to load at boot, by npm package name, comma-separated: each lets the agents of an Authority Tree get short-lived credentials of one outside platform at `/credentials/v1-rc.0`; the operator installs them with the deployment, each loads only while `AUTHORITY_TREE_ENABLED` and `PLUGIN_API_ENABLED` are on, and the boot says why one is skipped; a package that is not a valid adapter stops the boot.',
  },
  {
    name: 'PLUGIN_API_ENABLED',
    tier: 'experimental',
    role: 'deployment',
    digest: 'shared',
    digestRoles: ['web', 'api', 'admin'],
    owner: 'plugins',
    default: 'false',
    since: '0.2.0',
    docs: "Turn on the experimental plugin API, so a plugin outside QAuth's first-party list loads, and a credential adapter of `AGENT_CREDENTIAL_ADAPTERS`; with it off, such a plugin is skipped and the boot says why.",
  },
]);
