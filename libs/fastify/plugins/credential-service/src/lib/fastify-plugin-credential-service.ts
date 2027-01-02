import { EGRESS_PLUGIN_NAME } from '@qauth-labs/fastify-plugin-egress';
import {
  type CredentialAnswer,
  type CredentialRequest,
  type CredentialServicePorts,
  type FindUpstreamIdentity,
  loadCredentialAdapters,
  type LoadCredentialAdaptersOptions,
  type LoadedCredentialAdapter,
  skippedCredentialAdapterMessage,
  vendCredential,
} from '@qauth-labs/server-credential-service';
import type { FastifyInstance } from 'fastify';
import fp from 'fastify-plugin';

import packageJson from '../../package.json';

/** The credential service of this process (ADR-014 §9, #1716). */
export interface CredentialService {
  /** The adapters whose code this process runs, by name. Empty while a switch keeps them out. */
  readonly adapters: ReadonlyMap<string, LoadedCredentialAdapter>;
  /** Decide and record one request, and get its credential; see `vendCredential`. */
  vend(
    request: CredentialRequest,
    call: Pick<
      CredentialServicePorts,
      'log' | 'holderNow' | 'isCallerGone' | 'record'
    >
  ): Promise<CredentialAnswer>;
}

declare module 'fastify' {
  interface FastifyInstance {
    /** On a process that serves the credential service's route (`api`), and on no other. */
    credentialService: CredentialService;
  }
}

/**
 * TEST SUPPORT — an adapter's package served from memory, and the identity it gets
 * credentials from. Refused unless NODE_ENV is `test`.
 */
export interface CredentialServiceTestSupport extends Pick<
  LoadCredentialAdaptersOptions,
  'importPackage' | 'readManifest'
> {
  readonly findIdentity?: FindUpstreamIdentity;
}

/** Options of {@link credentialServicePlugin}. */
export interface CredentialServicePluginOptions extends Pick<
  LoadCredentialAdaptersOptions,
  'packages' | 'authorityTreeEnabled' | 'pluginApiEnabled'
> {
  /** `NODE_ENV`, which the test support needs to be `test`. */
  readonly nodeEnv: string;
  readonly testSupport?: CredentialServiceTestSupport;
}

/** No deployment has an identity on a platform yet: what it is configured with comes with #1731. */
const noIdentity: FindUpstreamIdentity = async () => undefined;

/**
 * Load the credential adapters of this deployment and decorate
 * `fastify.credentialService`. A listed package that a switch keeps out is named in a
 * `warn` line with the reason; one that cannot be used rejects, and the boot fails.
 * Register it after the egress client, and only on a process that serves the route.
 */
export const credentialServicePlugin = fp<CredentialServicePluginOptions>(
  async (fastify: FastifyInstance, options: CredentialServicePluginOptions) => {
    const { testSupport, nodeEnv } = options;
    if (testSupport !== undefined && nodeEnv !== 'test')
      throw new Error(
        'The credential service test support (an importer, a manifest reader or an identity) is refused unless NODE_ENV is test'
      );
    const {
      importPackage,
      readManifest,
      findIdentity = noIdentity,
    } = testSupport ?? {};
    const { adapters, skipped } = await loadCredentialAdapters({
      packages: options.packages,
      authorityTreeEnabled: options.authorityTreeEnabled,
      pluginApiEnabled: options.pluginApiEnabled,
      ...(importPackage === undefined ? {} : { importPackage }),
      ...(readManifest === undefined ? {} : { readManifest }),
    });
    for (const adapter of skipped)
      fastify.log.warn(
        { credentialAdapter: adapter.package, reason: adapter.reason },
        skippedCredentialAdapterMessage(adapter)
      );
    for (const [name, { package: packageName, adapter }] of adapters)
      fastify.log.info(
        {
          credentialAdapter: packageName,
          name,
          contract: adapter.contract,
          deletable: adapter.deletable,
        },
        `Credential adapter ${packageName} loaded: ${name}`
      );
    const service: CredentialService = {
      adapters,
      vend: (request, call) =>
        vendCredential(request, {
          egress: fastify.egress,
          findIdentity,
          ...call,
        }),
    };
    fastify.decorate('credentialService', service);
  },
  {
    name: packageJson.name,
    dependencies: [EGRESS_PLUGIN_NAME],
  }
);
