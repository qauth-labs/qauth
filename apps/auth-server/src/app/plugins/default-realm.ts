import type { FastifyInstance, FastifyPluginOptions } from 'fastify';
import fp from 'fastify-plugin';

import {
  bootDefaultRealm,
  type DefaultRealmBootSettings,
} from '../helpers/default-realm-boot';

/** Options for {@link defaultRealmPlugin}: the settings the boot step reads. */
export interface DefaultRealmPluginOptions
  extends FastifyPluginOptions, DefaultRealmBootSettings {}

/** The default realm, as a request may ask for it ({@link defaultRealmPlugin}). */
export interface ServerDefaultRealm {
  /**
   * The id of the realm the boot step found or created. `null` until the step
   * ran, and on a process that does not run it.
   */
  id: string | null;
}

declare module 'fastify' {
  interface FastifyInstance {
    /**
     * The realm this process creates at start when it is missing, which
     * `realms.delete` refuses to delete (#1836). By its id: a request never
     * finds a realm by `DEFAULT_REALM_NAME`.
     */
    defaultRealm: ServerDefaultRealm;
  }
}

export const DEFAULT_REALM_PLUGIN_NAME = '@qauth-labs/default-realm';

/**
 * The default realm's boot step (ADR-019 Decision 1, issue #484).
 *
 * Runs `bootDefaultRealm` in an `onReady` hook. `listen()` runs `ready()`
 * before it accepts a connection, so the step runs after the migrations, which
 * the migration runner applies before the server starts, and before the server
 * listens. A refusal rejects `ready()`, and `main.ts` exits.
 *
 * It keeps the realm's id on the instance, as `fastify.defaultRealm`.
 */
export const defaultRealmPlugin = fp<DefaultRealmPluginOptions>(
  async (fastify: FastifyInstance, options: DefaultRealmPluginOptions) => {
    for (const [decorator, plugin] of [
      ['db', 'database'],
      ['repositories', 'database'],
      ['policyStore', 'realm policy'],
    ] as const) {
      if (!fastify.hasDecorator(decorator)) {
        throw new Error(
          `The default realm plugin needs \`fastify.${decorator}\`: register the ${plugin} plugin first`
        );
      }
    }

    const settings: DefaultRealmBootSettings = {
      realmName: options.realmName,
      jwtIssuer: options.jwtIssuer,
      endpointHosts: options.endpointHosts,
      ...(options.passkeys === undefined ? {} : { passkeys: options.passkeys }),
      ...(options.seedKeysSet === undefined
        ? {}
        : { seedKeysSet: options.seedKeysSet }),
      ...(options.environmentSeeds === undefined
        ? {}
        : { environmentSeeds: options.environmentSeeds }),
    };
    const defaultRealm: ServerDefaultRealm = { id: null };
    fastify.decorate('defaultRealm', defaultRealm);
    fastify.addHook('onReady', async () => {
      const { realm } = await bootDefaultRealm(
        {
          db: fastify.db,
          realms: fastify.repositories.realms,
          policies: fastify.policyStore,
          log: fastify.log,
        },
        settings
      );
      defaultRealm.id = realm.id;
    });
  },
  { name: DEFAULT_REALM_PLUGIN_NAME }
);

export default defaultRealmPlugin;
