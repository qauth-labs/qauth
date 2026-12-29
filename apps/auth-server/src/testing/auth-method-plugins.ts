import {
  AUTH_METHOD_CONTRACT,
  type AuthMethod,
  UPSTREAM_STEP_URN,
} from '@qauth-labs/fastify-plugin-federation';
import { z } from 'zod';

/**
 * TEST SUPPORT — fixture AuthMethod plugins (#600), for the plugin runtime's
 * unit and container tests. A fixture is a minimal method on the contract,
 * with a config whose `clientSecret` is a secret member; its callback hands
 * back nothing a real sign-in could use.
 */

/** The config of a fixture plugin. */
export const fixturePluginConfigSchema = z.object({
  issuer: z.url(),
  clientId: z.string().min(1).max(64),
  clientSecret: z.string().min(1).max(256).meta({ writeOnly: true }),
});

/** Options of {@link fixturePluginMethod}. */
export interface FixturePluginOptions {
  /** The method's `type`, its route segment. */
  readonly type: string;
  /** The method's `id`; its type by default. */
  readonly id?: string;
  /** The contract it declares; this server's by default. */
  readonly contract?: string;
}

/** A fixture method: a callback under `/callback`, and a bounce from a POST to it. */
export function fixturePluginMethod(options: FixturePluginOptions): AuthMethod {
  return {
    contract: (options.contract ??
      AUTH_METHOD_CONTRACT) as typeof AUTH_METHOD_CONTRACT,
    type: options.type,
    id: options.id ?? options.type,
    display: { name: 'Fixture provider' },
    configSchema: fixturePluginConfigSchema,
    steps: [UPSTREAM_STEP_URN],
    routes: [
      {
        kind: 'callback',
        method: 'GET',
        path: '/callback',
        handle: async () => ({ kind: 'failed', reason: 'invalid_response' }),
      },
      {
        kind: 'bounce',
        method: 'POST',
        path: '/callback',
        handle: async (request) => {
          const state = request.form['state'];
          const query: Record<string, string> =
            typeof state === 'string' ? { state } : {};
          return { to: '/callback', query };
        },
      },
    ],
    start: async () => ({
      redirectTo: 'https://provider.example/authorize',
      transaction: {},
      binding: 'fixture-binding-0123456789',
    }),
    verify: async () =>
      Promise.reject(new Error('the fixture verifies nothing')),
    extractAttributes: () => [],
  };
}

/**
 * Plugin packages over named fixture modules, as the loader's test support
 * takes them: the `import()` of each, and the manifest its build would ship
 * (#950). A name it does not hold is "not installed", as Node answers.
 */
export { pluginPackages as fixturePluginPackages } from '@qauth-labs/fastify-plugin-federation/src/testing/upstream-oidc-fixtures';
