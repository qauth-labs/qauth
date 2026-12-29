/** What the portal's server functions need to know of the deployment. */
export interface PortalConfig {
  /** Base URL the portal's server reaches the auth-server on. */
  readonly AUTH_SERVER_URL: string;
}

/** The configuration `variables` holds. Throws, naming the variable, when a required one is missing. */
export function readPortalConfig(
  variables: Readonly<Record<string, string | undefined>>
): PortalConfig {
  const AUTH_SERVER_URL = variables['AUTH_SERVER_URL'];
  if (!AUTH_SERVER_URL) {
    throw new Error('Missing required environment variable: AUTH_SERVER_URL');
  }
  return { AUTH_SERVER_URL };
}

let configured: PortalConfig | undefined;

/**
 * The deployment's configuration, read from the process environment on first
 * use. The server reads it before it listens (`node-entry.ts`), so a missing
 * variable stops it there. Importing this module reads nothing: the bundler can
 * pull it into a client chunk through the server actions, where there is no
 * environment, and a test passes the client a configuration of its own.
 */
export function portalConfig(): PortalConfig {
  // Each variable by its name, as settings.ts does: the configuration registry's test
  // (libs/server/config) finds what the portal reads by these.
  configured ??= readPortalConfig({
    AUTH_SERVER_URL: process.env['AUTH_SERVER_URL'],
  });
  return configured;
}
