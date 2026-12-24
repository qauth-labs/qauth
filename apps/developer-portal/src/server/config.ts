const AUTH_SERVER_URL = process.env['AUTH_SERVER_URL'];

// This module is server-only (it reads process.env). The bundler can still
// pull it into a client chunk via the server actions, where process.env is
// empty — so only enforce the required vars on the server. Client code never
// calls the auth server itself: it goes through the portal's server functions,
// so no address is built into it (environment.test.ts). The portal's sign-in
// settings are read by server/settings.ts.
if (import.meta.env.SSR) {
  if (!AUTH_SERVER_URL) {
    throw new Error('Missing required environment variable: AUTH_SERVER_URL');
  }
}

export const env = {
  AUTH_SERVER_URL,
} as const;
