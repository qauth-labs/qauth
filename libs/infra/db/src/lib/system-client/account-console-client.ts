/**
 * The account console's client (issue #684): the row the account console
 * (`apps/account-console`) signs people in with, written from the operator's
 * configuration by the migration runner, as the system client is (#631).
 *
 * The console is a client of the realm it serves (ADR-019 Decision 3): a
 * `private_key_jwt` client with the `web_redirect` first-party profile, whose
 * callback and post-logout redirect URI are the console's own
 * (`<console>/auth/callback`, `<console>/signed-out`), and which may obtain
 * tokens for the account API: its audience and its two scopes, beside
 * `openid`. Those are reserved values, which only an operator gives a client.
 *
 * What a run writes is {@link accountConsoleClientColumns}: the columns the
 * system client's provisioner writes, and the audience, the scopes and the
 * post-logout redirect URI, so a row changed by hand is brought back to what
 * the console needs. It never changes the row's name, description, `enabled`
 * or `suspended`, so an operator's suspension survives a run. A row that can
 * never be first party (a developer's, an agent, a dynamic or CIMD
 * registration, a service account's) is refused by name and left as it is.
 */
import {
  ACCOUNT_API_AUDIENCE,
  authorizationResponseParameterIn,
  isLoopbackHost,
  redirectTarget,
} from '@qauth-labs/shared-validation';
import { z } from 'zod';

import {
  DEFAULT_REALM_NAME,
  type OperatorClientColumns,
  type OperatorClientResult,
  type OperatorDb,
  operatorEnvValue,
  operatorJwksSchema,
  operatorJwksUriSchema,
  provisionOperatorClient,
  REFUSAL_TEXT,
  webRedirectColumns,
  withOperatorDb,
} from './provision';

/** The `client_id` the account console uses when `ACCOUNT_CONSOLE_CLIENT_ID` is unset. */
export const DEFAULT_ACCOUNT_CONSOLE_CLIENT_ID = 'account-console';

/** The written reason stored with the console's profile. */
export const DEFAULT_ACCOUNT_CONSOLE_REASON =
  "QAuth's account console: the web front-end where this deployment's people manage their own accounts.";

/** The console's callback, under its URL (`apps/account-console`, `CALLBACK_PATH`). */
export const ACCOUNT_CONSOLE_CALLBACK_PATH = '/auth/callback';

/** Where the realm sends the browser after a sign-out (`SIGNED_OUT_PATH`). */
export const ACCOUNT_CONSOLE_SIGNED_OUT_PATH = '/signed-out';

/**
 * The scopes the console asks for: `openid`, without which the realm issues
 * no ID token, and the account API's read and write scopes.
 */
export const ACCOUNT_CONSOLE_SCOPES: readonly string[] = Object.freeze([
  'openid',
  'qauth:account:read',
  'qauth:account:write',
]);

/** Whether `uri` passes the realm's rule for a redirect URI, and carries no response parameter. */
function isRedirectUri(uri: string): boolean {
  return (
    redirectTarget(uri) !== undefined &&
    authorizationResponseParameterIn(uri) === undefined
  );
}

/**
 * The console's URL, as the console itself takes it (`ACCOUNT_CONSOLE_URL`):
 * https, or http on a loopback address for a console run locally, with no
 * user, password, path, query or fragment. Its callback and its signed-out
 * page must pass the realm's rule for a redirect URI.
 */
const consoleUrlSchema = z
  .string()
  .max(2048)
  .refine(
    (value) => {
      let url: URL;
      try {
        url = new URL(value);
      } catch {
        return false;
      }
      const secure =
        url.protocol === 'https:' ||
        (url.protocol === 'http:' && isLoopbackHost(url.hostname));
      if (!secure) return false;
      if (
        url.username !== '' ||
        url.password !== '' ||
        url.search !== '' ||
        url.hash !== ''
      ) {
        return false;
      }
      if (url.pathname !== '/') return false;
      return (
        isRedirectUri(`${url.origin}${ACCOUNT_CONSOLE_CALLBACK_PATH}`) &&
        isRedirectUri(`${url.origin}${ACCOUNT_CONSOLE_SIGNED_OUT_PATH}`)
      );
    },
    {
      error: (issue) =>
        `"${String(issue.input)}": the account console's URL must be an https origin, or an http origin on a loopback address, with no user, password, path, query or fragment`,
    }
  );

/** The account console's client as an operator configures it. */
export const accountConsoleClientSpecSchema = z
  .object({
    client_id: z
      .string()
      .min(1)
      .max(255)
      .default(DEFAULT_ACCOUNT_CONSOLE_CLIENT_ID),
    url: consoleUrlSchema,
    jwks: operatorJwksSchema.optional(),
    jwks_uri: operatorJwksUriSchema.optional(),
    first_party_reason: z
      .string()
      .trim()
      .min(1)
      .max(1000)
      .default(DEFAULT_ACCOUNT_CONSOLE_REASON),
  })
  .strict()
  .refine((spec) => Boolean(spec.jwks) !== Boolean(spec.jwks_uri), {
    message:
      "the account console authenticates with private_key_jwt: set exactly one of jwks and jwks_uri, the console's public keys",
    path: ['jwks'],
  });

export type AccountConsoleClientSpec = z.output<
  typeof accountConsoleClientSpecSchema
>;
export type AccountConsoleClientSpecInput = z.input<
  typeof accountConsoleClientSpecSchema
>;

/** The columns a run writes on the console's client, from its spec. */
export function accountConsoleClientColumns(
  spec: AccountConsoleClientSpec
): OperatorClientColumns {
  const origin = new URL(spec.url).origin;
  return {
    ...webRedirectColumns({
      jwks: spec.jwks,
      jwks_uri: spec.jwks_uri,
      redirect_uris: [`${origin}${ACCOUNT_CONSOLE_CALLBACK_PATH}`],
      first_party_reason: spec.first_party_reason,
    }),
    postLogoutRedirectUris: [`${origin}${ACCOUNT_CONSOLE_SIGNED_OUT_PATH}`],
    audience: [ACCOUNT_API_AUDIENCE],
    scopes: [...ACCOUNT_CONSOLE_SCOPES],
  };
}

/**
 * Provision the account console's client in the realm named `realm`: create
 * it, or rewrite the columns this module owns, recording a change of its
 * profile. Idempotent. The realm must exist.
 */
export async function provisionAccountConsoleClient(
  db: OperatorDb,
  realm: string,
  spec: AccountConsoleClientSpec
): Promise<OperatorClientResult> {
  return provisionOperatorClient(
    db,
    realm,
    spec.client_id,
    accountConsoleClientColumns(spec),
    {
      name: 'Account console',
      audience: [ACCOUNT_API_AUDIENCE],
    }
  );
}

/**
 * {@link provisionAccountConsoleClient} on its own connection to
 * `connectionString`, closed afterwards: what the migration runner calls once
 * the migrations are applied.
 */
export async function provisionAccountConsoleClientAt(
  connectionString: string,
  realm: string,
  spec: AccountConsoleClientSpec
): Promise<OperatorClientResult> {
  return withOperatorDb(connectionString, (db) =>
    provisionAccountConsoleClient(db, realm, spec)
  );
}

/** The environment keys the migration runner reads for the account console's client. */
export const ACCOUNT_CONSOLE_CLIENT_ENV = Object.freeze({
  jwks: 'ACCOUNT_CONSOLE_CLIENT_JWKS',
  jwksUri: 'ACCOUNT_CONSOLE_CLIENT_JWKS_URI',
  url: 'ACCOUNT_CONSOLE_URL',
  clientId: 'ACCOUNT_CONSOLE_CLIENT_ID',
  realm: 'ACCOUNT_CONSOLE_REALM',
  defaultRealm: 'DEFAULT_REALM_NAME',
} as const);

/** What the migration runner reads from its environment. */
export type AccountConsoleClientEnvConfig =
  | { readonly configured: false }
  | {
      readonly configured: true;
      readonly realm: string;
      readonly spec: AccountConsoleClientSpec;
    }
  | { readonly configured: 'invalid'; readonly problems: readonly string[] };

/**
 * Read the account console client's configuration from the migration
 * runner's environment (#684):
 *
 * - `ACCOUNT_CONSOLE_CLIENT_JWKS_URI` (an https URL) or
 *   `ACCOUNT_CONSOLE_CLIENT_JWKS` (a JSON JWK Set): the console's public keys.
 *   Setting one turns provisioning on; with neither, the runner leaves the
 *   console's client alone. Setting both is refused.
 * - `ACCOUNT_CONSOLE_URL`: the console's URL, required with them. The console
 *   reads the same variable, so it alone turns nothing on.
 * - `ACCOUNT_CONSOLE_CLIENT_ID` (default `account-console`): the same value
 *   the console reads.
 * - `ACCOUNT_CONSOLE_REALM`: the realm the console serves, the one its issuer
 *   names; by default `DEFAULT_REALM_NAME`, or `master`.
 */
export function accountConsoleClientConfigFromEnv(
  env: Readonly<Record<string, string | undefined>>
): AccountConsoleClientEnvConfig {
  const jwksText = operatorEnvValue(env, ACCOUNT_CONSOLE_CLIENT_ENV.jwks);
  const jwksUri = operatorEnvValue(env, ACCOUNT_CONSOLE_CLIENT_ENV.jwksUri);
  if (jwksText === undefined && jwksUri === undefined)
    return { configured: false };

  const url = operatorEnvValue(env, ACCOUNT_CONSOLE_CLIENT_ENV.url);
  if (url === undefined) {
    return {
      configured: 'invalid',
      problems: [
        `${ACCOUNT_CONSOLE_CLIENT_ENV.jwks} or ${ACCOUNT_CONSOLE_CLIENT_ENV.jwksUri} is set without ${ACCOUNT_CONSOLE_CLIENT_ENV.url}: set the console's URL too, or neither`,
      ],
    };
  }

  let jwks: unknown;
  if (jwksText !== undefined) {
    try {
      jwks = JSON.parse(jwksText);
    } catch {
      return {
        configured: 'invalid',
        problems: [
          `${ACCOUNT_CONSOLE_CLIENT_ENV.jwks} is not JSON: write the JWK Set, {"keys": [...]}`,
        ],
      };
    }
  }

  const parsed = accountConsoleClientSpecSchema.safeParse({
    client_id:
      operatorEnvValue(env, ACCOUNT_CONSOLE_CLIENT_ENV.clientId) ??
      DEFAULT_ACCOUNT_CONSOLE_CLIENT_ID,
    url,
    ...(jwks === undefined ? {} : { jwks }),
    ...(jwksUri === undefined ? {} : { jwks_uri: jwksUri }),
  });
  if (!parsed.success) {
    const names: Record<string, string> = {
      client_id: ACCOUNT_CONSOLE_CLIENT_ENV.clientId,
      url: ACCOUNT_CONSOLE_CLIENT_ENV.url,
      jwks: ACCOUNT_CONSOLE_CLIENT_ENV.jwks,
      jwks_uri: ACCOUNT_CONSOLE_CLIENT_ENV.jwksUri,
    };
    return {
      configured: 'invalid',
      problems: parsed.error.issues.map((issue) => {
        const key =
          typeof issue.path[0] === 'string' ? names[issue.path[0]] : undefined;
        return key === undefined ? issue.message : `${key}: ${issue.message}`;
      }),
    };
  }
  return {
    configured: true,
    realm:
      operatorEnvValue(env, ACCOUNT_CONSOLE_CLIENT_ENV.realm) ??
      operatorEnvValue(env, ACCOUNT_CONSOLE_CLIENT_ENV.defaultRealm) ??
      DEFAULT_REALM_NAME,
    spec: parsed.data,
  };
}

/** One line saying what {@link provisionAccountConsoleClient} did, for an operator's terminal. */
export function describeAccountConsoleClientResult(
  result: OperatorClientResult
): string {
  switch (result.status) {
    case 'realm_not_found':
      return (
        `The account console's client was not provisioned: realm "${result.realm}" does not exist yet. ` +
        'Create it (the auth server creates the default realm at its first boot), then run this again.'
      );
    case 'refused':
      return (
        `The account console's client was not provisioned: client "${result.clientId}" in realm ` +
        `"${result.realm}" is ${REFUSAL_TEXT[result.reason]}, which can never be first party. ` +
        'Nothing was changed. Set ACCOUNT_CONSOLE_CLIENT_ID to an unused client id, on this tool and on the account console alike.'
      );
    case 'created':
      return `Provisioned the account console's client "${result.clientId}" in realm "${result.realm}": private_key_jwt, first-party profile web_redirect, the account API's audience and scopes.`;
    case 'updated':
      return `Re-provisioned the account console's client "${result.clientId}" in realm "${result.realm}": private_key_jwt, first-party profile web_redirect, the account API's audience and scopes.`;
    case 'unchanged':
      return `The account console's client "${result.clientId}" in realm "${result.realm}" is already provisioned as configured.`;
  }
}
