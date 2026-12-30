import { UsageError } from '../errors';

/**
 * THE REMOTE MODE'S SETTINGS (#532): where the admin API and the operator
 * realm's issuer are, and which credential the CLI gets its admin token
 * with. Each comes from a flag or, without it, from the environment:
 *
 * | Flag          | Environment            | What it is                                                     |
 * | ------------- | ---------------------- | -------------------------------------------------------------- |
 * | `--admin-url` | `QAUTH_ADMIN_URL`      | The admin listener's URL, as its `ADMIN_API_BASE_URL` names it. |
 * | `--issuer`    | `QAUTH_ISSUER`         | The operator realm's issuer, whose token endpoint issues the token. |
 * | `--client-id` | `QAUTH_CLIENT_ID`      | The service account's client, with a key file.                 |
 * | `--key-file`  | `QAUTH_KEY_FILE`       | The service account's private key (a JWK).                     |
 * | —             | `QAUTH_WORKLOAD_TOKEN` | A CI platform's workload token, exchanged once.                |
 *
 * A workload token is taken from the environment only: an argument is seen
 * by every user of the machine who lists its processes.
 */

/** The flags every remote command takes, for `node:util`'s `parseArgs`. */
export const REMOTE_FLAGS = Object.freeze({
  'admin-url': { type: 'string' },
  issuer: { type: 'string' },
  'client-id': { type: 'string' },
  'key-file': { type: 'string' },
} as const);

/** The environment variables of the remote mode. */
export const REMOTE_ENV = Object.freeze({
  adminUrl: 'QAUTH_ADMIN_URL',
  issuer: 'QAUTH_ISSUER',
  clientId: 'QAUTH_CLIENT_ID',
  keyFile: 'QAUTH_KEY_FILE',
  workloadToken: 'QAUTH_WORKLOAD_TOKEN',
} as const);

/** The remote mode's part of every command's usage. */
export const REMOTE_USAGE = [
  'Remote mode (each flag falls back to its environment variable):',
  '  --admin-url <url>    the admin API listener, as ADMIN_API_BASE_URL names it (QAUTH_ADMIN_URL)',
  "  --issuer <url>       the operator realm's issuer, whose token endpoint issues the admin token",
  '                       (QAUTH_ISSUER)',
  'Credentials, one of:',
  "  --key-file <path>    the service account's private key, a JSON Web Key (QAUTH_KEY_FILE),",
  "  --client-id <id>     with the service account's client_id (QAUTH_CLIENT_ID): private_key_jwt",
  '  QAUTH_WORKLOAD_TOKEN a CI workload token in the environment, exchanged for an admin token',
].join('\n');

/** How the CLI gets its admin token. */
export type Credentials =
  | {
      /** A client assertion signed with the service account's key (`private_key_jwt`). */
      readonly kind: 'service-account-key';
      readonly clientId: string;
      readonly keyFile: string;
    }
  | {
      /** A CI platform's workload token, exchanged at the token endpoint (RFC 8693). */
      readonly kind: 'workload-token';
      readonly token: string;
    };

/** Where the CLI calls, and with what. */
export interface RemoteOptions {
  /** The admin listener's URL, without a trailing slash. */
  readonly adminUrl: string;
  /** The operator realm's issuer, exactly as given. */
  readonly issuer: string;
  readonly credentials: Credentials;
}

/** The parsed values of {@link REMOTE_FLAGS}. */
export interface RemoteFlagValues {
  readonly 'admin-url'?: string;
  readonly issuer?: string;
  readonly 'client-id'?: string;
  readonly 'key-file'?: string;
}

/** A loopback host name, as the URL parser writes it. */
export function isLoopback(hostname: string): boolean {
  return (
    hostname === 'localhost' ||
    hostname === '[::1]' ||
    /^127(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(hostname)
  );
}

/**
 * `value` as a URL the CLI sends a token or a credential to: `https`, or
 * `http` to this machine alone, with no user information, query or fragment.
 */
function serverUrl(value: string, what: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new UsageError(`${what} is not a URL.`);
  }
  if (
    url.protocol !== 'https:' &&
    !(url.protocol === 'http:' && isLoopback(url.hostname))
  ) {
    throw new UsageError(
      `${what} must be an https URL: a token travels over TLS, or plain http to this machine alone.`
    );
  }
  if (
    url.username !== '' ||
    url.password !== '' ||
    url.search !== '' ||
    url.hash !== ''
  ) {
    throw new UsageError(
      `${what} must carry no user name, password, query or fragment.`
    );
  }
  return url;
}

/** The value of a setting: its flag, or else its environment variable; empty counts as unset. */
function setting(
  flag: string | undefined,
  env: Readonly<Record<string, string | undefined>>,
  name: string
): string | undefined {
  const value = flag ?? env[name];
  return value === undefined || value === '' ? undefined : value;
}

/**
 * The remote options of a command, from its flags and the environment.
 *
 * @throws UsageError when a setting is missing or malformed, or the
 *   credentials are missing, incomplete or two at once
 */
export function remoteOptionsOf(
  values: RemoteFlagValues,
  env: Readonly<Record<string, string | undefined>>
): RemoteOptions {
  const adminUrl = setting(values['admin-url'], env, REMOTE_ENV.adminUrl);
  if (adminUrl === undefined) {
    throw new UsageError(
      `Give the admin API's URL: --admin-url, or ${REMOTE_ENV.adminUrl}.`
    );
  }
  const issuer = setting(values.issuer, env, REMOTE_ENV.issuer);
  if (issuer === undefined) {
    throw new UsageError(
      `Give the operator realm's issuer: --issuer, or ${REMOTE_ENV.issuer}.`
    );
  }
  serverUrl(issuer, 'The issuer');
  const admin = serverUrl(adminUrl, 'The admin URL');

  const keyFile = setting(values['key-file'], env, REMOTE_ENV.keyFile);
  const workloadToken = setting(undefined, env, REMOTE_ENV.workloadToken);
  if (keyFile !== undefined && workloadToken !== undefined) {
    throw new UsageError(
      `Give one credential: a key file (--key-file or ${REMOTE_ENV.keyFile}) or ${REMOTE_ENV.workloadToken}, not both.`
    );
  }
  let credentials: Credentials;
  if (keyFile !== undefined) {
    const clientId = setting(values['client-id'], env, REMOTE_ENV.clientId);
    if (clientId === undefined) {
      throw new UsageError(
        `A key file signs for a service account's client: give its client_id with --client-id, or ${REMOTE_ENV.clientId}.`
      );
    }
    credentials = { kind: 'service-account-key', clientId, keyFile };
  } else if (workloadToken !== undefined) {
    credentials = { kind: 'workload-token', token: workloadToken.trim() };
  } else {
    throw new UsageError(
      `Give a credential: a service account's key file (--key-file and --client-id), or a workload token in ${REMOTE_ENV.workloadToken}.`
    );
  }

  return {
    adminUrl: admin.href.replace(/\/+$/, ''),
    issuer,
    credentials,
  };
}
