/**
 * The wire suite's configuration, read from the environment and nothing else.
 *
 * The suite is a client of a running QAuth (ADR-018 §5). It knows the server
 * only by the URLs and credentials below, never by importing its code: a helper
 * shared with the server could carry the same encoding bug on both sides and
 * hide it.
 */

/** The variable that confirms the target server may be written to. */
export const ALLOW_WRITES_VARIABLE = 'QAUTH_WIRE_ALLOW_WRITES';

/** A client the CI job provisions from `seed/clients.json` before the run. */
export interface SeededClient {
  readonly id: string;
  readonly secret: string;
}

export interface WireConfig {
  /**
   * The server's issuer identifier. Discovery must report exactly this value,
   * so it is used as given: no trailing slash is added or removed.
   */
  readonly baseUrl: string;
  /** Where admin operations go. Defaults to {@link baseUrl}. */
  readonly adminUrl: string;
  /** The confidential client from the seed manifest. */
  readonly confidentialClient: SeededClient;
  /**
   * Whether the target's realm runs the Shared Signals Framework transmitter
   * (`QAUTH_WIRE_SSF_TRANSMITTER=1`). Off unless set: a default deployment
   * serves no SSF metadata.
   */
  readonly ssfTransmitter: boolean;
  /**
   * The HTTP API of the mail sink the target delivers to
   * (`QAUTH_WIRE_MAIL_URL`, a Mailpit instance), or undefined. The suite signs
   * its account up on the hosted steps, which mail a code to the address, and
   * reads the code there. Without it the run has no account, and every test
   * that signs in fails and says so.
   */
  readonly mailUrl: string | undefined;
}

/** A configuration problem. The suite does not start when one is raised. */
export class WireConfigError extends Error {
  constructor(message: string) {
    super(`wire-suite: refusing to start. ${message}`);
    this.name = 'WireConfigError';
  }
}

type Environment = Readonly<Record<string, string | undefined>>;

function required(env: Environment, name: string): string {
  const value = env[name]?.trim();
  if (!value) {
    throw new WireConfigError(`${name} is not set.`);
  }
  return value;
}

/** An absolute http(s) URL with no query and no fragment, returned as given. */
function serverUrl(name: string, value: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new WireConfigError(`${name} is not an absolute URL: ${value}`);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new WireConfigError(`${name} must use http or https: ${value}`);
  }
  if (
    url.search !== '' ||
    url.hash !== '' ||
    value.includes('?') ||
    value.includes('#')
  ) {
    throw new WireConfigError(
      `${name} must have no query and no fragment: ${value}`
    );
  }
  return value;
}

/** @throws {WireConfigError} unless the run was confirmed to write to its servers */
function requireAllowWrites(env: Environment): void {
  if (env[ALLOW_WRITES_VARIABLE] === '1') return;
  throw new WireConfigError(
    `The suite creates users and uses clients on the server it targets. ` +
      `Set ${ALLOW_WRITES_VARIABLE}=1 to confirm that this server may be written to.`
  );
}

/**
 * Read and check the configuration.
 *
 * The write confirmation is checked FIRST, before anything else is read, so a
 * run against the wrong server stops before a single request is sent: the
 * suite registers users and uses the seeded clients.
 *
 * @throws {WireConfigError} when the confirmation is missing or a value is invalid
 */
export function readWireConfig(env: Environment = process.env): WireConfig {
  requireAllowWrites(env);

  const baseUrl = serverUrl('QAUTH_BASE_URL', required(env, 'QAUTH_BASE_URL'));
  const adminValue = env['QAUTH_ADMIN_URL']?.trim();
  const adminUrl = adminValue
    ? serverUrl('QAUTH_ADMIN_URL', adminValue)
    : baseUrl;

  const ssf = env['QAUTH_WIRE_SSF_TRANSMITTER'];
  if (ssf !== undefined && ssf !== '' && ssf !== '0' && ssf !== '1') {
    throw new WireConfigError(
      `QAUTH_WIRE_SSF_TRANSMITTER must be 1, 0 or unset: ${ssf}`
    );
  }

  const mailValue = env['QAUTH_WIRE_MAIL_URL']?.trim();
  const mailUrl = mailValue
    ? serverUrl('QAUTH_WIRE_MAIL_URL', mailValue)
    : undefined;

  return {
    baseUrl,
    adminUrl,
    confidentialClient: {
      id: required(env, 'QAUTH_WIRE_CLIENT_ID'),
      secret: required(env, 'QAUTH_WIRE_CLIENT_SECRET'),
    },
    ssfTransmitter: ssf === '1',
    mailUrl,
  };
}

/** The variable that names the server with the Authority Tree on. */
export const AUTHORITY_TREE_URL_VARIABLE = 'QAUTH_WIRE_AUTHORITY_TREE_BASE_URL';

/**
 * The second server of a run (#1728): one with `AUTHORITY_TREE_ENABLED` on,
 * which the Vitest project `authority-tree` talks to and no other does.
 * `scripts/authority-tree-server/server.sh` starts it and prints these settings.
 */
export interface AuthorityTreeConfig {
  /** The server's issuer identifier, used as given. */
  readonly baseUrl: string;
  /** The private keys of the clients of `seed/authority-tree.json`, by `client_id`. */
  readonly keysFile: string;
  /** As {@link WireConfig.mailUrl}; required, since every test of the project signs in. */
  readonly mailUrl: string;
}

/**
 * Whether this run has a server with the Authority Tree on. Without one the
 * project `authority-tree` is left out.
 */
export function hasAuthorityTree(env: Environment = process.env): boolean {
  return Boolean(env[AUTHORITY_TREE_URL_VARIABLE]?.trim());
}

/**
 * Read and check the configuration of the project `authority-tree`, the write
 * confirmation first.
 *
 * @throws {WireConfigError} when the confirmation is missing or a value is missing or invalid
 */
export function readAuthorityTreeConfig(
  env: Environment = process.env
): AuthorityTreeConfig {
  requireAllowWrites(env);
  return {
    baseUrl: serverUrl(
      AUTHORITY_TREE_URL_VARIABLE,
      required(env, AUTHORITY_TREE_URL_VARIABLE)
    ),
    keysFile: required(env, 'QAUTH_WIRE_AUTHORITY_TREE_KEYS_FILE'),
    mailUrl: serverUrl(
      'QAUTH_WIRE_MAIL_URL',
      required(env, 'QAUTH_WIRE_MAIL_URL')
    ),
  };
}

/**
 * Hold a server to being one with the Authority Tree on, by what its metadata
 * says: it is `baseUrl` and lists `authorization_details_types_supported`, which
 * a server does while the switch is on and at no other time. Against any other
 * server most cases of the project would still be refused, for another reason.
 *
 * @throws {WireConfigError} when it is another server or its metadata does not answer
 */
export async function requireAuthorityTree(baseUrl: string): Promise<void> {
  const url = serverPath(baseUrl, '/.well-known/oauth-authorization-server');
  let metadata: Record<string, unknown>;
  try {
    const response = await fetch(url, { redirect: 'manual' });
    if (response.status !== 200) throw new Error(`answered ${response.status}`);
    metadata = (await response.json()) as Record<string, unknown>;
  } catch (error) {
    throw new WireConfigError(
      `${AUTHORITY_TREE_URL_VARIABLE} names no server that answers at ${url}: ` +
        (error instanceof Error ? error.message : String(error))
    );
  }
  if (metadata['issuer'] !== baseUrl)
    throw new WireConfigError(
      `${AUTHORITY_TREE_URL_VARIABLE} is ${baseUrl}, and the server there is ${String(metadata['issuer'])}.`
    );
  if (!Array.isArray(metadata['authorization_details_types_supported']))
    throw new WireConfigError(
      `The server at ${baseUrl} does not advertise authorization_details_types_supported: ` +
        'start it with AUTHORITY_TREE_ENABLED=true.'
    );
}

let cachedTree: AuthorityTreeConfig | undefined;

/** The configuration of the project `authority-tree`, read once per test worker. */
export function authorityTreeConfig(): AuthorityTreeConfig {
  cachedTree ??= readAuthorityTreeConfig();
  return cachedTree;
}

let cached: WireConfig | undefined;

/** The configuration of this run, read once per test worker. */
export function wireConfig(): WireConfig {
  cached ??= readWireConfig();
  return cached;
}

/**
 * A URL on the server, from a path that starts with `/`.
 *
 * A terminating `/` on the base is dropped first, which is how OIDC Discovery
 * 1.0 §4.1 builds the well-known URL from an issuer that has a path.
 */
export function serverPath(base: string, path: string): string {
  if (!path.startsWith('/')) {
    throw new Error(`serverPath expects an absolute path, got "${path}"`);
  }
  return `${base.replace(/\/$/, '')}${path}`;
}
