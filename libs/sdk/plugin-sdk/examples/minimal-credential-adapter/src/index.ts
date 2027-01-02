/**
 * A minimal credential adapter, written against `@qauth-labs/plugin-sdk` alone:
 * the shape of one in its own repository. It is for the Example Host, a code
 * host that does not exist: `mock-host/` plays it.
 *
 * The host gives an app a token for an hour, for some repositories of one
 * installation and with one level for each permission. It says every id as a
 * JSON number past the safe integer range, answers a former name with a
 * redirect, and reads a list that a token request leaves out as everything.
 */
import {
  CREDENTIAL_ADAPTER_CONTRACT,
  type CredentialAdapter,
  type CredentialAdapterContext,
  type CredentialAdapterEgressRequest,
  type CredentialAdapterEgressResponse,
  CredentialAdapterError,
  credentialAdapterErrorCode,
} from '@qauth-labs/plugin-sdk/credential-adapter';
import { z } from 'zod';

/** No secret: the key of the app stays with QAuth, which signs each assertion. */
const configSchema = z.strictObject({
  /** The host's address: people host it themselves too. */
  origin: z.url({ protocol: /^https$/ }).default('https://code.example'),
});

/** The config of this adapter. */
export type ExampleHostConfig = z.output<typeof configSchema>;

type Context = CredentialAdapterContext<ExampleHostConfig>;

/** The permissions of an agent's rights, `<name>:<level>`. */
const PERMISSIONS: ReadonlySet<string> = new Set([
  'sources:read',
  'sources:write',
  'tasks:read',
  'tasks:write',
]);

/** The host's levels: each covers those before it. */
const LEVELS = ['read', 'write'];

/** The user name the host takes a token under, as the password, for `git`. */
const GIT_USERNAME = 'app-token';

const originOf = ({ origin }: ExampleHostConfig) => new URL(origin).origin;

const accountSchema = z.object({ id: z.string(), login: z.string() });

const installationSchema = z.object({ id: z.string(), account: accountSchema });

/** A token the host made. Both lists are optional: one it leaves out is no promise. */
const tokenSchema = z.object({
  token: z.string(),
  expires_at: z.iso.datetime(),
  repository_ids: z.array(z.string()).optional(),
  permissions: z.record(z.string(), z.string()).optional(),
  author: z.object({ login: z.string(), email: z.string() }),
});

/** The adapter. QAuth finds it by this name: `CREDENTIAL_ADAPTER_EXPORT`. */
export const credentialAdapter: CredentialAdapter<ExampleHostConfig> = {
  contract: CREDENTIAL_ADAPTER_CONTRACT,
  name: 'example-host',
  configSchema,
  origins: (config) => [originOf(config)],
  deletable: true,
  // The host lets every token read what a repository is called.
  impliedPermissions: ['outline:read'],

  async resolveResource(location, context) {
    const { owner, name } = repositoryAt(location, originOf(context.config));
    const found = await callAsApp(
      context,
      'GET',
      `/api/repositories/${owner}/${name}/installation`,
      installationSchema.extend({ repository: z.object({ id: z.string() }) })
    );
    return {
      id: found.repository.id,
      installationId: found.id,
      account: found.account,
    };
  },

  async vend({ resources, permissions }, context) {
    const levels = levelsOf(permissions);
    // QAuth vends for resources of one installation.
    const installationId = resources[0]?.installationId ?? '';
    const answer = await callAsApp(
      context,
      'POST',
      `/api/installations/${encodeURIComponent(installationId)}/tokens`,
      z.unknown(),
      // Both lists, always: the host reads a missing one as everything.
      { repository_ids: resources.map(({ id }) => id), permissions: levels }
    );
    const made = tokenSchema.safeParse(answer);
    if (!made.success) {
      await deleteUnreadable(answer, context);
      throw unreadable();
    }
    const { token, expires_at, repository_ids, author } = made.data;
    return {
      credential: token,
      expiresAt: Date.parse(expires_at),
      // What the host says, never what was asked for: it may have granted more.
      resourceIds: repository_ids ?? 'all',
      permissions: grantedOf(made.data.permissions, permissions),
      attribution: author,
      usage: {
        gitUsername: GIT_USERNAME,
        deletion: { method: 'DELETE', url: tokenUrl(context) },
      },
    };
  },

  deleteCredential,

  ownIdentities: {
    async identify(context) {
      const app = await callAsApp(
        context,
        'GET',
        '/api/app',
        z.object({
          id: z.string(),
          name: z.string(),
          bot: accountSchema.extend({ email: z.string() }),
        })
      );
      return {
        upstreamId: app.id,
        externalId: app.bot.id,
        login: app.bot.login,
        email: app.bot.email,
        proof: app,
      };
    },

    readAccount: (account, context) =>
      callAsApp(
        context,
        'GET',
        account.id === undefined
          ? `/api/accounts/by-login/${encodeURIComponent(account.login)}`
          : `/api/accounts/by-id/${encodeURIComponent(account.id)}`,
        accountSchema
      ),

    async listInstallations(context) {
      const all: z.output<typeof installationSchema>[] = [];
      let after = '';
      for (;;) {
        const { installations, is_last } = await callAsApp(
          context,
          'GET',
          `/api/installations${after}`,
          z.object({
            installations: z.array(installationSchema),
            is_last: z.boolean(),
          })
        );
        all.push(...installations);
        if (is_last) return all;
        const last = installations.at(-1);
        // An empty page that is not the last would be asked for without end.
        if (last === undefined) throw unreadable();
        // From the last one seen, not by a page's number: one that is removed
        // meanwhile would move another to a page that was read already.
        after = `?after=${encodeURIComponent(last.id)}`;
      }
    },

    async removeInstallation(installationId, context) {
      try {
        await callAsApp(
          context,
          'DELETE',
          `/api/installations/${encodeURIComponent(installationId)}`,
          z.undefined()
        );
      } catch (error) {
        // Gone already, which is what was asked for.
        if (credentialAdapterErrorCode(error) !== 'not_found') throw error;
      }
    },

    installationNotice: {
      signatureHeader: 'x-notice-signature',
      signaturePrefix: 'hmac=',
      algorithm: 'hmac-sha256',
      installationIdMember: 'installation.id',
    },
  },
};

/** The repository an agent's text names, or `not_found`: no other host is asked. */
function repositoryAt(
  location: string,
  origin: string
): { owner: string; name: string } {
  const url = URL.canParse(location) ? new URL(location) : undefined;
  const [, owner, name] =
    /^\/([\w.-]+)\/([\w.-]+)$/.exec(url?.pathname ?? '') ?? [];
  // The whole URL, so that no user name, query or fragment is dropped unseen.
  if (
    owner === undefined ||
    name === undefined ||
    url?.href !== `${origin}/${owner}/${name}`
  ) {
    throw new CredentialAdapterError(
      'not_found',
      'the location is no repository of this host'
    );
  }
  return { owner, name };
}

/** The highest level asked for of each permission, which is all the host takes. */
function levelsOf(permissions: readonly string[]): Record<string, string> {
  const levels: Record<string, string> = {};
  for (const permission of permissions) {
    if (!PERMISSIONS.has(permission)) {
      throw new CredentialAdapterError(
        'unknown_action',
        `the host has no permission ${permission}`
      );
    }
    const [name = '', level = ''] = permission.split(':');
    if (LEVELS.indexOf(level) > LEVELS.indexOf(levels[name] ?? ''))
      levels[name] = level;
  }
  return levels;
}

/**
 * What the host granted, in the strings of `asked` where it has one, and those
 * of `asked` that a higher level covers.
 */
function grantedOf(
  levels: Readonly<Record<string, string>> | undefined,
  asked: readonly string[]
): readonly string[] | 'all' {
  if (levels === undefined) return 'all';
  const covered = asked.filter((permission) => {
    const [name = '', level = ''] = permission.split(':');
    return LEVELS.indexOf(level) < LEVELS.indexOf(levels[name] ?? '');
  });
  return [
    ...Object.entries(levels).map(([name, level]) => `${name}:${level}`),
    ...covered,
  ];
}

const tokenUrl = ({ config }: Context) => `${originOf(config)}/api/token`;

async function deleteCredential(
  credential: string,
  context: Context
): Promise<void> {
  const answer = await send(context, {
    method: 'DELETE',
    url: tokenUrl(context),
    headers: { authorization: `Bearer ${credential}` },
  });
  // 401: the host does not know the token, so it is gone already.
  if (answer.status !== 204 && answer.status !== 401) throw errorOf(answer);
}

/** Delete the token of an answer that cannot be read: QAuth never learns of it. */
async function deleteUnreadable(
  answer: unknown,
  context: Context
): Promise<void> {
  const held = tokenSchema.pick({ token: true }).safeParse(answer);
  if (!held.success) return;
  try {
    await deleteCredential(held.data.token, context);
  } catch (error) {
    context.log.warn(
      { code: credentialAdapterErrorCode(error) },
      'a token that could not be handed out was not deleted: it works until it expires'
    );
  }
}

/** One call as the app: what the host answered, parsed, or the contract's error. */
async function callAsApp<T>(
  context: Context,
  method: 'GET' | 'POST' | 'DELETE',
  path: string,
  schema: z.ZodType<T>,
  body?: unknown
): Promise<T> {
  const assertion = await context.signAppAssertion({ lifetimeSeconds: 60 });
  const call = (url: string) =>
    send(context, {
      method,
      url,
      headers: {
        authorization: `Bearer ${assertion}`,
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
  const url = `${originOf(context.config)}${path}`;
  let answer = await call(url);
  const moved = answer.headers['location'];
  // A former name: once more, and only where the host itself sends it.
  if (
    method === 'GET' &&
    answer.status === 301 &&
    moved !== undefined &&
    URL.canParse(moved, url)
  ) {
    const next = new URL(moved, url);
    if (next.origin === new URL(url).origin) answer = await call(next.href);
  }
  if (answer.status >= 300) throw errorOf(answer);
  const parsed = schema.safeParse(
    answer.status === 204 ? undefined : readJson(answer.body)
  );
  if (!parsed.success) throw unreadable();
  return parsed.data;
}

async function send(
  context: Context,
  request: CredentialAdapterEgressRequest
): Promise<CredentialAdapterEgressResponse> {
  try {
    return await context.egress.request(request);
  } catch (error) {
    throw new CredentialAdapterError(
      'unavailable',
      'the host could not be reached',
      { cause: error }
    );
  }
}

/** The host's JSON, each number as its text: `JSON.parse` rounds an id this long. */
function readJson(body: Uint8Array): unknown {
  const digits = (_key: string, value: unknown, from?: { source?: string }) =>
    typeof value === 'number' ? (from?.source ?? String(value)) : value;
  try {
    return JSON.parse(new TextDecoder().decode(body), digits);
  } catch {
    // Without the cause, whose message quotes the answer: that may hold a token.
    throw unreadable();
  }
}

const unreadable = () =>
  new CredentialAdapterError(
    'unavailable',
    'the host answered something else than it documents'
  );

/** The contract's error for an answer that is none. */
function errorOf({
  status,
  headers,
}: CredentialAdapterEgressResponse): CredentialAdapterError {
  const message = `the host answered ${status}`;
  if (status === 404) return new CredentialAdapterError('not_found', message);
  // The host limits with a 403, which only this header tells from a refusal.
  if (
    status === 429 ||
    (status === 403 && headers['retry-after'] !== undefined)
  )
    return new CredentialAdapterError('rate_limited', message);
  return new CredentialAdapterError(
    status >= 500 ? 'unavailable' : 'refused',
    message
  );
}
