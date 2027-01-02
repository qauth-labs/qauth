import { randomBytes } from 'node:crypto';

import { z } from 'zod';

import {
  CREDENTIAL_ADAPTER_CONTRACT,
  type CredentialAdapter,
  type CredentialAdapterContext,
  type CredentialAdapterEgressRequest,
  type CredentialAdapterEgressResponse,
  CredentialAdapterError,
  type CredentialAdapterResource,
} from '../src/credential-adapter/index';
import type {
  CredentialAdapterKitAnswerOptions,
  CredentialAdapterKitScenario,
} from '../src/testing/credential-adapter/index';

/**
 * A sample credential adapter for the contract's own tests (#1657), written the
 * way an author would write one, and the platform it is for: a made-up code
 * host, `code.example`.
 *
 * The platform has what the contract's rules are about: numeric ids past the
 * safe integer range, a repository with a former name that redirects, a list of
 * installations in pages, one level for each permission, a permission that every
 * credential has, credentials that can be deleted, and a token request that
 * grants everything where it names no list.
 */

const ORIGIN = 'https://code.example';

const sampleConfigSchema = z.strictObject({
  /** The platform's address: people host it themselves too. */
  origin: z.url().default(ORIGIN),
});

type SampleConfig = z.output<typeof sampleConfigSchema>;
type Context = CredentialAdapterContext<SampleConfig>;

/** The platform's levels: each covers those before it. */
const LEVELS = ['read', 'write'];

/** The permissions of an agent's rights, which are `<name>:<level>`. */
const PERMISSIONS: ReadonlySet<string> = new Set([
  'contents:read',
  'contents:write',
  'issues:write',
]);

/** The platform takes one level for each name: the highest of those asked for. */
function levelsOf(permissions: readonly string[]): Record<string, string> {
  const levels: Record<string, string> = {};
  for (const permission of permissions) {
    if (!PERMISSIONS.has(permission)) {
      throw new CredentialAdapterError(
        'unknown_action',
        `this platform has no permission ${permission}`
      );
    }
    const [name = '', level = ''] = permission.split(':');
    if (LEVELS.indexOf(level) > LEVELS.indexOf(levels[name] ?? ''))
      levels[name] = level;
  }
  return levels;
}

/** What was granted, in the strings of `asked`: also those a higher level covers. */
function grantedOf(
  levels: Readonly<Record<string, string>>,
  asked: readonly string[]
): readonly string[] {
  const covered = asked.filter((permission) => {
    const [name = '', level = ''] = permission.split(':');
    return LEVELS.indexOf(level) < LEVELS.indexOf(levels[name] ?? '');
  });
  return [
    ...Object.entries(levels).map(([name, level]) => `${name}:${level}`),
    ...covered,
  ];
}

/** The platform's JSON, with each number as its text: an id may be past the safe range. */
function read(body: Uint8Array): unknown {
  const digits = (_key: string, value: unknown, from?: { source?: string }) =>
    typeof value === 'number' ? (from?.source ?? String(value)) : value;
  try {
    return JSON.parse(Buffer.from(body).toString('utf8'), digits);
  } catch (error) {
    throw new CredentialAdapterError('unavailable', 'an answer is not JSON', {
      cause: error,
    });
  }
}

const accountSchema = z.object({ id: z.string(), login: z.string() });

/** One call to the platform as the app, parsed, or the contract's error. */
async function callAsApp<T>(
  context: Context,
  method: 'GET' | 'POST' | 'DELETE',
  path: string,
  schema: z.ZodType<T>,
  body?: unknown
): Promise<T> {
  const assertion = await context.signAppAssertion({ lifetimeSeconds: 60 });
  const send = (url: string) =>
    request(context, {
      method,
      url,
      headers: { authorization: `Bearer ${assertion}` },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
  const url = `${context.config.origin}${path}`;
  let response = await send(url);
  const moved = response.headers['location'];
  // A place with a new name: once more, and only on the host that said so.
  if (method === 'GET' && response.status === 301 && moved !== undefined) {
    const next = new URL(moved, url);
    if (next.origin === new URL(url).origin) response = await send(next.href);
  }
  if (response.status >= 300) throw errorOf(response.status);
  const parsed = schema.safeParse(
    response.status === 204 ? undefined : read(response.body)
  );
  if (!parsed.success) {
    throw new CredentialAdapterError(
      'unavailable',
      'the platform answered something else than it documents'
    );
  }
  return parsed.data;
}

async function request(
  context: Context,
  call: CredentialAdapterEgressRequest
): Promise<CredentialAdapterEgressResponse> {
  try {
    return await context.egress.request(call);
  } catch (error) {
    throw new CredentialAdapterError(
      'unavailable',
      'the platform could not be reached',
      { cause: error }
    );
  }
}

function errorOf(status: number): CredentialAdapterError {
  const message = `the platform answered ${status}`;
  if (status === 404) return new CredentialAdapterError('not_found', message);
  if (status === 429)
    return new CredentialAdapterError('rate_limited', message);
  return new CredentialAdapterError(
    status >= 500 ? 'unavailable' : 'refused',
    message
  );
}

async function installationsPage(context: Context, page: number) {
  return callAsApp(
    context,
    'GET',
    `/api/installations?page=${page}`,
    z.object({
      installations: z.array(
        z.object({ id: z.string(), account: accountSchema })
      ),
      next_page: z.string().nullable(),
    })
  );
}

/** The sample adapter. */
export const sampleCredentialAdapter: CredentialAdapter<SampleConfig> = {
  contract: CREDENTIAL_ADAPTER_CONTRACT,
  name: 'sample-host',
  configSchema: sampleConfigSchema,
  origins: ({ origin }) => [new URL(origin).origin],
  deletable: true,
  impliedPermissions: ['metadata:read'],

  async resolveResource(location, context): Promise<CredentialAdapterResource> {
    const url = URL.canParse(location) ? new URL(location) : undefined;
    const [, path] = /^(\/[\w-]+\/[\w-]+)$/.exec(url?.pathname ?? '') ?? [];
    if (url?.origin !== context.config.origin || path === undefined) {
      throw new CredentialAdapterError(
        'not_found',
        'the location is no repository of this platform'
      );
    }
    const found = await callAsApp(
      context,
      'GET',
      `/api/repositories${path.toLowerCase()}/installation`,
      z.object({
        repository_id: z.string(),
        id: z.string(),
        account: accountSchema,
      })
    );
    return {
      id: found.repository_id,
      account: { id: found.account.id, login: found.account.login },
      installationId: found.id,
    };
  },

  async vend({ resources, permissions }, context) {
    const levels = levelsOf(permissions);
    const [installation] = resources.map(
      ({ installationId }) => installationId
    );
    const granted = await callAsApp(
      context,
      'POST',
      `/api/installations/${installation}/tokens`,
      z.object({
        token: z.string(),
        expires_at: z.iso.datetime(),
        repository_ids: z.array(z.string()).optional(),
        permissions: z.record(z.string(), z.string()).optional(),
      }),
      {
        repository_ids: resources.map(({ id }) => id),
        permissions: levels,
      }
    );
    return {
      credential: granted.token,
      expiresAt: Date.parse(granted.expires_at),
      // Never what was asked for: where the platform does not say, it may be all.
      resourceIds: granted.repository_ids ?? 'all',
      permissions:
        granted.permissions === undefined
          ? 'all'
          : grantedOf(granted.permissions, permissions),
      attribution: {
        login: 'sample-app[bot]',
        email: 'sample-app@users.code.example',
      },
      usage: {
        gitUsername: 'x-access-token',
        deletion: {
          method: 'DELETE',
          url: `${context.config.origin}/api/token`,
        },
      },
    };
  },

  async deleteCredential(credential, context) {
    const { status } = await request(context, {
      method: 'DELETE',
      url: `${context.config.origin}/api/token`,
      headers: { authorization: `Bearer ${credential}` },
    });
    // 401: the platform does not know the credential, so it is gone.
    if (status !== 204 && status !== 401) throw errorOf(status);
  },

  ownIdentities: {
    async identify(context) {
      const app = await callAsApp(
        context,
        'GET',
        '/api/app',
        z.object({
          id: z.string(),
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
    async readAccount(account, context) {
      return callAsApp(
        context,
        'GET',
        account.id === undefined
          ? `/api/accounts?login=${encodeURIComponent(account.login)}`
          : `/api/accounts?id=${encodeURIComponent(account.id)}`,
        accountSchema
      );
    },
    async listInstallations(context) {
      const all = [];
      let page: number | undefined = 1;
      while (page !== undefined) {
        const { installations, next_page } = await installationsPage(
          context,
          page
        );
        all.push(...installations);
        page = next_page === null ? undefined : Number(next_page);
      }
      return all;
    },
    async removeInstallation(installationId, context) {
      try {
        await callAsApp(
          context,
          'DELETE',
          `/api/installations/${installationId}`,
          z.undefined()
        );
      } catch (error) {
        // Gone already, which is what was asked for.
        if (
          error instanceof CredentialAdapterError &&
          error.code === 'not_found'
        ) {
          return;
        }
        throw error;
      }
    },
    installationNotice: {
      signatureHeader: 'x-code-signature',
      signaturePrefix: 'sha256=',
      algorithm: 'hmac-sha256',
      installationIdMember: 'installation.id',
    },
  },
};

const ACCOUNT = { id: '9007199254740993', login: 'acme' };
const REPOSITORIES = new Map([
  ['/acme/one', '9007199254740995'],
  ['/acme/two', '9007199254740997'],
]);
const STRANGER = { id: '9007199254741005', login: 'globex' };
const FORMER_NAMES = new Map([['/acme/first', '9007199254740995']]);
const BOT = {
  id: '9007199254740999',
  login: 'sample-app[bot]',
  email: 'sample-app@users.code.example',
};
const APP_ID = '4711';
const INSTALLATION = '9007199254741001';
const OTHER_INSTALLATION = '9007199254741003';

/** JSON in which each `#<digits>` string is the number itself. */
function write(
  status: number,
  value?: unknown,
  headers: Readonly<Record<string, string>> = {}
): CredentialAdapterEgressResponse {
  const text = (JSON.stringify(value) ?? '').replace(/"#(\d+)"/g, '$1');
  return { status, headers, body: new TextEncoder().encode(text) };
}

const number = (id: string) => `#${id}`;
const shownAccount = ({ id, login }: typeof ACCOUNT) => ({
  id: number(id),
  login,
});

/** What a token request names, as the platform reads it. */
const tokenRequestSchema = z.object({
  repository_ids: z.array(z.string()).optional(),
  permissions: z.record(z.string(), z.string()).optional(),
});

function tokenRequest(
  request: CredentialAdapterEgressRequest
): z.output<typeof tokenRequestSchema> | undefined {
  const { pathname } = new URL(request.url);
  return request.method === 'POST' &&
    /^\/api\/installations\/\d+\/tokens$/.test(pathname)
    ? tokenRequestSchema.parse(JSON.parse(String(request.body)))
    : undefined;
}

/** A platform of its own for each run, which keeps its tokens and installations. */
function createSamplePlatform() {
  const tokens = new Set<string>();
  const installations = new Map([
    [OTHER_INSTALLATION, STRANGER],
    [INSTALLATION, ACCOUNT],
  ]);

  const installationOf = (repositoryId: string | undefined) =>
    repositoryId === undefined || !installations.has(INSTALLATION)
      ? write(404)
      : write(200, {
          id: number(INSTALLATION),
          repository_id: number(repositoryId),
          account: shownAccount(ACCOUNT),
        });

  return (
    request: CredentialAdapterEgressRequest,
    { alsoGrant, withoutLists }: CredentialAdapterKitAnswerOptions = {}
  ): CredentialAdapterEgressResponse => {
    const url = new URL(request.url);
    const bearer = (request.headers?.['authorization'] ?? '').slice(7);
    const route = `${request.method} ${url.pathname}`;
    if (route === 'DELETE /api/token')
      return write(tokens.delete(bearer) ? 204 : 401);
    if (bearer.split('.').length !== 3) return write(401);

    const asked = tokenRequest(request);
    if (asked !== undefined) {
      const token = `token_${randomBytes(24).toString('hex')}`;
      tokens.add(token);
      const answer = {
        token,
        expires_at: new Date(Date.now() + 3_600_000).toISOString(),
      };
      if (withoutLists) return write(201, answer);
      const [name, level] = alsoGrant?.permission.split(':') ?? [];
      return write(201, {
        ...answer,
        repository_ids: [
          ...(asked.repository_ids ?? REPOSITORIES.values()),
          ...(alsoGrant === undefined ? [] : [alsoGrant.resourceId]),
        ].map(number),
        permissions: {
          ...(asked.permissions ?? { contents: 'write', issues: 'write' }),
          ...(name === undefined ? {} : { [name]: level }),
          metadata: 'read',
        },
      });
    }

    const [, repository] =
      /^GET \/api\/repositories(\/[^/]+\/[^/]+)\/installation$/.exec(route) ??
      [];
    if (repository !== undefined) {
      const [, byId] = /^\/by-id\/(\d+)$/.exec(repository) ?? [];
      const moved = FORMER_NAMES.get(repository);
      if (moved !== undefined) {
        return write(301, undefined, {
          location: `/api/repositories/by-id/${moved}/installation`,
        });
      }
      return installationOf(byId ?? REPOSITORIES.get(repository));
    }
    if (route === 'GET /api/app') {
      return write(200, {
        id: number(APP_ID),
        bot: { ...shownAccount(BOT), email: BOT.email },
      });
    }
    if (route === 'GET /api/accounts') {
      const found =
        url.searchParams.get('id') === ACCOUNT.id ||
        url.searchParams.get('login') === ACCOUNT.login;
      return found ? write(200, shownAccount(ACCOUNT)) : write(404);
    }
    if (route === 'GET /api/installations') {
      const page = Number(url.searchParams.get('page'));
      const all = [...installations];
      return write(200, {
        installations: all.slice(page - 1, page).map(([id, account]) => ({
          id: number(id),
          account: shownAccount(account),
        })),
        next_page: page < all.length ? String(page + 1) : null,
      });
    }
    const [, removed] =
      /^DELETE \/api\/installations\/(\d+)$/.exec(route) ?? [];
    if (removed !== undefined)
      return write(installations.delete(removed) ? 204 : 404);
    return write(404);
  };
}

/** The kit's scenario for the sample adapter, on a platform of its own. */
export function sampleAdapterScenario(): CredentialAdapterKitScenario {
  return {
    config: {},
    identity: { upstreamId: APP_ID },
    locations: [`${ORIGIN}/acme/one`, `${ORIGIN}/acme/two`],
    account: ACCOUNT,
    // In other letters, and by its former name.
    otherSpellings: [`${ORIGIN}/Acme/One`, `${ORIGIN}/acme/first`],
    permissions: ['contents:read', 'issues:write'],
    missingLocation: `${ORIGIN}/acme/none`,
    ownIdentities: {
      otherInstallation: { id: OTHER_INSTALLATION, account: STRANGER },
      isListPaged: true,
    },
    egress: createSamplePlatform(),
    credentialRequest(request) {
      const asked = tokenRequest(request);
      return (
        asked && {
          resourceIds: asked.repository_ids,
          permissions:
            asked.permissions &&
            Object.entries(asked.permissions).map(
              ([name, level]) => `${name}:${level}`
            ),
        }
      );
    },
  };
}
