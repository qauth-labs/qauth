import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import { env } from '../../config/env';
import { revokedTokenOwner } from './token-revocation';

/**
 * THE SEARCH BOX (#607, ADR-020 §5 criterion 3).
 *
 * One query, typed results, in groups: the admin API's `search.run` over the
 * realm's accounts, clients, sessions (by `sid`) and revoked access tokens
 * (by `jti`), and the developer API's `developer.search.run` over the
 * caller's own clients, the live sessions that signed in to them and the
 * revoked tokens issued to them. The command palette of the admin console and
 * of the developer portal shows the groups in the order they come.
 *
 * - **A `sid` or a `jti` is matched whole**, never by a part: an id is not a
 *   thing to guess at. A session is looked up only for a UUID, the form of
 *   every `sid`.
 * - **Only a revoked access token is found by its `jti`**: the server stores
 *   no access token, and the denylist is where a revoked one is kept until it
 *   would have expired, with the realm and client it was issued in and to
 *   (`helpers/token-revocation.ts`). One revoked before #607 names neither,
 *   and is not found.
 * - **A token is never a query.** A query shaped like a JWT is refused: the
 *   token inspector reads tokens, in a request body no log line holds. The
 *   logged request line censors every query (`q`, `config/logger.ts`).
 * - **Groups are added, never changed**: the Authority Tree (#723) adds its
 *   agents' and trees' groups beside these, and a client ignores a group it
 *   does not know.
 */

/** The longest query, in characters. */
export const SEARCH_QUERY_MAX_LENGTH = 256;

/** How many results each group holds at most, by default and at most. */
export const SEARCH_DEFAULT_LIMIT = 5;
export const SEARCH_MAX_LIMIT = 20;

/** A UUID: the form of an account's, a client's and a session's id. */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** What a `jti` may look like: one token, no spaces. */
const TOKEN_ID = /^[A-Za-z0-9._~:-]{1,256}$/;

/**
 * Whether `query` reads as a JWT, or the start of one: a JOSE header, which
 * is base64url JSON and so begins `eyJ`, then a dot. Such a query is a
 * pasted token, refused.
 */
export function looksLikeJwt(query: string): boolean {
  return /^\s*eyJ[A-Za-z0-9_-]*\./.test(query);
}

/** The query string of both search operations. */
export const searchQuerySchema = z.object({
  q: z
    .string()
    .trim()
    .min(1)
    .max(SEARCH_QUERY_MAX_LENGTH)
    .refine((query) => !looksLikeJwt(query), {
      message: 'A token is inspected (tokens.inspect), never searched for',
    })
    .meta({
      description:
        'What to look for: part of a name, an address or a client_id, or a whole id, sid or jti. A token is refused: the token inspector reads it.',
    }),
  limit: z.coerce
    .number()
    .int()
    .min(1)
    .max(SEARCH_MAX_LIMIT)
    .default(SEARCH_DEFAULT_LIMIT)
    .meta({ description: 'The most results each group holds.' }),
});

export type SearchQuery = z.infer<typeof searchQuerySchema>;

const timestamp = z.iso.datetime();

/** The states a session's result shows. */
export const SEARCH_SESSION_STATES = ['live', 'revoked', 'expired'] as const;

const searchUserSchema = z
  .object({
    id: z.uuid(),
    name: z
      .string()
      .nullable()
      .meta({ description: 'The first and last name; null for none.' }),
    identifier: z.string().nullable().meta({
      description:
        "The account's password address, or another credential's identifier; null for none.",
    }),
    enabled: z.boolean(),
  })
  .meta({ id: 'SearchUser' });

const searchClientSchema = z
  .object({
    id: z.uuid(),
    client_id: z.string(),
    name: z.string(),
    enabled: z.boolean(),
  })
  .meta({ id: 'SearchClient' });

const sessionFields = {
  sid: z.uuid(),
  state: z.string().meta({
    description:
      'live; revoked (ended by a sign-out, an admin or a revocation); or expired (it ran out: past its absolute end, the realm’s maximum lifespan or, for a browser session, the realm’s idle limit). The set may grow.',
    'x-extensible-enum': [...SEARCH_SESSION_STATES],
  }),
  expiresAt: timestamp,
};

const adminSearchSessionSchema = z
  .object({ ...sessionFields, userId: z.uuid() })
  .meta({ id: 'AdminSearchSession' });

const developerSearchSessionSchema = z
  .object({
    ...sessionFields,
    clientIds: z.array(z.string()).meta({
      description:
        "The caller's clients the session signed in to, by client_id.",
    }),
  })
  .meta({ id: 'DeveloperSearchSession' });

const searchTokenSchema = z
  .object({
    jti: z.string(),
    client_id: z
      .string()
      .meta({ description: 'The client the token was issued to.' }),
    revoked: z.literal(true).meta({
      description:
        'Always true: only a revoked access token is found, on the denylist that holds it until it would have expired.',
    }),
  })
  .meta({ id: 'SearchToken' });

/** The admin API's answer. */
export const adminSearchResultSchema = z
  .object({
    users: z.array(searchUserSchema),
    clients: z.array(searchClientSchema).optional().meta({
      description: 'Absent for a caller without clients.read.',
    }),
    sessions: z.array(adminSearchSessionSchema).meta({
      description:
        'The session whose sid the query is, when the realm holds one.',
    }),
    tokens: z.array(searchTokenSchema).optional().meta({
      description:
        'The revoked access token whose jti the query is, when the realm issued it. Absent for a caller without clients.read.',
    }),
  })
  .meta({
    id: 'AdminSearchResult',
    description:
      'The results, in groups, each in the order the palette shows it. More groups may be added; a client ignores one it does not know.',
  });

/** The developer API's answer. */
export const developerSearchResultSchema = z
  .object({
    clients: z.array(searchClientSchema).meta({
      description:
        "The caller's own clients whose client_id or name holds the query.",
    }),
    sessions: z.array(developerSearchSessionSchema).meta({
      description:
        "The live session whose sid the query is, when it signed in to one of the caller's clients. A session that ended no longer names its clients, and is not found.",
    }),
    tokens: z.array(searchTokenSchema).meta({
      description:
        "The revoked access token whose jti the query is, when it was issued to one of the caller's clients.",
    }),
  })
  .meta({
    id: 'DeveloperSearchResult',
    description:
      'The results, in groups, each in the order the palette shows it. More groups may be added; a client ignores one it does not know.',
  });

export type AdminSearchResult = z.infer<typeof adminSearchResultSchema>;
export type DeveloperSearchResult = z.infer<typeof developerSearchResultSchema>;

type Repositories = FastifyInstance['repositories'];

/** The repositories' transaction parameter: the admin API passes its own. */
type Tx = Parameters<Repositories['sessions']['findById']>[2];
type Session = NonNullable<
  Awaited<ReturnType<Repositories['sessions']['findById']>>
>;
type OAuthClient = Awaited<
  ReturnType<Repositories['oauthClients']['listByDeveloper']>
>[number];

/** The realm a search reads, with the settings a session's end is read from. */
export interface SearchRealm {
  readonly id: string;
  readonly ssoMaxLifespan: number | null;
  readonly ssoIdleTimeout: number | null;
}

/**
 * Whether a session's `revokedReason` is one the lapsed-session sweep writes
 * (`revokeLapsedBatch`): the session ran out, and nobody ended it.
 */
export function isLapsedSessionEnd(reason: string | null): boolean {
  return reason === 'idle' || reason === 'expired';
}

/**
 * A session's state at `now`: revoked when someone ended it; expired once it
 * ran out, by the rules the lapsed-session sweep ends sessions by (its
 * absolute end, the realm's maximum lifespan and, for a browser session, the
 * realm's idle limit), whether or not the sweep has marked it yet; live
 * otherwise.
 */
function sessionState(
  session: Session,
  realm: SearchRealm,
  now: number
): (typeof SEARCH_SESSION_STATES)[number] {
  if (session.revokedAt !== null) {
    return isLapsedSessionEnd(session.revokedReason) ? 'expired' : 'revoked';
  }
  const maxLifespanMs = (realm.ssoMaxLifespan ?? env.SESSION_COOKIE_TTL) * 1000;
  const absoluteEnd = Math.min(
    session.expiresAt,
    session.createdAt + maxLifespanMs
  );
  const idleEnd =
    session.kind === 'browser' && realm.ssoIdleTimeout !== null
      ? session.lastSeenAt + realm.ssoIdleTimeout * 1000
      : Number.POSITIVE_INFINITY;
  return now < Math.min(absoluteEnd, idleEnd) ? 'live' : 'expired';
}

function clientResult(client: OAuthClient): z.infer<typeof searchClientSchema> {
  return {
    id: client.id,
    client_id: client.clientId,
    name: client.name,
    enabled: client.enabled,
  };
}

/**
 * The revoked access token whose `jti` the query is, when the denylist names
 * its owner and `owns` takes it.
 */
async function revokedToken(
  fastify: FastifyInstance,
  query: string,
  owns: (owner: {
    readonly realmId: string;
    readonly clientId: string;
  }) => boolean
): Promise<z.infer<typeof searchTokenSchema>[]> {
  if (!TOKEN_ID.test(query)) return [];
  const owner = await revokedTokenOwner(fastify, query);
  if (owner === undefined || !owns(owner)) return [];
  return [{ jti: query, client_id: owner.clientId, revoked: true }];
}

/**
 * The admin API's search of the realm `realm`: its accounts by part of a
 * name, an address or an id; its clients, with `includeClients`, by part of a
 * `client_id` or name; the session whose `sid` the query is; and, with
 * `includeClients`, the revoked access token whose `jti` it is.
 */
export async function adminSearch(
  fastify: FastifyInstance,
  realm: SearchRealm,
  { q, limit }: SearchQuery,
  options: { readonly includeClients: boolean },
  tx?: Tx
): Promise<AdminSearchResult> {
  const { repositories } = fastify;
  const realmId = realm.id;
  const rows = await repositories.users.pageForAdmin(
    realmId,
    { limit },
    { search: q },
    tx
  );
  const credentials =
    rows.length === 0
      ? []
      : await repositories.userCredentials.listSummariesByUserIds(
          realmId,
          rows.map((row) => row.id),
          tx
        );
  const identifierOf = new Map<string, string>();
  // The primary credential's identifier first, then any other's.
  for (const credential of [...credentials].sort(
    (a, b) => Number(b.isPrimary) - Number(a.isPrimary)
  )) {
    if (
      credential.identifier !== null &&
      !identifierOf.has(credential.userId)
    ) {
      identifierOf.set(credential.userId, credential.identifier);
    }
  }
  const users = rows.map((row) => {
    const name = [row.firstName, row.lastName].filter((part) => part).join(' ');
    return {
      id: row.id,
      name: name.length > 0 ? name : null,
      identifier: identifierOf.get(row.id) ?? null,
      enabled: row.enabled,
    };
  });

  const sessions: AdminSearchResult['sessions'] = [];
  if (UUID.test(q)) {
    const session = await repositories.sessions.findById(realmId, q, tx);
    if (session !== undefined) {
      sessions.push({
        sid: session.id,
        state: sessionState(session, realm, Date.now()),
        expiresAt: new Date(session.expiresAt).toISOString(),
        userId: session.userId,
      });
    }
  }

  if (!options.includeClients) return { users, sessions };

  const clients = (
    await repositories.oauthClients.pageByRealm(
      realmId,
      { limit },
      { search: q },
      tx
    )
  ).map(clientResult);
  const tokens = await revokedToken(
    fastify,
    q,
    (owner) => owner.realmId === realmId
  );
  return { users, clients, sessions, tokens };
}

/** Whether the query is part of a client's `client_id` or name, case ignored. */
function clientMatches(client: OAuthClient, query: string): boolean {
  const needle = query.toLowerCase();
  return (
    client.clientId.toLowerCase().includes(needle) ||
    client.name.toLowerCase().includes(needle)
  );
}

/**
 * The developer API's search, for the developer `developerId` of the realm
 * `realm`: their own clients by part of a `client_id` or name, the live
 * session whose `sid` the query is when it signed in to one of them, and the
 * revoked access token whose `jti` it is when one of them was issued it.
 * Another developer's client, session or token is never found: it is as
 * absent as one that does not exist.
 */
export async function developerSearch(
  fastify: FastifyInstance,
  realm: SearchRealm,
  developerId: string,
  { q, limit }: SearchQuery
): Promise<DeveloperSearchResult> {
  const { repositories } = fastify;
  const realmId = realm.id;
  const own = await repositories.oauthClients.listByDeveloper(
    realmId,
    developerId
  );
  const clients = own
    .filter((client) => clientMatches(client, q))
    .slice(0, limit)
    .map(clientResult);

  const sessions: DeveloperSearchResult['sessions'] = [];
  if (UUID.test(q) && own.length > 0) {
    const session = await repositories.sessions.findById(realmId, q);
    if (session !== undefined && session.revokedAt === null) {
      const byId = new Map(own.map((client) => [client.id, client.clientId]));
      const served = (
        await repositories.sessions.listClientsForSession(realmId, session.id)
      )
        .map((row) => byId.get(row.oauthClientId))
        .filter((clientId): clientId is string => clientId !== undefined);
      if (served.length > 0) {
        sessions.push({
          sid: session.id,
          state: sessionState(session, realm, Date.now()),
          expiresAt: new Date(session.expiresAt).toISOString(),
          clientIds: [...new Set(served)].sort(),
        });
      }
    }
  }

  const ownClientIds = new Set(own.map((client) => client.clientId));
  const tokens = await revokedToken(
    fastify,
    q,
    (owner) => owner.realmId === realmId && ownClientIds.has(owner.clientId)
  );
  return { clients, sessions, tokens };
}
