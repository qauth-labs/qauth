/**
 * TEST SUPPORT: the fake operator realm's search and token inspection (#607), `search.run` and
 * `tokens.inspect` of the admin API as QAuth answers them, over a fixed index of the fake
 * realm's own accounts and clients, so every result links to a page the fake serves. Erasable
 * TypeScript only, for Node's type stripping. Never shipped.
 */
import { ALAN_USER_ID, GRACE_USER_ID } from './fake-users.ts';

/** The operator realm's id, as `fake-operator-realm.ts` names it. */
const OPERATOR_REALM_ID = '0b9c4f6e-6c3e-4c84-9d0e-5f3b7d2a1c01';

/** A session of Grace's the search finds by its sid. */
export const SEARCHED_SESSION_ID = 'a7000000-0000-4000-8000-000000000001';

/** A revoked access token of the docs app the search finds by its jti. */
export const SEARCHED_TOKEN_ID = 'b7000000-0000-4000-8000-000000000001';

/** A token the fake reads as another realm's: it answers that the realm did not issue it. */
export const FOREIGN_TOKEN =
  'eyJhbGciOiJFUzM4NCJ9.eyJpc3MiOiJodHRwczovL290aGVyLmV4YW1wbGUifQ.c2ln';

/** A token the fake reads as one nothing has ended. */
export const LIVE_TOKEN = 'a-live-token-of-the-docs-app';

const USERS = [
  {
    id: GRACE_USER_ID,
    name: 'Grace Hopper',
    identifier: 'grace@example.com',
    enabled: true,
  },
  {
    id: ALAN_USER_ID,
    name: 'Alan Turing',
    identifier: 'alan@example.com',
    enabled: false,
  },
];

const CLIENTS = [
  {
    id: 'c1000000-0000-4000-8000-000000000001',
    client_id: 'docs-app',
    name: 'Documentation',
    enabled: true,
  },
];

/** `search.run` of `realmId` for `q`: the operator realm's accounts and clients that match. */
export function searchOf(realmId: string, query: URLSearchParams): object {
  const q = (query.get('q') ?? '').trim().toLowerCase();
  const limit = Math.min(Number(query.get('limit') ?? '5') || 5, 20);
  const own = realmId === OPERATOR_REALM_ID && q !== '';
  const matches = (...values: string[]) =>
    values.some((value) => value.toLowerCase().includes(q));
  return {
    users: own
      ? USERS.filter((user) => matches(user.name, user.identifier)).slice(
          0,
          limit
        )
      : [],
    clients: own
      ? CLIENTS.filter((client) =>
          matches(client.client_id, client.name)
        ).slice(0, limit)
      : [],
    sessions:
      own && q === SEARCHED_SESSION_ID
        ? [
            {
              sid: SEARCHED_SESSION_ID,
              state: 'live',
              expiresAt: '2026-12-31T00:00:00.000Z',
              userId: GRACE_USER_ID,
            },
          ]
        : [],
    tokens:
      own && q === SEARCHED_TOKEN_ID
        ? [{ jti: SEARCHED_TOKEN_ID, client_id: 'docs-app', revoked: true }]
        : [],
  };
}

/**
 * `tokens.inspect` of the JSON body `text`: another realm's token ({@link FOREIGN_TOKEN}) is not
 * issued by the realm; any other token reads as one of the docs app's access tokens, which was
 * revoked unless it is {@link LIVE_TOKEN}.
 */
export function inspectionOf(text: string): object | undefined {
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return undefined;
  }
  const token = (body as { token?: unknown } | null)?.token;
  if (typeof token !== 'string' || token === '') return undefined;
  if (token === FOREIGN_TOKEN) return { issuedByRealm: false };
  return {
    issuedByRealm: true,
    tokenType: 'access_token',
    key: {
      kid: 'operator-2026-12',
      algorithm: 'ES384',
      purpose: 'token_signing',
      state: 'active',
    },
    subject: GRACE_USER_ID,
    client_id: 'docs-app',
    audience: ['https://api.example.com'],
    scopes: ['openid', 'docs:read'],
    jti: SEARCHED_TOKEN_ID,
    sid: SEARCHED_SESSION_ID,
    treeId: null,
    issuedAt: '2026-12-20T10:00:00.000Z',
    expiresAt: '2026-12-20T10:15:00.000Z',
    expired: false,
    revocation: { token: token !== LIVE_TOKEN, session: false, key: false },
  };
}
