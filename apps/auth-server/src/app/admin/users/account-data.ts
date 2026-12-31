import { WALLET_PROVIDER_TYPE } from '@qauth-labs/fastify-plugin-federation';
import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import { readPage } from '../../api-conventions/cursor';
import type { Page } from '../../api-conventions/paging';
import { rfc3339 } from '../../api-conventions/time';
import { AccountAdministrationConflictError } from '../../helpers/account-administration-errors';
import {
  clientDisplay,
  type ClientDisplaySource,
} from '../../helpers/client-display';
import {
  type ConsentTransaction,
  type ConsentWithClient,
  pageConsents,
} from '../../helpers/consent-management';
import { upstreamProviderNames } from '../../helpers/upstream-providers';
import { accountProfileOf, profileFieldsOf } from '../../helpers/user-profile';
import { consentClientSchema } from '../../schemas/family-consents';
import { adminUserDetailSchema, readAccount } from './accounts';
import { isLinkedCredentialType } from './credential-operations';

/**
 * WHAT THE ADMIN API SHOWS OF AN ACCOUNT'S SESSIONS, CONSENTS AND LINKED
 * ACCOUNTS, AND ITS EXPORT (ADR-020 §3 and its Appendix, ADR-019 Decision 3;
 * issue #699).
 *
 * - **Sessions** are read from Postgres, the source of truth (ADR-019
 *   Decision 3): the account's live sessions, most recently used first, a
 *   browser's sign-in or the logout-only session a registration, a reset or
 *   an app's sign-in at the authorization challenge endpoint left. Each names the clients it signed in to by the client display rules
 *   (`clientDisplay`, ADR-019 Decision 6, #900): what the server verified
 *   first, the declared name only as declared, never the raw name as if it
 *   were the client's identity.
 * - **Consents** are the account's active ones, newest first, each client
 *   named by the same rules.
 * - **Linked accounts** are its upstream identities and wallet bindings, each
 *   with its provider's name. Read only here: an admin unlinks one through
 *   `users.linkedAccounts.delete` (#1323) and links none.
 * - **The export** gathers the account, its attributes, its credentials, its
 *   consents and its linked accounts into one JSON document, the 1.0 stand-in
 *   for a person's "download my data" (ADR-020 §3). It holds no secret value:
 *   the admin role reads no credential's data (the grants map's column grants
 *   on `user_credentials`), so no password hash, no one-time password secret,
 *   no key and no recovery code is within its reach.
 *
 * Every read runs in the admin call's transaction, and an account the realm
 * does not hold, another realm's included, is 404.
 */

/** A transaction of `fastify.db`: the admin call's. */
export type DataTransaction = ConsentTransaction;

/** What these reads take of the server. */
export type DataServer = Pick<
  FastifyInstance,
  'repositories' | 'authMethodPluginDescriptions' | 'policyStore'
>;

const timestamp = z.iso.datetime();

/**
 * A client as an account's session or consent names it: its public
 * `client_id`, and who it is by the client display rules (#900, #915).
 */
export const adminUserClientSchema = consentClientSchema
  .extend({
    client_id: z.string().meta({
      description:
        "The client's public OAuth client_id: a URL for a client whose metadata document the server fetched.",
    }),
  })
  .meta({
    id: 'AdminUserClient',
    description:
      'A client, named by the client display rules: what the server verified comes first (kind, and the verifiedDomain of a cimd or admin_registered client); declaredName is only what the client says of itself, stripped and capped, and is never shown as its identity.',
  });

/** One client a session signed in to. */
export const adminUserSessionClientSchema = adminUserClientSchema
  .extend({
    firstSeenAt: timestamp.meta({
      description:
        'When the session first signed the account in to the client.',
    }),
  })
  .meta({ id: 'AdminUserSessionClient' });

/** One live session of an account, as `users.sessions.list` pages it. */
export const adminUserSessionSchema = z
  .object({
    sessionId: z
      .uuid()
      .meta({ description: 'The session: the sid its ID tokens carry.' }),
    kind: z.enum(['browser', 'registration', 'reset', 'app_sign_in']).meta({
      description:
        "browser: a browser's sign-in, held by its session cookie. registration and reset: the logout-only session a registration or a password reset left, which no browser holds and which signs nothing in; it exists so its clients can be told by back-channel logout when it ends. app_sign_in: the logout-only session of a sign-in at the authorization challenge endpoint, where a native app's backend signed the account in; no browser holds it either, and it signs nothing else in. It exists for the same logout, and a refresh family its code started ends with it.",
    }),
    signedInAt: timestamp.meta({
      description: 'When the account authenticated (auth_time).',
    }),
    createdAt: timestamp,
    lastSeenAt: timestamp.meta({
      description:
        'When the session was last used, as stored: a use is written at most once per SESSION_LAST_SEEN_INTERVAL.',
    }),
    expiresAt: timestamp.meta({
      description: 'When the session ends at the latest.',
    }),
    methods: z.array(z.string()).meta({
      description:
        'How the account authenticated: the amr its ID tokens carry.',
    }),
    assuranceLevel: z.enum(['substantial', 'high']).nullable().meta({
      description:
        'The assurance level the sign-in reached; null when none was asked for.',
    }),
    ipAddress: z
      .string()
      .nullable()
      .meta({ description: 'The client address of the sign-in.' }),
    userAgent: z
      .string()
      .nullable()
      .meta({ description: 'The User-Agent of the sign-in.' }),
    clients: z.array(adminUserSessionClientSchema).meta({
      description:
        'The clients the session signed the account in to, oldest first.',
    }),
  })
  .meta({ id: 'AdminUserSession' });

/** One active consent of an account. */
export const adminUserConsentSchema = z
  .object({
    id: z.uuid(),
    client: adminUserClientSchema,
    scopes: z
      .array(z.string())
      .meta({ description: 'The scopes the account granted the client.' }),
    resourceScopes: z.record(z.string(), z.array(z.string())).meta({
      description:
        'The scopes granted for each resource (RFC 8707) the consent named, by resource URI.',
    }),
    grantedAt: timestamp.meta({
      description:
        'When the consent was last given: a new grant to the same client moves it, and keeps its place in the list.',
    }),
  })
  .meta({ id: 'AdminUserConsent' });

/** One upstream identity or wallet binding of an account. */
export const adminUserLinkedAccountSchema = z
  .object({
    id: z.uuid().meta({
      description:
        'The credential of the link, which users.linkedAccounts.delete names.',
    }),
    kind: z.enum(['upstream', 'wallet']).meta({
      description:
        'upstream: an identity at an upstream OpenID Connect provider or an AuthMethod plugin. wallet: a wallet binding.',
    }),
    provider: z
      .string()
      .meta({ description: "The provider's type, such as oidc_example." }),
    providerName: z.string().nullable().meta({
      description:
        "The provider's name, as the sign-in page shows it; null for a wallet, and for a provider the realm no longer holds.",
    }),
    primary: z.boolean().meta({
      description:
        "Whether it is the account's primary identity: the one that created it.",
    }),
    disabled: z.boolean(),
    createdAt: timestamp.meta({ description: 'When the account was linked.' }),
  })
  .meta({ id: 'AdminUserLinkedAccount' });

/** What `users.sessions.revokeAll` ended. */
export const adminUserSessionsRevocationSchema = z
  .object({
    endedSessions: z.int().min(0).meta({
      description:
        'How many sessions it ended. Every refresh token and unredeemed authorization code of the account was revoked with them.',
    }),
  })
  .meta({ id: 'AdminUserSessionsRevocation' });

/**
 * The format id of an account's export: a release candidate until QAuth
 * 1.0.0 (ADR-018 §5).
 */
export const USER_EXPORT_FORMAT = 'qauth-user-export/1-rc.0';

/** One account's data, as `users.export` answers it. */
export const adminUserExportSchema = z
  .object({
    format: z.literal(USER_EXPORT_FORMAT).meta({
      description:
        'The format of this document, a release candidate until QAuth 1.0.0.',
    }),
    exportedAt: timestamp,
    realmId: z.uuid(),
    account: adminUserDetailSchema,
    consents: z
      .array(adminUserConsentSchema)
      .meta({ description: 'Newest first.' }),
    linkedAccounts: z
      .array(adminUserLinkedAccountSchema)
      .meta({ description: 'By id.' }),
  })
  .meta({
    id: 'AdminUserExport',
    description:
      "One account's data: its profile and attributes, its credentials, its invitation and its recovery codes as users.get shows them, its active consents and its linked accounts. It holds no secret value: no password hash, no one-time password secret, no key, no recovery code and no link.",
  });

export type AdminUserSession = z.infer<typeof adminUserSessionSchema>;
export type AdminUserConsent = z.infer<typeof adminUserConsentSchema>;
export type AdminUserLinkedAccount = z.infer<
  typeof adminUserLinkedAccountSchema
>;
export type AdminUserClient = z.infer<typeof adminUserClientSchema>;
export type AdminUserExport = z.infer<typeof adminUserExportSchema>;

/**
 * The account `userId` of the realm, read in `tx`.
 *
 * @throws NotFoundError when the realm holds no such account, another
 *   realm's account included
 */
export async function requireAccount(
  server: DataServer,
  realmId: string,
  userId: string,
  tx: DataTransaction
): Promise<void> {
  if (
    (await server.repositories.users.findById(realmId, userId, tx)) ===
    undefined
  ) {
    throw new NotFoundError('User', userId);
  }
}

/**
 * The account `userId` of the realm, read in `tx`, as one of its sessions or
 * consents is ended by a write: an account that holds a live admin grant is
 * refused, as its switch and its credentials are (#1322, #1323). A write would
 * let an admin with `users.write` alone sign a more trusted admin out with no
 * approval; an admin is signed out by `users.sessions.revokeAll`, a security
 * operation. A grant whose custom role is disabled counts, as the account's
 * state counts it.
 *
 * @throws NotFoundError when the realm holds no such account
 * @throws AccountAdministrationConflictError `administrator_sessions` for an admin's account
 */
export async function requireEndableAccount(
  server: DataServer,
  realmId: string,
  userId: string,
  tx: DataTransaction
): Promise<void> {
  await requireAccount(server, realmId, userId, tx);
  const grants = await server.repositories.adminGrants.listByUser(
    realmId,
    userId,
    tx
  );
  if (grants.some((grant) => grant.revokedAt === null)) {
    throw new AccountAdministrationConflictError('administrator_sessions');
  }
}

/** A client, named by the client display rules from what the server stored of it. */
export function displayedClient(source: ClientDisplaySource): AdminUserClient {
  const { kind, verifiedDomain, declaredName, newClient } =
    clientDisplay(source);
  return {
    client_id: source.clientId,
    kind,
    ...(verifiedDomain === undefined ? {} : { verifiedDomain }),
    ...(declaredName === undefined ? {} : { declaredName }),
    newClient,
  };
}

/** A consent's client, by the display rules, from the columns its row joins. */
function consentClientOf(row: ConsentWithClient): AdminUserClient {
  return displayedClient({
    clientId: row.clientClientId,
    name: row.clientName,
    metadata: row.clientMetadata,
    dynamicRegisteredAt: row.clientDynamicRegisteredAt,
    createdAt: row.clientCreatedAt,
    provisionedByOperator: row.clientProvisionedByOperator,
    verifiedDomain: row.clientVerifiedDomain,
  });
}

/** One consent, as the admin API shows it. */
export function adminConsentOf(row: ConsentWithClient): AdminUserConsent {
  return {
    id: row.id,
    client: consentClientOf(row),
    scopes: row.scopes,
    resourceScopes: { ...row.resourceScopes },
    grantedAt: rfc3339(row.grantedAt),
  };
}

/** The repository row of a listed session. */
type ListedSessionRow = Awaited<
  ReturnType<FastifyInstance['repositories']['sessions']['listLiveForUser']>
>[number];

/** The clients the sessions of a page served, by their row id, named by the display rules. */
export async function sessionClientsOf(
  server: DataServer,
  realmId: string,
  rows: readonly Pick<ListedSessionRow, 'clients'>[],
  tx: DataTransaction
): Promise<ReadonlyMap<string, AdminUserClient>> {
  const served = new Map<string, ListedSessionRow['clients'][number]>();
  for (const row of rows) {
    for (const client of row.clients) served.set(client.oauthClientId, client);
  }
  const named = new Map<string, AdminUserClient>();
  // One read per client, not per session: a page's sessions share a few.
  for (const [id, detail] of served) {
    const client = await server.repositories.oauthClients.findById(
      realmId,
      id,
      tx
    );
    named.set(
      id,
      displayedClient(
        client === undefined
          ? // Deleted since: what the registry row named of it, verified by nothing.
            {
              clientId: detail.clientId,
              name: detail.clientName,
              metadata: null,
              dynamicRegisteredAt: null,
              createdAt: null,
            }
          : {
              clientId: client.clientId,
              name: client.name,
              metadata: client.metadata as Record<string, unknown> | null,
              dynamicRegisteredAt: client.dynamicRegisteredAt,
              createdAt: client.createdAt,
              provisionedByOperator: client.provisionedByOperator,
              verifiedDomain: client.verifiedDomain,
            }
      )
    );
  }
  return named;
}

/**
 * One page of the account's live sessions, most recently used first. `list`
 * names the list in its cursors.
 *
 * @throws NotFoundError for an account the realm does not hold
 */
export async function pageAccountSessionsForAdmin(
  server: DataServer,
  account: { readonly realmId: string; readonly userId: string },
  page: {
    readonly list: string;
    readonly limit: number;
    readonly cursor: string | undefined;
    /** `SESSION_COOKIE_TTL`, in seconds: a session's lifespan where its realm sets none. */
    readonly defaultMaxLifespanSeconds: number;
    readonly now: number;
  },
  tx: DataTransaction
): Promise<Page<AdminUserSession>> {
  const { realmId, userId } = account;
  await requireAccount(server, realmId, userId, tx);
  let clients: ReadonlyMap<string, AdminUserClient> = new Map();
  return readPage(
    {
      list: page.list,
      limit: page.limit,
      cursor: page.cursor,
      position: (row: ListedSessionRow) => ({
        at: row.session.lastSeenAt,
        id: row.session.id,
      }),
      item: ({
        session,
        clients: served,
      }: ListedSessionRow): AdminUserSession => ({
        sessionId: session.id,
        kind: session.kind,
        signedInAt: rfc3339(session.authTime),
        createdAt: rfc3339(session.createdAt),
        lastSeenAt: rfc3339(session.lastSeenAt),
        expiresAt: rfc3339(session.expiresAt),
        methods: [...session.amr],
        assuranceLevel: session.assuranceLevel ?? null,
        ipAddress: session.ipAddress,
        userAgent: session.userAgent,
        clients: [...served]
          .sort((a, b) => a.firstSeenAt - b.firstSeenAt)
          .map((client) => ({
            ...(clients.get(client.oauthClientId) as AdminUserClient),
            firstSeenAt: rfc3339(client.firstSeenAt),
          })),
      }),
    },
    async (keyset) => {
      const rows = await server.repositories.sessions.listLiveForUser(
        realmId,
        userId,
        {
          limit: keyset.limit,
          now: page.now,
          defaultMaxLifespanMs: page.defaultMaxLifespanSeconds * 1000,
          ...(keyset.after === undefined
            ? {}
            : { after: { lastSeenAt: keyset.after.at, id: keyset.after.id } }),
        },
        tx
      );
      clients = await sessionClientsOf(server, realmId, rows, tx);
      return rows;
    }
  );
}

/**
 * One page of the account's active consents, newest first.
 *
 * @throws NotFoundError for an account the realm does not hold
 */
export async function pageAccountConsentsForAdmin(
  server: DataServer,
  account: { readonly realmId: string; readonly userId: string },
  page: {
    readonly list: string;
    readonly limit: number;
    readonly cursor: string | undefined;
  },
  tx: DataTransaction
): Promise<Page<AdminUserConsent>> {
  await requireAccount(server, account.realmId, account.userId, tx);
  return pageConsents({ ...page, item: adminConsentOf }, (keyset) =>
    server.repositories.oauthConsents.pageActiveForUserWithClient(
      account.realmId,
      account.userId,
      keyset,
      tx
    )
  );
}

/**
 * A credential of an account as `users.get` shows it (`AdminUserCredential`):
 * never its data.
 */
export interface ShownCredential {
  readonly id: string;
  readonly type: string;
  readonly primary: boolean;
  readonly disabled: boolean;
  /** RFC 3339. */
  readonly createdAt: string;
}

/** The account's linked accounts among `credentials`, by id, each with its provider's name. */
export function linkedAccountsOf(
  credentials: readonly ShownCredential[],
  names: ReadonlyMap<string, string>
): AdminUserLinkedAccount[] {
  return credentials
    .filter((credential) => isLinkedCredentialType(credential.type))
    .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
    .map((credential) => {
      const wallet = credential.type === WALLET_PROVIDER_TYPE;
      return {
        id: credential.id,
        kind: wallet ? 'wallet' : 'upstream',
        provider: credential.type,
        providerName: wallet ? null : (names.get(credential.type) ?? null),
        primary: credential.primary,
        disabled: credential.disabled,
        createdAt: credential.createdAt,
      };
    });
}

/**
 * One page of the account's linked accounts, by id: an account holds a few,
 * read whole and paged here.
 *
 * @throws NotFoundError for an account the realm does not hold
 */
export async function pageLinkedAccountsForAdmin(
  server: DataServer,
  account: { readonly realmId: string; readonly userId: string },
  page: {
    readonly list: string;
    readonly limit: number;
    readonly cursor: string | undefined;
  },
  tx: DataTransaction
): Promise<Page<AdminUserLinkedAccount>> {
  const { realmId, userId } = account;
  await requireAccount(server, realmId, userId, tx);
  const credentials =
    await server.repositories.userCredentials.listSummariesByUserIds(
      realmId,
      [userId],
      tx
    );
  const linked = linkedAccountsOf(
    credentials.map((row) => ({
      id: row.id,
      type: row.providerType,
      primary: row.isPrimary,
      disabled: row.disabledAt !== null,
      createdAt: rfc3339(row.createdAt),
    })),
    await upstreamProviderNames(server, realmId, tx)
  );
  return readPage(
    {
      list: page.list,
      limit: page.limit,
      cursor: page.cursor,
      position: (item: AdminUserLinkedAccount) => ({
        at: Date.parse(item.createdAt),
        id: item.id,
      }),
      item: (item: AdminUserLinkedAccount) => item,
    },
    async (keyset) =>
      linked
        .filter(
          (item) => keyset.after === undefined || item.id > keyset.after.id
        )
        .slice(0, keyset.limit)
  );
}

/**
 * The account's data as one document (`users.export`): what `users.get`
 * reads of it, with its active consents and its linked accounts. No secret
 * value is within the admin role's reach, so none is in it.
 *
 * @throws NotFoundError for an account the realm does not hold
 */
export async function exportAccount(
  server: DataServer,
  account: { readonly realmId: string; readonly userId: string },
  tx: DataTransaction,
  now: number
): Promise<AdminUserExport> {
  const { realmId, userId } = account;
  const read = await readAccount(server, realmId, userId, tx);
  const { attributes } = read;
  const [fields, consents, names] = await Promise.all([
    profileFieldsOf(server, realmId, tx),
    server.repositories.oauthConsents.listActiveForUserWithClient(
      realmId,
      userId,
      tx
    ),
    upstreamProviderNames(server, realmId, tx),
  ]);
  return {
    format: USER_EXPORT_FORMAT,
    exportedAt: rfc3339(now),
    realmId,
    account: {
      ...read.user,
      recoveryCodes: read.recoveryCodes,
      attributes: attributes.map((attribute) => ({
        key: attribute.key,
        value: attribute.value,
        source: attribute.source,
        verified: attribute.verified,
        expiresAt:
          attribute.expiresAt === null ? null : rfc3339(attribute.expiresAt),
      })),
      profile: accountProfileOf(fields, attributes),
    },
    consents: consents.map(adminConsentOf),
    linkedAccounts: linkedAccountsOf(read.user.credentials, names),
  };
}
