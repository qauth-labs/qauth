import { randomBytes } from 'node:crypto';

import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';

import { rfc3339, rfc3339OrNull } from '../api-conventions/time';
import type { ClientSecretRepresentation } from '../schemas/client-secrets';
import {
  assertTakesSecret,
  CLIENT_SECRETS_MAX,
  ClientSecretLimitError,
  LastClientSecretError,
} from './client-secret-rules';

export {
  assertTakesSecret,
  CLIENT_SECRETS_MAX,
  ClientSecretLimitError,
  LastClientSecretError,
};

/**
 * A client's secrets (#606, ADR-020 §3): the domain logic the developer API,
 * the legacy `/api/clients` regeneration and the admin API share, so they
 * cannot drift on what matters. A client that authenticates with a secret
 * holds one or two; a second lets it rotate with no downtime: add a new one,
 * move every deployment to it, then retire the old one. Each answers with
 * `invalid_client` at the token endpoint once retired.
 *
 * Who may act on which client is the caller's: the developer API resolves a
 * client the developer owns (ADR-012), the admin API one of the realm the
 * path names. Here, a client is a row already resolved, and its secret ids
 * are looked up within it, so a secret of another client is not found.
 *
 * A secret's value is shown once, in the answer that adds it. Neither the
 * value nor its argon2id hash is logged, put in an event or answered.
 */

/** A client's secret row, as the repository answers it. Holds the hash: never answer it. */
export type ClientSecretRow = Awaited<
  ReturnType<
    FastifyInstance['repositories']['oauthClientSecrets']['listByClient']
  >
>[number];

/** A secret as the APIs show it: never its value, never its hash. */
export function toClientSecretRepresentation(
  row: ClientSecretRow
): ClientSecretRepresentation {
  return {
    id: row.id,
    label: row.label,
    createdAt: rfc3339(row.createdAt),
    lastUsedAt: rfc3339OrNull(row.lastUsedAt),
  };
}

/** A database transaction, as the secrets repository takes it. */
export type ClientSecretsTransaction = Parameters<
  FastifyInstance['repositories']['oauthClientSecrets']['add']
>[1];

/** What a client must be for its secrets to be listed, added or retired. */
export interface SecretHoldingClient {
  /** `oauth_clients.id`. */
  readonly id: string;
  readonly realmId: string;
  readonly tokenEndpointAuthMethod: string;
}

/** The label a secret added without one gets: `Secret` and the UTC day, as migration 0102 names a client's first. */
export function defaultClientSecretLabel(now: number): string {
  return `Secret ${new Date(now).toISOString().slice(0, 10)}`;
}

/** The client's secrets, newest first. */
export async function listClientSecrets(
  fastify: FastifyInstance,
  client: SecretHoldingClient,
  tx?: ClientSecretsTransaction
): Promise<ClientSecretRow[]> {
  return tx === undefined
    ? fastify.repositories.oauthClientSecrets.listByClient(
        client.realmId,
        client.id
      )
    : fastify.repositories.oauthClientSecrets.listByClient(
        client.realmId,
        client.id,
        tx
      );
}

/** A new secret's value and its argon2id hash. The value is never stored or logged. */
export interface GeneratedClientSecret {
  readonly plaintext: string;
  readonly hash: string;
}

/**
 * A fresh 32-byte (256-bit) client secret and its argon2id hash, as a client
 * gets at its creation. Hash it before the transaction that adds it, so no
 * row lock is held for the hash.
 */
export async function generateClientSecret(
  fastify: FastifyInstance
): Promise<GeneratedClientSecret> {
  const plaintext = randomBytes(32).toString('hex');
  const hash = await fastify.passwordHasher.hashPassword(plaintext);
  return { plaintext, hash };
}

/**
 * Refuse, before the hash is paid for, what {@link addClientSecret} would
 * refuse anyway: a client that takes no secret, and one that holds two. Read
 * outside the transaction; the add checks again under the client's lock.
 */
export async function assertMayAddClientSecret(
  fastify: FastifyInstance,
  client: SecretHoldingClient
): Promise<void> {
  assertTakesSecret(client);
  if ((await listClientSecrets(fastify, client)).length >= CLIENT_SECRETS_MAX) {
    throw new ClientSecretLimitError();
  }
}

/**
 * Add `secret` to `client`, under the client's row lock, which the caller
 * holds in `tx`. The client's `client_secret_hash`, which the nodes of the
 * previous release read, keeps the secret the client held: it becomes the new
 * hash only for a client that held none.
 *
 * @throws BadRequestError for a client that takes no secret
 * @throws ClientSecretLimitError when the client holds two secrets already
 */
export async function addClientSecret(
  fastify: FastifyInstance,
  client: SecretHoldingClient,
  secret: GeneratedClientSecret,
  label: string | undefined,
  tx: ClientSecretsTransaction
): Promise<ClientSecretRow> {
  assertTakesSecret(client);
  const added = await fastify.repositories.oauthClientSecrets.add(
    {
      realmId: client.realmId,
      clientId: client.id,
      secretHash: secret.hash,
      label: label ?? defaultClientSecretLabel(Date.now()),
    },
    tx
  );
  if (added === undefined) throw new ClientSecretLimitError();
  return added;
}

/**
 * Retire one of `client`'s secrets, under the client's row lock, which the
 * caller holds in `tx`. It stops authenticating the client at once; the
 * client's other secret still does.
 *
 * @throws NotFoundError for a secret the client does not hold
 * @throws LastClientSecretError for the client's only secret
 */
export async function retireClientSecret(
  fastify: FastifyInstance,
  client: SecretHoldingClient,
  secretId: string,
  tx: ClientSecretsTransaction
): Promise<ClientSecretRow> {
  const result = await fastify.repositories.oauthClientSecrets.retire(
    client.realmId,
    client.id,
    secretId,
    tx
  );
  if (result.outcome === 'not_found')
    throw new NotFoundError('ClientSecret', secretId);
  if (result.outcome === 'last') throw new LastClientSecretError();
  return result.secret;
}

/**
 * The regeneration of the legacy `regenerate-secret` routes, kept for one
 * release (#606): add `secret` as a second secret, under the client's row
 * lock, which the caller holds in `tx`. With `retireOlder`, which the routes
 * default to, every other secret of the client is retired with it, so only the
 * new one works, as a regeneration always did; the oldest goes first when the client holds two,
 * to free a slot.
 *
 * @throws BadRequestError for a client that takes no secret
 * @throws ClientSecretLimitError when the client holds two secrets and
 *   `retireOlder` is not asked
 */
export async function regenerateClientSecret(
  fastify: FastifyInstance,
  client: SecretHoldingClient,
  secret: GeneratedClientSecret,
  options: { readonly retireOlder: boolean },
  tx: ClientSecretsTransaction
): Promise<{ added: ClientSecretRow; retired: ClientSecretRow[] }> {
  assertTakesSecret(client);
  const retired: ClientSecretRow[] = [];
  if (options.retireOlder) {
    const held = await listClientSecrets(fastify, client, tx);
    // Newest first: the last ones are the oldest.
    for (const oldest of held.slice(CLIENT_SECRETS_MAX - 1).reverse()) {
      retired.push(await retireClientSecret(fastify, client, oldest.id, tx));
    }
  }
  const added = await addClientSecret(fastify, client, secret, undefined, tx);
  if (options.retireOlder) {
    for (const other of await listClientSecrets(fastify, client, tx)) {
      if (other.id === added.id) continue;
      retired.push(await retireClientSecret(fastify, client, other.id, tx));
    }
  }
  return { added, retired };
}
