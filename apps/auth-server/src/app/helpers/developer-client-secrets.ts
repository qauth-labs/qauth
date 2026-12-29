import type { FastifyInstance, FastifyRequest } from 'fastify';

import {
  addClientSecret,
  assertMayAddClientSecret,
  assertTakesSecret,
  type ClientSecretRow,
  type ClientSecretsTransaction,
  generateClientSecret,
  regenerateClientSecret,
  retireClientSecret,
} from './client-secrets';
import { type OAuthClientRow, resolveOwnedClient } from './developer-clients';
import { emitUserEvent } from './user-events';

/**
 * A developer's client secrets (#606, ADR-020 §3): the developer API's
 * `/developer/v1-rc.1/clients/{clientId}/secrets` and the legacy
 * regeneration of both client APIs. The client is one the developer owns
 * (ADR-012): another developer's, or one of another realm, is 404, as every
 * developer route answers it.
 *
 * Every change runs under the client's row lock, and its events commit with
 * it: a failed event write rolls the change back, so no secret is added
 * whose value the answer then loses.
 */

/** Record a secret's event in the change's transaction. The developer acts; the client is the subject. */
async function emitSecretEvent(
  request: FastifyRequest,
  type:
    | 'urn:qauth:event:client.secret_added:v1-rc.0'
    | 'urn:qauth:event:client.secret_retired:v1-rc.0',
  secret: ClientSecretRow,
  event: {
    developerId: string;
    client: Pick<OAuthClientRow, 'clientId' | 'realmId'>;
    tx: ClientSecretsTransaction;
  }
): Promise<void> {
  await emitUserEvent(
    request,
    type,
    { secretId: secret.id },
    {
      tx: event.tx,
      realmId: event.client.realmId,
      userId: event.developerId,
      subject: { type: 'client', id: event.client.clientId },
      clientId: event.client.clientId,
      actor: 'user',
    }
  );
}

/**
 * Add a secret to a client the developer owns, and record
 * `client.secret_added`. The value is returned once, as `plaintext`.
 *
 * What would be refused is refused before the argon2id hash, and the hash
 * runs before the client's row is locked.
 *
 * @throws BadRequestError for a client that takes no secret
 * @throws ClientSecretLimitError when the client holds two secrets already
 */
export async function addDeveloperClientSecret(
  fastify: FastifyInstance,
  request: FastifyRequest,
  developerId: string,
  clientId: string,
  label: string | undefined
): Promise<{ secret: ClientSecretRow; plaintext: string }> {
  await assertMayAddClientSecret(
    fastify,
    await resolveOwnedClient(fastify, request, developerId, clientId)
  );
  const generated = await generateClientSecret(fastify);
  const secret = await fastify.db.transaction(async (tx) => {
    const client = await resolveOwnedClient(
      fastify,
      request,
      developerId,
      clientId,
      tx
    );
    const added = await addClientSecret(fastify, client, generated, label, tx);
    await emitSecretEvent(
      request,
      'urn:qauth:event:client.secret_added:v1-rc.0',
      added,
      {
        developerId,
        client,
        tx,
      }
    );
    return added;
  });
  return { secret, plaintext: generated.plaintext };
}

/**
 * Retire one of the secrets of a client the developer owns, and record
 * `client.secret_retired`. It stops authenticating the client at once.
 *
 * @throws NotFoundError for a secret the client does not hold
 * @throws LastClientSecretError for the client's only secret
 */
export async function retireDeveloperClientSecret(
  fastify: FastifyInstance,
  request: FastifyRequest,
  developerId: string,
  clientId: string,
  secretId: string
): Promise<ClientSecretRow> {
  return fastify.db.transaction(async (tx) => {
    const client = await resolveOwnedClient(
      fastify,
      request,
      developerId,
      clientId,
      tx
    );
    const retired = await retireClientSecret(fastify, client, secretId, tx);
    await emitSecretEvent(
      request,
      'urn:qauth:event:client.secret_retired:v1-rc.0',
      retired,
      {
        developerId,
        client,
        tx,
      }
    );
    return retired;
  });
}

/**
 * The legacy regeneration, kept for one release (#606): add a new secret to a
 * client the developer owns; with `retireOlder` (the routes' default), retire
 * its other secrets with it. Records `client.secret_added`, and `client.secret_retired` for each
 * retired. The value is returned once.
 *
 * @throws BadRequestError for a client that takes no secret
 * @throws ClientSecretLimitError when the client holds two secrets and
 *   `retireOlder` is not asked
 */
export async function regenerateDeveloperClientSecret(
  fastify: FastifyInstance,
  request: FastifyRequest,
  developerId: string,
  clientId: string,
  options: { readonly retireOlder: boolean }
): Promise<{ client: OAuthClientRow; clientSecret: string }> {
  const existing = await resolveOwnedClient(
    fastify,
    request,
    developerId,
    clientId
  );
  if (options.retireOlder) assertTakesSecret(existing);
  else await assertMayAddClientSecret(fastify, existing);
  const generated = await generateClientSecret(fastify);
  const client = await fastify.db.transaction(async (tx) => {
    const locked = await resolveOwnedClient(
      fastify,
      request,
      developerId,
      clientId,
      tx
    );
    const { added, retired } = await regenerateClientSecret(
      fastify,
      locked,
      generated,
      options,
      tx
    );
    const event = { developerId, client: locked, tx };
    await emitSecretEvent(
      request,
      'urn:qauth:event:client.secret_added:v1-rc.0',
      added,
      event
    );
    for (const secret of retired) {
      await emitSecretEvent(
        request,
        'urn:qauth:event:client.secret_retired:v1-rc.0',
        secret,
        event
      );
    }
    return locked;
  });
  return { client, clientSecret: generated.plaintext };
}
