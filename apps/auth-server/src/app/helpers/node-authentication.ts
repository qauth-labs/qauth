import type { JWTPayload } from '@qauth-labs/fastify-plugin-jwt';
import {
  InvalidClientError,
  JWTInvalidError,
  JWTKeyUncheckedError,
  TemporarilyUnavailableError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { env } from '../../config/env';
import {
  accessTokenIssuedAt,
  accountCredentialRefusal,
} from './account-validity';
import { isTreeAgentType } from './agent-type';
import {
  authenticateClientAssertion,
  REPLAY_STORE_RETRY_AFTER_SECONDS,
} from './client-assertion';
import {
  classifyClientAuthentication,
  type ClientAuthenticationParams,
  type OAuthClientLike,
} from './client-auth';
import { isAgentClient } from './client-kind';
import { tokenClientRefusal } from './client-validity';
import { verifyResourceRequestProof } from './dpop-resource';
import type { RealmRow } from './request-realm';
import { withEventReason } from './user-events';

/**
 * WHICH NODE OF AN AUTHORITY TREE ASKS (ADR-014 §6, ADR-015 Decisions 3 and 4,
 * #1712). A `client_id` names an agent type, which every machine of that type
 * shares, so a node proves two things in one request: that it is its type, by a
 * client assertion in the form body, and which node it is, by one of its own tokens
 * and a proof under the key that token is bound to.
 */

type Ledger = FastifyInstance['repositories']['agentTokenLedger'];

/** The row of the token a node proved itself with: its `nodeId` and `treeId` say which node it is. */
export type NodeToken = NonNullable<Awaited<ReturnType<Ledger['findByJti']>>>;

/** What a token that is not one of a live node of the client is told, whatever the cause. */
const NOT_OF_A_LIVE_NODE =
  'The access token is not one of a live node of this client';

/**
 * Authenticate the node that sent `request`, whose form body is `params`:
 *
 * 1. Its client, by an assertion under the strict rule of an agent type. A secret,
 *    a `client_id` alone and a client that is no agent type are `invalid_client`. A
 *    metadata document is never fetched for one: an operator stores every agent type.
 * 2. Its token, under the `DPoP` scheme, with a proof for this request under the
 *    token's key (RFC 9449 §7.1). A `Bearer` token, and a token bound to no key, are
 *    refused.
 * 3. The token's place: it was issued to that client, the ledger has its row, the
 *    row is not revoked and names the same key, and the person and the client still
 *    stand behind it.
 *
 * Any token of the node does, one it narrowed for a resource too: nobody but the
 * holder of the key can make the proof.
 *
 * Each refusal is a 401. The `reason` of the last ones is for the event alone.
 *
 * @throws {InvalidClientError} when the client is not authenticated
 * @throws {MissingAccessTokenError}, {JWTInvalidError} or {JWTExpiredError} for the token
 * @throws {InvalidDpopProofError} for the proof
 * @throws {TemporarilyUnavailableError} while a store that keeps used assertions or
 *   proofs does not answer, or the signing key of the token cannot be checked: a node
 *   runs unattended and reads a 401 as final
 */
export async function authenticateNode(
  fastify: FastifyInstance,
  realm: RealmRow,
  request: FastifyRequest,
  params: ClientAuthenticationParams
): Promise<NodeToken> {
  const client = await authenticateAgentType(fastify, realm, request, params);
  return authenticateNodeOf(fastify, realm, request, client);
}

/**
 * Whether `client` asks as a node of a tree, at an endpoint that answers other clients
 * too (#1724): it is an agent, and the request carries an access token under the `DPoP`
 * scheme or a `DPoP` proof. One of the two is enough, so that a node that leaves out the
 * other is refused by {@link authenticateNodeOf} and not taken for its type.
 *
 * A client that is no agent has no node. Both headers mean nothing from it, as with the
 * switch off: a gateway may pass on those of the request it asks about.
 */
export function asksAsNode(
  request: FastifyRequest,
  client: OAuthClientLike
): boolean {
  const { authorization = '', dpop } = request.headers;
  return (
    env.AUTHORITY_TREE_ENABLED &&
    isAgentClient(client) &&
    (dpop !== undefined || /^DPoP(?:\s|$)/i.test(authorization))
  );
}

/**
 * Which node of `client` sent `request`: steps 2 and 3 of {@link authenticateNode}, with
 * its refusals, for an endpoint that has authenticated the client itself. An agent type
 * authenticates by its strict assertion everywhere. An agent client without a mode is
 * none, and is refused.
 */
export async function authenticateNodeOf(
  fastify: FastifyInstance,
  realm: RealmRow,
  request: FastifyRequest,
  client: OAuthClientLike
): Promise<NodeToken> {
  if (!isTreeAgentType(client))
    throw withEventReason(
      new InvalidClientError(),
      'client_authentication_failed'
    );
  const claims = await verifyNodeToken(fastify, request);

  const refused = (reason: string) =>
    withEventReason(new JWTInvalidError(NOT_OF_A_LIVE_NODE), reason);
  if (claims.clientId !== client.clientId)
    throw refused('token_of_another_client');
  const token =
    claims.jti === undefined
      ? undefined
      : await fastify.repositories.agentTokenLedger.findByJti(
          realm.id,
          claims.jti
        );
  if (token === undefined) throw refused('authority_tree_token_unknown');
  if (token.revokedAt !== null) throw refused('authority_tree_token_revoked');
  if (token.instanceJkt !== claims.cnf?.jkt)
    throw refused('authority_tree_key_mismatch');

  const user = await fastify.repositories.users.findById(
    realm.id,
    token.userId
  );
  const invalid =
    (user
      ? accountCredentialRefusal(user, accessTokenIssuedAt(claims))
      : 'subject_unknown') ??
    (await tokenClientRefusal(
      fastify.repositories.oauthClients,
      realm.id,
      claims,
      client
    ));
  if (invalid !== null) throw refused(invalid);
  return token;
}

/**
 * The claims of the access token of `request`, sent with a proof under its key. With
 * `checksRevocation`, the caller finds out itself whether it was revoked.
 */
export async function verifyNodeToken(
  fastify: FastifyInstance,
  request: FastifyRequest,
  { checksRevocation = false }: { readonly checksRevocation?: boolean } = {}
): Promise<JWTPayload> {
  try {
    return await fastify.verifyRequestAccessToken(request, {
      requireTyp: true,
      routeChecksRevocation: checksRevocation,
      requireDpop: (asked, token, payload) =>
        verifyResourceRequestProof(fastify, asked, token, payload, {
          outageRetryAfterSeconds: REPLAY_STORE_RETRY_AFTER_SECONDS,
        }),
    });
  } catch (error) {
    // It says nothing of the token, which may be a live one.
    if (error instanceof JWTKeyUncheckedError)
      throw new TemporarilyUnavailableError(REPLAY_STORE_RETRY_AFTER_SECONDS, {
        reason: 'signing_key_unchecked',
      });
    throw error;
  }
}

/** The agent type whose assertion is in `params`, the only mechanism that is taken. */
async function authenticateAgentType(
  fastify: FastifyInstance,
  realm: RealmRow,
  request: FastifyRequest,
  params: ClientAuthenticationParams
): Promise<OAuthClientLike> {
  const { client_id, client_assertion_type, client_assertion } = params;
  if (
    classifyClientAuthentication(request, params) !== 'private_key_jwt' ||
    client_assertion_type === undefined ||
    client_assertion === undefined
  )
    throw new InvalidClientError();
  return authenticateClientAssertion(
    fastify,
    realm,
    {
      clientId: client_id,
      assertionType: client_assertion_type,
      assertion: client_assertion,
      method: 'private_key_jwt',
    },
    {
      storedClientsOnly: true,
      // Before the signature: any other client is held to a laxer rule.
      beforeSignatureCheck: async (client) => {
        if (!isTreeAgentType(client)) throw new InvalidClientError();
      },
    }
  );
}
