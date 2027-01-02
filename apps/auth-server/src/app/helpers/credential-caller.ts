import type { JWTPayload } from '@qauth-labs/fastify-plugin-jwt';
import {
  JWTInvalidError,
  TemporarilyUnavailableError,
} from '@qauth-labs/shared-errors';
import {
  type AgentRights,
  agentRightsSchema,
  type AgentTaskDetail,
  CREDENTIAL_SERVICE_AUDIENCE,
  type CredentialRefusalReason,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import {
  accessTokenIssuedAt,
  accountCredentialRefusal,
} from './account-validity';
import { grantedAgentTask } from './agent-task';
import { isTreeAgentType } from './agent-type';
import { REPLAY_STORE_RETRY_AFTER_SECONDS } from './client-assertion';
import { isClientUsable } from './client-status';
import { tokenClientRefusal } from './client-validity';
import { verifyNodeToken } from './node-authentication';
import type { RealmRow } from './request-realm';
import { isJtiRevoked } from './token-revocation';

/**
 * WHO ASKS FOR A CREDENTIAL (ADR-014 §2, §3 and §9, #1716). A node of an Authority
 * Tree shows one of its tokens, which is for the credential service alone, and proves
 * the key the token is bound to. No client assertion: the token is the whole of what
 * it may get, and only the holder of that key can show it.
 *
 * {@link readShownToken} says whose request it is, or refuses it unrecorded.
 * {@link findCredentialHolder} says whether the token still gets anything, and what it
 * may: its refusals are recorded, so that the record has every token that was tried
 * here after its node ended.
 */

/** A token of the realm that came with a proof under its key. */
export interface ShownToken {
  readonly claims: JWTPayload;
  readonly jti: string;
  readonly clientId: string;
  /** NULL for a token of no tree. */
  readonly treeId: string | null;
  readonly jkt: string;
}

/** What the token of a live node may get. */
export interface CredentialHolder {
  readonly agentId: string | null;
  readonly ceiling: readonly AgentTaskDetail[];
  readonly registeredRights: AgentRights;
}

/**
 * The token of `request`, under the `DPoP` scheme with a proof for this request under
 * its key. A `Bearer` token and one bound to no key are refused. Whether it was
 * revoked is {@link findCredentialHolder}'s to say.
 *
 * @throws {MissingAccessTokenError}, {JWTInvalidError}, {JWTExpiredError} or
 *   {InvalidDpopProofError}, each a 401
 * @throws {TemporarilyUnavailableError} while the store that keeps used proofs does not
 *   answer, or the signing key of the token cannot be checked
 */
export async function readShownToken(
  fastify: FastifyInstance,
  request: FastifyRequest
): Promise<ShownToken> {
  const claims = await verifyNodeToken(fastify, request, {
    checksRevocation: true,
  });
  const { jti, clientId, treeId = null, cnf } = claims;
  // Every access token of this server has them: without one there is nobody to record.
  if (jti === undefined || clientId === undefined || cnf === undefined)
    throw new JWTInvalidError('The access token does not say whose it is');
  return { claims, jti, clientId, treeId, jkt: cnf.jkt };
}

/**
 * What the live node that showed `token` may get, or why it gets nothing.
 *
 * @throws {TemporarilyUnavailableError} while the denylist does not answer
 */
export async function findCredentialHolder(
  fastify: FastifyInstance,
  realm: RealmRow,
  { claims, jti, clientId, jkt }: ShownToken
): Promise<
  | CredentialHolder
  | {
      readonly refused: CredentialRefusalReason;
      readonly agentId: string | null;
    }
> {
  // Exactly this one: a token that is for another resource too would be one that
  // resource could bring here.
  const [audience, ...others] = [claims.aud].flat();
  if (audience !== CREDENTIAL_SERVICE_AUDIENCE || others.length > 0)
    return { refused: 'token_for_another_audience', agentId: null };

  const row = await fastify.repositories.agentTokenLedger.findByJti(
    realm.id,
    jti
  );
  if (row === undefined) return { refused: 'token_unknown', agentId: null };
  const { agentId } = row;
  const refused = (reason: CredentialRefusalReason) => ({
    refused: reason,
    agentId,
  });
  if (row.revokedAt !== null || (await isOnDenylist(fastify, jti)))
    return refused('token_revoked');
  // It was valid as it was shown, but may have waited for its turn or for the platform.
  if (row.expiresAt <= Date.now()) return refused('token_expired');
  if (row.instanceJkt !== jkt) return refused('token_of_another_key');

  const [client, user] = await Promise.all([
    fastify.repositories.oauthClients.findByClientId(realm.id, clientId),
    fastify.repositories.users.findById(realm.id, row.userId),
  ]);
  const isHeld =
    client !== undefined &&
    // No client authentication comes before this, which would have asked.
    isClientUsable(client) &&
    isTreeAgentType(client) &&
    user !== undefined &&
    accountCredentialRefusal(user, accessTokenIssuedAt(claims)) === null &&
    (await tokenClientRefusal(
      fastify.repositories.oauthClients,
      realm.id,
      claims,
      client
    )) === null;
  if (!isHeld) return refused('token_holder_refused');

  return {
    agentId,
    ceiling: grantedAgentTask(row) ?? [],
    registeredRights: agentRightsSchema.parse(client.registeredRights ?? {}),
  };
}

/** Whether the denylist has `jti`; it may have a token before the ledger says so. */
async function isOnDenylist(
  fastify: FastifyInstance,
  jti: string
): Promise<boolean> {
  try {
    return await isJtiRevoked(fastify, jti);
  } catch (error) {
    fastify.log.error(
      { err: error },
      'the denylist cannot be asked whether a token was revoked'
    );
    throw new TemporarilyUnavailableError(REPLAY_STORE_RETRY_AFTER_SECONDS, {
      reason: 'token_denylist_unavailable',
    });
  }
}
