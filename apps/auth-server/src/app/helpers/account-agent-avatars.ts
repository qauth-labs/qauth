import {
  AGENT_AVATAR_MAX_DIMENSION,
  AGENT_AVATAR_MAX_STORED_BYTES,
} from '@qauth-labs/fastify-plugin-db';
import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { reencodePngAside } from '../admin/images/png-reencoder';
import {
  decodePngUpload,
  PngImageError,
  type PngImageRules,
  type ReencodedPng,
} from '../admin/images/png-upload';
import { type AgentOwner, eventOptions } from './account-agents';
import { UnprocessableContentError } from './api-request-errors';
import { assertFamilyTokenStands } from './family-token-standing';
import { ContentTooLargeError } from './interaction-errors';
import { emitUserEvent } from './user-events';

/**
 * THE PICTURE OF AN AGENT, as its owner gives and removes it through the account
 * API (#1675; ADR-014 §13): at most one per agent. What is stored is a PNG the
 * picture thread wrote from the pixels of the upload (`../admin/images`), so
 * what QAuth serves of it later carries nothing the uploader put beside them.
 *
 * As for the agents themselves (`account-agents.ts`), another person's agent is
 * `NotFoundError`, as one that does not exist, and an event commits with the
 * write it records. It names the picture by its SHA-256 alone.
 */

/** The most bytes an uploaded avatar may have once its base64 is decoded. */
export const AGENT_AVATAR_MAX_UPLOAD_BYTES = 512 * 1024;

const AGENT_AVATAR_RULES: PngImageRules = Object.freeze({
  noun: 'avatar',
  maxUploadBytes: AGENT_AVATAR_MAX_UPLOAD_BYTES,
  maxDimension: AGENT_AVATAR_MAX_DIMENSION,
  maxStoredBytes: AGENT_AVATAR_MAX_STORED_BYTES,
});

/** What the realm stores of an avatar, without its bytes. */
export type AgentAvatarRecord = NonNullable<
  Awaited<ReturnType<FastifyInstance['repositories']['agentAvatars']['find']>>
>;

/** The answer to a picture that is refused; any other error is given back as it is. */
function avatarRefusal(error: unknown): unknown {
  if (!(error instanceof PngImageError)) return error;
  if (error.reason === 'too_large')
    return new ContentTooLargeError(error.message);
  const unreadable =
    error.reason === 'unsupported_type' || error.reason === 'malformed';
  return new UnprocessableContentError(
    [
      {
        pointer: '/image',
        message: error.message,
        reason: unreadable ? 'invalid_format' : 'not_allowed',
      },
    ],
    'The avatar cannot be stored.'
  );
}

/** The uploaded picture as the server stores it. Its agent is found before it is decoded. */
async function reencodedAvatar(
  request: FastifyRequest,
  { realmId, userId }: AgentOwner,
  agentId: string,
  base64: string
): Promise<ReencodedPng> {
  const upload = decodePngUpload(base64, AGENT_AVATAR_RULES);
  const agent = await request.server.repositories.agents.findOwned(
    realmId,
    userId,
    agentId
  );
  if (agent === undefined) throw new NotFoundError('Agent', agentId);
  return reencodePngAside(realmId, upload, AGENT_AVATAR_RULES);
}

/**
 * Give an agent of the person a picture, in the place of the one it has.
 *
 * @param base64 - the upload: a PNG, as base64
 * @throws ContentTooLargeError over {@link AGENT_AVATAR_MAX_UPLOAD_BYTES}
 * @throws NotFoundError when the person owns no such agent
 * @throws UnprocessableContentError for what is no PNG, or one over the bounds
 * @throws TemporarilyUnavailableError while too many pictures of the realm wait
 * @throws JWTExpiredError or JWTInvalidError for a token that ended meanwhile
 */
export async function putOwnAgentAvatar(
  request: FastifyRequest,
  owner: AgentOwner,
  agentId: string,
  base64: string
): Promise<AgentAvatarRecord> {
  const { realmId, userId } = owner;
  const { server } = request;
  // Before the transaction, so the decoding holds no connection and no lock.
  const picture = await reencodedAvatar(request, owner, agentId, base64).catch(
    (error: unknown) => {
      throw avatarRefusal(error);
    }
  );
  // The guard ran before the body came, and the thread took its time.
  await assertFamilyTokenStands(request);
  return server.db.transaction(async (tx) => {
    const agent = await server.repositories.agents.lockOwned(
      realmId,
      userId,
      agentId,
      tx
    );
    if (agent === undefined) throw new NotFoundError('Agent', agentId);
    // Under that lock, so nothing replaces it between the two.
    const held = await server.repositories.agentAvatars.find(
      realmId,
      agent.id,
      tx
    );
    const stored = await server.repositories.agentAvatars.put(
      realmId,
      agent.id,
      picture,
      held?.sha256 ?? null,
      tx
    );
    if (stored === undefined)
      throw new Error('the avatar of a locked agent was changed meanwhile');
    await emitUserEvent(
      request,
      'urn:qauth:event:user.agent_avatar_uploaded:v1-rc.0',
      { agentId: agent.id, handle: agent.handle, sha256: stored.sha256 },
      eventOptions(owner, tx)
    );
    return stored;
  });
}

/**
 * Remove the picture of an agent of the person.
 *
 * @throws NotFoundError when the person owns no such agent, or it has no picture
 */
export async function removeOwnAgentAvatar(
  request: FastifyRequest,
  owner: AgentOwner,
  agentId: string
): Promise<void> {
  const { realmId, userId } = owner;
  const { server } = request;
  await server.db.transaction(async (tx) => {
    const agent = await server.repositories.agents.lockOwned(
      realmId,
      userId,
      agentId,
      tx
    );
    if (agent === undefined) throw new NotFoundError('Agent', agentId);
    const removed = await server.repositories.agentAvatars.delete(
      realmId,
      agent.id,
      tx
    );
    if (removed === undefined) throw new NotFoundError('Agent avatar', agentId);
    await emitUserEvent(
      request,
      'urn:qauth:event:user.agent_avatar_removed:v1-rc.0',
      { agentId: agent.id, handle: agent.handle, sha256: removed.sha256 },
      eventOptions(owner, tx)
    );
  });
}
