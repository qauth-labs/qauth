import { DELETION_CONFIRMATION } from '@qauth-labs/shared-account-contract';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';

import { familyTokenSecurity } from '../../api-conventions/family-documents';
import {
  type AccountDeletionOwner,
  deleteOwnAccount,
  DELETION_PREVIEW_MAXIMA,
  previewAccountDeletion,
} from '../../helpers/account-deletion';
import {
  ActiveAgentDeletionError,
  DisabledByRealmError,
  InsufficientUserAuthenticationError,
  SelfDeletionConflictError,
} from '../../helpers/account-operation-errors';
import { accountOperation } from '../../helpers/account-operation-guard';
import { ACCOUNT_ROUTE_CONFIG } from '../../helpers/account-request-counts';
import type { EngineMailer } from '../../helpers/engine-mail';
import {
  createServerLadderParts,
  passwordFailureClearing,
} from '../../helpers/password-attempts';
import { requestRealm } from '../../helpers/request-realm';
import { inactiveSubjectError } from '../../helpers/token-subject';
import { tokenUserIdOf } from './token-subject';

/**
 * The account API's deletion (#692; ADR-020 §3, ADR-018 §3, ADR-019 Decision
 * 7): a person deletes their own account at once (`helpers/account-deletion.ts`).
 *
 *   GET  /deletion   — whether they may, and what would go
 *   POST /deletion   — delete the account
 *
 * The deletion needs a fresh sign-in with the account's strongest factor,
 * refuses an act-chain token (`accountOperation`), needs the browser session
 * behind the token to be live still, and takes the confirmation a console
 * sends once the person typed it. A realm whose
 * `accounts.allowSelfDeletion` is off keeps deletions for an admin. An account
 * that owns an active agent is refused until its person deactivates it (#1715).
 */

const goes = (
  member: keyof typeof DELETION_PREVIEW_MAXIMA,
  description: string
) => z.int().min(0).max(DELETION_PREVIEW_MAXIMA[member]).meta({ description });

/** What goes, as the contract's `DeletionPreview` states it. */
const deletionPreviewSchema = z.strictObject({
  allowed: z.boolean().meta({
    description:
      'Whether the person can delete the account themselves. `false` when the realm turned self-deletion off, and for an account only an admin deletes whatever the realm says: one that holds an admin role, owns the client of a service account, or signs in only through a linked account or wallet, which proves no factor. `false` too while the account owns an active agent, which `activeAgents` counts: the person deactivates it first.',
  }),
  sessions: goes('sessions', 'Sessions that end.'),
  consents: goes('consents', 'Consents that go, with their refresh tokens.'),
  credentials: goes(
    'credentials',
    'Sign-in methods that go: the password, each passkey, TOTP, the recovery codes as one, and each linked account or wallet.'
  ),
  clients: goes(
    'clients',
    'Developer clients the account owns, which go with it.'
  ),
  apiKeys: goes('apiKeys', 'API keys of those clients, which stop working.'),
  agents: goes(
    'agents',
    'Agents the account owns, active or not, which go with it. Their handles stay taken in the realm.'
  ),
  activeAgents: goes(
    'activeAgents',
    'How many of those agents are active. While there is one, the person cannot delete the account: they deactivate each first.'
  ),
});

/** The confirmation, as the contract's `DeletionRequest` states it. */
const deletionBodySchema = z.strictObject({
  confirmation: z.literal(DELETION_CONFIRMATION).meta({
    description:
      'Sent only after the person typed the confirmation the console asked for, in their language. The constant keeps a stray call from deleting.',
  }),
});

type DeletionBody = z.infer<typeof deletionBodySchema>;

/** The account the token names, and the client it came through. */
function ownerOf(request: FastifyRequest): AccountDeletionOwner {
  return {
    realm: requestRealm(request),
    userId: tokenUserIdOf(request),
    clientId: request.jwtPayload?.clientId ?? null,
    sessionId: request.jwtPayload?.sid ?? null,
  };
}

export function registerAccountDeletionRoutes(
  fastify: FastifyInstance,
  mailer: EngineMailer
): void {
  const deps = {
    mailer,
    clearPasswordFailures: passwordFailureClearing(
      createServerLadderParts(fastify, {
        notices: mailer.passwordDisabledNotices,
      })
    ),
  };
  const preview = accountOperation({
    operationId: 'account.deletion.get',
    operationClass: 'read',
    permission: 'account.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
  });
  const deletion = accountOperation({
    operationId: 'account.deletion.create',
    operationClass: 'write',
    permission: 'account.delete',
    freshAuthentication: 'strongest-factor',
    actChain: 'refused',
  });
  const tags = ['Account API'];

  fastify.get('/deletion', {
    preValidation: preview.guard,
    schema: {
      description:
        "Whether the token's account can be deleted by its person, and what a deletion removes with it: its live sessions, active consents and sign-in methods, and the developer clients, working API keys and agents it owns. A preview, read when it is asked for: the deletion removes what the account holds then.",
      tags,
      security: familyTokenSecurity(),
      'x-qauth-stability': 'stable',
      ...preview.schema,
      'x-qauth-errors': [401, 403],
      response: { 200: deletionPreviewSchema },
    },
    config: ACCOUNT_ROUTE_CONFIG,
    handler: async (request) => {
      const { realm, userId } = ownerOf(request);
      return previewAccountDeletion(fastify, realm, userId);
    },
  });

  fastify.post<{ Body: DeletionBody }>('/deletion', {
    preValidation: deletion.guard,
    schema: {
      description:
        "Delete the token's account at once, at its person's own request, confirmed with `confirmation: delete-account`: every row keyed to it, its sessions and refresh-token families, with a back-channel logout to every app for its `sub`, and the developer clients, API keys and agents it owns. An agent's handle stays taken in the realm. Audit records and events stay, detached from the account. The mail that says the account was deleted goes to its contact address, if it has one. A realm that keeps deletions for an admin answers 403 disabled_by_realm; an account that holds an admin role, or owns the client of a service account, is 409 conflict, and only an admin deletes it. One that owns an active agent is 409 active_agents, until the person has deactivated each. Needs a fresh sign-in with the account's strongest factor, whose browser session (the token's `sid`) is still live, and refuses an act-chain token.",
      tags,
      security: familyTokenSecurity(),
      'x-qauth-stability': 'stable',
      ...deletion.schema,
      'x-qauth-errors': [400, 401, 403, 409, 503],
      body: deletionBodySchema,
      response: { 204: z.null() },
    },
    config: ACCOUNT_ROUTE_CONFIG,
    handler: async (request, reply) => {
      const deleted = await deleteOwnAccount(
        fastify,
        request,
        deps,
        ownerOf(request)
      );
      switch (deleted.kind) {
        case 'deleted':
          reply.code(204);
          return reply.send(null);
        case 'blocked':
          throw new DisabledByRealmError('the deletion of their account');
        case 'conflict':
          throw new SelfDeletionConflictError();
        case 'active_agents':
          throw new ActiveAgentDeletionError();
        case 'signed_out':
          // The challenge of a sign-in that does not count, however recent.
          throw new InsufficientUserAuthenticationError(0);
        case 'absent':
          // Another deletion of the account committed first: the token names
          // no account, as the family guard answers from here on.
          throw inactiveSubjectError();
      }
    },
  });
}
