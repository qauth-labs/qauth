import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import { familyTokenSecurity } from '../../api-conventions/family-documents';
import {
  type PageQuery,
  pageQuerySchema,
  pageSchema,
} from '../../api-conventions/paging';
import { rfc3339 } from '../../api-conventions/time';
import { LastCredentialError } from '../../helpers/account-operation-errors';
import { accountOperation } from '../../helpers/account-operation-guard';
import { ACCOUNT_ROUTE_CONFIG } from '../../helpers/account-request-counts';
import { createEngineMailer } from '../../helpers/engine-mail';
import { requestRealm } from '../../helpers/request-realm';
import { pageLinkedWallets, unlinkWallet } from '../../helpers/wallet-links';
import { tokenSessionIdOf, tokenUserIdOf } from './token-subject';

/**
 * The account API's linked wallets (#1507; ADR-020 Appendix "Wallets",
 * ADR-019 Decision 7): the wallets the token's user can sign in with, and
 * their removal. Linking one is no route here: it runs on the realm host, as
 * an authorization request with `qauth_action=link_wallet`, where the person
 * signs in again first (`helpers/authorization-actions.ts`).
 *
 *   GET    /wallets              — list, a page at a time
 *   DELETE /wallets/{walletId}   — unlink one
 *
 * Both answer whether or not the realm offers wallet sign-in now: a person
 * may always see and remove what is tied to the account. The removal follows
 * the linked accounts' rules: a fresh sign-in with the account's strongest
 * factor, no act-chain token, 404 for one of another user, and 409
 * `last_credential` for the account's last way to sign in.
 */

/** One linked wallet, in the API conventions' representation. */
const walletSchema = z.object({
  id: z.uuid(),
  credentialType: z.string().optional(),
  issuer: z.string().optional(),
  linkedAt: z.iso.datetime(),
});

/** The path parameters of one linked wallet. */
const walletParamsSchema = z.object({ walletId: z.uuid() });

export function registerAccountWalletRoutes(fastify: FastifyInstance): void {
  const mailer = createEngineMailer(fastify);
  const list = accountOperation({
    operationId: 'account.wallets.list',
    operationClass: 'read',
    permission: 'wallets.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
  });
  const unlink = accountOperation({
    operationId: 'account.wallets.delete',
    operationClass: 'write',
    permission: 'wallets.write',
    freshAuthentication: 'strongest-factor',
    actChain: 'refused',
  });
  const tags = ['Account API'];

  fastify.get<{ Querystring: PageQuery }>('/wallets', {
    preValidation: list.guard,
    schema: {
      description:
        "List the wallets linked to the token's user, newest first: the type and the issuer of the credential each presented, and when it was linked. Never a claim of the credential, nor what the wallet is recognised by.",
      tags,
      security: familyTokenSecurity(),
      'x-qauth-stability': 'stable',
      ...list.schema,
      'x-qauth-errors': [400, 401, 403],
      querystring: pageQuerySchema,
      response: { 200: pageSchema(walletSchema) },
    },
    config: ACCOUNT_ROUTE_CONFIG,
    handler: async (request, reply) => {
      const page = await pageLinkedWallets(
        fastify,
        requestRealm(request).id,
        tokenUserIdOf(request),
        {
          list: 'account.wallets',
          limit: request.query.limit,
          cursor: request.query.cursor,
        }
      );
      // `Cache-Control: no-store` comes from the account API's own hook.
      return reply.send({
        items: page.items.map(({ linkedAt, ...wallet }) => ({
          ...wallet,
          linkedAt: rfc3339(linkedAt),
        })),
        nextCursor: page.nextCursor,
      });
    },
  });

  fastify.delete<{ Params: { walletId: string } }>('/wallets/:walletId', {
    preValidation: unlink.guard,
    schema: {
      description:
        "Unlink one of the token's user's wallets: its credential no longer signs in to the account, and the account's other browser sessions, its codes, its refresh tokens and every sign-in in progress end; the session the token names stays. Needs a fresh sign-in with the account's strongest factor and refuses an act-chain token. The account's last way to sign in is 409 last_credential; one of another user is 404, as one that does not exist.",
      tags,
      security: familyTokenSecurity(),
      'x-qauth-stability': 'stable',
      ...unlink.schema,
      'x-qauth-errors': [400, 401, 403, 404, 409],
      params: walletParamsSchema,
      response: { 204: z.null() },
    },
    config: ACCOUNT_ROUTE_CONFIG,
    handler: async (request, reply) => {
      const exceptSid = tokenSessionIdOf(request);
      const result = await unlinkWallet(fastify, request, {
        realm: requestRealm(request),
        userId: tokenUserIdOf(request),
        credentialId: request.params.walletId,
        ...(exceptSid === undefined ? {} : { exceptSid }),
        mailer,
      });
      if (result.kind === 'not_found') {
        throw new NotFoundError('Wallet', request.params.walletId);
      }
      if (result.kind === 'last_credential') throw new LastCredentialError();
      reply.code(204);
      return reply.send(null);
    },
  });
}
