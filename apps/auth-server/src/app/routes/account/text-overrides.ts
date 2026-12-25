import {
  MESSAGE_TEXT_MAX_LENGTH,
  TEXT_OVERRIDE_KEY_MAX_LENGTH,
} from '@qauth-labs/shared-account-contract';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import { familyTokenSecurity } from '../../api-conventions/family-documents';
import { accountOperation } from '../../helpers/account-operation-guard';
import { requestRealm } from '../../helpers/request-realm';
import { accountTextOverrides } from '../../helpers/text-overrides';

/**
 * The account API's text overrides (#1599; ADR-020 fork F):
 *
 *   GET /text-overrides — the realm's own texts for messages of QAuth's
 *                         account console, by locale and message key
 *
 * Display data of the realm, the same for every account of it. An admin sets
 * it in the realm's `localization` policy; the sign-in pages get theirs with
 * each step read. Read from the realm's row every time, so what an admin
 * saves is on the console's next page.
 */

/** The texts, as the contract's `TextOverrides` states them. */
const textOverridesSchema = z.strictObject({
  overrides: z
    .record(
      z.string().max(35),
      z.record(
        z.string().max(TEXT_OVERRIDE_KEY_MAX_LENGTH),
        z.string().min(1).max(MESSAGE_TEXT_MAX_LENGTH)
      )
    )
    .meta({
      description:
        'The texts by locale, then by message key (`account.` and `ui.`); empty when the realm overrides none.',
    }),
});

export function registerAccountTextOverrideRoutes(fastify: FastifyInstance): void {
  const read = accountOperation({
    operationId: 'account.textOverrides.get',
    operationClass: 'read',
    permission: 'textOverrides.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
  });

  fastify.get('/text-overrides', {
    preValidation: read.guard,
    schema: {
      description:
        'The realm’s own texts for messages of QAuth’s account console, by locale and message key. Display data of the realm, the same for every account of it.',
      tags: ['Account API'],
      security: familyTokenSecurity(),
      'x-qauth-stability': 'stable',
      ...read.schema,
      'x-qauth-errors': [401, 403],
      response: { 200: textOverridesSchema },
    },
    config: { surface: 'api' },
    handler: async (request) => {
      const snapshot = await fastify.policyStore.get(requestRealm(request).id);
      if (snapshot === undefined)
        throw new Error('the realm of the request has no policies to read');
      return { overrides: accountTextOverrides(snapshot.policies.localization.overrides) };
    },
  });
}
