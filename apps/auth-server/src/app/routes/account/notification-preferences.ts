import { noticesSwitchedOff } from '@qauth-labs/fastify-plugin-email';
import { NOTICE_NAMES, NOTICES } from '@qauth-labs/shared-account-contract';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import { familyTokenSecurity } from '../../api-conventions/family-documents';
import { accountOperation } from '../../helpers/account-operation-guard';
import { accountPoliciesOf } from '../../helpers/account-policies';
import { ACCOUNT_ROUTE_CONFIG } from '../../helpers/account-request-counts';
import { requestRealm } from '../../helpers/request-realm';
import { noticeAddressOf } from '../../helpers/security-notice';
import { tokenUserIdOf } from './token-subject';

/**
 * The account API's notification preferences (#693; ADR-020 §3 "Emails"):
 *
 *   GET /notification-preferences — every security notice, whether it is
 *                                   mandatory and whether the account gets it
 *
 * A read alone: which notices go out is the realm's setting (the realm
 * policy group `notices`), and it holds only the notices that are not
 * mandatory. `enabled` is read through the same rule the realm's mail service
 * drops a notice by, so the answer is what the service does.
 */

/** One notice, as the contract's `NoticePreference` states it. */
const noticePreferenceSchema = z.strictObject({
  // An open set, as in the contract: a minor release may add a notice.
  notice: z.string().meta({
    description: 'The notice.',
    'x-extensible-enum': [...NOTICE_NAMES],
  }),
  mandatory: z.boolean().meta({
    description: 'Whether it always goes out: no setting switches it off.',
  }),
  enabled: z
    .boolean()
    .meta({ description: 'Whether the account receives it now.' }),
});

/** The preferences, as the contract's `NotificationPreferences` states them. */
const notificationPreferencesSchema = z.strictObject({
  delivery: z.enum(['email', 'security_log']).meta({
    description:
      'Where notices go: the contact address, or only the security log for an account without one.',
  }),
  notices: z
    .array(noticePreferenceSchema)
    .meta({ description: 'Every notice the server sends, in a fixed order.' }),
});

export function registerAccountNotificationPreferenceRoutes(
  fastify: FastifyInstance
): void {
  const read = accountOperation({
    operationId: 'account.notificationPreferences.get',
    operationClass: 'read',
    permission: 'notificationPreferences.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
  });

  fastify.get('/notification-preferences', {
    preValidation: read.guard,
    schema: {
      description:
        'Every security notice, whether it is mandatory and whether the account receives it, and where notices go. A realm may switch off the notices that are not mandatory.',
      tags: ['Account API'],
      security: familyTokenSecurity(),
      'x-qauth-stability': 'stable',
      ...read.schema,
      'x-qauth-errors': [401, 403],
      response: { 200: notificationPreferencesSchema },
    },
    config: ACCOUNT_ROUTE_CONFIG,
    handler: async (request) => {
      const realm = requestRealm(request);
      const off = noticesSwitchedOff(accountPoliciesOf(fastify, realm).notices);
      const address = await noticeAddressOf(
        fastify,
        realm.id,
        tokenUserIdOf(request)
      );
      return {
        delivery: address === undefined ? 'security_log' : 'email',
        notices: NOTICE_NAMES.map((notice) => ({
          notice,
          mandatory: NOTICES[notice].mandatory,
          enabled: !off.has(notice),
        })),
      };
    },
  });
}
