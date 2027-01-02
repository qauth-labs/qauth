import type { FastifyInstance } from 'fastify';

import { env } from '../../../config/env';
import { registerAccountApprovals } from '../../account-approvals/operations';
import { MERGE_PATCH_MEDIA_TYPE } from '../../api-conventions/conditional-requests';
import { createAccountFactors } from '../../helpers/account-factors';
import { registerAccountRequestCounts } from '../../helpers/account-request-counts';
import { registerAdminActChainAudit } from '../../helpers/admin-access';
import { createEngineMailer } from '../../helpers/engine-mail';
import { registerAccountAddressRoutes } from './addresses';
import { registerAccountAgentSessionRoutes } from './agent-sessions';
import { registerAccountAgentRoutes } from './agents';
import { registerAccountApprovalRoutes } from './approvals';
import { registerAccountConsentRoutes } from './consents';
import { registerAccountDeletionRoutes } from './deletion';
import { registerAccountLinkedAccountRoutes } from './linked-accounts';
import { registerAccountNotificationPreferenceRoutes } from './notification-preferences';
import { registerAccountPasskeyRoutes } from './passkeys';
import { registerAccountProfileRoutes } from './profile';
import { registerAccountRecoveryCodeRoutes } from './recovery-codes';
import { registerAccountSecurityLogRoutes } from './security-log';
import { registerAccountSessionRoutes } from './sessions';
import { registerAccountSignInMethodRoutes } from './sign-in-methods';
import { registerAccountTextOverrideRoutes } from './text-overrides';
import { registerAccountTotpRoutes } from './totp';
import { registerAccountWalletRoutes } from './wallets';

/**
 * THE ACCOUNT API, `/account/v1-rc.1` (ADR-019 Decision 7, #524).
 *
 * An end user manages their own account. Its first routes are the consents:
 * the active grants the user gave, and their revocation, which the account
 * console's connected apps show (#691); then the linked upstream accounts and their
 * removal (#670); then the sign-in methods' read and the password change
 * (#1107); then the passkeys, their rename and their removal (#1108); then
 * the authenticator app's enrolment and removal, and the recovery codes'
 * status and regeneration (#1109); then the sessions, ending one, and
 * signing out everywhere (#1110); then the security log and "this wasn't
 * me" (#689); then the addresses and their change (#690); then the account's
 * deletion by its person, and the preview of what goes with it (#692); then
 * the linked wallets and their removal (#1507); then the notification
 * preferences, which security notices the account receives (#693); then the
 * profile and its change (#698); then the realm's texts for the account
 * console (#1599); then, while `AUTHORITY_TREE_ENABLED` is on, the agents the
 * person owns (#1664), and the sessions of agents that act for the person, with
 * their end (#1713), and the approvals of the operations that ask for one (#1665).
 *
 * Every route is guarded by `requireFamilyToken('account')` (#509): a token
 * whose only audience is `urn:qauth:aud:account:v1-rc.1`, as the account
 * console's backend holds it, sent as a Bearer or a DPoP token, whose
 * subject is an enabled user of the request's realm (#869), and which
 * carries the account scope of the operation's class (#933):
 * `qauth:account:read` for a list or a read, `qauth:account:write` for a
 * change, or 403 `forbidden`. Each route's operation guard
 * (`accountOperation`) checks it with the operation's own rules. The account
 * family accepts a delegated token (RFC 8693 `act`); a route that changes a
 * credential, an identifier, the contact address or a linked account, or
 * deletes the account, refuses one itself, and so does every route of the
 * person's agents, of their sessions and of the person's approvals. Revoking a consent and ending a browser
 * session are none of these.
 * While the Authority Tree is on, no route takes a token of a tree (`tree_id`).
 * The routes follow the API conventions
 * (`reference/api-conventions.md`).
 *
 * The requests count for the sign-in their token names, not for the address
 * they come from (`account-request-counts.ts`).
 *
 * Every answer carries `Cache-Control: no-store`, as the account contract
 * states: each is the user's own, errors included (#1107).
 */
export const autoPrefix = '/account/v1-rc.1';

export default async function (fastify: FastifyInstance) {
  fastify.addHook('onSend', async (_request, reply, payload) => {
    reply.header('Cache-Control', 'no-store');
    return payload;
  });
  // Each sign-in has a count of its own, whatever console it calls through.
  registerAccountRequestCounts(fastify);
  // Every call an admin makes with an act-chain token lands in the admin
  // audit log, with its act chain (#523); a route outside this scope takes
  // no such token.
  registerAdminActChainAudit(fastify);
  // An operation that asks for a passkey approval gets its gate as its route
  // registers, so this comes before every route (#1665).
  const approvable = registerAccountApprovals(fastify);
  // A PATCH body here is a JSON Merge Patch (RFC 7396), parsed as JSON is.
  // Registered in this module only, so no route outside the families starts
  // taking the media type.
  fastify.addContentTypeParser(
    MERGE_PATCH_MEDIA_TYPE,
    { parseAs: 'string' },
    fastify.getDefaultJsonParser('error', 'error')
  );
  registerAccountProfileRoutes(fastify);
  registerAccountConsentRoutes(fastify);
  registerAccountLinkedAccountRoutes(fastify);
  registerAccountWalletRoutes(fastify);
  registerAccountSignInMethodRoutes(fastify);
  registerAccountPasskeyRoutes(fastify);
  // The authenticator app and the recovery codes share the sign-in engine's
  // ports (#1109), built once here; their notices go out after the answer,
  // through the engine's mail, whose background tasks register a hook.
  const mailer = createEngineMailer(fastify);
  const factors = createAccountFactors(fastify, mailer);
  registerAccountTotpRoutes(fastify, factors, mailer);
  registerAccountRecoveryCodeRoutes(fastify, factors);
  registerAccountSessionRoutes(fastify);
  registerAccountSecurityLogRoutes(fastify);
  // The address change mails its code and its notices through the same
  // engine mail (#690).
  registerAccountAddressRoutes(fastify, mailer);
  // The deletion's last notice goes out through it too (#692).
  registerAccountDeletionRoutes(fastify, mailer);
  registerAccountNotificationPreferenceRoutes(fastify);
  registerAccountTextOverrideRoutes(fastify);
  // Off, the paths answer as ones that do not exist.
  if (env.AUTHORITY_TREE_ENABLED) {
    registerAccountAgentRoutes(fastify);
    registerAccountAgentSessionRoutes(fastify);
    registerAccountApprovalRoutes(fastify, approvable);
  }
  // A suite's own routes, such as an operation that asks for an approval.
  fastify.accountFixtureRoutes?.(fastify);
}
