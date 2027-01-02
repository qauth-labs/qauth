import {
  decideVerifiedOwner,
  primaryIdentityKindOf,
  UPSTREAM_OIDC_TYPE_PATTERN,
  type UpstreamProviderSwitch,
  type VerifiedOwnerDecision,
} from '@qauth-labs/fastify-plugin-federation';
import { ForbiddenError } from '@qauth-labs/shared-errors';
import { isOperatorVerified } from '@qauth-labs/shared-validation';
import type { FastifyRequest } from 'fastify';

import { AccountNotVerifiedError } from './account-operation-errors';
import {
  upstreamProviderCatalog,
  type UpstreamProviderServer,
} from './upstream-providers';
import { emitUserEvent } from './user-events';

/**
 * AN AGENT OWNER IS A VERIFIED ACCOUNT (ADR-015 Decision 8, #846).
 *
 * Only a verified account can own an agent, and an account is verified when
 * its primary identity is proved: the credential that created it, which
 * `user_credentials.is_primary` marks and which never moves (question 13).
 * The rule itself, row by row of Decision 8's table, is `decideVerifiedOwner`
 * of `@qauth-labs/server-federation`; this reads what it needs for one
 * account: the primary credential, and for an upstream identity the realm's
 * provider of its type while the realm offers it, whose verified switch
 * (ADR-020 §3) must be on.
 *
 * It never reads `REQUIRE_VERIFIED_ACCOUNT`: that setting governs a password
 * account's sign-in, not the ownership of an agent. No later credential makes
 * an account verified, and an email address on its own counts for nothing. An
 * operator's verification of the account (`users.verify` or the host's
 * `verify-account` command, #1052) counts beside the primary identity.
 *
 * Every place where an account takes an agent calls {@link
 * assertVerifiedOwner}: today the dynamic registration of an agent client
 * attributed to a developer (`POST /oauth/register`) and the creation of an
 * agent (`POST /account/v1-rc.1/agents`, #1664). The passkey approval of an
 * account operation asks the same (#1665). The other agent routes of the
 * Authority Tree (#721) — accepting an agent by transfer, rooting a tree in
 * one, binding one to a platform, registering an agent-side transmitter,
 * approval channel or passkey — call it too.
 */

/** What the check reads: the repositories, and what the provider catalog builds a provider with. */
export type VerifiedOwnerServer = UpstreamProviderServer;

/** The account to check: a user of a realm. */
export interface OwnerAccount {
  readonly realmId: string;
  readonly userId: string;
}

/** What an account takes that only a verified owner may (the event's `action`). */
export type AgentOwnershipAction =
  | 'client_registration'
  | 'agent_creation'
  | 'operation_approval';

/**
 * The verified switch of the realm's upstream provider of `type`, while the
 * realm has the provider on: a generic OpenID Connect provider's row, or the
 * realm's state of the AuthMethod plugin of the type (#1656). Never from the
 * plugins this process loaded: the `api` role, which registers clients, loads
 * none.
 */
async function providerSwitchOf(
  fastify: VerifiedOwnerServer,
  realmId: string,
  type: string
): Promise<UpstreamProviderSwitch | undefined> {
  if (UPSTREAM_OIDC_TYPE_PATTERN.test(type))
    return upstreamProviderCatalog(fastify).describe(realmId, type);
  return {
    marksVerified:
      await fastify.repositories.realmAuthMethodPlugins.vouchesForAccounts(
        realmId,
        type
      ),
  };
}

/**
 * Whether `account` is a verified owner, and if not, why. It reads the
 * database alone, so every process gives the same answer (#1656).
 *
 * An AuthMethod plugin removed from the deployment leaves the realm's state
 * of it, and the accounts it created count while that state is on with its
 * verified switch on: the stored switch is the realm's word on them, not
 * whether the plugin can still sign anybody in. So does a state that signs
 * nobody in because another package took over the plugin's id (#949).
 */
export async function checkVerifiedOwner(
  fastify: VerifiedOwnerServer,
  account: OwnerAccount
): Promise<VerifiedOwnerDecision> {
  const primary =
    await fastify.repositories.userCredentials.findPrimaryByUserId(
      account.realmId,
      account.userId
    );
  // An operator's verification counts with no primary identity left too.
  const user = await fastify.repositories.users.findById(
    account.realmId,
    account.userId
  );
  const operatorVerified = user !== undefined && isOperatorVerified(user);
  if (primary === undefined)
    return decideVerifiedOwner(undefined, undefined, { operatorVerified });
  const provider =
    primaryIdentityKindOf(primary) === 'upstream'
      ? await providerSwitchOf(fastify, account.realmId, primary.providerType)
      : undefined;
  return decideVerifiedOwner(primary, provider, { operatorVerified });
}

/** Whether `account` is a verified owner of an agent (ADR-015 Decision 8). */
export async function isVerifiedOwner(
  fastify: VerifiedOwnerServer,
  account: OwnerAccount
): Promise<boolean> {
  return (await checkVerifiedOwner(fastify, account)).verified;
}

/**
 * Refuse, audited, an `action` that would make `account` the owner of an
 * agent unless it is a verified owner: `user.agent_ownership_refused` is
 * recorded, then a 403 `ForbiddenError` thrown, which names no scope, since
 * no token can lift it. The answer does not say which proof is missing; the
 * event does.
 *
 * @throws ForbiddenError when the account is not a verified owner
 */
export async function assertVerifiedOwner(
  request: FastifyRequest,
  account: OwnerAccount,
  action: AgentOwnershipAction
): Promise<void> {
  if (await refusedAsOwner(request, account, action))
    throw new ForbiddenError(
      'Only a verified account can own an agent: confirm the identity this account was created with'
    );
}

/**
 * {@link assertVerifiedOwner} for a passkey approval of an account operation
 * (#1665), when it is filed and when it is answered: Decision 8 asks the same of
 * a passkey that serves an agent. Its refusal has a code of its own, which the
 * account console puts into words.
 *
 * @throws AccountNotVerifiedError when the account is not a verified owner
 */
export async function assertVerifiedAccount(
  request: FastifyRequest,
  account: OwnerAccount
): Promise<void> {
  if (await refusedAsOwner(request, account, 'operation_approval'))
    throw new AccountNotVerifiedError();
}

/** Whether `account` is no verified owner, which is then recorded with the `action` it was refused. */
async function refusedAsOwner(
  request: FastifyRequest,
  account: OwnerAccount,
  action: AgentOwnershipAction
): Promise<boolean> {
  const decision = await checkVerifiedOwner(request.server, account);
  if (decision.verified) return false;
  await emitUserEvent(
    request,
    'urn:qauth:event:user.agent_ownership_refused:v1-rc.0',
    { action, reason: decision.reason, primaryIdentity: decision.identity },
    { realmId: account.realmId, userId: account.userId, actor: 'user' }
  );
  return true;
}
