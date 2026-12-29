import {
  type PolicyIssue,
  PolicyValidationError,
  type RealmPolicySnapshot,
} from '@qauth-labs/fastify-plugin-realm-policy';
import { SandboxPairingError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';

import {
  SandboxCeilingError,
  UnprocessableContentError,
  type UnprocessableField,
} from './api-request-errors';

/** The message of a realm policy update the schema or a rule refuses. */
export const REALM_POLICIES_REFUSED_MESSAGE =
  'The realm policies are not valid.';

/**
 * A policy issue as a field of the `unprocessable_content` problem document
 * (#506): an RFC 6901 JSON Pointer into the policy document, from the issue's
 * dotted path, and what is wrong. An issue names a path, never a value.
 */
export function unprocessablePolicyField(
  issue: PolicyIssue
): UnprocessableField {
  const segments = issue.path === '' ? [] : issue.path.split('.');
  return {
    pointer: segments
      .map(
        (segment) => `/${segment.replaceAll('~', '~0').replaceAll('/', '~1')}`
      )
      .join(''),
    message:
      issue.path === '' ? issue.message : `${issue.path} ${issue.message}`,
  };
}

/**
 * Update a realm's policies through the policy store (#516), answering a
 * refused update with an {@link UnprocessableContentError} (422,
 * `unprocessable_content`), whose `errors` name each refused field, as every
 * merge patch of the account and developer APIs is answered (#506). Every
 * other error of the store passes through as it is. The admin API's realm
 * policy update (#517) calls this.
 *
 * A sandbox realm's ceiling is never `development` (ADR-019 Decision 11,
 * #554): the database refuses it whoever writes the policies, and an update
 * that asks for it is answered with a {@link SandboxCeilingError} (422,
 * `sandbox_ceiling`). Nothing is changed.
 *
 * @throws UnprocessableContentError when the patch or the document it gives
 *   is refused, by its schema or a rule, such as the mail transport's
 * @throws SandboxCeilingError when the realm is a sandbox realm and the
 *   update sets its environment ceiling to `development`
 */
export async function updateRealmPolicies(
  fastify: Pick<FastifyInstance, 'policyStore'>,
  realmId: string,
  patch: unknown,
  options: Parameters<FastifyInstance['policyStore']['update']>[2]
): Promise<RealmPolicySnapshot> {
  try {
    return await fastify.policyStore.update(realmId, patch, options);
  } catch (error) {
    if (error instanceof PolicyValidationError) {
      throw new UnprocessableContentError(
        error.issues.map(unprocessablePolicyField),
        REALM_POLICIES_REFUSED_MESSAGE
      );
    }
    if (error instanceof SandboxPairingError && error.rule === 'ceiling') {
      throw new SandboxCeilingError();
    }
    throw error;
  }
}

/**
 * Whether {@link updateRealmPolicies} would take `patch` now, writing nothing
 * (`policyStore.check`): the admin API's policy preview (#589) refuses with
 * it what the save would, with the same {@link UnprocessableContentError}.
 * A secret member is judged by whether it sets or clears its secret, its
 * value unread, and the database's own refusals as it writes (a sandbox
 * realm's ceiling) are the update's alone.
 *
 * @throws UnprocessableContentError when the update would refuse the patch
 *   or the document it gives, by its schema or a rule
 */
export async function checkRealmPolicies(
  fastify: Pick<FastifyInstance, 'policyStore'>,
  realmId: string,
  patch: unknown,
  options: Parameters<FastifyInstance['policyStore']['check']>[2]
): Promise<void> {
  try {
    await fastify.policyStore.check(realmId, patch, options);
  } catch (error) {
    if (error instanceof PolicyValidationError) {
      throw new UnprocessableContentError(
        error.issues.map(unprocessablePolicyField),
        REALM_POLICIES_REFUSED_MESSAGE
      );
    }
    throw error;
  }
}
