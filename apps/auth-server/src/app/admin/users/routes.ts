import { PreconditionFailedError } from '@qauth-labs/shared-errors';
import {
  OPERATOR_VERIFICATION_METHODS,
  parseOperatorVerifiedBy,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyPluginAsync } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { rfc3339 } from '../../api-conventions/time';
import {
  type AdminOperation,
  operationSchemaExtensions,
} from '../../helpers/admin-operations';
import { createBackgroundTasks } from '../../helpers/background-tasks';
import { emitUserEvent } from '../../helpers/user-events';
import { requestClassification } from '../../plugins/admin-operations';
import { pathIdSchema } from '../path-id';
import {
  ADMIN_SECURITY_SCHEME,
  type AdminChange,
  adminEventActor,
  adminTransaction,
  recordAdminChange,
  recordUnchanged,
  requestAdminCaller,
} from '../pipeline';
import { lockedAccount } from './account-changes';
import { accountDataRoutes } from './account-data-routes';
import { accountRoutes } from './account-routes';
import { credentialRoutes } from './credential-routes';
import { deleteAccountOfRealm } from './deletion';
import { idJagSubjectRoutes } from './id-jag-subject-routes';
import { mailAfterCommit } from './notice-mail';
import {
  accountVerificationStateVersion,
  type DeletableAccount,
  readAccountVerificationState,
  USER_OPERATION_IDS,
} from './operations';
import { requiredActionRoutes } from './required-action-routes';

/**
 * THE ACCOUNT ROUTES OF THE ADMIN API (ADR-015 Decision 8, amended
 * 2026-11-08; issue #1052):
 *
 *   POST /admin/v1-rc.0/realms/{realmId}/users/{userId}/verification — users.verify,
 *        If-Match required, an approval required
 *   DELETE /admin/v1-rc.0/realms/{realmId}/users/{userId} — users.delete,
 *        If-Match required, an approval required; idempotent by id (#681)
 *
 * Both read the account (`./operations.ts`), so the pipeline answers 428
 * without `If-Match`. A call names the `ETag` `users.get` answers
 * (`./account-routes.ts`, #1322) to run only while the whole account is as
 * it was read, 412 once it changed (#1835), or `*` for the account as it
 * stands. An account that is gone is 412 to a deletion that names its
 * `ETag`, and 404 to every verification. A caller without `users.read` may
 * name no `ETag`: 412. The approval binds a narrower state, with a version
 * of its own, as it stood when it was filed, and the call it approves runs
 * only against that one, whatever `If-Match` names.
 *
 * `users.verify`'s handler reads the account again in its transaction and
 * records the verification only while the account is the one the call was
 * classified and approved against, and, for a call that named the `ETag`,
 * locked and still at it: a change in between is 412, and the conditional
 * write (an enabled account no operator verified yet) refuses the rest. The
 * `user.verified` event, with the method `operator` and the admin as its
 * actor, commits with it and with the call's audit row.
 *
 * `users.delete` locks the account, ends what its agents may do and its sessions
 * with their back-channel logout notices and deletes it, all in the handler's
 * transaction (`./deletion.ts`), and answers 204. An id the realm does not
 * hold answers 204 too, and changes nothing: its audit row records the call
 * with no change, and no event is written.
 */

/** The path of an account's verification, as the admin listener routes it. */
const VERIFICATION_PATH =
  '/admin/v1-rc.0/realms/:realmId/users/:userId/verification';

const verificationParams = z.object({
  realmId: pathIdSchema,
  userId: pathIdSchema,
});

const verificationHeaders = z.looseObject({
  'if-match': z.string().meta({
    description:
      "The ETag of the account, as users.get answers it: the call runs only while the account is as it was read, and is answered 412 once it changed. Only a caller that also holds users.read, with qauth:admin:read, may name it: any other is answered 412. Or * for the account as it stands. The approval binds the account's state it was filed against either way.",
  }),
});

/**
 * The body of a verification: an empty object. The request names everything
 * in its path; a security operation's body is parsed by a schema all the
 * same, so the request an approval binds is the one the handler reads, and
 * `{}` is always the same body.
 */
const verificationBody = z
  .strictObject({})
  .meta({ id: 'AdminAccountVerificationRequest' });

/** An operator's verification of an account, as the admin API answers it. */
export const accountVerificationSchema = z
  .object({
    userId: z.uuid(),
    verifiedAt: z.iso
      .datetime()
      .meta({ description: 'When the operator verified the account.' }),
    method: z.enum(OPERATOR_VERIFICATION_METHODS).meta({
      description:
        "How it was verified: operator, an admin's approved users.verify; operator_cli, the verify-account command on the server host. The set may grow.",
    }),
    verifiedBy: z.string().nullable().meta({
      description:
        'Who verified it: the admin account for operator, the operating-system user for operator_cli, or null when the host named none.',
    }),
  })
  .meta({ id: 'AdminAccountVerification' });

type AccountVerification = z.infer<typeof accountVerificationSchema>;

/** The verification `users` stores, as {@link accountVerificationSchema} answers it. */
export function accountVerificationOf(user: {
  readonly id: string;
  readonly operatorVerifiedAt: number | null;
  readonly operatorVerifiedBy: string | null;
}): AccountVerification {
  const verifier =
    user.operatorVerifiedBy === null
      ? null
      : parseOperatorVerifiedBy(user.operatorVerifiedBy);
  if (user.operatorVerifiedAt === null || verifier === null) {
    throw new Error(
      'The account holds no operator verification of a known form'
    );
  }
  return {
    userId: user.id,
    verifiedAt: rfc3339(user.operatorVerifiedAt),
    method: verifier.method,
    verifiedBy:
      verifier.method === 'operator' ? verifier.accountId : verifier.osUser,
  };
}

/** The path of an account, as the admin listener routes it. */
const ACCOUNT_PATH = '/admin/v1-rc.0/realms/:realmId/users/:userId';

const accountParams = z.object({ realmId: pathIdSchema, userId: pathIdSchema });

const deletionHeaders = z.looseObject({
  'if-match': z.string().meta({
    description:
      "The ETag of the account, as users.get answers it: the call runs only while the account is as it was read, and is answered 412 once it changed or is gone. Only a caller that also holds users.read, with qauth:admin:read, may name it: any other is answered 412. Or * for the account as it stands. The approval binds the account's state it was filed against either way. A retry sends *: one that names the account's ETag answers 412 once the account is gone.",
  }),
});

/**
 * The body of a deletion: none, or an empty object. An approval binds the
 * request as it is sent, so one filed without a body approves only a call
 * without one, and one filed with `{}` only a call with `{}`.
 */
const deletionBody = z.strictObject({}).nullable().optional().meta({
  id: 'AdminAccountDeletionRequest',
  description: 'No body, or an empty object.',
});

/**
 * What the audit row keeps of a deleted account: its id, when it was created,
 * whether it was enabled, the id and type of each credential, how many agents
 * went with it, each of which has an event of its own (`user.agent_deleted`), and
 * how many sessions the deletion ended. Never an address or any other attribute of the
 * person: the account is gone, and the audit log outlives it.
 */
export function deletedAccountAudit(
  userId: string,
  account: DeletableAccount,
  endedSessions: number
): Record<
  string,
  string | number | boolean | Record<string, string | boolean>[]
> {
  return {
    userId,
    createdAt: rfc3339(account.createdAt),
    enabled: account.enabled,
    credentials: account.credentials.map((credential) => ({
      id: credential.id,
      type: credential.type,
      primary: credential.primary,
    })),
    agents: account.agents,
    endedSessions,
  };
}

/** The account operations the routes serve, each one the registry holds. */
interface UserOperations {
  readonly verify?: AdminOperation;
  readonly delete?: AdminOperation;
}

/**
 * The account operations in the pipeline's registry: a test registry built
 * from fixture operations alone holds none and serves no account route, and
 * the server's own registry (`OPERATION_REGISTRY`) holds them all. Each route
 * is registered when its operation is held.
 */
function userOperations(fastify: FastifyInstance): UserOperations {
  const { registry } = fastify.adminApi;
  return {
    verify: registry.get(USER_OPERATION_IDS.verify),
    delete: registry.get(USER_OPERATION_IDS.delete),
  };
}

/** Register the account routes behind the admin pipeline. */
export const userRoutes: FastifyPluginAsync = async (fastify) => {
  const operations = userOperations(fastify);
  if (operations.verify !== undefined)
    verificationRoute(fastify, operations.verify);
  if (operations.delete !== undefined)
    deletionRoute(fastify, operations.delete);
  // List, read, invite, edit, disable and enable (#1322).
  accountRoutes(fastify);
  // Links, the address and the removals of a user's credentials (#1323).
  credentialRoutes(fastify);
  // An account's enterprise ID-JAG subjects, one or many at once (#432).
  idJagSubjectRoutes(fastify);
  // An account's sessions, consents and linked accounts, and its export (#699).
  accountDataRoutes(fastify);
  // An account's required actions, and a group's bulk jobs (#700).
  requiredActionRoutes(fastify);
};

/** `users.verify`'s route (#1052). */
function verificationRoute(
  fastify: FastifyInstance,
  verify: AdminOperation
): void {
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  typed.post(
    VERIFICATION_PATH,
    {
      config: { operation: verify.id },
      schema: {
        ...operationSchemaExtensions(verify),
        'x-qauth-stability': 'experimental' as const,
        // A DPoP-bound admin token (#520).
        security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
        summary: 'Verify an account as the operator',
        description:
          "Records the operator's verification on the account: it counts as verified beside its primary identity, for signing in where verified accounts are required and for owning an agent, and an unclaimed account is claimed, so another person's later mailbox proof no longer ends it. email_verified is not changed. A security operation: it needs users.security and an approval, filed with approvals.create against the account as it stands. Its body is an empty object. If-Match names the account's ETag, as users.get answers it, or * (428 without it, 412 when it names an ETag the account no longer has, or the caller may not read the account). 404 for an account the realm does not hold, 409 for a disabled account or one an operator already verified. An approval filed against the account as it stood no longer matches once a credential is added, removed or proved: the call is answered 403 approval_required, and 412 when the account changes during the call.",
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 428],
        params: verificationParams,
        headers: verificationHeaders,
        body: verificationBody,
        response: { 200: accountVerificationSchema },
      },
    },
    async (request) => {
      const caller = requestAdminCaller(request);
      const realmId = caller.targetRealm.id;
      const { userId } = request.params;
      const tx = adminTransaction(request);
      const { stateVersion, entityVersion } = requestClassification(request);

      // A call that named the account's ETag runs only on the account it
      // read: locked, and the whole of it still at that version (#1835).
      if (entityVersion !== null) {
        await lockedAccount(request, {
          realmId,
          userId,
          operation: verify.id,
          stateVersion: entityVersion,
          tx,
        });
      }
      // The account as the call was classified, and approved, against: read
      // again in the transaction the verification commits in.
      const state = await readAccountVerificationState(
        request.server,
        realmId,
        userId,
        tx
      );
      if (accountVerificationStateVersion(state) !== stateVersion) {
        throw new PreconditionFailedError({ operation: verify.id });
      }
      // Through `users_record_operator_verification` (migration 0070): the
      // admin role writes these two columns of the account and no other.
      const user =
        await request.server.repositories.users.recordOperatorVerification(
          realmId,
          userId,
          caller.userId,
          tx
        );
      // Disabled, or verified by another call, since the read.
      if (user === undefined) {
        throw new PreconditionFailedError({ operation: verify.id });
      }

      await emitUserEvent(
        request,
        'urn:qauth:event:user.verified:v1-rc.0',
        { method: 'operator' },
        { tx, realmId, userId, actor: adminEventActor(caller) }
      );
      const verification = accountVerificationOf(user);
      recordAdminChange(request, userId, {
        change: {
          before: {
            userId,
            operatorVerifiedAt: null,
            operatorVerifiedBy: null,
          },
          after: {
            userId,
            operatorVerifiedAt: verification.verifiedAt,
            operatorVerifiedBy: user.operatorVerifiedBy,
          },
        },
        annotations: {},
      });
      return verification;
    }
  );
}

/** `users.delete`'s route (#681). */
function deletionRoute(fastify: FastifyInstance, remove: AdminOperation): void {
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const tasks = createBackgroundTasks(fastify);
  typed.delete(
    ACCOUNT_PATH,
    {
      config: { operation: remove.id },
      schema: {
        ...operationSchemaExtensions(remove),
        'x-qauth-stability': 'experimental' as const,
        // A DPoP-bound admin token (#520).
        security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
        summary: 'Delete an account',
        description:
          "Deletes the account at once, with its credentials, recovery codes, consents, attributes, upstream identities, refresh tokens and codes, and with the agents it owns, active or not: what its approver is shown says how many, every live session of theirs ends, and their handles stay taken in the realm. Every session it holds ends first, browser and logout-only alike, and each client a session signed in to with a back-channel logout URI is queued a logout token in the same transaction; its access tokens no longer introspect. The person is told by email at the account's contact address, if it had one. A security operation: it needs users.delete and an approval, filed with approvals.create against the account as it stands. The one exception is a service account that holds the built-in role account-closer on exactly this realm, through a client the operator made: it deletes with no approval while the realm needs one for the deletion, and names none; where the realm's admin.twoAdminMandatoryOperations lists users.delete, it needs the approvals as anyone does. Idempotent by id: an id the realm does not hold, whether unknown, deleted already or another realm's account, is answered as a deletion is, 204, and changes nothing and records no event, so a retry with If-Match: * answers as the first call did, with an approval of its own (an approval is used once) or, for such a service account, with none. If-Match names the account's ETag, as users.get answers it, or * (428 without it, 412 when it names an ETag the account no longer has, the account is gone, or the caller may not read the account). A service account's account and an account that holds an admin grant are refused with 409. An approval filed against the account as it stood no longer matches once a credential is added, removed or proved, or its person created an agent: the call is answered 403 approval_required, and 412 when the account changes during the call.",
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 428],
        params: accountParams,
        headers: deletionHeaders,
        body: deletionBody,
        response: {
          204: z.null().meta({
            description:
              'The account is deleted, or the realm holds no account with this id: the answer is the same.',
          }),
        },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const { stateVersion, entityVersion } = requestClassification(request);
      const outcome = await deleteAccountOfRealm(request, {
        realmId: caller.targetRealm.id,
        userId: request.params.userId,
        stateVersion,
        entityVersion,
        tx: adminTransaction(request),
        actor: adminEventActor(caller),
        endedBy: `admin:${caller.userId}`,
      });
      // An id the realm does not hold changed nothing: its audit row records
      // the call, with no change.
      if (outcome.kind === 'deleted') {
        recordAdminChange(request, outcome.userId, {
          change: {
            before: deletedAccountAudit(
              outcome.userId,
              outcome.account,
              outcome.endedSessions.length
            ),
            after: null,
          },
          annotations: {},
        } as AdminChange);
        mailAfterCommit(
          request,
          tasks,
          caller.targetRealm,
          outcome.contactAddress,
          () => ({ template: 'account_deleted', by: 'admin' }),
          'the notice of a deleted account was not sent'
        );
      } else {
        recordUnchanged(request);
      }
      reply.code(204);
      return undefined;
    }
  );
}
