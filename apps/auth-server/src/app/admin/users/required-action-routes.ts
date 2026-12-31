import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { pageQuerySchema } from '../../api-conventions/paging';
import { AccountAdministrationConflictError } from '../../helpers/account-administration-errors';
import {
  type AdminOperation,
  operationSchemaExtensions,
} from '../../helpers/admin-operations';
import {
  type BackgroundTasks,
  createBackgroundTasks,
} from '../../helpers/background-tasks';
import { asksProfileOfPeople } from '../../helpers/profile-step';
import { passkeysAllowed } from '../../helpers/sign-in-policy';
import { pathIdSchema } from '../path-id';
import {
  ADMIN_SECURITY_SCHEME,
  type AdminChange,
  adminEventActor,
  adminTransaction,
  afterAdminCommit,
  recordAdminChange,
  recordUnchanged,
  requestAdminCaller,
} from '../pipeline';
import { GROUP_ENTITY } from '../roles-groups/operations';
import { REQUIRED_ACTION_OPERATION_IDS } from './required-action-operations';
import {
  adminRequiredActionJobOf,
  adminRequiredActionJobSchema,
  adminRequiredActionOf,
  adminUserRequiredActionAddedSchema,
  adminUserRequiredActionListSchema,
  listAccountRequiredActions,
  requireActionableAccount,
  requireAskableAction,
  requiredActionSchema,
} from './required-actions';

/**
 * THE ROUTES OF THE ADMIN API'S OPERATIONS ON REQUIRED ACTIONS (ADR-020 §3;
 * issue #700), under `/admin/v1-rc.0/realms/{realmId}`:
 *
 *   GET    …/users/{userId}/required-actions                    — users.requiredActions.list
 *   POST   …/users/{userId}/required-actions                    — users.requiredActions.add
 *   DELETE …/users/{userId}/required-actions/{action}           — users.requiredActions.delete
 *   POST   …/groups/{groupId}/required-action-jobs              — groups.requiredActionJobs.create
 *   GET    …/groups/{groupId}/required-action-jobs/{jobId}      — groups.requiredActionJobs.get
 *
 * An account, a group or a job the realm does not hold, another realm's
 * included, is 404.
 *
 * - **One account.** The account is locked for the call; the action is
 *   written with the admin as who asked, in the call's audited transaction.
 *   Asking again keeps the first request, and says it changed nothing.
 * - **Every member of a group** is a job. The call locks the group, writes
 *   the job with the group's member count and answers 202 at once; once its
 *   transaction committed, the job's batches run on this process, each in a
 *   transaction of its own, until every member was read. A request while the
 *   same job runs answers that job. A job no batch moved for a minute stopped
 *   with its process: the next request takes it over from its cursor. A
 *   server that shuts down stops its jobs between two batches, so no
 *   shutdown waits for a large group.
 */

const ACCOUNT_PATH = '/admin/v1-rc.0/realms/:realmId/users/:userId';
const GROUP_PATH = '/admin/v1-rc.0/realms/:realmId/groups/:groupId';

const accountParams = z.object({ realmId: pathIdSchema, userId: pathIdSchema });
const actionParams = accountParams.extend({ action: requiredActionSchema });
const groupParams = z.object({ realmId: pathIdSchema, groupId: pathIdSchema });
const jobParams = groupParams.extend({ jobId: pathIdSchema });

const emptyBody = (id: string) =>
  z
    .strictObject({})
    .nullable()
    .optional()
    .meta({ id, description: 'No body, or an empty object.' });

const addBodySchema = z
  .strictObject({ action: requiredActionSchema })
  .meta({ id: 'AdminUserRequiredActionAddRequest' });

const jobCreateBodySchema = z
  .strictObject({ action: requiredActionSchema })
  .meta({ id: 'AdminRequiredActionJobCreateRequest' });

/** The members one batch of a job reads, each batch in its own transaction. */
export const JOB_BATCH_SIZE = 500;

/** How long a running job goes unmoved before a request takes it over. */
export const JOB_IDLE_MS = 60_000;

/** The operations the routes serve, each one the registry holds. */
type RequiredActionOperations = Record<
  keyof typeof REQUIRED_ACTION_OPERATION_IDS,
  AdminOperation
>;

/**
 * The operations in the pipeline's registry, or `undefined` when it holds
 * none: a test registry built from fixture operations alone serves none of
 * these routes, and the server's own registry holds them all.
 */
function requiredActionOperations(
  fastify: FastifyInstance
): RequiredActionOperations | undefined {
  const entries = Object.entries(REQUIRED_ACTION_OPERATION_IDS).map(
    ([key, id]) => [key, fastify.adminApi.registry.get(id)] as const
  );
  const missing = entries.filter(([, operation]) => operation === undefined);
  if (missing.length === entries.length) return undefined;
  if (missing.length > 0) {
    throw new Error(
      `The admin operation registry holds only some operations on required actions; it lacks ${missing
        .map(
          ([key]) =>
            REQUIRED_ACTION_OPERATION_IDS[
              key as keyof typeof REQUIRED_ACTION_OPERATION_IDS
            ]
        )
        .join(', ')}`
    );
  }
  return Object.fromEntries(entries) as RequiredActionOperations;
}

/** The address of a group's job, as the 202 names it. */
export function jobLocation(
  realmId: string,
  groupId: string,
  jobId: string
): string {
  return `/admin/v1-rc.0/realms/${realmId}/groups/${groupId}/required-action-jobs/${jobId}`;
}

/**
 * Run a job's batches on this process until it no longer runs, or the
 * server begins to shut down. A batch that fails marks the job failed where
 * its cursor stands; the members it read before keep their actions.
 */
export function runRequiredActionJob(
  server: Pick<FastifyInstance, 'repositories'>,
  tasks: BackgroundTasks,
  stopping: () => boolean,
  realmId: string,
  jobId: string,
  batchSize = JOB_BATCH_SIZE
): void {
  tasks.run(async () => {
    const jobs = server.repositories.userRequiredActions;
    try {
      for (;;) {
        if (stopping()) return;
        const job = await jobs.runJobBatch(realmId, jobId, batchSize);
        if (job === undefined || job.state !== 'running') return;
        // Let the process serve its requests between two batches.
        await new Promise<void>((resolve) => setImmediate(resolve));
      }
    } catch (error) {
      await jobs.failJob(realmId, jobId);
      throw error;
    }
  }, 'a bulk required-action job stopped on a failed batch');
}

/** Register the routes behind the admin pipeline. */
export function requiredActionRoutes(fastify: FastifyInstance): void {
  const operations = requiredActionOperations(fastify);
  if (operations === undefined) return;
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const tasks = createBackgroundTasks(fastify);
  let closing = false;
  fastify.addHook('preClose', async () => {
    closing = true;
  });
  const stopping = () => closing;
  const common = {
    'x-qauth-stability': 'experimental' as const,
    // A DPoP-bound admin token (#520).
    security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
  };

  typed.get(
    `${ACCOUNT_PATH}/required-actions`,
    {
      config: { operation: operations.list.id },
      schema: {
        ...operationSchemaExtensions(operations.list),
        ...common,
        summary: "List an account's required actions",
        description:
          'The actions the account must take at its next sign-in, after every factor the sign-in needs (#700), each once, oldest first: which, who asked for it first (an admin, or the person reporting a sign-in that was not theirs), the admin who asked, and when. An action leaves the list once the person has done it. 404 for an account the realm does not hold.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: accountParams,
        querystring: pageQuerySchema,
        response: { 200: adminUserRequiredActionListSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const { userId } = request.params;
      const page = await listAccountRequiredActions(
        request.server,
        { realmId, userId },
        {
          list: `admin.users.${userId}.requiredActions`,
          limit: request.query.limit,
          cursor: request.query.cursor,
        },
        adminTransaction(request)
      );
      reply.header('cache-control', 'no-store');
      return page;
    }
  );

  typed.post(
    `${ACCOUNT_PATH}/required-actions`,
    {
      config: { operation: operations.add.id },
      schema: {
        ...operationSchemaExtensions(operations.add),
        ...common,
        summary: 'Require an action of an account',
        description:
          'Requires the action of the account at its next sign-in (#700): after every factor the sign-in needs and the verification of its address, the sign-in asks for a new password, the set-up of an authenticator app, a passkey or the profile details before it completes. An account that holds a usable authenticator app or a passkey has done setup_mfa, and one that holds a passkey setup_passkey: the sign-in clears it. A write, needing users.write: it adds a duty and takes no protection away. Idempotent: an account that owes the action already keeps its first request, and changed is false. complete_profile is refused 409 while the realm’s user profile schema has no field the person edits, and setup_passkey while this server signs in with no passkey (WEBAUTHN_ENABLED off) or the realm does not allow passkeys (signIn.methods). An account the realm does not hold is 404; a service account’s account and one that holds an admin grant are refused 409.',
        'x-qauth-errors': [400, 401, 403, 404, 409],
        params: accountParams,
        body: addBodySchema,
        response: { 200: adminUserRequiredActionAddedSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const realmId = caller.targetRealm.id;
      const { userId } = request.params;
      const { action } = request.body;
      const tx = adminTransaction(request);
      await requireActionableAccount(request.server, realmId, userId, tx);
      await requireAskableAction(action, {
        passkeys: () => passkeysAllowed(request.server, realmId, tx),
        profileFields: () => asksProfileOfPeople(request.server, realmId, tx),
      });
      const requestedBy = adminEventActor(caller);
      const changed = await request.server.repositories.userRequiredActions.add(
        { realmId, userId, action, source: 'admin', requestedBy },
        tx
      );
      const rows =
        await request.server.repositories.userRequiredActions.listForUser(
          realmId,
          userId,
          tx
        );
      const row = rows.find((candidate) => candidate.action === action);
      if (row === undefined)
        throw new Error('The required action was not written');
      const entry = adminRequiredActionOf(row);
      recordAdminChange(request, userId, {
        change: {
          before: changed ? null : { userId, ...entry },
          after: { userId, ...entry },
        },
        annotations: {},
      } as AdminChange);
      reply.header('cache-control', 'no-store');
      return { userId, ...entry, changed };
    }
  );

  typed.delete(
    `${ACCOUNT_PATH}/required-actions/:action`,
    {
      config: { operation: operations.delete.id },
      schema: {
        ...operationSchemaExtensions(operations.delete),
        ...common,
        summary: "Clear an account's required action",
        description:
          'Clears an action an admin required of the account (#700): its next sign-in no longer asks for it. A write, needing users.write. An update_password the person asked for, reporting a sign-in that was not theirs (source user_report), is refused 409: only a new password clears it. An action the account does not owe is 404, and so is an account the realm does not hold; a service account’s account and one that holds an admin grant are refused 409. It takes no body, or an empty object.',
        'x-qauth-errors': [400, 401, 403, 404, 409],
        params: actionParams,
        body: emptyBody('AdminUserRequiredActionDeleteRequest'),
        response: {
          204: z.null().meta({ description: 'The action was cleared.' }),
        },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const { userId, action } = request.params;
      const tx = adminTransaction(request);
      await requireActionableAccount(request.server, realmId, userId, tx);
      const rows =
        await request.server.repositories.userRequiredActions.listForUser(
          realmId,
          userId,
          tx
        );
      const row = rows.find((candidate) => candidate.action === action);
      if (row === undefined) throw new NotFoundError('RequiredAction', action);
      if (row.source !== 'admin') {
        throw new AccountAdministrationConflictError(
          'required_action_reported'
        );
      }
      if (
        !(await request.server.repositories.userRequiredActions.remove(
          realmId,
          userId,
          action,
          tx,
          'admin'
        ))
      ) {
        // The person reported it, or did it, since the list was read.
        const now =
          await request.server.repositories.userRequiredActions.listForUser(
            realmId,
            userId,
            tx
          );
        if (now.some((candidate) => candidate.action === action)) {
          throw new AccountAdministrationConflictError(
            'required_action_reported'
          );
        }
        throw new NotFoundError('RequiredAction', action);
      }
      recordAdminChange(request, userId, {
        change: {
          before: { userId, ...adminRequiredActionOf(row) },
          after: null,
        },
        annotations: {},
      } as AdminChange);
      reply.code(204);
      return undefined;
    }
  );

  typed.post(
    `${GROUP_PATH}/required-action-jobs`,
    {
      config: { operation: operations.jobCreate.id },
      schema: {
        ...operationSchemaExtensions(operations.jobCreate),
        ...common,
        summary: 'Require an action of every member of a group',
        description:
          "Requires the action of every member of the group at the next sign-in (#700), as a job, and answers 202 with it and its address in Location: groups.requiredActionJobs.get reads its progress and its result. The job reads the members after the call, in batches, and asks the action of each who owes it not yet; a member who owes it already keeps the first request, and a service account's account or one that holds an admin grant is skipped. Idempotent: asked again once it completed, a new job adds nothing it added; asked while the same job runs, it answers that job and starts none. A job no batch moved for a minute stopped with its process, and this call takes it over from where it stopped. A write, needing users.write and groups.read. complete_profile is refused 409 while the realm’s user profile schema has no field the person edits, and setup_passkey while this server signs in with no passkey (WEBAUTHN_ENABLED off) or the realm does not allow passkeys (signIn.methods). A group the realm does not hold, another realm's included, is 404.",
        'x-qauth-errors': [400, 401, 403, 404, 409],
        params: groupParams,
        body: jobCreateBodySchema,
        response: { 202: adminRequiredActionJobSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const realmId = caller.targetRealm.id;
      const { groupId } = request.params;
      const { action } = request.body;
      const tx = adminTransaction(request);
      const jobs = request.server.repositories.userRequiredActions;
      // Locked: two requests for one group run one after the other, so one job runs.
      const group = await request.server.repositories.groups.findByIdForUpdate(
        realmId,
        groupId,
        tx
      );
      if (group === undefined) throw new NotFoundError(GROUP_ENTITY, groupId);
      await requireAskableAction(action, {
        passkeys: () => passkeysAllowed(request.server, realmId, tx),
        profileFields: () => asksProfileOfPeople(request.server, realmId, tx),
      });
      const running = await jobs.findRunningJob(realmId, group.id, action, tx);
      let job = running;
      let run = false;
      if (running === undefined) {
        const total = await request.server.repositories.groups.countMembers(
          realmId,
          group.id,
          tx
        );
        job = await jobs.startJob(
          {
            realmId,
            groupId: group.id,
            action,
            requestedBy: adminEventActor(caller),
            total,
          },
          tx
        );
        run = true;
      } else {
        const taken = await jobs.takeOverJob(
          realmId,
          running.id,
          JOB_IDLE_MS,
          tx
        );
        if (taken !== undefined) {
          job = taken;
          run = true;
        }
      }
      if (job === undefined)
        throw new Error('The required-action job was not written');
      const answer = adminRequiredActionJobOf(job);
      if (run) {
        const jobId = job.id;
        const server = request.server;
        afterAdminCommit(request, () =>
          runRequiredActionJob(server, tasks, stopping, realmId, jobId)
        );
      }
      const summary = {
        jobId: answer.id,
        groupId: answer.groupId,
        action,
        members: answer.total,
      };
      recordAdminChange(request, group.id, {
        change: {
          before:
            running === undefined ? null : { ...summary, state: running.state },
          after: {
            ...summary,
            state: answer.state,
            resumed: running !== undefined && run,
          },
        },
        annotations: {},
      } as AdminChange);
      // The job already runs, and the call only answers it.
      if (!run) recordUnchanged(request);
      reply.code(202);
      reply.header('location', jobLocation(realmId, group.id, answer.id));
      reply.header('cache-control', 'no-store');
      return answer;
    }
  );

  typed.get(
    `${GROUP_PATH}/required-action-jobs/:jobId`,
    {
      config: { operation: operations.jobGet.id },
      schema: {
        ...operationSchemaExtensions(operations.jobGet),
        ...common,
        summary: "Read a group's required-action job",
        description:
          "A job groups.requiredActionJobs.create started (#700): whether it runs, completed or failed, the members it read of the group's total, and how many it asked the action of, found owing it already or skipped. A job of another group, a group the realm does not hold, and another realm's are 404.",
        'x-qauth-errors': [400, 401, 403, 404],
        params: jobParams,
        response: { 200: adminRequiredActionJobSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const { groupId, jobId } = request.params;
      const job = await request.server.repositories.userRequiredActions.findJob(
        realmId,
        groupId,
        jobId,
        adminTransaction(request)
      );
      if (job === undefined)
        throw new NotFoundError('RequiredActionJob', jobId);
      reply.header('cache-control', 'no-store');
      return adminRequiredActionJobOf(job);
    }
  );
}
