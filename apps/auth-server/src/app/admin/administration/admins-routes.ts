import {
  WEBAUTHN_PROVIDER_TYPE,
  webauthnCredentialDataSchema,
} from '@qauth-labs/fastify-plugin-federation';
import { TOTP_PROVIDER_TYPE } from '@qauth-labs/fastify-plugin-sign-in-engine';
import { PreconditionFailedError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { readPage } from '../../api-conventions/cursor';
import { pageQuerySchema, pageSchema } from '../../api-conventions/paging';
import { rfc3339 } from '../../api-conventions/time';
import {
  adminEnrolmentUrl,
  createAdminAccount,
} from '../../helpers/admin-administration';
import {
  type AdminOperation,
  operationSchemaExtensions,
} from '../../helpers/admin-operations';
import { recordAdminSecurityChange } from '../../helpers/admin-security-change';
import { createBackgroundTasks } from '../../helpers/background-tasks';
import { passkeyAuthenticatorOf } from '../../helpers/new-factors';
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
import { cutSignIns, endEverySession } from '../users/account-endings';
import { contactAddressOf, readAccount } from '../users/accounts';
import { deleteAccountOfRealm } from '../users/deletion';
import { mailAfterCommit } from '../users/notice-mail';
import {
  ADMINISTRATION_OPERATION_IDS,
  administrationStateVersion,
  DEFAULT_ENROLMENT_MINUTES,
  type DeletableAdminAccount,
  EVERY_REALM,
  type GrantRoleState,
  readAdminCreationState,
  readAdminCredentialsState,
  readAdminDeletionState,
  readGrantCreationState,
  readGrantDeletionState,
  refuseCredentialsBeyondGranter,
  refuseFirstGrantBeyondGranter,
  refuseGrantBeyondGranter,
} from './operations';
import {
  type AdminAccount,
  adminAccountById,
  adminAccountOf,
  adminAccountRows,
  adminAccountSchema,
  adminCreateBodySchema,
  adminCreatedSchema,
  credentialsUpdateBodySchema,
  credentialsUpdatedSchema,
  grantCreateBodySchema,
} from './representation';

/**
 * THE ADMIN ACCOUNT ROUTES OF THE ADMIN API (ADR-019 Decision 7, issue #1320):
 *
 *   GET    /admin/v1-rc.0/realms/{realmId}/admins — admins.list
 *   POST   /admin/v1-rc.0/realms/{realmId}/admins — admins.create
 *   DELETE /admin/v1-rc.0/realms/{realmId}/admins/{accountId} — admins.delete
 *   POST   /admin/v1-rc.0/realms/{realmId}/admins/{accountId}/credentials — admins.credentials.update
 *   POST   /admin/v1-rc.0/realms/{realmId}/admins/{accountId}/grants — adminGrants.create
 *   DELETE /admin/v1-rc.0/realms/{realmId}/admins/{accountId}/grants/{grantId} — adminGrants.delete
 *
 * Every route but the list is a security operation, and each but none reads
 * the state it acts on (`./operations.ts`): the pipeline answers 428 without
 * `If-Match` and 412 when it names another version, and `If-Match: *` names
 * whichever is current, since no route reads these states alone. The handler
 * reads the state again in its transaction and acts only while it is the one
 * the call was classified, and approved, against.
 *
 * An admin account made here has no password: the answer carries its one-time
 * enrolment link, the link's only copy, through which its person enrols a
 * passkey (#621). No audit row, event or other answer carries the link.
 */

const ADMINS_PATH = '/admin/v1-rc.0/realms/:realmId/admins';
const ADMIN_PATH = `${ADMINS_PATH}/:accountId`;
const CREDENTIALS_PATH = `${ADMIN_PATH}/credentials`;
const GRANTS_PATH = `${ADMIN_PATH}/grants`;
const GRANT_PATH = `${GRANTS_PATH}/:grantId`;

/** The name the cursors of the list carry. */
const ADMIN_LIST = 'admin.admins';

const realmParams = z.object({ realmId: pathIdSchema });
const adminParams = z.object({
  realmId: pathIdSchema,
  accountId: pathIdSchema,
});
const grantParams = z.object({
  realmId: pathIdSchema,
  accountId: pathIdSchema,
  grantId: pathIdSchema,
});

/** `If-Match` on an operation that reads its state: the state's version, or `*`. */
export const stateIfMatchHeaders = z.looseObject({
  'if-match': z.string().meta({
    description:
      'The version of the state the call acts on, or * for its state as it is: the approval binds the state it was filed against either way.',
  }),
});

/** No body, or an empty object: an approval binds the request as it is sent. */
const noBody = (id: string) =>
  z
    .strictObject({})
    .nullable()
    .optional()
    .meta({ id, description: 'No body, or an empty object.' });

const adminPageSchema = pageSchema(adminAccountSchema).meta({
  id: 'AdminAccountPage',
});

const common = {
  'x-qauth-stability': 'experimental' as const,
  // A DPoP-bound admin token (#520).
  security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
};

/** A grant's role, as the repositories take it. */
export function roleInputOf(
  role: GrantRoleState
): { kind: 'built-in'; name: string } | { kind: 'custom'; roleId: string } {
  return role.kind === 'built-in'
    ? { kind: 'built-in', name: role.name }
    : { kind: 'custom', roleId: role.id };
}

/** A grant's role, as the audit row records it. */
function roleRecordOf(role: GrantRoleState): Record<string, string> {
  return role.kind === 'built-in'
    ? { builtIn: role.name }
    : { customRoleId: role.id, name: role.name };
}

/** The repositories' target of a grant: a realm's id, or `null` for every realm. */
const targetOf = (targetRealmId: string): string | null =>
  targetRealmId === EVERY_REALM ? null : targetRealmId;

/** The admin account the call left, read again in its transaction. */
async function adminAfter(
  fastify: FastifyInstance,
  realm: ReturnType<typeof requestAdminCaller>['targetRealm'],
  accountId: string,
  tx: ReturnType<typeof adminTransaction>
): Promise<AdminAccount> {
  const admin = await adminAccountById(fastify, realm, accountId, tx);
  if (admin === undefined)
    throw new Error('The admin account holds no grant after the call');
  return admin;
}

/** The admin account operations the routes serve, each one the registry holds. */
type AdminOperations = Partial<
  Record<
    | 'listAdmins'
    | 'createAdmin'
    | 'deleteAdmin'
    | 'updateAdminCredentials'
    | 'createGrant'
    | 'deleteGrant',
    AdminOperation
  >
>;

function adminOperations(fastify: FastifyInstance): AdminOperations {
  const { registry } = fastify.adminApi;
  const ids = ADMINISTRATION_OPERATION_IDS;
  return {
    listAdmins: registry.get(ids.listAdmins),
    createAdmin: registry.get(ids.createAdmin),
    deleteAdmin: registry.get(ids.deleteAdmin),
    updateAdminCredentials: registry.get(ids.updateAdminCredentials),
    createGrant: registry.get(ids.createGrant),
    deleteGrant: registry.get(ids.deleteGrant),
  };
}

/** Register the admin account routes behind the admin pipeline. */
export function adminAccountRoutes(fastify: FastifyInstance): void {
  const operations = adminOperations(fastify);
  if (operations.listAdmins !== undefined)
    listRoute(fastify, operations.listAdmins);
  if (operations.createAdmin !== undefined)
    createRoute(fastify, operations.createAdmin);
  if (operations.deleteAdmin !== undefined)
    deleteRoute(fastify, operations.deleteAdmin);
  if (operations.updateAdminCredentials !== undefined) {
    credentialsRoute(fastify, operations.updateAdminCredentials);
  }
  if (operations.createGrant !== undefined)
    grantRoute(fastify, operations.createGrant);
  if (operations.deleteGrant !== undefined)
    revokeRoute(fastify, operations.deleteGrant);
}

/** `admins.list`'s route. */
function listRoute(fastify: FastifyInstance, list: AdminOperation): void {
  fastify.withTypeProvider<ZodTypeProvider>().get(
    ADMINS_PATH,
    {
      config: { operation: list.id },
      schema: {
        ...operationSchemaExtensions(list),
        ...common,
        summary: "List the realm's admins",
        description:
          "Every account of the realm that holds an admin grant not revoked, oldest first, one page at a time: a realm-local admin in its realm, an operator admin in the operator realm. Each comes with its grants, the id and type of each credential, and approvesFrom: from when it may approve another admin's request (the two-admin rule's 7 days after its creation, a grant of it or a change of its credentials), or null when it approves nothing. Never an enrolment link.",
        'x-qauth-errors': [400, 401, 403, 404],
        params: realmParams,
        querystring: pageQuerySchema,
        response: { 200: adminPageSchema },
      },
    },
    async (request, reply) => {
      const realm = requestAdminCaller(request).targetRealm;
      const tx = adminTransaction(request);
      const { limit, cursor } = request.query;
      const rows = await adminAccountRows(request.server, realm.id, tx);
      const page = await readPage(
        {
          list: ADMIN_LIST,
          limit,
          cursor,
          position: (row: (typeof rows)[number]) => ({
            at: row.createdAt,
            id: row.id,
          }),
          item: (row) => adminAccountOf(request.server, realm, row, tx),
        },
        async ({ limit: take, after }) =>
          rows
            .filter(
              (row) =>
                after === undefined ||
                row.createdAt > after.at ||
                (row.createdAt === after.at && row.id > after.id)
            )
            .slice(0, take)
      );
      reply.header('cache-control', 'no-store');
      return page;
    }
  );
}

/** `admins.create`'s route. */
function createRoute(fastify: FastifyInstance, create: AdminOperation): void {
  fastify.withTypeProvider<ZodTypeProvider>().post(
    ADMINS_PATH,
    {
      config: { operation: create.id },
      schema: {
        ...operationSchemaExtensions(create),
        ...common,
        summary: 'Create an admin account',
        description:
          "Creates an account of the realm with no password and no credential, its grant of the role named, and a one-time enrolment link through which its person enrols a passkey; the answer carries the link, its only copy, and approvesFrom: the account can approve another admin's request only 7 days after it was created. A security operation: it needs admins.security and an approval, filed with approvals.create; where the realm makes any operation mandatory, two admins approve. The approval binds the role as it stood when it was filed; If-Match: * names it as it is. A realm with no issuer, or a disabled one, is refused (409); a role the realm does not hold, or a target the realm rule refuses, is 422.",
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 422, 428],
        params: realmParams,
        headers: stateIfMatchHeaders,
        body: adminCreateBodySchema,
        response: { 201: adminCreatedSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const realm = caller.targetRealm;
      const tx = adminTransaction(request);
      const { repositories } = request.server;
      // The role and its target as the call was classified, and approved,
      // against: read again in the transaction the account is written in.
      const state = await readAdminCreationState(
        request.server,
        realm,
        request.body,
        tx
      );
      if (
        administrationStateVersion(state) !==
        requestClassification(request).stateVersion
      ) {
        throw new PreconditionFailedError({ operation: create.id });
      }
      // No admin gives more than it holds, read again as the grant is written.
      await refuseGrantBeyondGranter(request.server, caller, realm, state, tx);
      const createdAt = Date.now();
      const expiresAt =
        createdAt +
        (request.body.expiresInMinutes ?? DEFAULT_ENROLMENT_MINUTES) * 60_000;
      // The break-glass CLI's enrol-admin writes the same rows.
      const created = await createAdminAccount(
        repositories,
        {
          realm,
          // No id first: the enrolment makes it. Inside the handler every
          // repository call takes its transaction, and the audit row follows
          // the write in it.
          role: roleInputOf(state.role),
          targetRealmId: targetOf(state.targetRealmId),
          createdBy: caller.userId,
          createdAt,
          expiresAt,
        },
        tx
      );
      const admin = await adminAfter(
        request.server,
        realm,
        created.accountId,
        tx
      );
      // Never the link: it is the answer's alone.
      recordAdminChange(request, created.accountId, {
        change: {
          before: null,
          after: {
            accountId: created.accountId,
            realmId: realm.id,
            grant: {
              id: created.grant.id,
              role: roleRecordOf(state.role),
              targetRealmId: state.targetRealmId,
            },
            enrolment: { expiresAt: rfc3339(expiresAt) },
          },
        },
        annotations: {},
      } as AdminChange);
      reply
        .code(201)
        .header(
          'location',
          `/admin/v1-rc.0/realms/${realm.id}/admins/${created.accountId}`
        )
        .header('cache-control', 'no-store');
      return {
        admin,
        enrolment: { url: created.url, expiresAt: rfc3339(expiresAt) },
      };
    }
  );
}

/** What the audit row keeps of a deleted admin account: never an identifier. */
function deletedAdminAudit(
  userId: string,
  account: DeletableAdminAccount,
  endedSessions: number
): Record<string, unknown> {
  return {
    userId,
    createdAt: rfc3339(account.createdAt),
    enabled: account.enabled,
    credentials: account.credentials.map(({ id, type }) => ({ id, type })),
    grants: account.grants.map(({ id }) => id),
    agents: account.agents,
    endedSessions,
  };
}

/** `admins.delete`'s route. */
function deleteRoute(fastify: FastifyInstance, remove: AdminOperation): void {
  const tasks = createBackgroundTasks(fastify);
  fastify.withTypeProvider<ZodTypeProvider>().delete(
    ADMIN_PATH,
    {
      config: { operation: remove.id },
      schema: {
        ...operationSchemaExtensions(remove),
        ...common,
        summary: 'Delete an admin account',
        description:
          "Deletes an admin account of the realm whose every grant is revoked, with its credentials and the agents it owns, active or not: what its approver is shown says how many, every live session of theirs ends, and their handles stay taken in the realm. Every session it holds ends first, each client a session signed in to with a back-channel logout URI is sent a logout token. The person is told by email at the account's contact address, if it had one. Remove its grants first with adminGrants.delete, under the two-admin rule: an account that still holds one is refused (409), as are a service account's account and an account that never held a grant, which the account and service account operations manage. A security operation: it needs admins.security and an approval. Idempotent by id: an id the realm does not hold answers 204 and changes nothing.",
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 428],
        params: adminParams,
        headers: stateIfMatchHeaders,
        body: noBody('AdminAccountDeleteRequest'),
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
      const outcome = await deleteAccountOfRealm(
        request,
        {
          realmId: caller.targetRealm.id,
          userId: request.params.accountId,
          stateVersion,
          entityVersion,
          tx: adminTransaction(request),
          actor: adminEventActor(caller),
          endedBy: `admin:${caller.userId}`,
        },
        {
          operation: remove.id,
          read: readAdminDeletionState,
          version: administrationStateVersion,
        }
      );
      if (outcome.kind === 'deleted') {
        recordAdminChange(request, outcome.userId, {
          change: {
            before: deletedAdminAudit(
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
          'the notice of a deleted admin account was not sent'
        );
      } else {
        recordUnchanged(request);
      }
      reply.code(204);
      return undefined;
    }
  );
}

/** Of a removed passkey's data, what names its authenticator. */
const PASSKEY_AUTHENTICATOR_DATA = webauthnCredentialDataSchema.pick({
  transports: true,
  backup_eligible: true,
});

/** `admins.credentials.update`'s route. */
function credentialsRoute(
  fastify: FastifyInstance,
  update: AdminOperation
): void {
  const tasks = createBackgroundTasks(fastify);
  fastify.withTypeProvider<ZodTypeProvider>().post(
    CREDENTIALS_PATH,
    {
      config: { operation: update.id },
      schema: {
        ...operationSchemaExtensions(update),
        ...common,
        summary: "Change an admin account's credentials",
        description:
          "Removes the passkeys and authenticator apps named, issues a new one-time enrolment link through which its person enrols a new passkey (it replaces any earlier link, used or not), or both. The answer carries the link, its only copy. Either deletes the account's recovery codes, recorded as user.recovery_codes_removed, and ends an earlier link nobody used: the next sign-in shows new codes. A removal also ends every session of the account, each client a session signed in to with a back-channel logout URI is sent a logout token, revokes its refresh tokens, spends its unredeemed codes, stops every sign-in in progress, and records a user.credential_removed for each credential. Its person is told of what was removed by email. The account cannot approve another admin's request for 7 days from the change. The caller holds, on the realm each of the account's grants covers, every permission that grant gives (403 otherwise): whoever enrols a passkey for an admin can sign in as that admin. A security operation: it needs admins.security and an approval; where the realm makes any operation mandatory, two admins approve. The approval binds the account's credentials as they stood when it was filed (412 or 403 approval_required once they change). A service account's account, and one that holds no admin grant, are refused (409): a user's own account changes through the account API. Any other credential, a password among them, is refused (422): its identifier and contact address are not changed here. A disabled account is refused a new link (409).",
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 422, 428],
        params: adminParams,
        headers: stateIfMatchHeaders,
        body: credentialsUpdateBodySchema,
        response: { 200: credentialsUpdatedSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const realm = caller.targetRealm;
      const tx = adminTransaction(request);
      const { repositories } = request.server;
      const account = { realmId: realm.id, userId: request.params.accountId };
      // A set of recovery codes or a link being stored right now is waited for:
      // what it stored is in the state read next, which then is not the one
      // approved.
      await repositories.users.lockForChange(realm.id, account.userId, tx);
      await repositories.adminEnrolments.withdraw(account, tx);
      const state = await readAdminCredentialsState(
        request.server,
        realm,
        request.params.accountId,
        request.body,
        tx
      );
      if (
        administrationStateVersion(state) !==
        requestClassification(request).stateVersion
      ) {
        throw new PreconditionFailedError({ operation: update.id });
      }
      // Whoever replaces an admin's passkey can sign in as that admin.
      await refuseCredentialsBeyondGranter(
        request.server,
        caller,
        realm,
        state.accountId,
        tx
      );
      // Where the person is told, read before a credential that names it goes.
      const contactAddress = contactAddressOf(
        (await readAccount(request.server, realm.id, state.accountId, tx)).state
      );
      const actor = adminEventActor(caller);
      const events = { tx, ...account, actor };
      const removed = new Map<
        string,
        { providerType: string; passkey: unknown }
      >();
      for (const id of request.body.remove ?? []) {
        // Through `admin_credentials_remove` (migration 0096): only a
        // credential of an admin account of the realm.
        const row = await repositories.userCredentials.removeAdminCredential(
          realm.id,
          state.accountId,
          id,
          tx
        );
        if (row === undefined)
          throw new PreconditionFailedError({ operation: update.id });
        removed.set(row.id, {
          providerType: row.providerType,
          passkey: row.passkey,
        });
      }
      if (removed.size > 0) {
        for (const [credentialId, { providerType, passkey }] of removed) {
          // `admin_credentials_remove` removes nothing else.
          if (
            providerType !== WEBAUTHN_PROVIDER_TYPE &&
            providerType !== TOTP_PROVIDER_TYPE
          ) {
            throw new Error(
              `admin_credentials_remove removed a ${providerType} credential`
            );
          }
          // The authenticator, as the account's own removal names it: the
          // SSF credential-change event is derived from it.
          const data = PASSKEY_AUTHENTICATOR_DATA.safeParse(passkey);
          await emitUserEvent(
            request,
            'urn:qauth:event:user.credential_removed:v1-rc.0',
            providerType === TOTP_PROVIDER_TYPE
              ? {
                  type: 'totp' as const,
                  credentialId,
                  authenticator: 'app' as const,
                }
              : {
                  type: 'passkey' as const,
                  credentialId,
                  ...(data.success
                    ? { authenticator: passkeyAuthenticatorOf(data.data) }
                    : {}),
                },
            events
          );
          mailAfterCommit(
            request,
            tasks,
            realm,
            contactAddress,
            () => ({
              template:
                providerType === TOTP_PROVIDER_TYPE
                  ? 'totp_removed'
                  : 'passkey_removed',
              by: 'admin',
            }),
            "the notice of an admin's removed credential was not sent"
          );
        }
      }
      // The codes go with a removed credential and with a new link. The next
      // sign-in shows a new set.
      const codes = await repositories.userRecoveryCodes.deleteAdminSet(
        account,
        tx
      );
      if (codes > 0) {
        await emitUserEvent(
          request,
          'urn:qauth:event:user.recovery_codes_removed:v1-rc.0',
          {},
          events
        );
        mailAfterCommit(
          request,
          tasks,
          realm,
          contactAddress,
          () => ({
            template: 'admin_account_change',
            change: 'recovery_codes_removed',
          }),
          "the notice of an admin's removed recovery codes was not sent"
        );
      }
      if (removed.size > 0) {
        // A credential an admin removes is one nobody trusts any longer: what
        // the account holds signed in ends, as on a user's account.
        const ended = await endEverySession(request, { ...account, tx }, actor);
        await cutSignIns(request, tasks, account, { actor, ended });
      } else if (codes > 0) {
        // A sign-in under way that took one of the codes binds nothing.
        await cutSignIns(request, tasks, account);
      }
      let enrolment: { url: string; expiresAt: string } | undefined;
      if (request.body.enrolment !== undefined) {
        const createdAt = Date.now();
        const expiresAt =
          createdAt +
          (request.body.enrolment.expiresInMinutes ??
            DEFAULT_ENROLMENT_MINUTES) *
            60_000;
        const issued = await repositories.adminEnrolments.reissue(
          { realmId: realm.id, userId: state.accountId, createdAt, expiresAt },
          tx
        );
        enrolment = {
          url: adminEnrolmentUrl(realm, issued.token),
          expiresAt: rfc3339(expiresAt),
        };
      }
      // The two-admin rule's rule 3 (#521): the account cannot approve for
      // the next 7 days, whoever changed its credentials.
      await recordAdminSecurityChange(
        request.server,
        { realmId: realm.id, accountId: state.accountId },
        'credentials',
        tx
      );
      const admin = await adminAfter(
        request.server,
        realm,
        state.accountId,
        tx
      );
      const credentials = state.credentials.map(({ id, type }) => ({
        id,
        type,
      }));
      recordAdminChange(
        request,
        state.accountId,
        {
          change: {
            before: {
              accountId: state.accountId,
              credentials,
              recoveryCodes: state.recoveryCodes,
            },
            after: {
              accountId: state.accountId,
              credentials: credentials.filter(({ id }) => !removed.has(id)),
              recoveryCodes: false,
              ...(enrolment === undefined
                ? {}
                : { enrolment: { expiresAt: enrolment.expiresAt } }),
            },
          },
          annotations: {},
        } as AdminChange,
        // A session that ended has its own admin event, the credential none.
        { ownEventsArePartial: true }
      );
      reply.header('cache-control', 'no-store');
      return { admin, ...(enrolment === undefined ? {} : { enrolment }) };
    }
  );
}

/** `adminGrants.create`'s route. */
function grantRoute(fastify: FastifyInstance, grant: AdminOperation): void {
  fastify.withTypeProvider<ZodTypeProvider>().post(
    GRANTS_PATH,
    {
      config: { operation: grant.id },
      schema: {
        ...operationSchemaExtensions(grant),
        ...common,
        summary: 'Grant an admin role',
        description:
          "Grants an account of the realm a built-in role or a custom role of the realm, on the realm itself or, for an account of the operator realm, on another realm or every realm (*), by the realm rule of #510; account-closer is never granted on every realm. The answer is the account as an admin, with approvesFrom: a person's account can approve another admin's request only 7 days after the grant. A security operation: it needs admins.security and an approval; where the realm makes any operation mandatory, two admins approve. The caller holds every permission the role gives, on the realm it covers; for a person's account that holds no admin role yet, it also holds users.security and users.delete on the account's realm, since an admin's credentials and deletion are the administration of admins' (403 otherwise). The approval binds the account and the role as they stood when it was filed. An account that holds the role on that realm already is refused (409), as is a disabled custom role.",
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 422, 428],
        params: adminParams,
        headers: stateIfMatchHeaders,
        body: grantCreateBodySchema,
        response: { 201: adminAccountSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const realm = caller.targetRealm;
      const tx = adminTransaction(request);
      const state = await readGrantCreationState(
        request.server,
        realm,
        request.params.accountId,
        request.body,
        tx
      );
      if (
        administrationStateVersion(state) !==
        requestClassification(request).stateVersion
      ) {
        throw new PreconditionFailedError({ operation: grant.id });
      }
      await refuseGrantBeyondGranter(request.server, caller, realm, state, tx);
      await refuseFirstGrantBeyondGranter(
        request.server,
        caller,
        realm,
        state,
        tx
      );
      const row = await request.server.repositories.adminGrants.create(
        {
          userId: state.account.id,
          role: roleInputOf(state.role),
          targetRealmId: targetOf(state.targetRealmId),
          createdBy: caller.userId,
          realmId: realm.id,
        },
        tx
      );
      const admin = await adminAfter(
        request.server,
        realm,
        state.account.id,
        tx
      );
      recordAdminChange(request, state.account.id, {
        change: {
          before: null,
          after: {
            accountId: state.account.id,
            grant: {
              id: row.id,
              role: roleRecordOf(state.role),
              targetRealmId: state.targetRealmId,
            },
          },
        },
        annotations: {},
      } as AdminChange);
      reply
        .code(201)
        .header(
          'location',
          `/admin/v1-rc.0/realms/${realm.id}/admins/${state.account.id}`
        )
        .header('cache-control', 'no-store');
      return admin;
    }
  );
}

/** `adminGrants.delete`'s route. */
function revokeRoute(fastify: FastifyInstance, revoke: AdminOperation): void {
  fastify.withTypeProvider<ZodTypeProvider>().delete(
    GRANT_PATH,
    {
      config: { operation: revoke.id },
      schema: {
        ...operationSchemaExtensions(revoke),
        ...common,
        summary: 'Remove an admin role',
        description:
          'Revokes a grant of an account of the realm at once: the account no longer holds the role, and the grant is kept, revoked, in the record. A security operation: it needs admins.security and an approval; where the realm makes any operation mandatory, two admins approve. Idempotent: a grant revoked already, one the account does not hold, and an account the realm does not hold answer 204 and change nothing.',
        'x-qauth-errors': [400, 401, 403, 404, 412, 428],
        params: grantParams,
        headers: stateIfMatchHeaders,
        body: noBody('AdminGrantDeleteRequest'),
        response: {
          204: z.null().meta({
            description:
              'The grant is revoked, or there was no such live grant: the answer is the same.',
          }),
        },
      },
    },
    async (request, reply) => {
      const realm = requestAdminCaller(request).targetRealm;
      const tx = adminTransaction(request);
      const state = await readGrantDeletionState(
        request.server,
        realm,
        request.params.accountId,
        request.params.grantId,
        tx
      );
      if (
        administrationStateVersion(state) !==
        requestClassification(request).stateVersion
      ) {
        throw new PreconditionFailedError({ operation: revoke.id });
      }
      if (state.grant !== null) {
        // Through `admin_grants_revoke` (migration 0096): only a live grant of
        // an account of the realm.
        const revoked = await request.server.repositories.adminGrants.revoke(
          realm.id,
          state.grantId,
          tx
        );
        if (revoked === undefined || revoked.revokedAt === null) {
          throw new PreconditionFailedError({ operation: revoke.id });
        }
        const before = {
          accountId: state.accountId,
          grantId: state.grantId,
          role: state.grant.role,
          targetRealmId: state.grant.targetRealmId,
          createdAt: rfc3339(state.grant.createdAt),
        };
        recordAdminChange(request, state.accountId, {
          change: {
            before,
            after: { ...before, revokedAt: rfc3339(revoked.revokedAt) },
          },
          annotations: {},
        } as AdminChange);
      } else {
        recordUnchanged(request);
      }
      reply.code(204);
      return undefined;
    }
  );
}
