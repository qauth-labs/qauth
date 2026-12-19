import { PROFILE_FIELD_NAME_PATTERN, PROFILE_MAX_FIELDS } from '@qauth-labs/shared-user-profile';
import { normalizeEmail } from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import {
  ifMatchHeadersSchema,
  MERGE_PATCH_MEDIA_TYPE,
  requireMergePatch,
} from '../../api-conventions/conditional-requests';
import { readPage } from '../../api-conventions/cursor';
import { pageQuerySchema, pageSchema } from '../../api-conventions/paging';
import { rfc3339 } from '../../api-conventions/time';
import { AccountAdministrationConflictError } from '../../helpers/account-administration-errors';
import { type AdminOperation, operationSchemaExtensions } from '../../helpers/admin-operations';
import { type BackgroundTasks, createBackgroundTasks } from '../../helpers/background-tasks';
import { realmMailLink } from '../../helpers/realm-url';
import type { RealmRow } from '../../helpers/request-realm';
import { accountProfileOf, profileFieldsOf } from '../../helpers/user-profile';
import { requestClassification } from '../../plugins/admin-operations';
import {
  ADMIN_SECURITY_SCHEME,
  type AdminChange,
  adminEventActor,
  adminTransaction,
  afterAdminCommit,
  recordAdminChange,
  requestAdminCaller,
} from '../pipeline';
import {
  type AccountChange,
  editAccount,
  INVITATION_LIFETIME_MS,
  inviteAccount,
  switchAccount,
} from './account-changes';
import { ACCOUNT_OPERATION_IDS } from './account-operations';
import {
  accountEntityTag,
  adminUserDetailSchema,
  adminUserSchema,
  adminUsersOf,
  auditedAccount,
  profileChangedBetween,
  readAccount,
} from './accounts';

/**
 * THE ACCOUNT ROUTES OF THE ADMIN API (ADR-020 §3, issue #1322):
 *
 *   GET   /admin/v1-rc.0/realms/{realmId}/users                  — users.list
 *   POST  /admin/v1-rc.0/realms/{realmId}/users                  — users.create
 *   GET   /admin/v1-rc.0/realms/{realmId}/users/{userId}         — users.get, with its ETag
 *   PATCH /admin/v1-rc.0/realms/{realmId}/users/{userId}         — users.update, If-Match
 *   POST  /admin/v1-rc.0/realms/{realmId}/users/{userId}/disable — users.disable, If-Match
 *   POST  /admin/v1-rc.0/realms/{realmId}/users/{userId}/enable  — users.enable, If-Match,
 *        an approval required
 *
 * Every read and write takes the realm the authority stage resolved: an
 * account of another realm answers 404, as an unknown one does.
 *
 * A change locks the account (`users_lock_for_change`), reads it again and
 * compares its version with the one the call was classified, and for
 * `users.enable` approved, against (412 when it moved), then writes through
 * the functions of migration 0098: the admin role holds no INSERT or UPDATE
 * on `users`.
 *
 * `users.create` mails the set-up link once its transaction has committed,
 * from this process, as the security operations page's rule has an effect
 * outside the database made "after the commit itself": an account that
 * rolls back is mailed nothing. The link's token is drawn here, its hash
 * alone stored, and the token goes only into that mail: never into the
 * answer, an event, the audit row or a log line.
 */

const USERS_PATH = '/admin/v1-rc.0/realms/:realmId/users';
const ACCOUNT_PATH = `${USERS_PATH}/:userId`;

/** The cursors of the admin user list carry this name. */
const USER_LIST = 'admin.users';

const realmParams = z.object({ realmId: z.uuid() });
const accountParams = z.object({ realmId: z.uuid(), userId: z.uuid() });

const time = (what: string) =>
  z.iso
    .datetime({ offset: true })
    .optional()
    .meta({ description: `${what}, RFC 3339.` });

/**
 * A filter's text: no control character, which Postgres refuses in a text
 * parameter (a NUL) and no name or attribute holds.
 */
const filterText = (max: number) =>
  z
    .string()
    .min(1)
    .max(max)
    .refine((value) => !/\p{Cc}/u.test(value), { message: 'A filter holds no control character' });

export const adminUserListQuerySchema = pageQuerySchema
  .extend({
    q: filterText(255).optional().meta({
      description:
        'Only the accounts whose first or last name, password identifier or invitation address holds this text, case ignored, and the account whose id it is; % and _ match themselves. It finds accounts for an admin: nothing the server decides is matched by it.',
    }),
    enabled: z.enum(['true', 'false']).optional().meta({
      description: 'Only enabled, or only disabled, accounts.',
    }),
    attribute: filterText(255).optional().meta({
      description: 'Only the accounts that hold an attribute of this key, from any source.',
    }),
    attributeValue: filterText(1024).optional().meta({
      description:
        'With attribute: only the accounts whose attribute of that key holds this value.',
    }),
    role: z.uuid().optional().meta({ description: 'Only the accounts that hold this realm role.' }),
    credentialType: filterText(64).optional().meta({
      description:
        'Only the accounts that hold a credential of this provider type (password, webauthn, totp, …), disabled or not.',
    }),
    createdAfter: time('Only the accounts created at or after this time'),
    createdBefore: time('Only the accounts created before this time'),
    lastSignInAfter: time('Only the accounts last signed in at or after this time'),
    lastSignInBefore: time('Only the accounts last signed in before this time'),
  })
  .refine((query) => query.attributeValue === undefined || query.attribute !== undefined, {
    message: 'attributeValue narrows attribute: name the attribute too',
    path: ['attributeValue'],
  });

const userPageSchema = pageSchema(adminUserSchema).meta({ id: 'AdminUserPage' });

/** A first or last name: one line of plain text. */
const personName = z
  .string()
  .min(1)
  .max(255)
  .refine((value) => !/\p{C}/u.test(value), { message: 'A name is one line of plain text' });

const createBody = z
  .strictObject({
    firstName: personName.optional(),
    lastName: personName.optional(),
    email: z.email().max(320).optional().meta({
      description:
        "The account's contact address. The set-up link is mailed to it, and to no other address; it is stored lower case. No account is matched or merged by it. Absent for an account with no address, such as one that will sign in with a passkey alone: no mail is sent.",
    }),
  })
  .meta({ id: 'AdminUserCreateRequest' });

/**
 * The profile values of a patch, by field name: the realm's user profile
 * schema checks each one (`helpers/user-profile.ts`). The shape alone is
 * held here, and a value's length loosely, so a body of any size is not
 * read into the check.
 */
const profilePatch = z
  .record(
    z.string().regex(PROFILE_FIELD_NAME_PATTERN, { message: 'is a profile field name' }),
    z.string().max(1024).nullable()
  )
  .refine((profile) => Object.keys(profile).length <= PROFILE_MAX_FIELDS, {
    message: `names at most ${PROFILE_MAX_FIELDS} fields`,
  })
  .meta({
    description:
      "The account's profile values (#697), by field name: a member sets the value of a field of the realm's user profile schema whose editor is admin, null or an empty string empties it, and an absent member keeps it. A field the schema does not hold, one the person edits, or a value the field's type or validators refuse, refuses the whole patch (422). A member whose name is no field name at all (the pattern) makes the body malformed (400).",
  });

const patchBody = z
  .strictObject({
    firstName: personName.nullable().optional(),
    lastName: personName.nullable().optional(),
    profile: profilePatch.optional(),
  })
  .meta({
    id: 'AdminUserPatch',
    description:
      'A JSON Merge Patch (RFC 7396) of the fixed profile attributes and the profile values an admin edits: a member sets the name or the value, null clears it, and an absent member keeps it.',
  });

const emptyBody = (id: string) =>
  z
    .strictObject({})
    .nullable()
    .optional()
    .meta({ id, description: 'No body, or an empty object.' });

type AccountOperations = Record<keyof typeof ACCOUNT_OPERATION_IDS, AdminOperation>;

/**
 * The account operations in the pipeline's registry, or `undefined` when it
 * holds none: a test registry built from fixture operations alone serves no
 * account route, and the server's own registry holds them all.
 *
 * @throws {Error} when it holds some and not the others
 */
function accountOperations(fastify: FastifyInstance): AccountOperations | undefined {
  const entries = Object.entries(ACCOUNT_OPERATION_IDS).map(
    ([key, id]) => [key, fastify.adminApi.registry.get(id)] as const
  );
  const missing = entries.filter(([, operation]) => operation === undefined);
  if (missing.length === entries.length) return undefined;
  if (missing.length > 0) {
    throw new Error(
      `The admin operation registry holds only some account operations; it lacks ${missing
        .map(([key]) => ACCOUNT_OPERATION_IDS[key as keyof typeof ACCOUNT_OPERATION_IDS])
        .join(', ')}`
    );
  }
  return Object.fromEntries(entries) as AccountOperations;
}

/** The filter of `users.list`, as the users repository takes it. */
type UserFilter = NonNullable<
  Parameters<FastifyInstance['repositories']['users']['pageForAdmin']>[2]
>;
type UserRow = Awaited<
  ReturnType<FastifyInstance['repositories']['users']['pageForAdmin']>
>[number];

function filterOf(query: z.infer<typeof adminUserListQuerySchema>): UserFilter {
  const at = (value: string | undefined) => (value === undefined ? undefined : Date.parse(value));
  return {
    ...(query.q === undefined ? {} : { search: query.q }),
    ...(query.enabled === undefined ? {} : { enabled: query.enabled === 'true' }),
    ...(query.attribute === undefined
      ? {}
      : {
          attribute: {
            key: query.attribute,
            ...(query.attributeValue === undefined ? {} : { value: query.attributeValue }),
          },
        }),
    ...(query.role === undefined ? {} : { roleId: query.role }),
    ...(query.credentialType === undefined ? {} : { credentialType: query.credentialType }),
    ...(query.createdAfter === undefined ? {} : { createdAfter: at(query.createdAfter) }),
    ...(query.createdBefore === undefined ? {} : { createdBefore: at(query.createdBefore) }),
    ...(query.lastSignInAfter === undefined ? {} : { lastSignInAfter: at(query.lastSignInAfter) }),
    ...(query.lastSignInBefore === undefined
      ? {}
      : { lastSignInBefore: at(query.lastSignInBefore) }),
  };
}

/**
 * Whether a realm on the mock mail transport counts as able to send: outside
 * production only, where a mock is how a test or a development stack sends,
 * as the engine's mail counts it (`helpers/engine-mail.ts`). The settings
 * are read when an invitation is made, not when the module loads, so a test
 * of the routes needs no server environment.
 */
async function mockTransportSends(): Promise<boolean> {
  const { env } = await import('../../../config/env');
  return env.NODE_ENV !== 'production';
}

/**
 * Whether this process can mail the realm's invitation now. A transport it
 * cannot open counts as none: a read of the realm's policies that failed, or
 * a mail secret the signer does not open for this process's role. The
 * `admin` role decrypts no stored secret (#984), so an `admin` node whose
 * roles are split from `api` cannot open a realm's SMTP password or Resend
 * key, and refuses an invitation with an address rather than create an
 * account whose one mail cannot go (#1322). Logged without a value.
 */
export async function realmCanMail(request: FastifyRequest, realmId: string): Promise<boolean> {
  if (!request.server.hasDecorator('emailService')) return false;
  try {
    return await request.server.emailService.canSend(realmId, {
      mockSends: await mockTransportSends(),
    });
  } catch (error) {
    request.log.warn(
      { realmId, error: error instanceof Error ? error.name : typeof error },
      'The realm mail transport could not be opened for an invitation; it is refused'
    );
    return false;
  }
}

/**
 * Mail the invitation of a new account to its contact address, once the
 * account has committed. A transport that refuses it is logged, without the
 * link, and the account stays as it is: the resend of #1323 sends another.
 */
function mailInvitation(
  request: FastifyRequest,
  tasks: BackgroundTasks,
  realm: Pick<RealmRow, 'id' | 'issuer'>,
  address: string,
  setupToken: string
): void {
  const mail = request.server.emailService;
  afterAdminCommit(request, () => {
    tasks.run(async () => {
      const result = await mail.sendEngineMail(
        realm.id,
        address,
        {
          template: 'invitation',
          setupToken,
          expiresInSeconds: INVITATION_LIFETIME_MS / 1000,
        },
        realmMailLink(realm)
      );
      if (!result.success) throw new Error('the mail transport refused the invitation');
    }, 'an invitation mail was not sent');
  });
}

/**
 * What a change of the account the path names takes of its call: the realm
 * the authority stage resolved, the operation, the version the call was
 * classified (and for an enable approved) against, and the handler's
 * transaction.
 */
function changeOf(request: FastifyRequest, operation: AdminOperation) {
  const { userId } = request.params as { userId: string };
  return {
    realmId: requestAdminCaller(request).targetRealm.id,
    userId,
    operation: operation.id,
    stateVersion: requestClassification(request).stateVersion,
    tx: adminTransaction(request),
  };
}

/** Record a change in the audit row and answer the account as it now stands. */
function answerChange(request: FastifyRequest, reply: FastifyReply, change: AccountChange) {
  recordAdminChange(request, {
    change: {
      before: auditedAccount(change.before.state),
      after: auditedAccount(
        change.after.state,
        profileChangedBetween(change.before.state, change.after.state)
      ),
    },
    annotations: {},
  } as AdminChange);
  reply.header('cache-control', 'no-store');
  // A disablement's time is stamped again when its transaction commits
  // (0044's deferred trigger), so the state read in the handler is not the
  // stored one: no ETag, and the caller reads the account for its version.
  if (!(change.before.state.enabled && !change.after.state.enabled)) {
    reply.header('etag', accountEntityTag(change.after.state));
  }
  return change.after.user;
}

/** Register the account routes behind the admin pipeline. */
export function accountRoutes(fastify: FastifyInstance): void {
  const operations = accountOperations(fastify);
  if (operations === undefined) return;
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const tasks = createBackgroundTasks(fastify);
  const common = {
    'x-qauth-stability': 'experimental' as const,
    // A DPoP-bound admin token (#520).
    security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
  };

  typed.get(
    USERS_PATH,
    {
      config: { operation: operations.list.id },
      schema: {
        ...operationSchemaExtensions(operations.list),
        ...common,
        summary: 'List the accounts of a realm',
        description:
          "The realm's accounts, newest first, one page at a time, each with its credentials (never a secret) and its invitation (never its link). The filters narrow the list and may be combined; a cursor reads on from where the page before it ended. It needs users.read.",
        'x-qauth-errors': [400, 401, 403, 404],
        params: realmParams,
        querystring: adminUserListQuerySchema,
        response: { 200: userPageSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      const { limit, cursor } = request.query;
      const page = await readPage(
        {
          list: USER_LIST,
          limit,
          cursor,
          position: (row: UserRow) => ({ at: row.createdAt, id: row.id }),
          item: (row: UserRow) => row,
        },
        (keyset) =>
          request.server.repositories.users.pageForAdmin(
            realmId,
            keyset,
            filterOf(request.query),
            tx
          )
      );
      reply.header('cache-control', 'no-store');
      return {
        items: await adminUsersOf(request.server, realmId, page.items, tx),
        nextCursor: page.nextCursor,
      };
    }
  );

  typed.get(
    ACCOUNT_PATH,
    {
      config: { operation: operations.get.id },
      schema: {
        ...operationSchemaExtensions(operations.get),
        ...common,
        summary: 'Read an account',
        description:
          "The account, with its credentials (never a secret), its invitation (never its link), its attributes, and the realm's user profile schema with the account's value of each field. The ETag is the version of the account: an edit, a disable and an enable name it in If-Match. It moves when the account changes, not when it signs in. 404 for an account the realm does not hold.",
        'x-qauth-errors': [400, 401, 403, 404],
        params: accountParams,
        response: { 200: adminUserDetailSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      const { user, state, recoveryCodes, attributes } = await readAccount(
        request.server,
        realmId,
        request.params.userId,
        tx
      );
      const fields = await profileFieldsOf(request.server, realmId, tx);
      reply.header('etag', accountEntityTag(state)).header('cache-control', 'no-store');
      return {
        ...user,
        recoveryCodes,
        attributes: attributes.map((attribute) => ({
          ...attribute,
          expiresAt: attribute.expiresAt === null ? null : rfc3339(attribute.expiresAt),
        })),
        profile: accountProfileOf(fields, attributes),
      };
    }
  );

  typed.post(
    USERS_PATH,
    {
      config: { operation: operations.create.id },
      schema: {
        ...operationSchemaExtensions(operations.create),
        ...common,
        summary: 'Create an account by invitation',
        description:
          'Creates an account with no password and no credential: an admin never sets one. With an email, one set-up link is mailed to that address and to no other, valid for 72 hours and good once; it is in no answer, event or log. Without one, no mail is sent. No account is matched, merged or looked up by the address, so two accounts may hold one. 409 when an email is given and the realm cannot send mail from this server: it has no transport, or this server cannot open its secret, as an admin server whose roles are split from the api role cannot. It needs users.write.',
        'x-qauth-errors': [400, 401, 403, 404, 409],
        params: realmParams,
        body: createBody,
        response: { 201: adminUserSchema },
      },
    },
    async (request, reply) => {
      const realm = requestAdminCaller(request).targetRealm;
      const tx = adminTransaction(request);
      const { firstName, lastName, email } = request.body;
      const address = email === undefined ? null : normalizeEmail(email);
      if (address !== null && !(await realmCanMail(request, realm.id))) {
        throw new AccountAdministrationConflictError('mail_unavailable');
      }
      const { account, setupToken } = await inviteAccount(request, {
        realmId: realm.id,
        firstName: firstName ?? null,
        lastName: lastName ?? null,
        address,
        now: Date.now(),
        tx,
      });
      const { user, state } = account;
      recordAdminChange(request, {
        change: { before: null, after: auditedAccount(state) },
        annotations: {},
      } as AdminChange);
      if (address !== null && setupToken !== null) {
        mailInvitation(request, tasks, realm, address, setupToken);
      }
      reply
        .code(201)
        .header('etag', accountEntityTag(state))
        .header('location', `/admin/v1-rc.0/realms/${realm.id}/users/${user.id}`)
        .header('cache-control', 'no-store');
      return user;
    }
  );

  typed.patch(
    ACCOUNT_PATH,
    {
      config: { operation: operations.update.id },
      // After the pipeline's stages: a route of the admin listener has no
      // early hook of its own.
      preHandler: requireMergePatch,
      schema: {
        ...operationSchemaExtensions(operations.update),
        ...common,
        summary: 'Edit an account',
        description:
          "A JSON Merge Patch (RFC 7396) of the account's fixed profile attributes, its first and last name, and of the profile values an admin edits (profile). If-Match names the ETag of the account (428 without it, 412 when it moved). A service account's account is refused (409). A profile member the realm's user profile schema refuses (a field it does not hold, one the person edits, a value the field's type or validators refuse) refuses the patch, naming each such member (422), and nothing changes. It needs users.write.",
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 415, 422, 428],
        consumes: [MERGE_PATCH_MEDIA_TYPE],
        params: accountParams,
        headers: ifMatchHeadersSchema,
        body: patchBody,
        response: { 200: adminUserSchema },
      },
    },
    async (request, reply) =>
      answerChange(
        request,
        reply,
        await editAccount(request, {
          ...changeOf(request, operations.update),
          patch: request.body,
        })
      )
  );

  typed.post(
    `${ACCOUNT_PATH}/disable`,
    {
      config: { operation: operations.disable.id },
      schema: {
        ...operationSchemaExtensions(operations.disable),
        ...common,
        summary: 'Disable an account',
        description:
          "Disables the account: it signs in no more and obtains no token. Every browser session it holds ends, each client a session signed in to with a back-channel logout URI is queued a logout token, its refresh tokens are revoked and its unredeemed codes spent, all in the same transaction; what it was issued before stays refused after it is enabled again. A write, which only takes away, needing users.write and no approval. If-Match names the ETag of the account (428 without it, 412 when it moved). A service account's account, and an account that holds an admin grant, are refused (409). An account already disabled is answered as it is, with its ETag; a disablement is answered without one, since the database stamps its time when the transaction commits, so read the account for its version. It takes no body, or an empty object.",
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 428],
        params: accountParams,
        headers: ifMatchHeadersSchema,
        body: emptyBody('AdminUserDisableRequest'),
        response: { 200: adminUserSchema },
      },
    },
    async (request, reply) =>
      answerChange(
        request,
        reply,
        await switchAccount(request, {
          ...changeOf(request, operations.disable),
          enabled: false,
          actor: adminEventActor(requestAdminCaller(request)),
        })
      )
  );

  typed.post(
    `${ACCOUNT_PATH}/enable`,
    {
      config: { operation: operations.enable.id },
      schema: {
        ...operationSchemaExtensions(operations.enable),
        ...common,
        summary: 'Enable an account',
        description:
          "Enables a disabled account: it signs in again with its credentials. What it was issued before it was disabled stays refused. A security operation: its credentials authenticate it again, so it needs users.security and an approval, filed with approvals.create against the account as it stands; If-Match names its ETag (428 without it, 412 when it moved). A service account's account, and an account that holds an admin grant, are refused (409). An account already enabled is answered as it is. It takes no body, or an empty object.",
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 428],
        params: accountParams,
        headers: ifMatchHeadersSchema,
        body: emptyBody('AdminUserEnableRequest'),
        response: { 200: adminUserSchema },
      },
    },
    async (request, reply) =>
      answerChange(
        request,
        reply,
        await switchAccount(request, {
          ...changeOf(request, operations.enable),
          enabled: true,
          actor: adminEventActor(requestAdminCaller(request)),
        })
      )
  );
}
