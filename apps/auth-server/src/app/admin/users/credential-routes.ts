import { createHash, randomBytes } from 'node:crypto';

import { type EngineMail, mailPassUrl } from '@qauth-labs/fastify-plugin-email';
import { tombstoneEndedSessions } from '@qauth-labs/fastify-plugin-sessions';
import { NotFoundError } from '@qauth-labs/shared-errors';
import { normalizeEmail } from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { ifMatchHeadersSchema } from '../../api-conventions/conditional-requests';
import { rfc3339 } from '../../api-conventions/time';
import { AccountAdministrationConflictError } from '../../helpers/account-administration-errors';
import { type AdminOperation, operationSchemaExtensions } from '../../helpers/admin-operations';
import { type BackgroundTasks, createBackgroundTasks } from '../../helpers/background-tasks';
import {
  type CredentialRemovalStore,
  type RemovableCredential,
  type RemovalTarget,
  removeAccountCredential,
} from '../../helpers/credential-removal';
import { recordPasswordChange } from '../../helpers/password-change-cutoff';
import { realmMailLink } from '../../helpers/realm-url';
import type { RealmRow } from '../../helpers/request-realm';
import { deleteSessionSideRecord } from '../../helpers/session-side-record';
import { upstreamProviderNames } from '../../helpers/upstream-providers';
import { emitUserEvent } from '../../helpers/user-events';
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
import { type ChangeContext, INVITATION_LIFETIME_MS, lockedAccount } from './account-changes';
import { realmCanMail } from './account-routes';
import {
  accountEntityTag,
  adminUserSchema,
  auditedAccount,
  contactAddressOf,
  type ReadAccount,
  readAccount,
} from './accounts';
import {
  COPIED_LINK_MINUTES,
  CREDENTIAL_OPERATION_IDS,
  linkKindOf,
  refuseCredentialChange,
} from './credential-operations';
import { DELETION_SESSION_REASON } from './deletion';
import { mailAfterCommit } from './notice-mail';
import { maskIdentifier } from './operations';

export { mailAfterCommit };

/**
 * THE ROUTES OF THE ADMIN API'S OPERATIONS ON A USER'S CREDENTIALS (ADR-019
 * Decision 7, ADR-020 §3; issue #1323):
 *
 *   POST   …/users/{userId}/links/send                    — users.links.send
 *   POST   …/users/{userId}/links/copy                    — users.links.copy, an approval
 *   PUT    …/users/{userId}/identifiers                   — users.identifiers.update, an approval
 *   DELETE …/users/{userId}/passkeys/{credentialId}       — users.passkeys.delete, an approval
 *   DELETE …/users/{userId}/totp                          — users.totp.delete, an approval
 *   DELETE …/users/{userId}/recovery-codes                — users.recoveryCodes.delete, an approval
 *   DELETE …/users/{userId}/linked-accounts/{credentialId} — users.linkedAccounts.delete, an approval
 *
 * under `/admin/v1-rc.0/realms/{realmId}`. Each locks the account
 * (`users_lock_for_change`), reads it again and, but for the send, holds it to
 * the version the call was classified, and approved, against (412 when it
 * moved). It writes through the functions of migration 0100: the admin role
 * holds no write on the credentials, the recovery codes or the links, and
 * reads no secret of them.
 *
 * - **Links.** A link's token is drawn here and its SHA-256 alone stored. A
 *   sent link's token goes only into the mail to the account's contact
 *   address, once the transaction has committed; a copied link's goes only
 *   into the answer, which no cache keeps. Never into an event, the audit
 *   row or a log line. Either replaces the account's earlier link.
 * - **Removals** follow `credential-removal`, the account API's and the
 *   hosted page's rules, without the owner's refusals: an admin removes what
 *   the account no longer trusts, and the person sets the account up again
 *   through a link. Every session and refresh token of the account then
 *   ends and its unredeemed codes are spent, as a disablement ends them, and
 *   every sign-in in progress stops at its next round (the cutoff of
 *   `recordPasswordChange`): what the removed credential proved opens
 *   nothing any longer.
 * - **The address.** A password's new address is unconfirmed until its
 *   mailbox proves it; sign-ins in progress stop, as after a removal. A send
 *   reaches only an address a mailbox proved, or repeats an invitation
 *   (migration 0100's `users_issue_setup_link`).
 * - **Notices.** Each change but the send is told to the account at its
 *   contact address once it committed (an address change, at the old
 *   address), as a notice no realm switches off; an account with none sees
 *   it in its security log alone (ADR-020 §3). A notice that cannot go out
 *   is logged, and the change stands.
 */

const ACCOUNT_PATH = '/admin/v1-rc.0/realms/:realmId/users/:userId';

const accountParams = z.object({ realmId: z.uuid(), userId: z.uuid() });
const credentialParams = accountParams.extend({ credentialId: z.uuid() });

const emptyBody = (id: string) =>
  z
    .strictObject({})
    .nullable()
    .optional()
    .meta({ id, description: 'No body, or an empty object.' });

const copyBody = z
  .strictObject({
    expiresInMinutes: z
      .int()
      .min(COPIED_LINK_MINUTES.min)
      .max(COPIED_LINK_MINUTES.max)
      .optional()
      .meta({
        description: `How long the link works, in minutes: ${String(COPIED_LINK_MINUTES.min)} to ${String(COPIED_LINK_MINUTES.max)}, ${String(COPIED_LINK_MINUTES.default)} when absent.`,
      }),
  })
  .nullable()
  .optional()
  .meta({ id: 'AdminUserLinkCopyRequest' });

const identifierBody = z
  .strictObject({
    email: z.email().max(320).meta({
      description:
        'The new address: for an account with a password, the address it signs in with; for an account with none, its contact address.',
    }),
  })
  .meta({ id: 'AdminUserIdentifierUpdateRequest' });

const copiedLinkSchema = z
  .object({
    user: adminUserSchema,
    link: z
      .object({
        url: z.url().meta({
          description:
            'The one-time link, its only copy: no later read, event or log line holds it.',
        }),
        expiresAt: z.iso.datetime(),
      })
      .meta({ id: 'AdminUserCopiedLink' }),
  })
  .meta({ id: 'AdminUserLinkCopied' });

type CredentialOperations = Record<keyof typeof CREDENTIAL_OPERATION_IDS, AdminOperation>;

/**
 * The credential operations in the pipeline's registry, or `undefined` when
 * it holds none: a test registry built from fixture operations alone serves
 * no credential route, and the server's own registry holds them all.
 */
function credentialOperations(fastify: FastifyInstance): CredentialOperations | undefined {
  const entries = Object.entries(CREDENTIAL_OPERATION_IDS).map(
    ([key, id]) => [key, fastify.adminApi.registry.get(id)] as const
  );
  const missing = entries.filter(([, operation]) => operation === undefined);
  if (missing.length === entries.length) return undefined;
  if (missing.length > 0) {
    throw new Error(
      `The admin operation registry holds only some credential operations; it lacks ${missing
        .map(([key]) => CREDENTIAL_OPERATION_IDS[key as keyof typeof CREDENTIAL_OPERATION_IDS])
        .join(', ')}`
    );
  }
  return Object.fromEntries(entries) as CredentialOperations;
}

/** What a change of the account the path names takes of its call. */
export function changeOf(request: FastifyRequest, operation: AdminOperation): ChangeContext {
  const { userId } = request.params as { userId: string };
  return {
    realmId: requestAdminCaller(request).targetRealm.id,
    userId,
    operation: operation.id,
    stateVersion: requestClassification(request).stateVersion,
    tx: adminTransaction(request),
  };
}

/** A fresh link token: 32 CSPRNG bytes, base64url, and the SHA-256 the database keeps. */
function drawLinkToken(): { readonly token: string; readonly hash: Buffer } {
  const bytes = randomBytes(32);
  return {
    token: bytes.toString('base64url'),
    hash: createHash('sha256').update(bytes).digest(),
  };
}

/** Whether a database error is a unique violation (23505), wrapped or not. */
function isUniqueViolation(error: unknown): boolean {
  for (let cause = error, depth = 0; cause !== undefined && depth < 4; depth++) {
    if (typeof cause !== 'object' || cause === null) return false;
    if ((cause as { code?: unknown }).code === '23505') return true;
    cause = (cause as { cause?: unknown }).cause;
  }
  return false;
}

/** The constraint a database error names, wrapped or not; `undefined` for none. */
function violatedConstraint(error: unknown): string | undefined {
  for (let cause = error, depth = 0; cause !== undefined && depth < 4; depth++) {
    if (typeof cause !== 'object' || cause === null) return undefined;
    const { constraint } = cause as { constraint?: unknown };
    if (typeof constraint === 'string') return constraint;
    cause = (cause as { cause?: unknown }).cause;
  }
  return undefined;
}

/**
 * Stop every sign-in in progress of the account at its next round once the
 * change committed (#844's cutoff). With `ends`, for a change that ends every
 * session, end after the cutoff what a sign-in or a session opened while the
 * change ran, then tell the session cache of every session ended. None of
 * these can undo the change; a failure is logged.
 */
function cutSignInsAfterCommit(
  request: FastifyRequest,
  tasks: BackgroundTasks,
  account: { readonly realmId: string; readonly userId: string },
  ends?: {
    readonly actor: ReturnType<typeof adminEventActor>;
    /** The sessions the change itself ended. */
    readonly ended: readonly string[];
  }
): void {
  const server = request.server;
  const { realmId, userId } = account;
  afterAdminCommit(request, () => {
    tasks.run(async () => {
      let cutoff: unknown;
      try {
        await recordPasswordChange(server, realmId, userId, Date.now());
      } catch (error) {
        // Thrown again below: the sessions end whatever the cutoff did.
        if (ends === undefined) throw error;
        cutoff = error;
      }
      if (ends === undefined) return;
      const late = await server.db.transaction(async (tx) => {
        const sids = await endSessions(request, { realmId, userId, tx }, ends.actor);
        await endCodesAndFamilies(request, { userId, tx });
        return sids;
      });
      const sids = [...ends.ended, ...late];
      const failed = await tombstoneEndedSessions(
        server.redis,
        sids.map((sid) => ({ realmId, sid }))
      );
      await Promise.all(sids.map((sid) => deleteSessionSideRecord(server, realmId, sid)));
      if (cutoff !== undefined) throw cutoff;
      if (failed > 0) throw new Error(`${String(failed)} tombstones were not written`);
    }, 'the sign-ins in progress of a changed account were not ended');
  });
}

/**
 * The notice of a credential an admin removed. An upstream identity is named
 * as the account's linked accounts name it, by the provider's row or by the
 * plugin's manifest (#950): this process may load no plugin.
 */
export async function removedCredentialMail(
  server: Parameters<typeof upstreamProviderNames>[0],
  realmId: string,
  credential: Pick<RemovableCredential, 'providerType' | 'upstream'>
): Promise<EngineMail> {
  const { providerType } = credential;
  if (providerType === 'webauthn') return { template: 'passkey_removed', by: 'admin' };
  if (providerType === 'totp') return { template: 'totp_removed', by: 'admin' };
  if (!credential.upstream) return { template: 'admin_account_change', change: 'wallet_unlinked' };
  const names = await upstreamProviderNames(server, realmId).catch(() => undefined);
  return {
    template: 'upstream_unlinked',
    // A provider since removed keeps its type as its name.
    providerName: names?.get(providerType) ?? providerType,
    by: 'admin',
  };
}

/** Record the change in the audit row and answer the account as it now stands. */
export function answerChange(
  request: FastifyRequest,
  reply: FastifyReply,
  before: ReadAccount,
  after: ReadAccount,
  annotations: Record<string, unknown> = {}
) {
  recordAdminChange(request, {
    change: { before: auditedOf(before), after: auditedOf(after) },
    annotations,
  } as AdminChange);
  reply.header('cache-control', 'no-store').header('etag', accountEntityTag(after.state));
  return after.user;
}

/**
 * What an audit row keeps of an account whose credentials changed: what
 * `auditedAccount` keeps, its contact address masked, its credentials' ids
 * and types, and whether it holds recovery codes. Never a link or a token.
 */
export function auditedOf(read: ReadAccount): Record<string, unknown> {
  const address = contactAddressOf(read.state);
  return {
    ...auditedAccount(read.state),
    contactAddress: address === null ? null : maskIdentifier(address),
    credentials: read.state.credentials.map(({ id, type }) => ({ id, type })),
    recoveryCodes: read.state.recoveryCodes !== null,
  };
}

/**
 * The admin role's store of the account's credentials (`credential-removal`):
 * the account is locked already (`lockedAccount`), its credentials are read
 * and removed through the functions of migration 0100, in `tx`.
 */
function adminCredentialStore(
  request: FastifyRequest,
  realmId: string,
  userId: string,
  tx: ChangeContext['tx']
): CredentialRemovalStore {
  const server = request.server;
  return {
    lock: async () => true,
    held: () => server.repositories.userCredentials.listForRemoval(realmId, userId, tx),
    remove: async (credentialId) =>
      (await server.repositories.userCredentials.removeUserCredential(
        realmId,
        userId,
        credentialId,
        tx
      )) !== undefined,
    removeRecoveryCodes: () =>
      server.repositories.userRecoveryCodes.deleteSetAsAdmin(realmId, userId, tx),
  };
}

/** Why a removal revokes the account's refresh tokens. */
const REMOVAL_REVOKE_REASON = 'credentials_removed';

/**
 * End what the account holds signed in, in the change's transaction: its
 * unredeemed codes are spent, its refresh tokens revoked and every session
 * ended, each with a `user.session_revoked`, as a disablement does: a
 * credential an admin removes is one nobody trusts any longer, and a token a
 * sign-in with it obtained should not outlive it. Each session's clients are
 * queued a back-channel logout by its revocation.
 */
async function endEverySession(
  request: FastifyRequest,
  context: ChangeContext,
  actor: ReturnType<typeof adminEventActor>
): Promise<string[]> {
  // Codes first, so none redeemed meanwhile opens a family after the revoke.
  await endCodesAndFamilies(request, context);
  return endSessions(request, context, actor);
}

/** Spend the account's unredeemed codes, then revoke its refresh tokens. */
async function endCodesAndFamilies(
  request: FastifyRequest,
  { userId, tx }: Pick<ChangeContext, 'userId' | 'tx'>
): Promise<void> {
  const server = request.server;
  await server.repositories.authorizationCodes.invalidateForUser(userId, tx);
  await server.repositories.refreshTokens.revokeAllForUser(userId, REMOVAL_REVOKE_REASON, tx);
}

/** End the account's live sessions, one event each. */
async function endSessions(
  request: FastifyRequest,
  { realmId, userId, tx }: Pick<ChangeContext, 'realmId' | 'userId' | 'tx'>,
  actor: ReturnType<typeof adminEventActor>
): Promise<string[]> {
  const ended = await request.server.repositories.sessions.revokeForUser(
    realmId,
    userId,
    DELETION_SESSION_REASON,
    {},
    tx
  );
  for (const { session } of ended) {
    await emitUserEvent(
      request,
      'urn:qauth:event:user.session_revoked:v1-rc.0',
      { sid: session.id, reason: 'credentials_removed' },
      { tx, realmId, userId, actor }
    );
  }
  return ended.map(({ session }) => session.id);
}

/** Register the routes of the operations on a user's credentials behind the admin pipeline. */
export function credentialRoutes(fastify: FastifyInstance): void {
  const operations = credentialOperations(fastify);
  if (operations === undefined) return;
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const tasks = createBackgroundTasks(fastify);
  const common = {
    'x-qauth-stability': 'experimental' as const,
    // A DPoP-bound admin token (#520).
    security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
  };

  typed.post(
    `${ACCOUNT_PATH}/links/send`,
    {
      config: { operation: operations.sendLink.id },
      schema: {
        ...operationSchemaExtensions(operations.sendLink),
        ...common,
        summary: "Mail a set-up or reset link to an account's contact address",
        description:
          "Mails a one-time link to the account's own contact address: its password's address, or for an account with no password the address its invitation holds. It takes no address: a body that names one is refused (400). For an account with a password the link resets it; for any other, it sets up how the account signs in. The link works once, for 72 hours, and replaces any earlier link of the account; it is in no answer, event or log. It needs users.write: it reaches only whoever a self-service reset reaches, so it is not a security operation. A service account's account and an account that holds an admin grant are refused (409), as are a disabled account, an account with no contact address, a contact address no mailbox proved (a password's unconfirmed address, or the invitation's address of an account that already holds a credential: copy a link instead), and a realm that cannot send mail from this server.",
        'x-qauth-errors': [400, 401, 403, 404, 409],
        params: accountParams,
        body: emptyBody('AdminUserLinkSendRequest'),
        response: { 200: adminUserSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const realm = caller.targetRealm;
      const tx = adminTransaction(request);
      const { userId } = request.params;
      if (!(await request.server.repositories.users.lockForChange(realm.id, userId, tx))) {
        throw new NotFoundError('User', userId);
      }
      const before = await readAccount(request.server, realm.id, userId, tx);
      refuseCredentialChange(before.state);
      if (!before.state.enabled) throw new AccountAdministrationConflictError('account_disabled');
      const address = contactAddressOf(before.state);
      if (address === null) throw new AccountAdministrationConflictError('no_contact_address');
      // A contact address the person proved themselves (#690) gets no link:
      // a link is mailed only to a password's address or as a repeat of the
      // invitation (migration 0100), as a self-service reset reaches. Such an
      // account holds a credential, so it is refused as an invitation's
      // address would be, before the function finds no address at all.
      if (
        !before.state.credentials.some((credential) => credential.type === 'password') &&
        (before.state.invitation?.address ?? null) === null
      ) {
        throw new AccountAdministrationConflictError('address_unproved');
      }
      if (!(await realmCanMail(request, realm.id))) {
        throw new AccountAdministrationConflictError('mail_unavailable');
      }
      const kind = linkKindOf(before.state);
      const now = Date.now();
      const { token, hash } = drawLinkToken();
      try {
        await request.server.repositories.users.issueSetupLink(
          realm.id,
          userId,
          {
            address: null,
            delivery: 'mail',
            tokenHash: hash,
            createdAt: now,
            expiresAt: now + INVITATION_LIFETIME_MS,
          },
          tx
        );
      } catch (error) {
        // The admin role reads no credential's data, so the function alone
        // knows whether a mailbox proved the address.
        if (violatedConstraint(error) === 'users_issue_setup_link_address') {
          throw new AccountAdministrationConflictError('address_unproved');
        }
        throw error;
      }
      await emitUserEvent(
        request,
        'urn:qauth:event:user.setup_link_issued:v1-rc.0',
        { kind, delivery: 'mail' },
        { tx, realmId: realm.id, userId, actor: adminEventActor(caller) }
      );
      mailAfterCommit(
        request,
        tasks,
        realm,
        address,
        () => ({
          template: 'account_link',
          kind,
          setupToken: token,
          expiresInSeconds: INVITATION_LIFETIME_MS / 1000,
        }),
        'a set-up or reset link was not mailed'
      );
      const after = await readAccount(request.server, realm.id, userId, tx);
      return answerChange(request, reply, before, after, { delivery: 'mail', kind });
    }
  );

  typed.post(
    `${ACCOUNT_PATH}/links/copy`,
    {
      config: { operation: operations.copyLink.id },
      schema: {
        ...operationSchemaExtensions(operations.copyLink),
        ...common,
        summary: 'Copy a one-time set-up or reset link',
        description: `Answers a one-time link once, to the admin who asked: no later read, event or log line holds it, and the answer is not cached. For an account with a password the link resets it; for any other, it sets up how the account signs in. It works once, for ${String(COPIED_LINK_MINUTES.default)} minutes unless expiresInMinutes says otherwise (at most a day), and replaces any earlier link of the account. The account is told at its contact address. A security operation: it needs users.security and an approval, filed with approvals.create against the account as it stands; If-Match names its ETag (428 without it, 412 when it moved). A service account's account, an account that holds an admin grant and a disabled account are refused (409).`,
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 428],
        params: accountParams,
        headers: ifMatchHeadersSchema,
        body: copyBody,
        response: { 200: copiedLinkSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const realm = caller.targetRealm;
      const context = changeOf(request, operations.copyLink);
      const before = await lockedAccount(request, context);
      refuseCredentialChange(before.state);
      if (!before.state.enabled) throw new AccountAdministrationConflictError('account_disabled');
      const kind = linkKindOf(before.state);
      const minutes = request.body?.expiresInMinutes ?? COPIED_LINK_MINUTES.default;
      const now = Date.now();
      const expiresAt = now + minutes * 60_000;
      const { token, hash } = drawLinkToken();
      await request.server.repositories.users.issueSetupLink(
        realm.id,
        context.userId,
        { address: null, delivery: 'copy', tokenHash: hash, createdAt: now, expiresAt },
        context.tx
      );
      await emitUserEvent(
        request,
        'urn:qauth:event:user.setup_link_issued:v1-rc.0',
        { kind, delivery: 'copy' },
        {
          tx: context.tx,
          realmId: realm.id,
          userId: context.userId,
          actor: adminEventActor(caller),
        }
      );
      mailAfterCommit(
        request,
        tasks,
        realm,
        contactAddressOf(before.state),
        () => ({ template: 'admin_account_change', change: 'link_copied' }),
        'the notice of a copied link was not sent'
      );
      const after = await readAccount(request.server, realm.id, context.userId, context.tx);
      const user = answerChange(request, reply, before, after, { delivery: 'copy', kind });
      return {
        user,
        link: {
          url: mailPassUrl(realmMailLink(realm).baseUrl, token),
          expiresAt: rfc3339(expiresAt),
        },
      };
    }
  );

  typed.put(
    `${ACCOUNT_PATH}/identifiers`,
    {
      config: { operation: operations.updateIdentifier.id },
      schema: {
        ...operationSchemaExtensions(operations.updateIdentifier),
        ...common,
        summary: "Change an account's email address",
        description:
          "Changes the account's email address. For an account with a password, it is the address the password signs in with: the new one counts as unconfirmed until its mailbox proves it (where the realm requires a verified account, the next sign-in asks for a code sent to it first, and users.verify attests the account instead), and any set-up or reset link and every sign-in in progress stop working. For an account with no password, it is the contact address: a new set-up link is mailed to it, for 72 hours, and the earlier link stops working. The old address is told. An address another account's password signs in with is refused (409). A security operation: it needs users.security and an approval, filed with approvals.create against the account as it stands; If-Match names its ETag (428 without it, 412 when it moved). A service account's account and an account that holds an admin grant are refused (409); so is an account with no password that is disabled, or whose realm cannot send mail from this server.",
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 428],
        params: accountParams,
        headers: ifMatchHeadersSchema,
        body: identifierBody,
        response: { 200: adminUserSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const realm = caller.targetRealm;
      const context = changeOf(request, operations.updateIdentifier);
      const { userId, tx } = context;
      const before = await lockedAccount(request, context);
      refuseCredentialChange(before.state);
      const address = normalizeEmail(request.body.email);
      const old = contactAddressOf(before.state);
      if (address === old) {
        reply.header('cache-control', 'no-store').header('etag', accountEntityTag(before.state));
        return before.user;
      }
      const actor = adminEventActor(caller);
      let credentialId: string | undefined;
      if (before.state.credentials.some((credential) => credential.type === 'password')) {
        try {
          credentialId = await request.server.repositories.userCredentials.changePasswordIdentifier(
            realm.id,
            userId,
            address,
            tx
          );
        } catch (error) {
          if (isUniqueViolation(error)) {
            throw new AccountAdministrationConflictError('identifier_taken');
          }
          throw error;
        }
        if (credentialId === undefined) {
          throw new Error('a locked password credential could not change its address');
        }
      } else {
        if (!before.state.enabled) throw new AccountAdministrationConflictError('account_disabled');
        if (!(await realmCanMail(request, realm.id))) {
          throw new AccountAdministrationConflictError('mail_unavailable');
        }
        const now = Date.now();
        const { token, hash } = drawLinkToken();
        await request.server.repositories.users.issueSetupLink(
          realm.id,
          userId,
          {
            address,
            delivery: 'mail',
            tokenHash: hash,
            createdAt: now,
            expiresAt: now + INVITATION_LIFETIME_MS,
          },
          tx
        );
        await emitUserEvent(
          request,
          'urn:qauth:event:user.setup_link_issued:v1-rc.0',
          { kind: 'setup', delivery: 'mail' },
          { tx, realmId: realm.id, userId, actor }
        );
        mailAfterCommit(
          request,
          tasks,
          realm,
          address,
          () => ({
            template: 'account_link',
            kind: 'setup',
            setupToken: token,
            expiresInSeconds: INVITATION_LIFETIME_MS / 1000,
          }),
          'a set-up link to a changed address was not mailed'
        );
      }
      await emitUserEvent(
        request,
        'urn:qauth:event:user.identifier_changed:v1-rc.0',
        credentialId === undefined ? {} : { credentialId },
        { tx, realmId: realm.id, userId, actor }
      );
      mailAfterCommit(
        request,
        tasks,
        realm,
        old,
        () => ({ template: 'admin_account_change', change: 'identifier_changed' }),
        'the notice of a changed address was not sent'
      );
      // A reset or a sign-in under way, a code sent to the old address
      // included, stops at its next round.
      cutSignInsAfterCommit(request, tasks, { realmId: realm.id, userId });
      const after = await readAccount(request.server, realm.id, userId, tx);
      return answerChange(request, reply, before, after);
    }
  );

  /**
   * A removal of one credential: the shared rules without the owner's
   * refusals, every session ended, what a new credential opened ended after
   * the commit, and the notice `notice` gives for what was removed.
   */
  const removal =
    (operation: AdminOperation, targetOf: (request: FastifyRequest) => RemovalTarget) =>
    async (request: FastifyRequest, reply: FastifyReply) => {
      const caller = requestAdminCaller(request);
      const realm = caller.targetRealm;
      const context = changeOf(request, operation);
      const { userId, tx } = context;
      const before = await lockedAccount(request, context);
      refuseCredentialChange(before.state);
      const actor = adminEventActor(caller);
      const account = { realmId: realm.id, userId };
      const outcome = await removeAccountCredential(
        request.server,
        request,
        tx,
        account,
        adminCredentialStore(request, realm.id, userId, tx),
        targetOf(request),
        { lastWayIn: false, secondFactorRequired: false, event: { actor } }
      );
      if (outcome.kind !== 'removed') {
        // The version held, so the account holds it: its function refused it.
        throw new NotFoundError('Credential', 'named');
      }
      const ended = await endEverySession(request, context, actor);
      // A sign-in under way that proved the credential finishes nothing.
      cutSignInsAfterCommit(request, tasks, account, { actor, ended });
      const { credential } = outcome;
      const server = request.server;
      mailAfterCommit(
        request,
        tasks,
        realm,
        contactAddressOf(before.state),
        () => removedCredentialMail(server, realm.id, credential),
        'the notice of a removed credential was not sent'
      );
      const after = await readAccount(request.server, realm.id, userId, tx);
      return answerChange(request, reply, before, after, { removed: credential.id });
    };

  const removalSchema = (
    operation: AdminOperation,
    summary: string,
    description: string,
    params: typeof accountParams | typeof credentialParams,
    bodyId: string
  ) => ({
    ...operationSchemaExtensions(operation),
    ...common,
    summary,
    description: `${description} Every session of the account ends, each client a session signed in to with a back-channel logout URI is queued a logout token, its refresh tokens are revoked and its unredeemed codes spent, every sign-in in progress stops, and the account is told at its contact address. A security operation: it needs users.security and an approval, filed with approvals.create against the account as it stands; where the realm's mandatory set lists the operation, two admins approve, and without a second one it is refused. If-Match names the account's ETag (428 without it, 412 when it moved). A service account's account and an account that holds an admin grant are refused (409): an admin's credentials change through admins.credentials.update. It takes no body, or an empty object.`,
    'x-qauth-errors': [400, 401, 403, 404, 409, 412, 428],
    params,
    headers: ifMatchHeadersSchema,
    body: emptyBody(bodyId),
    response: { 200: adminUserSchema },
  });

  typed.delete(
    `${ACCOUNT_PATH}/passkeys/:credentialId`,
    {
      config: { operation: operations.deletePasskey.id },
      schema: removalSchema(
        operations.deletePasskey,
        'Remove a passkey from an account',
        'Removes the passkey: it no longer signs in to the account. 404 for a passkey the account does not hold.',
        credentialParams,
        'AdminUserPasskeyDeleteRequest'
      ),
    },
    removal(operations.deletePasskey, (request) => ({
      type: 'passkey',
      id: (request.params as { credentialId: string }).credentialId,
    }))
  );

  typed.delete(
    `${ACCOUNT_PATH}/totp`,
    {
      config: { operation: operations.deleteTotp.id },
      schema: removalSchema(
        operations.deleteTotp,
        "Remove an account's authenticator app",
        "Removes the account's authenticator app (TOTP): it no longer proves the account's second factor. 404 for an account that has none.",
        accountParams,
        'AdminUserTotpDeleteRequest'
      ),
    },
    removal(operations.deleteTotp, () => ({ type: 'totp' }))
  );

  typed.delete(
    `${ACCOUNT_PATH}/linked-accounts/:credentialId`,
    {
      config: { operation: operations.deleteLinkedAccount.id },
      schema: removalSchema(
        operations.deleteLinkedAccount,
        'Unlink an upstream or wallet account from an account',
        'Removes the upstream identity or the wallet binding: the account no longer signs in through it. The attributes it gave stay. Nothing links an account here. 404 for a linked account the account does not hold.',
        credentialParams,
        'AdminUserLinkedAccountDeleteRequest'
      ),
    },
    removal(operations.deleteLinkedAccount, (request) => ({
      type: 'linked',
      id: (request.params as { credentialId: string }).credentialId,
    }))
  );

  typed.delete(
    `${ACCOUNT_PATH}/recovery-codes`,
    {
      config: { operation: operations.deleteRecoveryCodes.id },
      schema: removalSchema(
        operations.deleteRecoveryCodes,
        "Remove an account's recovery codes",
        "Deletes the account's recovery codes: none of them signs in or recovers the account. 404 for an account that has none.",
        accountParams,
        'AdminUserRecoveryCodesDeleteRequest'
      ),
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const realm = caller.targetRealm;
      const context = changeOf(request, operations.deleteRecoveryCodes);
      const { userId, tx } = context;
      const before = await lockedAccount(request, context);
      refuseCredentialChange(before.state);
      const deleted = await request.server.repositories.userRecoveryCodes.deleteSetAsAdmin(
        realm.id,
        userId,
        tx
      );
      if (deleted === 0) throw new NotFoundError('RecoveryCodes', userId);
      const actor = adminEventActor(caller);
      await emitUserEvent(
        request,
        'urn:qauth:event:user.recovery_codes_removed:v1-rc.0',
        {},
        { tx, realmId: realm.id, userId, actor }
      );
      const ended = await endEverySession(request, context, actor);
      cutSignInsAfterCommit(request, tasks, { realmId: realm.id, userId }, { actor, ended });
      mailAfterCommit(
        request,
        tasks,
        realm,
        contactAddressOf(before.state),
        () => ({ template: 'admin_account_change', change: 'recovery_codes_removed' }),
        'the notice of removed recovery codes was not sent'
      );
      const after = await readAccount(request.server, realm.id, userId, tx);
      return answerChange(request, reply, before, after);
    }
  );
}
