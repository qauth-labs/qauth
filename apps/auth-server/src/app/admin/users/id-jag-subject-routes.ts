import {
  idJagSubjectIssuer,
  idJagSubjectType,
} from '@qauth-labs/fastify-plugin-federation';
import {
  NotFoundError,
  UniqueConstraintError,
} from '@qauth-labs/shared-errors';
import { boundedArray } from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { ifMatchHeadersSchema } from '../../api-conventions/conditional-requests';
import { AccountAdministrationConflictError } from '../../helpers/account-administration-errors';
import {
  type AdminOperation,
  operationSchemaExtensions,
} from '../../helpers/admin-operations';
import { UnprocessableContentError } from '../../helpers/api-request-errors';
import { createBackgroundTasks } from '../../helpers/background-tasks';
import { emitUserEvent } from '../../helpers/user-events';
import { requestClassification } from '../../plugins/admin-operations';
import { PlanChangedError } from '../imports/errors';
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
import {
  accountEntityTag,
  adminUserSchema,
  contactAddressOf,
  type ReadAccount,
  readAccount,
} from './accounts';
import { refuseCredentialChange } from './credential-operations';
import { auditedOf, changeOf, mailAfterCommit } from './credential-routes';
import {
  ID_JAG_SUBJECT_PATTERN,
  ISSUER_REFUSALS,
  linkableIssuer,
  linkRefusalOf,
  MAX_ID_JAG_SUBJECT_LENGTH,
  MAX_IMPORT_LINKS,
  planIdJagSubjectImport,
} from './id-jag-subject-import';
import {
  ID_JAG_SUBJECT_OPERATION_IDS,
  LINK_REFUSED_MESSAGE,
} from './id-jag-subject-operations';

/**
 * THE ROUTES OF THE ADMIN API'S OPERATIONS ON AN ACCOUNT'S ENTERPRISE ID-JAG
 * SUBJECTS (ADR-011 gate 14, ADR-019 Decisions 7 and 11; issue #432):
 *
 *   POST   …/users/{userId}/id-jag-subjects                 — users.idJagSubjects.create, an approval
 *   DELETE …/users/{userId}/id-jag-subjects/{credentialId}  — users.idJagSubjects.delete, an approval
 *   POST   …/id-jag-subjects/imports                        — idJagSubjects.imports.plan, the dry run
 *   POST   …/id-jag-subjects/imports/apply                  — idJagSubjects.imports.apply, an approval
 *
 * under `/admin/v1-rc.0/realms/{realmId}`. A link is the `user_credentials`
 * row the jwt-bearer grant resolves an ID-JAG's `(iss, sub)` by, written and
 * removed through migration 0105's functions: the admin role writes nothing
 * of `user_credentials` itself. A change locks each account it touches
 * (`users_lock_for_change`, in id order), reads it again and holds it to the
 * version the call was classified, and approved, against (412, or 409
 * `plan_changed` for an import). Each records `user.id_jag_subject_linked` or
 * `user.id_jag_subject_unlinked` on the account, and its audit row names the
 * account, the issuer and the subject, never an assertion. The account is
 * told at its contact address once the change committed (ADR-020 §3).
 *
 * Nothing ends the account's sessions: a link signs nobody in, and an access
 * token the grant issued before an unlink works until it expires.
 */

const ACCOUNT_PATH =
  '/admin/v1-rc.0/realms/:realmId/users/:userId/id-jag-subjects';
const IMPORTS_PATH = '/admin/v1-rc.0/realms/:realmId/id-jag-subjects/imports';

const realmParams = z.object({ realmId: pathIdSchema });
const accountParams = realmParams.extend({ userId: pathIdSchema });
const linkParams = accountParams.extend({ credentialId: pathIdSchema });

const issuerSchema = z.string().min(1).max(2048).meta({
  description:
    "The enterprise identity provider's issuer identifier, as ID_JAG_TRUSTED_ISSUERS lists it; a trailing slash is the same issuer. One the list does not hold is refused (422), whether ID_JAG_ENABLED is on or not.",
});

const subjectSchema = z
  .string()
  .min(1)
  .max(MAX_ID_JAG_SUBJECT_LENGTH)
  .regex(ID_JAG_SUBJECT_PATTERN)
  .meta({
    description:
      'The subject: the `sub` the identity provider names the person by in an ID-JAG, matched exactly. No control character.',
  });

const linkBody = z
  .strictObject({ issuer: issuerSchema, subject: subjectSchema })
  .meta({ id: 'AdminUserIdJagSubjectLinkRequest' });

const emptyBody = z.strictObject({}).nullable().optional().meta({
  id: 'AdminUserIdJagSubjectUnlinkRequest',
  description: 'No body, or an empty object.',
});

const importLinkSchema = z
  .strictObject({
    userId: pathIdSchema.meta({
      description: 'The account of the realm the subject is linked to.',
    }),
    issuer: issuerSchema,
    subject: subjectSchema,
  })
  .meta({ id: 'AdminIdJagSubjectImportLink' });

const importLinks = boundedArray(
  z.array(importLinkSchema).min(1),
  MAX_IMPORT_LINKS
).meta({
  description: `The links, ${String(MAX_IMPORT_LINKS)} at most: each is one line of the approval, which shows every link whole.`,
});

const importPlanRequest = z
  .strictObject({
    mode: z.literal('dry-run').meta({
      description:
        'dry-run: answer the plan and link nothing. An import is applied at /id-jag-subjects/imports/apply, with the digest of the plan this answers.',
    }),
    links: importLinks,
  })
  .meta({ id: 'AdminIdJagSubjectImportRequest' });

/** A plan digest: SHA-256, base64url, unpadded. */
const PLAN_DIGEST_PATTERN = /^[A-Za-z0-9_-]{43}$/;

const importApplyRequest = z
  .strictObject({
    mode: z.literal('apply').meta({
      description:
        'apply: make the links of the plan whose digest planDigest names.',
    }),
    planDigest: z.string().regex(PLAN_DIGEST_PATTERN).meta({
      description:
        "The digest of the plan the dry run answered for the same links (AdminIdJagSubjectImportPlan's digest). When the plan of the links against the realm as it stands has another digest, the answer is 409 plan_changed and nothing is linked.",
    }),
    links: importLinks,
  })
  .meta({ id: 'AdminIdJagSubjectImportApplyRequest' });

const applyHeadersSchema = z.looseObject({
  'if-match': z.string().meta({
    description:
      'The plan digest, quoted as an entity-tag ("<planDigest>"): 428 without it, 412 when it names another plan than the body.',
  }),
});

const plannedLinkSchema = z.object({
  userId: z.uuid(),
  issuer: z.string().meta({
    description: "The issuer's canonical identifier: the one the link holds.",
  }),
  subject: z.string(),
});

const importPlanSchema = z
  .object({
    realmId: z.uuid(),
    digest: z.string().meta({
      description:
        'The SHA-256 digest, base64url, of the realm, the links the import makes and the version of each account it links: what the apply names in planDigest and If-Match, and what its approval binds to. An account that changes since moves it.',
    }),
    changes: z
      .array(plannedLinkSchema.meta({ id: 'AdminIdJagSubjectPlannedLink' }))
      .meta({
        description:
          'The links the import makes, by account, then issuer, then subject.',
      }),
    unchanged: z
      .array(
        plannedLinkSchema
          .extend({ credentialId: z.uuid() })
          .meta({ id: 'AdminIdJagSubjectHeldLink' })
      )
      .meta({
        description:
          'The links of the request the realm holds already: they change nothing.',
      }),
  })
  .meta({ id: 'AdminIdJagSubjectImportPlan' });

const importResultSchema = z
  .object({
    realmId: z.uuid(),
    digest: z.string(),
    linked: z
      .array(
        plannedLinkSchema
          .extend({ credentialId: z.uuid() })
          .meta({ id: 'AdminIdJagSubjectMadeLink' })
      )
      .meta({
        description:
          "The links made, with the id of each one's credential, which unlinks it.",
      }),
    unchanged: z.array(plannedLinkSchema.extend({ credentialId: z.uuid() })),
  })
  .meta({ id: 'AdminIdJagSubjectImportResult' });

type IdJagSubjectOperations = Record<
  keyof typeof ID_JAG_SUBJECT_OPERATION_IDS,
  AdminOperation
>;

/**
 * The operations in the pipeline's registry, or `undefined` when it holds
 * none: a test registry built from fixture operations alone serves none.
 */
function idJagSubjectOperations(
  fastify: FastifyInstance
): IdJagSubjectOperations | undefined {
  const entries = Object.entries(ID_JAG_SUBJECT_OPERATION_IDS).map(
    ([key, id]) => [key, fastify.adminApi.registry.get(id)] as const
  );
  const missing = entries.filter(([, operation]) => operation === undefined);
  if (missing.length === entries.length) return undefined;
  if (missing.length > 0) {
    throw new Error(
      `The admin operation registry holds only some enterprise subject operations; it lacks ${missing
        .map(
          ([key]) =>
            ID_JAG_SUBJECT_OPERATION_IDS[
              key as keyof typeof ID_JAG_SUBJECT_OPERATION_IDS
            ]
        )
        .join(', ')}`
    );
  }
  return Object.fromEntries(entries) as IdJagSubjectOperations;
}

/** An enterprise subject's link as an audit row keeps it: whole, for it names no person. */
interface AuditedLink {
  readonly credentialId: string;
  readonly issuer: string;
  readonly subject: string;
}

/**
 * Record a single link or unlink in the audit row: the account before and
 * after, as every credential change keeps it, and the link whole. Answer the
 * account as it now stands.
 */
function answerLinkChange(
  request: FastifyRequest,
  reply: FastifyReply,
  before: ReadAccount,
  after: ReadAccount,
  link: { readonly linked?: AuditedLink; readonly unlinked?: AuditedLink }
) {
  recordAdminChange(request, before.state.userId, {
    change: {
      before: { ...auditedOf(before), idJagSubject: link.unlinked ?? null },
      after: { ...auditedOf(after), idJagSubject: link.linked ?? null },
    },
    annotations: {},
  } as AdminChange);
  reply
    .header('cache-control', 'no-store')
    .header('etag', accountEntityTag(after.state));
  return after.user;
}

/** Register the routes of the operations on an account's enterprise subjects behind the admin pipeline. */
export function idJagSubjectRoutes(fastify: FastifyInstance): void {
  const operations = idJagSubjectOperations(fastify);
  if (operations === undefined) return;
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const tasks = createBackgroundTasks(fastify);
  const common = {
    'x-qauth-stability': 'experimental' as const,
    // A DPoP-bound admin token (#520).
    security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
  };

  typed.post(
    ACCOUNT_PATH,
    {
      config: { operation: operations.create.id },
      schema: {
        ...operationSchemaExtensions(operations.create),
        ...common,
        summary: 'Link an enterprise subject to an account',
        description:
          "Links an enterprise identity provider's subject to the account (ADR-011 gate 14): an ID-JAG that provider signs for that sub is redeemed, through the jwt-bearer grant, for a token whose subject is the account. The operator names the account: no address and no assertion is read, and nothing is matched by one. The issuer must be one ID_JAG_TRUSTED_ISSUERS lists (422 otherwise), whether ID_JAG_ENABLED is on or not; the link holds its canonical identifier, without a trailing slash. A subject another account of the realm holds is refused (409 id_jag_subject_taken): unlink it there first. A subject the account holds already changes nothing and answers the account as it is. The account shows the link among its credentials, its type oidc_<issuer> and its identifier the subject. Nothing else changes: the account signs in as before and its sessions stay. The account is told at its contact address. A security operation: it needs users.security and an approval, filed with approvals.create against the account as it stands; where the realm's mandatory set lists the operation, two admins approve. If-Match names the account's ETag (428 without it, 412 when it moved). A service account's account and an account that holds an admin grant are refused (409), and so are an unclaimed account, whose password created it and whose address neither a mailbox proved nor an operator verified, and an account whose mailed invitation is still open, which a link would leave unusable: link once it is used, or replace it with a copied link.",
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 422, 428],
        params: accountParams,
        headers: ifMatchHeadersSchema,
        body: linkBody,
        response: { 200: adminUserSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const realm = caller.targetRealm;
      const context = changeOf(request, operations.create);
      const { userId, tx } = context;
      const before = await lockedAccount(request, context);
      refuseCredentialChange(before.state);
      const refusal = await linkRefusalOf(
        request.server,
        realm.id,
        before.state,
        Date.now(),
        tx
      );
      if (refusal !== undefined)
        throw new AccountAdministrationConflictError(refusal);
      const linkable = await linkableIssuer(request.body.issuer);
      if ('refusal' in linkable) {
        // The allowlist changed since the request was classified.
        throw new UnprocessableContentError(
          [{ pointer: '/issuer', message: ISSUER_REFUSALS[linkable.refusal] }],
          LINK_REFUSED_MESSAGE
        );
      }
      const { issuer } = linkable;
      const { subject } = request.body;
      const [held] =
        await request.server.repositories.userCredentials.findIdJagSubjectLinks(
          realm.id,
          [{ providerType: idJagSubjectType(issuer), externalSub: subject }],
          tx
        );
      if (held !== undefined && held.userId !== userId) {
        throw new AccountAdministrationConflictError('id_jag_subject_taken');
      }
      if (held !== undefined) {
        recordUnchanged(request);
        reply
          .header('cache-control', 'no-store')
          .header('etag', accountEntityTag(before.state));
        return before.user;
      }
      let link: Awaited<
        ReturnType<
          typeof request.server.repositories.userCredentials.linkIdJagSubject
        >
      >;
      try {
        link =
          await request.server.repositories.userCredentials.linkIdJagSubject(
            realm.id,
            userId,
            issuer,
            subject,
            tx
          );
      } catch (error) {
        // Another account took the subject meanwhile.
        if (error instanceof UniqueConstraintError) {
          throw new AccountAdministrationConflictError('id_jag_subject_taken');
        }
        throw error;
      }
      if (link === undefined) {
        throw new Error(
          'a locked account the guard admitted could not be linked'
        );
      }
      await emitUserEvent(
        request,
        'urn:qauth:event:user.id_jag_subject_linked:v1-rc.0',
        { issuer, credentialId: link.id },
        { tx, realmId: realm.id, userId, actor: adminEventActor(caller) }
      );
      mailAfterCommit(
        request,
        tasks,
        realm,
        contactAddressOf(before.state),
        () => ({
          template: 'admin_account_change',
          change: 'id_jag_subject_linked',
        }),
        'the notice of a linked enterprise subject was not sent'
      );
      const after = await readAccount(request.server, realm.id, userId, tx);
      return answerLinkChange(request, reply, before, after, {
        linked: { credentialId: link.id, issuer, subject },
      });
    }
  );

  typed.delete(
    `${ACCOUNT_PATH}/:credentialId`,
    {
      config: { operation: operations.delete.id },
      schema: {
        ...operationSchemaExtensions(operations.delete),
        ...common,
        summary: 'Unlink an enterprise subject from an account',
        description:
          "Removes the link of an enterprise identity provider's subject from the account, whatever its issuer: one ID_JAG_TRUSTED_ISSUERS no longer lists, and a link written by hand, included. An ID-JAG for that subject is refused from then on (invalid_grant); an access token the grant issued before works until it expires. The account's sessions stay, and the account is told at its contact address. 404 for a link the account does not hold, by the credential id users.get shows. A security operation: it needs users.security and an approval, filed with approvals.create against the account as it stands; where the realm's mandatory set lists the operation, two admins approve. If-Match names the account's ETag (428 without it, 412 when it moved). A service account's account and an account that holds an admin grant are refused (409). It takes no body, or an empty object.",
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 428],
        params: linkParams,
        headers: ifMatchHeadersSchema,
        body: emptyBody,
        response: { 200: adminUserSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const realm = caller.targetRealm;
      const context = changeOf(request, operations.delete);
      const { userId, tx } = context;
      const before = await lockedAccount(request, context);
      refuseCredentialChange(before.state);
      const { credentialId } = request.params;
      const removed =
        await request.server.repositories.userCredentials.unlinkIdJagSubject(
          realm.id,
          userId,
          credentialId,
          tx
        );
      // The version held, so the account holds it: its function refused it.
      if (removed === undefined)
        throw new NotFoundError('Credential', credentialId);
      const issuer =
        idJagSubjectIssuer(removed.providerType) ?? removed.providerType;
      await emitUserEvent(
        request,
        'urn:qauth:event:user.id_jag_subject_unlinked:v1-rc.0',
        { issuer, credentialId: removed.id },
        { tx, realmId: realm.id, userId, actor: adminEventActor(caller) }
      );
      mailAfterCommit(
        request,
        tasks,
        realm,
        contactAddressOf(before.state),
        () => ({
          template: 'admin_account_change',
          change: 'id_jag_subject_unlinked',
        }),
        'the notice of an unlinked enterprise subject was not sent'
      );
      const after = await readAccount(request.server, realm.id, userId, tx);
      return answerLinkChange(request, reply, before, after, {
        unlinked: {
          credentialId: removed.id,
          issuer,
          subject: removed.externalSub,
        },
      });
    }
  );

  typed.post(
    IMPORTS_PATH,
    {
      config: { operation: operations.planImport.id },
      schema: {
        ...operationSchemaExtensions(operations.planImport),
        ...common,
        summary: 'Plan an import of enterprise subject links',
        description: `A dry run: answers the links importing the request would make, each an enterprise subject (issuer and sub) linked to an account of the realm as users.idJagSubjects.create links one, and those the realm holds already, without linking anything. Its digest, over the realm, the links and the version of each account they link, is what the apply names and its approval binds to. Each link is refused as a single link is (422, each error naming the link by its JSON Pointer, /links/<n>): an issuer ID_JAG_TRUSTED_ISSUERS does not list, the same subject twice, an account the realm does not hold, a service account's or an admin's account, an unclaimed account or one whose mailed invitation is open, a subject another account holds, and a link too long to show an approver whole. At most ${String(MAX_IMPORT_LINKS)} links. It needs users.read: the plan shows the realm's accounts and their links.`,
        'x-qauth-errors': [400, 401, 403, 404, 415, 422],
        params: realmParams,
        body: importPlanRequest,
        response: { 200: importPlanSchema },
      },
    },
    async (request, reply) => {
      const realm = requestAdminCaller(request).targetRealm;
      const { plan } = await planIdJagSubjectImport(
        request.server,
        realm.id,
        request.body.links,
        adminTransaction(request)
      );
      reply.header('cache-control', 'no-store');
      return {
        ...plan,
        changes: [...plan.changes],
        unchanged: [...plan.unchanged],
      };
    }
  );

  typed.post(
    `${IMPORTS_PATH}/apply`,
    {
      config: { operation: operations.applyImport.id },
      schema: {
        ...operationSchemaExtensions(operations.applyImport),
        ...common,
        summary: 'Apply an import of enterprise subject links',
        description:
          "Makes the links of the plan the dry run answered for the same links, which planDigest and If-Match name: the plan is made again against the realm as it stands, and when its digest differs (a link made or removed, an account changed) the answer is 409 plan_changed and nothing is linked. Every link is made in one transaction: a failure links nothing. A security operation, as a single link is: it needs users.read and users.security and one approval, filed with approvals.create for this request, which shows the approver every link whole and binds to the whole plan; where the realm's mandatory set lists users.idJagSubjects.create or this operation, a second admin's too. A plan whose every link is in place already is refused (422): there is nothing to apply. Each link records user.id_jag_subject_linked on its account, and each account is told at its contact address; the audit row holds every link made, with its account, issuer and subject.",
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 415, 422, 428],
        params: realmParams,
        headers: applyHeadersSchema,
        body: importApplyRequest,
        response: { 200: importResultSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const realm = caller.targetRealm;
      const tx = adminTransaction(request);
      // Lock every account the links name, in id order as every import does,
      // then plan again: only the plan that was classified and approved is
      // applied.
      const userIds = [
        ...new Set(request.body.links.map((link) => link.userId)),
      ].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      for (const userId of userIds) {
        await request.server.repositories.users.lockForChange(
          realm.id,
          userId,
          tx
        );
      }
      const { plan, accounts } = await planIdJagSubjectImport(
        request.server,
        realm.id,
        request.body.links,
        tx
      );
      if (plan.digest !== requestClassification(request).stateVersion) {
        throw new PlanChangedError(
          'the realm moved since the request was authorized'
        );
      }
      const actor = adminEventActor(caller);
      const linked: {
        userId: string;
        issuer: string;
        subject: string;
        credentialId: string;
      }[] = [];
      for (const change of plan.changes) {
        let link: Awaited<
          ReturnType<
            typeof request.server.repositories.userCredentials.linkIdJagSubject
          >
        >;
        try {
          link =
            await request.server.repositories.userCredentials.linkIdJagSubject(
              realm.id,
              change.userId,
              change.issuer,
              change.subject,
              tx
            );
        } catch (error) {
          if (error instanceof UniqueConstraintError) {
            throw new PlanChangedError(
              'a subject of the plan was linked meanwhile'
            );
          }
          throw error;
        }
        if (link === undefined)
          throw new PlanChangedError(
            'an account of the plan can no longer be linked'
          );
        await emitUserEvent(
          request,
          'urn:qauth:event:user.id_jag_subject_linked:v1-rc.0',
          { issuer: change.issuer, credentialId: link.id },
          { tx, realmId: realm.id, userId: change.userId, actor }
        );
        linked.push({ ...change, credentialId: link.id });
      }
      for (const [, state] of accounts) {
        mailAfterCommit(
          request,
          tasks,
          realm,
          contactAddressOf(state),
          () => ({
            template: 'admin_account_change',
            change: 'id_jag_subject_linked',
          }),
          'the notice of a linked enterprise subject was not sent'
        );
      }
      recordAdminChange(request, realm.id, {
        change: {
          before: null,
          after: {
            import: {
              digest: plan.digest,
              realmId: plan.realmId,
              linked: linked.map((link) => ({ ...link })),
              unchanged: plan.unchanged.map((link) => ({ ...link })),
            },
          },
        },
        annotations: {},
      } as AdminChange);
      reply.header('cache-control', 'no-store');
      return {
        realmId: plan.realmId,
        digest: plan.digest,
        linked,
        unchanged: [...plan.unchanged],
      };
    }
  );
}
