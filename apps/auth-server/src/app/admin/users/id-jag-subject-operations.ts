import {
  idJagSubjectIssuer,
  isIdJagSubjectType,
} from '@qauth-labs/fastify-plugin-federation';
import { ForbiddenError } from '@qauth-labs/shared-errors';
import type { FastifyRequest } from 'fastify';

import { AccountAdministrationConflictError } from '../../helpers/account-administration-errors';
import type {
  AdminOperationDefinition,
  ClassifyInput,
  RenderedField,
  RenderedOperation,
  RenderInput,
} from '../../helpers/admin-operations';
import { ADMIN_PERMISSIONS } from '../../helpers/admin-permissions';
import { ADMIN_SCOPES, tokenScopeSet } from '../../helpers/admin-scopes';
import { UnprocessableContentError } from '../../helpers/api-request-errors';
import { fitsLine } from '../clients/approval-lines';
import { PlanChangedError } from '../imports/errors';
import { type AccountState, accountStateVersion } from './accounts';
import {
  accountFields,
  credentialFields,
  type CredentialParams,
  loadCredentialState,
  stateOf,
} from './credential-operations';
import {
  type IdJagSubjectImportPlan,
  type IdJagSubjectLinkInput,
  importApprovalFields,
  ISSUER_REFUSALS,
  LINK_EFFECT,
  linkableIssuer,
  linkRefusalOf,
  NOTHING_TO_APPLY_MESSAGE,
  planIdJagSubjectImport,
} from './id-jag-subject-import';

/**
 * THE ADMIN API'S OPERATIONS ON AN ACCOUNT'S ENTERPRISE ID-JAG SUBJECTS
 * (ADR-011 gate 14, ADR-019 Decisions 7 and 11; issue #432).
 *
 * - `users.idJagSubjects.create` links one subject `(issuer, sub)` to an
 *   account. It refuses an issuer `ID_JAG_TRUSTED_ISSUERS` does not list,
 *   whether the grant is on or not, and reads neither an address nor an
 *   assertion: the operator names the account. A subject another account
 *   holds is refused (409); one the account holds already changes nothing.
 * - `users.idJagSubjects.delete` removes one, whatever its issuer, one that
 *   left the allowlist and one written by hand before #432 included.
 * - `idJagSubjects.imports.plan` plans many as one diff (a read: it changes
 *   nothing), and `idJagSubjects.imports.apply` applies the plan its digest
 *   names, every link in one transaction, under one approval bound to the
 *   whole diff (ADR-019's import rule).
 *
 * Each but the plan is a security operation with the effect
 * `credential-path` (`users.security`): a link lets an enterprise identity
 * provider's assertion obtain tokens as the account, so `qauth:admin:write`
 * reaches none of them. A single link or unlink reads the account and binds
 * to its version (its `ETag`, in `If-Match`); an import binds to its plan's
 * digest, which covers the version of every account it links. A service
 * account's account and an admin's are refused, as every credential change
 * refuses them. Where the realm's mandatory set lists
 * `users.idJagSubjects.create`, an import needs a second admin as a single
 * link does (`admin/approvals/two-admin.ts`).
 */

/** The ids of the operations on an account's enterprise ID-JAG subjects. */
export const ID_JAG_SUBJECT_OPERATION_IDS = Object.freeze({
  create: 'users.idJagSubjects.create',
  delete: 'users.idJagSubjects.delete',
  planImport: 'idJagSubjects.imports.plan',
  applyImport: 'idJagSubjects.imports.apply',
} as const);

/** What an import's plan needs: it shows the realm's accounts and their links. */
const PLAN_PERMISSIONS: readonly string[] = Object.freeze(['users.read']);

/** What an import's apply needs: the plan's, and a credential change's. */
const APPLY_PERMISSIONS: readonly string[] = Object.freeze([
  'users.read',
  'users.security',
]);

/** The message of a single link whose issuer or subject is refused. */
export const LINK_REFUSED_MESSAGE =
  'The enterprise subject cannot be linked as the request names it: each error names the member at fault.';

/** What a single link reads: the account, and the issuer as the link names it. */
export interface IdJagLinkState {
  readonly account: AccountState;
  /** The issuer's canonical identifier, as the link's type holds it. */
  readonly issuer: string;
}

/** The body a single link takes. */
interface LinkBody {
  readonly issuer?: unknown;
  readonly subject?: unknown;
}

/** The body an import's apply takes. */
interface ApplyBody {
  readonly planDigest?: unknown;
  readonly links: readonly IdJagSubjectLinkInput[];
}

/**
 * The account a single link names, refused as every credential change refuses
 * it, and the issuer the link stands under.
 *
 * @throws UnprocessableContentError (422) for an issuer the link may not
 *   name, and for an issuer or a subject too long to show an approver whole
 */
async function loadLinkState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<IdJagLinkState> {
  const account = await loadCredentialState(request, input);
  const pipeline = request.adminPipeline;
  if (!pipeline?.authority) {
    throw new Error(
      'A link of an enterprise subject reads its account only behind the admin pipeline'
    );
  }
  const refusal = await linkRefusalOf(
    request.server,
    pipeline.authority.targetRealm.id,
    account,
    Date.now(),
    pipeline.transaction
  );
  if (refusal !== undefined)
    throw new AccountAdministrationConflictError(refusal);
  const body = (input.body ?? {}) as LinkBody;
  const issuer = typeof body.issuer === 'string' ? body.issuer : '';
  const subject = typeof body.subject === 'string' ? body.subject : '';
  const linkable = await linkableIssuer(issuer);
  if ('refusal' in linkable) {
    throw new UnprocessableContentError(
      [{ pointer: '/issuer', message: ISSUER_REFUSALS[linkable.refusal] }],
      LINK_REFUSED_MESSAGE
    );
  }
  const tooLong = [
    ...(fitsLine(linkable.issuer) ? [] : ['/issuer']),
    ...(fitsLine(subject) ? [] : ['/subject']),
  ];
  if (tooLong.length > 0) {
    throw new UnprocessableContentError(
      tooLong.map((pointer) => ({
        pointer,
        message:
          'is too long to show an approver in full: an approval shows it whole',
      })),
      LINK_REFUSED_MESSAGE
    );
  }
  return { account, issuer: linkable.issuer };
}

/** Whether the account holds the enterprise subject's link the path names. */
const holdsLink = (state: AccountState, params: CredentialParams): boolean =>
  state.credentials.some(
    (credential) =>
      credential.id === params.credentialId &&
      isIdJagSubjectType(credential.type)
  );

/** What an approver is shown of a single link: the account, and the subject at its issuer, whole. */
function renderLink(input: RenderInput): RenderedOperation {
  const state = input.state as IdJagLinkState | undefined;
  if (state === undefined) {
    throw new Error(
      `${ID_JAG_SUBJECT_OPERATION_IDS.create} is shown against the account it was filed against`
    );
  }
  const subject = (input.body as LinkBody | null | undefined)?.subject;
  return {
    title: 'Link an enterprise subject to an account',
    fields: [
      ...accountFields(state.account),
      { label: 'issuer', value: state.issuer },
      { label: 'subject', value: typeof subject === 'string' ? subject : '' },
      { label: 'effect', value: LINK_EFFECT },
      ...credentialFields(state.account),
    ],
  };
}

/** What an approver is shown of an unlink: the account, and the subject it loses, whole. */
function renderUnlink(input: RenderInput): RenderedOperation {
  const state = stateOf(input, ID_JAG_SUBJECT_OPERATION_IDS.delete);
  const { credentialId } = (input.params ?? {}) as CredentialParams;
  const link = state.credentials.find(
    (credential) => credential.id === credentialId
  );
  const fields: RenderedField[] = [
    ...accountFields(state),
    {
      label: 'removes',
      value: typeof credentialId === 'string' ? credentialId : 'none',
    },
  ];
  if (link !== undefined) {
    fields.push(
      { label: 'issuer', value: idJagSubjectIssuer(link.type) ?? link.type },
      { label: 'subject', value: link.identifier ?? '' }
    );
  }
  fields.push(
    {
      label: 'effect',
      value:
        "An ID-JAG for this subject is refused from then on (invalid_grant); an access token the grant issued before works until it expires. The account's sessions stay. The account is told at its contact address.",
    },
    ...credentialFields(
      state,
      typeof credentialId === 'string' ? credentialId : undefined
    )
  );
  return { title: 'Unlink an enterprise subject from an account', fields };
}

/**
 * The plan an import's apply names, made again from its links against the
 * realm as it stands, read in the handler's transaction when there is one.
 *
 * @throws ForbiddenError (403) when the caller lacks a permission the apply
 *   needs: it learns nothing of the realm's accounts from a refusal
 * @throws PlanChangedError (409) when the plan's digest is not the request's
 * @throws UnprocessableContentError (422) for a plan the import refuses, and
 *   for one that links nothing new
 */
async function loadApplyState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<IdJagSubjectImportPlan> {
  // Read off the pipeline's state, not through the pipeline module, which
  // imports the registry.
  const caller = request.adminPipeline?.authority;
  if (caller === undefined) {
    throw new Error(
      'An import of enterprise subjects reads its realm only behind the admin pipeline'
    );
  }
  // The pipeline reads the state of a caller that holds any one declared
  // permission; one that lacks another learns nothing of the accounts here.
  // As the pipeline's own check answers: when the roles hold every missing
  // permission, only the token's scopes withhold them, and the 403's
  // insufficient_scope challenge names the scopes a wider token needs.
  const missing = APPLY_PERMISSIONS.filter((id) => !caller.permissions.has(id));
  if (missing.length > 0) {
    const granted = tokenScopeSet(request.jwtPayload?.scope ?? '');
    const scopes = missing.every((id) => caller.rolePermissions.has(id))
      ? [
          ...new Set(
            missing
              .map(
                (id) =>
                  ADMIN_PERMISSIONS.find((permission) => permission.id === id)
                    ?.class
              )
              .filter((permissionClass) => permissionClass !== undefined)
              .map((permissionClass) => ADMIN_SCOPES[permissionClass])
              .filter((scope) => !granted.has(scope))
          ),
        ]
      : [];
    throw new ForbiddenError(
      'The caller lacks a permission this admin operation needs',
      scopes.length > 0 ? { requiredScope: scopes } : {}
    );
  }
  const body = input.body as ApplyBody;
  const { plan } = await planIdJagSubjectImport(
    request.server,
    caller.targetRealm.id,
    body.links,
    request.adminPipeline?.transaction
  );
  if (plan.digest !== body.planDigest) {
    throw new PlanChangedError(
      'the plan of the links differs from the one the request names (planDigest): plan the import again and review what changed'
    );
  }
  if (plan.changes.length === 0) {
    throw new UnprocessableContentError(
      [{ pointer: '/links', message: 'links nothing new' }],
      NOTHING_TO_APPLY_MESSAGE
    );
  }
  return plan;
}

/** What an approver of an import is shown: the plan, and every link it makes, whole. */
function renderApply(input: RenderInput): RenderedOperation {
  const plan = input.state as IdJagSubjectImportPlan | undefined;
  if (plan === undefined)
    throw new Error('An import renders from the plan its state holds');
  const count = plan.changes.length;
  return {
    title: `Link ${count} enterprise ${count === 1 ? 'subject' : 'subjects'} to accounts of realm ${plan.realmId}`,
    fields: importApprovalFields(plan),
  };
}

const NOT_AN_ADMIN =
  " It refuses a service account's account and an account that holds a live admin grant: an admin's credentials change through `admins.credentials.update` (#521).";

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const ID_JAG_SUBJECT_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: ID_JAG_SUBJECT_OPERATION_IDS.create,
      class: 'security',
      changes: 'user',
      effects: ['credential-path'],
      permissions: ['users.security'],
      description: `Link an enterprise ID-JAG subject to an account, the one link an admin may make (ADR-011 gate 14): an ID-JAG its issuer signs for it is redeemed for a token whose subject is the account. It refuses an issuer ID_JAG_TRUSTED_ISSUERS does not list and a subject another account holds, and reads no address and no assertion; the account is told.${NOT_AN_ADMIN}`,
      loadState: loadLinkState as AdminOperationDefinition['loadState'],
      stateVersion: (state: unknown) =>
        accountStateVersion((state as IdJagLinkState).account),
      render: renderLink,
    },
    {
      id: ID_JAG_SUBJECT_OPERATION_IDS.delete,
      class: 'security',
      changes: 'user',
      effects: ['credential-path'],
      permissions: ['users.security'],
      description: `Unlink an enterprise ID-JAG subject from an account, whatever its issuer, one the allowlist no longer holds included: an ID-JAG for it is refused from then on; the account is told.${NOT_AN_ADMIN}`,
      loadState: (request: FastifyRequest, input: ClassifyInput) =>
        loadCredentialState(request, input, holdsLink),
      stateVersion: (state: unknown) =>
        accountStateVersion(state as AccountState),
      render: renderUnlink,
    },
    {
      id: ID_JAG_SUBJECT_OPERATION_IDS.planImport,
      class: 'read',
      effects: [],
      permissions: [...PLAN_PERMISSIONS],
      description:
        'Plan the import of many enterprise ID-JAG subject links as a dry run: each link it would make, those in place already, and the digest its approval binds to; it links nothing.',
    },
    {
      id: ID_JAG_SUBJECT_OPERATION_IDS.applyImport,
      class: 'security',
      changes: 'realm',
      effects: ['credential-path'],
      permissions: [...APPLY_PERMISSIONS],
      description:
        "Apply the import of many enterprise ID-JAG subject links whose dry-run plan the request names by its digest, in one transaction, under one approval bound to the whole diff and, where the realm's mandatory set lists users.idJagSubjects.create, a second admin's; refused with 409 plan_changed when the plan moved since. Each link is refused as users.idJagSubjects.create refuses it.",
      loadState: loadApplyState as AdminOperationDefinition['loadState'],
      stateVersion: (state: unknown) =>
        (state as IdJagSubjectImportPlan).digest,
      render: renderApply,
    },
  ] as AdminOperationDefinition[]);
