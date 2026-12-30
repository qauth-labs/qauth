import { createHash } from 'node:crypto';

import { canonicalizeJson } from '@qauth-labs/fastify-plugin-db';
import {
  idJagSubjectIssuer,
  idJagSubjectType,
  PASSWORD_PROVIDER_TYPE,
  primaryIdentityKindOf,
} from '@qauth-labs/fastify-plugin-federation';
import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';

import {
  AccountAdministrationConflictError,
  type AccountAdministrationRefusal,
} from '../../helpers/account-administration-errors';
import type { RenderedField } from '../../helpers/admin-operations';
import {
  UnprocessableContentError,
  type UnprocessableField,
} from '../../helpers/api-request-errors';
import { fitsLine } from '../clients/approval-lines';
import {
  type AccountState,
  accountStateVersion,
  readAccount,
} from './accounts';

/**
 * AN ENTERPRISE ID-JAG SUBJECT'S LINK TO AN ACCOUNT, AND MANY AT ONCE (ADR-011
 * gate 14, ADR-019 Decisions 7 and 11; issue #432).
 *
 * The jwt-bearer grant turns an ID-JAG's `(iss, sub)` into an account through
 * a `user_credentials` row of type `oidc_<issuer>` whose `external_sub` is the
 * `sub`. An operator writes it: no sign-in creates one and none is found by an
 * address. One link is `users.idJagSubjects.create`; many are an import
 * (`idJagSubjects.imports.plan`, then `idJagSubjects.imports.apply`), one diff
 * whose approval binds every link of it, as ADR-019's import rule asks.
 *
 * This module holds what both read: which issuer a link may name, the plan of
 * an import and the lines its approver is shown. Kept apart from the
 * definitions and the routes; it imports no value from the registry.
 */

/** The longest `sub` a link holds: `user_credentials.external_sub`'s length. */
export const MAX_ID_JAG_SUBJECT_LENGTH = 255;

/**
 * The most links one import holds: each is one line of the approval, which
 * shows at most 50 (`admin/approvals/display.ts`), the plan's own lines
 * besides.
 */
export const MAX_IMPORT_LINKS = 40;

/**
 * A subject `sub`: no control character, which no display could show, and no
 * line or paragraph separator, which migration 0105's function refuses as one
 * (`[[:cntrl:]]` under a UTF-8 locale).
 */
export const ID_JAG_SUBJECT_PATTERN = /^[^\p{Cc}\p{Zl}\p{Zp}]+$/u;

/**
 * The issuer identifier a link stands under: an `http` or `https` URL with no
 * space or control character. What migration 0105's function writes, and
 * what tells an enterprise subject's type from an upstream provider's.
 */
const LINKABLE_ISSUER = /^https?:\/\/[^\s\p{Cc}]+$/u;

/** The repositories a link's refusal reads, with the transaction it reads in. */
type RefusalServer = Pick<FastifyInstance, 'repositories'>;
type Transaction = Parameters<
  FastifyInstance['repositories']['users']['findById']
>[2];

/**
 * Why no enterprise subject is linked to the account as it stands, beyond
 * what every credential change refuses (a service account's account, an
 * admin's), or `undefined`:
 *
 * - `invitation_open`: its mailed invitation is open. A mailed set-up link
 *   opens nothing for an account that holds any credential, and
 *   `user_invitations_redeem` refuses it, so a link would leave the person a
 *   mailed invitation that no longer works.
 * - `account_unclaimed` (#641; ADR-017 Decision 8): its password created it,
 *   and neither a mailbox proved its address nor an operator verified it.
 *   Another person's first mailbox proof ends such an account, and no factor
 *   binds to it: nor does a subject, whose assertions would yield its tokens.
 *   Read through `user_credential_proofs`, which shows the admin role no
 *   secret, by the keys `accountUnclaimed` of the sign-in engine reads.
 */
export async function linkRefusalOf(
  server: RefusalServer,
  realmId: string,
  state: AccountState,
  now: number,
  tx?: Transaction
): Promise<AccountAdministrationRefusal | undefined> {
  const invitation = state.invitation;
  if (
    invitation !== null &&
    invitation.delivery === 'mail' &&
    invitation.usedAt === null &&
    invitation.expiresAt > now
  ) {
    return 'invitation_open';
  }
  if (state.operatorVerifiedAt !== null) return undefined;
  const createdByPassword = state.credentials.some(
    (credential) =>
      credential.type === PASSWORD_PROVIDER_TYPE && credential.primary
  );
  if (!createdByPassword) return undefined;
  const proofs = await server.repositories.userCredentials.findProofsByUserId(
    realmId,
    state.userId,
    tx
  );
  const proved = proofs.every((row) => {
    switch (
      primaryIdentityKindOf({
        providerType: row.providerType,
        credentialData: row.proofData,
      })
    ) {
      case 'password':
        return row.proofData.email_verified === true;
      case 'upstream':
        return row.proofData.verified === true;
      default:
        return true;
    }
  });
  return proved ? undefined : 'account_unclaimed';
}

/** Why an issuer is refused, as a 422 says it. */
export type IssuerRefusal = 'not_listed' | 'not_a_url';

/**
 * The canonical identifier a link of `issuer`'s subjects stands under, the one
 * the jwt-bearer grant looks the subject up by, or why it is refused: an
 * issuer `ID_JAG_TRUSTED_ISSUERS` does not list (whether `ID_JAG_ENABLED` is
 * on or not), and a listed one that is no `http` or `https` URL, which no
 * assertion's `iss` the grant accepts could match a link of anyway.
 */
export async function linkableIssuer(
  issuer: string
): Promise<{ readonly issuer: string } | { readonly refusal: IssuerRefusal }> {
  // Imported here, not with the module: the operation registry imports it,
  // and the environment is read and checked at import.
  const { listedIdJagIssuer } =
    await import('../../helpers/id-jag-issuer-keys');
  const listed = listedIdJagIssuer(issuer);
  if (listed === undefined) return { refusal: 'not_listed' };
  if (!LINKABLE_ISSUER.test(listed)) return { refusal: 'not_a_url' };
  return { issuer: listed };
}

/** What a 422 says of an issuer a link may not name. */
export const ISSUER_REFUSALS: Readonly<Record<IssuerRefusal, string>> =
  Object.freeze({
    not_listed:
      'names an issuer that ID_JAG_TRUSTED_ISSUERS does not list: an enterprise subject is linked only for an issuer the server trusts',
    not_a_url:
      'names an issuer that is not an http or https URL: the issuer identifier of an ID-JAG is one',
  });

/** The message of an import the plan refuses. */
export const IMPORT_REFUSED_MESSAGE =
  'The import cannot be made as it stands: each error names the link at fault.';

/** The message of an apply whose links are in place already. */
export const NOTHING_TO_APPLY_MESSAGE =
  'Every link of the import is in place already: there is nothing to apply.';

/** One link a request names: the account, and the subject at its issuer. */
export interface IdJagSubjectLinkInput {
  readonly userId: string;
  readonly issuer: string;
  readonly subject: string;
}

/** One link of a plan: its issuer the canonical identifier. */
export interface PlannedLink {
  readonly userId: string;
  readonly issuer: string;
  readonly subject: string;
}

/** The plan of an import: what it links, and what is linked already. */
export interface IdJagSubjectImportPlan {
  readonly realmId: string;
  /**
   * The SHA-256 digest, base64url, of the realm, the links it makes and the
   * version of each account it links: what the apply names and its approval
   * binds to.
   */
  readonly digest: string;
  /** The links the import makes, by account, then issuer, then subject. */
  readonly changes: readonly PlannedLink[];
  /** The links the realm holds already, as the request lists them. */
  readonly unchanged: readonly (PlannedLink & {
    readonly credentialId: string;
  })[];
}

/** A plan, and the accounts it links as they stood when it was made. */
export interface PlannedImport {
  readonly plan: IdJagSubjectImportPlan;
  readonly accounts: ReadonlyMap<string, AccountState>;
}

type PlanServer = Pick<FastifyInstance, 'repositories'>;

/** Strings in UTF-16 code unit order. */
const byCodeUnit = (a: string, b: string): number =>
  a < b ? -1 : a > b ? 1 : 0;

/** The key of a subject at its issuer: the pair that maps to one account at most. */
const pairKey = (issuer: string, subject: string): string =>
  JSON.stringify([issuer, subject]);

/** What an approver is shown of one link: whose, and which subject at which issuer, whole. */
export function linkLine(link: PlannedLink): string {
  return `account ${link.userId}: issuer ${JSON.stringify(link.issuer)}, subject ${JSON.stringify(link.subject)}`;
}

/**
 * The plan of linking `links` in the realm, read in `tx` when given: each
 * account read and refused as a single link refuses it, each pair checked
 * against the realm's links.
 *
 * @throws UnprocessableContentError (422) naming each link at fault, by its
 *   JSON Pointer into the request (`/links/<n>`): an issuer it may not name,
 *   a subject listed twice, an account the realm does not hold, a service
 *   account's or an admin's account, a pair another account holds, and a
 *   link too long to show an approver in full
 */
export async function planIdJagSubjectImport(
  server: PlanServer,
  realmId: string,
  links: readonly IdJagSubjectLinkInput[],
  tx?: Transaction
): Promise<PlannedImport> {
  const problems: UnprocessableField[] = [];
  const entries: { readonly index: number; readonly link: PlannedLink }[] = [];
  const firstOf = new Map<string, number>();
  for (const [index, link] of links.entries()) {
    const linkable = await linkableIssuer(link.issuer);
    if ('refusal' in linkable) {
      problems.push({
        pointer: `/links/${index}/issuer`,
        message: ISSUER_REFUSALS[linkable.refusal],
      });
      continue;
    }
    const key = pairKey(linkable.issuer, link.subject);
    const first = firstOf.get(key);
    if (first !== undefined) {
      problems.push({
        pointer: `/links/${index}`,
        message: `links the same subject of the same issuer as /links/${first}: a subject maps to one account at most`,
      });
      continue;
    }
    firstOf.set(key, index);
    entries.push({
      index,
      link: {
        userId: link.userId,
        issuer: linkable.issuer,
        subject: link.subject,
      },
    });
  }

  // Each account once, in id order: the order the apply locks them in.
  const accounts = new Map<string, AccountState | undefined>();
  const refusals = new Map<string, AccountAdministrationRefusal>();
  const now = Date.now();
  for (const userId of [
    ...new Set(entries.map(({ link }) => link.userId)),
  ].sort(byCodeUnit)) {
    let state: AccountState;
    try {
      state = (await readAccount(server, realmId, userId, tx)).state;
    } catch (error) {
      if (!(error instanceof NotFoundError)) throw error;
      accounts.set(userId, undefined);
      continue;
    }
    accounts.set(userId, state);
    if (state.serviceAccount || state.administrator) continue;
    const refusal = await linkRefusalOf(server, realmId, state, now, tx);
    if (refusal !== undefined) refusals.set(userId, refusal);
  }

  const held = new Map(
    (
      await server.repositories.userCredentials.findIdJagSubjectLinks(
        realmId,
        entries.map(({ link }) => ({
          providerType: idJagSubjectType(link.issuer),
          externalSub: link.subject,
        })),
        tx
      )
    ).map((row) => [
      pairKey(
        idJagSubjectIssuer(row.providerType) ?? row.providerType,
        row.externalSub
      ),
      row,
    ])
  );

  const changes: PlannedLink[] = [];
  const unchanged: (PlannedLink & { readonly credentialId: string })[] = [];
  for (const { index, link } of entries) {
    const state = accounts.get(link.userId);
    if (state === undefined) {
      problems.push({
        pointer: `/links/${index}/userId`,
        message: 'names no account of the realm',
      });
      continue;
    }
    if (state.serviceAccount) {
      problems.push({
        pointer: `/links/${index}/userId`,
        message:
          "names a service account's account, which no enterprise subject is linked to: it is managed through its own path",
      });
      continue;
    }
    if (state.administrator) {
      problems.push({
        pointer: `/links/${index}/userId`,
        message:
          "names an account that holds an admin grant: an admin's credentials change through admins.credentials.update",
      });
      continue;
    }
    const refusal = refusals.get(link.userId);
    if (refusal !== undefined) {
      problems.push({
        pointer: `/links/${index}/userId`,
        message: new AccountAdministrationConflictError(refusal).message,
      });
      continue;
    }
    const row = held.get(pairKey(link.issuer, link.subject));
    if (row !== undefined && row.userId !== link.userId) {
      problems.push({
        pointer: `/links/${index}`,
        message: `links a subject that account ${row.userId} holds already: unlink it there first`,
      });
      continue;
    }
    if (row !== undefined) {
      unchanged.push({ ...link, credentialId: row.id });
      continue;
    }
    if (!fitsLine(linkLine(link))) {
      problems.push({
        pointer: `/links/${index}`,
        message:
          'holds a value too long to show an approver in full: an approval shows every link whole',
      });
      continue;
    }
    changes.push(link);
  }
  if (problems.length > 0)
    throw new UnprocessableContentError(problems, IMPORT_REFUSED_MESSAGE);

  changes.sort(
    (a, b) =>
      byCodeUnit(a.userId, b.userId) ||
      byCodeUnit(a.issuer, b.issuer) ||
      byCodeUnit(a.subject, b.subject)
  );
  const linked = new Map<string, AccountState>();
  for (const { userId } of changes) {
    const state = accounts.get(userId);
    if (state !== undefined) linked.set(userId, state);
  }
  const versions = Object.fromEntries(
    [...linked].map(([userId, state]) => [userId, accountStateVersion(state)])
  );
  const digest = createHash('sha256')
    .update(canonicalizeJson({ realmId, changes, accounts: versions }), 'utf8')
    .digest('base64url');
  return { plan: { realmId, digest, changes, unchanged }, accounts: linked };
}

/** What a link does, as its approver is told. */
export const LINK_EFFECT =
  "An ID-JAG this issuer signs for this subject is redeemed, through the jwt-bearer grant, for a token whose subject is the account, by a client the ID-JAG names. Nobody signs in with it, and the account's sessions stay. The account is told at its contact address.";

/** The lines an approver of an import is shown: the plan, then each link whole. */
export function importApprovalFields(
  plan: IdJagSubjectImportPlan
): RenderedField[] {
  const count = plan.changes.length;
  return [
    { label: 'plan', value: `Digest: ${plan.digest}` },
    {
      label: 'plan',
      value: `${count} ${count === 1 ? 'link' : 'links'} to make; ${plan.unchanged.length} of the request in place already, not shown`,
    },
    { label: 'effect', value: `Each link: ${LINK_EFFECT}` },
    ...plan.changes.map((link): RenderedField => ({
      label: 'link',
      value: linkLine(link),
    })),
  ];
}
