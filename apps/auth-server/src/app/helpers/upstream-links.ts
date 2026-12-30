import {
  isIdJagSubjectType,
  isUpstreamCredentialData,
  UPSTREAM_ACCOUNT_LABEL_MAX_LENGTH,
  UPSTREAM_CREDENTIAL_KIND,
  upstreamCredentialDataSchema,
  WALLET_PROVIDER_TYPE,
  WEBAUTHN_PROVIDER_TYPE,
} from '@qauth-labs/fastify-plugin-federation';
import type { SignInMethod } from '@qauth-labs/fastify-plugin-sign-in-engine';
import { UniqueConstraintError } from '@qauth-labs/shared-errors';
import { DISPLAY_TEXT_PATTERN } from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { readPage } from '../api-conventions/cursor';
import type { Page } from '../api-conventions/paging';
import {
  ownerCredentialStore,
  removeAccountCredential,
} from './credential-removal';
import type { EngineMailer, MailRealm } from './engine-mail';
import { refusedLinkStep } from './interaction-outcomes';
import type { InteractionStep, UpstreamLink } from './interaction-record';
import {
  endAfterLinkedAccountRemoval,
  endLinkedCodesAndFamilies,
} from './linked-account-endings';
import { endSignInsInProgress } from './password-change-cutoff';
import type { RealmRow } from './request-realm';
import { tellAccount } from './security-notice';
import { signInMethodAllowed, signInPolicyReaderOf } from './sign-in-policy';
import { storeMappedAttributes } from './upstream-mapped-attributes';
import { holdUpstreamProviderTrust } from './upstream-provider-trust';
import { upstreamProviderCatalog } from './upstream-providers';
import { emitUserEvent, type EventTransaction } from './user-events';

/**
 * THE UPSTREAM ACCOUNT LINKS (#670; ADR-020 §3, ADR-019 Decision 7, NIST SP
 * 800-63C-4 §5.4 "an authenticated session for all linking functions").
 *
 * An upstream identity joins an existing account only once the person signed
 * in to that account, with its own factors or through another upstream
 * provider it already holds (#1080), under its MFA policy, in the browser
 * and the interaction in which the provider proved the identity:
 * {@link finishHeldUpstreamLink} calls {@link linkUpstreamIdentity} once such
 * a sign-in finished (`routes/interaction-api.ts`, or the provider's callback
 * when the provider's proof finished it). The account API removes one with
 * {@link unlinkUpstreamIdentity}, behind its fresh-authentication guard. An
 * admin never links one (ADR-019 Decision 7).
 *
 * The account is never found by an attribute: the caller names it by the
 * sign-in that just completed, and the identity by the provider's
 * `(type, sub, iss)`. No email address is read here.
 *
 * - **One account per identity.** The realm's unique index on
 *   `(realm, provider type, external sub)` makes an identity another account
 *   holds `already_linked`, also when two links race.
 * - **One identity per provider and account.** An account that already holds
 *   an identity of the provider is refused with `provider_linked`.
 * - **The last way in.** An unlink that would leave the account with no
 *   credential to sign in with (a password, a passkey, an upstream identity,
 *   a wallet) is refused with `last_credential`. An authenticator app is a
 *   second factor, never a way in on its own; a marked credential, the
 *   identity of a provider switched off (#844), and a credential of a method
 *   the realm does not allow (#1504) sign in with none.
 *
 * - **The provider it was proved by.** An identity joins no account once the
 *   provider changed what it trusts, or was deleted, since it proved it
 *   (#714, `upstream-provider-trust.ts`): that is `account_unavailable`, as
 *   when the realm turned upstream sign-in off meanwhile.
 *
 * Each change locks the user's row, so a link, an unlink and its
 * last-credential check of one account never interleave, and its event
 * (`user.upstream_linked`, `user.upstream_unlinked`) commits with it; a
 * refused link is recorded as `user.upstream_link_failed`. The owner is
 * told by email, at the account's contact address, after the commit; an
 * account with none has the security log alone.
 *
 * A link stores the credential alone, `verified: true`: the account was
 * proved by its own sign-in, so the identity neither adds nor removes its
 * verification, and none of the provider's own attributes is stored as the
 * account's, so no claim of the provider changes what the account's tokens
 * say. The credential keeps what the person knows the identity by
 * ({@link upstreamAccountLabel}, #1507), for the account's own list alone. What the
 * provider's claim mappers gave (#713) is written once the identity attached,
 * as at any sign-in through the provider: under its type and never verified,
 * which no token reads. An unlink leaves the attributes the provider gave.
 */

/** An upstream identity a provider proved: its provider's type, subject and issuer. */
export interface UpstreamIdentity {
  /** The provider's AuthMethod type (`oidc_corp`), the credential's `provider_type`. */
  readonly provider: string;
  /** The provider's subject, the credential's `external_sub`. */
  readonly externalSub: string;
  /** The issuer that named the subject. */
  readonly iss: string;
  /** What the provider trusted when it proved the identity (#714). */
  readonly trust?: string | undefined;
  /** What the person knows it by ({@link upstreamAccountLabel}), when the provider said. */
  readonly label?: string;
  /** Whether the label is an email address the provider verified ({@link labelsVerifiedAddress}). */
  readonly labelVerified?: boolean;
}

/** The attributes a label is taken from, the first that has one: what tells two accounts at a provider apart. */
const LABEL_ATTRIBUTES = ['email', 'preferred_username', 'name'] as const;

/** A label the account API can show: the contract's display text. */
const DISPLAY_TEXT = new RegExp(DISPLAY_TEXT_PATTERN, 'u');

/**
 * What the person knows an identity by, from the attributes its provider gave
 * with it (#1507): its email address, else its user name, else its name, so
 * the account's list of linked accounts says which account at the provider
 * each is. Nothing when none of them can be shown as text. Never the
 * subject, which means nothing to a person.
 */
export function upstreamAccountLabel(
  attributes: readonly {
    readonly attrKey: string;
    readonly attrValue: string;
  }[]
): { readonly label?: string } {
  for (const key of LABEL_ATTRIBUTES) {
    const value = attributes
      .find((attribute) => attribute.attrKey === key)
      ?.attrValue.trim();
    if (
      value !== undefined &&
      value.length <= UPSTREAM_ACCOUNT_LABEL_MAX_LENGTH &&
      DISPLAY_TEXT.test(value)
    ) {
      return { label: value };
    }
  }
  return {};
}

/**
 * Whether the label {@link upstreamAccountLabel} takes from `attributes` is an
 * email address the provider verified. A user name or a name never is,
 * whatever it looks like: the person chose it.
 */
export function labelsVerifiedAddress(
  attributes: readonly {
    readonly attrKey: string;
    readonly attrValue: string;
    readonly verified: boolean;
  }[]
): boolean {
  const email = attributes.find((attribute) => attribute.attrKey === 'email');
  return (
    email?.verified === true &&
    upstreamAccountLabel(attributes).label === email.attrValue.trim()
  );
}

/** What stands in a shortened label for what it leaves out, whatever its length. */
const LEFT_OUT = '…';

/**
 * The domain of an email address, from its `@`: dotted labels of letters,
 * digits and hyphens. Nothing else after an `@` is shown, no sentence and no
 * link.
 */
const ADDRESS_DOMAIN = /^[^@\s]+(@[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)+)$/u;

/**
 * A label ({@link upstreamAccountLabel}) as the link's page and its notice
 * show it: an email address the provider verified (`verified`) keeps its
 * domain (`a…@gmail.com`), anything else its first character alone. The person sees which account at the provider it is,
 * and nobody else learns the address. Nothing for no label, or for one whose
 * short form cannot be shown as text.
 */
export function shortenedAccount(
  label: string | undefined,
  verified: boolean
): { readonly account?: string } {
  if (label === undefined) return {};
  const first = Array.from(label)[0] ?? '';
  const domain = verified ? (ADDRESS_DOMAIN.exec(label)?.[1] ?? '') : '';
  const account = `${first}${LEFT_OUT}${domain}`;
  return account.length <= UPSTREAM_ACCOUNT_LABEL_MAX_LENGTH &&
    DISPLAY_TEXT.test(account)
    ? { account }
    : {};
}

/** Why a link was refused, as `user.upstream_link_failed` records it. */
export type UpstreamLinkRefusal =
  | 'already_linked'
  | 'provider_linked'
  | 'account_unavailable';

/** What {@link linkUpstreamIdentity} did. */
export type LinkUpstreamResult =
  /**
   * The identity belongs to the account now: `created` when this call linked
   * it, `false` when the account already held it (a finish that ran twice).
   */
  | {
      readonly kind: 'linked';
      readonly credentialId: string;
      readonly created: boolean;
    }
  | { readonly kind: 'refused'; readonly reason: UpstreamLinkRefusal };

/** What {@link linkUpstreamIdentity} and {@link unlinkUpstreamIdentity} need of the server. */
export type UpstreamLinkServer = Pick<
  FastifyInstance,
  'db' | 'repositories' | 'log' | 'signInPolicy' | 'metrics'
> &
  Parameters<typeof upstreamProviderCatalog>[0];

/** The input of {@link linkUpstreamIdentity}. */
export interface LinkUpstreamInput {
  readonly realm: MailRealm & Pick<RealmRow, 'id'>;
  /** The account the person just signed in to, in the interaction the provider proved the identity in. */
  readonly userId: string;
  readonly identity: UpstreamIdentity;
  /** The provider's name as the operator set it, for the notice. */
  readonly providerName: string;
  /** The `client_id` the interaction is for, for the events; `null` when it cannot be carried. */
  readonly clientId: string | null;
  readonly mailer: EngineMailer;
}

/**
 * Link `identity` to the account `userId` (#670). The caller has checked that
 * the person signed in to that account with its own factors, in the
 * interaction and the browser the provider proved the identity in; this
 * checks the account is still there and enabled, the identity free, and the
 * account without another identity of the provider, then writes the
 * credential and its event in one transaction and tells the owner.
 */
export async function linkUpstreamIdentity(
  fastify: UpstreamLinkServer,
  request: FastifyRequest,
  input: LinkUpstreamInput
): Promise<LinkUpstreamResult> {
  const { repositories } = fastify;
  const { realm, userId, identity } = input;
  const refused = (reason: UpstreamLinkRefusal) =>
    ({ kind: 'refused', reason }) as const;
  let result: LinkUpstreamResult;
  try {
    result = await fastify.db.transaction(
      async (tx): Promise<LinkUpstreamResult> => {
        // Before the user's row: an admin's change of the provider takes the
        // same lock first (#714).
        if (
          !(await holdUpstreamProviderTrust(
            fastify,
            realm.id,
            identity.provider,
            identity.trust,
            tx
          ))
        ) {
          return refused('account_unavailable');
        }
        if (
          !(await repositories.userCredentials.lockUser(realm.id, userId, tx))
        ) {
          return refused('account_unavailable');
        }
        const user = await repositories.users.findById(realm.id, userId, tx);
        // The sign-in that just finished proved the account after any earlier
        // disablement: only one disabled since refuses the link.
        if (user === undefined || !user.enabled) {
          return refused('account_unavailable');
        }
        // The realm turned upstream sign-in off during the sign-in (#1504): the
        // account takes no upstream identity.
        if (!(await signInMethodAllowed(fastify, realm.id, 'upstream', tx))) {
          return refused('account_unavailable');
        }
        const held = await repositories.userCredentials.findByRealmProviderSub(
          realm.id,
          identity.provider,
          identity.externalSub,
          tx
        );
        if (held !== undefined) {
          return held.userId === userId
            ? { kind: 'linked', credentialId: held.id, created: false }
            : refused('already_linked');
        }
        const sameProvider =
          await repositories.userCredentials.findAllByUserIdAndType(
            userId,
            identity.provider,
            tx
          );
        if (sameProvider.length > 0) return refused('provider_linked');
        const credential = await repositories.userCredentials.create(
          {
            userId,
            realmId: realm.id,
            providerType: identity.provider,
            externalSub: identity.externalSub,
            credentialData: {
              kind: UPSTREAM_CREDENTIAL_KIND,
              iss: identity.iss,
              verified: true,
              ...(identity.label === undefined
                ? {}
                : { label: identity.label }),
            },
          },
          tx
        );
        await emitUserEvent(
          request,
          'urn:qauth:event:user.upstream_linked:v1-rc.0',
          { provider: identity.provider, credentialId: credential.id },
          {
            tx,
            realmId: realm.id,
            userId,
            clientId: input.clientId,
            actor: 'user',
          }
        );
        return { kind: 'linked', credentialId: credential.id, created: true };
      }
    );
  } catch (error) {
    // Another account took the identity between the read and the insert.
    if (!(error instanceof UniqueConstraintError)) throw error;
    result = refused('already_linked');
  }
  if (result.kind === 'refused') {
    await emitUserEvent(
      request,
      'urn:qauth:event:user.upstream_link_failed:v1-rc.0',
      { provider: identity.provider, reason: result.reason },
      { realmId: realm.id, userId, clientId: input.clientId, actor: 'user' }
    );
    return result;
  }
  if (result.created) {
    await tellAccount(fastify, input.mailer, realm, userId, {
      template: 'upstream_linked',
      providerName: input.providerName,
      ...shortenedAccount(identity.label, identity.labelVerified === true),
    });
  }
  return result;
}

/** What {@link finishHeldUpstreamLink} did. */
export type HeldUpstreamLinkOutcome =
  /** The interaction held no identity to attach: no link, or one whose provider proved nobody yet. */
  | { readonly kind: 'none' }
  /** The identity belongs to the account the sign-in proved. */
  | { readonly kind: 'linked' }
  /**
   * The link was refused and recorded: the person sees `step`, the
   * `upstream_link` step with the reason (#1081), as the first step of the
   * request's next interaction (`continueAtStep`).
   */
  | { readonly kind: 'refused'; readonly step: InteractionStep };

/** The input of {@link finishHeldUpstreamLink}. */
export interface HeldUpstreamLinkInput {
  readonly realm: RealmRow;
  /** The upstream link the finished interaction holds, if any. */
  readonly link: UpstreamLink | undefined;
  /** Who the interaction's sign-in proved, and whether it was a registration. */
  readonly transaction: {
    readonly userId?: string;
    readonly registered?: boolean;
  };
  /** The `client_id` the interaction is for, for the events; `null` when it cannot be carried. */
  readonly clientId: string | null;
  readonly mailer: EngineMailer;
}

/**
 * Attach the upstream identity a finished interaction holds (#670) to the
 * account its sign-in proved, in that interaction and its browser: by the
 * account's own factors, or through another upstream provider the account
 * already holds (#1080). The Interaction API and the providers' callback
 * both finish such a sign-in, the latter when the provider's proof completes
 * it. A link whose provider proved nobody yet (`requested`) holds no
 * identity, and nothing is attached. A held identity after anything but a
 * sign-in is a record no server writes: thrown, before anything is linked.
 */
export async function finishHeldUpstreamLink(
  fastify: UpstreamLinkServer & Pick<FastifyInstance, 'policyStore'>,
  request: FastifyRequest,
  input: HeldUpstreamLinkInput
): Promise<HeldUpstreamLinkOutcome> {
  const { link, transaction, realm } = input;
  if (link === undefined || link.state === 'requested') return { kind: 'none' };
  if (
    link.state !== 'signing_in' ||
    transaction.userId === undefined ||
    transaction.registered === true
  ) {
    throw new Error(
      'an interaction finished with a link it never signed in for'
    );
  }
  const linked = await linkUpstreamIdentity(fastify, request, {
    realm,
    userId: transaction.userId,
    identity: {
      provider: link.provider,
      externalSub: link.externalSub,
      iss: link.iss,
      trust: link.trust,
      ...(link.label === undefined ? {} : { label: link.label }),
      ...(link.labelVerified === true ? { labelVerified: true } : {}),
    },
    providerName: link.name,
    clientId: input.clientId,
    mailer: input.mailer,
  });
  if (linked.kind === 'linked') {
    await storeMappedAttributes(
      fastify,
      request.log,
      { realmId: realm.id, userId: transaction.userId, type: link.provider },
      link.mapped ?? []
    );
    return { kind: 'linked' };
  }
  return {
    kind: 'refused',
    step: refusedLinkStep(
      { provider: link.provider, name: link.name },
      linked.reason
    ),
  };
}

/** What {@link unlinkUpstreamIdentity} did. */
export type UnlinkUpstreamResult =
  | { readonly kind: 'unlinked' }
  /** No upstream identity of the account has that id: another account's reads the same. */
  | { readonly kind: 'not_found' }
  /** The identity is the account's last way to sign in. */
  | { readonly kind: 'last_credential' };

/** The input of {@link unlinkUpstreamIdentity}. */
export interface UnlinkUpstreamInput {
  readonly realm: MailRealm & Pick<RealmRow, 'id'>;
  /** The token's user, whose fresh sign-in the account API's guard checked. */
  readonly userId: string;
  /** The linked account's id: the credential's. */
  readonly credentialId: string;
  /** The browser session the removal was made in, which stays signed in. */
  readonly exceptSid?: string;
  readonly mailer: EngineMailer;
}

/**
 * Whether a credential lets the account sign in on its own: anything but an
 * authenticator app, which is a second factor (ADR-017 Decision 8), and an
 * enterprise ID-JAG subject's link.
 */
function signsIn(credential: { readonly providerType: string }): boolean {
  // The link (#432) only lets the jwt-bearer grant resolve the account:
  // nobody signs in with it, so it keeps no upstream identity from being
  // the last way in.
  return (
    credential.providerType !== 'totp' &&
    !isIdJagSubjectType(credential.providerType)
  );
}

/** A credential, as far as {@link signsInNow} reads it. */
export interface WayInCandidate {
  readonly providerType: string;
  readonly credentialData?: unknown;
  /**
   * Whether it is an upstream identity, when the caller read that and not
   * its `credential_data` (the admin role reads no `credential_data`, #1323).
   */
  readonly upstream?: boolean;
  /** The failure ladder's mark, or a rebind's (#655). */
  readonly disabledAt?: number | null;
}

/** Whether a candidate is an upstream identity: its own mark, or its data's kind. */
function isUpstreamCandidate(credential: WayInCandidate): boolean {
  return (
    credential.upstream ?? isUpstreamCredentialData(credential.credentialData)
  );
}

/** The sign-in method a candidate signs in with, as the realm's policy names it (#1504). */
function methodOfCandidate(credential: WayInCandidate): SignInMethod {
  if (isUpstreamCandidate(credential)) return 'upstream';
  switch (credential.providerType) {
    case WEBAUTHN_PROVIDER_TYPE:
      return 'passkey';
    case WALLET_PROVIDER_TYPE:
      return 'wallet';
    default:
      return 'password';
  }
}

/**
 * Whether one of `credentials` still signs the account in on its own: an
 * unmarked credential that is no authenticator app, of a method the realm
 * allows (#1504) and, for an upstream identity, one whose provider the realm
 * has on. A credential the failure ladder or a rebind marked signs in with
 * nothing until a reset or a new set-up, nor does one of a method the realm
 * turned off, nor the identity of a provider switched off (#844), so none is
 * a way in a removal may leave the account with. A provider is read only when
 * nothing else signs in. `tx` is the caller's transaction, which the policy
 * is read in.
 */
export async function signsInNow(
  fastify: UpstreamLinkServer,
  realmId: string,
  credentials: readonly WayInCandidate[],
  tx?: EventTransaction
): Promise<boolean> {
  const unmarked = credentials.filter(
    (credential) =>
      signsIn(credential) &&
      (credential.disabledAt === null || credential.disabledAt === undefined)
  );
  if (unmarked.length === 0) return false;
  const { methods } = await signInPolicyReaderOf(fastify).ofRealm(realmId, tx);
  const live = unmarked.filter((credential) =>
    methods.includes(methodOfCandidate(credential))
  );
  if (live.some((credential) => !isUpstreamCandidate(credential))) return true;
  const catalog = upstreamProviderCatalog(fastify);
  for (const credential of live) {
    if (
      (await catalog.describe(realmId, credential.providerType)) !== undefined
    )
      return true;
  }
  return false;
}

/**
 * Remove the upstream identity `credentialId` from the account `userId`
 * (#670). Its caller, the account API, has checked a fresh sign-in and
 * refused an act-chain token. Under the user's row lock: an identity of
 * another account, or a credential that is no upstream identity, is
 * `not_found`; one that is the account's last way to sign in is
 * `last_credential`. The delete and its event commit together. What the
 * sign-ins through the identity opened ends with it
 * (`linked-account-endings.ts`), then the owner is told.
 */
export async function unlinkUpstreamIdentity(
  fastify: FastifyInstance,
  request: FastifyRequest,
  input: UnlinkUpstreamInput
): Promise<UnlinkUpstreamResult> {
  const { realm, userId, credentialId } = input;
  const account = { realmId: realm.id, userId };
  // The removal of `credential-removal`, the admin API's too (#1323), with
  // the owner's refusal of the last way in: an upstream identity is no
  // second factor.
  const outcome = await fastify.db.transaction(async (tx) => {
    const removal = await removeAccountCredential(
      fastify,
      request,
      tx,
      account,
      ownerCredentialStore(fastify, account, tx),
      { type: 'upstream', id: credentialId },
      { lastWayIn: true, secondFactorRequired: false, event: { actor: 'user' } }
    );
    if (removal.kind === 'removed') {
      const upstream = removal.credential.providerType;
      await endLinkedCodesAndFamilies(fastify, { ...account, upstream }, tx);
      // Last, under the account's lock: a sign-in that waits for it to bind a
      // factor finds the cutoff.
      await endSignInsInProgress(fastify, account.realmId, account.userId);
    }
    return removal;
  });
  if (outcome.kind === 'second_factor_required') {
    throw new Error(
      'the removal of an upstream identity refused it as a second factor'
    );
  }
  if (outcome.kind !== 'removed') return outcome;
  const providerType = outcome.credential.providerType;
  await endAfterLinkedAccountRemoval(
    fastify,
    { ...account, upstream: providerType },
    input.exceptSid
  );
  const provider = await upstreamProviderCatalog(fastify).describe(
    realm.id,
    providerType
  );
  await tellAccount(fastify, input.mailer, realm, userId, {
    template: 'upstream_unlinked',
    // A provider switched off since keeps its type as its name.
    providerName: provider?.entry.name ?? providerType,
  });
  return { kind: 'unlinked' };
}

/** One linked upstream account, as the account API lists it. */
export interface LinkedAccount {
  readonly id: string;
  readonly provider: string;
  /** The provider's name, while the realm has it on. */
  readonly providerName?: string;
  /** What the person knows the identity by, when its credential keeps it. */
  readonly label?: string;
  readonly createdAt: number;
}

/**
 * One page of the upstream identities of `userId` (#670), newest first, by
 * when each was linked and then by id. An account holds one per provider,
 * so the list is read whole and paged here.
 */
export async function pageLinkedAccounts(
  fastify: UpstreamLinkServer,
  realmId: string,
  userId: string,
  page: {
    readonly list: string;
    readonly limit: number;
    readonly cursor: string | undefined;
  }
): Promise<Page<LinkedAccount>> {
  const catalog = upstreamProviderCatalog(fastify);
  const rows = (
    await fastify.repositories.userCredentials.findAllByUserId(userId)
  )
    .filter(
      (credential) =>
        credential.realmId === realmId &&
        isUpstreamCredentialData(credential.credentialData)
    )
    .sort(
      (a, b) =>
        b.createdAt - a.createdAt || (a.id < b.id ? 1 : a.id > b.id ? -1 : 0)
    );
  return readPage<(typeof rows)[number], LinkedAccount>(
    {
      list: page.list,
      limit: page.limit,
      cursor: page.cursor,
      position: (row) => ({ at: row.createdAt, id: row.id }),
      item: async (row): Promise<LinkedAccount> => {
        const provider = await catalog.describe(realmId, row.providerType);
        const data = upstreamCredentialDataSchema.safeParse(row.credentialData);
        return {
          id: row.id,
          provider: row.providerType,
          ...(provider === undefined
            ? {}
            : { providerName: provider.entry.name }),
          ...(data.data?.label === undefined ? {} : { label: data.data.label }),
          createdAt: row.createdAt,
        };
      },
    },
    async ({ limit, after }) =>
      rows
        .filter(
          (row) =>
            after === undefined ||
            row.createdAt < after.at ||
            (row.createdAt === after.at && row.id < after.id)
        )
        .slice(0, limit)
  );
}
