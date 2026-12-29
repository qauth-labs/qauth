import { randomBytes } from 'node:crypto';

import {
  buildPasswordCredentialData,
  createPasskeyProvider,
  EMAIL_ATTR_KEY,
  generateWebAuthnUserHandle,
  PASSWORD_PROVIDER_TYPE,
  SELF_REPORTED_SOURCE,
  WEBAUTHN_PROVIDER_TYPE,
  webauthnCredentialDataSchema,
  type WebAuthnEnrolment,
  type WebAuthnProvider,
  WebAuthnRejection,
} from '@qauth-labs/fastify-plugin-federation';
import {
  checkNewPassword,
  createRepositoryAccountDirectory,
  type NewPasswordPorts,
  type PasswordUpdates,
  readPasswordMinLength,
  type RepositoryAccountResets,
  resetOwesFactorBeyondPassword,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import {
  BadRequestError,
  extractConstraintName,
  pgErrorCodeOf,
  UniqueConstraintError,
} from '@qauth-labs/shared-errors';
import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import {
  PASSWORD_MAX_LENGTH,
  type PasswordRejectionReason,
  resolveRpId,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import type { EngineMailer } from './engine-mail';
import {
  type InteractionDecision,
  type InteractionState,
  startAccountSetupInteraction,
} from './interaction';
import { InvalidAnswerError } from './interaction-errors';
import type {
  AccountSetupRequest,
  InteractionPersonalData,
  InteractionStep,
} from './interaction-record';
import { passkeyAuthenticatorOf } from './new-factors';
import { storePasskeyEnrolment } from './passkey-enrolment';
import {
  accountNameOf,
  createRedisWebAuthnChallenges,
  displayName,
  relyingPartyNameOf,
} from './passkey-sign-in';
import { type RealmRow, requestRealm } from './request-realm';
import { tellAccount } from './security-notice';
import { passkeysAllowed, signInMethodAllowed } from './sign-in-policy';
import { emitUserEvent, type EventTransaction } from './user-events';
import { passkeyCeremonyOrigins } from './webauthn-relying-party';

/**
 * THE SET-UP OF AN ACCOUNT AN ADMIN CREATED (#1388; ADR-019 Decision 7,
 * ADR-020 §3, ADR-017 Decision 5).
 *
 * An admin creates an account with no password and no credential, and mails
 * a one-time set-up link to its contact address (`users.create`,
 * `users.links.send`, #1322 and #1323) or copies one to hand over
 * (`users.links.copy`). The link is `/auth/pass?pass=…`, which a mailed pass
 * (#637) shares; this module serves what it opens.
 *
 * 1. Opening the link ({@link startAccountSetup}) reads the link the token
 *    names and spends nothing, so a mail scanner that opens it first leaves
 *    it working. A link that may be used starts an interaction of purpose
 *    `account_setup` at its one step, in this browser, expiring no later than
 *    the link. The step offers a password when the link holds an address,
 *    which the password signs in with, and a passkey while passkey sign-in is
 *    on. A token that is malformed, unknown, used, expired or another
 *    realm's, an account that is disabled, a mailed link of an account that
 *    holds any credential but no password (which a mailbox alone may not
 *    add to, ADR-017 Decision 8), and a link with nothing to offer start
 *    nothing, and the route answers each with the same page. Why
 *    is logged; the token never is.
 * 2. An answer ({@link decideAccountSetup}) sets one of them. A password goes
 *    through the one check of every new password, the realm's policy and its
 *    breach list (`checkNewPassword` of the sign-in engine); a passkey through
 *    the WebAuthn provider. The credential is stored and the link spent in
 *    one transaction, with the address's proof and the events: the database
 *    redeems the link once, and only while the account may still be set up
 *    through it (`user_invitations_redeem`, migration 0101). A mailed link
 *    proved the address: the password's `email_verified` and the `email`
 *    attribute are true, and no code is mailed. A copied one proves none
 *    itself, and keeps a proof the address already has.
 * 3. A link of an account that holds a password resets it: the interaction
 *    starts at the `new_password` step, with the purpose `reset`, for the
 *    address the password signs in with ({@link decideAccountSetup}). A
 *    copied link resets it in every case: whoever an admin handed it to
 *    chooses how the account signs in. A mailed link resets it only while
 *    the account holds no factor beyond the password that is not new, read
 *    as the sign-in engine's own reset reads it
 *    (`resetOwesFactorBeyondPassword`): a mailbox never stands in for a
 *    passkey or an authenticator app (ADR-017 Decision 8, ADR-019 Decision
 *    7). Otherwise the link opens the same page as any other that may not be
 *    used, and nothing is spent. The new password goes through the same
 *    check, and through the engine's reset write
 *    (`RepositoryAccountResets.resetThroughLink`), which spends the link in
 *    its transaction and ends what the old password opened as a reset does:
 *    every session, refresh family, sign-in in progress and unexchanged
 *    code; the account is told. A mailed link proves the address; a copied
 *    one leaves its proof as it was.
 * 4. A stored credential finishes the interaction, and the browser goes on to
 *    a sign-in ({@link AccountSetupResult} `set_up`), where the person signs
 *    in with what they set up: the set-up itself
 *    signs nobody in, as a mailbox proof never does (ADR-017 Decisions 5 and
 *    10). A cancel, or a link that could no longer be used when the answer
 *    came, ends on the page that says so (`accountEndUrl`) and stores
 *    nothing.
 */

/** The `account_setup` step's URN. */
export const ACCOUNT_SETUP_STEP = stepUrn('account_setup');

/** The step a reset through a link asks the new password at. */
const NEW_PASSWORD_STEP = stepUrn('new_password');

/** How a set-up ended: a credential stored, or nothing. */
export type AccountSetupResult =
  | {
      readonly kind: 'set_up';
      /** The address a password set up signs in with, to prefill the sign-in. */
      readonly loginHint?: string;
    }
  | { readonly kind: 'refused' }
  | { readonly kind: 'cancelled' };

/** Why a start was refused: logged, never answered. */
type StartRefusal =
  | 'malformed'
  | 'not_redeemable'
  | 'account'
  | 'credential'
  | 'stronger_factor'
  | 'nothing_offered';

/**
 * The longest address the sign-in's identifier step takes: the step
 * grammar's account identifier (`accountIdentifier`, 254 UTF-16 units),
 * which is also the most the set-up step's personal data holds.
 */
const SIGN_IN_IDENTIFIER_MAX_LENGTH = 254;

/** What {@link startAccountSetup} did. */
export type AccountSetupStart =
  | { readonly kind: 'started'; readonly id: string }
  | { readonly kind: 'refused' };

/** The password ports of the sign-in engine: one policy and one breach list. */
export interface AccountSetupPasswords extends NewPasswordPorts {
  readonly updates: Pick<PasswordUpdates, 'check' | 'minLength'>;
}

/** What the set-up uses beside the server. */
export interface AccountSetupDependencies {
  readonly passwords: AccountSetupPasswords;
  /** The WebAuthn provider of the passkey's ceremony; Redis-backed by default. */
  readonly provider?: WebAuthnProvider;
  /**
   * The sign-in engine's reset write, which a reset through a link answers
   * through: the interaction engines' (`InteractionEngines.linkResets`).
   * Opening a link needs none.
   */
  readonly resets?: Pick<
    RepositoryAccountResets<EventTransaction>,
    'resetThroughLink'
  >;
  /** Tells the account of the passkey a set-up added (#693). Opening a link needs none. */
  readonly mailer?: Pick<EngineMailer, 'sendUncounted'>;
}

/** The dependencies, the provider filled in. */
type SetupDependencies = Required<
  Omit<AccountSetupDependencies, 'resets' | 'mailer'>
> &
  Pick<AccountSetupDependencies, 'resets' | 'mailer'>;

/**
 * The link was spent or expired between the start and the stored credential,
 * its account was disabled, deleted or given a credential meanwhile, or its
 * address changed.
 */
class AccountSetupSpentError extends Error {
  constructor() {
    super(
      'the set-up link could no longer be used when the credential was to be stored'
    );
    this.name = 'AccountSetupSpentError';
  }
}

/**
 * Why the credential's transaction found nothing left to set up, or
 * `undefined` for an error that says nothing of the link: besides
 * {@link AccountSetupSpentError}, the trigger `user_invitations_use_once` when
 * the database's clock passed the expiry first, and the credential's foreign
 * key when the account was deleted.
 */
function spentReasonOf(error: unknown): string | undefined {
  if (error instanceof AccountSetupSpentError) return error.message;
  const code = pgErrorCodeOf(error);
  const constraint = extractConstraintName(error);
  if (code === '23514' && constraint === 'user_invitations_use_once') {
    return "the set-up link expired by the database's clock before the credential was stored";
  }
  if (
    code === '23503' &&
    constraint === 'user_credentials_user_id_users_id_fk'
  ) {
    return 'the set-up link’s account was deleted before the credential was stored';
  }
  return undefined;
}

/** The WebAuthn provider's transaction of a set-up's ceremony: the realm and the ceremony key. */
function transactionOf(realmId: string, ceremony: string): string {
  return `${realmId}:account-setup:${ceremony}`;
}

/** The realm row, read now: the RP ID lock its first passkey took may be newer than the request's. */
async function currentRealm(
  fastify: FastifyInstance,
  realmId: string
): Promise<RealmRow> {
  const realm = await fastify.repositories.realms.findById(realmId);
  if (realm === undefined)
    throw new Error('an account set-up for a realm that does not exist');
  return realm;
}

/** The set-up's WebAuthn provider, over Redis. */
export function accountSetupProvider(
  fastify: FastifyInstance
): WebAuthnProvider {
  return createPasskeyProvider(createRedisWebAuthnChallenges(fastify));
}

/** What a step of the set-up says beyond what it offers: a refused answer. */
interface StepRefusal {
  readonly error: 'password_rejected' | 'invalid_credentials';
  readonly reasons?: readonly PasswordRejectionReason[];
}

/**
 * The `account_setup` step for `held`: the password's bounds when it holds
 * an address, and a new registration ceremony when it holds one, under the
 * realm's RP ID and origin, with the account's user handle.
 */
async function setupStep(
  fastify: FastifyInstance,
  deps: SetupDependencies,
  realm: RealmRow,
  held: AccountSetupRequest,
  refusal?: StepRefusal
): Promise<{
  readonly step: InteractionStep;
  readonly personal: InteractionPersonalData;
}> {
  if (held.reset === true)
    return resetStep(deps.passwords, realm, held, refusal);
  const params: Record<string, unknown> = {};
  const personal: Record<string, unknown> = {};
  if (held.address !== undefined) {
    params['password'] = {
      min_length: await readPasswordMinLength(deps.passwords.updates, realm.id),
      max_length: PASSWORD_MAX_LENGTH,
      ...(refusal?.reasons === undefined
        ? {}
        : { reasons: [...refusal.reasons] }),
    };
    personal['identifier'] = held.address;
  }
  if (held.ceremony !== undefined && held.userHandle !== undefined) {
    // The user entity names the account by its address when the grammar's
    // display text holds it, and by its handle otherwise.
    const name = displayName(
      held.address ?? '',
      accountNameOf(held.userHandle)
    );
    const started = await deps.provider.startRegistration({
      transactionId: transactionOf(realm.id, held.ceremony),
      purpose: 'sign-in',
      rp: { id: resolveRpId(realm), name: relyingPartyNameOf(fastify, realm) },
      origins: passkeyCeremonyOrigins(realm, []),
      user: { handle: held.userHandle, name, displayName: name },
    });
    params['options'] = {
      challenge: started.challenge,
      rp: started.rp,
      pubKeyCredParams: started.pubKeyCredParams.map((param) => ({ ...param })),
      timeout: started.timeout,
      authenticatorSelection: {
        residentKey: 'required',
        userVerification: 'required',
      },
      attestation: 'none',
    };
    personal['user'] = { ...started.user };
  }
  return {
    step: {
      name: ACCOUNT_SETUP_STEP,
      params,
      alternatives: [],
      ...(refusal === undefined ? {} : { error: refusal.error }),
    },
    personal,
  };
}

/**
 * The `new_password` step of a reset through a link, with the purpose
 * `reset`: the policy's bounds and, after a refused answer, why; the address
 * the password signs in with as the personal `identifier`, for a password
 * manager.
 */
async function resetStep(
  passwords: AccountSetupPasswords,
  realm: RealmRow,
  held: AccountSetupRequest,
  refusal?: StepRefusal
): Promise<{
  readonly step: InteractionStep;
  readonly personal: InteractionPersonalData;
}> {
  return {
    step: {
      name: NEW_PASSWORD_STEP,
      params: {
        purpose: 'reset',
        min_length: await readPasswordMinLength(passwords.updates, realm.id),
        max_length: PASSWORD_MAX_LENGTH,
        ...(refusal?.reasons === undefined
          ? {}
          : { reasons: [...refusal.reasons] }),
      },
      alternatives: [],
      ...(refusal === undefined ? {} : { error: refusal.error }),
    },
    personal: held.address === undefined ? {} : { identifier: held.address },
  };
}

/**
 * Whether a mailbox may not reset the account's password: it holds a factor
 * beyond the password that is not new, which only that factor may stand in
 * for (ADR-017 Decision 8). Read through the sign-in engine's account
 * directory and its own predicate, as its reset reads it; an account the
 * directory no longer finds is reset by nothing.
 */
async function mailboxMayNotReset(
  fastify: FastifyInstance,
  realmId: string,
  userId: string
): Promise<boolean> {
  const accounts = createRepositoryAccountDirectory(
    {
      users: fastify.repositories.users,
      userCredentials: fastify.repositories.userCredentials,
      adminGrants: fastify.repositories.adminGrants,
      userRequiredActions: fastify.repositories.userRequiredActions,
    },
    fastify.log
  );
  const account = await accounts.findByUserId(realmId, userId);
  return account === null || resetOwesFactorBeyondPassword(account, Date.now());
}

/** The account's passkey user handle: the one its passkeys hold, or a new one. */
async function userHandleOf(
  fastify: FastifyInstance,
  realmId: string,
  userId: string
): Promise<string> {
  const passkeys =
    await fastify.repositories.userCredentials.findAllByUserIdAndType(
      userId,
      WEBAUTHN_PROVIDER_TYPE
    );
  for (const passkey of passkeys) {
    if (passkey.realmId !== realmId) continue;
    const data = webauthnCredentialDataSchema.safeParse(passkey.credentialData);
    if (data.success) return data.data.user_handle;
  }
  return generateWebAuthnUserHandle();
}

/**
 * Open a set-up link (step 1 of the module): an interaction at the
 * `account_setup` step, bound to this browser, expiring no later than the
 * link, or `refused` for every link that may not set anything up, alike. The
 * token is read and never spent here, and never logged.
 */
export async function startAccountSetup(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  token: unknown,
  dependencies: AccountSetupDependencies
): Promise<AccountSetupStart> {
  const refused = (reason: StartRefusal): AccountSetupStart => {
    request.log.info(
      { accountSetupRefused: reason },
      'a set-up link opened nothing'
    );
    return { kind: 'refused' };
  };
  if (typeof token !== 'string') return refused('malformed');
  const realmId = requestRealm(request).id;
  const users = fastify.repositories.users;
  const link = await users.findRedeemableSetupLink(realmId, token, Date.now());
  if (link === undefined) return refused('not_redeemable');
  const user = await users.findById(realmId, link.userId);
  if (user === undefined || !user.enabled || user.isServiceAccount)
    return refused('account');
  const credentials = (
    await fastify.repositories.userCredentials.findAllByUserId(link.userId)
  ).filter((credential) => credential.realmId === realmId);
  const open = async (
    held: AccountSetupRequest
  ): Promise<AccountSetupStart> => {
    const deps = withDefaults(fastify, dependencies);
    const realm = await currentRealm(fastify, realmId);
    const { step, personal } = await setupStep(fastify, deps, realm, held);
    const started = await startAccountSetupInteraction(request, reply, {
      request: held,
      step,
      personal,
      expiresAt: link.expiresAt,
    });
    return { kind: 'started', id: started.id };
  };

  // A link of an account that holds a password resets it (step 3 of the
  // module). A copied link always may; a mailed one only while the account
  // holds no factor beyond the password that is not new: a mailbox alone
  // does no more than a self-service reset could (ADR-019 Decision 7,
  // ADR-017 Decision 8). The answer reads it again.
  const passwords = credentials.filter(
    (credential) => credential.providerType === PASSWORD_PROVIDER_TYPE
  );
  if (passwords.length > 0) {
    const [password] = passwords;
    const signsInWith =
      passwords.length === 1 ? password?.externalSub : undefined;
    if (typeof signsInWith !== 'string' || signsInWith.length === 0)
      return refused('credential');
    if (
      link.delivery === 'mail' &&
      (await mailboxMayNotReset(fastify, realmId, link.userId))
    ) {
      return refused('stronger_factor');
    }
    // A reset sets a password, which the realm must allow (#1504).
    if (!(await signInMethodAllowed(fastify, realmId, 'password'))) {
      return refused('nothing_offered');
    }
    return open({
      linkId: link.id,
      userId: link.userId,
      delivery: link.delivery,
      address: signsInWith,
      reset: true,
    });
  }
  // A mailed link adds nothing to an account that holds any credential, for
  // the same reason. The redemption checks it again.
  if (link.delivery === 'mail' && credentials.length > 0)
    return refused('credential');

  // A password signs in with the link's address, unless another account of
  // the realm already signs in with it: then only a passkey is offered.
  let address = link.address ?? undefined;
  // Only what the realm allows is offered (#1504).
  if (
    address !== undefined &&
    !(await signInMethodAllowed(fastify, realmId, 'password'))
  ) {
    request.log.info(
      { accountSetupPassword: 'not_allowed' },
      'a set-up link offers no password: the realm does not allow password sign-in'
    );
    address = undefined;
  }
  if (address !== undefined) {
    const holder =
      await fastify.repositories.userCredentials.findByRealmProviderSub(
        realmId,
        PASSWORD_PROVIDER_TYPE,
        address
      );
    if (holder !== undefined) {
      request.log.info(
        { accountSetupPassword: 'address_taken' },
        'a set-up link offers no password: another account signs in with its address'
      );
      address = undefined;
    } else if (address.length > SIGN_IN_IDENTIFIER_MAX_LENGTH) {
      // The sign-in's identifier step takes no longer address, so a password
      // that signs in with this one could never be used.
      request.log.info(
        { accountSetupPassword: 'address_too_long' },
        'a set-up link offers no password: its address is longer than a sign-in takes'
      );
      address = undefined;
    }
  }
  const passkeys = await passkeysAllowed(fastify, realmId);
  if (address === undefined && !passkeys) return refused('nothing_offered');

  return open({
    linkId: link.id,
    userId: link.userId,
    delivery: link.delivery,
    ...(address === undefined ? {} : { address }),
    ...(passkeys
      ? {
          ceremony: randomBytes(32).toString('base64url'),
          userHandle: await userHandleOf(fastify, realmId, link.userId),
        }
      : {}),
  });
}

/** The dependencies with the Redis-backed provider when none is given. */
function withDefaults(
  fastify: FastifyInstance,
  dependencies: AccountSetupDependencies
): SetupDependencies {
  return {
    passwords: dependencies.passwords,
    provider: dependencies.provider ?? accountSetupProvider(fastify),
    ...(dependencies.resets === undefined
      ? {}
      : { resets: dependencies.resets }),
    ...(dependencies.mailer === undefined
      ? {}
      : { mailer: dependencies.mailer }),
  };
}

/** A browser's JSON registration response, or `undefined` when it is not JSON. */
function parseResponse(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}

/** The answer of an `account_setup` step, as the step grammar read it. */
export interface AccountSetupAnswer {
  readonly new_password?: string;
  readonly webauthn_response?: string;
  readonly nickname?: string;
}

/**
 * Decide an answer to the `account_setup` step (step 2 of the module): one of
 * the password and the passkey the step offers, checked, then stored with
 * the link spent, its address's proof and its events, in one transaction.
 * `answered` learns how the set-up ended, for where the browser goes.
 *
 * - A password the policy or the breach list refuses: the step again, with
 *   `password_rejected` and the reasons. A registration the provider
 *   refuses, a credential id the realm already holds, or a passkey created
 *   under another RP ID than the realm's: the step again, with
 *   `invalid_credentials` and a new ceremony. Nothing is stored and the link
 *   stays unspent.
 * - A link spent or expired since the start, an account disabled, deleted
 *   or given a credential since, or an address another account took
 *   meanwhile: the interaction finishes as `refused`, and the transaction
 *   rolls back.
 * - Otherwise the interaction finishes as `set_up`.
 *
 * @throws InvalidAnswerError for an answer that sets nothing, sets both, or
 *   sets what the step does not offer
 */
export async function decideAccountSetup(
  fastify: FastifyInstance,
  request: FastifyRequest,
  state: Extract<InteractionState, { readonly purpose: 'account_setup' }>,
  answer: AccountSetupAnswer,
  answered: (
    result: Exclude<AccountSetupResult, { readonly kind: 'cancelled' }>
  ) => void,
  dependencies: AccountSetupDependencies
): Promise<InteractionDecision> {
  const held = state.request;
  if (held.reset === true) {
    return decideReset(fastify, request, held, answer, answered, dependencies);
  }
  const password = answer.new_password;
  const response = answer.webauthn_response;
  if ((password === undefined) === (response === undefined)) {
    throw new InvalidAnswerError(
      'an account set-up sets a password or a passkey'
    );
  }
  if (password !== undefined && held.address === undefined) {
    throw new InvalidAnswerError('this account set-up offers no password');
  }
  if (response !== undefined && held.ceremony === undefined) {
    throw new InvalidAnswerError('this account set-up offers no passkey');
  }
  const deps = withDefaults(fastify, dependencies);
  const realm = await currentRealm(fastify, requestRealm(request).id);
  // The realm turned the method off since the step was shown (#1504): nothing
  // is stored, and the link, still unspent, offers what is left when it is
  // opened again.
  if (
    !(await signInMethodAllowed(
      fastify,
      realm.id,
      password === undefined ? 'passkey' : 'password'
    ))
  ) {
    request.log.info(
      { realmId: realm.id },
      'an account set-up ended: the realm no longer allows the method it answered with'
    );
    answered({ kind: 'refused' });
    return { kind: 'finished' };
  }
  const again = async (
    refusal: StepRefusal,
    reason: string
  ): Promise<InteractionDecision> => {
    request.log.info(
      { realmId: realm.id, reason },
      'an account set-up answer was refused'
    );
    // The step again offers what it was answered with, and the other method
    // while the realm still allows it (#1504).
    const other =
      password === undefined
        ? await signInMethodAllowed(fastify, realm.id, 'password')
        : await passkeysAllowed(fastify, realm.id);
    const offered: AccountSetupRequest = other
      ? held
      : password === undefined
        ? { ...held, address: undefined }
        : { ...held, ceremony: undefined };
    const next = await setupStep(fastify, deps, realm, offered, refusal);
    return { kind: 'step', step: next.step, personal: next.personal };
  };
  const finish = async (
    store: () => Promise<void>,
    result: Exclude<AccountSetupResult, { readonly kind: 'cancelled' }>
  ): Promise<InteractionDecision> => {
    try {
      await store();
    } catch (error) {
      const spent = spentReasonOf(error);
      if (spent === undefined) throw error;
      request.log.info({ realmId: realm.id }, spent);
      answered({ kind: 'refused' });
      return { kind: 'finished' };
    }
    answered(result);
    return { kind: 'finished' };
  };

  if (password !== undefined && held.address !== undefined) {
    const address = held.address;
    const verdict = await checkNewPassword(deps.passwords, {
      realmId: realm.id,
      identifier: address,
      password,
    });
    if (verdict.kind === 'rejected') {
      return again(
        { error: 'password_rejected', reasons: verdict.reasons },
        verdict.cause
      );
    }
    if (verdict.breachCheckFailed !== undefined) {
      await emitUserEvent(
        request,
        'urn:qauth:event:user.password_breach_check_failed:v1-rc.0',
        { step: ACCOUNT_SETUP_STEP, reason: verdict.breachCheckFailed },
        { realmId: realm.id, userId: held.userId, actor: 'user' }
      );
    }
    const passwordHash = await fastify.passwordHasher.hashPassword(
      verdict.password
    );
    try {
      return await finish(
        () =>
          fastify.db.transaction(async (tx) => {
            const proved = await addressProvedBy(fastify, held, address, tx);
            const credential =
              await fastify.repositories.userCredentials.create(
                {
                  realmId: realm.id,
                  userId: held.userId,
                  providerType: PASSWORD_PROVIDER_TYPE,
                  externalSub: address,
                  credentialData: {
                    ...buildPasswordCredentialData(
                      passwordHash,
                      proved,
                      verdict.normalization
                    ),
                  },
                },
                tx
              );
            await redeem(fastify, realm.id, held, credential.id, tx);
            await recordAddress(fastify, held, address, proved, tx);
            await emitUserEvent(
              request,
              'urn:qauth:event:user.account_set_up:v1-rc.0',
              {
                method: 'password',
                credentialId: credential.id,
                delivery: held.delivery,
              },
              { tx, realmId: realm.id, userId: held.userId, actor: 'user' }
            );
          }),
        { kind: 'set_up', loginHint: address }
      );
    } catch (error) {
      // Another account signs in with the address now: nothing was written,
      // and the link stays as it is. The person is told the link no longer
      // works, as for any other link that cannot set the account up.
      if (error instanceof UniqueConstraintError) {
        request.log.info(
          { realmId: realm.id },
          'another account took the set-up’s address'
        );
        answered({ kind: 'refused' });
        return { kind: 'finished' };
      }
      throw error;
    }
  }

  if (response === undefined || held.ceremony === undefined) {
    throw new InvalidAnswerError('this account set-up offers no passkey');
  }
  const { mailer } = deps;
  if (mailer === undefined)
    throw new Error('a passkey set up without the mail that tells of it');
  let verified: WebAuthnEnrolment;
  try {
    verified = await deps.provider.finishRegistration({
      transactionId: transactionOf(realm.id, held.ceremony),
      response: parseResponse(response),
      ...(answer.nickname === undefined ? {} : { nickname: answer.nickname }),
    });
  } catch (error) {
    if (!(error instanceof WebAuthnRejection)) throw error;
    return again({ error: 'invalid_credentials' }, error.reason);
  }
  try {
    return await finish(
      async () => {
        await storePasskeyEnrolment(
          {
            db: fastify.db,
            realms: fastify.repositories.realms,
            userCredentials: fastify.repositories.userCredentials,
          },
          {
            realmId: realm.id,
            userId: held.userId,
            enrolment: verified,
            // In the passkey's transaction: the link is spent once, and its
            // records commit with the passkey, or nothing does.
            recorded: async (credential, tx) => {
              await redeem(fastify, realm.id, held, credential.id, tx);
              if (held.address !== undefined) {
                const proved = await addressProvedBy(
                  fastify,
                  held,
                  held.address,
                  tx
                );
                await recordAddress(fastify, held, held.address, proved, tx);
              }
              const data = webauthnCredentialDataSchema.safeParse(
                credential.credentialData
              );
              await emitUserEvent(
                request,
                'urn:qauth:event:user.credential_added:v1-rc.0',
                {
                  type: 'passkey',
                  credentialId: credential.id,
                  ...(data.success
                    ? { authenticator: passkeyAuthenticatorOf(data.data) }
                    : {}),
                },
                { tx, realmId: realm.id, userId: held.userId, actor: 'user' }
              );
              await emitUserEvent(
                request,
                'urn:qauth:event:user.account_set_up:v1-rc.0',
                {
                  method: 'passkey',
                  credentialId: credential.id,
                  delivery: held.delivery,
                },
                { tx, realmId: realm.id, userId: held.userId, actor: 'user' }
              );
            },
          }
        );
        // The passkey stands: its owner is told, as after any other (#693).
        await tellAccount(fastify, mailer, realm, held.userId, {
          template: 'passkey_added',
          by: 'link',
        });
      },
      { kind: 'set_up' }
    );
  } catch (error) {
    // The realm holds the credential id already, or its RP ID changed under
    // the ceremony: nothing was written, and another ceremony may succeed.
    if (error instanceof UniqueConstraintError) {
      return again({ error: 'invalid_credentials' }, 'credential-exists');
    }
    if (error instanceof BadRequestError) {
      return again({ error: 'invalid_credentials' }, 'rp-id-changed');
    }
    throw error;
  }
}

/**
 * Decide the answer of a reset through a link (step 3 of the module): the
 * new password through the one check, then the engine's reset write, which
 * spends the link in its transaction. A password the policy or the breach
 * list refuses asks again, and spends nothing. A mailed link whose account
 * bound a factor beyond the password since it was opened, a link spent or
 * expired meanwhile, and an account disabled, deleted or given another
 * address meanwhile finish as `refused`: nothing is written. A reset
 * finishes as `set_up`: the person signs in with the new password.
 *
 * @throws InvalidAnswerError for an answer that is not a new password
 */
async function decideReset(
  fastify: FastifyInstance,
  request: FastifyRequest,
  held: AccountSetupRequest,
  answer: AccountSetupAnswer,
  answered: (
    result: Exclude<AccountSetupResult, { readonly kind: 'cancelled' }>
  ) => void,
  dependencies: AccountSetupDependencies
): Promise<InteractionDecision> {
  const password = answer.new_password;
  const address = held.address;
  if (
    password === undefined ||
    answer.webauthn_response !== undefined ||
    address === undefined
  ) {
    throw new InvalidAnswerError('a reset sets a new password');
  }
  const { resets } = dependencies;
  if (resets === undefined)
    throw new Error('a reset through a link without the reset write');
  const realm = await currentRealm(fastify, requestRealm(request).id);
  const refused = (reason: string): InteractionDecision => {
    request.log.info({ realmId: realm.id }, reason);
    answered({ kind: 'refused' });
    return { kind: 'finished' };
  };
  // The realm turned passwords off since the link was opened (#1504).
  if (!(await signInMethodAllowed(fastify, realm.id, 'password'))) {
    return refused(
      'a reset through a link ended: the realm no longer allows password sign-in'
    );
  }
  const verdict = await checkNewPassword(dependencies.passwords, {
    realmId: realm.id,
    identifier: address,
    password,
  });
  if (verdict.kind === 'rejected') {
    request.log.info(
      { realmId: realm.id, reason: verdict.cause },
      'a reset answer was refused'
    );
    const next = await resetStep(dependencies.passwords, realm, held, {
      error: 'password_rejected',
      reasons: verdict.reasons,
    });
    return { kind: 'step', step: next.step, personal: next.personal };
  }
  if (verdict.breachCheckFailed !== undefined) {
    await emitUserEvent(
      request,
      'urn:qauth:event:user.password_breach_check_failed:v1-rc.0',
      { step: NEW_PASSWORD_STEP, reason: verdict.breachCheckFailed },
      { realmId: realm.id, userId: held.userId, actor: 'user' }
    );
  }
  // Read again right before the write, as the engine's reset reads the
  // account again: a factor bound since the link was opened stops a mailed
  // link.
  if (
    held.delivery === 'mail' &&
    (await mailboxMayNotReset(fastify, realm.id, held.userId))
  ) {
    return refused(
      'the reset link’s account holds a factor a mailbox may not stand in for'
    );
  }
  let outcome: Awaited<ReturnType<typeof resets.resetThroughLink>>;
  try {
    outcome = await resets.resetThroughLink({
      realmId: realm.id,
      userId: held.userId,
      identifier: address,
      password: verdict.password,
      normalization: verdict.normalization,
      addressProved: held.delivery === 'mail',
      redeem: async (credentialId, tx) => {
        const redeemed = await fastify.repositories.users.redeemResetLink(
          realm.id,
          held.linkId,
          held.userId,
          Date.now(),
          credentialId,
          tx
        );
        if (redeemed === undefined || redeemed.delivery !== held.delivery) {
          throw new AccountSetupSpentError();
        }
      },
    });
  } catch (error) {
    const spent = spentReasonOf(error);
    if (spent === undefined) throw error;
    return refused(spent);
  }
  if (outcome.kind !== 'reset') {
    return refused(
      `the reset link’s password could not be replaced: ${outcome.reason}`
    );
  }
  answered({ kind: 'set_up', loginHint: address });
  return { kind: 'finished' };
}

/** The database transaction a set-up writes in. */
type SetupTransaction = Parameters<
  Parameters<FastifyInstance['db']['transaction']>[0]
>[0];

/**
 * Spend the link in the credential's transaction, once: the database refuses
 * it unless the account may still be set up through it, and a link whose
 * address or delivery is no longer what the start read sets nothing up.
 *
 * @throws AccountSetupSpentError when the link could not be spent
 */
async function redeem(
  fastify: FastifyInstance,
  realmId: string,
  held: AccountSetupRequest,
  credentialId: string,
  tx: SetupTransaction
): Promise<void> {
  const redeemed = await fastify.repositories.users.redeemSetupLink(
    realmId,
    held.linkId,
    held.userId,
    Date.now(),
    credentialId,
    tx
  );
  if (
    redeemed === undefined ||
    redeemed.delivery !== held.delivery ||
    (held.address !== undefined && redeemed.address !== held.address)
  ) {
    throw new AccountSetupSpentError();
  }
}

/**
 * Whether the address is proved once the set-up stores its credential: by
 * this link when it was mailed there, or by a mailbox before, which left the
 * self-reported `email` attribute verified at this very address (a mailed
 * link of the account's earlier set-up, or the address's own verification).
 * A copied link proves nothing itself, but never takes back a proof the
 * address already has. Only the address's own proof counts, never an
 * operator's verification of the account.
 */
async function addressProvedBy(
  fastify: FastifyInstance,
  held: AccountSetupRequest,
  address: string,
  tx: SetupTransaction
): Promise<boolean> {
  if (held.delivery === 'mail') return true;
  const now = Date.now();
  const rows =
    await fastify.repositories.userAttributes.findVerifiedByUserIdAndKey(
      held.userId,
      EMAIL_ATTR_KEY,
      tx
    );
  return rows.some(
    (row) =>
      row.source === SELF_REPORTED_SOURCE &&
      row.attrValue === address &&
      (row.expiresAt === null || row.expiresAt > now)
  );
}

/**
 * The account's address as the email claim reads it (#229): the
 * self-reported `email` attribute, verified when the address is proved
 * ({@link addressProvedBy}).
 */
async function recordAddress(
  fastify: FastifyInstance,
  held: AccountSetupRequest,
  address: string,
  verified: boolean,
  tx: SetupTransaction
): Promise<void> {
  await fastify.repositories.userAttributes.upsertMany(
    held.userId,
    [
      {
        source: SELF_REPORTED_SOURCE,
        attrKey: EMAIL_ATTR_KEY,
        attrValue: address,
        verified,
        expiresAt: null,
      },
    ],
    tx
  );
}
