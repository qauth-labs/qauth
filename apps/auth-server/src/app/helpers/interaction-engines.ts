import { AsyncLocalStorage } from 'node:async_hooks';

import {
  type AccountRegistrations,
  createArgon2PasswordVerifier,
  createCaptchaStep,
  createCheckedSignInEngine,
  createRepositoryAccountDirectory,
  createRepositoryAccountRegistrations,
  createRepositoryAccountResets,
  createRepositoryAddressVerifier,
  type EmailCodeSender,
  REGISTRATION_NOT_ALLOWED,
  type RepositoryAccountResets,
  type RepositoryRecoveryCodes,
  RESET_NOT_ALLOWED,
  RESET_REFRESH_REVOCATION_REASON,
  type RoundContext,
  type RoundResult,
  SIGN_IN_NOT_FRESH,
  type SignInEngine,
  type SignInHooks,
  storedStepOf,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import {
  TemporarilyUnavailableError,
  TooManyRequestsError,
  UniqueConstraintError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import { env } from '../../config/env';
import { accountPoliciesOf } from './account-policies';
import { authSessionRoundOf, endUserAuthSessions } from './auth-session';
import { actionRoundOf, asksForSetUp } from './authorization-actions';
import type { BackgroundTasks } from './background-tasks';
import {
  createServerBotChallenge,
  registrationChallengeRequired,
} from './bot-challenge';
import { endBrowserSessions } from './browser-session';
import { sweepAfterSessionsEnded } from './ended-sessions-sweep';
import {
  type CodeMail,
  createEngineMailer,
  type EngineMailer,
} from './engine-mail';
import { createServerFactorPorts } from './factor-ports';
import { firstPartyFlowAllowed } from './first-party-gate';
import type { InteractionDecision, InteractionState } from './interaction';
import { InvalidAnswerError } from './interaction-errors';
import { InteractionExpiredError } from './interaction-expired';
import {
  eventClientIdOfEngineClient,
  MAILED_PASS_ENGINE_CLIENT_ID,
} from './interaction-record';
import {
  createServerPasskeyAccounts,
  createServerPasskeys,
} from './passkey-sign-in';
import {
  createServerEmailCodeDigest,
  createServerLadderParts,
  passwordFailureClearing,
} from './password-attempts';
import {
  endSignInsInProgress,
  resetAllowed,
  signInNotBefore,
} from './password-reset';
import { createServerAccountProfiles } from './profile-step';
import { realmOffersRegistration, registrationAllowed } from './registration';
import { requestRealm } from './request-realm';
import { createServerRoundLimiter } from './round-limits';
import {
  createServerPasswordRehash,
  createServerPasswordUpdates,
} from './server-passwords';
import { signInPolicyReaderOf } from './sign-in-policy';
import { noteRoundStart } from './sign-in-round-start';
import { createServerUnclaimedAccounts } from './unclaimed-accounts';
import { upstreamProviderDirectory } from './upstream-providers';
import { emitUserEvent, type EventTransaction } from './user-events';

/**
 * The sign-in engines of the browser transports, shared by the Interaction
 * API (`routes/interaction-api.ts`) and the upstream sign-in flow (#639),
 * which completes an interaction's sign-in at a provider's callback
 * (`helpers/upstream-sign-in.ts`), and the interaction's next state for an
 * engine round's result.
 */

/** The `Retry-After` of an answer the engine refused because a store it needs failed. */
export const ENGINE_UNAVAILABLE_RETRY_SECONDS = 5;

/** The round the engine's `request` hook reads (ADR-017 Decision 4, rule 4). */
export type RequestCheckRound = Parameters<
  NonNullable<SignInHooks['request']>
>[0];

/** What the `request` hook answers for a round. */
export type RequestCheckVerdict = Awaited<
  ReturnType<NonNullable<SignInHooks['request']>>
>;

/**
 * The request checks of one round of the authorization challenge endpoint
 * (#665): what its `request` hook answers, computed by the endpoint from the
 * round's authorization request before the engine runs.
 */
export type RoundRequestChecks = (
  round: RequestCheckRound
) => RequestCheckVerdict | Promise<RequestCheckVerdict>;

/**
 * The transport the engines serve: the browser transports (the Interaction
 * API and the upstream sign-in flow), or the authorization challenge
 * endpoint (`fipa`, #665), whose client authenticated on every round.
 */
export type EngineTransport = 'interaction' | 'fipa';

/** Where the capped sender counts a code, when it is not the request's own address. */
export interface CodeSendSource {
  /** The end-user IP as the limiters key it (`ladderEndUserIp`): a FiPA assertion's. */
  readonly endUserIp?: string;
  /** The FiPA client the round came through, for the send caps' per-client tier. */
  readonly fipaClientId?: string;
  /**
   * The mailed pass the interaction holds (#637; ADR-017 Decision 5): its
   * hash and the address HMAC it is bound to. The start it carries mails
   * only that address, and every code of it goes past the per-address tiers
   * while the pass lives; it is spent once the start finishes.
   */
  readonly pass?: { readonly hash: string; readonly addressHmac: string };
}

/** The engines of a process, one per verified-account policy of a realm (#528). */
export interface InteractionEngines {
  readonly of: (requireVerifiedAccount: boolean) => SignInEngine;
  /**
   * The capped sender of email codes (PRO-14, #637), bound to one request:
   * counted on the request's address, or on `source`'s.
   */
  readonly sendCode: (
    request: FastifyRequest,
    source?: CodeSendSource
  ) => EmailCodeSender;
  /**
   * Give `request`'s rounds the request checks their `request` hook answers
   * with (#665). Only the `fipa` engines read them; a round of those engines
   * with none is refused as a store failure, closed.
   */
  readonly checkRequest: (
    request: FastifyRequest,
    checks: RoundRequestChecks
  ) => void;
  /**
   * Run `rounds` (the engine's rounds for one request) as that request's
   * (#640): a registration they complete records its `user.registered` event,
   * and a reset its `user.password_reset` (#642), with the request's trace
   * id, address and user agent. A registration or a reset outside it fails,
   * closed: its transaction rolls back.
   */
  readonly forRequest: <T>(
    request: FastifyRequest,
    rounds: () => Promise<T>
  ) => Promise<T>;
  /**
   * The accounts' recovery codes (#649), which the engines redeem and show
   * once. The account API's regeneration runs over ports of its own (#1109,
   * `account-factors.ts`).
   */
  readonly recoveryCodes: RepositoryRecoveryCodes<EventTransaction>;
  /**
   * The engine's mail of the process: the link of an upstream account
   * (#670) tells the owner through it.
   */
  readonly mailer: EngineMailer;
  /**
   * The engines' reset write, for a reset a link an admin mailed or copied
   * opens (#1388, `account-setup.ts`): the same transaction, event and work
   * after the commit as a reset round's. Run it inside {@link forRequest},
   * as a round is: its event reads the request there.
   */
  readonly linkResets: Pick<
    RepositoryAccountResets<EventTransaction>,
    'resetThroughLink'
  >;
}

/**
 * The request the engine's rounds run for, while one of them registers an
 * account (#640), resets a password (#642) or takes a recovery code (#649). The engine's ports live as long as the process and a
 * request one round, so the registration port reads the request here rather
 * than through a parameter, as the wallet verifier's status audit does
 * (`wallet-verification.ts`).
 */
const roundRequests = new AsyncLocalStorage<FastifyRequest>();

/** The request checks of each request's rounds at the authorization challenge endpoint (#665). */
const roundRequestChecks = new WeakMap<FastifyRequest, RoundRequestChecks>();

/**
 * The mail a code goes out in, by what the engine decided for the address: a
 * registration's (#640), or a reset's (#642).
 */
export function codeMailOf(
  mail: Parameters<EmailCodeSender>[0]
): CodeMail | undefined {
  // An address a reset may not change (no account, no password, a disabled
  // user): counted as any other, mailed nothing (ADR-017 Decision 8).
  if (mail.reset === 'withheld') return undefined;
  switch (mail.registration) {
    // A disabled account's address: counted as any other, mailed nothing
    // (ADR-017 Decision 8; the answer is the same either way).
    case 'withheld':
      return undefined;
    // An address that already has an account: the code, and the notice that
    // the account exists, which helps its owner sign in.
    case 'account_exists':
      return {
        template: 'account_exists',
        code: mail.code,
        expiresInSeconds: mail.expiresInSeconds,
      };
    default:
      return {
        template: 'code',
        purpose: mail.purpose,
        code: mail.code,
        expiresInSeconds: mail.expiresInSeconds,
      };
  }
}

/**
 * The engine's email codes through the process's capped mailer, for one
 * request: counted on every send cap that applies and, unless a tier stops
 * it, mailed after the answer is built. A code after the password skips the
 * per-address ceiling, so it never meets the ceiling notice whose pass the
 * flow names; the flow is the registration a verification completes, or the
 * reset a forced password update's recovery code stands for (#635).
 */
function engineCodeSender(
  mailer: EngineMailer,
  request: FastifyRequest,
  source: CodeSendSource = {}
): EmailCodeSender {
  return async (mail) => {
    const realm = requestRealm(request);
    if (mail.realmId !== realm.id)
      throw new Error('an email code for another realm');
    const codeMail = codeMailOf(mail);
    const outcome = await mailer.sendCode(request, {
      realm,
      address: mail.address,
      ...(codeMail === undefined ? {} : { mail: codeMail }),
      flow: mail.purpose === 'recovery' ? 'reset' : 'register',
      afterFirstFactor: mail.afterFirstFactor,
      ...(source.endUserIp === undefined
        ? {}
        : { endUserIp: source.endUserIp }),
      ...(source.fipaClientId === undefined
        ? {}
        : { fipaClientId: source.fipaClientId }),
      ...(source.pass === undefined
        ? {}
        : {
            passHash: source.pass.hash,
            passAddressHmac: source.pass.addressHmac,
          }),
    });
    return outcome.kind === 'capped'
      ? { kind: 'capped', retryAfterSeconds: outcome.retryAfterSeconds }
      : { kind: 'accepted' };
  };
}

/**
 * The sign-in engine over the process's repositories, password hasher and
 * the per-account failure ladder the account API's password change shares
 * (#615, #1107): one account run of failures counts across both.
 *
 * Both engines verify an unverified account inline after its password, with
 * an emailed code, under the realm's gate (#638, ADR-017 Decision 8 amended
 * 2026-11-08), and only where a code can arrive (#1051): where none can, the
 * gate refuses the account like a wrong password; with the gate off, it
 * signs in unverified. Binding a first passkey or TOTP needs a verified
 * account, never a mailed code.
 *
 * Both meet the round limits (#636, ADR-017 Decision 7) before the ladder:
 * every round from an end-user IP inside its hard block is refused, and each
 * credential round is counted per end-user IP and per IP bucket before its
 * credential is checked.
 *
 * Both check a right password against the realm's breach list and ask for a
 * new one before completing when it is listed or the account holds an
 * `update_password` required action (#635, ADR-020 §3): after the account's
 * second factor, or after an 8-digit recovery code to its address. The new
 * password meets the realm's password policy and the breach list too.
 *
 * Both register a password account when the round's request asks for it
 * (`prompt=create`, #640; ADR-017 Decision 8): only while the realm and the
 * client both allow it (`registrationAllowed`), read again on every round,
 * after an 8-digit code proved the mailbox and a new password met the realm's
 * policy. The account, its verified password credential, its verified email
 * attribute and its `user.registered` event commit in one transaction.
 *
 * Both end an unclaimed account at the first mailbox proof of a
 * registration or a reset of its address (#641; ADR-017 Decision 8): the
 * account, a password account whose address nobody proved, is deleted with
 * everything keyed to it, a back-channel logout goes out for its `sub`, and
 * the address is registered as a new one, with a new `sub`
 * (`unclaimed-accounts.ts`).
 *
 * Both reset a password (#642; ADR-017 Decision 8) from the password step,
 * while the client is usable (`resetAllowed`),
 * read again on every round: an 8-digit recovery code to an enabled account
 * with a password, any other authenticator the account holds, then a new
 * password that meets the realm's policy. The new password, the verified
 * address, the refresh families' revocation, the session epoch and the
 * `user.password_reset` event commit in one transaction; then the browser
 * sessions end, the epoch's cache is written, every live `auth_session`
 * transaction of the account ends but the round's own (#647), the
 * password's failure ladder is cleared and the "password changed" notice
 * goes out. Both read the
 * session epoch on every round of a sign-in that holds a user, so a reset
 * ends every sign-in in progress for its account.
 *
 * Both ask for the bot challenge (#643; ADR-017 Decision 7, rule 5): the
 * `captcha` step before a credential round while a soft threshold of the
 * round limits or the failure ladder holds, and before a registration while
 * the realm's `botChallenge.requiredAtSignUp` or the client's
 * `registration_challenge` asks for it. The provider is the deployment's
 * (`createServerBotChallenge`); a provider that cannot answer refuses the
 * round, and the challenge is never waved through.
 *
 * Building them registers an `onClose` hook for the mail's background tasks,
 * which Fastify refuses once the server started: a route that builds them
 * on its first request passes `tasks` it created while it registered.
 *
 * The authorization challenge endpoint's engines (`transport: 'fipa'`, #665;
 * ADR-017 Decisions 2, 4, 7 and 8) differ in four ways: the round limits
 * count the authenticated client too; a registration needs the realm's
 * sign-up switch and the client's first-party `flows` to list `register`,
 * and a reset the `flows` to list `reset`, read again on every round, where
 * the browser transports read the hosted pages and `hosted_flows`; and the
 * engine's `request` hook answers with the endpoint's request checks for the
 * round ({@link InteractionEngines.checkRequest}).
 */
export function createInteractionEngines(
  fastify: FastifyInstance,
  options: {
    readonly tasks?: BackgroundTasks;
    readonly transport?: EngineTransport;
  } = {}
): InteractionEngines {
  const fipa = options.transport === 'fipa';
  const mailer = createEngineMailer(fastify, options.tasks);
  const ladder = createServerLadderParts(fastify, {
    notices: mailer.passwordDisabledNotices,
  });
  // The round limits (#636): the end-user IP's and its bucket's. The
  // Interaction API's client is not authenticated, so no client row; the
  // FiPA endpoint's is (ADR-017 Decision 7).
  const limits = createServerRoundLimiter(fastify, { perClient: fipa });
  const emailCodes = {
    // Whether a code can reach anyone in the realm (#1051): its mail
    // transport sends. A mock sends nothing in production, as the
    // password-disabled notice counts it (engine-mail.ts); elsewhere a test
    // reads its codes off the mock.
    deliverable: (realmId: string) =>
      fastify.emailService.canSend(realmId, {
        mockSends: env.NODE_ENV !== 'production',
      }),
    digest: createServerEmailCodeDigest(fastify),
    addresses: createRepositoryAddressVerifier(
      {
        userCredentials: fastify.repositories.userCredentials,
        users: fastify.repositories.users,
        userAttributes: fastify.repositories.userAttributes,
      },
      (work) => fastify.db.transaction(work),
      fastify.log
    ),
  };
  const realmOf = async (realmId: string) => {
    const realm = await fastify.repositories.realms.findById(realmId);
    if (realm === undefined)
      throw new Error('a password update for a realm that does not exist');
    return realm;
  };
  // The bot challenge (#643): the deployment's provider, built once; the
  // proof of work's difficulty is read from the realm row on every challenge.
  const captcha = createCaptchaStep(
    createServerBotChallenge(fastify, async (realmId) => {
      const realm = await fastify.repositories.realms.findById(realmId);
      if (realm === undefined)
        throw new Error('a bot challenge for a realm that does not exist');
      return realm;
    })
  );
  // The recovery codes (#649) and the authenticator app (#653), as the
  // account API builds them too (`factor-ports.ts`). The app is asked after
  // the first factor of an account that holds one, and set up when the MFA
  // policy needs a second factor the account lacks; a passkey counts as a
  // usable second factor only while passkey sign-in is on.
  const { recoveryCodes, totp } = createServerFactorPorts(fastify, {
    mailer,
    realmOf,
    ladder: ladder.ladder,
    requestOf: () => roundRequests.getStore(),
    passkeys: fastify.passkeySignIn === true,
  });
  // The one password policy (#634), as registration checks it.
  const passwordUpdates = createServerPasswordUpdates(fastify, {
    mailer,
    requestOf: () => roundRequests.getStore(),
  });
  // An imported hash, or one of a lower cost, is replaced at the sign-in that
  // verifies it (#1342).
  const passwordRehash = createServerPasswordRehash(fastify, {
    requestOf: () => roundRequests.getStore(),
  });
  /**
   * Record a new account's `user.registered` event: it commits with the
   * account (ADR-019 Decision 8).
   */
  const recordRegistered = async (
    {
      realmId,
      clientId,
      userId,
    }: {
      readonly realmId: string;
      readonly clientId: string;
      readonly userId: string;
    },
    tx: EventTransaction,
    method: 'password' | 'passkey'
  ): Promise<void> => {
    const request = roundRequests.getStore();
    if (request === undefined) {
      throw new Error(
        'an account registered outside the request that asked for it'
      );
    }
    await emitUserEvent(
      request,
      'urn:qauth:event:user.registered:v1-rc.0',
      { method },
      {
        tx,
        realmId,
        userId,
        clientId: eventClientIdOfEngineClient(clientId),
        actor: 'user',
      }
    );
  };
  const passwordRegistrations: AccountRegistrations =
    createRepositoryAccountRegistrations<EventTransaction>(
      {
        users: fastify.repositories.users,
        userAttributes: fastify.repositories.userAttributes,
      },
      (work) => fastify.db.transaction(work),
      {
        allowed: async ({ realmId, clientId }) => {
          const realm = await fastify.repositories.realms.findById(realmId);
          if (realm === undefined) return false;
          // The start a mailed pass carries (#637; ADR-017 Decision 5): on
          // the hosted pages, for no client, while the realm offers sign-up.
          if (clientId === MAILED_PASS_ENGINE_CLIENT_ID) {
            return (
              !fipa &&
              realmOffersRegistration(accountPoliciesOf(fastify, realm))
            );
          }
          const client = await fastify.repositories.oauthClients.findByClientId(
            realmId,
            clientId
          );
          // The FiPA endpoint (ADR-017 Decision 8): the realm's sign-up
          // switch and the client's first-party `flows`; the hosted pages
          // play no part.
          return fipa
            ? accountPoliciesOf(fastify, realm).allowSignUp &&
                firstPartyFlowAllowed(client, 'register')
            : registrationAllowed(accountPoliciesOf(fastify, realm), client);
        },
        // Read again on every round, as `allowed` is. A realm that does not
        // exist asks for the challenge: nothing registers there anyway.
        challengeRequired: async ({ realmId, clientId }) => {
          const realm = await fastify.repositories.realms.findById(realmId);
          if (realm === undefined) return true;
          const client = await fastify.repositories.oauthClients.findByClientId(
            realmId,
            clientId
          );
          return registrationChallengeRequired(
            fastify.policyStore.ofRealm(realm).policies.botChallenge,
            client
          );
        },
        hash: (password) => fastify.passwordHasher.hashPassword(password),
        isUniqueViolation: (error) => error instanceof UniqueConstraintError,
        registered: (input, tx) => recordRegistered(input, tx, 'password'),
      }
    );
  const resets = createRepositoryAccountResets<EventTransaction>(
    {
      userCredentials: fastify.repositories.userCredentials,
      users: fastify.repositories.users,
      userAttributes: fastify.repositories.userAttributes,
      userRequiredActions: fastify.repositories.userRequiredActions,
      refreshTokens: fastify.repositories.refreshTokens,
      authorizationCodes: fastify.repositories.authorizationCodes,
      userSessionEpochs: fastify.repositories.userSessionEpochs,
    },
    (work) => fastify.db.transaction(work),
    {
      allowed: async ({ realmId, clientId }) => {
        // The start a mailed pass carries (#637; ADR-017 Decision 5): on the
        // hosted pages, for no client.
        if (clientId === MAILED_PASS_ENGINE_CLIENT_ID) return !fipa;
        const client = await fastify.repositories.oauthClients.findByClientId(
          realmId,
          clientId
        );
        // The FiPA endpoint (ADR-017 Decision 8): the client's first-party
        // `flows` list `reset`.
        return fipa
          ? firstPartyFlowAllowed(client, 'reset')
          : resetAllowed(client);
      },
      hash: (password) => fastify.passwordHasher.hashPassword(password),
      verify: (hash, password) =>
        fastify.passwordHasher.verifyPassword(hash, password),
      recorded: async ({ realmId, clientId, userId }, tx) => {
        const request = roundRequests.getStore();
        if (request === undefined) {
          throw new Error(
            'a password reset outside the request that asked for it'
          );
        }
        // The reset's event commits with the new password (ADR-019 Decision 8).
        await emitUserEvent(
          request,
          'urn:qauth:event:user.password_reset:v1-rc.0',
          {},
          {
            tx,
            realmId,
            userId,
            // A reset through a link (#1388) ran for no client, nor did the
            // start a mailed pass carries (#637).
            clientId:
              clientId === null ? null : eventClientIdOfEngineClient(clientId),
            actor: 'user',
          }
        );
        // Before the commit too: a sign-in's forced update reads the new
        // password only with the cutoff that ends it.
        await endSignInsInProgress(fastify, realmId, userId);
      },
      // None of these can undo the reset, and none may fail it: each failure
      // is logged. The epoch in Postgres refuses every older session and
      // sign-in, but a reader that finds the user's epoch cached keeps the
      // old value until the publish replaces it or it expires (60 s), and
      // the sessions the step below ends stay in their own cache if it fails.
      committed: async ({ realmId, userId, identifier, advancedAt }) => {
        const after = async (step: string, work: () => Promise<unknown>) => {
          try {
            await work();
          } catch (error) {
            fastify.log.error(
              { err: error, realmId, step },
              'a password reset committed, but a step after it failed'
            );
          }
        };
        await after('epoch_cache', () =>
          fastify.sessionEpochs.publish({ realmId, userId, advancedAt })
        );
        // The reset's own time is from before its commit. A sign-in that came in
        // between proved the old password: this cutoff, from after it, ends it.
        await after('sign_ins_in_progress', () =>
          endSignInsInProgress(fastify, realmId, userId)
        );
        await after('browser_sessions', () =>
          endBrowserSessions(fastify, realmId, userId, { reason: 'reset' })
        );
        // Before this reset's own code is minted, which it would end.
        await after('opened_meanwhile', () =>
          sweepAfterSessionsEnded(
            fastify,
            userId,
            RESET_REFRESH_REVOCATION_REASON
          )
        );
        // Every live auth_session of the account but the one this round
        // runs on, if any (ADR-017 Decision 8, #647).
        await after('auth_sessions', () =>
          endUserAuthSessions(fastify.redis, realmId, userId, {
            except: authSessionRoundOf(roundRequests.getStore()),
          })
        );
        // The password's run of failures, never a second factor's.
        await after('failure_ladder', async () =>
          ladder.ladder.reset({
            realmId,
            identifierHmac: await ladder.identifierDigest({
              realmId,
              identifier,
            }),
            factor: 'password',
          })
        );
        await after('notice', async () =>
          mailer.sendUncounted(await realmOf(realmId), identifier, {
            template: 'password_changed',
          })
        );
      },
    }
  );
  // The end of an unclaimed account at the first mailbox proof of a
  // registration or a reset (#641; ADR-017 Decision 8).
  const unclaimedAccounts = createServerUnclaimedAccounts(fastify, {
    requestOf: () => roundRequests.getStore(),
    roundAuthSession: () => authSessionRoundOf(roundRequests.getStore()),
    clearPasswordFailures: passwordFailureClearing(ladder),
  });
  // Passkeys (#651): offered only while passkey sign-in is on
  // (`WEBAUTHN_ENABLED`). Off, an account that holds a passkey still owes it
  // after its password (the downgrade rule): only a recovery code stands in
  // for it, and without one the round ends.
  const passkeys =
    fastify.passkeySignIn === true
      ? createServerPasskeys(fastify, {
          mailer,
          requestOf: () => roundRequests.getStore(),
        })
      : undefined;
  // A registration by passkey alone, with no address (#655), while passkeys
  // are on: the same gate and challenge as a password registration.
  const registrations: AccountRegistrations =
    passkeys === undefined
      ? passwordRegistrations
      : Object.freeze({
          ...passwordRegistrations,
          createWithPasskey: createServerPasskeyAccounts(fastify, {
            registered: (input, tx) => recordRegistered(input, tx, 'passkey'),
          }),
        });
  /**
   * The FiPA endpoint's request checks (rule 4): what the endpoint computed
   * for the round's request. None is a fault of the endpoint, refused closed
   * as a store the round needs.
   */
  const fipaRequestChecks = async (
    round: RequestCheckRound
  ): Promise<RequestCheckVerdict> => {
    const request = roundRequests.getStore();
    const checks =
      request === undefined ? undefined : roundRequestChecks.get(request);
    if (checks === undefined)
      throw new Error('a FiPA round without its request checks');
    return checks(round);
  };
  const profiles = createServerAccountProfiles(fastify, {
    requestOf: () => roundRequests.getStore(),
  });
  const build = (requireVerifiedAccount: boolean) =>
    createCheckedSignInEngine({
      accounts: createRepositoryAccountDirectory(
        {
          users: fastify.repositories.users,
          userCredentials: fastify.repositories.userCredentials,
          adminGrants: fastify.repositories.adminGrants,
          userRequiredActions: fastify.repositories.userRequiredActions,
        },
        fastify.log,
        { hardActionArmed: ladder.hardActionArmed }
      ),
      passwords: createArgon2PasswordVerifier(
        fastify.passwordHasher,
        fastify.log
      ),
      // The realm's `signIn` group (#696, #1504), read on every round.
      policy: signInPolicyReaderOf(fastify),
      identifierDigest: ladder.identifierDigest,
      requireVerifiedAccount,
      emailCodes,
      breachCheck: fastify.breachedPasswords.engine,
      passwordUpdates,
      // A required action the account has met (#700): `setup_mfa` and
      // `setup_passkey`, cleared once the sign-in bound or found what they ask,
      // and `complete_profile` once the person answered (#1506).
      requiredActions: {
        clear: async ({ realmId, userId, action }) => {
          await fastify.repositories.userRequiredActions.remove(
            realmId,
            userId,
            action
          );
        },
      },
      // The person's profile details (#1506), asked for last.
      profiles,
      // The realm's upstream identity providers (#639), offered beside the
      // identifier step on a round whose transport can start one.
      upstream: upstreamProviderDirectory(fastify),
      registrations,
      resets,
      unclaimedAccounts,
      recoveryCodes,
      // The session epoch (#642): a sign-in in progress that began before
      // its account's last reset ends, as does one that began before the
      // person last changed its password (#844).
      sessionEpochs: {
        notBefore: ({ realmId, userId, ownChange }) =>
          signInNotBefore(fastify, realmId, userId, ownChange),
      },
      hooks: {
        ladder: ladder.ladder,
        limits,
        ...(fipa ? { request: fipaRequestChecks } : {}),
      },
      steps: [captcha],
      ...(passkeys === undefined ? {} : { passkeys }),
      totp,
      passwordHardAction: ladder.hardAction,
      passwordRehash,
      onUnavailable: (error) =>
        fastify.log.error(
          { err: error, port: error.port },
          'sign-in engine store unavailable'
        ),
    });
  const verified = build(true);
  const unverified = build(false);
  return {
    of: (requireVerifiedAccount) =>
      requireVerifiedAccount ? verified : unverified,
    sendCode: (request, source) => engineCodeSender(mailer, request, source),
    checkRequest: (request, checks) => {
      roundRequestChecks.set(request, checks);
    },
    forRequest: async (request, rounds) => {
      await noteRoundStart(request);
      return roundRequests.run(request, rounds);
    },
    recoveryCodes,
    mailer,
    linkResets: resets,
  };
}

/**
 * The steps a mailed pass's registration serves (#637): a password
 * registration's, the bot challenge and the new account's profile details
 * (#1506). No passkey-only account, which
 * would register an account but not the pass's address, and no sign-in: when
 * an account holds the address by the time its mailbox is proved, the
 * registration finds no first factor it may offer and ends with the engine's
 * `redirect`, and the person signs in to that account instead.
 */
export const MAILED_PASS_REGISTRATION_STEPS: NonNullable<
  RoundContext['serves']
> = Object.freeze([
  'identifier',
  'email_code',
  'new_password',
  'captcha',
  'profile',
]);

/**
 * The flags of a sign-in round that the interaction's own request decides:
 * every round of an answer takes them, and so does the first round of a
 * sign-in a provider's callback starts again (#1106), so that a restart asks
 * for what the request asked for. `linking` is a sign-in to the account an
 * upstream identity joins (#670). A set-up the request asks for
 * (`qauth_action`, #1108) adds a fresh sign-in and the factor it binds, and
 * takes away the switch to a registration. The start a mailed pass carries
 * (#637) is its flow alone: a reset or a registration, never a sign-in, with
 * no switch between them; a registration serves only its own steps
 * ({@link MAILED_PASS_REGISTRATION_STEPS}).
 */
export function requestRoundFlagsOf(
  state: Extract<
    InteractionState,
    { readonly purpose: 'authorization' | 'account' | 'mailed_pass' }
  >,
  linking: boolean
): Pick<
  RoundContext,
  | 'flow'
  | 'switchFlows'
  | 'freshSignIn'
  | 'strongestFactor'
  | 'withheldUpstream'
  | 'enrol'
  | 'serves'
> {
  if (state.purpose === 'mailed_pass') {
    return state.request.flow === 'register'
      ? { flow: 'register', serves: MAILED_PASS_REGISTRATION_STEPS }
      : { flow: 'reset' };
  }
  // The authorization request, when the interaction is for one; an account
  // interaction (#844) is for no client.
  const authorization =
    state.purpose === 'authorization' ? state.request : undefined;
  // A set-up the request asks for (`qauth_action`, #1108): a fresh sign-in
  // and the factor it binds; nobody registers.
  const setUp = asksForSetUp(authorization);
  return {
    // `prompt=create` (#640): the engine's rounds are a registration's; a
    // sign-in to link an upstream account (#670) registers nobody.
    ...(authorization?.prompt === 'create' && !linking
      ? { flow: 'register' as const }
      : {}),
    // The person may switch between a sign-in and a registration (#1079):
    // on an authorization request's interaction, never on one that links an
    // upstream account (#670), whatever state the link is in.
    ...(authorization !== undefined &&
    !linking &&
    state.upstreamLink === undefined &&
    !setUp
      ? { switchFlows: true }
      : {}),
    // `prompt=login` and `max_age` ask for a fresh sign-in, which a password
    // reset never is (#642; ADR-017 Decision 8): no reset is offered. A
    // sign-in to link an upstream account (#670) is always a fresh one.
    ...(authorization?.prompt === 'login' ||
    authorization?.max_age !== undefined ||
    linking
      ? { freshSignIn: true }
      : {}),
    // A sign-in to link an upstream account (#670) offers the realm's other
    // providers (#1080; ADR-020 §3), never the one it links.
    ...(linking && state.upstreamLink !== undefined
      ? { withheldUpstream: state.upstreamLink.provider }
      : {}),
    ...actionRoundOf(authorization),
  };
}

/** The interaction's next state for an engine round's result. */
export function decisionOf(
  reply: FastifyReply,
  result: RoundResult,
  receivedAt: number
): InteractionDecision {
  switch (result.kind) {
    // An upstream provider was picked (#639): the step stays as it was
    // offered, the way back from the provider, with the engine's transaction
    // that names the provider; the transport sends the browser on.
    case 'upstream':
    case 'step': {
      const stored = storedStepOf(result.offer);
      return {
        kind: 'step',
        step: {
          ...stored,
          params: { ...stored.params },
          alternatives: [...stored.alternatives],
          ...(stored.alternativeParams === undefined
            ? {}
            : { alternativeParams: { ...stored.alternativeParams } }),
        },
        personal: { ...result.personal },
        signInTransaction: result.transaction,
      };
    }
    case 'complete':
      if (
        result.signIn.registered === true ||
        result.signIn.recovered === true
      ) {
        // A registration (#640; ADR-017 Decisions 8 and 10): the account
        // exists, verified, and nobody signed in. Or a password reset (#642):
        // the mailbox, not a factor, proved the account. Either way the
        // interaction finishes for the account with no browser session, no
        // `amr` and no `auth_time`, as a request decided for it with no
        // sign-in: a step-up, `max_age` or `prompt=login` asks for one. The
        // session epoch it leaves the account at goes with the request: a
        // later reset ends it (a new account has none).
        return {
          kind: 'registered',
          userId: result.signIn.subject,
          sessionEpoch:
            result.signIn.recovered === true ? result.signIn.epoch : 0,
        };
      }
      // The sign-in is done: the interaction finishes with it, under a new
      // browser session (`authenticated` with no next step). The session's
      // issue time is when the request came, before the account was read
      // (#748). It holds the engine's `amr` and `auth_time`, which the code
      // carries to the tokens (#662), and the upstream provider whose proof
      // signed the person in, which no `amr` value names (#1176).
      return {
        kind: 'authenticated',
        signIn: {
          userId: result.signIn.subject,
          ...(result.signIn.identifier === undefined
            ? {}
            : { identifier: result.signIn.identifier }),
          amr: [...result.signIn.amr],
          authTime: result.signIn.authTime,
          issuedAt: receivedAt,
          // A recovery code in place of a lost factor, which no `amr` value
          // says (#663): the session records it.
          ...(result.signIn.recoveryCode === true
            ? { recoveryCodeUsed: true }
            : {}),
          // The account's new credentials it bound or proved (#1064), which
          // a removal while they are new ends the session with.
          ...(result.signIn.newCredentials === undefined ||
          result.signIn.newCredentials.length === 0
            ? {}
            : { newCredentialIds: [...result.signIn.newCredentials] }),
          ...(result.signIn.upstream === undefined
            ? {}
            : { upstream: result.signIn.upstream }),
          ...(result.signIn.silent === true
            ? { silentSignIn: true as const }
            : {}),
          ...(result.signIn.ownPasswordChange === undefined
            ? {}
            : { ownPasswordChange: result.signIn.ownPasswordChange }),
          // What a wallet's credential established (#237), which `acr` says.
          ...(result.signIn.wallet === undefined
            ? {}
            : { assuranceLevel: result.signIn.wallet.assuranceLevel ?? null }),
        },
      };
    case 'refused':
      switch (result.reason) {
        case 'throttled':
          reply.header('Retry-After', String(result.retryAfterSeconds));
          throw new TooManyRequestsError('The sign-in is throttled.');
        case 'unavailable':
          throw new TemporarilyUnavailableError(
            ENGINE_UNAVAILABLE_RETRY_SECONDS,
            {
              reason: 'sign-in engine store unavailable',
            }
          );
        case 'invalid_answer':
          throw new InvalidAnswerError('the engine refused the answer');
        case 'request_refused':
          // The realm or the client stopped allowing registration (#640), or
          // the client a reset (#642), since the interaction started: it ends
          // as an expired one does, and nothing was created or changed.
          if (
            result.code === REGISTRATION_NOT_ALLOWED ||
            result.code === RESET_NOT_ALLOWED ||
            result.code === SIGN_IN_NOT_FRESH
          ) {
            throw new InteractionExpiredError();
          }
          throw new Error(`the sign-in engine refused a round: ${result.code}`);
        default:
          // `transaction_ended` again after a fresh start, or a request check
          // this transport does not register: an engine fault.
          throw new Error(
            `the sign-in engine refused a round: ${result.reason}`
          );
      }
    case 'redirect':
      // The Interaction API serves every step and registers no request check,
      // so the sign-in cannot go on anywhere: no step can complete it (a
      // passkey-bound account whose passkeys are all disabled, with no
      // recovery code, #651). It ends as an expired interaction does, and
      // nothing was changed.
      reply.log.warn(
        { reason: result.reason },
        'the sign-in engine asked to continue elsewhere: the interaction ends'
      );
      throw new InteractionExpiredError();
  }
}
