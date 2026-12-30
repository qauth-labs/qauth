import {
  type EngineMail,
  engineMailCarriesCode,
  type EngineMailSendContext,
  type RealmEmailService,
} from '@qauth-labs/fastify-plugin-email';
import {
  PASSWORD_PROVIDER_TYPE,
  passwordCredentialDataSchema,
} from '@qauth-labs/fastify-plugin-federation';
import {
  createRedisSendCaps,
  type KnownEndUserIp,
  knownEndUserIp,
  type MailPassFlow,
  type OnceANoticeKind,
  type PasswordDisabledNotices,
  retryAfterSeconds,
  SEND_CAP_POLICY,
  type SendCapStore,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { env } from '../../config/env';
import {
  type BackgroundTasks,
  createBackgroundTasks,
} from './background-tasks';
import {
  createServerDigests,
  ladderEndUserIp,
  type ServerDigests,
} from './password-attempts';
import { realmMailLink } from './realm-url';
import type { RealmRow } from './request-realm';
import { countUnsentNotice, noticeAddressOf } from './security-notice';

/**
 * THE ENGINE'S MAIL AND ITS SEND CAPS (PRO-14, #637; ADR-017 Decisions 5
 * and 7, ADR-020 §3).
 *
 * The one way the sign-in engine's starts mail an address:
 *
 * - **A code** ({@link EngineMailer.sendCode}) goes through the layered send
 *   caps (`createRedisSendCaps`): per address and end-user IP (quiet: the
 *   caller answers the same step and the mail is dropped), per address and
 *   FiPA client, the per-address ceiling, the after-first-factor cap, per
 *   end-user IP and per FiPA client (each a 429 with `Retry-After`, the same
 *   for every address). Every request counts, the ones for an address with
 *   no account too (`mail` absent): the caps answer the same whatever the
 *   account. A known IP of a verified account gets its mail past
 *   every full per-address tier;
 *   a code after a correct first factor skips the ceiling and counts toward
 *   its own cap. The pass a mailed notice carries (its hash, from the
 *   interaction) takes one start past every per-address tier, every code of
 *   it, and is spent once that start finishes, never by a send nor by
 *   opening its link.
 * - **Mail with no code** ({@link EngineMailer.sendUncounted}) is not counted
 *   and never suppressed.
 * - **The notices that carry a pass**: the send-ceiling notice, at most one
 *   per account per 24 hours (and, on a registration start, one per address
 *   with no account), and the password-disabled notice of the failure
 *   ladder's hard action ({@link EngineMailer.passwordDisabledNotices}). A
 *   realm cannot switch either off: nothing here asks it.
 * - **The recovery codes' 100-failures notice**
 *   ({@link EngineMailer.recoveryCodesFailed}, #649) and **the notice of a
 *   wrong second factor after a correct password**
 *   ({@link EngineMailer.secondFactorFailed}, #653): at most one per account
 *   per 24 hours each, with no pass. A realm may switch the first off, not
 *   the second (#693): the realm's mail service asks its policies, for every
 *   mail, and the operator's alert and the event stay.
 *
 * Every mail is dispatched after the caller's answer is built
 * (`createBackgroundTasks`): "sent", "not sent" and "capped quietly" take the
 * same time and give the same answer, and the caller holds the round to its
 * timing floor. Every link starts at the realm's issuer (`realmMailLink`).
 *
 * At the ceiling the operator is alerted, once per address HMAC per 24 hours
 * ({@link SEND_CEILING_ALERT}): the log line names the realm and the HMAC,
 * never the address. As often, an enabled account of the address has
 * `user.send_ceiling_reached` recorded, which its security log shows (#693).
 */

/** The message of the operator's alert when an address meets the send ceiling. */
export const SEND_CEILING_ALERT = 'an address met the per-address send ceiling';

/** How long a mailed pass is good for, in seconds: what the notice says. */
const PASS_TTL_SECONDS = Math.floor(SEND_CAP_POLICY.passTtlMs / 1000);

/** The realm a mail is sent in: its id, and its issuer, which every link starts at. */
export type MailRealm = Pick<RealmRow, 'id' | 'issuer'>;

/** A mail that carries a code: the only mail the send caps count. */
export type CodeMail = Extract<
  EngineMail,
  { readonly template: 'code' | 'account_exists' }
>;

/** What a start asks to mail. */
export interface CappedSendInput {
  readonly realm: MailRealm;
  /** The normalised address: the identifier the account and its caps are keyed on. */
  readonly address: string;
  /**
   * The mail, for an address that gets one. Absent for one that gets none (an
   * unknown address at a reset start): the request still counts, so the
   * caps answer it as they answer any other address.
   */
  readonly mail?: CodeMail;
  /** The start that asked: what a send-ceiling notice's pass opens. */
  readonly flow: MailPassFlow;
  /** The FiPA client the request came through; absent on the hosted pages, which have no per-client tier. */
  readonly fipaClientId?: string;
  /** Whether a correct first factor came before, in the same transaction. */
  readonly afterFirstFactor?: boolean;
  /** The hash of the mailed pass the interaction carries (`mailPassHash`). */
  readonly passHash?: string;
  /**
   * The address HMAC the pass is bound to: the interaction a mailed pass
   * opened mails only that address (#637). Any other address is answered as
   * one that gets no mail, and nothing is counted or sent.
   */
  readonly passAddressHmac?: string;
  /**
   * The end-user IP, when it is not the request's client address (a FiPA
   * assertion's). Absent, it is the request's (`ladderEndUserIp`).
   */
  readonly endUserIp?: string;
  /** Whether a quietly dropped send counts on the per-IP tier (`SendCapRequest.countQuiet`). */
  readonly countQuiet?: boolean;
}

/** What {@link EngineMailer.sendCode} decided. */
export type CappedSendOutcome =
  /**
   * Answer the same step: the mail went out, or was quietly dropped, or the
   * address gets none. The caller cannot tell which, and must not try.
   * `passUsed`: the pass took the send past the per-address tiers. A send
   * never spends it: the start it carries does, once it finishes
   * (`spendPass`).
   */
  | { readonly kind: 'accepted'; readonly passUsed: boolean }
  /** Answer 429 `temporarily_unavailable` with this `Retry-After`, whatever the address. */
  | { readonly kind: 'capped'; readonly retryAfterSeconds: number };

/** The engine's mail of a process. */
export interface EngineMailer {
  /** Count and, unless a tier stops it, mail a code. Rejects when a store fails: fail closed. */
  sendCode(
    request: FastifyRequest,
    input: CappedSendInput
  ): Promise<CappedSendOutcome>;
  /** Mail with no code: not counted, never suppressed, dispatched after the answer. */
  sendUncounted(realm: MailRealm, address: string, mail: EngineMail): void;
  /**
   * Tell the owner of `address` that somebody asked to change their own
   * address to it (#690): after the answer, at most once a day per address,
   * whoever asks and however often.
   */
  addressChangeTaken(realm: MailRealm, address: string): void;
  /**
   * Spend a mailed pass (#637): the reset or registration start it carried
   * finished. Rejects when the store cannot be reached.
   */
  spendPass(realmId: string, passHash: string): Promise<void>;
  /** The failure ladder's password-disabled notice (#615), with its pass. */
  readonly passwordDisabledNotices: PasswordDisabledNotices;
  /**
   * The recovery codes' 100-failures notice (#649; ADR-017 Decision 7):
   * claim the account's notice for the next 24 hours and, when this call
   * claimed it, mail `address` after the answer. `true` when this call
   * claimed it, so the caller alerts the operator once a day per account.
   * Rejects when the claim cannot be made.
   */
  recoveryCodesFailed(input: {
    readonly realm: MailRealm;
    readonly userId: string;
  }): Promise<boolean>;
  /**
   * The notice of a wrong second factor after a correct password (#653;
   * ADR-017 Decision 7), the same way: claimed per account for the next 24
   * hours, mailed after the answer when this call claimed it. `true` when
   * this call claimed it. Rejects when the claim cannot be made.
   */
  secondFactorFailed(input: {
    readonly realm: MailRealm;
    readonly userId: string;
  }): Promise<boolean>;
}

/** A password account as the caps read it. */
export interface MailAccount {
  readonly userId: string;
  readonly enabled: boolean;
  /** Whether its address is verified. */
  readonly verified: boolean;
}

/** What {@link createCappedMailer} works with. */
export interface CappedMailerDependencies {
  readonly caps: SendCapStore;
  readonly digests: ServerDigests;
  /** Who signed in from the IP lately: the identifier's account, somebody of the realm (the ladder's known IPs). */
  readonly knownIpOf: (query: {
    readonly realmId: string;
    readonly identifierHmac: string;
    readonly endUserIpHmac: string;
  }) => Promise<KnownEndUserIp>;
  /** The password account the address names in the realm, if any. */
  readonly accountOf: (
    realmId: string,
    address: string
  ) => Promise<MailAccount | undefined>;
  /** The realm of a notice sent outside a request. */
  readonly realmOf: (realmId: string) => Promise<MailRealm | undefined>;
  readonly mail: Pick<RealmEmailService, 'sendEngineMail' | 'canSend'>;
  /** Record that the codes asked for the account's address met the ceiling. */
  readonly recordCeiling: (account: {
    readonly realmId: string;
    readonly userId: string;
  }) => Promise<unknown>;
  /** The address an account's notices go to, if it has one. */
  readonly noticeAddressOf: (account: {
    readonly realmId: string;
    readonly userId: string;
  }) => Promise<string | undefined>;
  /** Count a notice that never reached the realm's mail service, and why. */
  readonly unsent: (
    notice: 'recovery_codes_failed' | 'second_factor_failed',
    result: 'no_address' | 'failed'
  ) => void;
  readonly tasks: BackgroundTasks;
  readonly log: {
    error(details: Record<string, unknown>, message: string): void;
  };
  /**
   * Whether a realm on the mock transport counts as able to send the
   * password-disabled notice: outside production only, where a mock is how
   * a deployment tests its mail.
   */
  readonly mockSends: boolean;
}

/** Where a realm's mail links point. */
function contextOf(realm: MailRealm): EngineMailSendContext {
  // No brand is passed: the realm's mail service draws every mail with the
  // realm's own (`realmMailSource`).
  return realmMailLink(realm);
}

/** The engine's mail over explicit dependencies; {@link createEngineMailer} wires the process's. */
export function createCappedMailer(
  deps: CappedMailerDependencies
): EngineMailer {
  /**
   * Send one mail, rejecting when the transport refused it: the providers
   * answer a refusal rather than throw, and a refusal must reach the
   * background task's log and the hard action's alert. The error names no
   * address (a provider's message may).
   */
  async function send(
    realm: MailRealm,
    address: string,
    mail: EngineMail
  ): Promise<void> {
    const result = await deps.mail.sendEngineMail(
      realm.id,
      address,
      mail,
      contextOf(realm)
    );
    if (!result.success)
      throw new Error('engine mail: the mail transport refused the message');
  }

  /**
   * An address's once-a-day notice, with a fresh pass: sent only under the
   * day's claim. A notice that does not go out (the pass not minted, the
   * transport refused the mail) gives its claim back and rejects, so the
   * caller's alert fires and the next refusal or disable tries again rather
   * than the owner going a day without a pass.
   */
  async function sendOnceADay(
    realm: MailRealm,
    address: string,
    notice: { readonly addressHmac: string; readonly kind: OnceANoticeKind },
    passFlow: MailPassFlow,
    mailOf: (pass: string) => EngineMail
  ): Promise<boolean> {
    return underClaim({ realmId: realm.id, ...notice }, async () => {
      const pass = await deps.caps.mintPass({
        realmId: realm.id,
        addressHmac: notice.addressHmac,
        flow: passFlow,
      });
      await send(realm, address, mailOf(pass));
    });
  }

  /** Run `sendNotice` under the day's claim of `mark`, given back when it fails; `false`, and nothing sent, when it is claimed. */
  async function underClaim(
    mark: Parameters<SendCapStore['claimNotice']>[0],
    sendNotice: () => Promise<void>
  ): Promise<boolean> {
    if (!(await deps.caps.claimNotice(mark))) return false;
    try {
      await sendNotice();
      return true;
    } catch (error) {
      // Best effort: a release that fails leaves the claim to run out.
      await deps.caps.releaseNotice(mark).catch(() => undefined);
      throw error;
    }
  }

  /**
   * What the caps are told of the IP: whether it is known in the realm, which
   * is all an answer depends on, and whether it is a known IP of the
   * address's verified, enabled account, whose mail then still goes out.
   */
  async function knownIpFlags(
    realmId: string,
    address: string,
    identifierHmac: string,
    endUserIpHmac: string | undefined
  ): Promise<{ readonly knownIp: boolean; readonly knownNetwork: boolean }> {
    if (endUserIpHmac === undefined)
      return { knownIp: false, knownNetwork: false };
    const known = await deps.knownIpOf({
      realmId,
      identifierHmac,
      endUserIpHmac,
    });
    if (!known.inRealm) return { knownIp: false, knownNetwork: false };
    // Read for every address from a known network, so whether an IP is
    // the account's own costs nothing more.
    const account = await deps.accountOf(realmId, address);
    return {
      knownNetwork: true,
      knownIp: known.toAccount && account?.enabled === true && account.verified,
    };
  }

  /**
   * The send-ceiling notice, outside the caps: to an enabled account, with a
   * pass for a reset, or, on a registration start, to an address with no
   * account, with a pass for a registration. Claimed only when it has a
   * recipient, so a start that cannot send one does not use up the day's.
   */
  async function ceilingNotice(
    realm: MailRealm,
    address: string,
    addressHmac: string,
    flow: MailPassFlow
  ): Promise<void> {
    const account = await deps.accountOf(realm.id, address);
    let passFlow: MailPassFlow;
    if (account !== undefined) {
      if (!account.enabled) return;
      passFlow = 'reset';
    } else if (flow === 'register') {
      passFlow = 'register';
    } else {
      return;
    }
    await sendOnceADay(
      realm,
      address,
      { addressHmac, kind: 'send_ceiling' },
      passFlow,
      (pass) => ({
        template: 'send_ceiling',
        flow: passFlow,
        pass,
        passExpiresInSeconds: PASS_TTL_SECONDS,
      })
    );
  }

  /** The ceiling in the security log of the enabled account the address names, if any. */
  async function recordCeiling(
    realmId: string,
    address: string
  ): Promise<void> {
    const account = await deps.accountOf(realmId, address);
    if (account?.enabled !== true) return;
    await deps.recordCeiling({ realmId, userId: account.userId });
  }

  /**
   * A notice of the account claimed once a day, keyed on the account rather
   * than an address: the HMAC of `user:<id>`, which no address is. Mailed
   * after the answer when this call claimed it and the account has an
   * address. The address is read there too, so one that cannot be read costs
   * the mail alone, never what the caller does with the claim.
   */
  const onceADayForAccount = async (
    { realm, userId }: { realm: MailRealm; userId: string },
    kind: 'recovery_codes_failed' | 'second_factor_failed',
    what: string
  ): Promise<boolean> => {
    const accountHmac = await deps.digests.identifierDigest({
      realmId: realm.id,
      identifier: `user:${userId}`,
    });
    const claimed = await deps.caps.claimNotice({
      realmId: realm.id,
      addressHmac: accountHmac,
      kind,
    });
    if (!claimed) return false;
    deps.tasks.run(async () => {
      let address: string | undefined;
      try {
        address = await deps.noticeAddressOf({ realmId: realm.id, userId });
      } catch (error) {
        deps.unsent(kind, 'failed');
        throw error;
      }
      if (address === undefined) deps.unsent(kind, 'no_address');
      else await send(realm, address, { template: kind });
    }, `${what} was not sent`);
    return true;
  };

  return Object.freeze({
    async sendCode(
      request: FastifyRequest,
      input: CappedSendInput
    ): Promise<CappedSendOutcome> {
      const { realm, address, mail } = input;
      if (mail !== undefined && !engineMailCarriesCode(mail)) {
        throw new Error(
          'engine mail: only a mail that carries a code goes through the send caps'
        );
      }
      const realmId = realm.id;
      const addressHmac = await deps.digests.identifierDigest({
        realmId,
        identifier: address,
      });
      if (
        input.passAddressHmac !== undefined &&
        addressHmac !== input.passAddressHmac
      ) {
        // The page a mailed pass opened starts a reset or a registration for
        // no client (#637): for the pass's own address only, so nobody uses it
        // to reach another address past a client's own checks.
        return { kind: 'accepted', passUsed: false };
      }
      const endUserIp = input.endUserIp ?? ladderEndUserIp(request).endUserIp;
      const endUserIpHmac =
        endUserIp === undefined || endUserIp === ''
          ? undefined
          : await deps.digests.ipDigest({ realmId, identifier: endUserIp });
      const known = await knownIpFlags(
        realmId,
        address,
        addressHmac,
        endUserIpHmac
      );

      const decision = await deps.caps.reserve({
        realmId,
        addressHmac,
        ...(endUserIpHmac === undefined ? {} : { endUserIpHmac }),
        ...(input.fipaClientId === undefined
          ? {}
          : { clientKey: input.fipaClientId }),
        ...known,
        afterFirstFactor: input.afterFirstFactor === true,
        ...(input.passHash === undefined ? {} : { passHash: input.passHash }),
        ...(input.countQuiet === true ? { countQuiet: true } : {}),
      });

      if (decision.kind !== 'send' && 'tier' in decision && decision.alert) {
        // The operator's alert: this log line is the alerting hook.
        deps.log.error({ realmId, addressHmac }, SEND_CEILING_ALERT);
        deps.tasks.run(
          () => recordCeiling(realmId, address),
          'a send ceiling is missing from the security log of its account'
        );
      }
      // Also for a mail dropped with no 429: its pass is then the only way on.
      if (
        (decision.kind === 'refused' && decision.tier === 'ceiling') ||
        (decision.kind === 'quiet' && 'tier' in decision)
      ) {
        deps.tasks.run(
          () => ceilingNotice(realm, address, addressHmac, input.flow),
          'the send-ceiling notice was not sent'
        );
      }
      if (decision.kind === 'refused') {
        return {
          kind: 'capped',
          retryAfterSeconds: retryAfterSeconds(decision.retryAfterMs),
        };
      }
      if (decision.kind === 'send' && mail !== undefined) {
        deps.tasks.run(
          () => send(realm, address, mail),
          'a mailed code was not sent'
        );
      }
      return {
        kind: 'accepted',
        passUsed: decision.kind === 'send' && decision.passUsed,
      };
    },

    spendPass(realmId: string, passHash: string): Promise<void> {
      return deps.caps.spendPass(realmId, passHash);
    },

    sendUncounted(realm: MailRealm, address: string, mail: EngineMail): void {
      if (engineMailCarriesCode(mail)) {
        throw new Error(
          'engine mail: a mail that carries a code goes through the send caps'
        );
      }
      deps.tasks.run(
        () => send(realm, address, mail),
        'an engine mail was not sent'
      );
    },

    addressChangeTaken(realm: MailRealm, address: string): void {
      deps.tasks.run(async () => {
        const addressHmac = await deps.digests.identifierDigest({
          realmId: realm.id,
          identifier: address,
        });
        await underClaim(
          { realmId: realm.id, addressHmac, kind: 'address_change_taken' },
          () =>
            send(realm, address, {
              template: 'account_exists',
              attempt: 'address_change',
            })
        );
      }, 'the notice of a taken address was not sent');
    },

    recoveryCodesFailed: (
      input: Parameters<EngineMailer['recoveryCodesFailed']>[0]
    ) =>
      onceADayForAccount(
        input,
        'recovery_codes_failed',
        'the recovery-codes-failed notice'
      ),

    secondFactorFailed: (
      input: Parameters<EngineMailer['secondFactorFailed']>[0]
    ) =>
      onceADayForAccount(
        input,
        'second_factor_failed',
        'the wrong-second-factor notice'
      ),

    passwordDisabledNotices: Object.freeze({
      canSend: (realmId: string) =>
        deps.mail.canSend(realmId, { mockSends: deps.mockSends }),
      async passwordDisabled({
        realmId,
        identifier,
      }: {
        realmId: string;
        identifier: string;
      }) {
        const realm = await deps.realmOf(realmId);
        if (realm === undefined)
          throw new Error('the realm of a disabled password is gone');
        const addressHmac = await deps.digests.identifierDigest({
          realmId,
          identifier,
        });
        return sendOnceADay(
          realm,
          identifier,
          { addressHmac, kind: 'password_disabled' },
          'reset',
          (pass) => ({
            template: 'password_disabled',
            pass,
            passExpiresInSeconds: PASS_TTL_SECONDS,
          })
        );
      },
    }),
  });
}

/**
 * The engine's mail of this process: the send caps over its Redis, the
 * ladder's digests and known IPs, its `user_credentials`, `users` and
 * `realms`, and the mail service of every realm. The mail service is read
 * when a mail goes out, so a process may build this before the email plugin
 * registers; every process that holds the failure ladder registers it
 * (`service-roles.ts`).
 *
 * @param tasks - The background tasks its sends run on. Created here when
 *   none is given, which registers an `onClose` hook: a caller that builds
 *   the mailer after the server started creates them while it registers.
 */
export function createEngineMailer(
  fastify: FastifyInstance,
  tasks: BackgroundTasks = createBackgroundTasks(fastify)
): EngineMailer {
  return createCappedMailer({
    caps: createRedisSendCaps(fastify.redis),
    digests: createServerDigests(fastify),
    knownIpOf: (query) => knownEndUserIp(fastify.redis, query),
    async accountOf(realmId, address) {
      const credential =
        await fastify.repositories.userCredentials.findByRealmProviderSub(
          realmId,
          PASSWORD_PROVIDER_TYPE,
          address
        );
      if (!credential) return undefined;
      const user = await fastify.repositories.users.findById(
        realmId,
        credential.userId
      );
      if (!user) return undefined;
      const data = passwordCredentialDataSchema.safeParse(
        credential.credentialData
      );
      return {
        userId: user.id,
        enabled: user.enabled,
        verified: data.success && data.data.email_verified,
      };
    },
    realmOf: (realmId) => fastify.repositories.realms.findById(realmId),
    mail: {
      sendEngineMail: (...args) => fastify.emailService.sendEngineMail(...args),
      canSend: (...args) => fastify.emailService.canSend(...args),
    },
    // No actor and no request: whoever asked for the codes need not be the
    // account's owner, and nothing says they are.
    recordCeiling: ({ realmId, userId }) =>
      fastify.repositories.events.emitInOwnTransaction({
        type: 'urn:qauth:event:user.send_ceiling_reached:v1-rc.0',
        realm: realmId,
        subject: { type: 'user', id: userId },
        data: {},
      }),
    noticeAddressOf: ({ realmId, userId }) =>
      noticeAddressOf(fastify, realmId, userId),
    unsent: (notice, result) => countUnsentNotice(fastify, notice, result),
    tasks,
    log: fastify.log,
    mockSends: env.NODE_ENV !== 'production',
  });
}
