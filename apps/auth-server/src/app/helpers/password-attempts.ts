import {
  createDerivedKeyEmailCodeDigest,
  createDerivedKeyIdentifierDigest,
  createHardActionArming,
  createPasswordAttempts,
  createPasswordHardAction,
  createRedisFailureLadder,
  type EmailCodeDigest,
  END_USER_IP_HMAC_LABEL,
  type HardActionArming,
  type HardActionArmingSources,
  type IdentifierDigest,
  type PasswordAttempts,
  type PasswordDisabledNotices,
  type PasswordHardAction,
  type RedisFailureLadder,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyInstance } from 'fastify';

import {
  clientAddressKey,
  type ClientAddressSource,
  UNKNOWN_CLIENT_ADDRESS,
} from './client-address';
import { cookieDerivedKeyRing } from './cookie-derived-keys';

declare module 'fastify' {
  interface FastifyInstance {
    /**
     * The per-account failure ladder (#615, ADR-017 Decision 7) as the legacy
     * login routes use it: `/auth/login` and `/ui/login` reserve an attempt on
     * it before the password is read, beside their own lock, and settle it
     * after. Registered by the `failureLadder` role plugin.
     */
    passwordAttempts: PasswordAttempts;
  }
}

/**
 * The end-user IP a password attempt hands the failure ladder (#615), as the
 * fields of `fastify.passwordAttempts.reserve`: the client address key
 * (`clientAddressKey`, an IPv6 client by its /64), or no `endUserIp` at all
 * when the request carries no client address.
 *
 * `clientAddressKey` keys every address-less request as one constant
 * (`UNKNOWN_CLIENT_ADDRESS`), as a listener on a Unix socket sees every
 * client. Handed to the ladder, that constant would make all such clients one
 * known IP: a single successful sign-in from any of them would exempt every
 * other from the account's wait for 30 days. Without an `endUserIp` the
 * attempt still counts, but is neither exempted nor recorded as a known IP.
 *
 * Every route that reserves a password attempt passes its request through
 * here, so none hands the ladder the constant.
 */
export function ladderEndUserIp(request: ClientAddressSource): { readonly endUserIp?: string } {
  const key = clientAddressKey(request);
  return key === UNKNOWN_CLIENT_ADDRESS ? {} : { endUserIp: key };
}

/** The keyed HMACs of a process, under the realm's cookie key (ADR-017 Decision 7). */
export interface ServerDigests {
  /** The identifier's HMAC: the ladder's and the send caps' account key. */
  readonly identifierDigest: IdentifierDigest;
  /** The end-user IP's HMAC: how the ladder keeps an IP known, and the send caps key one. */
  readonly ipDigest: IdentifierDigest;
}

/**
 * The identifier and end-user IP digests of this process, under keys the
 * signer derives from the realm's cookie key (`cookie-derived-keys.ts`; no new
 * secret, ADR-017 Decision 7): the failure ladder (#615) and the send caps
 * (#637) key the same account by the same HMAC, so a known IP the ladder
 * recorded is the one a send cap exempts. A process that may not hold the
 * cookie secret, `api` (#497), makes the same digests, and a sign-in with a
 * warm cache makes no signer call.
 */
export function createServerDigests(fastify: FastifyInstance): ServerDigests {
  const keys = cookieDerivedKeyRing(fastify);
  return {
    identifierDigest: createDerivedKeyIdentifierDigest(keys),
    ipDigest: createDerivedKeyIdentifierDigest(keys, END_USER_IP_HMAC_LABEL),
  };
}

/**
 * The email-code digest of this process (#638), under a key derived from the
 * realm's cookie key as the identifier's: the sign-in transaction holds an
 * emailed code only as this keyed HMAC, under a label of its own.
 */
export function createServerEmailCodeDigest(fastify: FastifyInstance): EmailCodeDigest {
  return createDerivedKeyEmailCodeDigest(cookieDerivedKeyRing(fastify));
}

/** The parts of the per-account failure ladder (#615) every password route of a process shares. */
export interface ServerLadderParts {
  /** The identifier's HMAC under the realm's cookie key, the ladder's account key. */
  readonly identifierDigest: IdentifierDigest;
  readonly ladder: RedisFailureLadder;
  readonly hardAction: PasswordHardAction;
  readonly hardActionArmed: HardActionArming;
}

/**
 * What arms the password's hard action in a process (ADR-017 Decision 7),
 * which {@link createServerLadderParts} takes.
 */
export interface ServerHardActionSources {
  /** The owner's password-disabled notice (`createEngineMailer`). */
  readonly notices: PasswordDisabledNotices;
  /**
   * Whether the hosted pages are on (`INTERACTION_UI_ENABLED`): where the
   * owner's reset runs (#642), and the start the disable notice's mailed
   * pass carries (`mailed_pass` interactions, #637).
   */
  readonly hostedPages: boolean;
}

/**
 * The arming of the password's hard action: armed in a realm while the hosted
 * pages are on and the deployment can send the owner the password-disabled
 * notice (`createHardActionArming` asks the notice at every call).
 *
 * ADR-017 Decision 7 arms it only while every account it can reach has a way
 * back that a third party cannot exhaust. On the hosted pages that way is
 * there: the hosted reset (#642) clears the mark, the notice tells the owner
 * (#637), and its mailed pass takes the reset past the per-address send
 * ceiling a third party may hold the address at, on the page its link opens.
 * Without the hosted pages there is no reset, so the hard action stays
 * unarmed: the ladder counts and makes attempts wait, the 100th consecutive
 * failure only logs a warning, and a disabled mark is ignored and cleared by
 * the next successful sign-in. The authenticator app's hard action is armed
 * only while the hosted pages are on too (`totp-sign-in.ts`). Armed, it still
 * reaches only a password whose address the mailbox proved, which the reset
 * by mail reaches (`createPasswordHardAction`).
 */
export function serverHardActionArming(sources: ServerHardActionSources): HardActionArmingSources {
  const { hostedPages, notices } = sources;
  return Object.freeze({ hostedReset: () => hostedPages, notices });
}

/**
 * The failure ladder's parts over the process's Redis, its cookie keys and its
 * `user_credentials` repository: the legacy login routes reach them through
 * {@link createServerPasswordAttempts}, the sign-in engine of the Interaction
 * API directly (#616). Both key an account by the same HMAC of the same
 * cookie key, so one run of failures counts across them.
 *
 * The hard action is armed by {@link serverHardActionArming}: while the hosted
 * pages are on and the owner can be told.
 *
 * A rotation of the realm's cookie key changes every digest: every account's
 * run of failures and known IPs start afresh within a minute of it.
 */
export function createServerLadderParts(
  fastify: FastifyInstance,
  sources: ServerHardActionSources
): ServerLadderParts {
  const { identifierDigest, ipDigest } = createServerDigests(fastify);
  // One source for the arming and for the notice the hard action sends.
  const arming = serverHardActionArming(sources);
  return {
    identifierDigest,
    ladder: createRedisFailureLadder(fastify.redis, { ipDigest }),
    hardAction: createPasswordHardAction({
      credentials: fastify.repositories.userCredentials,
      arming,
      log: fastify.log,
    }),
    hardActionArmed: createHardActionArming(arming),
  };
}

/**
 * Clear the password failures counted under an address of a realm: what the
 * removal of the address's account does (`account-removal.ts`), so a new
 * account of the address starts with none.
 */
export function passwordFailureClearing({
  ladder,
  identifierDigest,
}: Pick<ServerLadderParts, 'ladder' | 'identifierDigest'>): (
  realmId: string,
  identifier: string
) => Promise<void> {
  return async (realmId, identifier) =>
    ladder.reset({
      realmId,
      identifierHmac: await identifierDigest({ realmId, identifier }),
      factor: 'password',
    });
}

/**
 * The failure ladder of this process as the legacy login routes use it
 * (`fastify.passwordAttempts`), over {@link createServerLadderParts}.
 */
export function createServerPasswordAttempts(
  fastify: FastifyInstance,
  sources: ServerHardActionSources
): PasswordAttempts {
  return createPasswordAttempts({ ...createServerLadderParts(fastify, sources), log: fastify.log });
}
