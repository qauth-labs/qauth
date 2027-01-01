import { createHash, randomBytes, randomUUID } from 'node:crypto';

import type { BrowserSession } from '@qauth-labs/fastify-plugin-sessions';
import { TooManyRequestsError } from '@qauth-labs/shared-errors';
import {
  ceremonyPagePath,
  DEVICE_STATUS_PATH,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import { env } from '../../config/env';
import { MINT_TRANSACTION } from '../constants';
import { REDIS_KEYS } from '../constants/redis-keys';
import { DEVICE_CODE_GRANT_TYPE } from '../schemas/oauth';
import {
  CONSENT_STEP,
  consentPersonal,
  consentStep,
} from './authorization-interaction';
import { sessionSignInTimeMs, subjectGrant } from './authorization-subject';
import { liveBrowserSession } from './browser-session';
import {
  ceremonyErrorPageOf,
  ceremonyErrorPageUrl,
} from './ceremony-error-page';
import { clientAddressKey } from './client-address';
import {
  findExceedingAgentScopesForClient,
  unlistedReservedAudiences,
  userGrantDefaultAudience,
} from './client-auth';
import { clientDisplay, declaredText } from './client-display';
import { isAgentClient } from './client-kind';
import { unmetClientSignInPolicy } from './client-sign-in-session';
import { isClientUsable } from './client-status';
import { clientCredentialRefusal } from './client-validity';
import { forcesLoginPrompt } from './consent';
import {
  type DeviceAuthorizationRecord,
  type DeviceDecisionInput,
  findDeviceAuthorizationByUserCode,
  findPendingDeviceAuthorization,
  formatUserCode,
  type FoundDeviceAuthorization,
  normalizeUserCode,
  recordDeviceDecision,
  USER_CODE_LENGTH,
} from './device-authorization';
import { type DeviceAddressContext, deviceLocator } from './device-location';
import { resolveEnvironmentPolicy } from './environment-policy';
import { html, render } from './html';
import {
  type InteractionDecision,
  type InteractionFinished,
  type InteractionState,
  startDeviceInteraction,
} from './interaction';
import { InteractionExpiredError } from './interaction-expired';
import {
  type DeviceRequest,
  eventClientIdOf,
  type InteractionPersonalData,
  type InteractionStep,
  type InteractionTransaction,
} from './interaction-record';
import { consentAudienceOf } from './mapped-audiences';
import {
  grantRequestedScopes,
  registeredResourcesOf,
  resourceScopeDisplay,
} from './protected-resources';
import { buildRealmUrl } from './realm-url';
import { requestRealm } from './request-realm';
import {
  catalogScopeDisplay,
  scopeCatalogOf,
  withCatalogCeiling,
} from './scope-catalog';
import { highestAgentModeInScopes } from './scope-modes';
import { stepUpWindowMs } from './sign-in-policy';
import { evaluateStepUp, isDangerousScope } from './step-up';
import { uiStylesheetLink } from './ui-assets';
import { emitUserEvent, type UserEventOptions } from './user-events';

/**
 * THE DEVICE CODE ENTRY (#660; RFC 8628 §3.3, ADR-020 §3, ADR-019 Decision 6).
 *
 * The person's side of the device authorization grant: `{issuer}/device`,
 * where the user code a device shows is entered on a second device, and the
 * device authorization it names is approved or denied. The device side, the
 * device authorization endpoint and the token endpoint's device grant, is
 * #659's; this side records the decision the polling device finds. The flow
 * graph is `graphs/flows/core/device-grant`.
 *
 * The controls against a code someone else passed on (RFC 8628 §5.4,
 * ADR-020 §3):
 *
 * - The page needs a signed-in browser: one that is signed out goes through
 *   the sign-in first, an `account` interaction that carries the code entry
 *   and starts it once it finishes.
 * - No ceremony URL carries a user code: one `verification_uri_complete`
 *   brought moves into the interaction, and the browser goes to the ceremony
 *   page with the interaction id alone.
 * - An unknown, an expired and a used user code get one answer, the
 *   `device_code` step again with `invalid_user_code`.
 * - Entry is rate-limited per address, per browser session and per user
 *   code, with a hard stop: past a limit every entry is refused until its
 *   window ends, a right code too.
 * - The `device_confirm` step is always asked, also after
 *   `verification_uri_complete`: it warns that nobody else should have given
 *   the person the code, and shows where the request came from (the device's
 *   approximate location and network, from offline databases, its user agent
 *   and its start time) and who the client is.
 * - The consent step always follows, even for a client that may skip consent
 *   elsewhere.
 * - The user code works once: an approval or a denial burns it, and the
 *   polling device gets its tokens or `access_denied`.
 *
 * Each step is an interaction of its own, as a consent after a sign-in is:
 * an answer never changes what an interaction holds. Every ending is audited.
 * An interaction may outlive the codes it is about, so that an answer given
 * after they expired still ends on the page that says so (`expired`): the
 * device authorization's own expiry, read again at every answer, is what
 * refuses it, never the interaction's.
 */

/** The step that asks for the code the device shows. */
export const DEVICE_CODE_STEP = stepUrn('device_code');

/** The step that asks the person to confirm the device in front of them. */
export const DEVICE_CONFIRM_STEP = stepUrn('device_confirm');

/**
 * How a code entry ended, for the page it ends on: `approved` and `denied`
 * as the person decided; `cancelled`, nothing decided; `expired`, the user
 * code expired or was used meanwhile; `refused`, the client may no longer be
 * approved.
 */
export const DEVICE_RESULTS = [
  'approved',
  'denied',
  'cancelled',
  'expired',
  'refused',
] as const;

export type DeviceResult = (typeof DEVICE_RESULTS)[number];

/**
 * The window of every code entry limit, in seconds. Windows follow the
 * clock, one after another from the epoch, so an entry and the counts it
 * gives back belong to one window; a user code that lives across the end of
 * one is counted in each.
 */
export const DEVICE_ENTRY_WINDOW_SECONDS = 15 * 60;

/**
 * The code entry limits, per {@link DEVICE_ENTRY_WINDOW_SECONDS} (ADR-020
 * §3): failed entries from one address (an IPv6 address by its /64, as every
 * other limit counts it), from one browser session and from one account, so
 * that signing in again starts no new count; and entries of one user code,
 * whatever they found. A guess at a code of 8 characters of 20 succeeds once
 * in 25.6 billion; the limits keep a person who mistypes going and stop
 * anyone who guesses. The code's own count also bounds how many people one
 * code passed around can reach.
 *
 * A code a link brought (`verification_uri_complete`) counts under the `link_`
 * limits of its own, so that opened links never use up the entries of a person
 * who types a code.
 */
export const DEVICE_ENTRY_LIMITS = Object.freeze({
  address: 20,
  session: 10,
  account: 20,
  link_address: 20,
  link_session: 10,
  link_account: 20,
  code: 5,
});

type EntryBucket = keyof typeof DEVICE_ENTRY_LIMITS;

const AUTHORIZATION_FAILED = 'urn:qauth:event:authorization.failed:v1-rc.0';

/** What the person answered, as the routes read it by the step grammar. */
export type DeviceAnswer =
  | { readonly step: 'device_code'; readonly userCode: string }
  | { readonly step: 'device_confirm'; readonly decision: 'confirm' | 'deny' }
  | {
      readonly step: 'consent';
      readonly decision: 'allow' | 'deny';
      readonly remember: boolean;
    };

/** What an answer that finished a code entry's interaction asks for next. */
export type DeviceOutcome =
  /** A user code named a pending device authorization: the confirmation is next. */
  | {
      readonly kind: 'found';
      readonly found: FoundDeviceAuthorization;
      readonly userCode: string;
    }
  /** The person confirmed the device: the consent is next. */
  | { readonly kind: 'confirmed' }
  /** The person denied the request at the confirmation. */
  | { readonly kind: 'denied' }
  /** The person answered the consent step, which showed `step`. */
  | {
      readonly kind: 'consent';
      readonly step: InteractionStep;
      readonly decision: 'allow' | 'deny';
      readonly remember: boolean;
    };

/**
 * Starts the sign-in a code entry needs: for a browser that is signed out, or
 * whose session ended or is too old for what is granted. The sign-in carries
 * the code entry, and starts it again once it finishes. Answers where the
 * browser goes.
 */
export type DeviceSignIn = (
  request: FastifyRequest,
  reply: FastifyReply,
  entry: {
    readonly userCode?: string;
    /** The device's client, when the sign-in must meet its own sign-in policy (#1511). */
    readonly clientId?: string;
    /** The sign-in must be a new one (`helpers/new-sign-in.ts`). */
    readonly newSignIn?: true;
    readonly secrets?: readonly string[];
  }
) => Promise<string>;

/** The browser session a code entry is for. */
type EntrySession = Pick<BrowserSession, 'userId' | 'sid' | 'authTime'>;

/** The `device_code` step, with `invalid_user_code` after a code that named nothing. */
export function deviceCodeStep(error?: 'invalid_user_code'): InteractionStep {
  return {
    name: DEVICE_CODE_STEP,
    params: { length: USER_CODE_LENGTH },
    alternatives: [],
    ...(error === undefined ? {} : { error }),
  };
}

/** The `device_confirm` step for the authorization `userCode` (normalized) named. */
export function deviceConfirmStep(
  record: Pick<DeviceAuthorizationRecord, 'createdAt'>,
  userCode: string
): InteractionStep {
  return {
    name: DEVICE_CONFIRM_STEP,
    params: {
      user_code: formatUserCode(userCode),
      requested_at: new Date(record.createdAt).toISOString(),
    },
    alternatives: [],
  };
}

/** The longest user agent the confirmation shows: the step's `user_agent`. */
const USER_AGENT_MAX_LENGTH = 256;

/**
 * The `device_confirm` step's personal data: where the request came from, as
 * the offline databases know its address, and the user agent the device
 * declared. Absent members are unknown; with no location the screen says so.
 */
export function deviceConfirmPersonal(
  record: Pick<DeviceAuthorizationRecord, 'request'>,
  context: DeviceAddressContext
): InteractionPersonalData {
  const userAgent = declaredText(
    record.request.userAgent,
    USER_AGENT_MAX_LENGTH
  );
  return {
    ...(context.location === undefined
      ? {}
      : { location: { ...context.location } }),
    ...(context.network === undefined
      ? {}
      : { network: { ...context.network } }),
    ...(userAgent === undefined ? {} : { user_agent: userAgent }),
  };
}

/**
 * The key one entry bucket counts under in `window`: never the address,
 * session, account or code itself.
 */
function entryKey(
  realmId: string,
  bucket: EntryBucket,
  value: string,
  window: number
): string {
  return REDIS_KEYS.DEVICE_ENTRY_COUNT(
    realmId,
    bucket,
    createHash('sha256').update(value).digest('hex'),
    window
  );
}

/** The window of the clock an entry at `now` counts in. */
function entryWindow(now: number): number {
  return Math.floor(now / (DEVICE_ENTRY_WINDOW_SECONDS * 1000));
}

/**
 * Take one entry from each bucket, counted before anything is looked up, so
 * that entries sent at once cannot all pass a limit none has reached yet:
 * each count is the bucket's own, in order. Every key is the bucket's count
 * in `window`, and lives for two windows from its first entry, so a count
 * given back late still goes to the window that took it, never to the next
 * one; a count left without its expiry, as when a process stops between the
 * two calls, gets it at the next entry. Answers the wait, in seconds, until
 * `window` ends, with every count given back, when a bucket is past its
 * limit; `null` when the entry is within every limit, and counted.
 */
async function takeEntry(
  redis: FastifyInstance['redis'],
  buckets: readonly (readonly [EntryBucket, string])[],
  window: number
): Promise<number | null> {
  let spent = false;
  for (const [bucket, key] of buckets) {
    const count = await redis.incr(key);
    if (count === 1 || (await redis.ttl(key)) < 0) {
      await redis.expire(key, 2 * DEVICE_ENTRY_WINDOW_SECONDS);
    }
    if (count > DEVICE_ENTRY_LIMITS[bucket]) spent = true;
  }
  if (!spent) return null;
  await giveBack(
    redis,
    buckets.map(([, key]) => key)
  );
  const windowEnds = (window + 1) * DEVICE_ENTRY_WINDOW_SECONDS * 1000;
  return Math.max(1, Math.ceil((windowEnds - Date.now()) / 1000));
}

/** Give back one entry to each of `keys`: one a limit refused, or that found its code. */
async function giveBack(
  redis: FastifyInstance['redis'],
  keys: readonly string[]
): Promise<void> {
  for (const key of keys) await redis.decr(key);
}

/** What one entry of a user code found. */
type Entry =
  | {
      readonly kind: 'found';
      readonly found: FoundDeviceAuthorization;
      readonly userCode: string;
    }
  | { readonly kind: 'invalid' }
  | { readonly kind: 'throttled'; readonly retryAfterSeconds: number };

/**
 * Enter `typed` for the session's user: refused while a limit is spent, else
 * looked up. An unknown, an expired and a used code alike are `invalid`, and
 * count against the address, the session and the account; every entry of a
 * well-formed code counts against the code. A refusal and a code that named
 * nothing are audited as `authorization.failed`.
 *
 * @param from - whether the person typed the code or a link brought it: each
 *   has its own counts of failed entries
 */
async function enterUserCode(
  request: FastifyRequest,
  session: Pick<EntrySession, 'userId' | 'sid'>,
  typed: string,
  from: 'typed' | 'link'
): Promise<Entry> {
  const { redis } = request.server;
  const realmId = requestRealm(request).id;
  const normalized = normalizeUserCode(typed);
  const window = entryWindow(Date.now());
  const [address, browser, account] =
    from === 'typed'
      ? (['address', 'session', 'account'] as const)
      : (['link_address', 'link_session', 'link_account'] as const);
  const failures: (readonly [EntryBucket, string])[] = [
    [address, entryKey(realmId, address, clientAddressKey(request), window)],
    [browser, entryKey(realmId, browser, session.sid, window)],
    [account, entryKey(realmId, account, session.userId, window)],
  ];
  const buckets = [...failures];
  if (normalized !== null)
    buckets.push(['code', entryKey(realmId, 'code', normalized, window)]);
  const audit: UserEventOptions = {
    realmId,
    userId: session.userId,
    clientId: null,
    actor: 'user',
  };

  const wait = await takeEntry(redis, buckets, window);
  if (wait !== null) {
    await emitUserEvent(
      request,
      AUTHORIZATION_FAILED,
      { error: 'slow_down', reason: 'user_code_entry_throttled' },
      audit
    );
    return { kind: 'throttled', retryAfterSeconds: wait };
  }
  const found =
    normalized === null
      ? undefined
      : await findDeviceAuthorizationByUserCode(redis, realmId, normalized);
  if (found === undefined || normalized === null) {
    await emitUserEvent(
      request,
      AUTHORIZATION_FAILED,
      { error: 'invalid_request', reason: 'user_code_invalid' },
      audit
    );
    return { kind: 'invalid' };
  }
  // A code that found its device authorization is no failed entry.
  await giveBack(
    redis,
    failures.map(([, key]) => key)
  );
  return { kind: 'found', found, userCode: normalized };
}

/** What every interaction of a code entry starts with: the session it is for. */
interface EntryContinuation {
  readonly session: EntrySession;
  /** The flow secrets a finished interaction left, when this one follows it. */
  readonly secrets?: readonly string[];
  /** The finished interaction's absolute expiry, when this one follows it. */
  readonly expiresAt?: number;
  readonly locale?: string;
}

/** The transaction, the carried session and what an interaction of a code entry goes on with. */
function entryStart(continuation: EntryContinuation) {
  const { session } = continuation;
  const transaction: InteractionTransaction = {
    userId: session.userId,
    sid: session.sid,
    authTime: session.authTime,
    amr: [],
  };
  return {
    transaction,
    carriedSession: { userId: session.userId, sid: session.sid },
    ...(continuation.secrets === undefined
      ? {}
      : { secrets: continuation.secrets }),
    ...(continuation.expiresAt === undefined
      ? {}
      : { expiresAt: continuation.expiresAt }),
    ...(continuation.locale === undefined
      ? {}
      : { locale: continuation.locale }),
  };
}

/** The ceremony page of a new interaction. */
function ceremonyPageUrl(request: FastifyRequest, id: string): string {
  return buildRealmUrl(requestRealm(request), ceremonyPagePath(id));
}

/**
 * Start a code entry for a signed-in browser (#660) and answer where the
 * browser goes: the confirmation when `userCode`, brought by
 * `verification_uri_complete`, names a pending device authorization, else the
 * `device_code` step, with `invalid_user_code` when it named nothing. The
 * code is entered as a typed one is, with the limits of links; past one, the
 * step starts empty, and the person can still type the code there.
 *
 * @throws {InvalidRequestError} when the interaction cannot be held
 */
export async function startDeviceEntry(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  continuation: EntryContinuation & { readonly userCode?: string }
): Promise<string> {
  const start = entryStart(continuation);
  if (continuation.userCode !== undefined) {
    const entry = await enterUserCode(
      request,
      continuation.session,
      continuation.userCode,
      'link'
    );
    if (entry.kind === 'found') {
      return startConfirmation(
        fastify,
        request,
        reply,
        continuation,
        entry.found,
        entry.userCode
      );
    }
    if (entry.kind === 'invalid') {
      const started = await startDeviceInteraction(request, reply, {
        request: { phase: 'entry' },
        step: deviceCodeStep('invalid_user_code'),
        ...start,
      });
      return ceremonyPageUrl(request, started.id);
    }
  }
  const started = await startDeviceInteraction(request, reply, {
    request: { phase: 'entry' },
    step: deviceCodeStep(),
    ...start,
  });
  return ceremonyPageUrl(request, started.id);
}

/**
 * The client of a device authorization while it may still be approved: it
 * exists, is enabled and not suspended, holds the device grant, and was not
 * suspended since the authorization started. `null` otherwise.
 */
async function approvableClient(
  fastify: FastifyInstance,
  realmId: string,
  record: DeviceAuthorizationRecord
) {
  const client = await fastify.repositories.oauthClients.findById(
    realmId,
    record.clientRowId
  );
  if (client === undefined || client.clientId !== record.clientId) return null;
  if (
    !isClientUsable(client) ||
    !client.grantTypes.includes(DEVICE_CODE_GRANT_TYPE)
  )
    return null;
  if (clientCredentialRefusal(client, record.createdAt) !== null) return null;
  return client;
}

/**
 * Start the confirmation of the device authorization a user code named, and
 * answer where the browser goes: its ceremony page, or the page that says the
 * client may no longer be approved.
 */
async function startConfirmation(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  continuation: EntryContinuation,
  found: FoundDeviceAuthorization,
  userCode: string
): Promise<string> {
  const realm = requestRealm(request);
  const { record } = found;
  const audit: UserEventOptions = {
    realmId: realm.id,
    userId: continuation.session.userId,
    clientId: eventClientIdOf({ request: { client_id: record.clientId } }),
    actor: 'user',
  };
  const client = await approvableClient(fastify, realm.id, record);
  if (client === null) {
    await emitUserEvent(
      request,
      AUTHORIZATION_FAILED,
      { error: 'unauthorized_client', reason: 'device_client_unusable' },
      audit
    );
    return deviceEndUrl(fastify, request, 'refused');
  }
  const locator = await deviceLocator(
    {
      ...(env.DEVICE_LOCATION_DB_PATH === undefined
        ? {}
        : { location: env.DEVICE_LOCATION_DB_PATH }),
      ...(env.DEVICE_NETWORK_DB_PATH === undefined
        ? {}
        : { network: env.DEVICE_NETWORK_DB_PATH }),
    },
    request.log
  );
  const request_: DeviceRequest = {
    phase: 'found',
    client_id: record.clientId,
    userCode,
    codeHash: found.codeHash,
    authorizationId: record.id,
  };
  const started = await startDeviceInteraction(request, reply, {
    request: request_,
    step: deviceConfirmStep(record, userCode),
    personal: deviceConfirmPersonal(
      record,
      locator.locate(record.request.ipAddress)
    ),
    // Who the client is (#593): a device authorization has no redirect URI.
    client: clientDisplay(client),
    ...entryStart(continuation),
  });
  return ceremonyPageUrl(request, started.id);
}

/**
 * Decide an answer to a step of a code entry, once the turn is taken, and
 * keep what it asks for next with `decided`. Runs no engine round: nobody
 * signs in. A code that named nothing shows `device_code` again with
 * `invalid_user_code`; an entry past a limit is refused with `429` and its
 * `Retry-After`, which gives the turn back; anything else finishes the
 * interaction, and {@link finishDeviceInteraction} acts on it.
 *
 * @throws {InteractionExpiredError} for an answer to a step the record's
 *   phase does not hold, which no server writes
 * @throws {TooManyRequestsError} for an entry past a limit
 */
export async function decideDeviceAnswer(
  request: FastifyRequest,
  reply: FastifyReply,
  state: Extract<InteractionState, { readonly purpose: 'device' }>,
  answer: DeviceAnswer,
  decided: (outcome: DeviceOutcome) => void
): Promise<InteractionDecision> {
  const { userId, sid } = state.transaction;
  if (userId === undefined || sid === undefined)
    throw new InteractionExpiredError();
  if (state.step.name === DEVICE_CODE_STEP && answer.step === 'device_code') {
    if (state.request.phase !== 'entry') throw new InteractionExpiredError();
    const entry = await enterUserCode(
      request,
      { userId, sid },
      answer.userCode,
      'typed'
    );
    if (entry.kind === 'throttled') {
      reply.header('Retry-After', String(entry.retryAfterSeconds));
      throw new TooManyRequestsError('The code entry is throttled.');
    }
    if (entry.kind === 'invalid')
      return { kind: 'step', step: deviceCodeStep('invalid_user_code') };
    decided({ kind: 'found', found: entry.found, userCode: entry.userCode });
    return { kind: 'finished' };
  }
  if (state.request.phase !== 'found') throw new InteractionExpiredError();
  if (
    state.step.name === DEVICE_CONFIRM_STEP &&
    answer.step === 'device_confirm'
  ) {
    decided({ kind: answer.decision === 'confirm' ? 'confirmed' : 'denied' });
    return { kind: 'finished' };
  }
  if (state.step.name === CONSENT_STEP && answer.step === 'consent') {
    // A consent that names no client was never shown who it is for.
    if (state.client === undefined) throw new InteractionExpiredError();
    decided({
      kind: 'consent',
      step: state.step,
      decision: answer.decision,
      remember: answer.remember,
    });
    return { kind: 'finished' };
  }
  throw new InteractionExpiredError();
}

/** The session a person approved a device in ended while the approval was written. */
class ApprovingSessionEndedError extends Error {
  constructor() {
    super('the session that approved a device has ended');
    this.name = 'ApprovingSessionEndedError';
  }
}

/** The scopes a consent step showed, which the interaction holds. */
function shownScopes(step: InteractionStep): string[] {
  return (step.params['scopes'] as readonly { readonly scope: string }[]).map(
    (entry) => entry.scope
  );
}

/** The resources a consent step showed. */
function shownResources(step: InteractionStep): string[] {
  return [...(step.params['resources'] as readonly string[])];
}

/** Order-independent equality of two scope or resource sets. */
function sameSet(a: readonly string[], b: readonly string[]): boolean {
  const left = new Set(a);
  const right = new Set(b);
  return (
    left.size === right.size && [...right].every((value) => left.has(value))
  );
}

/**
 * Act on a code entry's interaction that just finished (#660) and answer
 * where the browser goes:
 *
 * - `found`: the `device_confirm` step, in a new interaction.
 * - Every later answer first reads the device authorization again by the
 *   hash its user code led to: one that expired, or that another answer
 *   decided meanwhile, ends as `expired`.
 * - `confirmed`: the consent step, in a new interaction, always, with the
 *   client's display data. A client that may no longer be approved ends as
 *   `refused`; a session that ended meanwhile, or that does not meet the
 *   client's own sign-in policy (#1511), signs in again.
 * - `denied`, or a consent `deny`: the denial is recorded, which burns the
 *   user code, and the device gets `access_denied`.
 * - A consent `allow`, with the consent page's guards: the session again,
 *   the client again, the agent scope cap, the QAuth API audiences, the
 *   scopes the step showed still allowed, and the step-up gate, whose fresh
 *   sign-in starts the code entry again. Then the approval is recorded, which
 *   burns the user code, with the remembered grant and the events in one
 *   transaction; the device gets its tokens at its next poll.
 */
export async function finishDeviceInteraction(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  result: Extract<InteractionFinished, { readonly purpose: 'device' }>,
  outcome: DeviceOutcome,
  signIn: DeviceSignIn
): Promise<string> {
  const realm = requestRealm(request);
  const { userId, sid, authTime } = result.transaction;
  if (userId === undefined || sid === undefined || authTime === undefined) {
    throw new Error('a device code entry is for a browser session');
  }
  const continuation: EntryContinuation = {
    session: { userId, sid, authTime },
    secrets: result.continuation.secrets,
    expiresAt: result.continuation.expiresAt,
    ...(result.continuation.locale === undefined
      ? {}
      : { locale: result.continuation.locale }),
  };
  if (outcome.kind === 'found') {
    return startConfirmation(
      fastify,
      request,
      reply,
      continuation,
      outcome.found,
      outcome.userCode
    );
  }
  const held = result.request;
  if (held.phase !== 'found')
    throw new Error('a device code entry decided before a code named it');
  const audit: UserEventOptions = {
    realmId: realm.id,
    userId,
    clientId: eventClientIdOf(result),
    actor: 'user',
  };
  const ended = async (): Promise<string> => {
    await emitUserEvent(
      request,
      AUTHORIZATION_FAILED,
      { error: 'expired_token', reason: 'device_authorization_ended' },
      audit
    );
    return deviceEndUrl(fastify, request, 'expired');
  };
  const refuse = async (error: string, reason: string): Promise<string> => {
    await emitUserEvent(
      request,
      AUTHORIZATION_FAILED,
      { error, reason },
      audit
    );
    return deviceEndUrl(fastify, request, 'refused');
  };
  // The sign-in runs under the client's own sign-in policy when it has one
  // (#1511): one made under the realm's alone could fail the check below again.
  const signInAgain = (
    client: { readonly clientId: string; readonly signInPolicy: unknown },
    newSignIn = false
  ) =>
    signIn(request, reply, {
      userCode: held.userCode,
      ...(client.signInPolicy === null ? {} : { clientId: client.clientId }),
      ...(newSignIn ? { newSignIn: true as const } : {}),
      secrets: result.continuation.secrets,
    });

  const pending = await findPendingDeviceAuthorization(
    fastify.redis,
    realm.id,
    held.codeHash
  );
  if (pending === undefined || pending.record.id !== held.authorizationId)
    return ended();
  const { record } = pending;

  // A decision is claimed first, its records written, and only then
  // published to the polling device: a device never acts on a decision whose
  // records are not stored, and of two answers only one writes them.
  const decide = async (
    write: () => Promise<unknown>,
    decision: DeviceDecisionInput
  ): Promise<boolean> =>
    (await recordDeviceDecision(
      fastify.redis,
      realm.id,
      held.codeHash,
      write,
      decision
    )) === 'decided';

  const deny = async (): Promise<string> => {
    const denied = await decide(
      () =>
        emitUserEvent(
          request,
          'urn:qauth:event:consent.denied:v1-rc.0',
          { error: 'access_denied', reason: 'device_authorization_denied' },
          audit
        ),
      { kind: 'denied' }
    );
    return denied ? deviceEndUrl(fastify, request, 'denied') : ended();
  };
  if (
    outcome.kind === 'denied' ||
    (outcome.kind === 'consent' && outcome.decision === 'deny')
  ) {
    return deny();
  }

  const client = await approvableClient(fastify, realm.id, record);
  if (client === null)
    return refuse('unauthorized_client', 'device_client_unusable');
  // The session again, with its account: one that ended or was disabled since
  // signs in again, and the code entry starts over after it.
  const session = await liveBrowserSession(fastify, realm.id, sid, userId);
  if (session === null) return signInAgain(client);
  // The client's own sign-in policy (#1511): the browser's session may have
  // been made under a looser one. Asked before the consent is shown and again
  // on its answer, as an admin may tighten it in between.
  const unmet = await unmetClientSignInPolicy(fastify, client, session);
  if (unmet !== null) {
    await emitUserEvent(
      request,
      'urn:qauth:event:step_up.required:v1-rc.0',
      { reason: unmet },
      audit
    );
    return signInAgain(client);
  }
  const registered = await registeredResourcesOf(fastify, realm.id, record);
  // The realm's scope catalog (#702): the consent texts, and the ceiling it
  // puts on the client's own list.
  const catalog = await scopeCatalogOf(fastify, realm.id);

  if (outcome.kind === 'confirmed') {
    // ADR-020 §3: the consent step always follows, whatever the client may
    // skip elsewhere and whatever the account consented to before.
    const step = consentStep(record.scopes, record.resources, {
      // With the resources the realm's audience mappers add (#703), so the
      // screen still names every place the token may be used.
      clientAudience: await consentAudienceOf(fastify, {
        realmId: realm.id,
        client,
        scopes: record.scopes,
        defaultAudience: userGrantDefaultAudience(client),
        resources: record.resources,
      }),
      agent: isAgentClient(client),
      // The device grant takes no `authorization_details`.
      agentTask: null,
      ssoMaxLifespan: realm.ssoMaxLifespan,
      resourceScope: (scope) =>
        resourceScopeDisplay(
          scope,
          client,
          record.resources,
          registered,
          continuation.locale === undefined ? [] : [continuation.locale]
        ),
      catalogScope: (scope) =>
        catalogScopeDisplay(
          scope,
          catalog,
          continuation.locale === undefined ? [] : [continuation.locale]
        ),
    });
    if (typeof step === 'string') return refuse(step, 'consent_unshowable');
    const started = await startDeviceInteraction(request, reply, {
      request: held,
      step,
      personal: await consentPersonal(fastify, step, session),
      client: clientDisplay(client),
      ...entryStart(continuation),
    });
    return ceremonyPageUrl(request, started.id);
  }

  // The consent's `allow`. The grant is the scope set the step showed, never
  // a field of the answer, and the step was built from the authorization.
  const { step, remember } = outcome;
  const scopes = shownScopes(step);
  const resources = shownResources(step);
  if (
    !sameSet(scopes, record.scopes) ||
    !sameSet(resources, record.resources)
  ) {
    return refuse('invalid_scope', 'consent_scope_mismatch');
  }
  // ADR-007 §2: the agent scope-mode cap, against the client as it is now.
  if (findExceedingAgentScopesForClient(scopes.join(' '), client).length > 0) {
    return refuse('invalid_scope', 'agent_scope_mode_exceeded');
  }
  // #509: a QAuth API audience only for a client that lists it.
  if (unlistedReservedAudiences(client, resources).length > 0) {
    return refuse('invalid_target', 'reserved_audience_not_listed');
  }
  // ADR-014 §11: only for the client the step showed, agent or not.
  if ((step.params['agent'] !== undefined) !== isAgentClient(client)) {
    return refuse('invalid_scope', 'client_agent_changed');
  }
  // Each scope still in the client's allowlist and open to it in the realm's
  // scope catalog (#702), or still granted by a registered protected
  // resource the authorization names (#1087).
  const ceiling = withCatalogCeiling(client, catalog);
  if (
    !sameSet(
      grantRequestedScopes(scopes.join(' '), ceiling, resources, registered),
      scopes
    )
  ) {
    return refuse('invalid_scope', 'consent_scope_mismatch');
  }
  // ADR-007 §2: the step-up gate. A sign-in too old for a dangerous scope, or
  // a client that forces a fresh login, signs in again first.
  const forcedLogin = forcesLoginPrompt(client);
  const stepUp = evaluateStepUp({
    requestedScopes: scopes,
    priorConsentScopes: [],
    prompt: null,
    maxAgeSeconds: null,
    authTimeMs: sessionSignInTimeMs(session),
    nowMs: Date.now(),
    freshAuthWindowMs: await stepUpWindowMs(fastify, {
      realmId: realm.id,
      clientId: client.clientId,
    }),
    enforceDangerousStepUp: resolveEnvironmentPolicy(client, realm)
      .agentStepUpEnforced,
    forceFreshLogin: forcedLogin,
  });
  if (stepUp.requiresFreshLogin) {
    await emitUserEvent(
      request,
      'urn:qauth:event:step_up.required:v1-rc.0',
      {
        reason: forcedLogin
          ? 'native_profile_login_required'
          : 'fresh_authentication_required',
        ...(stepUp.dangerous.length > 0
          ? { dangerousScopes: stepUp.dangerous }
          : {}),
      },
      audit
    );
    return signInAgain(client, true);
  }

  const grant = subjectGrant(session);
  const agentClient = isAgentClient(client);
  const dangerous = scopes.filter(isDangerousScope);
  // The remembered grant and the events are committed in one transaction
  // before the approval is published: a poll that redeems it finds the
  // consent its refresh token stands on, and writes that fail publish
  // nothing, so the code can be entered again.
  //
  // The approval is a row of `authorization_codes` too, under the session it
  // was given in, locked as a code's mint locks it: whatever ends the
  // person's codes (a sign-out, a new password, a withdrawn consent) ends an
  // approval the device has not collected, and one after the end is refused.
  const grantId = randomUUID();
  const approve = () =>
    decide(
      () =>
        fastify.db.transaction(async (tx) => {
          if (
            !(await fastify.repositories.sessions.lockLive(
              realm.id,
              session.sid,
              tx
            ))
          ) {
            throw new ApprovingSessionEndedError();
          }
          await fastify.repositories.authorizationCodes.create(
            {
              id: grantId,
              // Nobody is given this value: the row is found by its id alone.
              code: randomBytes(32).toString('base64url'),
              issuedVia: 'device_authorization',
              oauthClientId: client.id,
              userId,
              sessionId: session.sid,
              redirectUri: null,
              codeChallenge: null,
              codeChallengeMethod: null,
              scopes,
              resource: resources,
              remembered: remember,
              agentClient,
              // An upstream sign-in's approval ends with its linked account.
              authTime: grant.authTime,
              upstream: grant.authTime === null ? null : grant.upstream,
              ...(grant.silentSignIn === undefined
                ? {}
                : { silentSignIn: grant.silentSignIn }),
              expiresAt: record.expiresAt,
            },
            tx
          );
          if (remember) {
            await fastify.repositories.oauthConsents.upsertGrant(
              realm.id,
              userId,
              client.id,
              scopes,
              resources,
              tx
            );
          }
          if (dangerous.length > 0) {
            const scopeMode = agentClient
              ? highestAgentModeInScopes(scopes)
              : null;
            await emitUserEvent(
              request,
              'urn:qauth:event:step_up.elevated:v1-rc.0',
              {
                scopes,
                dangerousScopes: dangerous,
                ...(scopeMode === null ? {} : { scopeMode }),
                authenticatedAt: new Date(session.authTime).toISOString(),
              },
              { ...audit, tx }
            );
          }
          await emitUserEvent(
            request,
            'urn:qauth:event:consent.granted:v1-rc.0',
            {
              scopes,
              remembered: remember,
              ...(dangerous.length > 0 ? { dangerousScopes: dangerous } : {}),
            },
            { ...audit, tx }
          );
        }, MINT_TRANSACTION),
      {
        kind: 'approved',
        approval: {
          grantId,
          userId,
          authTime: grant.authTime,
          amr: grant.amr === null ? null : [...grant.amr],
          upstream: grant.upstream,
          ...(grant.silentSignIn === undefined
            ? {}
            : { silentSignIn: grant.silentSignIn }),
          assuranceLevel: grant.assuranceLevel,
          sessionExpiresAt: grant.sessionExpiresAt,
          remembered: remember,
          agentClient,
        },
      }
    );
  let approved: boolean;
  try {
    approved = await approve();
  } catch (error) {
    if (error instanceof ApprovingSessionEndedError) return signInAgain(client);
    throw error;
  }
  if (!approved) return ended();
  return deviceEndUrl(fastify, request, 'approved');
}

/**
 * Start the code entry a sign-in carried (#660), once the `account`
 * interaction it ran in has finished, and answer where the browser goes. The
 * session it signed in is read again: one already gone ends as `refused`.
 */
export async function continueDeviceEntryAfterSignIn(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  finished: Pick<
    Extract<InteractionFinished, { readonly purpose: 'account' }>,
    'request' | 'transaction' | 'continuation'
  >
): Promise<string> {
  const { userId, sid } = finished.transaction;
  const session =
    userId === undefined || sid === undefined
      ? null
      : await liveBrowserSession(
          fastify,
          requestRealm(request).id,
          sid,
          userId
        );
  if (session === null) return deviceEndUrl(fastify, request, 'refused');
  const userCode = finished.request.device?.userCode;
  return startDeviceEntry(fastify, request, reply, {
    session,
    secrets: finished.continuation.secrets,
    ...(finished.continuation.locale === undefined
      ? {}
      : { locale: finished.continuation.locale }),
    ...(userCode === undefined ? {} : { userCode }),
  });
}

/**
 * Where a cancelled interaction of a code entry goes: the page that says
 * nothing was decided. The device authorization stays pending until it
 * expires, and its user code may be entered again.
 */
export function cancelDeviceInteraction(
  fastify: FastifyInstance,
  request: FastifyRequest
): string {
  return deviceEndUrl(fastify, request, 'cancelled');
}

/**
 * The page a code entry ends on: the realm's ceremony error page with
 * `device_finished` and `result` when it names one, else the auth server's
 * own page, `{issuer}/device/status?result=…`.
 */
export function deviceEndUrl(
  fastify: FastifyInstance,
  request: FastifyRequest,
  result: DeviceResult
): string {
  const realm = requestRealm(request);
  const errorPage = ceremonyErrorPageOf(fastify, realm);
  if (errorPage !== null) {
    return ceremonyErrorPageUrl(request, errorPage, 'device_finished', {
      result,
    });
  }
  return buildRealmUrl(realm, `${DEVICE_STATUS_PATH}?result=${result}`);
}

/** What the auth server's own page says, by how the code entry ended. */
const PAGES: Readonly<
  Record<DeviceResult, { readonly title: string; readonly text: string }>
> = {
  approved: {
    title: 'Return to your device',
    text: 'You approved the request. Your device signs in on its own within a few seconds; you can close this page.',
  },
  denied: {
    title: 'The request is denied',
    text: 'Your device will not be signed in. If you did not start this request, nothing more needs doing.',
  },
  cancelled: {
    title: 'Nothing was decided',
    text: 'Your device is not signed in. Until its code expires, you can enter the code again to decide.',
  },
  expired: {
    title: 'This code can no longer be used',
    text: 'It expired, or it was used already. Start again on your device to get a new code.',
  },
  refused: {
    title: 'This request cannot be approved',
    text: 'The app on your device may no longer sign in here. Start again on your device, or ask the app’s provider for help.',
  },
};

/**
 * The page a code entry ends on (`GET /device/status`): what its `result`
 * says, one of {@link DEVICE_RESULTS}; any other value, or none, reads as
 * `expired`, the page that claims nothing was decided here. A realm that
 * names its ceremony error page gets `303` to it with the same result.
 * Nothing is cached, and no `Referer` leaves it.
 */
export function answerDeviceStatus(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  result: unknown
): FastifyReply {
  const ending: DeviceResult =
    typeof result === 'string' &&
    (DEVICE_RESULTS as readonly string[]).includes(result)
      ? (result as DeviceResult)
      : 'expired';
  reply.header('Cache-Control', 'no-store');
  reply.header('Referrer-Policy', 'no-referrer');
  if (ceremonyErrorPageOf(fastify, requestRealm(request)) !== null) {
    return reply.redirect(deviceEndUrl(fastify, request, ending), 303);
  }
  const { title, text } = PAGES[ending];
  const body = render(
    html`<!doctype html>
      <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <meta name="robots" content="noindex" />
          <title>${title} — QAuth</title>
          ${uiStylesheetLink()}
        </head>
        <body>
          <main class="card">
            <h1>${title}</h1>
            <p>${text}</p>
          </main>
        </body>
      </html>`
  );
  reply.header('Content-Type', 'text/html; charset=utf-8');
  return reply.code(200).send(body);
}
