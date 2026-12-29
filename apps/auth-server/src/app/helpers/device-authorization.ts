import { createHash, randomBytes, randomInt, randomUUID } from 'node:crypto';

import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import { REDIS_KEYS } from '../constants/redis-keys';

/**
 * THE DEVICE AUTHORIZATION STORE (RFC 8628, #659; ADR-018 §3, ADR-020 §3).
 *
 * A device authorization request (`POST /oauth/device_authorization`) starts
 * one here: a device code the client polls the token endpoint with, and a
 * user code the person types on a second device. Everything lives in Redis
 * until shortly after the codes expire, as the rest of a ceremony's state
 * does; losing it costs the person a new code on the device, never a token.
 *
 * - The device code is 32 random bytes (256 bits, RFC 8628 §5.2 "a very high
 *   entropy code"), base64url. Only its SHA-256 is stored: every key below is
 *   named by that hash, and no value holds the code.
 * - The user code is 8 characters of the base-20 consonant alphabet of RFC
 *   8628 §6.1, with no vowel and no character that reads as another, shown as
 *   `XXXX-XXXX`. Only its SHA-256 is stored too, as the key of an index that
 *   names the device code's hash.
 * - Both codes live {@link DEFAULT_DEVICE_CODE_LIFETIME_SECONDS} by default
 *   (`DEVICE_CODE_LIFETIME`). Each works once: the user code is burned by the
 *   decision it leads to, the device code by the redemption that issues its
 *   tokens.
 * - The record keeps the request's context: the client address, the
 *   `User-Agent` and the start time, which the code-entry page shows the
 *   person (ADR-020 §3, #660).
 *
 * The keys of one authorization, all per realm and named by the device
 * code's hash `h`:
 *
 * - `DEVICE_AUTHORIZATION(h)`: the record, written once (`SET NX`).
 * - `DEVICE_USER_CODE(userCodeHash)`: the user code's index, `h`, until the
 *   codes expire or a decision burns it.
 * - `DEVICE_DECISION(h)`: the person's decision, written once (`SET NX`) by
 *   the code-entry side: approved, with the sign-in the tokens describe, or
 *   denied.
 * - `DEVICE_POLL_WINDOW(h)` and `DEVICE_POLL_STATE(h)`: the polling interval
 *   and the `slow_down` count (RFC 8628 §3.5).
 * - `DEVICE_REDEMPTION(h)`: the redemption, written once (`SET NX`): the
 *   refresh family it started, so a second redemption can revoke it.
 * - `DEVICE_REPLAY(h)`: set by a second redemption, so a first one still
 *   issuing its tokens revokes them itself once it has committed.
 *
 * Every key but the user code's index outlives the codes by
 * {@link DEVICE_AUTHORIZATION_RECORD_GRACE_MS}, so a device that polls late
 * is told `expired_token`, and a device code presented again after its
 * redemption is still recognised as the replay it is.
 */

/** RFC 8628 §6.1: the base-20 set of A–Z with no vowel ("BCDFGHJKLMNPQRSTVWXZ"). */
export const USER_CODE_ALPHABET = 'BCDFGHJKLMNPQRSTVWXZ';

/** How many characters of {@link USER_CODE_ALPHABET} a user code has: 20^8, about 34.5 bits. */
export const USER_CODE_LENGTH = 8;

/** The device code's random bytes: 256 bits, base64url (43 characters). */
const DEVICE_CODE_BYTES = 32;

/** A device code as QAuth issues it: 43 base64url characters. */
const DEVICE_CODE_PATTERN = /^[A-Za-z0-9_-]{43}$/;

/** How long a device code and its user code live by default, in seconds (ADR-020 §3). */
export const DEFAULT_DEVICE_CODE_LIFETIME_SECONDS = 300;

/** The polling interval the response names by default, in seconds (RFC 8628 §3.2). */
export const DEFAULT_DEVICE_CODE_POLL_INTERVAL_SECONDS = 5;

/** What one `slow_down` adds to the interval, in seconds (RFC 8628 §3.5). */
export const SLOW_DOWN_INCREMENT_SECONDS = 5;

/**
 * How long the keys of an authorization outlive its codes: a device that
 * polls after the expiry is told `expired_token`, not `invalid_grant`, and a
 * device code redeemed and presented again within it is a replay.
 */
export const DEVICE_AUTHORIZATION_RECORD_GRACE_MS = 15 * 60 * 1000;

/** The longest `User-Agent` kept, as the account page keeps it. */
const USER_AGENT_MAX_LENGTH = 1024;

/** Collisions of a new user code are retried this many times in all. */
const MAX_USER_CODE_ATTEMPTS = 5;

type Redis = FastifyInstance['redis'];

const recordSchema = z.object({
  id: z.uuid(),
  realmId: z.string().min(1),
  clientRowId: z.string().min(1),
  clientId: z.string().min(1),
  scopes: z.array(z.string()),
  resources: z.array(z.string()),
  interval: z.int().min(1),
  createdAt: z.int().min(0),
  expiresAt: z.int().min(0),
  userCodeHash: z.string().regex(/^[0-9a-f]{64}$/),
  request: z.object({
    ipAddress: z.string().nullable(),
    userAgent: z.string().nullable(),
  }),
});

/**
 * One device authorization, as {@link startDeviceAuthorization} stored it.
 * Holds neither code.
 */
export type DeviceAuthorizationRecord = z.infer<typeof recordSchema>;

const approvalSchema = z.object({
  /**
   * The approval's row in `authorization_codes` (`device_authorization`),
   * which the redemption spends: what ends the person's access spends it
   * first, and the device then gets nothing.
   */
  grantId: z.uuid(),
  userId: z.string().min(1),
  authTime: z.int().min(1).nullable(),
  amr: z.array(z.string()).nullable(),
  upstream: z.string().nullable(),
  /** As `AuthorizationCodeGrant`; an approval of an older release has none. */
  silentSignIn: z.boolean().optional(),
  assuranceLevel: z.string().nullable(),
  sessionExpiresAt: z.int().min(0).nullable(),
  remembered: z.boolean(),
  agentClient: z.boolean(),
});

/**
 * What the person's approval binds, as the code-entry side knows it (#660):
 * the fields an authorization code binds for the same tokens
 * (`AuthorizationCodeGrant`), less those a browser redirect alone has
 * (`redirect_uri`, PKCE, `nonce`, `state`, `dpop_jkt`).
 *
 * The consent basis is not among them: the consent screen is always shown
 * for this grant (ADR-020 §3), so the approval is always the user's own, and
 * a refresh family starts only under a stored consent that covers it.
 * Neither is a browser session's `sid`: the session that approved is on the
 * other device, and the device's tokens do not name it. The approval's row
 * (`grantId`) names it, so the end of that session ends the approval.
 */
export type DeviceAuthorizationApproval = z.infer<typeof approvalSchema>;

const decisionSchema = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('approved'),
    decidedAt: z.int(),
    approval: approvalSchema,
  }),
  z.object({ kind: z.literal('denied'), decidedAt: z.int() }),
]);

/** The person's decision on a device authorization. */
export type DeviceAuthorizationDecision = z.infer<typeof decisionSchema>;

const pollStateSchema = z.object({
  interval: z.int().min(1),
  slowDowns: z.int().min(0),
});

const redemptionSchema = z.object({
  redeemedAt: z.int(),
  /** The refresh family the redemption started; null when it started none. */
  refreshFamilyId: z.uuid().nullable(),
  /**
   * True when the code issued nothing: a refusal spent it, or issuing failed
   * after the redemption was recorded. Presenting such a code again is no
   * replay: there is nothing to revoke.
   */
  spent: z.boolean(),
});

/** What the redemption of a device code recorded. */
export type DeviceAuthorizationRedemption = z.infer<typeof redemptionSchema>;

/** A device code: 256 random bits, base64url. */
export function generateDeviceCode(): string {
  return randomBytes(DEVICE_CODE_BYTES).toString('base64url');
}

/** Whether `value` has the shape of a device code, so a junk value never reaches Redis. */
export function isDeviceCode(value: unknown): value is string {
  return typeof value === 'string' && DEVICE_CODE_PATTERN.test(value);
}

/** What Redis keys a device authorization by: the device code's SHA-256, hex. */
export function deviceCodeHash(deviceCode: string): string {
  return createHash('sha256').update(deviceCode).digest('hex');
}

/**
 * A user code: {@link USER_CODE_LENGTH} characters drawn uniformly from
 * {@link USER_CODE_ALPHABET} (RFC 8628 §6.1), shown in two groups of four,
 * `XXXX-XXXX`.
 */
export function generateUserCode(): string {
  let code = '';
  for (let i = 0; i < USER_CODE_LENGTH; i++) {
    code += USER_CODE_ALPHABET[randomInt(USER_CODE_ALPHABET.length)];
  }
  return `${code.slice(0, 4)}-${code.slice(4)}`;
}

/**
 * The user code a person typed, as QAuth compares it (RFC 8628 §6.1): upper
 * case, without the spaces and dashes the display adds or the person typed.
 * `null` when what is left is not {@link USER_CODE_LENGTH} characters of
 * {@link USER_CODE_ALPHABET}: such input names no code, and is never looked
 * up.
 */
export function normalizeUserCode(input: string): string | null {
  // Bounded before the work: a typed code is nine characters, a few more with spaces.
  if (input.length > 64) return null;
  const compact = input.replace(/[\s-]/g, '').toUpperCase();
  if (compact.length !== USER_CODE_LENGTH) return null;
  for (const character of compact) {
    if (!USER_CODE_ALPHABET.includes(character)) return null;
  }
  return compact;
}

/** A normalized user code ({@link normalizeUserCode}) as it is shown: `XXXX-XXXX`. */
export function formatUserCode(normalized: string): string {
  return `${normalized.slice(0, 4)}-${normalized.slice(4)}`;
}

/** What Redis keys a user code's index by: the normalized code's SHA-256, hex. */
export function userCodeHash(normalized: string): string {
  return createHash('sha256').update(normalized).digest('hex');
}

/** Parse a JSON value read from Redis, or `null` when it is absent or not of `schema`. */
function parseStored<T>(value: string | null, schema: z.ZodType<T>): T | null {
  if (value === null) return null;
  try {
    const parsed = schema.safeParse(JSON.parse(value));
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}

/** When every key of an authorization but the user code's index goes. */
function keptUntil(
  record: Pick<DeviceAuthorizationRecord, 'expiresAt'>
): number {
  return record.expiresAt + DEVICE_AUTHORIZATION_RECORD_GRACE_MS;
}

/** What a device authorization request asks for, once its client and scopes are checked. */
export interface DeviceAuthorizationStart {
  readonly realmId: string;
  /** The client's row id (`oauth_clients.id`), which the token request must match. */
  readonly clientRowId: string;
  /** The client's `client_id`, for the code-entry page. */
  readonly clientId: string;
  readonly scopes: readonly string[];
  /** RFC 8707 resource indicators, the access token's `aud` at the token endpoint. */
  readonly resources: readonly string[];
  /** The codes' lifetime, in seconds. */
  readonly lifetimeSeconds: number;
  /** The polling interval the response names, in seconds. */
  readonly intervalSeconds: number;
  /** The client address of the request. */
  readonly ipAddress: string | null;
  /** The request's `User-Agent`, as sent. */
  readonly userAgent: string | null;
}

/** A started device authorization: the two codes, answered once and never kept, and the record. */
export interface StartedDeviceAuthorization {
  readonly deviceCode: string;
  /** The user code as shown, `XXXX-XXXX`. */
  readonly userCode: string;
  readonly record: DeviceAuthorizationRecord;
}

/**
 * Start a device authorization (RFC 8628 §3.1, §3.2): mint both codes and
 * store the record and the user code's index, to expire with the codes.
 *
 * A user code already held by a live authorization of the realm is drawn
 * again; 256 random bits never collide, so a device code that does is a
 * fault.
 */
export async function startDeviceAuthorization(
  redis: Redis,
  start: DeviceAuthorizationStart,
  now: number = Date.now()
): Promise<StartedDeviceAuthorization> {
  const expiresAt = now + start.lifetimeSeconds * 1000;
  const deviceCode = generateDeviceCode();
  const codeHash = deviceCodeHash(deviceCode);

  for (let attempt = 1; ; attempt++) {
    const userCode = generateUserCode();
    const userHash = userCodeHash(normalizeUserCode(userCode) as string);
    const claimed = await redis.set(
      REDIS_KEYS.DEVICE_USER_CODE(start.realmId, userHash),
      codeHash,
      'PXAT',
      expiresAt,
      'NX'
    );
    if (claimed !== 'OK') {
      if (attempt === MAX_USER_CODE_ATTEMPTS) {
        throw new Error(
          'no free user code was drawn for a device authorization'
        );
      }
      continue;
    }
    const record = recordSchema.parse({
      id: randomUUID(),
      realmId: start.realmId,
      clientRowId: start.clientRowId,
      clientId: start.clientId,
      scopes: [...start.scopes],
      resources: [...start.resources],
      interval: start.intervalSeconds,
      createdAt: now,
      expiresAt,
      userCodeHash: userHash,
      request: {
        ipAddress: start.ipAddress,
        userAgent:
          start.userAgent === null
            ? null
            : start.userAgent.slice(0, USER_AGENT_MAX_LENGTH),
      },
    });
    const stored = await redis.set(
      REDIS_KEYS.DEVICE_AUTHORIZATION(start.realmId, codeHash),
      JSON.stringify(record),
      'PXAT',
      keptUntil(record),
      'NX'
    );
    if (stored !== 'OK') throw new Error('a device code was minted twice');
    return { deviceCode, userCode, record };
  }
}

/** A device authorization found by one of its codes: its record, and the key it is held under. */
export interface FoundDeviceAuthorization {
  /** The device code's hash, which names every key of the authorization. */
  readonly codeHash: string;
  readonly record: DeviceAuthorizationRecord;
}

/**
 * The device authorization a device code names in `realmId`, past its expiry
 * too while its keys are kept; `undefined` for a code QAuth does not know.
 */
export async function findDeviceAuthorization(
  redis: Redis,
  realmId: string,
  deviceCode: string
): Promise<FoundDeviceAuthorization | undefined> {
  if (!isDeviceCode(deviceCode)) return undefined;
  const codeHash = deviceCodeHash(deviceCode);
  const record = parseStored(
    await redis.get(REDIS_KEYS.DEVICE_AUTHORIZATION(realmId, codeHash)),
    recordSchema
  );
  // A record of another realm is never under this realm's key; checked all
  // the same, so a misfiled record answers as no record.
  if (record === null || record.realmId !== realmId) return undefined;
  return { codeHash, record };
}

/**
 * The device authorization a user code names in `realmId`, for the
 * code-entry side (#660): `undefined` for a code that is unknown, expired or
 * used, alike, so the caller can give all three one answer. Burns nothing:
 * the decision does ({@link decideDeviceAuthorization}).
 */
export async function findDeviceAuthorizationByUserCode(
  redis: Redis,
  realmId: string,
  typed: string,
  now: number = Date.now()
): Promise<FoundDeviceAuthorization | undefined> {
  const normalized = normalizeUserCode(typed);
  if (normalized === null) return undefined;
  const codeHash = await redis.get(
    REDIS_KEYS.DEVICE_USER_CODE(realmId, userCodeHash(normalized))
  );
  if (codeHash === null) return undefined;
  const record = parseStored(
    await redis.get(REDIS_KEYS.DEVICE_AUTHORIZATION(realmId, codeHash)),
    recordSchema
  );
  if (record === null || record.realmId !== realmId || record.expiresAt <= now)
    return undefined;
  if ((await readDeviceDecision(redis, realmId, codeHash)) !== undefined)
    return undefined;
  return { codeHash, record };
}

/**
 * The device authorization held under `codeHash` in `realmId` while a person
 * may still decide it (#660): before its codes expire, and with no decision
 * yet; `undefined` otherwise, alike for one that is unknown, expired or
 * decided. The code-entry side reads it again by the hash its user code led
 * to, never by the user code: a code typed again could name another one.
 */
export async function findPendingDeviceAuthorization(
  redis: Redis,
  realmId: string,
  codeHash: string,
  now: number = Date.now()
): Promise<FoundDeviceAuthorization | undefined> {
  const record = parseStored(
    await redis.get(REDIS_KEYS.DEVICE_AUTHORIZATION(realmId, codeHash)),
    recordSchema
  );
  if (record === null || record.realmId !== realmId || record.expiresAt <= now)
    return undefined;
  if ((await readDeviceDecision(redis, realmId, codeHash)) !== undefined)
    return undefined;
  return { codeHash, record };
}

/** What {@link claimDeviceDecision} found. */
export type DeviceDecisionClaim =
  /** This answer holds the decision: it writes its records, then publishes or releases it. */
  | 'claimed'
  /** Another answer holds it, or decided already: this one may decide nothing. */
  | 'already_decided'
  /** The codes expired, or the authorization is not known. */
  | 'expired';

/**
 * Claim the decision on a device authorization for one answer (#660), before
 * the answer writes anything: of two answers at once only one holds it. The
 * holder writes its events, and for an approval the remembered grant, and
 * only then publishes the decision with {@link decideDeviceAuthorization}, so
 * a polling device never acts on a decision whose records are not committed;
 * when those writes fail it gives the claim back with
 * {@link releaseDeviceDecision}, and the code may be entered again. A claim
 * the process never publishes nor releases keeps the authorization
 * undecided: the device is answered `expired_token` once it expires.
 */
export async function claimDeviceDecision(
  redis: Redis,
  realmId: string,
  codeHash: string,
  now: number = Date.now()
): Promise<DeviceDecisionClaim> {
  const record = parseStored(
    await redis.get(REDIS_KEYS.DEVICE_AUTHORIZATION(realmId, codeHash)),
    recordSchema
  );
  if (record === null || record.realmId !== realmId || record.expiresAt <= now)
    return 'expired';
  const written = await redis.set(
    REDIS_KEYS.DEVICE_DECISION_CLAIM(realmId, codeHash),
    String(now),
    'PXAT',
    keptUntil(record),
    'NX'
  );
  return written === 'OK' ? 'claimed' : 'already_decided';
}

/**
 * Give back a claim whose answer recorded nothing (#660): its writes failed,
 * so the authorization is pending again, and another answer may decide it.
 */
export async function releaseDeviceDecision(
  redis: Redis,
  realmId: string,
  codeHash: string
): Promise<void> {
  await redis.del(REDIS_KEYS.DEVICE_DECISION_CLAIM(realmId, codeHash));
}

/** A decision a person makes on a device authorization. */
export type DeviceDecisionInput =
  | {
      readonly kind: 'approved';
      readonly approval: DeviceAuthorizationApproval;
    }
  | { readonly kind: 'denied' };

/**
 * Decide a device authorization for one answer (#660): claim the decision,
 * run `write`, which stores the answer's records, and publish the decision
 * only once `write` has finished, so the polling device never acts on a
 * decision whose records are not stored. A `write` that throws gives the
 * claim back and publishes nothing; an answer that finds the decision
 * claimed or decided runs no `write`. The decision is published as of its
 * claim: records written for a live authorization keep their decision even
 * when the codes expire while they are written, and the device is answered
 * `expired_token` all the same.
 */
export async function recordDeviceDecision(
  redis: Redis,
  realmId: string,
  codeHash: string,
  write: () => Promise<unknown>,
  decision: DeviceDecisionInput,
  now: number = Date.now()
): Promise<DeviceDecisionOutcome> {
  const claim = await claimDeviceDecision(redis, realmId, codeHash, now);
  if (claim !== 'claimed') return claim;
  try {
    await write();
  } catch (error) {
    await releaseDeviceDecision(redis, realmId, codeHash);
    throw error;
  }
  return decideDeviceAuthorization(redis, realmId, codeHash, decision, now);
}

/** What {@link decideDeviceAuthorization} did. */
export type DeviceDecisionOutcome =
  /** The decision is recorded and the user code burned. */
  | 'decided'
  /** Another decision came first; this one changed nothing. */
  | 'already_decided'
  /** The codes expired, or the authorization is not known: nothing was recorded. */
  | 'expired';

/**
 * Record the person's decision on a device authorization (#660): once, the
 * first decision wins, and the user code is burned with it, so the code
 * cannot be typed again (ADR-020 §3, single use). The polling device learns
 * it at its next token request: tokens after an approval, `access_denied`
 * after a denial (RFC 8628 §3.5). An answer publishes it under its
 * {@link claimDeviceDecision} claim, once its records are committed
 * ({@link recordDeviceDecision}).
 */
export async function decideDeviceAuthorization(
  redis: Redis,
  realmId: string,
  codeHash: string,
  decision: DeviceDecisionInput,
  now: number = Date.now()
): Promise<DeviceDecisionOutcome> {
  const record = parseStored(
    await redis.get(REDIS_KEYS.DEVICE_AUTHORIZATION(realmId, codeHash)),
    recordSchema
  );
  if (record === null || record.realmId !== realmId || record.expiresAt <= now)
    return 'expired';
  const stored = decisionSchema.parse(
    decision.kind === 'approved'
      ? { kind: 'approved', decidedAt: now, approval: decision.approval }
      : { kind: 'denied', decidedAt: now }
  );
  const written = await redis.set(
    REDIS_KEYS.DEVICE_DECISION(realmId, codeHash),
    JSON.stringify(stored),
    'PXAT',
    keptUntil(record),
    'NX'
  );
  // Burned either way: a code whose authorization is decided names nothing
  // a person may decide again.
  await redis.del(REDIS_KEYS.DEVICE_USER_CODE(realmId, record.userCodeHash));
  return written === 'OK' ? 'decided' : 'already_decided';
}

/** The person's decision on a device authorization, or `undefined` while there is none. */
export async function readDeviceDecision(
  redis: Redis,
  realmId: string,
  codeHash: string
): Promise<DeviceAuthorizationDecision | undefined> {
  return (
    parseStored(
      await redis.get(REDIS_KEYS.DEVICE_DECISION(realmId, codeHash)),
      decisionSchema
    ) ?? undefined
  );
}

/** What a poll of a pending authorization answers (RFC 8628 §3.5). */
export type DevicePoll =
  /** The device waited long enough: `authorization_pending`. */
  | { readonly kind: 'pending'; readonly interval: number }
  /**
   * The device polled before its interval had passed: `slow_down`, and the
   * interval is now `interval`, five seconds longer, for this and every later
   * request. `slowDowns` counts the `slow_down` answers this authorization
   * has had.
   */
  | {
      readonly kind: 'slow_down';
      readonly interval: number;
      readonly slowDowns: number;
    };

/**
 * Count a token request for an authorization the person has not decided, and
 * hold the device to its polling interval (RFC 8628 §3.5): a request that
 * comes before the interval has passed since the last one is a `slow_down`,
 * which adds {@link SLOW_DOWN_INCREMENT_SECONDS} to the interval for this and
 * every later request and starts the wait again.
 *
 * The interval's window is one key written with `SET NX PX`, so of two
 * requests at once only one is let through.
 */
export async function pollDeviceAuthorization(
  redis: Redis,
  found: FoundDeviceAuthorization
): Promise<DevicePoll> {
  const { codeHash, record } = found;
  const stateKey = REDIS_KEYS.DEVICE_POLL_STATE(record.realmId, codeHash);
  const windowKey = REDIS_KEYS.DEVICE_POLL_WINDOW(record.realmId, codeHash);
  const state = parseStored(await redis.get(stateKey), pollStateSchema) ?? {
    interval: record.interval,
    slowDowns: 0,
  };
  const opened = await redis.set(
    windowKey,
    '1',
    'PX',
    state.interval * 1000,
    'NX'
  );
  if (opened === 'OK') return { kind: 'pending', interval: state.interval };

  const slowed = {
    interval: state.interval + SLOW_DOWN_INCREMENT_SECONDS,
    slowDowns: state.slowDowns + 1,
  };
  await redis
    .multi()
    .set(stateKey, JSON.stringify(slowed), 'PXAT', keptUntil(record))
    .set(windowKey, '1', 'PX', slowed.interval * 1000)
    .exec();
  return { kind: 'slow_down', ...slowed };
}

/**
 * Record the redemption of a device code: once, so of two token requests
 * with the code only one issues tokens (RFC 8628 §3.5 grants "the" access
 * token once). `false` when the code was redeemed, or burned, before.
 *
 * A refusal that spends the grant (a disabled account, the agent-mode cap)
 * records a redemption with no family, so the code issues nothing after it.
 */
export async function redeemDeviceAuthorization(
  redis: Redis,
  found: FoundDeviceAuthorization,
  refreshFamilyId: string | null,
  now: number = Date.now()
): Promise<boolean> {
  const redemption = redemptionSchema.parse({
    redeemedAt: now,
    refreshFamilyId,
    spent: false,
  });
  const written = await redis.set(
    REDIS_KEYS.DEVICE_REDEMPTION(found.record.realmId, found.codeHash),
    JSON.stringify(redemption),
    'PXAT',
    keptUntil(found.record),
    'NX'
  );
  return written === 'OK';
}

/**
 * Spend a device code a refusal ends (a disabled account, a suspended client,
 * the agent-mode cap): once, so it issues nothing after the refusal. `false`
 * when the code was redeemed, or spent, before.
 */
export async function spendDeviceAuthorization(
  redis: Redis,
  found: FoundDeviceAuthorization,
  now: number = Date.now()
): Promise<boolean> {
  const spent = redemptionSchema.parse({
    redeemedAt: now,
    refreshFamilyId: null,
    spent: true,
  });
  const written = await redis.set(
    REDIS_KEYS.DEVICE_REDEMPTION(found.record.realmId, found.codeHash),
    JSON.stringify(spent),
    'PXAT',
    keptUntil(found.record),
    'NX'
  );
  return written === 'OK';
}

/**
 * Mark this request's redemption as spent once issuing its tokens failed:
 * nothing was issued, so the code presented again is refused as spent, not
 * as a replay. Only over a redemption that is there (`XX`).
 */
export async function markDeviceRedemptionSpent(
  redis: Redis,
  found: FoundDeviceAuthorization,
  now: number = Date.now()
): Promise<void> {
  const spent = redemptionSchema.parse({
    redeemedAt: now,
    refreshFamilyId: null,
    spent: true,
  });
  await redis.set(
    REDIS_KEYS.DEVICE_REDEMPTION(found.record.realmId, found.codeHash),
    JSON.stringify(spent),
    'PXAT',
    keptUntil(found.record),
    'XX'
  );
}

/** The redemption of a device code, or `undefined` while it has none. */
export async function readDeviceRedemption(
  redis: Redis,
  found: FoundDeviceAuthorization
): Promise<DeviceAuthorizationRedemption | undefined> {
  return (
    parseStored(
      await redis.get(
        REDIS_KEYS.DEVICE_REDEMPTION(found.record.realmId, found.codeHash)
      ),
      redemptionSchema
    ) ?? undefined
  );
}

/**
 * Mark a device code as presented again after its redemption. A redemption
 * still issuing its tokens reads the mark once it has committed
 * ({@link deviceReplayMarked}) and revokes what it issued: the replay's own
 * revocation may have run before those tokens were there to find.
 */
export async function markDeviceReplay(
  redis: Redis,
  found: FoundDeviceAuthorization
): Promise<void> {
  await redis.set(
    REDIS_KEYS.DEVICE_REPLAY(found.record.realmId, found.codeHash),
    '1',
    'PXAT',
    keptUntil(found.record)
  );
}

/** Whether a device code was presented again after its redemption ({@link markDeviceReplay}). */
export async function deviceReplayMarked(
  redis: Redis,
  found: FoundDeviceAuthorization
): Promise<boolean> {
  return (
    (await redis.get(
      REDIS_KEYS.DEVICE_REPLAY(found.record.realmId, found.codeHash)
    )) !== null
  );
}

/**
 * The form body without the members sent with no value, which RFC 8628 §3.1
 * treats as omitted: an empty member is dropped, and so are the empty values
 * of a repeated one (`resource=&resource=…`), which is dropped too once none
 * is left. A repeated member keeps its array, so a parameter that may appear
 * once is still refused when two values remain. A body that is not an
 * object is returned as it came.
 */
export function withoutEmptyParameters<Body>(body: Body): Body {
  if (typeof body !== 'object' || body === null || Array.isArray(body))
    return body;
  const kept: [string, unknown][] = [];
  for (const [name, value] of Object.entries(body)) {
    if (value === '') continue;
    if (Array.isArray(value)) {
      const values = value.filter((member) => member !== '');
      if (values.length > 0) kept.push([name, values]);
      continue;
    }
    kept.push([name, value]);
  }
  return Object.fromEntries(kept) as Body;
}
