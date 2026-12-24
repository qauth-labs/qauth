import type { BrowserSession } from '@qauth-labs/fastify-plugin-sessions';
import type { FastifyInstance } from 'fastify';

import { REDIS_KEYS } from '../constants/redis-keys';

/**
 * The per-session values that are not part of the session (#488): a Redis
 * hash beside it, keyed by its realm and `sid`, that never reaches Postgres.
 *
 * The session service stores only the authentication. Losing these values
 * costs the user a repeated step at most, never a session.
 *
 * Each value is its own hash field, so a write sets only what it names.
 */
export interface SessionSideRecord {
  /**
   * The identifier of the credential the user signed in with (#230: its
   * `external_sub`), shown on the consent screen. Absent for a sign-in that
   * had none, and after the record is lost; the screen then shows the user id.
   */
  identifier?: string;
  /**
   * CSRF token for the cookie-authed JSON API (`POST /auth/link/wallet`).
   * Long-lived per session, minted lazily by the deprecated `GET /consents`, validated via the
   * `X-CSRF-Token` header on state-changing JSON requests. The custom header
   * forces a CORS preflight, so naive cross-site CSRF is blocked even before
   * the token comparison runs.
   */
  apiCsrfToken?: string;
}

/** What {@link writeSessionSideRecord} sets; a field left out is kept. */
export interface SessionSideRecordUpdate {
  identifier?: string;
  apiCsrfToken?: string;
}

/** The hash fields. */
const FIELD = {
  identifier: 'identifier',
  apiCsrfToken: 'apiCsrfToken',
} as const;

function sideRecordKey(realmId: string, sid: string): string {
  return REDIS_KEYS.BROWSER_SESSION_SIDE_RECORD(realmId, sid);
}

/**
 * The session's side record. An absent record reads as an empty one; a field
 * this module does not write is left out.
 */
export async function readSessionSideRecord(
  fastify: FastifyInstance,
  session: Pick<BrowserSession, 'realmId' | 'sid'>
): Promise<SessionSideRecord> {
  const fields = await fastify.redis.hgetall(sideRecordKey(session.realmId, session.sid));
  const record: SessionSideRecord = {};
  for (const [field, value] of Object.entries(fields ?? {})) {
    if (field === FIELD.identifier) record.identifier = value;
    else if (field === FIELD.apiCsrfToken) record.apiCsrfToken = value;
  }
  return record;
}

/**
 * Set the named values on the session's side record and make the record
 * expire with the session's absolute end, so it never outlives the session
 * and a write never extends it.
 */
export async function writeSessionSideRecord(
  fastify: FastifyInstance,
  session: Pick<BrowserSession, 'realmId' | 'sid' | 'expiresAt'>,
  update: SessionSideRecordUpdate
): Promise<void> {
  const fields: Record<string, string> = {};
  if (update.identifier !== undefined) fields[FIELD.identifier] = update.identifier;
  if (update.apiCsrfToken !== undefined) fields[FIELD.apiCsrfToken] = update.apiCsrfToken;
  if (Object.keys(fields).length === 0) return;
  const key = sideRecordKey(session.realmId, session.sid);
  const results = await fastify.redis
    .multi()
    .hset(key, fields)
    .pexpireat(key, session.expiresAt)
    .exec();
  // A MULTI reports a failed command in its results, not by rejecting.
  const failed = results?.find(([error]) => error !== null);
  if (failed) throw failed[0];
}

/** Drop a session's side record, when the session ends. */
export async function deleteSessionSideRecord(
  fastify: Pick<FastifyInstance, 'redis'>,
  realmId: string,
  sid: string
): Promise<void> {
  await fastify.redis.del(sideRecordKey(realmId, sid));
}
