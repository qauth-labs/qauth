import { z } from 'zod';

import { parsePeerAddressList } from './rate-limit';

/**
 * First-party login (ADR-017): the switch of the authorization challenge
 * endpoint, and the backend peers it lets through at their own rate (#646).
 */

/**
 * The bounds of `FIRST_PARTY_AUTH_SESSION_TTL`, in seconds. The auth server's
 * `auth_session` store refuses a lifetime outside them, and keeps its per-user
 * index the longest one past its newest entry.
 */
export const FIRST_PARTY_AUTH_SESSION_TTL_MIN_SECONDS = 60;
export const FIRST_PARTY_AUTH_SESSION_TTL_MAX_SECONDS = 900;

/** Same parsing as `SSF_TRANSMITTER_ENABLED`: `'true'` / `'false'`, blank is unset. */
function strictBoolean(defaultValue: boolean) {
  return z
    .preprocess(
      (value) =>
        typeof value === 'string' && value.trim() === '' ? undefined : value,
      z.enum(['true', 'false']).optional()
    )
    .transform((value) =>
      value === undefined ? defaultValue : value === 'true'
    );
}

export const firstPartyLoginEnvSchema = z.object({
  /**
   * Whether the auth server serves the experimental authorization challenge
   * endpoint of OAuth 2.0 for First-Party Applications,
   * `POST /oauth/authorize-challenge` (ADR-017 Decision 1, #646), and lists
   * it in discovery as `authorization_challenge_endpoint`. Off (the default),
   * the route is not registered and discovery says nothing of it. On, the
   * server logs the experimental item's boot warning (ADR-018 §4).
   *
   * The boot refused it outside the test suites until the end-to-end suite of
   * ADR-017's first phase passed (#666), so it could not be switched on
   * before its abuse controls answered there. Parsed by {@link strictBoolean}.
   */
  FIRST_PARTY_LOGIN_ENABLED: strictBoolean(false),

  /**
   * The egress addresses of the operator's flagged first-party backends
   * (ADR-017 Decision 7, #646): IP addresses and CIDR ranges, in the form
   * `TRUST_PROXY` takes them. A request whose client address (`request.ip`,
   * the TCP peer, or behind QAuth's own proxy the address `TRUST_PROXY`
   * resolves; no other forwarded header is read for it) is listed counts
   * against `FIRST_PARTY_BACKEND_PEER_RATE_LIMIT` per minute at the
   * authorization challenge endpoint, `/oauth/token` and `/oauth/revoke`,
   * instead of the route's own cap: every user of a native app reaches QAuth
   * from its backend's few addresses. It changes only that cap, and only
   * while `FIRST_PARTY_LOGIN_ENABLED` is on.
   *
   * Empty by default, so no address is listed. Set together with
   * `FIRST_PARTY_BACKEND_PEER_RATE_LIMIT` ({@link firstPartyLoginProblems}).
   */
  FIRST_PARTY_BACKEND_PEERS: z
    .string()
    .optional()
    .transform(parsePeerAddressList('FIRST_PARTY_BACKEND_PEERS')),

  /**
   * The requests per minute one address listed in `FIRST_PARTY_BACKEND_PEERS`
   * may make to each of the authorization challenge endpoint, `/oauth/token`
   * and `/oauth/revoke` (#646). No default, and blank is unset: set together
   * with the list.
   */
  FIRST_PARTY_BACKEND_PEER_RATE_LIMIT: z.preprocess(
    // Blank is unset, as an empty FIRST_PARTY_BACKEND_PEERS is, so a blank
    // value meets the set-together check rather than a bare range error.
    (value) =>
      typeof value === 'string' && value.trim() === '' ? undefined : value,
    z.coerce.number().int().min(1).optional()
  ),

  /**
   * How long one `auth_session` transaction of the authorization challenge
   * endpoint lives, in seconds (ADR-017 Decision 6, #647): the rounds of one
   * native sign-in, linked by a handle that changes every round. Absolute,
   * counted from round 0; a round never extends it. Default 600 (10
   * minutes), at least 60, at most 900.
   */
  FIRST_PARTY_AUTH_SESSION_TTL: z.coerce
    .number()
    .int()
    .min(FIRST_PARTY_AUTH_SESSION_TTL_MIN_SECONDS)
    .max(FIRST_PARTY_AUTH_SESSION_TTL_MAX_SECONDS)
    .default(600),
});

/** First-party login environment configuration type. */
export type FirstPartyLoginEnv = z.infer<typeof firstPartyLoginEnvSchema>;

/** The variables {@link firstPartyLoginProblems} reads. */
export interface FirstPartyLoginProblemEnv {
  readonly FIRST_PARTY_BACKEND_PEERS: readonly string[];
  readonly FIRST_PARTY_BACKEND_PEER_RATE_LIMIT?: number | undefined;
}

/** A refusal of the first-party login settings, naming the variable to change. */
export interface FirstPartyLoginProblem {
  readonly variable:
    | 'FIRST_PARTY_BACKEND_PEERS'
    | 'FIRST_PARTY_BACKEND_PEER_RATE_LIMIT';
  readonly message: string;
}

/**
 * The refusals of a boot's first-party login settings (#646): one of
 * `FIRST_PARTY_BACKEND_PEERS` and `FIRST_PARTY_BACKEND_PEER_RATE_LIMIT`
 * without the other (ADR-017 Decision 7). A list without a cap leaves its
 * peers no budget, and a cap without a list applies to no address, while the
 * operator believes the backend is listed. An empty list counts as unset.
 *
 * `FIRST_PARTY_LOGIN_ENABLED` itself is no longer refused: the end-to-end
 * suite of ADR-017's first phase lifted its refusal outside the test suites
 * (#666).
 */
export function firstPartyLoginProblems(
  env: FirstPartyLoginProblemEnv
): FirstPartyLoginProblem[] {
  const problems: FirstPartyLoginProblem[] = [];
  const listed = env.FIRST_PARTY_BACKEND_PEERS.length > 0;
  const capped = env.FIRST_PARTY_BACKEND_PEER_RATE_LIMIT !== undefined;
  if (listed !== capped) {
    const set = listed
      ? 'FIRST_PARTY_BACKEND_PEERS'
      : 'FIRST_PARTY_BACKEND_PEER_RATE_LIMIT';
    const unset = listed
      ? 'FIRST_PARTY_BACKEND_PEER_RATE_LIMIT'
      : 'FIRST_PARTY_BACKEND_PEERS';
    problems.push({
      variable: unset,
      message: `FIRST_PARTY_BACKEND_PEERS and FIRST_PARTY_BACKEND_PEER_RATE_LIMIT are set together, and only ${set} is set: FIRST_PARTY_BACKEND_PEERS lists the first-party backends' egress addresses, and FIRST_PARTY_BACKEND_PEER_RATE_LIMIT is the requests each may make per minute to the authorization challenge endpoint, /oauth/token and /oauth/revoke. Set ${unset} too, or neither.`,
    });
  }
  return problems;
}
