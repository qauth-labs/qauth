import { z } from 'zod';

import {
  type ChangeDirection,
  compareDirection,
  sameEntries,
} from './direction';
import {
  SIGN_IN_METHODS,
  SIGN_IN_POLICY_GROUP,
  type SignInMethod,
  type SignInMfaMode,
  STEP_UP_FRESH_SIGN_IN_MAX_SECONDS,
} from './groups';

/**
 * A CLIENT'S OWN SIGN-IN POLICY (ADR-020 §2 B, issue #1511): the same four
 * settings as the realm's `signIn` group, each `null` where the client asks
 * for nothing beyond its realm's. It is stored on the client
 * (`oauth_clients.sign_in_policy`), never in the realm's policies.
 *
 * It can only be stricter. {@link clientSignInPolicyIssues} names every
 * member looser than the realm's, which the admin API and a realm import
 * refuse; the sign-in engine applies the stricter of the two on every round
 * whatever is stored, so a realm tightened after the client still bounds it.
 *
 * The schemas and the directions are the realm fields' own, so a method, a
 * mode or a bound added there is one here.
 */

/** A client's own sign-in policy: `null` for a member it does not set. */
export interface ClientSignInPolicy {
  readonly methods: SignInMethod[] | null;
  readonly mfa: SignInMfaMode | null;
  readonly passkeyFirst: boolean | null;
  readonly stepUp: { readonly freshSignInSeconds: number | null };
}

/** The settings of the realm's `signIn` group a client's own are compared with. */
export interface RealmSignInSettings {
  readonly methods: readonly SignInMethod[];
  readonly mfa: SignInMfaMode;
  readonly passkeyFirst: boolean;
  readonly stepUp: { readonly freshSignInSeconds: number };
}

/** The schema of a stored client sign-in policy: every member present, no other. */
export const CLIENT_SIGN_IN_POLICY_SCHEMA = z.strictObject({
  methods: SIGN_IN_POLICY_GROUP.methods.schema.nullable(),
  mfa: SIGN_IN_POLICY_GROUP.mfa.schema.nullable(),
  passkeyFirst: SIGN_IN_POLICY_GROUP.passkeyFirst.schema.nullable(),
  stepUp: z.strictObject({
    freshSignInSeconds:
      SIGN_IN_POLICY_GROUP.stepUp.freshSignInSeconds.schema.nullable(),
  }),
});

/** A client that sets nothing of its own. */
export const NO_CLIENT_SIGN_IN_POLICY: ClientSignInPolicy = Object.freeze({
  methods: null,
  mfa: null,
  passkeyFirst: null,
  stepUp: Object.freeze({ freshSignInSeconds: null }),
});

/**
 * What a member the client does not set asks for: nothing, the loosest value
 * the realm's field takes. A change is placed against it, so setting a member
 * tightens and clearing one loosens.
 */
const LOOSEST: RealmSignInSettings = Object.freeze({
  methods: SIGN_IN_METHODS,
  mfa: 'off',
  passkeyFirst: false,
  stepUp: Object.freeze({
    freshSignInSeconds: STEP_UP_FRESH_SIGN_IN_MAX_SECONDS,
  }),
});

/** Each member: its path, its field's direction and how it is read from a policy. */
const MEMBERS = Object.freeze([
  {
    path: 'methods',
    direction: SIGN_IN_POLICY_GROUP.methods.direction,
    of: (policy: ClientSignInPolicy | RealmSignInSettings): unknown =>
      policy.methods,
    looser: 'allows a sign-in method the realm does not',
  },
  {
    path: 'mfa',
    direction: SIGN_IN_POLICY_GROUP.mfa.direction,
    of: (policy: ClientSignInPolicy | RealmSignInSettings): unknown =>
      policy.mfa,
    looser: 'asks for less MFA than the realm does',
  },
  {
    path: 'passkeyFirst',
    direction: SIGN_IN_POLICY_GROUP.passkeyFirst.direction,
    of: (policy: ClientSignInPolicy | RealmSignInSettings): unknown =>
      policy.passkeyFirst,
    looser: 'does not ask for a passkey first, and the realm does',
  },
  {
    path: 'stepUp.freshSignInSeconds',
    direction: SIGN_IN_POLICY_GROUP.stepUp.freshSignInSeconds.direction,
    of: (policy: ClientSignInPolicy | RealmSignInSettings): unknown =>
      policy.stepUp.freshSignInSeconds,
    looser: 'counts a sign-in as fresh for longer than the realm does',
  },
] as const);

/** Which way a member moves from `before` to `after`: `neutral` when they are the same. */
function movement(
  direction: (typeof MEMBERS)[number]['direction'],
  before: unknown,
  after: unknown
): ChangeDirection {
  if (before === after || sameEntries(before, after)) return 'neutral';
  return compareDirection(direction, before, after);
}

/** One member of a client's sign-in policy the realm's does not allow. */
export interface ClientSignInPolicyIssue {
  /** The member, in dot notation: `stepUp.freshSignInSeconds`. */
  readonly path: (typeof MEMBERS)[number]['path'];
  readonly message: string;
}

/**
 * Every member of `policy` looser than the realm's own: the client may leave
 * one out, and may not set one that asks for less. Empty when it is as strict
 * or stricter throughout.
 */
export function clientSignInPolicyIssues(
  policy: ClientSignInPolicy,
  realm: RealmSignInSettings
): ClientSignInPolicyIssue[] {
  return MEMBERS.flatMap(({ path, direction, of, looser }) => {
    const value = of(policy);
    if (value === null || movement(direction, of(realm), value) !== 'loosening')
      return [];
    return [
      {
        path,
        message: `${looser}; a client's sign-in policy can only be stricter`,
      },
    ];
  });
}

/**
 * Which way a change of a client's sign-in policy moves: a loosening when any
 * member asks for less than it did, whatever the others do. A member the
 * client does not set asks for nothing, so clearing one loosens; setting one
 * to what it already asked for in effect is no change.
 */
export function clientSignInPolicyDirection(
  before: ClientSignInPolicy | null,
  after: ClientSignInPolicy | null
): ChangeDirection {
  const moves = MEMBERS.map(({ direction, of }) =>
    movement(
      direction,
      of(before ?? NO_CLIENT_SIGN_IN_POLICY) ?? of(LOOSEST),
      of(after ?? NO_CLIENT_SIGN_IN_POLICY) ?? of(LOOSEST)
    )
  );
  if (moves.includes('loosening')) return 'loosening';
  return moves.includes('tightening') ? 'tightening' : 'neutral';
}

/**
 * `policy` as a client stores it: its methods once each, in the order
 * {@link SIGN_IN_METHODS} lists them, and `null` for one that sets nothing.
 */
export function storedClientSignInPolicy(
  policy: ClientSignInPolicy
): ClientSignInPolicy | null {
  const { methods, mfa, passkeyFirst, stepUp } = policy;
  if (
    methods === null &&
    mfa === null &&
    passkeyFirst === null &&
    stepUp.freshSignInSeconds === null
  ) {
    return null;
  }
  return {
    methods:
      methods === null
        ? null
        : SIGN_IN_METHODS.filter((method) => methods.includes(method)),
    mfa,
    passkeyFirst,
    stepUp: { freshSignInSeconds: stepUp.freshSignInSeconds },
  };
}
