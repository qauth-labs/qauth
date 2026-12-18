import { z } from 'zod';

import { groupDocsLink } from '../docs';
import { ordered, policyField } from '../field';

const link = groupDocsLink('signIn');

/**
 * The sign-in methods a realm may allow (ADR-020 §2 B): a password, a
 * passkey, a wallet presentation and an upstream identity provider.
 */
export const SIGN_IN_METHODS = Object.freeze([
  'password',
  'passkey',
  'wallet',
  'upstream',
] as const);
export type SignInMethod = (typeof SIGN_IN_METHODS)[number];

/**
 * How a realm sets MFA (ADR-020 §2 B, ADR-017 Decision 4): `off`,
 * `optional` (the person may add a second factor, and no sign-in asks for
 * one), `required`, or `required_for_admins`, which asks it of an account
 * holding an admin role in the realm. The sign-in engine's `MFA_MODES` are
 * the same four (`@qauth-labs/server-sign-in-engine`).
 */
export const SIGN_IN_MFA_MODES = Object.freeze([
  'off',
  'optional',
  'required',
  'required_for_admins',
] as const);
export type SignInMfaMode = (typeof SIGN_IN_MFA_MODES)[number];

/** The longest a sign-in may count as fresh for a step-up, in seconds: an hour. */
export const STEP_UP_FRESH_SIGN_IN_MAX_SECONDS = 3600;

/**
 * The window a step-up's fresh sign-in has today, in seconds: the auth
 * server's `STEP_UP_FRESH_AUTH_WINDOW_MS` (two minutes).
 */
export const STEP_UP_FRESH_SIGN_IN_DEFAULT_SECONDS = 120;

/** Whether a list names each of its entries once. */
const distinct = (values: readonly string[]) => new Set(values).size === values.length;

/**
 * The sign-in policy (`signIn`, ADR-020 §2 B, issue #696): who can sign in
 * to the realm and how. The engine reads it on every round, never from the
 * transaction, so a change reaches live transactions (ADR-017 Decision 4).
 *
 * Every loosening is a security operation by effect (ADR-019 Decision 7,
 * `credential-path`): allowing another method, lowering the MFA policy,
 * asking for the password before the passkey, or counting an older sign-in
 * as fresh each change which credentials can authenticate an account, or
 * authenticate it for a step-up.
 *
 * The engine reads `mfa` (the MFA policy reader of the auth server). The
 * methods, passkey-first and the step-up window are stored and shown, and
 * their defaults are what the server does today; the engine reads them in a
 * later release, and until then a change of them changes nothing a sign-in
 * does. Each field's explanation says so, and the admin console shows it.
 *
 * A client's own sign-in policy, which can only be stricter, lives on the
 * client (ADM-15, ADM-16).
 */
export const SIGN_IN_POLICY_GROUP = {
  methods: policyField(
    z
      .array(z.enum(SIGN_IN_METHODS))
      .min(1)
      .max(SIGN_IN_METHODS.length)
      .refine(distinct, { message: 'names each method once' }),
    {
      seedEnv: null,
      default: [...SIGN_IN_METHODS],
      direction: 'subset-is-stricter',
      securityWhen: 'loosening',
      effects: ['credential-path'],
      secret: false,
      environmentBound: false,
      doc: {
        summary:
          'The sign-in methods the realm allows, at least one of password, passkey, wallet and upstream; it is stored, and the sign-in engine does not read it yet, so every method the deployment switches on is still offered.',
        link,
      },
    }
  ),
  mfa: policyField(z.enum(SIGN_IN_MFA_MODES), {
    seedEnv: null,
    default: 'off',
    direction: ordered(['off', 'optional', 'required_for_admins', 'required']),
    securityWhen: 'loosening',
    effects: ['credential-path'],
    secret: false,
    environmentBound: false,
    doc: {
      summary:
        'Whether a sign-in must prove a second factor after the first: off, optional (the person may add one), required, or required of realm admins only; the sign-in engine reads it every round, and `/auth/login` and `/ui/login` refuse the password of an account it asks one of.',
      link,
    },
  }),
  passkeyFirst: policyField(z.boolean(), {
    seedEnv: null,
    default: true,
    direction: 'true-is-stricter',
    securityWhen: 'loosening',
    effects: ['credential-path'],
    secret: false,
    environmentBound: false,
    doc: {
      summary:
        'Whether the hosted sign-in asks for a passkey first, with the password beside it, while passkeys are on; it is stored, and the sign-in engine does not read it yet, so it always asks for a passkey first.',
      link,
    },
  }),
  stepUp: {
    freshSignInSeconds: policyField(
      z.number().int().min(0).max(STEP_UP_FRESH_SIGN_IN_MAX_SECONDS),
      {
        seedEnv: null,
        default: STEP_UP_FRESH_SIGN_IN_DEFAULT_SECONDS,
        direction: 'lower-is-stricter',
        securityWhen: 'loosening',
        effects: ['credential-path'],
        secret: false,
        environmentBound: false,
        doc: {
          summary:
            'How many seconds, 0 to 3600, a sign-in counts as fresh when a dangerous scope or `prompt=login` asks for one; it is stored, and the server does not read it yet, so a sign-in counts as fresh for 120 seconds.',
          link,
        },
      }
    ),
  },
} as const;
