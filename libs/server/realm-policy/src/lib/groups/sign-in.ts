import { boundedArray } from '@qauth-labs/shared-validation';
import { z } from 'zod';

import { groupDocsLink } from '../docs';
import { ordered, policyField } from '../field';
import type { PolicyRule } from '../rules';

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

/**
 * The shortest a sign-in may count as fresh for a step-up, in seconds: a
 * minute. The person signs in, returns to the authorization request and may
 * answer the consent page inside it; a window shorter than that way sends
 * every sign-in back to another one.
 */
export const STEP_UP_FRESH_SIGN_IN_MIN_SECONDS = 60;

/** The longest a sign-in may count as fresh for a step-up, in seconds: an hour. */
export const STEP_UP_FRESH_SIGN_IN_MAX_SECONDS = 3600;

/** The window a step-up's fresh sign-in has unless the realm sets another, in seconds: two minutes. */
export const STEP_UP_FRESH_SIGN_IN_DEFAULT_SECONDS = 120;

/** Whether a list names each of its entries once. */
const distinct = (values: readonly string[]) =>
  new Set(values).size === values.length;

/**
 * The operator realm keeps `passkey` among its methods (#1504). Its admins
 * sign in with a passkey and approve with one (ADR-019 Decision 7), so an
 * update that takes it away locks every admin of the deployment out, the one
 * who saves it included. Nothing would let them back in: allowing the method
 * again needs a passkey's approval, and the break-glass CLI enrols an admin
 * with a passkey too. Any other realm may drop it, as the operator realm's
 * admins can allow it again.
 *
 * Only an update that takes it away is refused: a realm without it is not
 * kept from its other settings.
 */
export const operatorRealmPasskeyIssues: PolicyRule = (
  policies,
  { operatorRealm, previous }
) => {
  const allowsPasskey = (document: Readonly<Record<string, unknown>>) =>
    (
      document['signIn'] as { methods?: readonly unknown[] } | undefined
    )?.methods?.includes('passkey') === true;
  if (!operatorRealm || allowsPasskey(policies) || !allowsPasskey(previous))
    return [];
  return [
    {
      path: 'signIn.methods',
      message:
        'must keep passkey in the operator realm, whose admins sign in and approve with one; give the people of another realm other methods',
    },
  ];
};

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
 * The auth server reads all of it (`helpers/sign-in-policy.ts`, #1504). A
 * method the realm does not allow is neither offered nor accepted, on any
 * transport, and an account with no other method cannot sign in until the
 * realm allows it again: nothing is deleted. The operator realm cannot drop
 * `passkey` ({@link operatorRealmPasskeyIssues}). The step-up window is read at
 * the authorization endpoint, the consent and the device flow.
 *
 * A client's own sign-in policy, which can only be stricter, lives on the
 * client (`../client-sign-in.ts`, #1511).
 */
export const SIGN_IN_POLICY_GROUP = {
  methods: policyField(
    boundedArray(
      z.array(z.enum(SIGN_IN_METHODS)).min(1),
      SIGN_IN_METHODS.length
    ).refine(distinct, { message: 'names each method once' }),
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
          'The sign-in methods the realm allows, at least one of password, passkey, wallet and upstream; one left out is neither offered nor accepted, and an account with no other method cannot sign in.',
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
        'Whether a sign-in must prove a second factor after the first: off, optional (the person may add one), required, or required of realm admins only; the sign-in engine reads it every round.',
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
        'Whether the hosted sign-in asks for a passkey first, with the address and password beside it, while passkeys are allowed; when off, it starts at the address, with the passkey beside it.',
      link,
    },
  }),
  stepUp: {
    freshSignInSeconds: policyField(
      z
        .number()
        .int()
        .min(STEP_UP_FRESH_SIGN_IN_MIN_SECONDS)
        .max(STEP_UP_FRESH_SIGN_IN_MAX_SECONDS),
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
            'How many seconds, 60 to 3600, a sign-in counts as fresh when a dangerous scope or `prompt=login` asks for one; an older one is sent to sign in again.',
          link,
        },
      }
    ),
  },
} as const;
