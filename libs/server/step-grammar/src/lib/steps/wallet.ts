import { z } from 'zod';

import { defineStep } from '../grammar';
import {
  absoluteUriWithoutFragment,
  closedEnum,
  constant,
  dateTime,
  EMPTY_OBJECT,
  integer,
  object,
} from '../zod-kit';

/**
 * The wallet steps (#620; ADR-019 Decision 6, ADR-013), as the contract's
 * `steps/wallet.ts` defines them: a sign-in with a credential from a digital
 * wallet, and the link of one to a signed-in person's account. Only the
 * Interaction API serves them.
 */

/** What the wallet's credential is for: a sign-in, or a link to an account. */
const walletPurpose = closedEnum(
  ['sign_in', 'link'],
  'What the credential is for: to sign in (`sign_in`), or to be added to the account of the signed-in person (`link`).'
);

/**
 * Asks which account the person means and where their wallet is. An answer
 * with neither member is the path marker; one with a single member is refused
 * (`offer.ts`).
 */
export const wallet = defineStep({
  name: 'wallet',
  transports: ['interaction'],
  params: EMPTY_OBJECT,
  personal: EMPTY_OBJECT,
  answer: object({
    login_hint: z
      .string()
      .min(1)
      .max(320)
      .meta({
        description:
          'The email address or username of the account the person means (ADR-009 §1). It is never looked up before the wallet has answered, so the answer is the same whether or not an account holds it.',
      })
      .optional(),
    device: closedEnum(
      ['this', 'other'],
      'Where the wallet is: on this device (`this`), which a link opens and which brings the browser back when it is done, or on another one (`other`), which scans a QR code.'
    ).optional(),
  }),
  errors: [],
  amr: [],
});

/** Asks a signed-in person to add a wallet credential to their account. */
export const walletLink = defineStep({
  name: 'wallet_link',
  transports: ['interaction'],
  params: EMPTY_OBJECT,
  personal: EMPTY_OBJECT,
  answer: object({
    device: constant(
      'this',
      'The wallet is on this device: the only value.'
    ).optional(),
  }),
  errors: [],
  amr: [],
});

/** Shows the presentation request and waits for the wallet. */
export const walletPresentation = defineStep({
  name: 'wallet_presentation',
  transports: ['interaction'],
  params: object({
    purpose: walletPurpose,
    device: closedEnum(
      ['this', 'other'],
      'Where the wallet is: `this` for a link that opens it, `other` for a QR code it scans.'
    ),
    presentable: z.boolean().meta({
      description:
        'Whether the page can show the request: `false` for a request too long for a QR code, or a link a page must not open. The page then says so and offers to start again.',
    }),
    poll_interval: integer(
      1,
      60,
      'How many seconds to wait between two reads of the status.'
    ),
    expires_at: dateTime(
      'When the presentation request ends. An answer after it is too late.'
    ),
  }),
  personal: object({
    invocation_uri: absoluteUriWithoutFragment(
      8192,
      'For `device` `this`, the link that opens the wallet with the request. The request can be answered once, so only the browser that started it reads the link, and a page needs JavaScript to show it. Absent for `other`, for a request that cannot be shown, and once the request has ended.'
    ).optional(),
  }),
  answer: EMPTY_OBJECT,
  errors: [],
  amr: [],
});

/** Says how a wallet's presentation ended. */
export const walletResult = defineStep({
  name: 'wallet_result',
  transports: ['interaction'],
  params: object({
    purpose: walletPurpose,
    outcome: closedEnum(
      [
        'signed_in',
        'linked',
        'rebound',
        'conflict',
        'rejected',
        'expired',
        'unavailable',
      ],
      'How it ended: `signed_in`; `linked`, a credential added; `rebound`, the account’s own credential replaced; `conflict`, the credential is linked to another account; `rejected`; `expired`, the request ended first; `unavailable`, the realm takes no wallet credentials now.'
    ),
  }),
  personal: EMPTY_OBJECT,
  answer: EMPTY_OBJECT,
  errors: [],
  amr: [],
});
