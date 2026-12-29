import {
  absoluteUriWithoutFragment,
  closedEnum,
  closedObject,
  dateTime,
  EMPTY_CLOSED_OBJECT,
  EMPTY_OBJECT,
  type JsonSchema,
  object,
} from '../schema-kit';
import { defineStep } from '../step-definition';

/**
 * The wallet steps (#620; ADR-019 Decision 6, ADR-013): a sign-in with a
 * credential from a digital wallet, and the link of one to the account of a
 * signed-in person. Only the Interaction API serves them, while the realm can
 * take a wallet's credential.
 *
 * The presentation itself (OpenID4VP) stays between the wallet and the auth
 * server. These steps carry only what a page shows while it runs: which
 * device the wallet is on, the link that opens it, and how it ended.
 */

/** What the wallet's credential is for: a sign-in, or a link to an account. */
const walletPurpose = closedEnum(
  ['sign_in', 'link'],
  'What the credential is for: to sign in (`sign_in`), or to be added to the account of the signed-in person (`link`).'
);

/** The account a wallet sign-in is for, as the person names it. */
const assertedIdentifier: JsonSchema = {
  type: 'string',
  minLength: 1,
  maxLength: 320,
  description:
    'The email address or username of the account the person means (ADR-009 §1). It is never looked up before the wallet has answered, so the answer is the same whether or not an account holds it.',
};

export const wallet = defineStep({
  name: 'wallet',
  transports: ['interaction'],
  summary: 'Starts a sign-in with a credential from a digital wallet.',
  description:
    'Asks which account the person means and where their wallet is (#620). A credential names no account of its own, so the person does (ADR-009 §1): `login_hint` says which account, and the credential then proves it is theirs. It is offered as an alternative of a sign-in’s first step, alike for every account, and only while the realm can take a wallet’s credential: wallet federation is on, a verifier profile is selected and a credential type is set. As an alternative it is also a path marker: an answer with neither `login_hint` nor `device` shows this step itself, so a plain button leads to it. With both, the server builds a presentation request and the next step is `wallet_presentation`; an answer with only one of the two is refused with `invalid_answer`. `sign_in` beside it goes back to the sign-in’s first step. No account is ever created here. The step works without JavaScript, and so does the whole sign-in with `device` `other`; with `this` the next step needs it, to open the wallet.',
  params: EMPTY_OBJECT,
  personal: EMPTY_OBJECT,
  answer: closedObject(
    {
      login_hint: assertedIdentifier,
      device: closedEnum(
        ['this', 'other'],
        'Where the wallet is: on this device (`this`), which a link opens and which brings the browser back when it is done, or on another one (`other`), which scans a QR code.'
      ),
    },
    []
  ),
  errors: [],
  amr: [],
  example: {
    params: {},
    answer: { login_hint: 'alice@example.com', device: 'this' },
    alternatives: ['sign_in'],
    next: { step: 'wallet_presentation' },
  },
});

export const walletLink = defineStep({
  name: 'wallet_link',
  transports: ['interaction'],
  summary:
    'Asks a signed-in person to add a wallet credential to their account.',
  description:
    'Confirms the link of a wallet credential to the account the browser is signed in to (#620; ADR-009 §5). The auth server starts it for the browser’s session, and a browser that is signed out signs in first. The account is the session’s, so the step asks for no identifier. A link works only with a wallet on this device (ADR-013, amended 2026-11-07): `device` is `this`, and there is no other value. The answer with `device` builds a presentation request, and the next step is `wallet_presentation`; without it the answer shows this step, which is how “Start again” beside `wallet_presentation` leads back here. The link is made only in the browser that started it, for the same signed-in person. A cancel changes nothing and ends on a page that says so. The step works without JavaScript; the next one needs it, to open the wallet.',
  params: EMPTY_OBJECT,
  personal: EMPTY_OBJECT,
  answer: closedObject(
    {
      device: {
        const: 'this',
        description: 'The wallet is on this device: the only value.',
      },
    },
    []
  ),
  errors: [],
  amr: [],
  example: {
    params: {},
    answer: { device: 'this' },
    next: { step: 'wallet_presentation' },
  },
});

export const walletPresentation = defineStep({
  name: 'wallet_presentation',
  transports: ['interaction'],
  summary: 'Waits for a wallet to present a credential.',
  description:
    'Shows the presentation request and waits for the wallet (#620; ADR-013). It offers exactly one way in, by `device`: for `this`, a link to `invocation_uri` of the personal data; for `other`, the QR code of `interactions.qrCode.get`. While the page is open it asks `interactions.walletStatus.get` every `poll_interval` seconds, and answers the step once the status is `ready`. The status never completes anything: the answer does. An answer before the wallet has responded shows the same step again, so a page without JavaScript offers it as a button that checks the wallet’s response. With `device` `this` the wallet itself brings the browser back to the auth server, with a code of one use, and only that return completes the presentation (OpenID4VP 1.0 §14.2), for a link once the person confirmed there the credential the wallet sent: the interaction then stands at `wallet_result`, and the status answers `moved`. With `device` `other` the answer completes it: a completed sign-in finishes the interaction, and a refused one goes on to `wallet_result`. Beside a sign-in it offers `wallet`, to start again, and `sign_in`, to sign in another way; beside a link it offers `wallet_link`.',
  params: object(
    {
      purpose: walletPurpose,
      device: closedEnum(
        ['this', 'other'],
        'Where the wallet is: `this` for a link that opens it, `other` for a QR code it scans.'
      ),
      presentable: {
        type: 'boolean',
        description:
          'Whether the page can show the request: `false` for a request too long for a QR code, or a link a page must not open. The page then says so and offers to start again.',
      },
      poll_interval: {
        type: 'integer',
        minimum: 1,
        maximum: 60,
        description:
          'How many seconds to wait between two reads of the status.',
      },
      expires_at: dateTime(
        'When the presentation request ends. An answer after it is too late.'
      ),
    },
    ['purpose', 'device', 'presentable', 'poll_interval', 'expires_at']
  ),
  personal: object(
    {
      invocation_uri: absoluteUriWithoutFragment(
        8192,
        'For `device` `this`, the link that opens the wallet with the request. The request can be answered once, so only the browser that started it reads the link, and a page needs JavaScript to show it. Absent for `other`, for a request that cannot be shown, and once the request has ended.'
      ),
    },
    []
  ),
  answer: EMPTY_CLOSED_OBJECT,
  errors: [],
  amr: [],
  example: {
    params: {
      purpose: 'sign_in',
      device: 'this',
      presentable: true,
      poll_interval: 3,
      expires_at: '2026-10-26T09:35:00Z',
    },
    personal: {
      invocation_uri:
        'openid4vp://?client_id=x509_san_dns%3Aauth.example.com&request_uri=https%3A%2F%2Fauth.example.com%2Foid4vp%2Frequest%2FQm9vbGVhbi1ub3QtYS1yZWFsLXN0YXRl',
    },
    answer: {},
    alternatives: ['wallet', 'sign_in'],
    next: { step: 'wallet_result' },
  },
});

export const walletResult = defineStep({
  name: 'wallet_result',
  transports: ['interaction'],
  summary: 'Says how a wallet’s presentation ended.',
  description:
    'Shows the end of a wallet’s presentation (#620), as a closed `outcome` the page words. After `signed_in` the person is signed in already, in the tab the wallet opened: the answer completes the request in the tab that started it, so a page answers it at once and needs no click. It does so once: when that session has ended since, the answer is refused as an expired interaction’s is and the step stays, and a cancel ends the interaction. After `linked` or `rebound` the credential is on the account, and the answer ends on a page that says so. After any other outcome nothing changed, and the answer starts again, at `wallet` or `wallet_link`; after `conflict` and `unavailable`, which a new try cannot change, it goes back to the sign-in’s first step or to the page a link ends on. A refused sign-in is `rejected` whatever the reason: a declined or invalid credential, an issuer the realm does not trust, an account that does not exist or is disabled. The reason is in the server’s log and never on the wire. Beside a sign-in that did not complete it offers `sign_in`, the way back to the sign-in’s first step. Works without JavaScript.',
  params: object(
    {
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
    },
    ['purpose', 'outcome']
  ),
  personal: EMPTY_OBJECT,
  answer: EMPTY_CLOSED_OBJECT,
  errors: [],
  amr: [],
  example: {
    params: { purpose: 'sign_in', outcome: 'rejected' },
    answer: {},
    alternatives: ['sign_in'],
    next: { step: 'wallet' },
  },
});
