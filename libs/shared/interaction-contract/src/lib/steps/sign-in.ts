import {
  array,
  base64url,
  closedEnum,
  closedObject,
  displayText,
  EMPTY_CLOSED_OBJECT,
  EMPTY_OBJECT,
  host,
  httpsUrl,
  object,
} from '../schema-kit';
import { defineStep } from '../step-definition';
import {
  accountIdentifier,
  identifierPersonal,
  loginHint,
  sixDigitOtp,
  webauthnResponse,
} from './shared';

/**
 * The sign-in steps: who is signing in, and the factors that prove it.
 * `identifier`, `password`, `captcha`, `webauthn_get` and `totp` are the
 * steps of ADR-017 Decision 3 and are served by both transports;
 * `recovery_code`, `select_account`, `upstream`, `upstream_link` and the two
 * path markers between a sign-in and a registration, `register` and
 * `sign_in` (#1079), only by the Interaction API.
 */

/** The authorization response the examples end in. */
export const EXAMPLE_REDIRECT =
  'https://app.example.com/callback?code=uY29tL2F1dGhlbnRpY2F0aW9u&state=af0ifjsldkj&iss=https%3A%2F%2Fauth.example.com';

/** The identifier step's personal data: the request's `login_hint` as a prefill (#628). */
const identifierPrefill = object(
  {
    login_hint: displayText(
      'declared',
      254,
      "The authorization request's `login_hint` (OpenID Connect Core 1.0 §3.1.2.1), for the screen to pre-fill the identifier field with (#628). The client chose it, so it is only a suggestion: the person answers the step with it or with another identifier, and the server checks that answer as it checks any other. Absent when the request carried none or one that is no display value, and after an account switch."
    ),
  },
  [],
  'What the screen pre-fills the identifier field with.'
);

/** A stand-in for a 32-byte random value, base64url. */
export const EXAMPLE_CHALLENGE = 'Qm9vbGVhbi1ub3QtYS1yZWFsLWNoYWxsZW5nZS0zMmI';

/**
 * The built-in proof of work's rule (#643), stated in the contract so that a
 * page that replaces the reference ceremony app can solve the challenge from
 * the contract alone (#1082): what is hashed, how, and what the engine
 * accepts. The engine's check is `solvesProofOfWork` in
 * `libs/server/sign-in-engine`, the reference solver `solveProofOfWork` in
 * `libs/shared/interaction-client`; both run the shared vectors in
 * `test-vectors/interaction/proof-of-work.json`. The step grammar's Zod
 * schema reads the same text, so the two descriptions cannot drift.
 */
export const PROOF_OF_WORK_RULE = [
  'The answer, `captcha_token`, is a nonce: 1 to 16 ASCII digits `0` to `9`, with no sign and no leading zero (`0` itself is a nonce).',
  'The engine takes the SHA-256 digest of the UTF-8 bytes of the challenge, a colon and the nonce, `<challenge>:<nonce>`, with the challenge as the text it is, not base64url-decoded.',
  'It accepts the nonce when that digest starts with at least `difficulty` zero bits, read from the most significant bit of its first byte.',
  'Any such nonce passes; trying 0, 1, 2 and so on finds one after about 2^`difficulty` hashes.',
  'A puzzle takes one answer: a wrong nonce gets the step back with `captcha_failed` and a new challenge. A token the answer’s schema refuses is an invalid answer: it is not checked, and the challenge stays.',
  'QAuth’s shared test vectors, `test-vectors/interaction/proof-of-work.json` in its repository, hold cases to check a solver against.',
].join(' ');

/** The `pow` params' `challenge`. */
export const PROOF_OF_WORK_CHALLENGE_DESCRIPTION =
  'The puzzle the engine issued, hashed as the text it is.';

/** The `pow` params' `difficulty`. */
export const PROOF_OF_WORK_DIFFICULTY_DESCRIPTION =
  'The fewest leading zero bits the SHA-256 digest of `<challenge>:<nonce>` must start with.';

/** The `captcha` step's `captcha_token`. */
export const CAPTCHA_TOKEN_DESCRIPTION =
  'For the built-in proof of work, the nonce: 1 to 16 ASCII digits, with no sign and no leading zero. For a hosted provider, the provider’s token. Printable ASCII, so 4096 characters are 4096 bytes.';

export const identifier = defineStep({
  name: 'identifier',
  transports: ['interaction', 'fipa'],
  summary: 'Asks who is signing in.',
  description:
    'Identifier-first sign-in (ADR-020 §3). Every identifier, known or unknown, gets the same next step, so the screen reveals nothing about which accounts exist (ADR-017 Decision 4). Offered as an alternative of a later step, it is the account switch: answering it ends the interaction and starts a new one for the same authorization request, and the result is a redirect to the ceremony app’s page of the new interaction. Nothing proved for the first account carries over (#592). Beside `select_account` it is "Use another account", which ends no session: it adds an account, and the accounts the chooser lists stay signed in (ADR-019 Decision 3). Beside any other step it is "Not you?", which also signs the browser out of the account the screen shows, and of no other account, so that the next person or the next app on a shared device does not continue as that account; its label says that it signs out (#964). The account shown is the one a sign-in during the interaction proved, the signed-in user a consent is for or, while nobody has signed in during the interaction, the account the identifier the person gave names. Its sessions that end: the one a sign-in during the interaction started (#896); the session the browser was already signed in with when the interaction started, such as for a consent or a sign-in the app asked for again, when it is that account’s (#964); and, when the server can check the browser’s session cookie, the session it names if that belongs to the same account (a sign-in again in another tab). They leave the browser’s session cookie, which keeps the other accounts the browser is signed in to (#548), and is cleared only when none is left. A session of another account stays. "Use another account" beside the same step, which ends no session, is the `add_account` path marker (#548). As the switch, the answer carries `type` and `csrf`, and its `login_hint` is optional and ignored: a button that needs no JavaScript sends none.',
  params: EMPTY_OBJECT,
  personal: identifierPrefill,
  answer: closedObject({ login_hint: loginHint }, ['login_hint']),
  asSwitch:
    'Offered as an alternative of another step, it is the account switch (#619), whose answer carries only `type` and `csrf`, as a button that needs no JavaScript sends it; a `login_hint` is ignored.',
  errors: [],
  amr: [],
  example: {
    params: {},
    answer: { login_hint: 'alice@example.com' },
    personal: { login_hint: 'alice@example.com' },
    alternatives: ['webauthn_get'],
    next: { step: 'password' },
  },
});

export const password = defineStep({
  name: 'password',
  transports: ['interaction', 'fipa'],
  summary: 'Asks for the password.',
  description:
    'The password factor. A rejected password, an unknown account and a disabled account give the same `invalid_credentials`, after the same timing floor (ADR-017 Decisions 3 and 4). Works without JavaScript: the form posts straight to the auth server with the step’s CSRF value (ADR-019 Decision 5).',
  params: EMPTY_OBJECT,
  personal: identifierPersonal,
  answer: closedObject(
    {
      password: {
        type: 'string',
        minLength: 1,
        maxLength: 256,
        description:
          'The password. The server refuses one longer than 256 UTF-16 code units before anything else (ADR-017 Decision 8).',
      },
      login_hint: {
        ...loginHint,
        description: `${String(loginHint['description'])} Sent only when the transaction holds no identifier yet: a page that asks for both at once.`,
      },
    },
    ['password']
  ),
  errors: ['invalid_credentials'],
  amr: ['pwd'],
  example: {
    params: {},
    error: 'invalid_credentials',
    answer: { password: 'correct horse battery staple x' },
    personal: { identifier: 'alice@example.com' },
    alternatives: [
      'identifier',
      'webauthn_get',
      'password_reset',
      'recovery_code',
    ],
    next: { redirect: EXAMPLE_REDIRECT },
  },
});

export const captcha = defineStep({
  name: 'captcha',
  transports: ['interaction', 'fipa'],
  summary: 'Asks for a bot challenge answer.',
  description:
    'A bot challenge, when a soft threshold requires one; the pending step resumes after it (ADR-017 Decisions 4 and 7). By default the built-in proof of work, whose script the ceremony app serves from the realm origin. An operator may name a hosted provider for the sign-up and sign-in pages only (ADR-019 Decision 5). A required challenge needs JavaScript and is never skipped. The built-in proof of work (`provider` `pow`) is solved as follows. ' +
    PROOF_OF_WORK_RULE,
  params: {
    description:
      'The challenge to solve: the built-in proof of work, or a hosted provider.',
    oneOf: [
      object(
        {
          provider: {
            const: 'pow',
            description: 'The built-in proof of work.',
          },
          challenge: base64url(22, 128, PROOF_OF_WORK_CHALLENGE_DESCRIPTION),
          difficulty: {
            type: 'integer',
            minimum: 1,
            maximum: 32,
            description: PROOF_OF_WORK_DIFFICULTY_DESCRIPTION,
          },
        },
        ['provider', 'challenge', 'difficulty'],
        `The built-in proof of work. ${PROOF_OF_WORK_RULE}`
      ),
      object(
        {
          provider: {
            const: 'hosted',
            description: 'A hosted provider the operator named.',
          },
          name: {
            type: 'string',
            minLength: 1,
            maxLength: 32,
            pattern: '^[a-z][a-z0-9_-]{0,31}$',
            description: 'The name the operator gave the hosted provider.',
          },
          site_key: {
            type: 'string',
            minLength: 1,
            maxLength: 256,
            pattern: '^[A-Za-z0-9._-]+$',
            description: 'The provider’s public site key.',
          },
        },
        ['provider', 'name', 'site_key']
      ),
    ],
  },
  personal: EMPTY_OBJECT,
  answer: closedObject(
    {
      captcha_token: {
        type: 'string',
        minLength: 1,
        maxLength: 4096,
        pattern: '^[!-~]+$',
        description: CAPTCHA_TOKEN_DESCRIPTION,
      },
    },
    ['captcha_token']
  ),
  errors: ['captcha_failed'],
  amr: [],
  example: {
    params: { provider: 'pow', challenge: EXAMPLE_CHALLENGE, difficulty: 18 },
    // The smallest nonce that solves the example puzzle: the contract-example
    // case of test-vectors/interaction/proof-of-work.json.
    answer: { captcha_token: '46151' },
    next: { step: 'password' },
  },
});

export const webauthnGet = defineStep({
  name: 'webauthn_get',
  transports: ['interaction', 'fipa'],
  summary: 'Asks for a passkey.',
  description:
    'Passkey sign-in: the WebAuthn Level 3 request options as JSON, for `PublicKeyCredential.parseRequestOptionsFromJSON()`. Discoverable credentials only: the options never carry `allowCredentials`, so the step read reveals no account’s passkeys (ADR-017 Decision 4, ADR-019 Decision 6). The engine checks that the passkey belongs to the transaction’s account. The RP ID is the realm’s host (ADR-019 Decision 2). Needs JavaScript.',
  params: object(
    {
      challenge: base64url(43, 128, 'The challenge, at least 32 random bytes.'),
      rpId: host('The relying party ID: the realm’s host.'),
      timeout: {
        type: 'integer',
        minimum: 1000,
        maximum: 600000,
        description: 'How long the ceremony may take, in milliseconds.',
      },
      userVerification: {
        const: 'required',
        description:
          'The server refuses an assertion without user verification.',
      },
    },
    ['challenge', 'rpId', 'userVerification']
  ),
  personal: identifierPersonal,
  answer: closedObject(
    { webauthn_response: webauthnResponse(8192, 'assertion') },
    ['webauthn_response']
  ),
  errors: ['invalid_credentials'],
  amr: ['pop', 'mfa'],
  example: {
    params: {
      challenge: EXAMPLE_CHALLENGE,
      rpId: 'auth.example.com',
      timeout: 300000,
      userVerification: 'required',
    },
    answer: {
      webauthn_response: JSON.stringify({
        id: 'mC1lKXgSi0S3vW2mU1Nwhg',
        rawId: 'mC1lKXgSi0S3vW2mU1Nwhg',
        type: 'public-key',
        response: {
          clientDataJSON: 'eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0',
          authenticatorData:
            'SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MFAAAAAQ',
          signature: 'MEUCIQDzVOkaFj9Kf2m9VE3e3Jx1yX2w',
          userHandle: 'b2Zmc2V0LXVzZXItaGFuZGxl',
        },
        authenticatorAttachment: 'platform',
        clientExtensionResults: {},
      }),
    },
    personal: { identifier: 'alice@example.com' },
    next: { redirect: EXAMPLE_REDIRECT },
  },
});

export const totp = defineStep({
  name: 'totp',
  transports: ['interaction', 'fipa'],
  summary: 'Asks for the code of the authenticator app.',
  description:
    'A TOTP second factor (RFC 6238) with the fixed parameters of ADR-020 §3: SHA-1, six digits, 30 seconds, one step of tolerance. An accepted code is never accepted twice (ADR-017 Decision 8). Works without JavaScript.',
  params: object(
    {
      digits: {
        type: 'integer',
        enum: [6],
        description: 'How many digits the code has.',
      },
    },
    ['digits']
  ),
  personal: identifierPersonal,
  answer: closedObject({ otp: sixDigitOtp }, ['otp']),
  errors: ['invalid_credentials'],
  amr: ['otp'],
  example: {
    params: { digits: 6 },
    answer: { otp: '482913' },
    personal: { identifier: 'alice@example.com' },
    alternatives: ['recovery_code'],
    next: { redirect: EXAMPLE_REDIRECT },
  },
});

export const recoveryCode = defineStep({
  name: 'recovery_code',
  transports: ['interaction'],
  summary: 'Asks for one of the account’s recovery codes.',
  description:
    'A recovery code stands in for a second factor after the first, or for the passkey of a passkey-only account. Only the hosted pages redeem one; the FiPA endpoint answers `redirect_to_web` for that path. It adds no `amr` value and never `mfa`, so a policy that needs a second factor makes the person bind a new one before the transaction completes (ADR-017 Decisions 4 and 8). Works without JavaScript.',
  params: EMPTY_OBJECT,
  personal: identifierPersonal,
  answer: closedObject(
    {
      recovery_code: {
        type: 'string',
        minLength: 16,
        maxLength: 39,
        pattern: '^[A-Za-z0-9 -]+$',
        description:
          'The code as the person typed it. The server ignores case, spaces and dashes before comparing.',
      },
    },
    ['recovery_code']
  ),
  errors: ['invalid_credentials'],
  amr: [],
  example: {
    params: {},
    answer: { recovery_code: 'k7qd-2mvw-x4ra-p6tn' },
    personal: { identifier: 'alice@example.com' },
    next: { redirect: EXAMPLE_REDIRECT },
  },
});

export const selectAccount = defineStep({
  name: 'select_account',
  transports: ['interaction'],
  summary: 'Asks which signed-in account to continue with.',
  description:
    'The account chooser for `prompt=select_account`: the accounts of the realm the browser holds a session for, one or several (ADR-019 Decision 3, ADR-020 §3). A browser with no account starts at the sign-in instead: the `identifier` step, or, while passkey sign-in is on and the request has no `login_hint`, the passkey asked for first (`webauthn_get`) with `identifier` beside it. The list is personal data, each account by what it shows and a reference that holds no session id or token; each read lists the accounts the browser holds then, and one with none left is answered `interaction_expired`. An answer names one reference, to go on with that account or, with `decision` `sign_out`, to sign the browser out of it; the server checks the reference against the browser’s sessions as they are then, so an account signed out since gets `account_unavailable` and the chooser again while the browser holds another account, or, when it holds none, the request’s sign-in at its first step, in this interaction. A choice finishes the interaction for that account’s session, with no password asked: the authorization request goes on for that account, and the browser acts as it from then on. A sign-out ends that account’s session in this browser and no other (#658): the step is shown again with the accounts left, or, when none is left, the request’s sign-in at its first step, in this interaction. "Use another account" answers the `identifier` step, offered beside this one: that starts a new interaction for the same authorization request, and the result is a redirect to its page (#592). It ends no session: the accounts the list shows stay signed in (#964). Needs JavaScript, to read the list.',
  params: EMPTY_OBJECT,
  personal: object(
    {
      accounts: {
        type: 'array',
        description:
          'The accounts the browser holds a session for, the current one first.',
        minItems: 1,
        maxItems: 16,
        items: object(
          {
            account: base64url(
              22,
              64,
              'An opaque reference to the account’s session, valid for this interaction only.'
            ),
            identifier: accountIdentifier,
            current: {
              type: 'boolean',
              description: 'Whether this is the account the browser last used.',
            },
          },
          ['account', 'identifier', 'current']
        ),
      },
    },
    ['accounts']
  ),
  answer: closedObject(
    {
      account: base64url(
        22,
        64,
        'The `account` reference of the entry the answer is about.'
      ),
      decision: {
        ...closedEnum(
          ['select', 'sign_out'],
          'What to do with the account: `select` goes on with it; `sign_out` ends its session in this browser and keeps the other accounts signed in.'
        ),
        default: 'select',
      },
    },
    ['account']
  ),
  errors: ['account_unavailable'],
  amr: [],
  example: {
    params: {},
    answer: { account: 'c2Vzc2lvbi1yZWYtMDAwMDAx', decision: 'select' },
    personal: {
      accounts: [
        {
          account: 'c2Vzc2lvbi1yZWYtMDAwMDAx',
          identifier: 'alice@example.com',
          current: true,
        },
        {
          account: 'c2Vzc2lvbi1yZWYtMDAwMDAy',
          identifier: 'alice@work.example',
          current: false,
        },
      ],
    },
    alternatives: ['identifier'],
    next: { redirect: EXAMPLE_REDIRECT },
  },
});

/** The pattern of an upstream provider's name: the AuthMethod `type` (`oidc_corp`). */
const UPSTREAM_PROVIDER_PATTERN = '^[a-z][a-z0-9_]{0,62}$';

/** An upstream provider's name, as the list carries it and the answer names it. */
function upstreamProvider(description: string) {
  return {
    type: 'string',
    minLength: 1,
    maxLength: 63,
    pattern: UPSTREAM_PROVIDER_PATTERN,
    description,
  };
}

export const upstream = defineStep({
  name: 'upstream',
  transports: ['interaction'],
  summary: 'Offers sign-in through an upstream identity provider.',
  description:
    'The person picks one of the realm’s upstream identity providers: generic OpenID Connect, or an AuthMethod plugin. It is offered beside the `identifier` step, before anyone is named, alike for every account (ADR-017 Decision 4); on the sign-in to the account an upstream identity joins (`upstream_link`), the provider being linked is left out (#1080). An answer names one provider of the list; the answer’s result is a redirect to the provider (`result: redirect`, or for a form post a page of the realm origin that leads on to it). The provider sends the browser back to `/upstream/<provider>/callback` on the realm host, which checks the answer against the transaction kept server-side for this interaction and its flow cookie, signs in the account that holds that upstream identity, or, for an identity no account holds, asks at the `upstream_link` step whether it starts a new account or joins an existing one, and continues the interaction (on the sign-in to the account an identity joins, an identity no account holds signs in to nothing and creates nothing): the next step’s ceremony page, or the final redirect. A sign-in through a provider ranks with the password in the downgrade rule, below a passkey (ADR-017 Decision 4), and adds no `amr` value; its tokens name the provider whose proof it completed with in the `qauth_upstream` claim, with the value the authorization request’s parameter takes (#1176). A sign-in routed to a provider that finishes another way names none. A provider an operator hides is not listed here and stays reachable through the authorization request’s `qauth_upstream` parameter. When the callback refuses while the interaction is live, it sends the browser back to the ceremony page, nothing goes to the client, and this step is the current one again, with the other ways in as its alternatives, its `error`, the provider in `error_provider` (#1081) and the callback’s own `trace_id` (#1106): `provider_declined`, the person cancelled or refused at the provider (OAuth `access_denied`); `provider_error`, the provider answered another error, or an answer that failed its checks; `provider_unavailable`, the provider cannot be used now, such as one switched off before its answer came back, or, for an answer, one that cannot be started; `unknown_identity`, the identity the person just proved at the provider signs in to no account here; `too_many_requests`, the sign-in was throttled; `service_unavailable`, a store the sign-in needs could not answer. No code says anything about an account the person has not proved, so each is the same for every account (ADR-017 Decision 4): `unknown_identity` stands as well for an identity whose account cannot sign in through it. On the sign-in to the account an upstream identity joins, `unknown_identity` is the answer for an identity no account holds. A callback that finds no interaction left (it expired, it moved on, or the browser is not the one that started it) goes to the realm’s error page instead (the error page, below). Works without JavaScript: each provider is a button of a plain form post.',
  params: object(
    {
      providers: array(
        object(
          {
            provider: upstreamProvider(
              'The provider’s name, which the answer names.'
            ),
            name: displayText(
              'realm',
              64,
              'The provider’s name as the operator set it, for its button.'
            ),
            icon: httpsUrl(
              2048,
              'An absolute `https` URL on the realm origin of the PNG icon an admin gave the provider, for the button; none when it has none (#714).'
            ),
          },
          ['provider', 'name']
        ),
        1,
        16,
        'The realm’s upstream identity providers, in the order the screen shows them.'
      ),
      error_provider: object(
        {
          provider: upstreamProvider(
            'The provider’s name: the AuthMethod `type`.'
          ),
          name: displayText(
            'realm',
            64,
            'The provider’s name as the operator set it, for the screen’s text.'
          ),
        },
        ['provider', 'name'],
        'With an `error`, the provider it is about (#1081): the one the person picked, which did not sign them in or could not be started. It may be one the list does not show, such as a provider the operator hides that the authorization request routed to. Absent without an `error`.'
      ),
    },
    ['providers']
  ),
  personal: EMPTY_OBJECT,
  answer: closedObject(
    {
      provider: upstreamProvider(
        'The `provider` of the entry the person picked.'
      ),
    },
    ['provider']
  ),
  errors: [
    'provider_unavailable',
    'provider_declined',
    'provider_error',
    'unknown_identity',
    'too_many_requests',
    'service_unavailable',
  ],
  amr: [],
  example: {
    params: { providers: [{ provider: 'oidc_corp', name: 'Example Corp' }] },
    answer: { provider: 'oidc_corp' },
    alternatives: ['identifier'],
    next: {
      redirect:
        'https://idp.example.com/authorize?response_type=code&client_id=qauth&state=Qm9vbGVhbi1ub3QtYS1yZWFsLXN0YXRl',
    },
  },
});

export const upstreamLink = defineStep({
  name: 'upstream_link',
  transports: ['interaction'],
  summary:
    'Asks whether an upstream identity QAuth does not know starts a new account or joins an existing one.',
  description:
    'Shown once an upstream identity provider proved an identity no account of the realm holds (#670; ADR-020 §3). The person picks a new account with that identity, which is offered only where the realm allows sign-up and the new account can be verified (`create`), or the account they already have, which they then sign in to in this interaction under its MFA policy: the `identifier` step, and every step that account’s sign-in asks for. That sign-in offers the realm’s other upstream providers beside its first step, never the one being linked (#1080): one proves the account only through an identity the account already holds, a passkey the account holds is still asked for after it, and an identity no account holds signs in to nothing and creates nothing. No password reset is offered. The identity joins that account only once that sign-in completes, in the same browser and the same interaction. A link refused when it would be written comes back to this step with its reason as `error`, the reason `user.upstream_link_failed` records (#1081): `already_linked`, another account holds the identity; `provider_linked`, the account signed in to already holds an identity of this provider; `account_unavailable`, that account can no longer take a link. Nothing was linked and nothing went to the client. The step then offers no choice: `create` is `false`, an answer is refused with `invalid_answer`, and the page says why and offers the cancel, which ends the authorization request with `access_denied`. Where the sign-in to the account had already finished the interaction, the step is the first of a new interaction for the same request, and the answer that finished it leads to that interaction’s ceremony page. A link the authorization request asked for (`qauth_link`) shows this step too, with `create` `false`, before the sign-in to the account. The step’s params name neither the identity nor the account; the account at the provider, shortened, is in the personal data (`account`), for the browser that proved it alone. No account is ever found by an attribute such as an email address. Works without JavaScript: each choice is a button of a plain form post.',
  params: object(
    {
      provider: object(
        {
          provider: upstreamProvider(
            'The provider’s name: the AuthMethod `type`.'
          ),
          name: displayText(
            'realm',
            64,
            'The provider’s name as the operator set it, for the screen’s text.'
          ),
        },
        ['provider', 'name']
      ),
      create: {
        type: 'boolean',
        description:
          'Whether the person may start a new account with the identity: the realm allows sign-up, the new account can be verified (the provider vouches for its address, or gave one an emailed code verifies), and the provider’s claims fit what the interaction keeps. `false` offers the existing account only.',
      },
    },
    ['provider', 'create']
  ),
  personal: object(
    {
      account: displayText(
        'account',
        254,
        'The account at the provider the page is about, shortened: what the provider gave with the identity, its email address, else its user name, else its name. An email address the provider verified keeps its domain (`a…@gmail.com`); anything else is its first character alone (`a…`). The person reads it to see which account they are about to link. Absent when the provider gave none that can be shown.'
      ),
    },
    []
  ),
  answer: closedObject(
    {
      decision: closedEnum(
        ['create', 'link'],
        'A new account with the identity, or the existing account the person signs in to next.'
      ),
    },
    ['decision']
  ),
  errors: ['already_linked', 'provider_linked', 'account_unavailable'],
  amr: [],
  example: {
    params: {
      provider: { provider: 'oidc_corp', name: 'Example Corp' },
      create: true,
    },
    personal: { account: 'a…@example.com' },
    answer: { decision: 'link' },
    next: { step: 'identifier' },
  },
});

export const register = defineStep({
  name: 'register',
  transports: ['interaction'],
  summary: 'Turns a sign-in into a registration.',
  description:
    'A path marker (#1079): answering it turns the sign-in into a registration in the same interaction, for the same authorization request, at the registration’s first round, as `prompt=create` (OpenID Connect Prompt Create 1.0) would have started it (ADR-017 Decision 8): the `captcha` step first where the realm or the client requires one, then the address step (`identifier`), with a passkey to create the account with before it while passkey sign-in is on, and `sign_in` beside it. The request the interaction holds does not change, and the registration ends as one `prompt=create` started: in a code for that request, with no `amr` and no `auth_time`. Offered as an alternative of a sign-in’s first step, before anyone is named, alike for every account (ADR-017 Decision 4), and only while the realm allows sign-up (`accounts.allowSignUp`), the client’s operator-set `hosted_flows` name `register` and the request carries no `max_age` and no `prompt=login`: the rules `prompt=create` meets at the authorization endpoint, but for the `openid` scope, which only `prompt=create` needs. Never offered on a sign-in to join an upstream identity to an account (`upstream_link`) nor on a sign-in no app asked for. The rules are read again on every round: an answer to it once they no longer hold is refused with `invalid_answer`, and the sign-in stays where it was. The page shows it as “Create an account”. Works without JavaScript.',
  params: EMPTY_OBJECT,
  personal: EMPTY_OBJECT,
  answer: EMPTY_CLOSED_OBJECT,
  errors: [],
  amr: [],
  example: {
    params: {},
    answer: {},
    next: { step: 'identifier' },
  },
});

export const signIn = defineStep({
  name: 'sign_in',
  transports: ['interaction'],
  summary:
    'Goes back to the start of a sign-in, from a registration or a wallet sign-in.',
  description:
    'A path marker (#1079), the way back from `register`: answering it turns the registration into a sign-in in the same interaction, for the same authorization request, at the sign-in’s first round: the `identifier` step, with a passkey before it while passkey sign-in is on and the realm’s upstream providers beside it. Offered as an alternative of a registration’s address step, before anyone is named and before any mailbox is proved, whether the registration began with `prompt=create` or with `register`. Nothing the registration kept carries over: the sign-in starts empty. After the mailbox is proved, an address an account holds goes on to that account’s sign-in by itself, as before. The page shows it as “I have an account”. It is also offered beside the steps of a wallet sign-in (#620: `wallet`, `wallet_presentation`, `wallet_result`), where answering it leaves the wallet and goes back to the sign-in’s first step; the page shows it there as signing in another way. Works without JavaScript.',
  params: EMPTY_OBJECT,
  personal: EMPTY_OBJECT,
  answer: EMPTY_CLOSED_OBJECT,
  errors: [],
  amr: [],
  example: {
    params: {},
    answer: {},
    next: { step: 'identifier' },
  },
});

export const addAccount = defineStep({
  name: 'add_account',
  transports: ['interaction'],
  summary: 'Signs in to another account, keeping the ones signed in.',
  description:
    'A path marker (#548): “Use another account” beside a consent, or beside a sign-in the app asked for again (`max_age`, `prompt=login`, a dangerous scope), next to “Not you?”, which is the `identifier` step offered beside the same step. Answering it ends the interaction and starts a new one for the same authorization request at the sign-in’s first step (the passkey while the realm or the client asks for it first, else the `identifier` step), and the result is a redirect to the ceremony app’s page of the new interaction, as “Not you?” does; unlike “Not you?”, it ends no session: the account the screen shows and every other account the browser is signed in to stay signed in (ADR-019 Decision 3), and the account the person signs in to next joins them, up to five on one browser. Nothing proved for the first account carries over (#592). The page shows it as “Use another account”. Works without JavaScript.',
  params: EMPTY_OBJECT,
  personal: EMPTY_OBJECT,
  answer: EMPTY_CLOSED_OBJECT,
  errors: [],
  amr: [],
  example: {
    params: {},
    answer: {},
    next: { step: 'identifier' },
  },
});
