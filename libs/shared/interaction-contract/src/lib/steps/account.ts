import {
  ADMIN_ENROLMENT_PAGE_PATH,
  ADMIN_ENROLMENT_START_PATH,
} from '../identifiers';
import {
  base64url,
  closedEnum,
  closedObject,
  displayText,
  EMPTY_OBJECT,
  host,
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
import { EXAMPLE_CHALLENGE, EXAMPLE_REDIRECT } from './sign-in';

/**
 * The steps that create, verify or recover an account and bind its
 * authenticators. `email_code`, `new_password`, `password_reset` and
 * `webauthn_create` are steps of ADR-017 Decision 3 and are served by both
 * transports; `totp_setup` and `recovery_codes` only by the Interaction API.
 */

export const emailCode = defineStep({
  name: 'email_code',
  transports: ['interaction', 'fipa'],
  summary: 'Asks for the code mailed to the account’s address.',
  description:
    'An emailed code proves control of a mailbox: it verifies a password account and recovers an account. It is never a sign-in factor and adds no `amr` value (ADR-017 Decision 5). For `recovery`, an address that gets no mail (no account, or no password) gets a phantom code: the step comes with the same `expires_in` and `resend_after`, and its answers are refused with the same errors at the same times as a real code’s (`invalid_credentials` for a wrong code, `code_expired` once `expires_in` has passed), so neither error tells a known address from an unknown one. An answer with no `otp` asks for the code again. Works without JavaScript.',
  params: object(
    {
      purpose: closedEnum(
        ['verify_account', 'recovery', 'confirm_sign_in'],
        'Why the code was sent, so one screen can say so: to verify the account, to recover the account, or (FiPA endpoint only; the Interaction API never offers it) to confirm a sign-in after the password.'
      ),
      length: {
        type: 'integer',
        enum: [6, 8],
        description:
          'How many digits the code has: six after a password, eight for recovery and registration.',
      },
      expires_in: {
        type: 'integer',
        minimum: 1,
        maximum: 86400,
        description: 'How many seconds the code stays valid.',
      },
      resend_after: {
        type: 'integer',
        minimum: 0,
        maximum: 3600,
        description: 'How many seconds until another code may be asked for.',
      },
    },
    ['purpose', 'length', 'expires_in', 'resend_after']
  ),
  personal: object(
    { identifier: accountIdentifier },
    [],
    'The address the code went to, when the transaction holds one.'
  ),
  answer: closedObject(
    {
      otp: {
        type: 'string',
        pattern: '^(?:[0-9]{6}|[0-9]{8})$',
        description: 'The code. Leave it out to ask for a new one.',
      },
    },
    []
  ),
  errors: ['invalid_credentials', 'code_expired'],
  amr: [],
  example: {
    params: {
      purpose: 'verify_account',
      length: 6,
      expires_in: 600,
      resend_after: 60,
    },
    answer: { otp: '482913' },
    personal: { identifier: 'alice@example.com' },
    next: { redirect: EXAMPLE_REDIRECT },
  },
});

export const newPassword = defineStep({
  name: 'new_password',
  transports: ['interaction', 'fipa'],
  summary: 'Asks for a new password.',
  description:
    'Sets a password through the one password policy (ADR-017 Decision 8): at registration, at the end of a reset (a reset link an admin mailed or copied included, which opens this step directly), or when an admin or a breach-list match requires a new one (ADR-020 §3). The reasons of a refusal are returned, never prose. The page marks the field for password managers, with the identifier from the personal data as the username. Works without JavaScript.',
  params: object(
    {
      purpose: closedEnum(
        ['register', 'reset', 'update_required'],
        'Why a new password is asked for, so one screen can say so: a new account, a reset, or a required update.'
      ),
      min_length: {
        type: 'integer',
        minimum: 8,
        maximum: 256,
        description:
          'The shortest password the policy accepts, in code points.',
      },
      max_length: {
        type: 'integer',
        minimum: 8,
        maximum: 256,
        description: 'The longest password the policy accepts.',
      },
      cause: closedEnum(
        ['breached', 'admin', 'user_report'],
        "With the purpose update_required: why the update is due, so the screen can say so in plain words. `breached`: the password the person signed in with is on the realm's breach list. `admin`: an admin asked for a new password. `user_report`: the person reported a sign-in that was not theirs. A listed password is named before either request. It names no account, and it is offered only after the sign-in proved one. Absent with another purpose, and when the engine no longer knows who asked."
      ),
      reasons: {
        type: 'array',
        description: 'After a refused answer: why the policy refused it.',
        minItems: 1,
        maxItems: 4,
        uniqueItems: true,
        items: closedEnum(
          ['too_short', 'too_long', 'blocklisted', 'too_weak'],
          'One reason.'
        ),
      },
    },
    ['purpose', 'min_length', 'max_length']
  ),
  personal: identifierPersonal,
  answer: closedObject(
    {
      new_password: {
        type: 'string',
        minLength: 1,
        maxLength: 256,
        description: 'The new password.',
      },
    },
    ['new_password']
  ),
  errors: ['password_rejected'],
  amr: [],
  example: {
    params: {
      purpose: 'reset',
      min_length: 15,
      max_length: 256,
      reasons: ['too_short'],
    },
    error: 'password_rejected',
    answer: { new_password: 'a much longer passphrase than before' },
    personal: { identifier: 'alice@example.com' },
    next: { redirect: EXAMPLE_REDIRECT },
  },
});

export const passwordReset = defineStep({
  name: 'password_reset',
  transports: ['interaction', 'fipa'],
  summary: 'Starts a password reset.',
  description:
    'A path marker: answering it starts a reset. The next step is `email_code` with `purpose` `recovery` for every address, known or not; mail goes only to a known address with a password. An unknown address gets a phantom code, with the same `expires_in` and `resend_after` and the same error sequence as a real one, so the reset says nothing about whether the address has an account. A reset never unlocks an account whose strongest authenticator is stronger than email (ADR-017 Decision 8).',
  params: EMPTY_OBJECT,
  personal: EMPTY_OBJECT,
  answer: closedObject(
    {
      login_hint: {
        ...loginHint,
        description: `${String(loginHint['description'])} Sent only when the transaction holds no identifier yet.`,
      },
    },
    []
  ),
  errors: [],
  amr: [],
  example: {
    params: {},
    answer: {},
    next: { step: 'email_code' },
  },
});

/**
 * The WebAuthn Level 3 creation options of a passkey enrolment, as JSON,
 * without `user` and `excludeCredentials`, which are the account’s own data
 * and come with the personal data: `webauthn_create`'s and `admin_enrolment`'s.
 */
const passkeyCreationOptions = object(
  {
    challenge: base64url(43, 128, 'The challenge, at least 32 random bytes.'),
    rp: object(
      {
        id: host('The relying party ID: the realm’s host.'),
        name: displayText('realm', 64, 'The realm’s display name.'),
      },
      ['id', 'name']
    ),
    pubKeyCredParams: {
      type: 'array',
      minItems: 1,
      maxItems: 8,
      description: 'The COSE algorithms the server accepts, preferred first.',
      items: object(
        {
          type: { const: 'public-key' },
          alg: {
            type: 'integer',
            enum: [-8, -7, -257],
            description: 'EdDSA, ES256 or RS256.',
          },
        },
        ['type', 'alg']
      ),
    },
    timeout: {
      type: 'integer',
      minimum: 1000,
      maximum: 600000,
      description: 'How long the ceremony may take, in milliseconds.',
    },
    authenticatorSelection: object(
      {
        residentKey: {
          const: 'required',
          description: 'A passkey is discoverable.',
        },
        userVerification: { const: 'required' },
      },
      ['residentKey', 'userVerification']
    ),
    attestation: {
      const: 'none',
      description:
        'QAuth asks for no attestation and claims nothing about the key store.',
    },
  },
  [
    'challenge',
    'rp',
    'pubKeyCredParams',
    'authenticatorSelection',
    'attestation',
  ]
);

/** The user entity a passkey is created for: the account's own data, read with the flow cookie. */
const passkeyUserEntity = object(
  {
    id: base64url(1, 86, 'The user handle: an opaque id, at most 64 bytes.'),
    name: displayText(
      'account',
      64,
      'The account name the authenticator shows.'
    ),
    displayName: displayText(
      'account',
      64,
      'The display name the authenticator shows.'
    ),
  },
  ['id', 'name', 'displayName']
);

export const webauthnCreate = defineStep({
  name: 'webauthn_create',
  transports: ['interaction', 'fipa'],
  summary: 'Offers or asks to create a passkey.',
  description:
    'Passkey enrolment. `options` is the WebAuthn Level 3 creation options as JSON without `user` and `excludeCredentials`, which are the account’s own data and come with the personal data; the page joins the two for `PublicKeyCredential.parseCreationOptionsFromJSON()`. The RP ID is the realm’s host and locks at the first enrolment (ADR-019 Decision 2). Enrolment adds no `amr` value. Needs JavaScript.',
  params: object(
    {
      optional: {
        type: 'boolean',
        description:
          'Whether this is an offer the person may decline: an answer with no `webauthn_response` declines it.',
      },
      options: passkeyCreationOptions,
    },
    ['optional', 'options']
  ),
  personal: object(
    {
      identifier: accountIdentifier,
      user: passkeyUserEntity,
      excludeCredentials: {
        type: 'array',
        description:
          'The account’s passkeys, so the authenticator does not make a second one.',
        minItems: 0,
        maxItems: 32,
        items: object(
          {
            type: { const: 'public-key' },
            id: base64url(1, 1366, 'The credential id.'),
            transports: {
              type: 'array',
              maxItems: 6,
              items: closedEnum(
                ['ble', 'hybrid', 'internal', 'nfc', 'smart-card', 'usb'],
                'How the authenticator is reached.'
              ),
            },
          },
          ['type', 'id']
        ),
      },
    },
    ['user', 'excludeCredentials']
  ),
  answer: closedObject(
    {
      webauthn_response: webauthnResponse(16384, 'attestation'),
      nickname: displayText(
        'account',
        64,
        'The name the person gives the new passkey, so they can tell it apart on their account page, such as "Work laptop". Read only beside `webauthn_response`; without it the passkey has no name until the person gives it one. At most 64 characters.'
      ),
    },
    []
  ),
  errors: ['invalid_credentials'],
  amr: [],
  example: {
    params: {
      optional: true,
      options: {
        challenge: EXAMPLE_CHALLENGE,
        rp: { id: 'auth.example.com', name: 'Example' },
        pubKeyCredParams: [
          { type: 'public-key', alg: -8 },
          { type: 'public-key', alg: -7 },
          { type: 'public-key', alg: -257 },
        ],
        timeout: 300000,
        authenticatorSelection: {
          residentKey: 'required',
          userVerification: 'required',
        },
        attestation: 'none',
      },
    },
    answer: {
      webauthn_response: JSON.stringify({
        id: 'mC1lKXgSi0S3vW2mU1Nwhg',
        rawId: 'mC1lKXgSi0S3vW2mU1Nwhg',
        type: 'public-key',
        response: {
          clientDataJSON: 'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0',
          attestationObject: 'o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVjE',
          transports: ['internal', 'hybrid'],
        },
        authenticatorAttachment: 'platform',
        clientExtensionResults: {},
      }),
    },
    personal: {
      identifier: 'alice@example.com',
      user: {
        id: 'b2Zmc2V0LXVzZXItaGFuZGxl',
        name: 'alice@example.com',
        displayName: 'alice@example.com',
      },
      excludeCredentials: [],
    },
    next: { step: 'recovery_codes' },
  },
});

export const totpSetup = defineStep({
  name: 'totp_setup',
  transports: ['interaction'],
  summary: 'Sets up an authenticator app.',
  description:
    'TOTP enrolment, with the fixed parameters of ADR-020 §3. The secret is personal data: readable with the flow cookie while this step is current, and never after. It is bound only after a first valid code (ADR-017 Decision 8). A verified account binds its first TOTP after a fresh sign-in, with no code mailed to its address: the account decides, never a channel (Decision 8, amended 2026-11-08). An unclaimed account (a password account not yet verified) binds none. The step adds no `amr` value of its own, but the first valid code that binds the secret stands for the sign-in’s `totp` step: the sign-in it completes proves `otp`, with no second code asked. The page shows the secret as a QR code and as text.',
  params: object(
    {
      algorithm: closedEnum(['SHA1'], 'The HMAC algorithm.'),
      digits: {
        type: 'integer',
        enum: [6],
        description: 'How many digits a code has.',
      },
      period: {
        type: 'integer',
        enum: [30],
        description: 'How many seconds a code lasts.',
      },
    },
    ['algorithm', 'digits', 'period']
  ),
  personal: object(
    {
      identifier: accountIdentifier,
      secret: {
        type: 'string',
        minLength: 32,
        maxLength: 32,
        pattern: '^[A-Z2-7]{32}$',
        description:
          'The shared secret, 160 bits in base32 (RFC 4648 §6), unpadded.',
      },
      otpauth_uri: {
        type: 'string',
        format: 'uri',
        maxLength: 1024,
        pattern: '^otpauth://totp/[!#-;=?-\\[\\]-~]+$',
        description: 'The same secret as an `otpauth://` URI, for the QR code.',
      },
    },
    ['secret', 'otpauth_uri']
  ),
  answer: closedObject({ otp: sixDigitOtp }, ['otp']),
  errors: ['invalid_credentials'],
  amr: [],
  example: {
    params: { algorithm: 'SHA1', digits: 6, period: 30 },
    answer: { otp: '482913' },
    personal: {
      identifier: 'alice@example.com',
      secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
      otpauth_uri:
        'otpauth://totp/Example:alice%40example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30',
    },
    next: { step: 'recovery_codes' },
  },
});

/** One recovery code as the server shows it: 80 bits of base32, in four groups. */
const RECOVERY_CODE_PATTERN =
  '^[a-z2-7]{4}-[a-z2-7]{4}-[a-z2-7]{4}-[a-z2-7]{4}$';

export const recoveryCodes = defineStep({
  name: 'recovery_codes',
  transports: ['interaction'],
  summary: 'Shows a new set of recovery codes once.',
  description:
    'A new recovery-code set: issued at the first enrolment of a second factor, at the registration of a passkey-only account, and when the person regenerates the set (ADR-017 Decision 8). The codes are personal data, shown once (#650): the first read with the flow cookie takes them, the personal read or the download (`GET …/{interactionId}/recovery-codes`, a text file for a page without JavaScript), and the interaction keeps them no longer. A later read, such as after a reload, gets 410 `already_shown`, and the step’s params say `shown`. The step and its CSRF value stay, so the answer that confirms the set is the same. The answer confirms the person saved them; nothing skips it.',
  params: object(
    {
      count: {
        type: 'integer',
        enum: [10],
        description: 'How many codes the set holds.',
      },
      shown: {
        const: true,
        description:
          'Present once a read took the codes (#650): the personal read and the download refuse them now, with 410 `already_shown`. Absent until then.',
      },
    },
    ['count']
  ),
  personal: object(
    {
      codes: {
        type: 'array',
        description: 'The codes, each usable once.',
        minItems: 10,
        maxItems: 10,
        uniqueItems: true,
        items: {
          type: 'string',
          minLength: 19,
          maxLength: 19,
          pattern: RECOVERY_CODE_PATTERN,
          description: 'One code.',
        },
      },
    },
    ['codes']
  ),
  answer: closedObject(
    {
      acknowledged: {
        const: true,
        description:
          'The person confirms they saved the codes. In a form post: `true`.',
      },
    },
    ['acknowledged']
  ),
  errors: [],
  amr: [],
  example: {
    params: { count: 10 },
    answer: { acknowledged: true },
    personal: {
      codes: [
        'k7qd-2mvw-x4ra-p6tn',
        'b3hs-q6ze-u2yc-m5lf',
        'w4na-j7rk-e3gx-t6pd',
        'c5ub-y2mh-r7kw-a4qs',
        'z6fe-n3td-g5vp-l2jx',
        'h2ry-s4ka-v6cm-d7wb',
        'q3lg-f5xn-k2ze-p4ut',
        'm7ws-b6dj-x3hr-e5ca',
        't4pk-a2qf-n6ly-g3vz',
        'r5ex-w7cu-j4mb-s2hd',
      ],
    },
    next: { redirect: EXAMPLE_REDIRECT },
  },
});

export const adminEnrolment = defineStep({
  name: 'admin_enrolment',
  transports: ['interaction'],
  summary:
    'Registers the first passkey of an admin account the break-glass CLI enrolled.',
  description: `The one-time enrolment of an admin account that the break-glass CLI created with no password and no credential (ADR-019 Decision 7). The CLI prints a URL on the realm origin, \`${ADMIN_ENROLMENT_PAGE_PATH}#token=…\`, whose token travels in the fragment, which no server, proxy log or \`Referer\` sees. The ceremony app serves that page: it reads the token from the fragment, takes it out of the address bar, and, when the person asks (a button, never on load, so a link scanner that runs scripts starts nothing), posts it as a plain HTML form with the one member \`token\` to the auth server's \`POST ${ADMIN_ENROLMENT_START_PATH}\`, from the realm origin. That starts an interaction at this step in that browser, with its own flow cookie, and sends the browser to the ceremony page. A token that is unknown, used, expired or damaged gets one answer, the same for each, and no interaction. Starting does not spend the token: it is spent once, in the transaction that stores the passkey, and the interaction ends no later than the token expires. \`options\` and the personal data are those of \`webauthn_create\`: a discoverable passkey, user verification required, the RP ID the realm’s host. The step cannot be declined and is offered with no alternative: the account never gets a password. A refused registration comes back with \`invalid_credentials\` and new options. Once the passkey is stored the interaction finishes with a redirect to a page that says so; the account signs in with its passkey from then on, and cannot approve another admin’s request for 7 days. A cancel leaves the token unspent until it expires. Enrolment adds no \`amr\` value and signs nobody in. Needs JavaScript.`,
  params: object({ options: passkeyCreationOptions }, ['options']),
  personal: object({ user: passkeyUserEntity }, ['user']),
  answer: closedObject(
    { webauthn_response: webauthnResponse(16384, 'attestation') },
    ['webauthn_response']
  ),
  errors: ['invalid_credentials'],
  amr: [],
  example: {
    params: {
      options: {
        challenge: EXAMPLE_CHALLENGE,
        rp: { id: 'auth.example.com', name: 'Example' },
        pubKeyCredParams: [
          { type: 'public-key', alg: -8 },
          { type: 'public-key', alg: -7 },
          { type: 'public-key', alg: -257 },
        ],
        timeout: 300000,
        authenticatorSelection: {
          residentKey: 'required',
          userVerification: 'required',
        },
        attestation: 'none',
      },
    },
    answer: {
      webauthn_response: JSON.stringify({
        id: 'Xb3hH0p2SdK1nJw7eVq4yA',
        rawId: 'Xb3hH0p2SdK1nJw7eVq4yA',
        type: 'public-key',
        response: {
          clientDataJSON: 'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0',
          attestationObject: 'o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVjE',
          transports: ['internal', 'hybrid'],
        },
        authenticatorAttachment: 'platform',
        clientExtensionResults: {},
      }),
    },
    personal: {
      user: {
        id: 'YWRtaW4tdXNlci1oYW5kbGU',
        name: 'admin-YWRtaW4t',
        displayName: 'admin-YWRtaW4t',
      },
    },
    next: {
      redirect:
        'https://auth.example.com/auth/admin-enrolment/status?result=enrolled',
    },
  },
});

/** The reasons a password policy refuses a new password, as `new_password` names them. */
const PASSWORD_REFUSAL_REASONS = [
  'too_short',
  'too_long',
  'blocklisted',
  'too_weak',
];

/**
 * The set-up of an account an admin created with no credential (#1388;
 * ADR-019 Decision 7, ADR-020 §3): the page the account's one-time set-up
 * link opens, where the person chooses how the account signs in.
 */
export const accountSetup = defineStep({
  name: 'account_setup',
  transports: ['interaction'],
  summary:
    'Sets up how an account an admin created signs in: a password or a passkey.',
  description: `The page an account's one-time set-up link opens (ADR-019 Decision 7, ADR-020 §3). An admin created the account with no password and no credential, and mailed the link to its contact address (\`users.create\`, \`users.links.send\`) or copied it to hand over (\`users.links.copy\`). The link of an account that holds a password opens a reset instead, at \`new_password\` with the purpose \`reset\`, not this step. The link is \`/auth/pass?pass=…\` on the realm origin. Opening it starts an interaction at this step in that browser, with its own flow cookie, and redirects (303) to the ceremony page with the interaction id and nothing else. A token that is malformed, unknown, used, expired or another realm's, or whose account is disabled, a service account or an admin's, and a mailed link of an account that holds a credential (for a reset link: a passkey or an authenticator app), gets one page, the same for each, and no interaction. Opening the link spends nothing, so a link scanner that opens it first leaves it working: the token is spent once, in the transaction that stores the credential, and the interaction ends no later than the token expires. \`password\` is present when the account may set a password, whose sign-in identifier is the address the link holds, shown as the personal \`identifier\`. \`options\` is present while passkey sign-in is on (\`WEBAUTHN_ENABLED\`), with the personal \`user\`, as \`webauthn_create\` carries them. At least one of the two is present. An answer sets one of them, \`new_password\` or \`webauthn_response\`, never both. A password goes through the realm's password policy and breach list as \`new_password\`'s does: a refusal comes back with \`password_rejected\` and the reasons in \`password\`. A refused passkey registration comes back with \`invalid_credentials\` and new options. A mailed link proves the address: the password's address is verified, and no code is mailed. A copied link proves no address itself, and keeps a proof the address already has. Once the credential is stored, the interaction finishes with a redirect to the ceremony page of a sign-in, where the person signs in with what they set up. A cancel, or an answer that comes once the link can no longer be used, goes to the account page and stores nothing. Setting up adds no \`amr\` value and signs nobody in. The password works without JavaScript; the passkey needs it.`,
  params: object(
    {
      password: object(
        {
          min_length: {
            type: 'integer',
            minimum: 8,
            maximum: 256,
            description:
              'The shortest password the policy accepts, in code points.',
          },
          max_length: {
            type: 'integer',
            minimum: 8,
            maximum: 256,
            description: 'The longest password the policy accepts.',
          },
          reasons: {
            type: 'array',
            description: 'After a refused password: why the policy refused it.',
            minItems: 1,
            maxItems: 4,
            uniqueItems: true,
            items: closedEnum(PASSWORD_REFUSAL_REASONS, 'One reason.'),
          },
        },
        ['min_length', 'max_length'],
        'Present when the account may set a password: the policy’s bounds and, after a refused answer, why it was refused.'
      ),
      options: passkeyCreationOptions,
    },
    []
  ),
  personal: object(
    { identifier: accountIdentifier, user: passkeyUserEntity },
    [],
    'With `password`: the address the password signs in with. With `options`: the user entity the passkey is created for.'
  ),
  answer: closedObject(
    {
      new_password: {
        type: 'string',
        minLength: 1,
        maxLength: 256,
        description:
          'The new password. Sent alone, when the step offers `password`.',
      },
      webauthn_response: webauthnResponse(16384, 'attestation'),
      nickname: displayText(
        'account',
        64,
        'The name the person gives the new passkey, so they can tell it apart on their account page, such as "Work laptop". Read only beside `webauthn_response`; without it the passkey has no name until the person gives it one. At most 64 characters.'
      ),
    },
    []
  ),
  errors: ['password_rejected', 'invalid_credentials'],
  amr: [],
  example: {
    params: {
      password: { min_length: 15, max_length: 256, reasons: ['too_short'] },
      options: {
        challenge: EXAMPLE_CHALLENGE,
        rp: { id: 'auth.example.com', name: 'Example' },
        pubKeyCredParams: [
          { type: 'public-key', alg: -8 },
          { type: 'public-key', alg: -7 },
          { type: 'public-key', alg: -257 },
        ],
        timeout: 300000,
        authenticatorSelection: {
          residentKey: 'required',
          userVerification: 'required',
        },
        attestation: 'none',
      },
    },
    error: 'password_rejected',
    answer: { new_password: 'correct horse battery staple' },
    personal: {
      identifier: 'ada@example.com',
      user: {
        id: 'dXNlci1oYW5kbGUtYWRh',
        name: 'ada@example.com',
        displayName: 'ada@example.com',
      },
    },
    next: {
      redirect:
        'https://auth.example.com/ui/interaction/aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU',
    },
  },
});
