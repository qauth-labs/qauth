import {
  APPROVAL_LIFETIME_SECONDS,
  FRESH_AUTHENTICATION_MAX_AGE_SECONDS,
} from './identifiers';
import { NOTICE_NAMES } from './notices';
import {
  ACCOUNT_PROBLEM_CODES,
  FIELD_ERROR_REASONS,
  PASSWORD_REJECTION_REASONS,
} from './problems';
import {
  absoluteUri,
  array,
  closedEnum,
  closedObject,
  dateTime,
  displayText,
  extensibleEnum,
  host,
  type JsonSchema,
  map,
  MESSAGE_TAGS,
  messageText,
  NEVER,
  object,
  openObject,
  verbatim,
  VERBATIM_TEXT_PATTERN,
  VERBATIM_TOKEN_PATTERN,
  whenEquals,
} from './schema-kit';
import { SECURITY_LOG_KIND_NAMES } from './security-log';

/**
 * The component schemas of the account API v1 contract (#588), in JSON Schema
 * 2020-12, the dialect of OpenAPI 3.1.
 *
 * The display rule of the Interaction API holds here too (ADR-019 Decision 6,
 * `schema-kit.ts`): the API sends
 * typed data from the auth server's records and never HTML, so every string is
 * an enum, a constant, or a bounded value with a pattern, and no schema takes
 * free text from the person. A value that reaches a screen is a display value,
 * annotated with where it comes from. The one exception is a password, which
 * takes any character: it is `format: password` and `writeOnly`, appears only
 * in a request and is never shown. `display-rules.test.ts` checks every schema.
 */

export const ref = (name: string): JsonSchema => ({
  $ref: `#/components/schemas/${name}`,
});

/** A schema that also admits `null`: the same value, or nothing. */
export function nullable(schema: JsonSchema): JsonSchema {
  const type = schema['type'];
  if (typeof type !== 'string')
    throw new Error('nullable() takes a schema with one type');
  return { ...schema, type: [type, 'null'] };
}

/** An opaque id: a UUID string (the API conventions' id rule). */
export function uuid(description: string): JsonSchema {
  return {
    type: 'string',
    format: 'uuid',
    minLength: 36,
    maxLength: 36,
    pattern: '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    description,
  };
}

/** An integer from 0 to `max`. */
export function count(max: number, description: string): JsonSchema {
  return { type: 'integer', minimum: 0, maximum: max, description };
}

const boolean = (description: string): JsonSchema => ({
  type: 'boolean',
  description,
});

/** Hangul fillers: letters by category that render as nothing (`DISPLAY_TEXT_PATTERN` refuses them too). */
const FILLERS = '\\u115F\\u1160\\u3164\\uFFA0';

/** A string of exactly `length` decimal digits: a one-time code. */
export function digits(length: number, description: string): JsonSchema {
  return {
    type: 'string',
    minLength: length,
    maxLength: length,
    pattern: `^[0-9]{${length}}$`,
    description,
  };
}

/**
 * A password, the one value that takes any character: it is a credential, not
 * text. Never in a response (`writeOnly`), never shown. At most 256 UTF-16
 * code units, the raw length the password policy checks first (ADR-017
 * Decision 8).
 */
export function secret(description: string): JsonSchema {
  return {
    type: 'string',
    format: 'password',
    writeOnly: true,
    minLength: 1,
    maxLength: 256,
    description,
  };
}

/**
 * An email address, the person's own: no markup bracket, control, format or
 * space character, one `@` with something on either side, at most 254
 * characters (RFC 5321 §4.5.3.1.3). The server normalises it and checks it
 * further; the pattern only keeps a value displayable.
 */
export function emailAddress(description: string): JsonSchema {
  return {
    type: 'string',
    minLength: 3,
    maxLength: 254,
    pattern: `^[^<>@\\p{C}\\p{Z}${FILLERS}]{1,64}@[^<>@\\p{C}\\p{Z}${FILLERS}]{1,253}$`,
    'x-qauth-display': 'account',
    description,
  };
}

/**
 * Printable ASCII without space, `"`, `<`, `>` and `\`: what a client id or
 * a scope may hold here, so neither can carry markup to a screen.
 */
const TOKEN_CHARACTERS = '^[!#-;=?-\\[\\]-~]+$';

/** An OAuth `client_id`, which a client may make a URL (a Client ID Metadata Document client). */
export function clientId(description: string): JsonSchema {
  return {
    type: 'string',
    minLength: 1,
    maxLength: 2048,
    pattern: TOKEN_CHARACTERS,
    'x-qauth-declared': true,
    description: `${description} A console makes it a link only when it is an \`https\` URL.`,
  };
}

/** An RFC 6749 §3.3 scope token. */
const scopeToken: JsonSchema = {
  type: 'string',
  minLength: 1,
  maxLength: 256,
  pattern: TOKEN_CHARACTERS,
  description:
    'A scope: an RFC 6749 §3.3 `scope-token` without `<` and `>`, which no QAuth scope holds.',
};

/** An opaque paging cursor: base64url, as the server writes it. */
export const CURSOR_SCHEMA: JsonSchema = {
  type: 'string',
  minLength: 1,
  maxLength: 512,
  pattern: '^[A-Za-z0-9_-]+$',
  description:
    'The `nextCursor` of the previous page. Opaque: a client never builds or changes one.',
};

/** A list page of `item` (the API conventions' paging rule). */
function page(item: string, description: string): JsonSchema {
  return object(
    {
      items: array(ref(item), 0, 200, 'This page’s items, at most `limit`.'),
      nextCursor: {
        ...nullable(CURSOR_SCHEMA),
        description: 'The cursor of the next page; `null` on the last page.',
      },
    },
    ['items', 'nextCursor'],
    description
  );
}

/** The name of a profile field: lower camelCase, as the realm's profile schema names it. */
const PROFILE_FIELD_NAME_PATTERN = '^[a-z][a-zA-Z0-9]{0,63}$';

const profileValue = (description: string) =>
  displayText('account', 255, description);

/** An RFC 3339 full date, such as `1815-12-10`: a day, with no time and no zone. */
const fullDate = (description: string) => ({
  type: 'string',
  format: 'date',
  maxLength: 10,
  pattern: '^[0-9]{4}-[0-9]{2}-[0-9]{2}$',
  description,
});

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

export const fieldErrorSchema = object(
  {
    pointer: {
      type: 'string',
      maxLength: 512,
      pattern: '^(?:/[A-Za-z0-9_]{1,64}){0,8}$',
      description:
        'An RFC 6901 JSON Pointer into the request body, or `/<name>` for a query or path parameter.',
    },
    reason: extensibleEnum(
      FIELD_ERROR_REASONS,
      '^[a-z][a-z0-9_]{0,63}$',
      64,
      'Why the field was refused. A console shows its own text, or the message the realm’s profile schema gives the field’s validator.'
    ),
  },
  ['pointer', 'reason'],
  'One refused field.'
);

export const problemSchema = openObject(
  {
    type: absoluteUri(
      2048,
      'RFC 9457 §3.1.1: `https://docs.qauth.dev/reference/problem-types/#` followed by the type’s slug. Not for branching.'
    ),
    title: {
      type: 'string',
      minLength: 1,
      maxLength: 64,
      pattern: '^[A-Za-z][A-Za-z -]*$',
      description:
        'The problem type’s title (RFC 9457 §3.1.3), the same in every document with this code. Not for branching, and not for a screen.',
    },
    status: {
      type: 'integer',
      minimum: 400,
      maximum: 599,
      description: 'The HTTP status, repeated.',
    },
    code: extensibleEnum(
      Object.keys(ACCOUNT_PROBLEM_CODES),
      '^[a-z][a-z0-9_]{0,63}$',
      64,
      'The error. Each error response of an operation lists the codes it may carry (`x-qauth-problem-codes`). A console shows its own text for it, and treats a code it does not know by its HTTP status: a minor release may add codes (ADR-019 Decision 7).'
    ),
    trace_id: {
      type: 'string',
      minLength: 1,
      maxLength: 128,
      pattern: '^[!#-;=?-~]+$',
      description:
        'The id the server logged the request under. A console shows it, so an operator can find the failure.',
    },
    errors: array(
      ref('FieldError'),
      1,
      64,
      'With `validation_error` and `unprocessable_content`: each refused field and why.'
    ),
    reasons: array(
      extensibleEnum(
        PASSWORD_REJECTION_REASONS,
        '^[a-z][a-z0-9_]{0,63}$',
        64,
        'One reason of the password policy or the breach list.'
      ),
      1,
      8,
      'With `weak_password`: why the new password was refused.'
    ),
    max_age: {
      type: 'integer',
      minimum: 0,
      maximum: FRESH_AUTHENTICATION_MAX_AGE_SECONDS,
      description:
        'With `insufficient_user_authentication`: the `max_age` of the challenge (RFC 9470 §3), in seconds. Send the person to the authorization endpoint with it, then repeat the call.',
    },
    detail: { ...NEVER, description: 'Never sent: no prose.' },
    instance: { ...NEVER, description: 'Never sent.' },
  },
  ['type', 'title', 'status', 'code', 'trace_id'],
  'An RFC 9457 problem details document with a stable `code` and a `trace_id`, and no prose: no `detail`, no `instance`, and field errors as reason codes.',
  [
    whenEquals('code', ['insufficient_user_authentication'], {
      required: ['max_age'],
    }),
    whenEquals('code', ['weak_password'], { required: ['reasons'] }),
    whenEquals('code', ['validation_error', 'unprocessable_content'], {
      required: ['errors'],
    }),
  ]
);

// ---------------------------------------------------------------------------
// Profile
// ---------------------------------------------------------------------------

export const groupSchema = object(
  {
    id: uuid('The group’s id.'),
    name: displayText(
      'realm',
      64,
      'The group’s name, as the realm’s admins set it.'
    ),
  },
  ['id', 'name'],
  'A group the person belongs to. Read only: an admin assigns groups.'
);

export const profileFieldSchema = object(
  {
    name: {
      type: 'string',
      minLength: 1,
      maxLength: 64,
      pattern: PROFILE_FIELD_NAME_PATTERN,
      description:
        'The field’s name in the realm’s profile schema, such as `givenName`.',
    },
    label: displayText(
      'realm',
      64,
      'The field’s label, from the realm’s profile schema.'
    ),
    help: displayText(
      'realm',
      280,
      'The field’s help text, from the realm’s profile schema.'
    ),
    type: extensibleEnum(
      ['text', 'date', 'choice'],
      '^[a-z][a-z0-9_]{0,31}$',
      32,
      'How the console asks for the value: free of markup in one line (`text`), an RFC 3339 full date (`date`), or one of `options` (`choice`). A console shows a type it does not know as read-only text.'
    ),
    required: boolean('Whether the realm requires a value.'),
    editable: boolean(
      'Whether the person may change it. A field only an admin edits, or one the server verified, is not.'
    ),
    verified: boolean(
      'Whether the server verified the value, such as from a wallet’s credential. The value is then the verified one, whoever else gave the field another.'
    ),
    minLength: {
      type: 'integer',
      minimum: 1,
      maximum: 255,
      description:
        'For `text`: the shortest value the field accepts, when the realm sets one.',
    },
    maxLength: {
      type: 'integer',
      minimum: 1,
      maximum: 255,
      description: 'The longest value the field accepts.',
    },
    format: extensibleEnum(
      ['email', 'url'],
      '^[a-z][a-z0-9_]{0,31}$',
      32,
      'For `text`: the form the value takes, when the realm asks for one: a mail address (`email`) or a web address that starts with `http://` or `https://` (`url`). Such a value is an attribute like any other: a mail address here is never one the account signs in with, nor one the server verified.'
    ),
    min: fullDate(
      'For `date`: the earliest day the field accepts, when the realm sets one.'
    ),
    max: fullDate(
      'For `date`: the latest day the field accepts, when the realm sets one.'
    ),
    options: array(
      object(
        {
          value: {
            type: 'string',
            minLength: 1,
            maxLength: 64,
            pattern: '^[A-Za-z0-9_.-]+$',
            description: 'The value stored when the person picks it.',
          },
          label: displayText('realm', 64, 'The option’s label.'),
        },
        ['value', 'label']
      ),
      1,
      64,
      'For `choice`: the values the field accepts.'
    ),
    value: {
      ...nullable(
        profileValue('The value, or `null` when the field is empty.')
      ),
    },
  },
  ['name', 'label', 'type', 'required', 'editable', 'maxLength', 'value'],
  'One field of the realm’s user profile schema, with the person’s value. Which fields exist, their types, rules and who may edit them are the realm’s (ADR-020, fork E); the contract shows them as a generic list.',
  [whenEquals('type', ['choice'], { required: ['options'] })]
);

export const profileSchema = object(
  {
    fields: array(
      ref('ProfileField'),
      0,
      64,
      'The fields the realm’s profile schema lets the person read, in its order. Never an identifier, the contact address or a claim the server sets itself (`sub`, `email`, `email_verified` and the others of ADR-020 fork E).'
    ),
    groups: array(
      ref('Group'),
      0,
      200,
      'The groups the person belongs to, by name, read only: the first 200 of them. The `ETag` covers the fields alone, so a group an admin adds makes no pending change stale.'
    ),
  },
  ['fields', 'groups'],
  'The person’s profile.'
);

export const profilePatchSchema = closedObject(
  {
    fields: {
      type: 'object',
      description:
        'New values by field name. `null` empties a field. A field the person may not edit, or one the schema does not hold, is refused with `unprocessable_content`.',
      propertyNames: {
        type: 'string',
        maxLength: 64,
        pattern: PROFILE_FIELD_NAME_PATTERN,
      },
      maxProperties: 64,
      additionalProperties: nullable(profileValue('The new value.')),
    },
  },
  [],
  'A JSON Merge Patch (RFC 7396) of the profile’s values.'
);

// ---------------------------------------------------------------------------
// Sign-in methods
// ---------------------------------------------------------------------------

export const signInMethodsSchema = object(
  {
    password: object(
      {
        set: boolean(
          'Whether the account has a password. A passkey-only account has none.'
        ),
        changedAt: nullable(
          dateTime(
            'When it was last set; `null` without one, and for a password set before the server recorded the time.'
          )
        ),
        minLength: {
          type: 'integer',
          minimum: 1,
          maximum: 256,
          description:
            'The fewest characters a new password may have, counted as Unicode code points after NFC normalisation: the realm’s password policy, which a change applies. A client shows it beside the new password.',
        },
        maxLength: {
          type: 'integer',
          minimum: 1,
          maximum: 256,
          description:
            'The longest a new password may be, counted in UTF-16 code units (as JavaScript’s `length` and an HTML `maxlength` count): a character outside the Basic Multilingual Plane, such as an emoji, counts as two.',
        },
      },
      ['set', 'changedAt', 'minLength', 'maxLength']
    ),
    passkeys: object(
      {
        count: count(100, 'How many passkeys are bound.'),
        available: boolean(
          'Whether the realm offers passkeys: a person can add one, through the authorization endpoint’s `qauth_action=setup_passkey`. Without it a client offers none to add.'
        ),
      },
      ['count', 'available']
    ),
    totp: object(
      { enabled: boolean('Whether an authenticator app (TOTP) is bound.') },
      ['enabled']
    ),
    recoveryCodes: object(
      { remaining: count(10, 'How many unused recovery codes are left.') },
      ['remaining']
    ),
    linkedAccounts: object(
      {
        count: count(
          100,
          'How many upstream accounts and wallets are linked. The upstream accounts are listed under Linked accounts, the wallets under Wallets.'
        ),
        providers: array(
          ref('LinkableProvider'),
          0,
          16,
          'The upstream identity providers the realm offers at sign-in, in its order. A person links an account at one through the authorization endpoint’s `qauth_link=<provider>`; an account holds at most one of each provider.'
        ),
      },
      ['count', 'providers']
    ),
    wallets: object(
      {
        count: count(100, 'How many of the linked accounts are wallets.'),
        available: boolean(
          'Whether the realm offers wallet sign-in: a person can link a wallet, through the authorization endpoint’s `qauth_action=link_wallet`. Without it a client shows nothing about wallets.'
        ),
      },
      ['count', 'available']
    ),
    hasContactAddress: boolean(
      'Whether the account has a contact address. Without one, security notices go only to the security log.'
    ),
    freshAuthenticationFactor: closedEnum(
      ['pop', 'otp', 'pwd'],
      'The `amr` value a fresh authentication must hold: the account’s strongest bound factor. `pop` with a passkey bound, else `otp` with TOTP, else `pwd` (ADR-017 Decision 8).'
    ),
  },
  [
    'password',
    'passkeys',
    'totp',
    'recoveryCodes',
    'linkedAccounts',
    'wallets',
    'hasContactAddress',
    'freshAuthenticationFactor',
  ],
  'Every way the person can sign in, at a glance.'
);

export const passwordChangeRequestSchema = closedObject(
  {
    currentPassword: secret('The password the account has now.'),
    newPassword: secret(
      'The new password. The realm’s password policy and breach list apply.'
    ),
  },
  ['currentPassword', 'newPassword'],
  'A password change.'
);

export const passkeySchema = object(
  {
    id: uuid(
      'The passkey’s id: QAuth’s own, never the WebAuthn credential id.'
    ),
    nickname: displayText('account', 64, 'The name the person gave it.'),
    provider: displayText(
      'server',
      64,
      'The authenticator’s maker, from its AAGUID and the server’s list. Absent when unknown.'
    ),
    backedUp: boolean(
      'Whether the passkey syncs to other devices (the WebAuthn backup state).'
    ),
    createdAt: dateTime('When it was added.'),
    lastUsedAt: nullable(dateTime('When it last signed in; `null` if never.')),
  },
  ['id', 'nickname', 'backedUp', 'createdAt', 'lastUsedAt'],
  'A bound passkey.'
);

/** An upstream identity provider, by its type. */
function providerType(description: string): JsonSchema {
  return {
    type: 'string',
    minLength: 1,
    maxLength: 63,
    pattern: '^[a-z][a-z0-9_]{0,62}$',
    description,
  };
}

export const linkableProviderSchema = object(
  {
    provider: providerType(
      'The provider, by its type, such as `oidc_corp`: the value `qauth_link` takes.'
    ),
    providerName: displayText(
      'realm',
      64,
      'The provider’s name as the operator set it.'
    ),
  },
  ['provider', 'providerName'],
  'An upstream identity provider the realm offers at sign-in.'
);

export const linkedAccountSchema = object(
  {
    id: uuid(
      'The linked account’s id: QAuth’s own, never the identity’s subject at the provider.'
    ),
    provider: providerType(
      'The upstream identity provider, by its type, such as `oidc_corp`.'
    ),
    providerName: displayText(
      'realm',
      64,
      'The provider’s name as the operator set it. Absent when the provider is no longer configured.'
    ),
    label: displayText(
      'account',
      254,
      'What the person knows their account at the provider by: the email address, the user name or the name the provider gave when it was linked. The provider said it and nothing verified it, so it is text to show, never an identifier. Absent when the provider gave none, and for an account linked before the server kept it.'
    ),
    createdAt: dateTime('When it was linked.'),
  },
  ['id', 'provider', 'createdAt'],
  'An upstream account linked to the account (#670): the person can sign in through its provider.'
);

export const walletSchema = object(
  {
    id: uuid(
      'The linked wallet’s id: QAuth’s own, never an identifier of the credential.'
    ),
    credentialType: displayText(
      'server',
      512,
      'The type of the credential the wallet presented when it was linked, such as `urn:eudi:pid:1`. Absent when it cannot be shown as text.'
    ),
    issuer: displayText(
      'server',
      512,
      'The issuer of that credential, as the server validated it. Absent when it cannot be shown as text.'
    ),
    linkedAt: dateTime(
      'When it was linked, or last linked again. By default an account keeps one wallet: a credential linked later takes its place, keeps its `id` and moves this time, as linking the same one again does.'
    ),
  },
  ['id', 'linkedAt'],
  'A wallet linked to the account: the person can sign in by presenting its credential.'
);

export const passkeyPatchSchema = closedObject(
  { nickname: displayText('account', 64, 'The new name.') },
  [],
  'A JSON Merge Patch (RFC 7396) of a passkey: its name.'
);

export const totpEnrollmentSchema = object(
  {
    secret: {
      type: 'string',
      minLength: 32,
      maxLength: 32,
      pattern: '^[A-Z2-7]{32}$',
      description:
        'The shared secret, base32 (RFC 4648 §6) without padding: 160 bits. Shown once, for typing by hand; never sent again.',
    },
    otpauthUri: {
      type: 'string',
      minLength: 16,
      maxLength: 1024,
      pattern: '^otpauth://totp/[!#-;=?-~]+$',
      description:
        'The same secret as an `otpauth://totp/` URI with the realm as issuer, for the QR code. Shown once.',
    },
    algorithm: {
      type: 'string',
      const: 'SHA1',
      description: 'Fixed (ADR-020 §3).',
    },
    digits: { type: 'integer', const: 6, description: 'Fixed (ADR-020 §3).' },
    period: {
      type: 'integer',
      const: 30,
      description: 'Seconds per time step. Fixed (ADR-020 §3).',
    },
    expiresAt: dateTime('When the enrolment lapses unless confirmed.'),
    emailCode: closedEnum(
      ['required', 'not_required'],
      'Whether confirming also needs a code mailed to the account’s address. Always `not_required`: the account decides, never a channel, so a verified account binds its first second factor after the fresh sign-in alone and no binding asks for a mailed code (ADR-017 Decision 8, amended 2026-11-08). `required` stays reserved.'
    ),
  },
  [
    'secret',
    'otpauthUri',
    'algorithm',
    'digits',
    'period',
    'expiresAt',
    'emailCode',
  ],
  'A started authenticator-app enrolment. Nothing is bound until it is confirmed with a first code.'
);

export const totpConfirmRequestSchema = closedObject(
  {
    code: digits(6, 'The first code the authenticator app shows.'),
    emailCode: digits(
      8,
      'A code mailed to the account’s address, when the enrolment asks for one. None does today (`emailCode: not_required`); one sent is ignored.'
    ),
  },
  ['code'],
  'The confirmation of an authenticator-app enrolment.'
);

export const recoveryCodeSetSchema = object(
  {
    codes: array(
      {
        type: 'string',
        minLength: 19,
        maxLength: 19,
        pattern: '^[A-Z2-7]{4}(?:-[A-Z2-7]{4}){3}$',
        description:
          'One code: 16 base32 characters (80 bits from a CSPRNG) in four groups. It works once.',
      },
      10,
      10,
      'The ten codes. Shown once: the server keeps only their hashes.'
    ),
    issuedAt: dateTime(
      'When the set was issued. Every earlier set stopped working then.'
    ),
  },
  ['codes', 'issuedAt'],
  'A new set of recovery codes (ADR-017 Decision 8).'
);

export const totpConfirmResultSchema = object(
  {
    enabledAt: dateTime('When the authenticator app was bound.'),
    recoveryCodes: ref('RecoveryCodeSet'),
  },
  ['enabledAt'],
  'A bound authenticator app. `recoveryCodes` is present when it was the account’s first second factor, which issues the first set.'
);

export const recoveryCodeStatusSchema = object(
  {
    remaining: count(10, 'How many unused codes are left.'),
    issuedAt: nullable(
      dateTime('When the current set was issued; `null` without one.')
    ),
  },
  ['remaining', 'issuedAt'],
  'The account’s recovery codes, without the codes.'
);

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

export const deviceSchema = object(
  {
    label: displayText(
      'declared',
      96,
      'A label from the user agent, such as `Firefox on Linux`. The device declared it.'
    ),
  },
  ['label'],
  'The device a session or an entry came from.'
);

export const locationSchema = object(
  {
    country: {
      type: 'string',
      minLength: 2,
      maxLength: 2,
      pattern: '^[A-Z]{2}$',
      description: 'The country, ISO 3166-1 alpha-2.',
    },
    region: displayText('server', 64, 'The region, when known.'),
    city: displayText('server', 64, 'The city, when known.'),
  },
  ['country'],
  'An approximate location from an offline address database. Never the address itself.'
);

export const sessionSchema = object(
  {
    id: uuid('The session’s id: its record’s, never the cookie value.'),
    current: boolean(
      'Whether the token in this request was issued through this session (its `sid`).'
    ),
    createdAt: dateTime('When the session started.'),
    lastSeenAt: dateTime('When it was last used.'),
    device: ref('Device'),
    location: ref('Location'),
  },
  ['id', 'current', 'createdAt', 'lastSeenAt', 'device'],
  'A browser session of the account. `location` is absent when unknown.'
);

export const endAllSessionsRequestSchema = closedObject(
  {
    keepCurrent: {
      type: 'boolean',
      default: false,
      description:
        'Keep the session this request’s token was issued through. Default: end it too.',
    },
  },
  [],
  '"Sign out everywhere".'
);

// ---------------------------------------------------------------------------
// Security log
// ---------------------------------------------------------------------------

export const securityLogKindSchema = closedEnum(
  SECURITY_LOG_KIND_NAMES,
  'What happened. A closed list: a console may branch on every value. Each kind is built from QAuth events (the event types the docs page names).'
);

export const clientReferenceSchema = object(
  {
    client_id: clientId('The app’s OAuth `client_id`.'),
    client_name: displayText(
      'declared',
      255,
      'The name the app declared about itself.'
    ),
  },
  ['client_id'],
  'The app an entry concerns.'
);

export const securityLogEntrySchema = object(
  {
    id: uuid('The entry’s id: the id of the event it was built from.'),
    kind: ref('SecurityLogKind'),
    occurredAt: dateTime('When it happened.'),
    initiator: closedEnum(
      ['user', 'admin', 'policy', 'system'],
      'Who caused it, as CAEP 1.0 §2 names it: the person, an admin, a realm policy, or QAuth itself (a credential disabled after too many attempts).'
    ),
    delegated: boolean(
      'Whether it came through an act-chain token: an admin or an agent acting for the person (ADR-019 Decision 7).'
    ),
    device: ref('Device'),
    location: ref('Location'),
    client: ref('ClientReference'),
    credentialType: closedEnum(
      ['password', 'passkey', 'totp', 'recovery_codes'],
      'For `credential_added`, `credential_removed` and `credential_disabled`: which credential. `recovery_codes` is the set of recovery codes an admin removed (`credential_removed`).'
    ),
    newAgentGrant: boolean(
      'For `consent_granted`, and only when true: the app is an AI agent, and this approval started a new Authority Tree. It is what the `new_agent_grant` notice tells.'
    ),
    reportable: boolean(
      'Whether "this wasn’t me" may be reported on it: a sign-in not yet reported.'
    ),
  },
  ['id', 'kind', 'occurredAt', 'initiator', 'delegated', 'reportable'],
  'One entry of the security log. `device`, `location` and `client` are present when the event recorded them; the raw IP address never is.',
  [
    whenEquals(
      'kind',
      ['credential_added', 'credential_removed', 'credential_disabled'],
      {
        required: ['credentialType'],
      }
    ),
  ]
);

// ---------------------------------------------------------------------------
// Addresses
// ---------------------------------------------------------------------------

export const addressesSchema = object(
  {
    signInAddress: nullable(
      emailAddress(
        'The address the account signs in with; `null` for an account with none, such as a passkey-only account.'
      )
    ),
    contactAddress: nullable(
      emailAddress(
        'Where notices go: the sign-in address, or a contact address added to an account without one; `null` when there is none.'
      )
    ),
    signInAddressChange: closedEnum(
      ['allowed', 'blocked'],
      'Whether the realm lets the person change the sign-in address (`blocked`: only an admin can).'
    ),
  },
  ['signInAddress', 'contactAddress', 'signInAddressChange'],
  'The account’s identifier and contact address. In 1.0 an identifier is an email address (ADR-017).'
);

const addressUse = closedEnum(
  ['sign_in', 'contact'],
  'Which address changes: the one the account signs in with, or the contact address of an account that signs in without one.'
);

export const addressChangeRequestSchema = closedObject(
  { use: addressUse, address: emailAddress('The new address.') },
  ['use', 'address'],
  'The start of an address change. An 8-digit code goes to the new address.'
);

export const addressChangeSchema = object(
  { use: addressUse, expiresAt: dateTime('When the mailed code lapses.') },
  ['use', 'expiresAt'],
  'A started address change. The answer is the same whether or not the new address belongs to another account.'
);

export const addressChangeConfirmRequestSchema = closedObject(
  { code: digits(8, 'The code mailed to the new address.') },
  ['code'],
  'The confirmation of an address change.'
);

// ---------------------------------------------------------------------------
// Connected apps
// ---------------------------------------------------------------------------

/**
 * Who an app is, by the auth server's client display rules (ADR-019 Decision
 * 6): the members of the Interaction API's `ClientDisplay` a list of apps
 * uses. No code goes anywhere from a list, so there is no `redirect`, and no
 * client is of the `federation` class yet, so there are no federation members.
 */
export const connectedAppSchema = object(
  {
    kind: closedEnum(
      ['cimd', 'admin_registered', 'federation', 'unverified'],
      'How the app is known, which decides what is verified: a Client ID Metadata Document client (the host of its client id URL), a client an admin registered (the domain the admin set), a federation client, or a dynamically registered or developer-portal client (nothing: a console says the app is unverified).'
    ),
    verifiedDomain: object(
      {
        host: host('The verified host, in ASCII (punycode) form.'),
        registrableDomain: host(
          'The part of `host` a console highlights: its registrable domain.'
        ),
        sharedHosting: boolean(
          'Whether `host` sits under a shared-hosting suffix, from the private section of the Public Suffix List: a console flags it.'
        ),
      },
      ['host', 'registrableDomain', 'sharedHosting'],
      'For `cimd` and `admin_registered`: the verified domain, which a console shows first. A console shows an app without one as unverified.'
    ),
    declaredName: displayText(
      'declared',
      64,
      'The name the app declared about itself: length-capped and stripped. A console marks it as declared and never shows it above or instead of the verified data.'
    ),
    newClient: boolean(
      'Whether the app is new to the realm: it registered itself, or, for an app known by its client id URL, the realm first stored it, within the last days the server is set to (30 by default). A console says so in words that are true of both: an app known by its URL did not register itself.'
    ),
  },
  ['kind', 'newClient'],
  'Who the app is, by the client display rules of ADR-019 Decision 6, as the auth server’s own records say: what the server verified comes first. A console that is given none shows the app as unverified.',
  [
    whenEquals('kind', ['cimd', 'admin_registered'], {
      required: ['verifiedDomain'],
    }),
    whenEquals('kind', ['federation', 'unverified'], {
      properties: { verifiedDomain: NEVER },
    }),
  ]
);

export const consentSchema = object(
  {
    id: uuid('The consent’s id.'),
    client_id: clientId(
      'The app’s OAuth `client_id`, which may be a URL (a Client ID Metadata Document client).'
    ),
    client_name: displayText(
      'declared',
      255,
      'The name the app declared about itself.'
    ),
    client: ref('ConnectedApp'),
    scopes: array(scopeToken, 0, 64, 'The scopes the person granted.'),
    grantedAt: dateTime(
      'When the consent was last given: a new grant to the same app moves it, and keeps its place in the list.'
    ),
  },
  ['id', 'client_id', 'client_name', 'scopes', 'grantedAt'],
  'A connected app: an active consent the person gave. A console names the app by `client`, the verified display data; `client_name` is what the app declared about itself, never its identity (ADR-019 Decision 6).'
);

// ---------------------------------------------------------------------------
// Agents
// ---------------------------------------------------------------------------

/**
 * The bounds of an agent (ADR-014 §13), as the auth server's stores and its
 * `shared-validation` have them; `routes/account/agents.test.ts` there keeps
 * the two equal.
 */
export const AGENT_LIMITS = Object.freeze({
  perPerson: 100,
  displayNameMaxLength: 100,
  descriptionMaxLength: 500,
  ceilingScopes: 64,
  ceilingScopeMaxLength: 128,
  ceilingAdapters: 16,
  ceilingLocations: 64,
  ceilingActions: 64,
  ceilingLocationMaxLength: 512,
  ceilingActionMaxLength: 128,
  ceilingBytes: 16_384,
});

/**
 * A location or an action of a root ceiling: printable ASCII without a space or
 * a markup bracket, so no two of them look the same to the person who reads one.
 */
const AGENT_RIGHT_PATTERN = '^[!-;=?-~]+$';

const agentRight = (maxLength: number, description: string): JsonSchema => ({
  type: 'string',
  minLength: 1,
  maxLength,
  pattern: AGENT_RIGHT_PATTERN,
  description,
});

/** An agent's handle. What reads as a UUID is none, so a handle is never an id. */
const agentHandle = (description: string): JsonSchema => ({
  type: 'string',
  minLength: 2,
  maxLength: 63,
  pattern: '^[a-z0-9][a-z0-9-]{1,62}$',
  not: { type: 'string', pattern: '^(?:[0-9a-f]{4}-?){7}[0-9a-f]{4}$' },
  description,
});

const agentDisplayName = displayText(
  'account',
  AGENT_LIMITS.displayNameMaxLength,
  'The name people read.'
);

const agentDescription = nullable(
  displayText(
    'account',
    AGENT_LIMITS.descriptionMaxLength,
    'What the agent does; `null` for none.'
  )
);

const agentProfileVisibility = closedEnum(
  ['public', 'private'],
  'Who may see the agent’s profile: everybody, or, when `private`, nobody but its owner.'
);

/** A set of exact strings: a list that holds each of them once. */
const setOf = (items: JsonSchema, max: number, description: string) => ({
  ...array(items, 0, max, description),
  uniqueItems: true,
});

const ceilingScopes = setOf(
  {
    ...scopeToken,
    maxLength: AGENT_LIMITS.ceilingScopeMaxLength,
  },
  AGENT_LIMITS.ceilingScopes,
  'The scopes.'
);
const ceilingLocations = setOf(
  agentRight(
    AGENT_LIMITS.ceilingLocationMaxLength,
    'A location, in the words of its adapter. Compared exactly: nothing in it is a pattern.'
  ),
  AGENT_LIMITS.ceilingLocations,
  'Where the agent may act.'
);
const ceilingActions = setOf(
  agentRight(
    AGENT_LIMITS.ceilingActionMaxLength,
    'An action, in the words of its adapter. Compared exactly: nothing in it is a pattern.'
  ),
  AGENT_LIMITS.ceilingActions,
  'What the agent may do there.'
);

const adapterName: JsonSchema = {
  type: 'string',
  minLength: 1,
  maxLength: 32,
  pattern: '^[a-z0-9][a-z0-9-]{0,31}$',
  description: 'The name of a credential adapter, such as `code-host`.',
};

export const agentRootCeilingSchema = object(
  {
    scopes: ceilingScopes,
    rights: map(
      adapterName,
      object(
        { locations: ceilingLocations, actions: ceilingActions },
        ['locations', 'actions'],
        'What the agent may do through one credential adapter.'
      ),
      AGENT_LIMITS.ceilingAdapters,
      'The rights, by credential adapter.'
    ),
  },
  ['scopes', 'rights'],
  `The most an Authority Tree that roots in the agent may ask for. What it does not name is not allowed, and the consent screen decides within it. The order of a list says nothing. As JSON it is at most ${AGENT_LIMITS.ceilingBytes} bytes.`
);

export const agentSchema = object(
  {
    id: uuid('The agent’s id.'),
    handle: agentHandle(
      'The agent’s name in the realm. No other agent of the realm has it, and none gets it once this one is gone.'
    ),
    handleFixed: boolean(
      'Whether the handle can change no more: the agent is bound to a platform, or was.'
    ),
    displayName: agentDisplayName,
    description: agentDescription,
    profileVisibility: agentProfileVisibility,
    active: boolean(
      'Whether a new Authority Tree may root in it. An agent is never deleted: it is deactivated.'
    ),
    rootCeiling: ref('AgentRootCeiling'),
    createdAt: dateTime('When it was created.'),
    updatedAt: dateTime('When its owner last changed it.'),
  },
  [
    'id',
    'handle',
    'handleFixed',
    'displayName',
    'description',
    'profileVisibility',
    'active',
    'rootCeiling',
    'createdAt',
    'updatedAt',
  ],
  'An agent the person owns (ADR-014 §13): a record a tree can root in. It is no account and no client, and it holds no credential.'
);

export const agentCreateRequestSchema = closedObject(
  {
    handle: agentHandle(
      'The agent’s name in the realm: 2 to 63 lower-case letters, digits and `-`, not starting with `-`, and nothing that reads as a UUID.'
    ),
    displayName: agentDisplayName,
    description: agentDescription,
    profileVisibility: {
      ...agentProfileVisibility,
      default: 'public',
    },
    rootCeiling: ref('AgentRootCeiling'),
  },
  ['handle', 'displayName'],
  'A new agent. Without a `rootCeiling` no tree can root in it, and this API raises none afterwards: a change only lowers it.'
);

export const agentPatchSchema = closedObject(
  {
    handle: agentHandle(
      'The new handle, until the agent is bound to a platform for the first time. The old one is free for others at once.'
    ),
    displayName: agentDisplayName,
    description: agentDescription,
    profileVisibility: agentProfileVisibility,
    rootCeiling: closedObject(
      {
        scopes: ceilingScopes,
        rights: map(
          adapterName,
          {
            ...closedObject(
              { locations: ceilingLocations, actions: ceilingActions },
              [],
              'The adapter’s lower rights; `null` takes the adapter away.'
            ),
            type: ['object', 'null'],
          },
          AGENT_LIMITS.ceilingAdapters,
          'The changed rights, by credential adapter.'
        ),
      },
      [],
      'A lower ceiling. A list replaces the stored one, and what is left out stays.'
    ),
  },
  [],
  'A JSON Merge Patch (RFC 7396) of an agent.'
);

// ---------------------------------------------------------------------------
// Agent sessions
// ---------------------------------------------------------------------------

/** How many of a node's newest tokens the read of its session shows, and a page of them holds. */
export const AGENT_NODE_NEWEST_TOKENS = 20;

/**
 * Why a node of a session ended, `AGENT_TREE_END_REASONS` of the auth server's database
 * but for the one that ends no node, which its tests hold this list to. But for the
 * revocations, each is what the refresh token of the session was revoked for (#1711), or
 * what an admin took from the client of the node (#1725).
 */
export const AGENT_SESSION_END_REASONS = [
  'client_revocation',
  'node_revocation',
  'owner_revocation',
  'code_replay',
  'device_code_replay',
  'replay_detected',
  'consent_revoked',
  'client_access_revoked',
  'session_ended',
  'logout',
  'admin_signed_out',
  'realm_signed_out',
  'password_changed',
  'password_reset',
  'identifier_changed',
  'new_credential_removed',
  'credentials_removed',
  'linked_account_removed',
  'account_disabled',
  'user_disabled',
  'issued_before_disablement',
  'client_suspended',
  'issued_before_client_suspension',
  'client_deleted',
  'agent_mode_lowered',
  'account_deleted',
  'cimd_client_id_mismatch',
  'first_party_profile_removed',
  'administrative_consent_lapsed',
  'key_retired',
  'family_expired',
  'authority_tree_off',
  'rotated',
  'unknown',
] as const;

/** A count with no bound of its own. */
const total = (description: string) => count(2_147_483_647, description);

/**
 * A member that only the person whose session it is may read, and that no caller
 * writes to a log: what the nodes of a tree hold (ADR-014 §2, ADR-015 Decision 3).
 */
const notForLogs = (schema: JsonSchema): JsonSchema => ({
  ...schema,
  'x-qauth-not-for-logs': true,
});

const sessionState = (description: string) =>
  closedEnum(['live', 'expired', 'ended'], description);

const endedAt = nullable(
  dateTime(
    'When it was ended, or when the last of its tokens expired; `null` while it is live.'
  )
);

/** An object of `properties`, or `null`. */
const nullableObject = (...of: Parameters<typeof object>): JsonSchema =>
  nullable(object(...of));

export const agentTypeSchema = object(
  {
    client_id: clientId('The client’s OAuth `client_id`.'),
    client: ref('ConnectedApp'),
  },
  ['client_id'],
  'What kind of agent it is: the client its tokens are issued to. `client` says who that is, and is absent once the client is deleted.'
);

export const agentSessionSchema = object(
  {
    treeId: uuid(
      'The session’s id: the `tree_id` of each of its tokens. It is public and grants nothing.'
    ),
    agentType: ref('AgentType'),
    agent: nullableObject(
      {
        id: uuid('The agent’s id.'),
        handle: agentHandle('The agent’s name in the realm.'),
        displayName: agentDisplayName,
      },
      ['id', 'handle', 'displayName'],
      'The agent of the person the session is rooted in; `null` when its approval named none.'
    ),
    sessionRef: nullable(
      verbatim(
        '^[ -~]+$',
        128,
        'The id the agent gave its own session, so that the person can tell which one it is; `null` when it gave none. The agent wrote it, and no rule reads it.'
      )
    ),
    state: sessionState(
      '`live`: a token of it works, or its refresh token gets a new one. `ended`: the whole session was ended. `expired`: it ran out.'
    ),
    liveNodes: total(
      'How many of its nodes hold a token that works. An ID-JAG, a token for another authorization server, has a node of its own and is not counted.'
    ),
    startedAt: dateTime('When it started: when its first token was issued.'),
    endedAt,
    refreshFamily: nullableObject(
      {
        endsAt: nullable(
          dateTime(
            'When the session gets no new token any more, whatever it does; `null` when nothing sets such an end, so that it goes on until it is ended or lies unused too long.'
          )
        ),
      },
      ['endsAt'],
      'The refresh token that keeps the session going; `null` when it has none that works, so that it ends with its last token.'
    ),
  },
  [
    'treeId',
    'agentType',
    'agent',
    'sessionRef',
    'state',
    'liveNodes',
    'startedAt',
    'endedAt',
    'refreshFamily',
  ],
  'A session of an agent that acts for the person, or did: an Authority Tree (ADR-014), which starts when the person approves the agent and holds every agent that one started.'
);

export const agentTokenSchema = object(
  {
    jti: uuid(
      'The token’s id, its `jti`. It is public and grants nothing; `account.agentTokens.revoke` takes it.'
    ),
    kind: closedEnum(
      ['root', 'refresh', 'spawn', 'narrow', 'id-jag', 'elevation'],
      'How the token came to be: the first one of the session, a refresh, the start or the renewal of an agent by another, a narrower one of its own, an ID-JAG for another authorization server, or one with a right the person approved on its own.'
    ),
    audience: array(
      clientId('A resource or a client the token is for.'),
      0,
      64,
      'What the token is for: its `aud`.'
    ),
    issuedAt: dateTime('When it was issued.'),
    expiresAt: dateTime('When it expires, if nothing ended it before.'),
  },
  ['jti', 'kind', 'audience', 'issuedAt', 'expiresAt'],
  'A token of a node, never the token itself.'
);

export const agentTaskDetailSchema = object(
  {
    type: {
      const: 'https://schemas.qauth.dev/agent-task/v1-rc.0',
      description: 'The one type of `authorization_details` QAuth knows.',
    },
    purpose: verbatim(
      VERBATIM_TEXT_PATTERN,
      200,
      'What the agent says it wants to do. The agent wrote it: a console shows it apart from the rights and never in their place.'
    ),
    task: verbatim(
      '^[a-z0-9][a-z0-9-]*$',
      64,
      'The agent’s own label for its task. No rule reads it.'
    ),
    caused_by: uuid(
      'The `jti` of the token that started the agent. QAuth wrote it.'
    ),
    locations: array(
      verbatim(VERBATIM_TOKEN_PATTERN, 512, 'One place.'),
      1,
      32,
      'Where the agent may act.'
    ),
    actions: array(
      verbatim(VERBATIM_TOKEN_PATTERN, 128, 'One action.'),
      1,
      32,
      'What it may do at each of them.'
    ),
  },
  ['type'],
  'What an agent may do and where, as its token has it in `authorization_details` (RFC 9396, ADR-014 §5). The strings are those of the system that gives access, such as a git host.'
);

export const agentNodeSchema = object(
  {
    nodeId: uuid('The node’s id.'),
    parentNodeId: nullable(
      uuid(
        'The node that started it; `null` for the root. Old tokens are deleted, so it may be a node the session does not list any more.'
      )
    ),
    agentType: ref('AgentType'),
    keyThumbprint: notForLogs(
      nullable({
        type: 'string',
        minLength: 43,
        maxLength: 43,
        pattern: '^[A-Za-z0-9_-]{43}$',
        description:
          'The RFC 7638 thumbprint of the DPoP key that holds its tokens; `null` when none does.',
      })
    ),
    depth: total('How many nodes are above it: 0 for the root.'),
    state: sessionState(
      '`live`: a token of it works. `ended`: it was ended, by itself or with a node above it. `expired`: the last of its tokens expired. The root gets a new one with the session’s refresh token.'
    ),
    scopes: notForLogs(
      array(
        scopeToken,
        0,
        256,
        'The scopes of the newest token it was started, renewed or refreshed with. A narrower one of its own may hold less.'
      )
    ),
    authorizationDetails: notForLogs(
      array(
        ref('AgentTaskDetail'),
        0,
        8,
        'What that token may do and where; empty when it names nothing.'
      )
    ),
    startedAt: dateTime(
      'When it started: when its oldest token that is still kept was issued.'
    ),
    endedAt,
    endedBy: nullableObject(
      {
        type: closedEnum(
          ['user', 'client', 'node', 'admin', 'system'],
          'The person themself, a client that revoked a token of its own, a node of the session, itself or one above it, an admin, or QAuth.'
        ),
        client_id: clientId('For `client`: its OAuth `client_id`.'),
        nodeId: uuid('For `node`: its id.'),
      },
      ['type'],
      'Who or what ended it; `null` when nothing but time did.'
    ),
    endReason: nullable(
      extensibleEnum(
        AGENT_SESSION_END_REASONS,
        '^[a-z][a-z_]*$',
        64,
        'Why it was ended; `null` when nothing but time ended it. `client_revocation`: a client revoked a token of its own (RFC 7009). `node_revocation`: a node of the session ended it, itself or one above it. `owner_revocation`: the person ended it through this API. Any other value says what the refresh token of the session was revoked for, which ends the whole session: `consent_revoked`, for one, when access of the app was withdrawn. `endedBy` is then `system`, whoever did that, but where somebody else withdrew that access for the person it names them: `admin`, or `client` for an agent of theirs.'
      )
    ),
    tokens: array(
      ref('AgentToken'),
      0,
      AGENT_NODE_NEWEST_TOKENS,
      `Its ${AGENT_NODE_NEWEST_TOKENS} newest tokens, newest first. \`account.agentSessions.nodeTokens.list\` lists every one.`
    ),
    tokenCount: total(
      'How many tokens it has. A token is kept for 90 days after it expired, unless the operator set another time.'
    ),
  },
  [
    'nodeId',
    'parentNodeId',
    'agentType',
    'keyThumbprint',
    'depth',
    'state',
    'scopes',
    'authorizationDetails',
    'startedAt',
    'endedAt',
    'endedBy',
    'endReason',
    'tokens',
    'tokenCount',
  ],
  'A node of a session: one agent, or one process of it, which holds its tokens under a key of its own. An ID-JAG, a token for another authorization server, has a node to itself. `keyThumbprint`, `scopes` and `authorizationDetails` are for the person alone: `x-qauth-not-for-logs` says that no caller writes them to a log.'
);

export const agentSessionDetailSchema = object(
  {
    session: ref('AgentSession'),
    nodes: array(
      ref('AgentNode'),
      0,
      200,
      'This page’s nodes, by depth and then by start, at most `limit`.'
    ),
    nodeCount: total(
      'How many nodes the session has, those of the other pages among them.'
    ),
    nextCursor: {
      ...nullable(CURSOR_SCHEMA),
      description:
        'The cursor of the next page of nodes; `null` on the last page.',
    },
  },
  ['session', 'nodes', 'nodeCount', 'nextCursor'],
  'One session, with a page of its nodes.'
);

export const agentSessionEndSchema = object(
  {
    endedNodes: total(
      'How many nodes ended: every one that had not been ended before. One whose last token had expired is among them, since it gets no token again now, and so is the node of an ID-JAG. 0 when nothing was left to end, and for an id that names nothing of the person’s: the answer does not say which.'
    ),
    lastTokenExpiresAt: nullable(
      dateTime(
        'When the last of their tokens expires; `null` when none of them was still valid. QAuth refuses them from now on. Until then a resource server that checks a token by its signature alone may take one.'
      )
    ),
  },
  ['endedNodes', 'lastTokenExpiresAt'],
  'What the call ended.'
);

export const agentSessionsEndSchema = object(
  {
    endedSessions: total(
      'How many sessions ended: every one that was live. 0 when none was. An agent that held a refresh token in no session lost that too, and is not counted.'
    ),
    endedNodes: total(
      'How many nodes of those sessions ended, counted as for one session.'
    ),
    lastTokenExpiresAt: nullable(
      dateTime(
        'When the last token of those sessions expires; `null` when none of them was still valid. QAuth refuses them from now on. Until then a resource server that checks a token by its signature alone may take one.'
      )
    ),
  },
  ['endedSessions', 'endedNodes', 'lastTokenExpiresAt'],
  'What the end of everything ended.'
);

// ---------------------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------------------

const operationId = (description: string): JsonSchema => ({
  type: 'string',
  minLength: 1,
  maxLength: 128,
  pattern: '^account(?:\\.[a-z][A-Za-z]*)+$',
  description,
});

/** The most path parameters or query members an approval names. */
const APPROVED_MEMBERS = 32;

/** The path parameters or the query of the call an approval is for, as its URL carries them. */
const urlMembers = (description: string): JsonSchema =>
  map(
    {
      type: 'string',
      minLength: 1,
      maxLength: 128,
      pattern: '^[A-Za-z][A-Za-z0-9_]*$',
      description: 'The name.',
    },
    {
      type: 'string',
      minLength: 1,
      maxLength: 2048,
      // Printable ASCII without a space and without markup brackets.
      pattern: '^[!-;=?-~]+$',
      description: 'The value, decoded.',
    },
    APPROVED_MEMBERS,
    description
  );

export const approvalRequestSchema = closedObject(
  {
    operation: operationId(
      'The operation to approve, by its `operationId`: one whose `x-qauth-approval` is `passkey`.'
    ),
    params: urlMembers('Its path parameters, by name.'),
    query: urlMembers('Its query, by name.'),
    // Of any shape: the operation's own schema is what it has to pass.
    body: {
      description:
        'Its body, exactly as it will be sent. It may hold a secret, such as a key: it is neither stored nor logged.',
    },
  },
  ['operation'],
  'The call an approval is for.'
);

export const approvalSchema = object(
  {
    id: uuid('The approval’s id, which the call names in `QAuth-Approval`.'),
    operation: operationId('The operation it is for.'),
    status: closedEnum(
      ['pending', 'approved', 'declined', 'withdrawn', 'used', 'expired'],
      '`pending`: it waits for the person. `approved`: the person approved it with a passkey, and the call may use it once. `declined`: the person declined it. `withdrawn`: it was taken back. `used`: the operation ran on it. `expired`: its time ran out unused.'
    ),
    approvalUrl: absoluteUri(
      2048,
      'QAuth’s approval page on the realm’s origin. The person opens it in any browser where they are signed in to the realm, on another device too.'
    ),
    createdAt: dateTime('When it was filed.'),
    expiresAt: dateTime(
      `When it stops counting, used or not: ${APPROVAL_LIFETIME_SECONDS} seconds after it was filed.`
    ),
    usedAt: nullable(
      dateTime('When the operation ran on it; `null` until then.')
    ),
  },
  [
    'id',
    'operation',
    'status',
    'approvalUrl',
    'createdAt',
    'expiresAt',
    'usedAt',
  ],
  'A person’s approval of one call of an operation.'
);

// ---------------------------------------------------------------------------
// Deletion
// ---------------------------------------------------------------------------

export const deletionPreviewSchema = object(
  {
    allowed: boolean(
      'Whether the person can delete the account themselves. `false` when the realm turned self-deletion off, and for an account only an admin deletes whatever the realm says: one that holds an admin role, owns the client of a service account, or signs in only through a linked account or wallet, which proves no factor. `false` too for an account that owns an agent, which nobody deletes.'
    ),
    sessions: count(10_000, 'Sessions that end.'),
    consents: count(10_000, 'Consents that go, with their refresh tokens.'),
    credentials: count(
      1_000,
      'Sign-in methods that go: the password, each passkey, TOTP, the recovery codes as one, and each linked account or wallet.'
    ),
    clients: count(
      10_000,
      'Developer clients the account owns, which go with it.'
    ),
    apiKeys: count(10_000, 'API keys of those clients, which stop working.'),
  },
  ['allowed', 'sessions', 'consents', 'credentials', 'clients', 'apiKeys'],
  'What deleting the account removes. Audit and event records stay, apart from the account (ADR-018 §3).'
);

/** The value a deletion request confirms with. */
export const DELETION_CONFIRMATION = 'delete-account';

export const deletionRequestSchema = closedObject(
  {
    confirmation: {
      type: 'string',
      const: DELETION_CONFIRMATION,
      description:
        'Sent only after the person typed the confirmation the console asked for, in their language. The constant keeps a stray call from deleting.',
    },
  },
  ['confirmation'],
  'An account deletion.'
);

// ---------------------------------------------------------------------------
// Notifications
// ---------------------------------------------------------------------------

export const noticePreferenceSchema = object(
  {
    notice: extensibleEnum(
      NOTICE_NAMES,
      '^[a-z][a-z0-9_]{0,63}$',
      64,
      'The notice. A minor release may add notices; a console shows one it does not know by its `mandatory` and `enabled` alone.'
    ),
    mandatory: boolean(
      'Whether it always goes out: no setting switches it off.'
    ),
    enabled: boolean('Whether the account receives it now.'),
  },
  ['notice', 'mandatory', 'enabled'],
  'One security notice.'
);

export const notificationPreferencesSchema = object(
  {
    delivery: closedEnum(
      ['email', 'security_log'],
      'Where notices go: the contact address, or only the security log for an account without one.'
    ),
    notices: array(
      ref('NoticePreference'),
      1,
      64,
      'Every notice the server sends, in a fixed order.'
    ),
  },
  ['delivery', 'notices'],
  'The security notices the account receives. Which may be switched off is the realm’s setting (ADR-020 §3); this version reads them.'
);

// ---------------------------------------------------------------------------
// Texts
// ---------------------------------------------------------------------------

/**
 * A message key of the account console (`account.`) or of the components it shares with the
 * other apps (`ui.`), but not one that says who runs a connected app or what it may do, or that
 * asks the person to confirm a security change: those words are QAuth's in every realm.
 */
export const TEXT_OVERRIDE_KEY_PATTERN =
  '^(?!account\\.(?:connected-apps\\.(?:unverified(?:-named|-nameless)?|how|shared-hosting|declared-name|client-id|new-client|scopes?|remove)|action\\.confirm|deletion|linked-sign-ins\\.(?:what|remove|wallet\\.remove)|passkeys\\.remove|recovery-codes\\.regenerate|security-log\\.report|sessions\\.everywhere|totp\\.remove)(?:\\.|$))(?!ui\\.confirm-dialog(?:\\.|$))(?:account|ui)(?:\\.[a-z0-9][a-z0-9-]*){1,8}$';

/** The longest message key. */
export const TEXT_OVERRIDE_KEY_MAX_LENGTH = 128;

export const textOverridesSchema = object(
  {
    overrides: map(
      {
        type: 'string',
        minLength: 2,
        maxLength: 35,
        pattern: '^[a-z]{2,3}(?:-[A-Za-z0-9]{1,8})*$',
        description: 'A BCP 47 language tag.',
      },
      map(
        {
          type: 'string',
          minLength: 4,
          maxLength: TEXT_OVERRIDE_KEY_MAX_LENGTH,
          pattern: TEXT_OVERRIDE_KEY_PATTERN,
          description:
            'The key of a message of QAuth’s account console (`account.`) or of the components it shares (`ui.`).',
        },
        messageText(
          `The realm’s text for the message: ICU MessageFormat, with the message’s own arguments (\`{count}\`) and tags (${MESSAGE_TAGS.map((tag) => `\`<${tag}>\``).join(', ')}). Any other tag, and a tag with an attribute, is not sent. Never HTML: a console writes it as text.`
        ),
        1000,
        'The texts of one locale, by message key.'
      ),
      32,
      'The texts by locale; empty when the realm overrides none. A console shows a message as the realm’s text for its page’s own locale, compared without regard to case, and as its own when the realm has none or the page cannot format it.'
    ),
  },
  ['overrides'],
  'The realm’s own texts for messages of QAuth’s account console, by locale and message key (ADR-020 fork F, #1599). An admin sets them in the realm’s `localization` policy; they are the same for every account of the realm.'
);

// ---------------------------------------------------------------------------
// Pages
// ---------------------------------------------------------------------------

export const PAGES = {
  PasskeyPage: page(
    'Passkey',
    'A page of the account’s passkeys, newest first.'
  ),
  LinkedAccountPage: page(
    'LinkedAccount',
    'A page of the account’s linked upstream accounts, newest first.'
  ),
  WalletPage: page(
    'Wallet',
    'A page of the account’s linked wallets, newest first.'
  ),
  SessionPage: page(
    'Session',
    'A page of the account’s sessions, most recently used first.'
  ),
  SecurityLogPage: page(
    'SecurityLogEntry',
    'A page of the security log, newest first.'
  ),
  AgentPage: page('Agent', 'A page of the person’s agents, newest first.'),
  AgentSessionPage: page(
    'AgentSession',
    'A page of the person’s agent sessions, the live ones first, then the newest first.'
  ),
  AgentTokenPage: page(
    'AgentToken',
    'A page of the tokens of one node, newest first.'
  ),
  ConsentPage: page(
    'Consent',
    'A page of connected apps, by when each consent was first given, newest first.'
  ),
} as const;
