import { INTERACTION_PROBLEM_CODES } from './problems';
import {
  absoluteUri,
  array,
  base64url,
  closedEnum,
  closedObject,
  dateTime,
  displayText,
  extensibleEnum,
  host,
  httpsUrl,
  type JsonSchema,
  map,
  MESSAGE_TAGS,
  messageText,
  NEVER,
  object,
  openObject,
  sameOriginPath,
  whenEquals,
} from './schema-kit';

/**
 * The Interaction API's own envelope: what wraps the steps. Its members are
 * `camelCase`, like the other API families (`reference/api-conventions`);
 * `trace_id` keeps the name ADR-019 Decision 7 fixed. Each schema here is one
 * component of the OpenAPI document, under the name its key gives it.
 */

/** A 32-byte random value, base64url: the shape of an interaction id and of a CSRF value. */
const RANDOM_256 = (description: string) => base64url(43, 43, description);

export const interactionIdSchema = RANDOM_256(
  'The opaque interaction id: 32 random bytes the authorization endpoint created (#592). The server stores only its hash. Any other value gets the same `interaction_expired` as an unknown id.'
);

export const csrfSchema = RANDOM_256(
  'The CSRF value of the step read it came with: valid for one answer to that step view, bound to the interaction, and never put in a URL. The ceremony app embeds it; it cannot mint one.'
);

/**
 * The form of a BCP 47 language tag the contract carries: a lower-case
 * primary language subtag of two or three letters, then subtags of one to
 * eight letters or digits, each after a `-`.
 */
export const LOCALE_TAG_PATTERN = '^[a-z]{2,3}(?:-[A-Za-z0-9]{1,8})*$';

/** The longest language tag the contract carries. */
export const LOCALE_TAG_MAX_LENGTH = 35;

/**
 * Whether `value` is a language tag in the form the contract carries
 * ({@link LOCALE_TAG_PATTERN}, at most {@link LOCALE_TAG_MAX_LENGTH}
 * characters): what `uiLocales` holds and what a language choice may name.
 */
export function isLocaleTag(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length <= LOCALE_TAG_MAX_LENGTH &&
    new RegExp(LOCALE_TAG_PATTERN).test(value)
  );
}

/** BCP 47 language tag, as `ui_locales` (OpenID Connect Core 1.0 §3.1.2.1) carries one. */
const localeTag: JsonSchema = {
  type: 'string',
  minLength: 2,
  maxLength: LOCALE_TAG_MAX_LENGTH,
  pattern: LOCALE_TAG_PATTERN,
  description: 'A BCP 47 language tag.',
};

const hexColor = (description: string): JsonSchema => ({
  type: 'string',
  minLength: 7,
  maxLength: 7,
  pattern: '^#[0-9a-f]{6}$',
  description,
});

/** The fonts the reference ceremony app ships, served from the realm origin. */
export const BRAND_FONTS = [
  'system',
  'inter',
  'noto_sans',
  'atkinson_hyperlegible',
  'ibm_plex_sans',
  'source_sans_3',
] as const;

export const assetSchema = object(
  {
    url: sameOriginPath('Where the realm origin serves the image.'),
    width: {
      type: 'integer',
      minimum: 1,
      maximum: 2048,
      description: 'Its width in pixels.',
    },
    height: {
      type: 'integer',
      minimum: 1,
      maximum: 2048,
      description: 'Its height in pixels.',
    },
  },
  ['url', 'width', 'height'],
  'An image an admin uploaded, re-encoded by the server and served from the realm origin. Never a URL a client supplied (ADR-019 Decision 6).'
);

const brandColors = object(
  {
    primary: hexColor('The brand colour of buttons and links.'),
    background: hexColor('The page background.'),
  },
  [],
  'Colours for one colour scheme. A colour left out keeps the ceremony app’s default.'
);

export const brandStringsSchema = object(
  {
    name: displayText(
      'realm',
      64,
      'The service’s display name, in headings and as the logo’s text alternative.'
    ),
    title: displayText('realm', 120, 'The sign-in page heading.'),
    footer: displayText(
      'realm',
      280,
      'A short notice at the foot of every page.'
    ),
  },
  [],
  'The realm’s own strings for one locale. A string left out keeps the ceremony app’s text.'
);

export const brandSchema = object(
  {
    logo: object(
      {
        light: { $ref: '#/components/schemas/Asset' },
        dark: { $ref: '#/components/schemas/Asset' },
      },
      ['light'],
      'The realm’s logo, for light and, optionally, dark mode. Absent when no admin uploaded one: the page shows the service’s name.'
    ),
    colors: object(
      { light: brandColors, dark: brandColors },
      [],
      'The brand colours. The ceremony app derives text colours from them and keeps WCAG 2.2 AA contrast.'
    ),
    font: {
      ...extensibleEnum(
        BRAND_FONTS,
        '^[a-z][a-z0-9_]{0,31}$',
        32,
        'A font from the safe list the ceremony app serves from the realm origin. `system` loads none and uses the platform’s interface font. A page that does not know a value uses `system`.'
      ),
      default: 'system',
    },
    links: object(
      {
        terms: httpsUrl(2048, 'The terms of service.'),
        privacy: httpsUrl(2048, 'The privacy notice.'),
        help: httpsUrl(2048, 'Where to get help.'),
      },
      [],
      'Links the pages show in their footer, when set.'
    ),
    strings: {
      type: 'object',
      description:
        'The realm’s strings, by locale. The page picks the first of the interaction’s `uiLocales` it has strings for, then its own default.',
      maxProperties: 32,
      propertyNames: localeTag,
      additionalProperties: { $ref: '#/components/schemas/BrandStrings' },
    },
    darkMode: {
      ...closedEnum(
        ['enabled', 'disabled'],
        '`enabled`: the pages follow the system setting and offer a switch. `disabled`: the realm turned dark mode off on its sign-in pages (ADR-020 §5).'
      ),
      default: 'enabled',
    },
  },
  ['font', 'darkMode'],
  'The realm’s brand settings, the theme tier of ADR-019 Decision 5: a logo, colours, a font from a safe list, links, per-locale strings and dark mode. No uploaded templates, CSS or script. Admins set them in the admin console; a realm that set nothing gets the defaults, and every member left out keeps the ceremony app’s own.'
);

/**
 * A message key of the pages the Interaction API serves: of the sign-in pages (`ceremony.`) or
 * of the components they share with the other apps (`ui.`).
 */
export const TEXT_OVERRIDE_KEY_PATTERN =
  '^(?:ceremony|ui)(?:\\.[a-z0-9][a-z0-9-]*){1,8}$';

/** The longest message key. */
export const TEXT_OVERRIDE_KEY_MAX_LENGTH = 128;

/** The most locales the overrides name. */
export const TEXT_OVERRIDE_MAX_LOCALES = 32;

/** The most messages one locale overrides. */
export const TEXT_OVERRIDE_MAX_MESSAGES = 1000;

export const textOverridesSchema = map(
  localeTag,
  map(
    {
      type: 'string',
      minLength: 4,
      maxLength: TEXT_OVERRIDE_KEY_MAX_LENGTH,
      pattern: TEXT_OVERRIDE_KEY_PATTERN,
      description:
        'The key of a message of QAuth’s sign-in pages (`ceremony.`) or of the components they share (`ui.`).',
    },
    messageText(
      `The realm’s text for the message: ICU MessageFormat, with the message’s own arguments (\`{realm}\`) and tags (${MESSAGE_TAGS.map((tag) => `\`<${tag}>\``).join(', ')}). Any other tag, and a tag with an attribute, is not sent. Never HTML: a page writes it as text.`
    ),
    TEXT_OVERRIDE_MAX_MESSAGES,
    'The texts of one locale, by message key.'
  ),
  TEXT_OVERRIDE_MAX_LOCALES,
  'The realm’s own texts for messages of QAuth’s sign-in pages, by locale and message key (ADR-020 fork F, #1599). A page shows a message as the realm’s text for the page’s own locale (`lang`), compared without regard to case, and as its own when the realm has none or the page cannot format it. Absent when the realm overrides nothing, and on the `consent`, `logout_confirm`, `approval` and `device_confirm` steps, whose words are the page’s own in every realm: a page never applies an override there. A page with messages of its own may ignore the member.'
);

/** The longest client id URL: the bound the auth server puts on any `client_id`. */
export const CLIENT_ID_URL_MAX_LENGTH = 2048;

/**
 * The form of `ClientDisplay.clientIdUrl`: an `https` URL of printable ASCII
 * without the space, `"`, `<` and `>`. A URL parser percent-encodes those four
 * in a path and in a query, so every CIMD `client_id` the auth server accepts
 * fits, one whose query holds a `\` or a `{` included. Those are no RFC 3986
 * URI, so the member names no `uri` format.
 */
export const CLIENT_ID_URL_PATTERN = '^https://[!#-;=?-~]+$';

export const clientDisplaySchema = object(
  {
    kind: closedEnum(
      ['cimd', 'admin_registered', 'federation', 'unverified'],
      'How the client is known, which decides what is verified (ADR-019 Decision 6): a Client ID Metadata Document client (the host of its client id URL), a client an admin registered (the domain the admin set), a federation client (its entity id and trust marks), or a dynamically registered or developer-portal client (nothing: the screen says the app is unverified).'
    ),
    verifiedDomain: object(
      {
        host: host('The verified host, in ASCII (punycode) form.'),
        registrableDomain: host(
          'The part of `host` the screen highlights: its registrable domain.'
        ),
        sharedHosting: {
          type: 'boolean',
          description:
            'Whether `host` sits under a shared-hosting suffix, from the private section of the Public Suffix List: the screen flags it.',
        },
      },
      ['host', 'registrableDomain', 'sharedHosting'],
      'For `cimd` and `admin_registered`: the verified domain, which the screen shows first.'
    ),
    clientIdUrl: {
      type: 'string',
      minLength: 9,
      maxLength: CLIENT_ID_URL_MAX_LENGTH,
      pattern: CLIENT_ID_URL_PATTERN,
      description:
        'For `cimd`: the whole client id URL, which the server fetched the client’s metadata document from, its port, path and query included (#917). Present unless the realm’s CIMD trust policy is `allowlist` and accepts the host: on any other host, someone else may publish a document at another path, and the host alone does not tell the two apart. The consent screen shows it whole, as plain text under `verifiedDomain` and never above or instead of it, and never as a link: whoever publishes the document chose its path.',
    },
    federation: object(
      {
        entityId: httpsUrl(2048, 'The federation entity id.'),
        trustMarks: array(
          object(
            {
              id: absoluteUri(2048, 'The trust mark type.'),
              issuer: httpsUrl(2048, 'The trust mark issuer’s entity id.'),
            },
            ['id', 'issuer']
          ),
          0,
          16,
          'The trust marks the server validated.'
        ),
      },
      ['entityId', 'trustMarks'],
      'For `federation`: the entity id and its validated trust marks.'
    ),
    redirect: object(
      {
        target: closedEnum(
          ['host', 'this_device', 'app'],
          'Where the authorization code goes: a web host, a loopback address (shown as "this device", with a warning), or a native app’s own URI scheme.'
        ),
        host: host('For `host`: the host that receives the code.'),
        scheme: {
          type: 'string',
          minLength: 1,
          maxLength: 64,
          pattern: '^[a-z][a-z0-9+.-]*$',
          description: 'For `app`: the URI scheme of the app.',
        },
      },
      ['target'],
      'Where the code goes, from the redirect URI the request was bound to. Absent when no code goes anywhere, as on a logout. Always present on the `consent` step of an `unverified` client, whose screen shows where the code goes as the only fact it can check (ADR-019 Decision 6).',
      [
        whenEquals('target', ['host'], { required: ['host'] }),
        whenEquals('target', ['app'], { required: ['scheme'] }),
      ]
    ),
    declaredName: displayText(
      'declared',
      64,
      'The name the client declared about itself: length-capped and stripped. The screen marks it as declared and never shows it above or instead of the verified data.'
    ),
    logo: { $ref: '#/components/schemas/Asset' },
    newClient: {
      type: 'boolean',
      description:
        'Whether the client is new to the realm: it registered itself, or, for a client known by its client id URL, the realm first stored it, within the last days the server is set to (30 by default). Reading that client’s metadata document again does not make it new again. The screen shows a badge, in words that are true of both: a client known by its URL did not register itself.',
    },
  },
  ['kind', 'newClient'],
  'Who the client is, as the auth server’s own records say (#593). Client-supplied text is untrusted: no logo comes from a client-supplied URL, and an unverified client shows none.',
  [
    whenEquals('kind', ['cimd', 'admin_registered'], {
      required: ['verifiedDomain'],
      properties: { federation: NEVER },
    }),
    whenEquals('kind', ['federation'], {
      required: ['federation'],
      properties: { verifiedDomain: NEVER },
    }),
    whenEquals('kind', ['unverified'], {
      properties: { verifiedDomain: NEVER, federation: NEVER, logo: NEVER },
    }),
    whenEquals('kind', ['admin_registered', 'federation', 'unverified'], {
      properties: { clientIdUrl: NEVER },
    }),
  ]
);

/**
 * What a `trace_id` may be (ADR-019 Decision 7): the id the server logged a
 * request under, printable ASCII but for a space, `"`, `<` and `>`, at most
 * 128 characters. A request id the server would have to change to fit is not
 * sent at all.
 */
export const TRACE_ID_PATTERN = '^[!#-;=?-~]+$';

/** The longest `trace_id`. */
export const TRACE_ID_MAX_LENGTH = 128;

/** Whether `value` fits the contract's `trace_id`. */
export function isTraceId(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length <= TRACE_ID_MAX_LENGTH &&
    new RegExp(TRACE_ID_PATTERN).test(value)
  );
}

const traceId = (description: string): JsonSchema => ({
  type: 'string',
  minLength: 1,
  maxLength: TRACE_ID_MAX_LENGTH,
  pattern: TRACE_ID_PATTERN,
  description,
});

/**
 * Why a sign-in is back at its first step (#1081): the notice the step read
 * carries once after the engine ended the sign-in's transaction. A set that
 * may grow within the major version, so it is published as an extensible
 * enum.
 */
export const RESTART_NOTICES = [
  'code_burned',
  'subject_mismatch',
  'expired',
] as const;

export type RestartNotice = (typeof RESTART_NOTICES)[number];

/**
 * Why the server refused a form post to the current step (#1369): too many
 * attempts (`throttled`, with the wait in `retryAfter`), or a store the
 * answer needs could not answer (`unavailable`). A form post that the answer
 * route refuses with `429` or `503` gets `303` back to the ceremony page, and
 * the next step read carries one of these once, so a page without JavaScript
 * shows the refusal instead of a problem document.
 */
export const REFUSAL_NOTICES = ['throttled', 'unavailable'] as const;

export type RefusalNotice = (typeof REFUSAL_NOTICES)[number];

/**
 * Every notice a step read may carry once: why a sign-in is back at its first
 * step ({@link RESTART_NOTICES}, #1081), that the answer before it took a
 * recovery code (`recovery_code_used`, #650): the step after the code says
 * the code is used up, and that a new second factor may follow, or, when the
 * code completed the sign-in, the first step of the request's next
 * interaction, such as the consent, says it; or why a form
 * post to the current step was refused ({@link REFUSAL_NOTICES}, #1369).
 * Published as an extensible enum, so the set may grow within the major
 * version.
 */
export const STEP_NOTICES = [
  ...RESTART_NOTICES,
  'recovery_code_used',
  ...REFUSAL_NOTICES,
] as const;

export type StepNotice = (typeof STEP_NOTICES)[number];

/**
 * The longest wait a step read's `retryAfter` names, in seconds: a day, the
 * longest window of the limits that throttle an answer (the send ceiling's,
 * ADR-017 Decision 7). A longer `Retry-After` is carried as this.
 */
export const RETRY_AFTER_MAX_SECONDS = 86_400;

export const interactionSchema = object(
  {
    step: {
      $ref: '#/components/schemas/StepName',
      description: 'The current step: the one the engine asks for.',
    },
    error: {
      $ref: '#/components/schemas/StepError',
      description:
        'Why the last answer to the current step was refused, from that step’s closed error set. Absent otherwise.',
    },
    trace_id: traceId(
      'With an `error`: the id the server logged the request that refused the step under, the same as a problem document’s `trace_id` (ADR-019 Decision 7; #1106). The request may be another than the page’s own, such as the upstream provider’s callback that brought the browser back. A page shows it with the error, so an operator can find the failure (ADR-020 §3). Absent without an `error`, and when that request’s id is not one this member can carry.'
    ),
    notice: extensibleEnum(
      STEP_NOTICES,
      '^[a-z][a-z0-9_]{0,63}$',
      64,
      'Something the page tells the person once, above the current step. Why the sign-in is back at its first step (#1081): the sign-in engine ended its transaction, and the current step is the first of a new one in the same interaction. `code_burned`: an emailed code was answered wrong too often, and no new code was sent. `subject_mismatch`: an answer named another account than the one the sign-in had, by another identifier or by a passkey of another account. `expired`: the sign-in outlived its age, or what it held could no longer be used. Or what the answer before the current step did (#650): `recovery_code_used`: that answer was a recovery code the engine took, which now no longer works; a mail tells the account so, and the current step may be the set-up of a new second factor. Or why the server refused a form post to the current step, which is the same step as before, with the same CSRF value (#1369): `throttled`: too many attempts, and the person may answer again after `retryAfter` seconds; `unavailable`: a store the answer needs could not answer, and the person may try again later. A JSON answer gets that refusal as its `429` or `503` problem document instead, and no read carries it. It names no account, and before a factor succeeded it is the same for every identifier, known or unknown (ADR-017 Decision 4). Carried once: by the result of the JSON answer it is about or, after a form post, by the next step read; every later read carries none. An answer that completes the sign-in with a recovery code leaves `recovery_code_used` to the next interaction of the same request, such as the consent after the sign-in: the first step read of that interaction carries it once. Absent otherwise. A page that does not know the value shows the step without it.'
    ),
    retryAfter: {
      type: 'integer',
      minimum: 1,
      maximum: RETRY_AFTER_MAX_SECONDS,
      description:
        'With the `notice` `throttled` (#1369): how many seconds the refused form post’s `Retry-After` named, counted from that answer, after which the person may answer again. A page shows the wait in its own words, such as “in 30 seconds”. A wait longer than a day is carried as a day. Absent with any other `notice`, and without one.',
    },
    alternatives: {
      type: 'array',
      description:
        'The other steps the engine accepts as the next answer, preferred first: "try another way", the paths a page links to (a reset, a resend), and the account switch. Never the current step. Before a first factor succeeds, the list holds only what the same request would offer every account, so it reveals no account’s methods; after it, that account’s remaining methods (ADR-017 Decision 4). The list is part of the read with the interaction id alone, so after a first factor that read shows which methods the account has. The contract accepts this: the read shows which methods remain, never who the account is or any of its data.',
      minItems: 0,
      maxItems: 15,
      uniqueItems: true,
      items: { $ref: '#/components/schemas/StepName' },
    },
    params: { $ref: '#/components/schemas/StepParams' },
    csrf: { $ref: '#/components/schemas/Csrf' },
    client: { $ref: '#/components/schemas/ClientDisplay' },
    brand: { $ref: '#/components/schemas/Brand' },
    textOverrides: { $ref: '#/components/schemas/TextOverrides' },
    uiLocales: {
      type: 'array',
      description:
        'The `ui_locales` of the authorization request, validated, in order.',
      minItems: 0,
      maxItems: 8,
      items: localeTag,
    },
    chosenLocale: {
      ...localeTag,
      description:
        'The language the person chose on a page of this interaction (`interactions.locale.set`, #1365): one BCP 47 tag. A page shows itself in it when it has a locale that serves the tag, before the languages of the browser’s `Accept-Language`, and falls back as it would without it when it has none. The choice lives and ends with the interaction, and with the interaction that continues the same sign-in once it finishes, such as its consent. It is no setting of the account: a new interaction starts without it, and so does the sign-in a user switch starts again. Absent until the person chooses, so a page that does not know the member reads the same step as before. `uiLocales` keeps its meaning: what the client asked for.',
    },
    expiresAt: dateTime('When the interaction expires.'),
    formAction: {
      type: 'string',
      minLength: 2,
      maxLength: 2048,
      pattern:
        '^(?:[a-z][a-z0-9+.-]*://[A-Za-z0-9.\\-\\[\\]:]+|[a-z][a-z0-9+.-]*:)$',
      description:
        "Where an answer that finishes the authorization leads: the origin of the client’s `redirect_uri` (`https://app.example.com`), or a native app’s scheme (`com.example.app:`), as a CSP source. A page that answers this interaction with a form need not allow it in `form-action`: a JSON answer’s page navigates there itself, and a form answer whose redirect leaves the realm origin gets a page of the realm origin that leads on there (#619), since Chromium and WebKit apply `form-action` to the redirects after a form post, so a policy that allows only `'self'` works. A page may still allow it. Present on an authorization’s interaction; absent when every answer stays on the realm origin.",
    },
    upstreamLink: object(
      {
        provider: {
          type: 'string',
          minLength: 1,
          maxLength: 63,
          pattern: '^[a-z][a-z0-9_]{0,62}$',
          description: 'The provider’s name: the AuthMethod `type`.',
        },
        name: displayText(
          'realm',
          64,
          'The provider’s name as the operator set it, for the screen’s text.'
        ),
      },
      ['provider', 'name'],
      'The upstream identity this sign-in links, while the person signs in to their existing account to link it (#670): the screen says so ("Sign in to link Example Corp"). Present from the answer `link` to the `upstream_link` step, or from the provider’s callback when the authorization request asked for the link (`qauth_link`), until the interaction ends; absent on any other interaction. It names the provider only, never the identity or the account.'
    ),
  },
  ['step', 'alternatives', 'params', 'csrf', 'brand', 'expiresAt'],
  'An interaction as its current step shows it: the step, the alternatives and their params, a CSRF value for one answer, who the client is and the realm’s brand. No personal data. The step grammar’s part has the shape of the FiPA endpoint’s answer (ADR-017 Decision 3): `step` is its `interaction_type_required`, `step` and `alternatives` its `qauth_interaction_types_offered`, `params` its `qauth_interaction_params` and `error` its `qauth_interaction_error`.'
);

export const nextStepResultSchema = object(
  {
    result: {
      const: 'step',
      description: 'Another step comes next, or the same one again.',
    },
    interaction: { $ref: '#/components/schemas/Interaction' },
  },
  ['result', 'interaction'],
  'The next step: the same as a step read now returns. A refused answer gets the same step back, with its `error` set and a new CSRF value.'
);

export const redirectResultSchema = object(
  {
    result: { const: 'redirect', description: 'The interaction is finished.' },
    location: absoluteUri(
      8192,
      'Where the browser goes now: the authorization response to the client, the post-logout redirect, the ceremony app’s page of a new interaction (after an account switch), or a page of the ceremony app when no client waits, as at the end of a device authorization. Taken from the interaction record and the realm, never from the request.'
    ),
  },
  ['result', 'location'],
  'The final redirect. The page navigates to `location`.'
);

export const answerResultSchema: JsonSchema = {
  description:
    'What a JSON answer leads to. A form post gets the same as a `303 See Other` instead (#616), or, for a final redirect that leaves the realm origin, a page of the realm origin that leads on to it (#619).',
  oneOf: [
    { $ref: '#/components/schemas/NextStepResult' },
    { $ref: '#/components/schemas/RedirectResult' },
  ],
  discriminator: {
    propertyName: 'result',
    mapping: {
      step: '#/components/schemas/NextStepResult',
      redirect: '#/components/schemas/RedirectResult',
    },
  },
};

export const personalDataSchema = object(
  {
    step: {
      $ref: '#/components/schemas/StepName',
      description: 'The current step, whose personal data this is.',
    },
    data: { $ref: '#/components/schemas/StepPersonalData' },
  },
  ['step', 'data'],
  'The personal data of the current step: only the browser that holds the flow cookie reads it.'
);

export const cancelRequestSchema = closedObject(
  { csrf: { $ref: '#/components/schemas/Csrf' } },
  ['csrf'],
  'Cancel the interaction. The client gets `access_denied` with its `state` and `iss`; a logout ends with the person still signed in.'
);

export const localeRequestSchema = closedObject(
  {
    csrf: { $ref: '#/components/schemas/Csrf' },
    locale: {
      ...localeTag,
      description:
        'The language chosen: one BCP 47 tag, in the form `uiLocales` items have. A page offers the languages it can show itself in; the server checks the form of the tag and nothing else, so a tag no page can show changes nothing a page shows.',
    },
  },
  ['csrf', 'locale'],
  'Choose the language of the interaction’s pages (#1365): the step read returns it as `chosenLocale` from then on.'
);

export const problemSchema = openObject(
  {
    type: absoluteUri(
      2048,
      'RFC 9457 §3.1.1: `https://docs.qauth.dev/reference/problem-types/#` followed by the type’s slug, a page a person can open. A page never dereferences it, and branches on `code`, never on `type`.'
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
      Object.keys(INTERACTION_PROBLEM_CODES),
      '^[a-z][a-z0-9_]{0,63}$',
      64,
      'The error, from the published list. A page shows its own text for it, and treats a code it does not know by its HTTP status.'
    ),
    trace_id: traceId(
      'The id the server logged the request under. A page shows it, so an operator can find the failure (ADR-020 §3).'
    ),
    detail: { ...NEVER, description: 'Never sent: no prose.' },
    instance: { ...NEVER, description: 'Never sent.' },
    errors: {
      ...NEVER,
      description:
        'Never sent: a refused answer comes back as its step’s `error`.',
    },
  },
  ['type', 'title', 'status', 'code', 'trace_id'],
  'An RFC 9457 problem details document with a stable `code` and a `trace_id`, and no prose: no `detail`, no `instance`, no `errors`.'
);

// ---------------------------------------------------------------------------
// Examples
// ---------------------------------------------------------------------------

export const EXAMPLE_CSRF = 'cGVyLXN0ZXAtY3NyZi12YWx1ZS1vZi0zMi1ieXRlcyE';

export const EXAMPLE_INTERACTION_ID =
  'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';

export const EXAMPLE_TRACE_ID = '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b';

export const EXAMPLE_EXPIRES_AT = '2026-10-26T10:00:00Z';

export const EXAMPLE_BRAND = {
  logo: {
    light: { url: '/ui/assets/logo-3f9a1c2e.svg', width: 160, height: 40 },
  },
  colors: {
    light: { primary: '#1f5fbf' },
    dark: { primary: '#7aa7ef', background: '#10141a' },
  },
  font: 'inter',
  links: {
    privacy: 'https://example.com/privacy',
    help: 'https://example.com/help',
  },
  strings: { en: { name: 'Example', title: 'Sign in to Example' } },
  darkMode: 'enabled',
} as const;

/** A client known by its Client ID Metadata Document, in a realm that accepts any HTTPS host. */
export const EXAMPLE_CLIENT = {
  kind: 'cimd',
  verifiedDomain: {
    host: 'app.example.com',
    registrableDomain: 'example.com',
    sharedHosting: false,
  },
  clientIdUrl: 'https://app.example.com/oauth/client.json',
  redirect: { target: 'host', host: 'app.example.com' },
  declaredName: 'Example Notes',
  newClient: false,
} as const;

/** A dynamically registered client: nothing about it is verified. */
export const EXAMPLE_UNVERIFIED_CLIENT = {
  kind: 'unverified',
  redirect: { target: 'this_device' },
  declaredName: 'Notes Helper',
  newClient: true,
} as const;
