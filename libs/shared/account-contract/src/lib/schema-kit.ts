/**
 * Building blocks for the contract's JSON Schema (draft 2020-12, the dialect of
 * OpenAPI 3.1), with the display rule of ADR-019 Decision 6 written into them.
 *
 * A copy of the Interaction API contract's builders
 * (`libs/shared/interaction-contract/src/lib/schema-kit.ts`): shared
 * libraries are leaves of the module graph, so the account contract cannot
 * import them. The auth server's `account-contract.test.ts` keeps the two
 * equal: the display pattern and every builder's output must match, so the
 * account console and the sign-in pages show text by one rule.
 *
 * The display rule: the API returns typed data from the auth server's own
 * records and never HTML, so every string a response carries is an enum, a
 * constant, or a bounded value with a pattern. A value that reaches a screen
 * as text is a display value ({@link displayText}): length-capped, and with
 * no markup bracket, control, format (bidirectional, zero-width) or
 * line-separator character, so a console can show it as plain text and a
 * client-supplied name cannot reorder or hide the text around it.
 *
 * Patterns use only syntax that ECMAScript (with the `u` flag, as JSON Schema
 * requires) and RE2 both read: no lookaround, no backreference, `\p{..}` with
 * general categories only.
 */

/** A JSON Schema object. Loose on purpose: the contract tests compile every one. */
export type JsonSchema = { readonly [keyword: string]: unknown };

/**
 * Hangul filler characters: letters by category, but they render as nothing,
 * so a name made of them looks blank.
 */
const FILLERS = '\\u115F\\u1160\\u3164\\uFFA0';

/**
 * A display value: no `<` or `>`, no character of the Unicode category Other
 * (controls, format characters such as the bidirectional overrides and
 * zero-width spaces, surrogates, private use, unassigned), no line or
 * paragraph separator and no Hangul filler; spaces only between other
 * characters, so a value is never blank or padded.
 */
export const DISPLAY_TEXT_PATTERN = `^[^<>\\p{C}\\p{Z}${FILLERS}](?:[^<>\\p{C}\\p{Zl}\\p{Zp}${FILLERS}]*[^<>\\p{C}\\p{Z}${FILLERS}])?$`;

/**
 * Where a display value comes from, as the `x-qauth-display` annotation says:
 *
 * - `realm`: set by an admin of the realm (brand strings, a scope's consent text);
 * - `server`: derived by the auth server from its own data (a region from an
 *   address lookup);
 * - `account`: the account's own data, such as an address, a profile value or
 *   a passkey's name, which the person typed and only they read;
 * - `declared`: declared by a client, a device or a registrant (a client's
 *   name, a device's user agent, a network's registered name). A screen marks
 *   it as declared and never shows it above or instead of the verified data.
 */
export type DisplaySource = 'realm' | 'server' | 'account' | 'declared';

export const DISPLAY_SOURCES: readonly DisplaySource[] = [
  'realm',
  'server',
  'account',
  'declared',
];

/** A bounded display value; see the module comment. */
export function displayText(
  source: DisplaySource,
  maxLength: number,
  description: string
): JsonSchema {
  return {
    type: 'string',
    minLength: 1,
    maxLength,
    pattern: DISPLAY_TEXT_PATTERN,
    'x-qauth-display': source,
    description,
  };
}

/**
 * {@link DISPLAY_TEXT_PATTERN} for text shown letter for letter: it may hold `<`
 * and `>`, and spaces at its ends, but it is never blank.
 */
export const VERBATIM_TEXT_PATTERN = `^\\p{Zs}*[^\\p{C}\\p{Z}${FILLERS}][^\\p{C}\\p{Zl}\\p{Zp}${FILLERS}]*$`;

/** Printable ASCII, with no space: an exact string another system compares. */
export const VERBATIM_TOKEN_PATTERN = '^[!-~]+$';

/**
 * A value the client declared that the person must see exactly as it is: what an
 * AI agent asks to do, and what it says of itself (ADR-014 §5). It is a right, or
 * the words a right is asked with, so nothing of it is refused or cut for the
 * screen's sake. The one kind of response string that may hold `<` and `>`: a
 * page shows it as text, and marks it as declared by the app.
 */
export function verbatim(
  pattern: string,
  maxLength: number,
  description: string
): JsonSchema {
  return {
    type: 'string',
    minLength: 1,
    maxLength,
    pattern,
    description,
    'x-qauth-declared': true,
  };
}

/**
 * The tags a message of QAuth's pages may hold: the parts a page fills in itself, such as the
 * address in `Sent to <account></account>`. A name alone, never an attribute: the page renders
 * each one, so none is markup of the answer.
 */
export const MESSAGE_TAGS = [
  'account',
  'code',
  'strong',
  'terms',
  'wait',
  'when',
] as const;

const MESSAGE_TAG = `</?(?:${MESSAGE_TAGS.join('|')})>`;

/**
 * The text of a message (ICU MessageFormat): a display value ({@link DISPLAY_TEXT_PATTERN}) that
 * may also hold the tags of {@link MESSAGE_TAGS}, and no other `<` or `>`.
 */
export const MESSAGE_TEXT_PATTERN = `^(?:[^<>\\p{C}\\p{Z}${FILLERS}]|${MESSAGE_TAG})(?:(?:[^<>\\p{C}\\p{Zl}\\p{Zp}${FILLERS}]|${MESSAGE_TAG})*(?:[^<>\\p{C}\\p{Z}${FILLERS}]|${MESSAGE_TAG}))?$`;

/** The longest text of a message a realm overrides, as its `localization` policy bounds it. */
export const MESSAGE_TEXT_MAX_LENGTH = 1000;

/** A realm's own text for one of QAuth's messages; see {@link MESSAGE_TEXT_PATTERN}. */
export function messageText(description: string): JsonSchema {
  return {
    type: 'string',
    minLength: 1,
    maxLength: MESSAGE_TEXT_MAX_LENGTH,
    pattern: MESSAGE_TEXT_PATTERN,
    description,
  };
}

/** An RFC 3339 UTC time, such as `2026-10-26T09:30:00Z` (the API conventions' time rule). */
export function dateTime(description: string): JsonSchema {
  return {
    type: 'string',
    format: 'date-time',
    maxLength: 30,
    pattern:
      '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\\.[0-9]{1,9})?Z$',
    description,
  };
}

/** A DNS host name in its ASCII form (IDNs as `xn--` labels), lower case. */
export function host(description: string): JsonSchema {
  return {
    type: 'string',
    minLength: 1,
    maxLength: 253,
    pattern:
      '^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$',
    description,
  };
}

/** Printable ASCII without space, `"`, `<`, `>` and `\`: the characters a URI may carry unescaped. */
const URI_CHARACTERS = '[!#-;=?-\\[\\]-~]';

/**
 * An absolute URI of any scheme (a redirect to a native app uses its own
 * scheme), except the schemes a browser runs or reads locally. The scheme is
 * lower case, so `JavaScript:` is refused by the pattern and `javascript:` by
 * the `not`.
 */
export function absoluteUri(
  maxLength: number,
  description: string
): JsonSchema {
  return {
    type: 'string',
    format: 'uri',
    maxLength,
    pattern: `^[a-z][a-z0-9+.-]*:${URI_CHARACTERS}+$`,
    not: {
      type: 'string',
      pattern: '^(?:javascript|data|vbscript|file|blob):',
    },
    description,
  };
}

/** A string from a closed set. */
export function closedEnum(
  values: readonly string[],
  description: string
): JsonSchema {
  return { type: 'string', enum: [...values], description };
}

/**
 * A string from a set that grows within a major version (step names, problem
 * codes, fonts). Published as `x-extensible-enum`, not `enum`: a client accepts
 * a value it does not know, and adding one is not a break for the
 * stable-surface check (`stable-surface/README.md`). The pattern bounds it.
 */
export function extensibleEnum(
  values: readonly string[],
  pattern: string,
  maxLength: number,
  description: string
): JsonSchema {
  return {
    type: 'string',
    maxLength,
    pattern,
    'x-extensible-enum': [...values],
    description,
  };
}

/**
 * An object with the given members, closed (`additionalProperties: false`):
 * a response schema lists every member that version of the contract sends, so
 * no value can reach a screen past the display rule, and a request with a
 * member it does not declare is refused. A later version may add members,
 * which a client ignores (the versioning rules). `required` lists the members
 * that are always present; `rules` are conditions between members
 * ({@link whenEquals}), which constrain the object without changing its type.
 */
export function object(
  properties: Record<string, JsonSchema>,
  required: readonly string[],
  description?: string,
  rules: readonly JsonSchema[] = []
): JsonSchema {
  return {
    ...openObject(properties, required, description, rules),
    additionalProperties: false,
  };
}

/**
 * An object that may carry members it does not declare. Only for a value the
 * contract does not own: a WebAuthn response a browser serialises, and a
 * problem document, whose type may define extension members (RFC 9457 §3.2).
 */
export function openObject(
  properties: Record<string, JsonSchema>,
  required: readonly string[],
  description?: string,
  rules: readonly JsonSchema[] = []
): JsonSchema {
  for (const name of required) {
    if (!(name in properties))
      throw new Error(`required member ${name} is not declared`);
  }
  return {
    type: 'object',
    ...(description === undefined ? {} : { description }),
    properties,
    ...(required.length === 0 ? {} : { required: [...required] }),
    ...(rules.length === 0 ? {} : { allOf: [...rules] }),
  };
}

/** A schema no value matches: a member that is never present. */
export const NEVER: JsonSchema = { not: {} };

/**
 * A rule of an object: when `member` holds one of `values`, the object also
 * matches `then` (more required members, or members that must be absent).
 */
export function whenEquals(
  member: string,
  values: readonly string[],
  then: JsonSchema
): JsonSchema {
  return {
    if: {
      properties: {
        [member]:
          values.length === 1 ? { const: values[0] } : { enum: [...values] },
      },
      required: [member],
    },
    then,
  };
}

/**
 * A request object: closed, as the API conventions require of every request
 * body, like every {@link object}. A request with a member it does not
 * declare is refused.
 */
export function closedObject(
  properties: Record<string, JsonSchema>,
  required: readonly string[],
  description?: string
): JsonSchema {
  return object(properties, required, description);
}

/** An array of `items`, `min` to `max` long. */
export function array(
  items: JsonSchema,
  min: number,
  max: number,
  description: string
): JsonSchema {
  return { type: 'array', description, items, minItems: min, maxItems: max };
}

/**
 * A map of at most `max` members whose names the contract does not fix, such
 * as the fields of a realm's profile schema: every name matches `names` and
 * every value `values`, so it is closed as {@link object} is.
 */
export function map(
  names: JsonSchema,
  values: JsonSchema,
  max: number,
  description: string
): JsonSchema {
  return {
    type: 'object',
    description,
    propertyNames: names,
    additionalProperties: values,
    maxProperties: max,
  };
}
