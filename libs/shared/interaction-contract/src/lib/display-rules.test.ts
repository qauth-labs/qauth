import { describe, expect, it } from 'vitest';

import { DEVICE_DETAILS_FILE_PATTERN } from './device-details-file';
import { INTERACTION_API_PREFIX } from './identifiers';
import { INTERACTION_OPENAPI, stepComponentNames } from './openapi';
import {
  QR_CODE_IMAGE_MAX_LENGTH,
  QR_CODE_IMAGE_PATTERN,
  TOTP_KEY_FILE_PATTERN,
  WALLET_QR_CODE_LABEL,
} from './qr-code-image';
import { RECOVERY_CODES_FILE_PATTERN } from './recovery-codes-file';
import {
  DISPLAY_SOURCES,
  DISPLAY_TEXT_PATTERN,
  type JsonSchema,
  MESSAGE_TAGS,
  MESSAGE_TEXT_PATTERN,
  VERBATIM_TEXT_PATTERN,
} from './schema-kit';
import { stepJsonSchema } from './step-schema';
import { STEPS } from './steps';

/**
 * The display rule of ADR-019 Decision 6, as the acceptance criterion of #590
 * puts it: no response schema allows HTML or free end-user text, and every
 * string that reaches a screen is an enum or a bounded display value.
 *
 * The walk starts at every response of every operation, follows every
 * reference, and visits every schema a response can reach, the step params
 * and personal data included. Each string it finds must be an enum or a
 * constant, or carry a length cap and a pattern that refuses markup, control,
 * format and line-separator characters. What an agent asks to do is the one
 * exception (#1695): it may hold markup brackets, and nothing else of these.
 */

const document = INTERACTION_OPENAPI as Record<string, unknown>;
const schemas = (
  document['components'] as { schemas: Record<string, JsonSchema> }
).schemas;
const paths = document['paths'] as Record<
  string,
  Record<string, Record<string, unknown>>
>;

const MARKUP_SAMPLES = [
  '<b>bold</b>',
  'x<script>alert(1)</script>',
  'https://app.example.com/<img src=x>',
];

/** Strings no response may carry: markup, a bidirectional override, controls, invisible format characters. */
const FORBIDDEN_SAMPLES = [
  ...MARKUP_SAMPLES,
  `left${String.fromCodePoint(0x202e)}right`,
  `a${String.fromCodePoint(0x2066)}b`,
  `a${String.fromCodePoint(0x200b)}b`,
  `nul${String.fromCodePoint(0)}byte`,
  'two\nlines',
  `line${String.fromCodePoint(0x2028)}separator`,
];

/**
 * The only response objects that may carry members they do not declare: the
 * two maps keyed by step name, which a new step widens, and the problem
 * document, whose type may define extension members (RFC 9457 §3.2).
 */
const OPEN_OBJECTS = ['StepParams', 'StepPersonalData', 'Problem'];

/** What the request of an agent says, shown letter for letter. */
const VERBATIM = [
  'purpose',
  'task',
  'session_ref',
  'binding_code',
  'rights.items.actions.items',
  'rights.items.locations.items',
].map((name) => `ConsentParams.agent.tree.${name}`);
const isVerbatim = (at: string) => VERBATIM.includes(at);

/** The longest bounded string a response may carry. */
const MAX_LENGTH_CAP = 8192;

/** The QR read's image (#654), which its own test bounds. */
const QR_CODE_AT = `GET ${INTERACTION_API_PREFIX}/{interactionId}/qr-code 200`;

interface StringNode {
  readonly at: string;
  readonly schema: JsonSchema;
}

const SUBSCHEMA_LISTS = ['oneOf', 'anyOf', 'allOf', 'prefixItems'];
/** `not` is left out: what it holds is a value a response never carries. */
const SUBSCHEMAS = [
  'items',
  'additionalProperties',
  'propertyNames',
  'contains',
];

/** Every string schema reachable from `schema`, references followed once each. */
function collectStrings(
  schema: JsonSchema,
  at: string,
  out: StringNode[],
  seen: Set<string>
): StringNode[] {
  const ref = schema['$ref'];
  if (typeof ref === 'string') {
    const name = ref.replace('#/components/schemas/', '');
    if (seen.has(name)) return out;
    seen.add(name);
    const target = schemas[name];
    if (target === undefined) throw new Error(`${at}: ${ref} does not resolve`);
    return collectStrings(target, name, out, seen);
  }
  const isString =
    schema['type'] === 'string' ||
    typeof schema['const'] === 'string' ||
    (Array.isArray(schema['enum']) &&
      schema['enum'].some((value) => typeof value === 'string'));
  if (isString) out.push({ at, schema });
  for (const [name, inner] of Object.entries(
    (schema['properties'] ?? {}) as Record<string, JsonSchema>
  )) {
    collectStrings(inner, `${at}.${name}`, out, seen);
  }
  for (const key of SUBSCHEMA_LISTS) {
    ((schema[key] ?? []) as JsonSchema[]).forEach((inner, index) =>
      collectStrings(inner, `${at}.${key}[${index}]`, out, seen)
    );
  }
  for (const key of SUBSCHEMAS) {
    const inner = schema[key];
    if (typeof inner === 'object' && inner !== null) {
      collectStrings(inner as JsonSchema, `${at}.${key}`, out, seen);
    }
  }
  return out;
}

/** The schemas of every response body of every operation. */
function responseSchemas(): Array<{
  at: string;
  schema: JsonSchema;
  mediaType: string;
}> {
  const found: Array<{ at: string; schema: JsonSchema; mediaType: string }> =
    [];
  for (const [path, item] of Object.entries(paths)) {
    for (const [method, operation] of Object.entries(item)) {
      const responses = operation['responses'] as Record<
        string,
        { content?: Record<string, { schema: JsonSchema }> }
      >;
      for (const [status, response] of Object.entries(responses)) {
        for (const [mediaType, media] of Object.entries(
          response.content ?? {}
        )) {
          found.push({
            at: `${method.toUpperCase()} ${path} ${status}`,
            schema: media.schema,
            mediaType,
          });
        }
      }
    }
  }
  return found;
}

/** Every string reachable from a response, and the components the walk reached. */
function walkResponses(): { strings: StringNode[]; reached: Set<string> } {
  const strings: StringNode[] = [];
  const reached = new Set<string>();
  for (const { at, schema } of responseSchemas())
    collectStrings(schema, at, strings, reached);
  return { strings, reached };
}

const responseStrings = () => walkResponses().strings;

describe('the display rule (ADR-019 Decision 6)', () => {
  it('reaches every response body, the steps’ params and personal data included', () => {
    const { strings, reached } = walkResponses();
    expect(strings.length).toBeGreaterThan(80);
    for (const step of STEPS) {
      const names = stepComponentNames(step);
      expect(reached.has(names.params), names.params).toBe(true);
      expect(reached.has(names.personalData), names.personalData).toBe(true);
    }
  });

  it('answers only JSON and problem documents, never HTML, but for the codes file of #650, the TOTP set-up’s QR code and key of #654 and the device details of #661', () => {
    for (const { at, mediaType, schema } of responseSchemas()) {
      if (
        at ===
        `GET ${INTERACTION_API_PREFIX}/{interactionId}/recovery-codes 200`
      ) {
        // The codes alone, one per line: typed data in a file a page without
        // JavaScript saves, bounded and patterned as every string here is.
        expect(mediaType, at).toBe('text/plain');
        expect(schema['pattern'], at).toBe(RECOVERY_CODES_FILE_PATTERN);
        continue;
      }
      if (at === `GET ${INTERACTION_API_PREFIX}/{interactionId}/totp-key 200`) {
        // The key alone: typed data a page without JavaScript links to.
        expect(mediaType, at).toBe('text/plain');
        expect(schema['pattern'], at).toBe(TOTP_KEY_FILE_PATTERN);
        continue;
      }
      if (
        at ===
        `GET ${INTERACTION_API_PREFIX}/{interactionId}/device-details 200`
      ) {
        // Three labelled display values: a page without JavaScript links to them.
        expect(mediaType, at).toBe('text/plain');
        expect(schema['pattern'], at).toBe(DEVICE_DETAILS_FILE_PATTERN);
        continue;
      }
      if (at === QR_CODE_AT) {
        // An image a page without JavaScript shows: its pattern admits the
        // QR code's modules and nothing else (qrCodeImage below).
        expect(mediaType, at).toBe('image/svg+xml');
        expect(schema['pattern'], at).toBe(QR_CODE_IMAGE_PATTERN);
        continue;
      }
      expect(['application/json', 'application/problem+json'], at).toContain(
        mediaType
      );
    }
    expect(JSON.stringify(document)).not.toMatch(/"text\/html"/);
  });

  it('carries no string that is not an enum, a constant or a bounded, patterned value', () => {
    for (const { at, schema } of responseStrings()) {
      // The QR code is markup by nature; its own test bounds it.
      if (at.startsWith(QR_CODE_AT)) continue;
      const values = [
        ...(typeof schema['const'] === 'string' ? [schema['const']] : []),
        ...((schema['enum'] ?? []) as unknown[]).filter(
          (value): value is string => typeof value === 'string'
        ),
      ];
      if (values.length > 0) {
        for (const value of values) {
          for (const sample of ['<', '>', '\n'])
            expect(value.includes(sample), `${at}: ${value}`).toBe(false);
        }
        continue;
      }
      expect(schema['maxLength'], `${at} has a length cap`).toEqual(
        expect.any(Number)
      );
      expect(schema['maxLength'] as number, at).toBeLessThanOrEqual(
        MAX_LENGTH_CAP
      );
      expect(schema['pattern'], `${at} has a pattern`).toEqual(
        expect.any(String)
      );
      const pattern = new RegExp(String(schema['pattern']), 'u');
      for (const sample of FORBIDDEN_SAMPLES) {
        if (isVerbatim(at) && MARKUP_SAMPLES.includes(sample)) continue;
        expect(
          pattern.test(sample),
          `${at} refuses ${JSON.stringify(sample)}`
        ).toBe(false);
      }
    }
  });

  it('carries letter for letter only what an agent asks to do, marked as declared (#1695)', () => {
    const verbatim = responseStrings().filter(({ at }) => isVerbatim(at));
    expect(verbatim.map(({ at }) => at).sort()).toEqual([...VERBATIM].sort());
    for (const { at, schema } of verbatim)
      expect(schema['x-qauth-declared'], at).toBe(true);

    const purpose = new RegExp(VERBATIM_TEXT_PATTERN, 'u');
    for (const sample of ['<b>Release</b> & more', ' Release ', '發布 🚀'])
      expect(purpose.test(sample), sample).toBe(true);
    for (const sample of [' ', String.fromCodePoint(0x3164)])
      expect(purpose.test(sample), JSON.stringify(sample)).toBe(false);
  });

  it('admits as the QR code an image of modules alone: no text, script, style or link (#654, #620)', () => {
    const pattern = new RegExp(QR_CODE_IMAGE_PATTERN, 'u');
    const image = (
      path: string,
      label = 'QR code of an authenticator app key'
    ) =>
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 29 29" width="100%" height="100%" shape-rendering="crispEdges" role="img" aria-label="${label}"><rect width="29" height="29" fill="#ffffff"/><path d="${path}" fill="#111111"/></svg>`;
    expect(pattern.test(image('M4,4h1v1h-1zM5,4h1v1h-1z'))).toBe(true);
    expect(pattern.test(image('M4,4h1v1h-1z', WALLET_QR_CODE_LABEL))).toBe(
      true
    );
    for (const sample of [
      ...FORBIDDEN_SAMPLES.map((text) => image(text)),
      image('M4,4h1v1h-1z', 'JBSWY3DPEHPK3PXP'),
      image('M4,4h1v1h-1z"/><script>alert(1)</script><path d="'),
      image('M4,4h1v1h-1z').replace(
        '</svg>',
        '<text>JBSWY3DPEHPK3PXP</text></svg>'
      ),
      image('M4,4h1v1h-1z').replace('<svg ', '<svg onload="alert(1)" '),
      `${image('M4,4h1v1h-1z')}\n`,
    ]) {
      expect(pattern.test(sample), sample).toBe(false);
    }
    expect(QR_CODE_IMAGE_MAX_LENGTH).toBeLessThan(256 * 1024);
  });

  it('marks every display value with its source and the one display pattern', () => {
    const display = responseStrings().filter(
      ({ schema }) => 'x-qauth-display' in schema
    );
    expect(display.length).toBeGreaterThan(10);
    for (const { at, schema } of display) {
      expect(DISPLAY_SOURCES, at).toContain(schema['x-qauth-display']);
      expect(schema['pattern'], at).toBe(DISPLAY_TEXT_PATTERN);
      expect(schema['minLength'], at).toBe(1);
    }
  });

  it('admits in a message’s text the tags of QAuth’s messages alone, bare (#1599)', () => {
    const pattern = new RegExp(MESSAGE_TEXT_PATTERN, 'u');
    for (const sample of [
      'Sign in to {realm}',
      'Sent to <account></account>',
      '<terms>Terms</terms>',
      '{count, plural, one {# day} other {# days}} left',
      'x',
      ...MESSAGE_TAGS.map((tag) => `<${tag}>x</${tag}>`),
    ]) {
      expect(pattern.test(sample), sample).toBe(true);
    }
    for (const sample of [
      ...FORBIDDEN_SAMPLES,
      '<account onclick=alert(1)>x</account>',
      '<account/>',
      '<ACCOUNT>x</ACCOUNT>',
      '<a href="https://example.com">x</a>',
      '1 < 2',
      ' padded',
      'padded ',
      '',
    ]) {
      expect(pattern.test(sample), JSON.stringify(sample)).toBe(false);
    }
    const texts = responseStrings().filter(
      ({ schema }) => schema['pattern'] === MESSAGE_TEXT_PATTERN
    );
    expect(texts.map(({ at }) => at)).toEqual([
      'TextOverrides.additionalProperties.additionalProperties',
    ]);
  });

  it('refuses a blank, padded or invisible display value', () => {
    const pattern = new RegExp(DISPLAY_TEXT_PATTERN, 'u');
    for (const sample of [
      ' ',
      '   ',
      ' padded',
      'padded ',
      String.fromCodePoint(0x3164),
      `A${String.fromCodePoint(0x115f)}`,
      `private${String.fromCodePoint(0xe000)}use`,
      `bidi${String.fromCodePoint(0x202e)}`,
    ]) {
      expect(pattern.test(sample), JSON.stringify(sample)).toBe(false);
    }
  });

  it('accepts ordinary display text, so the pattern is not a refusal of everything', () => {
    const pattern = new RegExp(DISPLAY_TEXT_PATTERN, 'u');
    for (const sample of [
      'Example Notes',
      'Read & write your notes',
      'Ünïcödé — 日本語',
      'alice@example.com',
    ]) {
      expect(pattern.test(sample), sample).toBe(true);
    }
  });

  it('marks every value a client or a device declared as declared', () => {
    const declared = responseStrings()
      .filter(
        ({ schema }) =>
          schema['x-qauth-display'] === 'declared' ||
          schema['x-qauth-declared'] === true
      )
      .map(({ at }) => at);
    expect(declared.sort()).toEqual(
      [
        'ApprovalPersonalData.note.text',
        'ClientDisplay.declaredName',
        'ConsentParams.agent.tree.agents.items.name',
        'ConsentParams.agent.tree.binding_code',
        'ConsentParams.agent.tree.principal.name',
        'ConsentParams.agent.tree.purpose',
        'ConsentParams.agent.tree.rights.items.actions.items',
        'ConsentParams.agent.tree.rights.items.locations.items',
        'ConsentParams.agent.tree.session_ref',
        'ConsentParams.agent.tree.task',
        'ConsentParams.resources.items',
        'DeviceConfirmPersonalData.network.name',
        'DeviceConfirmPersonalData.user_agent',
        'IdentifierPersonalData.login_hint',
      ].sort()
    );
  });

  // The id alone reads the step (ADR-019 Decision 6): nothing it can reach may
  // be personal data. The walk follows every reference from the step read and
  // from the next-step result, so personal data reached through a component
  // fails here too.
  it('reaches no personal data from the step read or the next-step result', () => {
    const strings: StringNode[] = [];
    const reached = new Set<string>();
    const read = paths['/interaction/v1-rc.0/{interactionId}']?.['get'] as {
      responses: Record<
        string,
        { content: Record<string, { schema: JsonSchema }> }
      >;
    };
    collectStrings(
      read.responses['200']?.content['application/json']?.schema ?? {},
      'read',
      strings,
      reached
    );
    collectStrings(
      { $ref: '#/components/schemas/NextStepResult' },
      'next',
      strings,
      reached
    );
    expect(reached.has('Interaction')).toBe(true);
    expect(reached.has('StepParams')).toBe(true);
    for (const name of reached) {
      expect(name, `${name} is personal data`).not.toMatch(/PersonalData$/);
    }
    expect(
      strings
        .filter(({ schema }) => schema['x-qauth-display'] === 'account')
        .map(({ at }) => at)
    ).toEqual([]);
    // And the walk is not vacuous: from the personal read it does reach them.
    const personal: StringNode[] = [];
    collectStrings(
      { $ref: '#/components/schemas/PersonalData' },
      'personal',
      personal,
      new Set()
    );
    expect(
      personal.some(({ schema }) => schema['x-qauth-display'] === 'account')
    ).toBe(true);
  });

  it('gives every schema a response reaches a type, and closes every object but the allowed open ones', () => {
    const typed = ['type', 'const', 'enum', '$ref', 'oneOf', 'not'];
    const problems: string[] = [];
    const seen = new Set<string>();
    let objects = 0;
    const visit = (schema: JsonSchema, at: string) => {
      const ref = schema['$ref'];
      if (typeof ref === 'string') {
        const name = ref.replace('#/components/schemas/', '');
        if (seen.has(name)) return;
        seen.add(name);
        visit(schemas[name] ?? {}, name);
        return;
      }
      if (!typed.some((keyword) => keyword in schema))
        problems.push(`${at} has no type`);
      if (schema['type'] === 'object') {
        objects++;
        const additional = schema['additionalProperties'];
        const closed =
          additional === false ||
          (typeof additional === 'object' &&
            additional !== null &&
            'propertyNames' in schema);
        if (!closed && !OPEN_OBJECTS.includes(at))
          problems.push(`${at} is not closed`);
      }
      for (const [name, inner] of Object.entries(
        (schema['properties'] ?? {}) as Record<string, JsonSchema>
      )) {
        visit(inner, `${at}.${name}`);
      }
      // `allOf` holds the object's rules (`if`/`then`), which constrain members
      // the object already declares; they are not schemas of a value.
      for (const key of ['oneOf', 'anyOf', 'prefixItems']) {
        ((schema[key] ?? []) as JsonSchema[]).forEach((inner, index) =>
          visit(inner, `${at}.${key}[${index}]`)
        );
      }
      for (const key of ['items', 'additionalProperties']) {
        const inner = schema[key];
        if (typeof inner === 'object' && inner !== null)
          visit(inner as JsonSchema, `${at}.${key}`);
      }
    };
    for (const { at, schema } of responseSchemas()) visit(schema, at);
    expect(problems).toEqual([]);
    expect(objects).toBeGreaterThan(40);
    for (const name of OPEN_OBJECTS) expect(seen.has(name), name).toBe(true);
  });

  it('applies to the step schema files the same way', () => {
    for (const step of STEPS) {
      const file = stepJsonSchema(step);
      const defs = file['$defs'] as Record<string, JsonSchema>;
      const out: StringNode[] = [];
      collectStrings(
        defs['params'] as JsonSchema,
        `${step.name}.params`,
        out,
        new Set()
      );
      collectStrings(
        defs['personal'] as JsonSchema,
        `${step.name}.personal`,
        out,
        new Set()
      );
      for (const { at, schema } of out) {
        if ('const' in schema || 'enum' in schema) continue;
        expect(schema['maxLength'], at).toEqual(expect.any(Number));
        expect(schema['pattern'], at).toEqual(expect.any(String));
      }
    }
  });
});
