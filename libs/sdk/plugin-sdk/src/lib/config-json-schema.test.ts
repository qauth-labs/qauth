import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import {
  configJsonSchemaIssues,
  configJsonSchemaProblems,
  configWithSchemaDefaults,
  unknownConfigMembers,
} from './config-json-schema.js';

/**
 * The check of a config against a manifest's JSON Schema (#950). The admin
 * side runs it in place of the plugin's Zod schema, so the two must agree on
 * every config, but for what JSON Schema has no word for.
 */

type JsonObject = Readonly<Record<string, unknown>>;

const jsonSchema = (schema: z.ZodType): JsonObject =>
  JSON.parse(
    JSON.stringify(z.toJSONSchema(schema, { io: 'input' }))
  ) as JsonObject;

/** The issues of `config` against the JSON Schema of a Zod schema that has no problem. */
function issues(schema: z.ZodType, config: unknown): string[] {
  const document = jsonSchema(schema);
  expect(configJsonSchemaProblems(document)).toEqual([]);
  return configJsonSchemaIssues(document, config);
}

const member = (schema: z.ZodType) => z.strictObject({ m: schema });

describe('configJsonSchemaIssues (#950)', () => {
  // Each value is put through Zod and through the JSON Schema Zod writes.
  it.each<[string, z.ZodType, readonly unknown[]]>([
    ['a string', z.string(), ['', 'a', 1, null, {}, []]],
    [
      'a string with a length',
      z.string().min(2).max(3),
      ['a', 'ab', 'abc', 'abcd', '😀', '😀😀'],
    ],
    [
      'a string with a pattern',
      z.string().regex(/^[a-z]+$/),
      ['abc', 'ABC', '', 'a\n'],
    ],
    [
      'a string with two patterns',
      z
        .string()
        .regex(/^[a-z]+$/)
        .regex(/b/),
      ['ab', 'ac', 'B'],
    ],
    [
      'a URL',
      z.url(),
      ['https://idp.example.com/a', 'idp.example.com', 'mailto:a@b', ''],
    ],
    ['an email', z.email(), ['a@example.com', 'a@', '']],
    ['a UUID', z.uuid(), ['7d6f1c2e-6f0a-4c7e-9a55-6d9c2b1f0a11', 'nope']],
    ['a prefix', z.string().startsWith('ab'), ['abc', 'cab']],
    ['a number', z.number().min(1).lt(5), [0, 1, 4.9, 5, '2', Number.NaN]],
    ['an integer', z.int(), [1, 1.5, '1']],
    ['a multiple', z.number().multipleOf(0.1), [0.3, 0.25, 1]],
    ['a boolean', z.boolean(), [true, false, 0, 'true']],
    ['an enum', z.enum(['eu', 'us']), ['eu', 'US', '', null]],
    ['a literal', z.literal('x'), ['x', 'y', 1]],
    [
      'a nullable string',
      z.string().min(1).nullable(),
      [null, 'a', '', undefined],
    ],
    ['an optional string', z.string().optional(), [undefined, 'a', null]],
    [
      'a list',
      z.array(z.string().min(1)).min(1).max(2),
      [[], ['a'], ['a', ''], ['a', 'b', 'c']],
    ],
    [
      'a tuple',
      z.tuple([z.string(), z.number()]),
      [['a', 1], ['a'], ['a', 1, 2], [1, 'a']],
    ],
    [
      'a record',
      z.record(z.string().regex(/^[a-z]+$/), z.number()),
      [{ a: 1 }, { A: 1 }, { a: 'x' }, {}, []],
    ],
    ['a union', z.union([z.string().max(1), z.number()]), ['a', 'ab', 1, true]],
    [
      'a discriminated union',
      z.discriminatedUnion('method', [
        z.strictObject({
          method: z.literal('secret'),
          secret: z.string().min(1),
        }),
        z.strictObject({ method: z.literal('key') }),
      ]),
      [
        { method: 'secret', secret: 's' },
        { method: 'secret' },
        { method: 'key' },
        { method: 'key', secret: 's' },
        { method: 'other' },
        {},
        'secret',
      ],
    ],
    ['nothing', z.never().optional(), [undefined, 'a']],
    ['anything', z.unknown(), ['a', 1, null, {}]],
    [
      'a loose object',
      z.looseObject({ a: z.string() }),
      [{ a: 'a', b: 1 }, { b: 1 }],
    ],
    [
      'a strict object',
      z.strictObject({ a: z.string() }),
      [{ a: 'a', b: 1 }, { a: 'a' }, null],
    ],
  ])('agrees with Zod on %s', (_name, schema, values) => {
    const zod = member(schema);
    for (const value of values) {
      const config = value === undefined ? {} : { m: value };
      const passes = zod.safeParse(config).success;
      expect({ value, passes: issues(zod, config).length === 0 }).toEqual({
        value,
        passes,
      });
    }
  });

  it('names the member and a code, never a value or a name the request made up', () => {
    const schema = z.strictObject({
      clientId: z.string().min(1).max(5),
      region: z.enum(['eu', 'us']),
      mtls: z.strictObject({ url: z.url() }).optional(),
      auth: z.discriminatedUnion('method', [
        z.strictObject({
          method: z.literal('secret'),
          secret: z.string().min(12),
        }),
        z.strictObject({ method: z.literal('key') }),
      ]),
    });
    const found = issues(schema, {
      clientId: 'much too long',
      region: 'mars',
      mtls: { url: 'nowhere' },
      auth: { method: 'secret', secret: 'hunter2' },
      'made-up': 'hunter2',
    });
    expect(found).toEqual([
      'clientId: too_big',
      'region: invalid_value',
      'mtls.url: invalid_format',
      'auth.secret: too_small',
      '(root): unrecognized_keys',
    ]);
    expect(issues(schema, { clientId: 'a', region: 'eu' })).toEqual([
      'auth: invalid_type',
    ]);
    expect(issues(schema, null)).toEqual(['(root): invalid_type']);
  });

  it('follows a shared part, and stops on one that refers to itself', () => {
    const shared = z.string().min(3).meta({ id: 'ConfigJsonSchemaShared950' });
    expect(
      issues(z.strictObject({ a: shared, b: shared }), { a: 'abc', b: 'x' })
    ).toEqual(['b: too_small']);
    const tree = z.strictObject({
      name: z.string(),
      get child() {
        return tree.optional();
      },
    }) as z.ZodType;
    expect(
      issues(tree, { name: 'a', child: { name: 'b', child: {} } })
    ).toEqual(['child.child.name: invalid_type']);
    // A reference round and round on the same value takes nothing.
    const round = {
      type: 'object',
      properties: { a: { $ref: '#/$defs/a' } },
      $defs: {},
    };
    Object.assign(round.$defs, { a: { $ref: '#/$defs/a' } });
    expect(configJsonSchemaIssues(round, { a: 1 })).toEqual([
      '(root): too_big',
    ]);
    expect(configJsonSchemaIssues(round, {})).toEqual([]);
  });

  // An unfinished check inside a oneOf or a not is no branch that does not fit.
  it('refuses a config it cannot check to the end, whatever holds the unfinished part', () => {
    const lengths = z.union(
      Array.from({ length: 64 }, (_, index) => z.string().max(index + 1))
    );
    const schema = z.object({
      m: z.xor([z.array(z.string()), z.array(lengths)]),
    });
    const both = { m: Array<string>(1000).fill('x') };
    expect(schema.safeParse(both).success).toBe(false);
    expect(configJsonSchemaIssues(jsonSchema(schema), both)).toEqual([
      '(root): too_big',
    ]);
    // Few enough to check whole: both branches fit, so neither is the one.
    expect(configJsonSchemaIssues(jsonSchema(schema), { m: ['x'] })).toEqual([
      'm: invalid_union',
    ]);

    const round = { $ref: '#/$defs/a' };
    for (const part of [
      { not: round },
      { oneOf: [{ type: 'number' }, round] },
    ]) {
      expect(
        configJsonSchemaIssues(
          { type: 'object', properties: { a: part }, $defs: { a: round } },
          { a: 1 }
        )
      ).toEqual(['(root): too_big']);
    }
  });

  it('reads members by their own names only', () => {
    const schema = z.strictObject({
      toString: z.string().optional(),
      a: z.string(),
    });
    expect(issues(schema, { a: 'a' })).toEqual([]);
    expect(issues(z.strictObject({ constructor: z.string() }), {})).toEqual([
      'constructor: invalid_type',
    ]);
    expect(issues(schema, JSON.parse('{"a":"a","__proto__":{"b":1}}'))).toEqual(
      ['(root): unrecognized_keys']
    );
  });
});

describe('unknownConfigMembers (#1840)', () => {
  /** The unknown members of `config` against the JSON Schema of a Zod schema. */
  function unknown(schema: z.ZodType, config: unknown): string[] {
    const document = jsonSchema(schema);
    expect(configJsonSchemaProblems(document)).toEqual([]);
    return unknownConfigMembers(document, config);
  }

  const plain = z.object({
    clientId: z.string(),
    mtls: z.object({ url: z.url() }).optional(),
    hosts: z.array(z.object({ name: z.string() })).optional(),
    tenants: z.record(z.string(), z.object({ id: z.string() })).optional(),
    pair: z.tuple([z.object({ a: z.string() }), z.string()]).optional(),
  });

  it.each<[string, Record<string, unknown>, string[]]>([
    ['at the root', { regoin: 'hunter2' }, ['(root): unrecognized_keys']],
    [
      'in a nested object',
      { mtls: { url: 'https://a.example', key: 'hunter2' } },
      ['mtls: unrecognized_keys'],
    ],
    [
      'in an object of a list',
      { hosts: [{ name: 'a' }, { name: 'b', key: 'hunter2' }] },
      ['hosts.1: unrecognized_keys'],
    ],
    [
      'in an object of a tuple',
      { pair: [{ a: 'a', b: 'hunter2' }, 'b'] },
      ['pair.0: unrecognized_keys'],
    ],
    [
      "in a record's value, whose name the request made up",
      { tenants: { hunter2: { id: 'a', key: 'b' } } },
      ['tenants.*: unrecognized_keys'],
    ],
    [
      'in two objects',
      { key: 'hunter2', mtls: { url: 'https://a.example', key: 'hunter2' } },
      ['(root): unrecognized_keys', 'mtls: unrecognized_keys'],
    ],
  ])('finds one %s, naming the object and no value', (_case, change, found) => {
    const config = { clientId: 'a', ...change };
    expect(unknown(plain, config).sort()).toEqual(found);
    // A plain Zod object, and so the check of its JSON Schema, takes it.
    expect(plain.safeParse(config).success).toBe(true);
    expect(issues(plain, config)).toEqual([]);
  });

  it('finds none in a config whose members are all named', () => {
    expect(
      unknown(plain, {
        clientId: 'a',
        mtls: { url: 'https://a.example' },
        hosts: [{ name: 'a' }],
        tenants: { b: { id: 'b' } },
        pair: [{ a: 'a' }, 'b'],
      })
    ).toEqual([]);
    // What is missing, or of another type, is not its to say.
    expect(unknown(plain, { mtls: 'a', hosts: { name: 'a' } })).toEqual([]);
  });

  it.each<[string, z.ZodType, unknown]>([
    [
      'a loose object',
      z.looseObject({ a: z.string() }),
      { a: 'a', b: { c: 1 } },
    ],
    ['a record', z.record(z.string(), z.string()), { anything: 'a' }],
    [
      'an object with a catchall',
      z.object({ a: z.string() }).catchall(z.number()),
      { a: 'a', b: 1 },
    ],
    ['a member of any shape', z.unknown(), { b: { c: [{ d: 1 }] } }],
    [
      'a described member of any shape',
      z.unknown().meta({ title: 'Anything', 'x-note': 'n' }),
      { b: 1 },
    ],
    [
      'an object beside one of any shape',
      z.object({ a: z.string() }).and(z.unknown()),
      { a: 'a', b: 1 },
    ],
  ])('leaves %s open', (_case, schema, value) => {
    expect(unknown(member(schema), { m: value })).toEqual([]);
  });

  it.each<[string, z.ZodType, unknown]>([
    [
      'two parts, each naming its own',
      z
        .object({ a: z.string() })
        .and(
          z.union([z.object({ b: z.string() }), z.object({ c: z.string() })])
        ),
      { a: 'a', c: 'c' },
    ],
    [
      'a nullable object',
      z.object({ a: z.string() }).nullable().default(null),
      { a: 'a' },
    ],
    [
      'a shared part',
      z.object({ a: z.string() }).meta({ id: 'UnknownConfigMembersShared' }),
      { a: 'a' },
    ],
  ])('reads the members of %s, and finds another', (_case, schema, value) => {
    expect(unknown(member(schema), { m: value })).toEqual([]);
    expect(
      unknown(member(schema), { m: { ...(value as object), z: 1 } })
    ).toEqual(['m: unrecognized_keys']);
  });

  describe('in a union', () => {
    const auth = member(
      z.discriminatedUnion('method', [
        z.object({
          method: z.literal(['basic', 'post']),
          secret: z.string(),
          hint: z.string().optional(),
        }),
        z.object({ method: z.literal('key'), keyId: z.string().optional() }),
      ])
    );

    it('takes a member of the branch the constants choose, and no other', () => {
      expect(
        unknown(auth, { m: { method: 'post', secret: 's', hint: 'h' } })
      ).toEqual([]);
      expect(unknown(auth, { m: { method: 'key', keyId: 'k' } })).toEqual([]);
      expect(unknown(auth, { m: { method: 'key', hint: 'h' } })).toEqual([
        'm: unrecognized_keys',
      ]);
      // The same without the secret, which a server takes out first.
      expect(unknown(auth, { m: { method: 'basic', hint: 'h' } })).toEqual([]);
      expect(unknown(auth, { m: { method: 'basic', hnit: 'h' } })).toEqual([
        'm: unrecognized_keys',
      ]);
    });

    it('leaves a value no branch can be to the check of the config', () => {
      expect(unknown(auth, { m: { method: 'other', b: 1 } })).toEqual([]);
      expect(issues(auth, { m: { method: 'other', b: 1 } })).toEqual([
        'm: invalid_union',
      ]);
    });

    it('takes a member any branch names where no constant tells them apart', () => {
      const either = member(
        z.union([
          z.object({ token: z.string(), keyId: z.string() }),
          z.object({ note: z.string().optional() }),
          z.string(),
        ])
      );
      expect(unknown(either, { m: { keyId: 'k' } })).toEqual([]);
      expect(unknown(either, { m: { kyeId: 'k' } })).toEqual([
        'm: unrecognized_keys',
      ]);
      // A branch whose constant may be left out can be the one.
      const optional = member(
        z.union([
          z.object({ kind: z.literal('a').optional(), a: z.string() }),
          z.object({ kind: z.literal('b'), b: z.string() }),
        ])
      );
      expect(unknown(optional, { m: { a: 'a' } })).toEqual([]);
      expect(unknown(optional, { m: { b: 'b' } })).toEqual([
        'm: unrecognized_keys',
      ]);
    });

    it('is not opened by a part that only constrains', () => {
      const document = {
        type: 'object',
        properties: { tenant: { type: 'string' }, domain: { type: 'string' } },
        anyOf: [{ required: ['tenant'] }, { required: ['domain'] }],
      };
      expect(configJsonSchemaProblems(document)).toEqual([]);
      expect(unknownConfigMembers(document, { tenant: 't' })).toEqual([]);
      expect(unknownConfigMembers(document, { tenant: 't', x: 's' })).toEqual([
        '(root): unrecognized_keys',
      ]);
    });
  });

  it('reads a large config of a recursive part whole, and stops on an endless one', () => {
    const nested = (levels: number): unknown =>
      levels === 0
        ? 'x'
        : {
            a: nested(levels - 1),
            b: nested(levels - 1),
            c: [nested(levels - 1)],
          };
    const large = { m: nested(6) };
    expect(JSON.stringify(large).length).toBeGreaterThan(7_000);
    expect(unknown(member(z.json()), large)).toEqual([]);

    type Tree = { left?: Tree | undefined; right?: Tree | undefined };
    const tree: z.ZodType<Tree> = z.lazy(() =>
      z.union([
        z.object({ left: tree.optional() }),
        z.object({ left: tree.optional(), right: tree.optional() }),
      ])
    );
    let deep: Record<string, unknown> = { rihgt: {} };
    for (let level = 0; level < 20; level += 1) deep = { left: deep };
    expect(unknown(member(tree), { m: deep })).toEqual([
      `m${'.left'.repeat(20)}: unrecognized_keys`,
    ]);

    const round = {
      type: 'object',
      properties: { a: { $ref: '#/$defs/a' } },
      $defs: { a: { $ref: '#/$defs/a' } },
    };
    expect(unknownConfigMembers(round, { a: {} })).toEqual(['(root): too_big']);
    expect(unknownConfigMembers(round, { a: 1 })).toEqual([]);
  });

  it('reads members by their own names only', () => {
    expect(
      unknown(plain, JSON.parse('{"clientId":"a","__proto__":{"b":1}}'))
    ).toEqual(['(root): unrecognized_keys']);
    expect(unknown(plain, { clientId: 'a', constructor: 'b' })).toEqual([
      '(root): unrecognized_keys',
    ]);
  });
});

describe('configJsonSchemaProblems (#950)', () => {
  const problems = (properties: unknown) =>
    configJsonSchemaProblems({ type: 'object', properties: { m: properties } });

  it('refuses a schema that is not an object of members', () => {
    for (const schema of [
      undefined,
      null,
      true,
      [],
      'x',
      {},
      { type: 'string' },
    ]) {
      expect(configJsonSchemaProblems(schema)).toEqual([
        'configSchema must describe an object of members',
      ]);
    }
  });

  it('refuses every keyword it does not enforce, so none is passed over in silence', () => {
    for (const keyword of [
      'if',
      'patternProperties',
      'dependentRequired',
      'unevaluatedProperties',
      'contains',
      'uniqueItems',
      'minProperties',
      '$dynamicRef',
      '$anchor',
      'maxLenght',
    ]) {
      expect(problems({ type: 'string', [keyword]: 1 })).toEqual([
        `configSchema holds the keyword "${keyword}" at #/properties/m, which the server does not enforce: remove it, or start the name of a note of your own with x-`,
      ]);
    }
    // Definitions are read at the root alone, where a reference looks for them.
    expect(problems({ $defs: { a: true } })).toHaveLength(1);
    expect(
      problems({ type: 'string', 'x-order': 1, title: 'M', examples: ['a'] })
    ).toEqual([]);
  });

  it('refuses a format it cannot check, and takes one with a pattern beside it', () => {
    expect(problems({ type: 'string', format: 'jwt' })).toEqual([
      'configSchema holds the format "jwt" at #/properties/m, which the server cannot check without a pattern: add a .regex()',
    ]);
    expect(problems({ type: 'string', format: 'jwt', pattern: '^ey' })).toEqual(
      []
    );
    expect(
      problems({ type: 'string', format: 'jwt', allOf: [{ pattern: '^ey' }] })
    ).toEqual([]);
    expect(problems({ type: 'string', format: 'uri' })).toEqual([]);
  });

  it('refuses a keyword with a value it cannot read, and a reference that names nothing', () => {
    for (const [keyword, value] of Object.entries({
      type: 'text',
      enum: [],
      required: 'a',
      minLength: -1,
      maxLength: '5',
      pattern: '(',
      minimum: '1',
      multipleOf: 0,
      anyOf: [],
      properties: [],
    })) {
      expect(problems({ [keyword]: value })).toEqual([
        `configSchema holds a ${keyword} the server cannot read at #/properties/m`,
      ]);
    }
    for (const ref of [
      '#/$defs/none',
      'https://example.com/schema',
      '#/properties/m',
      1,
    ]) {
      expect(problems({ $ref: ref })).toEqual([
        'configSchema refers to a part it does not hold at #/properties/m',
      ]);
    }
    expect(problems({ items: 'string' })).toEqual([
      'configSchema holds no schema at #/properties/m/items',
    ]);
    expect(
      configJsonSchemaProblems({
        $schema: 'http://json-schema.org/draft-07/schema#',
        type: 'object',
      })
    ).toEqual(['configSchema is not JSON Schema 2020-12 at #']);
  });

  it('refuses a schema nested without end', () => {
    let node: Record<string, unknown> = { type: 'string' };
    for (let depth = 0; depth < 80; depth += 1) node = { items: node };
    expect(problems(node)).toEqual([
      'configSchema nests deeper than 64 levels',
    ]);
  });
});

describe('configWithSchemaDefaults (#950)', () => {
  it('fills in the defaults of members left out, as the schema does', () => {
    const schema = z.strictObject({
      tenant: z.string().default('common'),
      mtls: z.strictObject({ port: z.number().default(443) }).optional(),
      auth: z.discriminatedUnion('method', [
        z.strictObject({
          method: z.literal('secret'),
          mode: z.string().default('basic'),
        }),
        z.strictObject({
          method: z.literal('key'),
          algorithm: z.string().default('ES256'),
        }),
      ]),
    });
    for (const config of [
      { auth: { method: 'key' } },
      { tenant: 'acme', mtls: {}, auth: { method: 'secret' } },
      {
        tenant: 'acme',
        mtls: { port: 1 },
        auth: { method: 'secret', mode: 'post' },
      },
    ]) {
      const before = structuredClone(config);
      expect(configWithSchemaDefaults(jsonSchema(schema), config)).toEqual(
        schema.parse(config)
      );
      expect(config).toEqual(before);
    }
  });

  it('finds the default of a member behind a reference, a null or an object left out', () => {
    const schema = z.strictObject({
      region: z.string().default('eu').meta({ id: 'Region' }),
      other: z.string().default('us').meta({ id: 'Region2' }).optional(),
      hint: z.string().default('q').nullable(),
      auth: z
        .strictObject({
          method: z
            .enum(['private_key_jwt', 'client_secret_basic'])
            .default('private_key_jwt'),
        })
        .prefault({}),
      none: z.string().optional(),
    });
    for (const config of [
      {},
      { hint: null, auth: { method: 'client_secret_basic' } },
    ]) {
      expect(configWithSchemaDefaults(jsonSchema(schema), config)).toEqual(
        schema.parse(config)
      );
    }
  });
});
