import { isDeepStrictEqual } from 'node:util';

/**
 * A config checked against the JSON Schema of a plugin's manifest (#950,
 * EXPERIMENTAL): what the admin side runs in place of the plugin's Zod
 * schema, which is code of the plugin.
 *
 * It reads JSON Schema 2020-12 as Zod writes it, and nothing else. A keyword
 * it does not enforce, a `format` it cannot check or a reference outside the
 * document is a problem of the schema ({@link configJsonSchemaProblems}),
 * found when the manifest is built and again when the server reads it, never
 * a constraint passed over in silence. It interprets the schema: no code is
 * generated from it, since the process that runs it may hold the signer's
 * keys.
 *
 * It says less than the plugin's own schema: a refinement (`.refine()`,
 * `.superRefine()`), a transform and an option JSON Schema has no word for
 * (the `protocol` of `z.url()`) are not in the document. The process that
 * runs the plugin still parses the config with the plugin's schema at every
 * use, and refuses what fails it there. In one thing the admin side asks for
 * more ({@link unknownConfigMembers}): a member the schema does not name,
 * which a plain Zod object ignores, would be stored and shown.
 *
 * @experimental
 */

type SchemaNode = Readonly<Record<string, unknown>>;

const isNode = (value: unknown): value is SchemaNode =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** The dialect Zod names in `$schema`, the only one read. */
const DIALECT = 'https://json-schema.org/draft/2020-12/schema';

/** How deep a schema nests, and how deep one check follows it, at most. */
const MAX_DEPTH = 64;

/** How many nodes one check of a config visits at most. */
const MAX_VISITS = 50_000;

/** Keywords that constrain nothing. A keyword of the author's own starts with `x-`. */
const ANNOTATIONS: ReadonlySet<string> = new Set([
  '$comment',
  'id',
  'title',
  'description',
  'examples',
  'default',
  'deprecated',
  'readOnly',
  'writeOnly',
  'contentEncoding',
  'contentMediaType',
]);

const TYPES: Readonly<Record<string, (value: unknown) => boolean>> = {
  string: (value) => typeof value === 'string',
  number: (value) => typeof value === 'number' && Number.isFinite(value),
  integer: (value) => Number.isInteger(value),
  boolean: (value) => typeof value === 'boolean',
  null: (value) => value === null,
  array: (value) => Array.isArray(value),
  object: isNode,
};

/**
 * The formats checked without a `pattern`. Zod writes a `pattern` beside
 * every other format it checks, which is what is enforced there.
 */
const FORMATS: Readonly<Record<string, (value: string) => boolean>> = {
  uri: (value) => URL.canParse(value),
};

/**
 * The regular expression of a `pattern`. JSON Schema reads one as Unicode;
 * Zod writes the source of the author's expression without its flags, so one
 * that only compiles without `u` is read that way. An expression with a flag
 * that changes what it matches is refused as the manifest is made
 * (`authMethodPluginManifest`).
 */
function patternOf(source: string): RegExp | undefined {
  for (const flags of ['u', '']) {
    try {
      return new RegExp(source, flags);
    } catch {
      // The next flags, or no expression at all.
    }
  }
  return undefined;
}

const isCount = (value: unknown): boolean =>
  Number.isInteger(value) && (value as number) >= 0;
const isFiniteNumber = (value: unknown): boolean => Number.isFinite(value);

/** What the value of each keyword that holds no schema must be. */
const PLAIN_KEYWORDS: Readonly<Record<string, (value: unknown) => boolean>> = {
  type: (value) => {
    const types = Array.isArray(value) ? value : [value];
    return (
      types.length > 0 &&
      types.every(
        (type) => typeof type === 'string' && Object.hasOwn(TYPES, type)
      )
    );
  },
  enum: (value) => Array.isArray(value) && value.length > 0,
  const: () => true,
  required: (value) =>
    Array.isArray(value) && value.every((name) => typeof name === 'string'),
  minLength: isCount,
  maxLength: isCount,
  pattern: (value) =>
    typeof value === 'string' && patternOf(value) !== undefined,
  minimum: isFiniteNumber,
  maximum: isFiniteNumber,
  exclusiveMinimum: isFiniteNumber,
  exclusiveMaximum: isFiniteNumber,
  multipleOf: (value) => isFiniteNumber(value) && (value as number) > 0,
  minItems: isCount,
  maxItems: isCount,
};

/** The keywords that hold one schema, a list of them, or an object of them. */
const SCHEMA_KEYWORDS: ReadonlySet<string> = new Set([
  'not',
  'additionalProperties',
  'propertyNames',
  'items',
]);
const SCHEMA_LIST_KEYWORDS: ReadonlySet<string> = new Set([
  'allOf',
  'anyOf',
  'oneOf',
  'prefixItems',
]);
const SCHEMA_MAP_KEYWORDS: ReadonlySet<string> = new Set([
  'properties',
  '$defs',
]);

/**
 * The schema a local `$ref` names (`#`, `#/$defs/<name>`), or `undefined`.
 *
 * @internal
 * @experimental
 */
export function resolveRef(root: SchemaNode, ref: unknown): unknown {
  if (ref === '#') return root;
  if (typeof ref !== 'string' || !ref.startsWith('#/$defs/')) return undefined;
  let name: string;
  try {
    name = decodeURIComponent(ref.slice('#/$defs/'.length));
  } catch {
    return undefined;
  }
  const defs = root['$defs'];
  return isNode(defs) && Object.hasOwn(defs, name) ? defs[name] : undefined;
}

/**
 * The problems of `schema` as the config schema of a manifest, one sentence
 * each: every part of it is one {@link configJsonSchemaIssues} enforces, and
 * its root is an object of members.
 *
 * @experimental
 */
export function configJsonSchemaProblems(schema: unknown): string[] {
  if (!isNode(schema) || schema['type'] !== 'object') {
    return ['configSchema must describe an object of members'];
  }
  const root = schema;
  const problems: string[] = [];
  const walk = (node: unknown, at: string, depth: number): void => {
    if (typeof node === 'boolean') return;
    if (!isNode(node)) {
      problems.push(`configSchema holds no schema at ${at}`);
      return;
    }
    if (depth > MAX_DEPTH) {
      problems.push(`configSchema nests deeper than ${MAX_DEPTH} levels`);
      return;
    }
    for (const [keyword, value] of Object.entries(node)) {
      const place = `${at}/${keyword}`;
      if (keyword === '$schema') {
        if (value !== DIALECT)
          problems.push(`configSchema is not JSON Schema 2020-12 at ${at}`);
      } else if (keyword === '$ref') {
        if (resolveRef(root, value) === undefined) {
          problems.push(
            `configSchema refers to a part it does not hold at ${at}`
          );
        }
      } else if (keyword === 'format') {
        if (!formatIsChecked(node)) {
          problems.push(
            `configSchema holds the format ${JSON.stringify(value)} at ${at}, which the server cannot check without a pattern: add a .regex()`
          );
        }
      } else if (Object.hasOwn(PLAIN_KEYWORDS, keyword)) {
        if (!PLAIN_KEYWORDS[keyword]?.(value)) {
          problems.push(
            `configSchema holds a ${keyword} the server cannot read at ${at}`
          );
        }
      } else if (SCHEMA_KEYWORDS.has(keyword)) {
        walk(value, place, depth + 1);
      } else if (SCHEMA_LIST_KEYWORDS.has(keyword)) {
        if (!Array.isArray(value) || value.length === 0) {
          problems.push(
            `configSchema holds a ${keyword} the server cannot read at ${at}`
          );
        } else {
          value.forEach((item, index) =>
            walk(item, `${place}/${index}`, depth + 1)
          );
        }
      } else if (
        SCHEMA_MAP_KEYWORDS.has(keyword) &&
        (keyword !== '$defs' || node === root)
      ) {
        if (!isNode(value)) {
          problems.push(
            `configSchema holds a ${keyword} the server cannot read at ${at}`
          );
        } else {
          for (const [name, item] of Object.entries(value)) {
            walk(item, `${place}/${name}`, depth + 1);
          }
        }
      } else if (!ANNOTATIONS.has(keyword) && !keyword.startsWith('x-')) {
        problems.push(
          `configSchema holds the keyword ${JSON.stringify(keyword.slice(0, 64))} at ${at}, which the server does not enforce: remove it, or start the name of a note of your own with x-`
        );
      }
    }
  };
  walk(root, '#', 0);
  return problems;
}

/** Whether a node's `format` is enforced: by the server itself, or by a `pattern` beside it. */
function formatIsChecked(node: SchemaNode): boolean {
  const { format, allOf } = node;
  if (typeof format !== 'string') return false;
  if (Object.hasOwn(FORMATS, format) || 'pattern' in node) return true;
  return (
    Array.isArray(allOf) &&
    allOf.some((item) => isNode(item) && 'pattern' in item)
  );
}

/**
 * Why `config` does not pass `schema`, one `<member path>: <code>` each, as
 * an `AuthMethodConfigError` lists them; empty when it passes. The codes are
 * Zod's (`invalid_type`, `too_small`), and no issue holds a value. A schema
 * that has {@link configJsonSchemaProblems} is not one to pass here.
 *
 * A string's length is counted in characters (Unicode code points), as JSON
 * Schema defines it and Zod counts it.
 *
 * @experimental
 */
export function configJsonSchemaIssues(
  schema: SchemaNode,
  config: unknown
): string[] {
  return issuesOf(schema, schema, config);
}

/** A check that went past {@link MAX_DEPTH} or {@link MAX_VISITS}: it says nothing of the config. */
class UnfinishedCheck extends Error {}

/**
 * The issues of `config` against `start`, a part of the document `root`. A
 * check that cannot be finished refuses the config whole: were it one more
 * branch that does not fit, a `oneOf` or a `not` around it would pass.
 */
function issuesOf(root: SchemaNode, start: unknown, config: unknown): string[] {
  let visits = 0;

  const check = (
    node: unknown,
    value: unknown,
    path: readonly string[],
    depth: number
  ): string[] => {
    const issue = (code: string, at: readonly string[] = path) => [
      `${at.join('.') || '(root)'}: ${code}`,
    ];
    if (node === true) return [];
    if (depth > MAX_DEPTH || (visits += 1) > MAX_VISITS)
      throw new UnfinishedCheck();
    // `false`, and a reference that names nothing, take no value.
    if (!isNode(node)) return issue('invalid_type');
    const passes = (part: unknown) =>
      check(part, value, path, depth + 1).length === 0;

    const { type } = node;
    if (type !== undefined) {
      const types = (Array.isArray(type) ? type : [type]) as string[];
      if (!types.some((name) => TYPES[name]?.(value)))
        return issue('invalid_type');
    }

    const issues: string[] = [];
    if ('$ref' in node) {
      issues.push(
        ...check(resolveRef(root, node['$ref']), value, path, depth + 1)
      );
    }
    if (
      ('const' in node && !isDeepStrictEqual(value, node['const'])) ||
      (Array.isArray(node['enum']) &&
        !node['enum'].some((item) => isDeepStrictEqual(value, item)))
    ) {
      issues.push(...issue('invalid_value'));
    }

    if (typeof value === 'string') {
      const { length } = Array.from(value);
      if (length < limit(node, 'minLength', 0))
        issues.push(...issue('too_small'));
      if (length > limit(node, 'maxLength', Infinity))
        issues.push(...issue('too_big'));
      const { pattern, format } = node;
      if (
        (typeof pattern === 'string' &&
          patternOf(pattern)?.test(value) !== true) ||
        (typeof format === 'string' &&
          Object.hasOwn(FORMATS, format) &&
          !FORMATS[format]?.(value))
      ) {
        issues.push(...issue('invalid_format'));
      }
    }

    if (typeof value === 'number') {
      if (
        value < limit(node, 'minimum', -Infinity) ||
        value <= limit(node, 'exclusiveMinimum', -Infinity)
      ) {
        issues.push(...issue('too_small'));
      }
      if (
        value > limit(node, 'maximum', Infinity) ||
        value >= limit(node, 'exclusiveMaximum', Infinity)
      ) {
        issues.push(...issue('too_big'));
      }
      if (
        'multipleOf' in node &&
        !isMultipleOf(value, node['multipleOf'] as number)
      ) {
        issues.push(...issue('not_multiple_of'));
      }
    }

    if (Array.isArray(value)) {
      if (value.length < limit(node, 'minItems', 0))
        issues.push(...issue('too_small'));
      if (value.length > limit(node, 'maxItems', Infinity))
        issues.push(...issue('too_big'));
      const prefix = (node['prefixItems'] ?? []) as unknown[];
      value.forEach((item: unknown, index) => {
        const part =
          index < prefix.length ? prefix[index] : (node['items'] ?? true);
        issues.push(...check(part, item, [...path, String(index)], depth + 1));
      });
    } else if (isNode(value)) {
      const properties = (node['properties'] ?? {}) as SchemaNode;
      for (const name of (node['required'] ?? []) as string[]) {
        if (!Object.hasOwn(value, name))
          issues.push(...issue('invalid_type', [...path, name]));
      }
      let unrecognized = false;
      for (const [name, item] of Object.entries(value)) {
        if ('propertyNames' in node) {
          const names = check(node['propertyNames'], name, path, depth + 1);
          if (names.length > 0) issues.push(...issue('invalid_key'));
        }
        if (Object.hasOwn(properties, name)) {
          issues.push(
            ...check(properties[name], item, [...path, name], depth + 1)
          );
        } else if (node['additionalProperties'] === false) {
          unrecognized = true;
        } else {
          const rest = node['additionalProperties'] ?? true;
          issues.push(...check(rest, item, [...path, name], depth + 1));
        }
      }
      // The object, not the member: its name came with the request.
      if (unrecognized) issues.push(...issue('unrecognized_keys'));
    }

    for (const part of (node['allOf'] ?? []) as unknown[]) {
      issues.push(...check(part, value, path, depth + 1));
    }
    for (const keyword of ['anyOf', 'oneOf'] as const) {
      const branches = node[keyword];
      if (!Array.isArray(branches)) continue;
      const passed = branches.filter(passes).length;
      if (passed === 1 || (passed > 1 && keyword === 'anyOf')) continue;
      // The branch a discriminated union names by its constants says which
      // member is wrong; any other union only that none fits.
      const named =
        passed === 0
          ? branches.filter((branch) => namesBranch(root, branch, value))
          : [];
      issues.push(
        ...(named.length === 1
          ? check(named[0], value, path, depth + 1)
          : issue('invalid_union'))
      );
    }
    if ('not' in node && passes(node['not']))
      issues.push(...issue('invalid_type'));
    return issues;
  };

  try {
    return [...new Set(check(start, config, [], 0))];
  } catch (error) {
    if (!(error instanceof UnfinishedCheck)) throw error;
    return ['(root): too_big'];
  }
}

/** The keywords that say what an object or a list holds. */
const CONTENT_KEYWORDS = [
  'properties',
  'additionalProperties',
  'items',
  'prefixItems',
] as const;

/** Whether a schema says what an object or a list it takes holds. */
const saysWhatItHolds = (node: SchemaNode): boolean =>
  CONTENT_KEYWORDS.some((keyword) => keyword in node);

/** Whether a schema constrains nothing, as `z.unknown()` does: it takes any value on purpose. */
const takesAnything = (node: SchemaNode): boolean =>
  Object.keys(node).every(
    (keyword) =>
      ANNOTATIONS.has(keyword) || keyword === '$schema' || /^x-/.test(keyword)
  );

/** Whether the `type` of a schema, if it has one, takes `value`. */
function takesType({ type }: SchemaNode, value: unknown): boolean {
  if (type === undefined) return true;
  const types = (Array.isArray(type) ? type : [type]) as string[];
  return types.some((name) => TYPES[name]?.(value));
}

/**
 * Each object of `config` that holds a member `schema` names nowhere in the
 * object where it stands (#1840), as `<path>: unrecognized_keys`, the issue
 * of a strict object. A plain Zod object ignores such a member and leaves no
 * word of it in its JSON Schema, so {@link configJsonSchemaIssues} takes it.
 *
 * - An object the schema leaves open takes any member: a record, a loose
 *   object, one with a catchall, and a `z.unknown()`.
 * - In a union, a member is named by any branch the object can be. A branch
 *   whose constants differ, such as another `method`, is none of them.
 *
 * It reads the names alone, not whether the config passes: the answer is the
 * same for a config whose secret members were taken out, so it can run before
 * anything is opened or kept. The issues hold no value and no name the
 * request made up: the object is named and not the member, and a name the
 * schema does not give, such as a record's, is written `*`.
 *
 * @param schema a schema without {@link configJsonSchemaProblems}
 * @experimental
 */
export function unknownConfigMembers(
  schema: SchemaNode,
  config: unknown
): string[] {
  let visits = 0;
  const issues = new Set<string>();

  /**
   * The parts of `node` that hold for `value`: through its references, its
   * `allOf` and its unions; none of a schema for a value of another type.
   */
  const partsFor = (
    node: unknown,
    value: object,
    depth: number
  ): SchemaNode[] => {
    if (depth > MAX_DEPTH || (visits += 1) > MAX_VISITS)
      throw new UnfinishedCheck();
    if (!isNode(node)) return node === true ? [{}] : [];
    if (!takesType(node, value)) return [];
    const inner = [
      ...('$ref' in node ? [resolveRef(schema, node['$ref'])] : []),
      ...((node['allOf'] ?? []) as unknown[]),
      ...(['anyOf', 'oneOf'] as const).flatMap((keyword) => {
        const branches = node[keyword];
        if (!Array.isArray(branches)) return [];
        const possible = branches.filter((branch) =>
          canBe(schema, branch, value)
        );
        // None: the check of the config itself says what is wrong.
        return possible.length > 0 ? possible : [true];
      }),
    ];
    return [
      ...(inner.length === 0 || saysWhatItHolds(node) ? [node] : []),
      ...inner.flatMap((part) => partsFor(part, value, depth + 1)),
    ];
  };

  const walk = (
    nodes: ReadonlySet<unknown>,
    value: unknown,
    path: readonly string[],
    depth: number
  ): void => {
    if (typeof value !== 'object' || value === null) return;
    const all = new Set(
      [...nodes].flatMap((node) => partsFor(node, value, depth))
    );
    const parts = [...all].filter(saysWhatItHolds);
    // A part that only constrains, such as a `required`, opens nothing.
    if (parts.length === 0 || [...all].some(takesAnything)) return;
    if (Array.isArray(value)) {
      value.forEach((item: unknown, index) => {
        const taking = parts.map((part) => {
          const prefix = (part['prefixItems'] ?? []) as unknown[];
          return index < prefix.length
            ? prefix[index]
            : (part['items'] ?? true);
        });
        walk(new Set(taking), item, [...path, String(index)], depth + 1);
      });
      return;
    }
    for (const [name, item] of Object.entries(value)) {
      const named = parts.flatMap(({ properties }) =>
        isNode(properties) && Object.hasOwn(properties, name)
          ? [properties[name]]
          : []
      );
      const rest = parts.flatMap(({ properties, additionalProperties }) =>
        (isNode(properties) && Object.hasOwn(properties, name)) ||
        additionalProperties === undefined ||
        additionalProperties === false
          ? []
          : [additionalProperties]
      );
      if (named.length + rest.length === 0) {
        issues.add(`${path.join('.') || '(root)'}: unrecognized_keys`);
      } else {
        const at = named.length > 0 ? name : '*';
        walk(new Set([...named, ...rest]), item, [...path, at], depth + 1);
      }
    }
  };

  try {
    walk(new Set([schema]), config, [], 0);
    return [...issues];
  } catch (error) {
    if (!(error instanceof UnfinishedCheck)) throw error;
    return ['(root): too_big'];
  }
}

/**
 * Whether `value`, an object or a list, can be of the union branch `branch`
 * by its type and the constants of its members alone: `false` only for a
 * branch that never takes it.
 */
function canBe(root: SchemaNode, branch: unknown, value: object): boolean {
  let node = branch;
  for (let hops = 0; isNode(node) && '$ref' in node; hops += 1) {
    if (hops > MAX_DEPTH) return true;
    node = resolveRef(root, node['$ref']);
  }
  if (!isNode(node)) return node === true;
  if (!takesType(node, value)) return false;
  const { properties, required } = node;
  if (!isNode(properties) || !isNode(value)) return true;
  return Object.entries(properties).every(([name, part]) => {
    const allowed = !isNode(part)
      ? undefined
      : 'const' in part
        ? [part['const']]
        : part['enum'];
    if (!Array.isArray(allowed)) return true;
    return Object.hasOwn(value, name)
      ? allowed.some((item) => isDeepStrictEqual(value[name], item))
      : !Array.isArray(required) || !required.includes(name);
  });
}

/**
 * A copy of `config` with the `default` of each named member it leaves out,
 * as the plugin's own schema fills them in when it parses the config: what
 * the admin side reads a preset's `clientAssertions` against. In a union, the
 * members of the first branch that takes the config are filled in.
 *
 * @param config a config without {@link configJsonSchemaIssues}
 * @experimental
 */
export function configWithSchemaDefaults(
  schema: SchemaNode,
  config: unknown
): unknown {
  /** The default of a member left out: its own, or of the part that takes no value. */
  const defaultOf = (node: unknown, depth: number): unknown => {
    if (!isNode(node) || depth > MAX_DEPTH) return undefined;
    if ('default' in node) return node['default'];
    const parts = [
      ...('$ref' in node ? [resolveRef(schema, node['$ref'])] : []),
      ...(['allOf', 'anyOf', 'oneOf'] as const).flatMap(
        (keyword) => (node[keyword] ?? []) as unknown[]
      ),
    ];
    for (const part of parts) {
      const found = defaultOf(part, depth + 1);
      if (found !== undefined) return found;
    }
    return undefined;
  };
  const fill = (node: unknown, value: unknown, depth: number): unknown => {
    if (!isNode(node) || !isNode(value) || depth > MAX_DEPTH) return value;
    let filled: SchemaNode = value;
    const parts = [
      ...('$ref' in node ? [resolveRef(schema, node['$ref'])] : []),
      ...((node['allOf'] ?? []) as unknown[]),
      ...(['anyOf', 'oneOf'] as const).flatMap((keyword) => {
        const branches = (node[keyword] ?? []) as unknown[];
        const taken = branches.find(
          (branch) => issuesOf(schema, branch, value).length === 0
        );
        return taken === undefined ? [] : [taken];
      }),
    ];
    for (const part of parts)
      filled = fill(part, filled, depth + 1) as SchemaNode;
    const properties = node['properties'];
    if (!isNode(properties)) return filled;
    const entries = new Map(Object.entries(filled));
    for (const [name, member] of Object.entries(properties)) {
      const value = entries.has(name)
        ? entries.get(name)
        : defaultOf(member, 0);
      // A default is filled in too: an object's may leave its own members out.
      if (value !== undefined)
        entries.set(name, fill(member, value, depth + 1));
    }
    return Object.fromEntries(entries);
  };
  return fill(schema, config, 0);
}

function limit(node: SchemaNode, keyword: string, otherwise: number): number {
  const value = node[keyword];
  return typeof value === 'number' ? value : otherwise;
}

/** Whether `value` is a multiple of `step`, within the rounding of a division. */
function isMultipleOf(value: number, step: number): boolean {
  const quotient = value / step;
  return (
    Math.abs(quotient - Math.round(quotient)) <=
    2 * Number.EPSILON * Math.max(1, Math.abs(quotient))
  );
}

/** Whether `value` holds every constant member of an object branch that has one. */
function namesBranch(
  root: SchemaNode,
  branch: unknown,
  value: unknown
): boolean {
  const target =
    isNode(branch) && '$ref' in branch
      ? resolveRef(root, branch['$ref'])
      : branch;
  if (!isNode(target) || !isNode(target['properties']) || !isNode(value))
    return false;
  const constants = Object.entries(target['properties']).filter(
    (entry): entry is [string, SchemaNode] =>
      isNode(entry[1]) && 'const' in entry[1]
  );
  return (
    constants.length > 0 &&
    constants.every(
      ([name, part]) =>
        Object.hasOwn(value, name) &&
        isDeepStrictEqual(value[name], part['const'])
    )
  );
}
