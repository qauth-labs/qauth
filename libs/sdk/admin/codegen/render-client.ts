/**
 * Generate the typed admin API client of `@qauth-labs/admin` from the admin
 * API's published OpenAPI document (#669, ADR-018 §6). The output is two
 * modules: `src/generated/admin-types.ts`, one type per component schema; and
 * `src/generated/admin-api.ts`, one entry per operation in the
 * `AdminOperations` interface and the `OPERATIONS` table, and one function per
 * operation, grouped by its `operationId` (`realms.imports.apply` is
 * `admin.realms.imports.apply`). No type of the API is written by hand;
 * `src/lib/` holds the request code, the authentication, the errors and the
 * approval wait.
 *
 * The generator reads the JSON Schema the admin document uses, and refuses
 * anything else, so a construct it cannot type fails the generation instead
 * of turning into a wider type than the document says:
 *
 * - `$ref` to `#/components/schemas/*`, `const`, `enum`, `x-extensible-enum`
 *   (a union of the known values and any other string), `anyOf` (a union);
 * - `type` `object` with `properties`, `required` and `additionalProperties`
 *   (an index signature), `array` with `items`, `string`, `integer`,
 *   `number`, `boolean`, `null`, and a list of types with `null`
 *   (`['string', 'null']`, a nullable value);
 * - a schema with no type keyword at all (`{}`, or a description alone),
 *   which accepts any JSON value, as `unknown`.
 *
 * Annotations and validation keywords (`pattern`, `maxLength`, `format`,
 * `propertyNames`, …) carry no type and are left to the server; the
 * descriptions become doc comments.
 *
 * The account API's client (`libs/shared/account-client`) has a generator of
 * its own: an SDK imports no workspace project, and the admin document uses
 * constructs the account document does not (`anyOf`, untyped values, array
 * query parameters, security operations).
 *
 * Pure and deterministic: the script formats the output with Oxfmt, and the
 * drift test does the same.
 */

type Schema = { readonly [keyword: string]: unknown };

/** Keywords that only constrain or describe a value; they do not change its TypeScript type. */
const NON_TYPE_KEYWORDS = new Set([
  'description',
  'title',
  'default',
  'examples',
  'deprecated',
  'pattern',
  'format',
  // How a string carries bytes (base64, #695): the value is still a string.
  'contentEncoding',
  'contentMediaType',
  'minLength',
  'maxLength',
  'minimum',
  'maximum',
  'exclusiveMinimum',
  'exclusiveMaximum',
  'multipleOf',
  'minItems',
  'maxItems',
  'uniqueItems',
  'minProperties',
  'maxProperties',
  'propertyNames',
  'writeOnly',
  'readOnly',
]);

const TYPE_KEYWORDS = new Set([
  '$ref',
  'const',
  'enum',
  'x-extensible-enum',
  'type',
  'properties',
  'required',
  'additionalProperties',
  'items',
  'anyOf',
]);

const SCHEMA_REF = '#/components/schemas/';

/** The components the module being rendered refers to, which it imports. */
let referenced: Set<string> | undefined;

/** A TypeScript identifier for a component: already PascalCase in the document. */
function typeName(ref: string): string {
  if (!ref.startsWith(SCHEMA_REF))
    throw new Error(`unsupported reference ${ref}`);
  const name = ref.slice(SCHEMA_REF.length);
  if (!/^[A-Z][A-Za-z0-9]*$/.test(name))
    throw new Error(`not a type name: ${name}`);
  referenced?.add(name);
  return name;
}

const literal = (value: unknown): string => {
  if (typeof value === 'string')
    return `'${value.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
  if (typeof value === 'number' || typeof value === 'boolean')
    return String(value);
  throw new Error(`unsupported literal ${JSON.stringify(value)}`);
};

/** A property key: bare when it is an identifier, quoted otherwise. */
const key = (name: string) =>
  /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name) ? name : literal(name);

/** The text of a doc comment: its first paragraph, on one line, unable to close the comment. */
const commentText = (description: string) =>
  (description.split('\n\n')[0] ?? '')
    .replace(/\*\//g, '*\\/')
    .replace(/\s*\n\s*/g, ' ')
    .trim();

/** A doc comment for `description` (its first paragraph), or nothing. */
function docComment(description: unknown, indent = ''): string {
  if (typeof description !== 'string' || description.trim() === '') return '';
  return `${indent}/** ${commentText(description)} */\n`;
}

function assertKnownKeywords(schema: Schema, at: string): void {
  for (const keyword of Object.keys(schema)) {
    if (!TYPE_KEYWORDS.has(keyword) && !NON_TYPE_KEYWORDS.has(keyword)) {
      throw new Error(
        `${at}: the generator does not know the keyword ${keyword}`
      );
    }
  }
}

/** Whether `schema` has no type keyword: it accepts any JSON value. */
const isAnyValue = (schema: Schema) =>
  Object.keys(schema).every((k) => NON_TYPE_KEYWORDS.has(k));

/** The TypeScript type of one JSON Schema `type` value. */
function primitiveType(schema: Schema, type: unknown, at: string): string {
  switch (type) {
    case 'string':
      return 'string';
    case 'integer':
    case 'number':
      return 'number';
    case 'boolean':
      return 'boolean';
    case 'null':
      return 'null';
    case 'array': {
      const items = schema['items'];
      if (typeof items !== 'object' || items === null || Array.isArray(items)) {
        throw new Error(`${at}: an array needs items`);
      }
      const item = typeOf(items as Schema, `${at}.items`);
      return /^[A-Za-z0-9_]+$/.test(item) ? `${item}[]` : `Array<${item}>`;
    }
    case 'object':
      return objectType(schema, at, '');
    default:
      throw new Error(
        `${at}: the generator cannot type ${JSON.stringify(schema)}`
      );
  }
}

/** The TypeScript type of `schema`. */
export function typeOf(schema: Schema, at: string): string {
  if (typeof schema !== 'object' || schema === null || Array.isArray(schema)) {
    throw new Error(`${at}: not a schema`);
  }
  assertKnownKeywords(schema, at);
  if (isAnyValue(schema)) return 'unknown';
  if (typeof schema['$ref'] === 'string') return typeName(schema['$ref']);
  if ('const' in schema) return literal(schema['const']);
  if (Array.isArray(schema['enum']))
    return schema['enum'].map(literal).join(' | ');
  if (Array.isArray(schema['x-extensible-enum'])) {
    return `${schema['x-extensible-enum'].map(literal).join(' | ')} | (string & {})`;
  }
  const anyOf = schema['anyOf'];
  if (anyOf !== undefined) {
    if (!Array.isArray(anyOf) || anyOf.length === 0)
      throw new Error(`${at}: anyOf needs members`);
    if (schema['type'] !== undefined)
      throw new Error(`${at}: anyOf beside type is not read`);
    const members = anyOf.map((member, index) =>
      typeOf(member as Schema, `${at}.anyOf[${index}]`)
    );
    return [...new Set(members)].join(' | ');
  }
  const type = schema['type'];
  if (Array.isArray(type)) {
    if (
      type.length !== 2 ||
      type[1] !== 'null' ||
      typeof type[0] !== 'string'
    ) {
      throw new Error(`${at}: a list of types is read only as [type, 'null']`);
    }
    return `${primitiveType(schema, type[0], at)} | null`;
  }
  return primitiveType(schema, type, at);
}

/** An object type literal. */
function objectType(schema: Schema, at: string, indent: string): string {
  const properties = (schema['properties'] ?? {}) as Record<string, Schema>;
  const required = new Set((schema['required'] ?? []) as string[]);
  const additional = schema['additionalProperties'];
  const lines: string[] = [];
  for (const [name, property] of Object.entries(properties)) {
    lines.push(
      `${docComment(property['description'], `${indent}  `)}${indent}  ${key(name)}${
        required.has(name) ? '' : '?'
      }: ${typeOf(property, `${at}.${name}`)};`
    );
  }
  if (typeof additional === 'object' && additional !== null) {
    const valueType = typeOf(additional as Schema, `${at}[key]`);
    if (lines.length > 0 && valueType !== 'unknown') {
      // An index signature must admit every declared member's type.
      throw new Error(
        `${at}: named members beside a typed additionalProperties are not read`
      );
    }
    lines.push(`${indent}  [key: string]: ${valueType};`);
  } else if (
    additional !== undefined &&
    additional !== false &&
    additional !== true
  ) {
    throw new Error(`${at}: additionalProperties is a schema or a boolean`);
  }
  if (lines.length === 0) return 'Record<string, never>';
  return `{\n${lines.join('\n')}\n${indent}}`;
}

/** One exported declaration per component schema, in the document's order. */
function componentDeclarations(schemas: Record<string, Schema>): string[] {
  return Object.entries(schemas).map(([name, schema]) => {
    const at = `components.schemas.${name}`;
    typeName(`${SCHEMA_REF}${name}`);
    const comment = docComment(schema['description']);
    const isPlainObject =
      schema['type'] === 'object' &&
      schema['anyOf'] === undefined &&
      Object.keys((schema['properties'] ?? {}) as object).length > 0;
    return isPlainObject
      ? `${comment}export interface ${name} ${objectType(schema, at, '')}`
      : `${comment}export type ${name} = ${typeOf(schema, at)};`;
  });
}

interface Parameter {
  readonly in: string;
  readonly name: string;
  readonly required?: boolean;
  readonly schema: Schema;
}

interface OperationObject {
  readonly operationId: string;
  readonly summary?: string;
  readonly deprecated?: boolean;
  readonly parameters?: readonly Parameter[];
  readonly requestBody?: {
    readonly required?: boolean;
    readonly content: Record<string, { readonly schema: Schema }>;
  };
  readonly responses: Record<
    string,
    { readonly content?: Record<string, { schema: Schema }> }
  >;
  readonly 'x-qauth-class'?: string;
}

interface OperationEntry {
  readonly id: string;
  readonly method: string;
  readonly path: string;
  readonly operation: OperationObject;
}

const HTTP_METHODS = new Set(['get', 'put', 'post', 'delete', 'patch']);

/** Every operation of the document, in its order. */
export function operationsOf(document: Schema): OperationEntry[] {
  const entries: OperationEntry[] = [];
  const seen = new Set<string>();
  const paths = document['paths'] as Record<
    string,
    Record<string, OperationObject>
  >;
  for (const [path, item] of Object.entries(paths)) {
    for (const [method, operation] of Object.entries(item)) {
      if (!HTTP_METHODS.has(method))
        throw new Error(`${path}: the generator does not read ${method}`);
      const id = operation.operationId;
      if (
        typeof id !== 'string' ||
        !/^[a-z][a-zA-Z0-9]*(?:\.[a-z][a-zA-Z0-9]*)+$/.test(id)
      ) {
        throw new Error(
          `${method.toUpperCase()} ${path}: not an operation id: ${String(id)}`
        );
      }
      if (seen.has(id)) throw new Error(`${id}: two operations share the id`);
      seen.add(id);
      entries.push({ id, method: method.toUpperCase(), path, operation });
    }
  }
  return entries;
}

const parametersIn = (operation: OperationObject, location: string) =>
  (operation.parameters ?? []).filter((parameter) => parameter.in === location);

/** The one media type of the request body, if any. */
function bodyMedia(entry: OperationEntry) {
  const content = entry.operation.requestBody?.content;
  if (content === undefined) return undefined;
  const media = Object.entries(content);
  if (media.length !== 1)
    throw new Error(`${entry.id}: a request body has one media type`);
  const [[mediaType, { schema }]] = media as [[string, { schema: Schema }]];
  if (!/^application\/(?:[a-z0-9.+-]+\+)?json$/.test(mediaType)) {
    throw new Error(`${entry.id}: the request body is not JSON (${mediaType})`);
  }
  return {
    mediaType,
    schema,
    required: entry.operation.requestBody?.required === true,
  };
}

/** A member of the request object: the parameters of one location, or the body. */
function parameterMember(
  id: string,
  name: string,
  parameters: Parameter[]
): string | undefined {
  if (parameters.length === 0) return undefined;
  const fields = parameters.map(
    (parameter) =>
      `${key(parameter.name)}${parameter.required ? '' : '?'}: ${typeOf(parameter.schema, `${id}.${parameter.name}`)}`
  );
  const optional = parameters.every((parameter) => !parameter.required);
  return `${name}${optional ? '?' : ''}: { ${fields.join('; ')} }`;
}

/** The request type of an operation: its path, query and header parameters and its body. */
function requestType(entry: OperationEntry): string {
  const { id, operation } = entry;
  const body = bodyMedia(entry);
  if (
    !parametersIn(operation, 'path').some(
      (parameter) => parameter.name === 'realmId'
    )
  ) {
    // Every admin path names the realm it acts on; an approval is filed in it.
    throw new Error(`${id}: an admin operation names its realm in the path`);
  }
  const members = [
    parameterMember(id, 'path', parametersIn(operation, 'path')),
    parameterMember(id, 'query', parametersIn(operation, 'query')),
    parameterMember(id, 'headers', parametersIn(operation, 'header')),
    body === undefined
      ? undefined
      : `body${body.required ? '' : '?'}: ${typeOf(body.schema, `${id}.requestBody`)}`,
  ].filter((member): member is string => member !== undefined);
  return `{ ${members.join('; ')} }`;
}

/** The statuses of a successful answer: 2xx. */
const successStatuses = (entry: OperationEntry) =>
  Object.keys(entry.operation.responses).filter((status) =>
    /^2\d\d$/.test(status)
  );

/** The type of a successful answer's body: a union over the 2xx statuses, `undefined` when one has none. */
function dataType(entry: OperationEntry): string {
  const { id, operation } = entry;
  const statuses = successStatuses(entry);
  if (statuses.length === 0)
    throw new Error(`${id}: no successful answer is declared`);
  const types = statuses.flatMap((status) => {
    const media = Object.entries(operation.responses[status]?.content ?? {});
    if (media.length === 0) return ['undefined'];
    return media.map(([mediaType, { schema }]) => {
      if (!/^application\/(?:[a-z0-9.+-]+\+)?json$/.test(mediaType)) {
        throw new Error(
          `${id}.${status}: the answer is not JSON (${mediaType})`
        );
      }
      return typeOf(schema, `${id}.${status}`);
    });
  });
  return [...new Set(types)].join(' | ');
}

const isSecurity = (entry: OperationEntry) =>
  entry.operation['x-qauth-class'] === 'security';

/**
 * Whether `entry` answers a stream's page: an object whose `nextCursor` is
 * required and never `null`, so its pages have no last one (`events.list`).
 * Every other list's last page names a `null` cursor.
 */
export function isStream(
  entry: OperationEntry,
  components: Record<string, Schema>
): boolean {
  return Object.values(entry.operation.responses['200']?.content ?? {}).some(
    ({ schema }) => {
      const ref = schema['$ref'];
      const page =
        typeof ref === 'string' && ref.startsWith(SCHEMA_REF)
          ? components[ref.slice(SCHEMA_REF.length)]
          : schema;
      const required = page?.['required'];
      const cursor = (
        page?.['properties'] as Record<string, Schema> | undefined
      )?.['nextCursor'];
      return (
        cursor !== undefined &&
        Array.isArray(required) &&
        required.includes('nextCursor') &&
        cursor['type'] === 'string'
      );
    }
  );
}

function operationType(entry: OperationEntry): string {
  const { id, operation } = entry;
  return [
    `${docComment(operation.summary, '  ')}  ${literal(id)}: {`,
    `    request: ${requestType(entry)};`,
    `    data: ${dataType(entry)};`,
    `    security: ${isSecurity(entry)};`,
    `  };`,
  ].join('\n');
}

/** The pattern of each path parameter that has one in the document. */
function pathPatterns(entry: OperationEntry): string {
  const entries = parametersIn(entry.operation, 'path').flatMap((parameter) => {
    const pattern = parameter.schema['pattern'];
    return typeof pattern === 'string'
      ? [`${key(parameter.name)}: ${literal(pattern)}`]
      : [];
  });
  return `{ ${entries.join(', ')} }`;
}

const names = (parameters: Parameter[]) =>
  `[${parameters.map((parameter) => literal(parameter.name)).join(', ')}]`;

function operationInfo(entry: OperationEntry): string {
  const { id, method, path, operation } = entry;
  const body = bodyMedia(entry);
  const success = successStatuses(entry);
  const empty = success.filter(
    (status) => operation.responses[status]?.content === undefined
  );
  return `  ${literal(id)}: { method: ${literal(method)}, path: ${literal(path)}, pathParameters: ${names(
    parametersIn(operation, 'path')
  )}, pathPatterns: ${pathPatterns(entry)}, query: ${names(parametersIn(operation, 'query'))}, headers: ${names(
    parametersIn(operation, 'header')
  )}, bodyMediaType: ${body === undefined ? 'undefined' : literal(body.mediaType)}, security: ${isSecurity(
    entry
  )}, deprecated: ${operation.deprecated === true}, success: [${success.join(', ')}], empty: [${empty.join(', ')}] },`;
}

/** A tree of the operations by the segments of their ids: a leaf is an operation. */
type Tree = { [segment: string]: Tree | OperationEntry };

const isEntry = (node: Tree | OperationEntry): node is OperationEntry =>
  typeof (node as OperationEntry).id === 'string' &&
  typeof (node as OperationEntry).operation === 'object';

/** The client's own members, beside the groups of operations: no operation may take their names. */
const CLIENT_MEMBERS = new Set(['call', 'waitForApproval']);

/** The operations grouped by their ids' segments; refuses an id that is also a group. */
export function operationTree(entries: readonly OperationEntry[]): Tree {
  const root: Tree = {};
  for (const entry of entries) {
    const segments = entry.id.split('.');
    if (CLIENT_MEMBERS.has(segments[0] as string)) {
      throw new Error(
        `${entry.id}: ${segments[0]} is a member of the client itself`
      );
    }
    let node = root;
    for (const segment of segments.slice(0, -1)) {
      const next = node[segment];
      if (next !== undefined && isEntry(next)) {
        throw new Error(`${entry.id}: ${next.id} is an operation and a group`);
      }
      node = (node[segment] ??= {}) as Tree;
    }
    const leaf = segments.at(-1) as string;
    if (node[leaf] !== undefined)
      throw new Error(`${entry.id}: the name is an operation and a group`);
    node[leaf] = entry;
  }
  return root;
}

function methodComment(entry: OperationEntry, indent: string): string {
  const { id, operation } = entry;
  const lines = [
    `${operation.summary ? commentText(operation.summary) : id}: \`${id}\`.`,
  ];
  if (isSecurity(entry)) {
    lines.push(
      'A security operation: when the API answers that it waits for a human approval, the call resolves to a `pendingApproval` result.'
    );
  }
  if (operation.deprecated === true)
    lines.push('@deprecated The API deprecates this operation.');
  return `${indent}/**\n${lines.map((line) => `${indent} * ${line}`).join(`\n${indent} *\n`)}\n${indent} */\n`;
}

function renderTree(tree: Tree, indent: string): string {
  return Object.entries(tree)
    .map(([segment, node]) => {
      if (isEntry(node)) {
        const init = isSecurity(node) ? 'SecurityCallInit' : 'CallInit';
        return `${methodComment(node, indent)}${indent}${key(segment)}: (request: AdminOperations[${literal(
          node.id
        )}]['request'], init?: ${init}) => call(${literal(node.id)}, request, init),`;
      }
      return `${indent}${key(segment)}: {\n${renderTree(node, `${indent}  `)}\n${indent}},`;
    })
    .join('\n');
}

/** The paths of the two generated modules, relative to the repository root. */
export interface GeneratedPaths {
  /** One type per component schema. */
  readonly types: string;
  /** The operations: their types, their table and their functions. */
  readonly operations: string;
}

const header = (
  info: { title: string; version: string },
  source: string,
  what: string
) => `/**
 * ${what} of the ${info.title} ${info.version}, generated from
 * \`${source}\` by
 * \`pnpm exec nx run admin:generate\`. Do not edit it by hand: the tests fail
 * while it differs from what the generator writes.
 */`;

/** The two generated modules, before Oxfmt: the component types, and the operations. */
export function renderClient(
  document: Schema,
  source: string
): { readonly types: string; readonly operations: string } {
  const info = document['info'] as { title: string; version: string };
  const components = (
    document['components'] as { schemas: Record<string, Schema> }
  ).schemas;
  const operations = operationsOf(document);

  const types = `${[
    header(info, source, 'The types'),
    ...componentDeclarations(components),
  ].join('\n\n')}\n`;

  referenced = new Set();
  const body = [
    `/** The version of the admin API this client was generated for: its path is \`/admin/${info.version}\`. */
export const ADMIN_API_VERSION = ${literal(info.version)};`,
    `/** Every operation: its request (path, query and header parameters, body), the body of a successful answer, and whether it is a security operation. */
export interface AdminOperations {
${operations.map(operationType).join('\n')}
}`,
    `/** What each operation needs, from the document: its method and path, its parameters, the body's media type, and its successful statuses. */
export const OPERATIONS = {
${operations.map(operationInfo).join('\n')}
} as const;`,
    `/** The list operations whose pages are a stream's: their \`nextCursor\` is never \`null\`, so their pages have no last one. */
export const STREAM_OPERATIONS = [${operations
      .filter((entry) => isStream(entry, components))
      .map((entry) => literal(entry.id))
      .join(', ')}] as const;`,
    `/** One function per operation, grouped by the segments of its id. */
export function operationFunctions(call: OperationCaller) {
  return {
${renderTree(operationTree(operations), '    ')}
  };
}`,
    `/** The operations, grouped by the segments of their ids. */
export type AdminOperationFunctions = ReturnType<typeof operationFunctions>;`,
  ];
  // In the order the import sorting rule keeps (simple-import-sort's collation).
  const used = [...referenced].sort(
    new Intl.Collator('en', { sensitivity: 'base', numeric: true }).compare
  );
  referenced = undefined;
  const operationsModule = [
    header(info, source, 'The operations'),
    [
      `import type { CallInit, OperationCaller, SecurityCallInit } from '../lib/types.js';`,
      ...(used.length === 0
        ? []
        : [`import type { ${used.join(', ')} } from './admin-types.js';`]),
    ].join('\n'),
    ...body,
  ];
  return { types, operations: `${operationsModule.join('\n\n')}\n` };
}
