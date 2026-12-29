/**
 * What the effect stub can answer: the actions of a domain graph that have a route, read from the
 * OpenAPI document delurio writes of the domain (`delurio openapi`), so the stub knows nothing of
 * the graphs' format.
 */
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';

import { z } from 'zod';

interface Schema {
  readonly $ref?: string | undefined;
  readonly enum?: readonly unknown[] | undefined;
  readonly examples?: readonly unknown[] | undefined;
  readonly properties?: Readonly<Record<string, Schema>> | undefined;
  readonly items?: Schema | undefined;
}

const schemaSchema: z.ZodType<Schema> = z.lazy(() =>
  z.looseObject({
    $ref: z.string().optional(),
    enum: z.array(z.unknown()).optional(),
    examples: z.array(z.unknown()).optional(),
    properties: z.record(z.string(), schemaSchema).optional(),
    items: schemaSchema.optional(),
  })
);

const contentSchema = z.record(
  z.string(),
  z.looseObject({ schema: schemaSchema })
);

const documentSchema = z.looseObject({
  paths: z.record(
    z.string(),
    z.record(
      z.string(),
      z.looseObject({
        operationId: z.string(),
        responses: z.record(
          z.string(),
          z.looseObject({ content: contentSchema.optional() })
        ),
      })
    )
  ),
  components: z
    .looseObject({ schemas: z.record(z.string(), schemaSchema).default({}) })
    .default({ schemas: {} }),
});

type Document = z.infer<typeof documentSchema>;

/** What an action answers when it succeeds. `body` is left out where it answers none. */
export interface Success {
  readonly status: number;
  readonly body?: unknown;
}

export interface Operation {
  /** The action's name in the domain, such as `Consent.revoke`. */
  readonly id: string;
  readonly method: string;
  readonly path: string;
  /** Its answer: the example of the entity it returns. Undefined when the domain has no example of it. */
  readonly success: Success | undefined;
  /** The status of each way it refuses, by the refusal's code. */
  readonly refusals: ReadonlyMap<string, number>;
}

export interface Domain {
  readonly operations: readonly Operation[];
  /** The first example of each entity that has one. */
  readonly examples: Readonly<Record<string, unknown>>;
}

const SCHEMA_REF = '#/components/schemas/';

/** The value a schema's own examples give; a list of one, or an object, where only its parts have them. */
function exampleOf(
  schema: Schema,
  entities: Readonly<Record<string, Schema>>
): unknown {
  if (schema.$ref !== undefined) {
    return entities[schema.$ref.slice(SCHEMA_REF.length)]?.examples?.[0];
  }
  if (schema.examples !== undefined) return schema.examples[0];
  if (schema.items !== undefined) {
    const item = exampleOf(schema.items, entities);
    return item === undefined ? undefined : [item];
  }
  if (schema.properties === undefined) return undefined;
  const members = Object.entries(schema.properties).map(
    ([name, member]) => [name, exampleOf(member, entities)] as const
  );
  return members.some(([, value]) => value === undefined)
    ? undefined
    : Object.fromEntries(members);
}

function operationOf(
  path: string,
  method: string,
  operation: Document['paths'][string][string],
  entities: Readonly<Record<string, Schema>>
): Operation {
  const refusals = new Map<string, number>();
  let success: Success | undefined;
  for (const [status, { content }] of Object.entries(operation.responses)) {
    const answer = Number(status);
    const body = Object.values(content ?? {})[0]?.schema;
    if (answer >= 400) {
      // delurio lists the codes of a status as the values of the problem document's `type`.
      const codes = body?.properties?.['type']?.enum ?? [];
      for (const code of codes) refusals.set(String(code), answer);
    } else if (answer < 400) {
      const example =
        body === undefined ? undefined : exampleOf(body, entities);
      if (body === undefined) success = { status: answer };
      else if (example !== undefined)
        success = { status: answer, body: example };
    }
  }
  return {
    id: operation.operationId,
    method: method.toUpperCase(),
    path,
    success,
    refusals,
  };
}

/** The actions and the examples of an OpenAPI document `delurio openapi` wrote. */
export function domainOf(document: unknown): Domain {
  const { paths, components } = documentSchema.parse(document);
  return {
    operations: Object.entries(paths).flatMap(([path, methods]) =>
      Object.entries(methods).map(([method, operation]) =>
        operationOf(path, method, operation, components.schemas)
      )
    ),
    examples: Object.fromEntries(
      Object.entries(components.schemas).flatMap(([name, { examples }]) =>
        examples?.[0] === undefined ? [] : [[name, examples[0]]]
      )
    ),
  };
}

/** Reads the domain graph in `folder` through the pinned delurio. */
export function readDomain(folder: string): Domain {
  const cli = join(
    dirname(
      createRequire(import.meta.url).resolve('@delurio/cli/package.json')
    ),
    'js/cli.js'
  );
  const run = spawnSync(process.execPath, [cli, 'openapi', folder], {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  if (run.status !== 0) {
    throw new Error(
      `delurio openapi ${folder} exited with ${run.status}: ${run.stderr}`
    );
  }
  return domainOf(JSON.parse(run.stdout));
}
