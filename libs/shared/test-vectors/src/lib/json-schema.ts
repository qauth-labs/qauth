import { z } from 'zod';

import { SDK_CLAIMS_SCHEMA_ID, sdkClaimsShapeSchema } from './claims';
import { VECTOR_SCHEMA_ID, vectorFileShapeSchema } from './format';

/** Where the published JSON Schema lives, from the repository root. */
export const VECTOR_JSON_SCHEMA_PATH = 'test-vectors/schema/vector-file.schema.json';

/** Where the published JSON Schema of an SDK's claims file lives, from the repository root. */
export const SDK_CLAIMS_JSON_SCHEMA_PATH = 'test-vectors/schema/sdk-claims.schema.json';

/** The command that writes both. */
export const SCHEMA_EXPORT_COMMAND =
  'pnpm exec nx run shared-test-vectors:schema-export --skip-nx-cache';

type JsonObject = Record<string, unknown>;

/**
 * The JSON Schema (draft 2020-12) of a vector file, generated from the Zod
 * schema. Objects stay closed (`additionalProperties: false`): a reader
 * rejects a member it does not know, and a new member needs a new format
 * version. `$id` names the format version and is not a URL to fetch.
 */
export function vectorFileJsonSchema(): JsonObject {
  return publishedSchema(vectorFileShapeSchema, VECTOR_SCHEMA_ID);
}

/**
 * The JSON Schema (draft 2020-12) of an SDK's claims file
 * (`vectors/claims.json`), generated the same way.
 */
export function sdkClaimsJsonSchema(): JsonObject {
  return publishedSchema(sdkClaimsShapeSchema, SDK_CLAIMS_SCHEMA_ID);
}

function publishedSchema(schema: z.ZodType, formatId: string): JsonObject {
  const { $schema, title, description, ...rest } = z.toJSONSchema(schema, {
    target: 'draft-2020-12',
    unrepresentable: 'throw',
  }) as JsonObject;
  return {
    $schema,
    $id: `urn:qauth:schema:${formatId}`,
    title,
    description,
    ...rest,
  };
}

/** The file's content, as the export script writes it and the test compares it. */
export function vectorFileJsonSchemaText(): string {
  return `${JSON.stringify(vectorFileJsonSchema(), null, 2)}\n`;
}

/** The claims schema's file content, as the export script writes it. */
export function sdkClaimsJsonSchemaText(): string {
  return `${JSON.stringify(sdkClaimsJsonSchema(), null, 2)}\n`;
}
