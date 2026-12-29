import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { VECTOR_SCHEMA_ID, VECTOR_SCHEMA_ID_1_RC_1 } from './format';
import {
  PUBLISHED_VECTOR_SCHEMAS,
  SCHEMA_EXPORT_COMMAND,
  VECTOR_JSON_SCHEMA_PATH,
  vectorFileJsonSchema,
  vectorFileJsonSchemaText,
} from './json-schema';
import { findRepositoryRoot } from './validate';

describe('the published JSON Schema', () => {
  it(`is the committed ${VECTOR_JSON_SCHEMA_PATH} (regenerate with: ${SCHEMA_EXPORT_COMMAND})`, () => {
    const committed = readFileSync(
      join(findRepositoryRoot(), VECTOR_JSON_SCHEMA_PATH),
      'utf8'
    );
    expect(committed).toBe(vectorFileJsonSchemaText());
  });

  it.each(PUBLISHED_VECTOR_SCHEMAS)(
    `publishes $schemaId as the committed $path (regenerate with: ${SCHEMA_EXPORT_COMMAND})`,
    ({ schemaId, path }) => {
      const committed = readFileSync(join(findRepositoryRoot(), path), 'utf8');
      expect(committed).toBe(vectorFileJsonSchemaText(schemaId));
    }
  );

  it('publishes qauth-vectors/1-rc.1 with the members of 1-rc.0 and its own id (#1247)', () => {
    const { $id, title, properties, ...rest } = vectorFileJsonSchema(
      VECTOR_SCHEMA_ID_1_RC_1
    ) as {
      $id: string;
      title: string;
      properties: { schema: { const: string } };
    };
    const rc0 = vectorFileJsonSchema() as typeof rest & {
      properties: typeof properties;
    };
    expect($id).toBe('urn:qauth:schema:qauth-vectors/1-rc.1');
    expect(title).toBe('qauth-vectors/1-rc.1');
    expect(properties.schema.const).toBe('qauth-vectors/1-rc.1');
    expect(Object.keys(properties)).toEqual(Object.keys(rc0.properties));
    expect({ ...properties, schema: undefined }).toEqual({
      ...rc0.properties,
      schema: undefined,
    });
  });

  it('names the format version and closes both objects', () => {
    const schema = vectorFileJsonSchema() as {
      $id: string;
      title: string;
      additionalProperties: boolean;
      required: string[];
      properties: {
        schema: { const: string };
        cases: { items: { additionalProperties: boolean; required: string[] } };
      };
    };
    expect(schema.$id).toBe(`urn:qauth:schema:${VECTOR_SCHEMA_ID}`);
    expect(schema.title).toBe(VECTOR_SCHEMA_ID);
    expect(schema.properties.schema.const).toBe(VECTOR_SCHEMA_ID);
    expect(schema.required).toEqual([
      'schema',
      'id',
      'description',
      'source',
      'cases',
    ]);
    expect(schema.additionalProperties).toBe(false);
    expect(schema.properties.cases.items.required).toEqual([
      'id',
      'input',
      'expected',
    ]);
    expect(schema.properties.cases.items.additionalProperties).toBe(false);
  });
});
