/**
 * Write `test-vectors/schema/vector-file.schema.json`, the schema of each
 * later format version beside it (`vector-file-1-rc.1.schema.json`, #1247), and
 * `test-vectors/schema/sdk-claims.schema.json` from the Zod schemas. Run
 * through `pnpm exec nx run shared-test-vectors:schema-export`; a test fails
 * when a committed file differs. The output is plain
 * `JSON.stringify`, which `.oxfmtrc.json` leaves alone. Nothing imports
 * this script.
 */
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';

import {
  PUBLISHED_VECTOR_SCHEMAS,
  SDK_CLAIMS_JSON_SCHEMA_PATH,
  sdkClaimsJsonSchemaText,
  vectorFileJsonSchemaText,
} from '../lib/json-schema';
import { findRepositoryRoot } from '../lib/validate';

const root = findRepositoryRoot();
for (const [path, text] of [
  ...PUBLISHED_VECTOR_SCHEMAS.map(
    ({ schemaId, path }) => [path, vectorFileJsonSchemaText(schemaId)] as const
  ),
  [SDK_CLAIMS_JSON_SCHEMA_PATH, sdkClaimsJsonSchemaText()] as const,
]) {
  writeFileSync(join(root, path), text);
  console.log(`shared-test-vectors: wrote ${path}`);
}
