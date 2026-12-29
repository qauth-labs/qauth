/**
 * Write the typed admin API client from the published admin document (#669).
 * Run through `pnpm exec nx run admin:generate` after the admin document
 * changes (`pnpm exec nx run auth-server:openapi-export` writes it). The
 * output goes through Oxfmt, so the formatter never rewrites it; the drift
 * test formats the same way. This script is the generator's only I/O, and
 * nothing imports it.
 */
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { DOCUMENT_PATH, GENERATED } from './paths.js';
import { renderClient } from './render-client.js';

const repoRoot = fileURLToPath(new URL('../../../../', import.meta.url));
const document = JSON.parse(
  readFileSync(join(repoRoot, DOCUMENT_PATH), 'utf8')
);

const rendered = renderClient(document, DOCUMENT_PATH);
writeFileSync(join(repoRoot, GENERATED.types), rendered.types);
writeFileSync(join(repoRoot, GENERATED.operations), rendered.operations);
execFileSync('pnpm', ['exec', 'oxfmt', GENERATED.types, GENERATED.operations], {
  cwd: repoRoot,
  stdio: 'inherit',
});
console.log(`admin: wrote ${GENERATED.types} and ${GENERATED.operations}`);
