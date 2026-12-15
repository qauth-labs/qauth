import type { GeneratedPaths } from './render-client.js';

/** The published document the client is generated from, relative to the repository root. */
export const DOCUMENT_PATH = 'apps/docs-site/public/openapi-admin.json';

/** The generated modules, relative to the repository root. */
export const GENERATED: GeneratedPaths = {
  types: 'libs/sdk/admin/src/generated/admin-types.ts',
  operations: 'libs/sdk/admin/src/generated/admin-api.ts',
};
