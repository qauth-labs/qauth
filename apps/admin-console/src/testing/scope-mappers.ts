import type { AdminSchemas } from '@qauth-labs/admin';

import { MAPPER_OPERATIONS } from '../server/mappers';
import type { ScopeView } from '../server/scopes';
import { OPERATOR_VIEW } from './operator-view';
import { securityOf } from './provider-page';

/**
 * TEST SUPPORT: a scope's page on its Mappers tab, as its loader answers it, for the page tests that walk the
 * tab and its preview (graphs/flows/admin/mappers and mapper-preview).
 */

const SCOPE_ID = 'f4000000-0000-4000-8000-000000000011';
const SCOPE = 'invoices:read';
/** The tab's address. */
export const SCOPE_MAPPERS_AT = `/scopes/${SCOPE_ID}?tab=mappers`;

const TIMES = {
  createdAt: '2026-11-01T08:00:00.000Z',
  updatedAt: '2026-11-01T08:00:00.000Z',
};

/** The claim a {@link scopeMapper} writes. */
export const claimOf = (name: string) => name.toLowerCase();

/** The scope's `index`th mapper, named `name`: it copies the account's department to the claim of that name. */
export const scopeMapper = (
  index: number,
  name: string
): AdminSchemas.AdminTokenMapper => ({
  id: `f6000000-0000-4000-8000-${String(index).padStart(12, '0')}`,
  client_id: null,
  scope: SCOPE,
  name,
  definition: {
    type: 'attribute',
    claim: [claimOf(name)],
    tokens: ['access_token'],
    attribute: 'department',
  },
  version: 4,
  ...TIMES,
});

/** The scope's page at `url`, over these mappers. */
export const scopeMappersView = (
  mappers: readonly AdminSchemas.AdminTokenMapper[],
  url: URL
): ScopeView => ({
  kind: 'shown',
  realm: OPERATOR_VIEW.selected,
  scope: {
    id: SCOPE_ID,
    scope: SCOPE,
    text: { en: 'Read your invoices' },
    sensitive: false,
    clients: 'any_client',
    system: false,
    version: 2,
    ...TIMES,
  },
  etag: '"scope-2"',
  done: null,
  tab: 'mappers',
  clients: null,
  mappers: {
    kind: 'shown',
    attachment: { scope: SCOPE },
    mappers,
    more: false,
    resources: [],
    fields: ['department', 'office'],
    done: url.searchParams.get('done') as 'mapper-created' | null,
    security: securityOf(MAPPER_OPERATIONS),
  },
  security: {},
});
