import { rfc3339 } from '../api-conventions/time';
import type { FamilyConsent } from '../schemas/family-consents';
import { clientDisplay } from './client-display';
import type { ConsentSummary } from './consent-management';

/**
 * The representation of one consent in the account API
 * (`routes/account/consents.ts`, #524): the grant, and its client as the client
 * display rules say who it is, from the auth server's own records
 * (`clientDisplay`, ADR-019 Decision 6, #915). The same rules describe the
 * client on the consent screen, so a list of apps names a client the way the
 * screen did when the grant was given: what the server verified first, the
 * declared name only as declared. The URL that screen adds for a CIMD client
 * (#917) is this one's `client_id`. No code goes anywhere from a list, so no
 * redirect URI is passed.
 */
export function toFamilyConsent(row: ConsentSummary): FamilyConsent {
  const { kind, verifiedDomain, declaredName, newClient } = clientDisplay({
    clientId: row.clientClientId,
    name: row.clientName,
    metadata: row.clientMetadata,
    dynamicRegisteredAt: row.clientDynamicRegisteredAt,
    createdAt: row.clientCreatedAt,
    provisionedByOperator: row.clientProvisionedByOperator,
    verifiedDomain: row.clientVerifiedDomain,
  });
  return {
    id: row.id,
    client_id: row.clientClientId,
    client_name: row.clientName,
    scopes: row.scopes,
    grantedAt: rfc3339(row.grantedAt),
    client: {
      kind,
      ...(verifiedDomain === undefined ? {} : { verifiedDomain }),
      ...(declaredName === undefined ? {} : { declaredName }),
      newClient,
    },
  };
}
