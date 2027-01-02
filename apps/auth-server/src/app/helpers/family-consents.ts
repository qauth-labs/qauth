import { rfc3339 } from '../api-conventions/time';
import type { FamilyConsent } from '../schemas/family-consents';
import { clientDisplay, type ClientDisplaySource } from './client-display';
import type { ConsentSummary } from './consent-management';

/**
 * Who a client is in a list of the account API, by the client display rules, from
 * the auth server's own records (`clientDisplay`, ADR-019 Decision 6, #915). The
 * same rules describe the client on the consent screen, so a list names a client
 * the way the screen did when the grant was given: what the server verified first,
 * the declared name only as declared. The URL that screen adds for a CIMD client
 * (#917) is the `client_id` beside this. No code goes anywhere from a list, so no
 * redirect URI is passed.
 */
export function listedClient(
  client: ClientDisplaySource
): FamilyConsent['client'] {
  const { kind, verifiedDomain, declaredName, newClient } =
    clientDisplay(client);
  return {
    kind,
    ...(verifiedDomain === undefined ? {} : { verifiedDomain }),
    ...(declaredName === undefined ? {} : { declaredName }),
    newClient,
  };
}

/**
 * The representation of one consent in the account API
 * (`routes/account/consents.ts`, #524): the grant, and who its client is
 * ({@link listedClient}).
 */
export function toFamilyConsent(row: ConsentSummary): FamilyConsent {
  return {
    id: row.id,
    client_id: row.clientClientId,
    client_name: row.clientName,
    scopes: row.scopes,
    grantedAt: rfc3339(row.grantedAt),
    client: listedClient({
      clientId: row.clientClientId,
      name: row.clientName,
      metadata: row.clientMetadata,
      dynamicRegisteredAt: row.clientDynamicRegisteredAt,
      createdAt: row.clientCreatedAt,
      provisionedByOperator: row.clientProvisionedByOperator,
      verifiedDomain: row.clientVerifiedDomain,
    }),
  };
}
