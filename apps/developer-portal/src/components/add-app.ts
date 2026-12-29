// Types alone: the auth server's integration suite loads this file by its path,
// with no React, to create a client from each answer as the portal does.
import type {
  AppHost,
  AppType,
  ClientPlan,
  CreatedClient,
} from '@qauth-labs/ui/client-wizard';

import type {
  ClientWithSecret,
  CreateClientInput,
} from '../server/auth-server-client';

/**
 * What the add-app wizard may set on the developer portal (#603). The
 * developer API creates every client in production, the realm's default
 * environment, and takes none of the operator's settings: DPoP, the agent flag
 * and a client's keys are the realm admin's, by design (#384). The wizard names
 * them for the admin instead of offering them.
 */
export const PORTAL_HOST: AppHost = Object.freeze({
  environments: Object.freeze(['production'] as const),
  setsDpop: false,
  setsAgent: false,
  setsKeys: false,
});

/** The new-client page's query: an answer to open the wizard at, or the full form. */
export interface NewClientSearch {
  type?: AppType;
  form?: 'advanced';
}

/**
 * The developer API's create for a plan: the members it takes. The portal's
 * server derives the response types from the grants again
 * (`normalizeCreateInput`); the plan's are the same.
 */
export function createInputOf(plan: ClientPlan): CreateClientInput {
  return {
    name: plan.name,
    description: plan.description,
    redirectUris: [...plan.redirectUris],
    scopes: [...plan.scopes],
    grantTypes: [...plan.grantTypes],
    responseTypes: [...plan.responseTypes],
    tokenEndpointAuthMethod: plan.tokenEndpointAuthMethod,
  };
}

/**
 * The wizard's last step from a create's answer: the secret travels on, to be shown once, and
 * only for a client that authenticates with it. A server that still answers a secret for a key
 * client (`private_key_jwt`) has it dropped here, so the page never holds a credential that the
 * client does not use (#603).
 */
export function createdClientOf(client: ClientWithSecret): CreatedClient {
  const takesSecret =
    client.tokenEndpointAuthMethod === 'client_secret_basic' ||
    client.tokenEndpointAuthMethod === 'client_secret_post';
  return {
    id: client.id,
    clientId: client.clientId,
    name: client.name,
    ...(takesSecret && client.clientSecret !== undefined
      ? { clientSecret: client.clientSecret }
      : {}),
  };
}

/** Where the wizard's links lead on the portal. */
export const PORTAL_WIZARD_LINKS = Object.freeze({
  clients: '/clients',
  advanced: '/clients/new?form=advanced',
  client: (id: string) => `/clients/${encodeURIComponent(id)}`,
  // #605: an MCP server is registered as a resource server, not a client.
  resourceServer: '/resource-servers/new',
});
