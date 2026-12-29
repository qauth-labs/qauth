import type { FastifyInstance } from 'fastify';

/**
 * TEST SUPPORT: access tokens signed directly, for a suite about what a token
 * reaches and not about how it is obtained. The server refuses a token whose
 * client its realm does not hold, so the client is made first when it is
 * missing.
 */

type TokenRealm = Parameters<FastifyInstance['jwtUtils']['signAccessToken']>[0];
type TokenClaims = Parameters<
  FastifyInstance['jwtUtils']['signAccessToken']
>[1];

/** Make the client `clientId` of the realm, unless it has one of that name. */
export async function ensureTokenClient(
  app: Pick<FastifyInstance, 'repositories'>,
  realmId: string,
  clientId: string | undefined
): Promise<void> {
  if (clientId === undefined || clientId === '') return;
  const { oauthClients } = app.repositories;
  if ((await oauthClients.findByClientId(realmId, clientId)) !== undefined)
    return;
  try {
    await oauthClients.create({
      realmId,
      clientId,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: clientId,
      redirectUris: [],
      enabled: true,
      provisionedByOperator: true,
    });
  } catch (error) {
    // Another token of the same client was signed at the same time.
    if ((await oauthClients.findByClientId(realmId, clientId)) === undefined)
      throw error;
  }
}

/** An access token of `realm` with `claims`, whose client the realm holds. */
export async function signTestAccessToken(
  app: FastifyInstance,
  realm: TokenRealm,
  claims: TokenClaims
): Promise<string> {
  await ensureTokenClient(app, realm.id, claims.clientId);
  return app.jwtUtils.signAccessToken(realm, claims);
}
