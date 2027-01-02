import { randomBytes } from 'node:crypto';

import {
  ACCOUNT_API_AUDIENCE,
  ACCOUNT_API_SCOPES,
} from '@qauth-labs/shared-account-contract';
import type { FastifyInstance } from 'fastify';

import { API_FAMILY_AUDIENCES } from '../app/api-conventions/families';

/**
 * TEST SUPPORT — what a person's sign-ins leave in the hands of others, for a suite
 * that holds a route of the account API to the one kind of token it takes (ADR-015
 * Decision 3). The tokens of a tree and those with an act chain are the suite's own.
 */

type Jwt = Pick<FastifyInstance['jwtUtils'], 'signAccessToken' | 'signIdToken'>;
type TokenRealm = Parameters<Jwt['signAccessToken']>[0];
type Claims = Parameters<Jwt['signAccessToken']>[1];

/** A credential of the person, and what a route that reads or writes answers it. */
export interface OtherCredential {
  readonly what: string;
  readonly bearer: string;
  readonly status: 401 | 403;
  readonly code: 'invalid_access_token' | 'forbidden';
  /** The one class of route it is refused on; both unless it says so. */
  readonly on?: 'GET' | 'POST';
}

const NOTES = 'https://api.example.com/notes';

/**
 * Every credential of `userId` that is no token of the account API for the whole of it:
 * each is as good as that token in all but what its name says. `clientId` is the client
 * they were issued to, which the realm holds.
 */
export async function otherCredentials(
  jwt: Jwt,
  realm: TokenRealm,
  { userId, clientId }: { readonly userId: string; readonly clientId: string }
): Promise<readonly OtherCredential[]> {
  const { read, write } = ACCOUNT_API_SCOPES;
  const token = (claims: Partial<Claims>) =>
    jwt.signAccessToken(realm, {
      sub: userId,
      clientId,
      aud: ACCOUNT_API_AUDIENCE,
      scope: `${read} ${write}`,
      ...claims,
    });
  const invalid = async (what: string, bearer: string | Promise<string>) =>
    ({
      what,
      bearer: await bearer,
      status: 401,
      code: 'invalid_access_token',
    }) as const;
  const lacking = async (what: string, scope: string, on?: 'GET' | 'POST') =>
    ({
      what,
      bearer: await token({ scope }),
      status: 403,
      code: 'forbidden',
      ...(on === undefined ? {} : { on }),
    }) as const;
  return Promise.all([
    invalid(
      'an ID token',
      jwt.signIdToken(realm, { sub: userId, audience: ACCOUNT_API_AUDIENCE })
    ),
    invalid('a refresh token', randomBytes(32).toString('base64url')),
    invalid('a token of an app for its own API', token({ aud: NOTES })),
    invalid(
      'a token of the developer API',
      token({ aud: API_FAMILY_AUDIENCES.developer })
    ),
    invalid(
      'a token of the admin API',
      token({ aud: API_FAMILY_AUDIENCES.admin })
    ),
    invalid(
      'a token that is for another API too',
      token({ aud: [ACCOUNT_API_AUDIENCE, NOTES] })
    ),
    invalid('a token of the client for itself', token({ sub: clientId })),
    invalid(
      'a token that is bound to a key, without a proof',
      token({ cnf: { jkt: 'k'.repeat(43) } })
    ),
    lacking('a token without a scope of the account API', 'openid'),
    lacking('a token that may only read', read, 'POST'),
    lacking('a token that may only write', write, 'GET'),
  ]);
}
