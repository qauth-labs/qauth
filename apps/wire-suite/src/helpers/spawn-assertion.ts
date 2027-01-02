import { createHash, randomUUID } from 'node:crypto';

import {
  type JwtMembers,
  nowInSeconds,
  type SigningKey,
  signJwt,
} from './signing-key';

/**
 * The `typ` of a spawn assertion, written out by hand: a server that changes it
 * breaks every agent, and must fail here.
 */
const SPAWN_ASSERTION_TYP = 'spawn-assertion+jwt';

/** The `ath` that names an access token, as a DPoP proof has it (RFC 9449 §4.2). */
export const accessTokenHash = (accessToken: string): string =>
  createHash('sha256').update(accessToken).digest('base64url');

/** What a spawn assertion states: who starts whom, under which key, with what. */
export interface Spawn {
  readonly parent: {
    readonly clientId: string;
    readonly accessToken: string;
    /** The key its token is bound to, which signs. */
    readonly key: SigningKey;
  };
  readonly child: {
    readonly clientId: string;
    /** The thumbprint of the key the child will prove. */
    readonly thumbprint: string;
  };
  readonly issuer: string;
  /** The most the child may have. */
  readonly scope: string;
}

/** What an assertion says otherwise than its {@link Spawn}. */
export interface SpawnAssertionParts {
  readonly claims?: JwtMembers;
  /** Sign with this key, and leave the `jwk` the parent's. */
  readonly signWith?: SigningKey;
}

/** A spawn assertion: what an agent signs to start another under a key of that one's own. */
export function spawnAssertion(
  { parent, child, issuer, scope }: Spawn,
  { claims, signWith = parent.key }: SpawnAssertionParts = {}
): Promise<string> {
  const now = nowInSeconds();
  return signJwt(
    signWith,
    { typ: SPAWN_ASSERTION_TYP, jwk: { ...parent.key.jwk, kid: undefined } },
    {
      iss: parent.clientId,
      sub: child.clientId,
      aud: issuer,
      iat: now,
      exp: now + 60,
      jti: randomUUID(),
      ath: accessTokenHash(parent.accessToken),
      cnf: { jkt: child.thumbprint },
      scope,
      ...claims,
    }
  );
}
