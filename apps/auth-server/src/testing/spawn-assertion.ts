import { createHash, randomUUID } from 'node:crypto';

import { CompactSign } from 'jose';

import type { DpopTestKey } from './admin-dpop';

/**
 * TEST SUPPORT — spawn assertions (ADR-014 §4, #1694): what an agent signs to
 * start another under a key of that one's own.
 */

/** The `typ` of a spawn assertion. */
export const SPAWN_ASSERTION_TYP = 'spawn-assertion+jwt';

/** What a spawn assertion is about. */
export interface Spawn {
  /** The parent: its client, its token, and the key that one is bound to, which signs. */
  readonly parent: {
    readonly clientId: string;
    readonly token: string;
    readonly key: DpopTestKey;
  };
  readonly child: { readonly clientId: string; readonly thumbprint: string };
  /** The issuer identifier of the realm. */
  readonly issuer: string;
  /** The most the child may have. */
  readonly scope: string;
}

/** What an assertion says otherwise than {@link Spawn} has it; `undefined` leaves a member out. */
export interface SpawnAssertionParts {
  readonly header?: Readonly<Record<string, unknown>>;
  readonly claims?: Readonly<Record<string, unknown>>;
  /** Sign with this key, and leave the `jwk` the parent's. */
  readonly signWith?: DpopTestKey;
}

const present = (members: Readonly<Record<string, unknown>>) =>
  Object.fromEntries(
    Object.entries(members).filter(([, value]) => value !== undefined)
  );

/** A spawn assertion that lives a minute from now, but for what `parts` says. */
export async function spawnAssertion(
  { parent, child, issuer, scope }: Spawn,
  { header, claims, signWith = parent.key }: SpawnAssertionParts = {}
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const payload = present({
    iss: parent.clientId,
    sub: child.clientId,
    aud: issuer,
    iat: now,
    exp: now + 60,
    jti: randomUUID(),
    ath: createHash('sha256').update(parent.token).digest('base64url'),
    cnf: { jkt: child.thumbprint },
    scope,
    ...claims,
  });
  return new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({
      alg: 'ES256',
      ...present({
        typ: SPAWN_ASSERTION_TYP,
        jwk: parent.key.jwk,
        ...header,
      }),
    })
    .sign(signWith.privateKey);
}
