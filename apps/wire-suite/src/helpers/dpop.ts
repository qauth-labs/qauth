import { randomUUID } from 'node:crypto';

import {
  type JwtMembers,
  nowInSeconds,
  type SigningKey,
  signJwt,
} from './signing-key';

/** The request a DPoP proof is for. */
export interface ProofTarget {
  readonly method: string;
  /** Its URL; the proof leaves the query and the fragment out. */
  readonly url: string | URL;
}

/** A new DPoP proof (RFC 9449 §4.2) for one request, with `claims` such as a `nonce`. */
export function dpopProof(
  key: SigningKey,
  { method, url }: ProofTarget,
  claims: JwtMembers = {}
): Promise<string> {
  const { origin, pathname } = new URL(url);
  return signJwt(
    key,
    // No `kid`: the proof carries the key itself.
    { typ: 'dpop+jwt', jwk: { ...key.jwk, kid: undefined } },
    {
      jti: randomUUID(),
      htm: method,
      htu: `${origin}${pathname}`,
      iat: nowInSeconds(),
      ...claims,
    }
  );
}

/** The nonce `response` asks for, or undefined when it asks for none (RFC 9449 §8). */
export async function askedNonce(
  response: Response
): Promise<string | undefined> {
  const nonce = response.headers.get('dpop-nonce');
  if (response.status !== 400 || nonce === null) return undefined;
  const body = (await response.clone().json()) as { error?: unknown };
  return body.error === 'use_dpop_nonce' ? nonce : undefined;
}

/**
 * Make a request under `key` as RFC 9449 §8 has a client make one: with a proof,
 * and once more with a new proof that carries the server's nonce when the answer
 * asks for it. `send` is called for each with the `DPoP` header's value, so that
 * it signs a new client assertion too. An answer that asks a second time is
 * returned as it is.
 */
export async function sendWithProof(
  key: SigningKey,
  target: ProofTarget,
  send: (proof: string) => Promise<Response>
): Promise<Response> {
  const first = await send(await dpopProof(key, target));
  const nonce = await askedNonce(first);
  return nonce === undefined
    ? first
    : send(await dpopProof(key, target, { nonce }));
}
