import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';

import { type SigningKey, signJws } from './jws';

/**
 * THE RUN'S DPoP KEY (RFC 9449, #520): every admin token the CLI gets is
 * bound to a key made for the run, and every call it sends carries a fresh
 * proof made with that key. The key lives in memory and ends with the
 * process; it is never written anywhere.
 */

/** The public half of the run's key, as a proof's header carries it. */
export interface DpopPublicJwk {
  readonly kty: 'EC';
  readonly crv: 'P-256';
  readonly x: string;
  readonly y: string;
}

/** What one proof is for. */
export interface ProofTarget {
  readonly method: string;
  /** The URL of the request; its query and fragment are left out of `htu`. */
  readonly url: string;
  /** The access token sent with the proof, whose hash becomes `ath`. */
  readonly accessToken?: string;
  /** The server's latest `DPoP-Nonce`, when it gave one. */
  readonly nonce?: string;
}

/** An ES256 key pair, made for this run. */
export class DpopKey {
  private readonly signer: SigningKey;
  readonly jwk: DpopPublicJwk;

  private constructor(signer: SigningKey, jwk: DpopPublicJwk) {
    this.signer = signer;
    this.jwk = jwk;
  }

  /** A fresh P-256 key. */
  static generate(): DpopKey {
    const { privateKey, publicKey } = generateKeyPairSync('ec', {
      namedCurve: 'P-256',
    });
    const exported = publicKey.export({ format: 'jwk' });
    return new DpopKey(
      { key: privateKey, alg: 'ES256' },
      { kty: 'EC', crv: 'P-256', x: String(exported.x), y: String(exported.y) }
    );
  }

  /** The key's RFC 7638 thumbprint, the `jkt` a token bound to it names. */
  thumbprint(): string {
    const { crv, kty, x, y } = this.jwk;
    return createHash('sha256')
      .update(JSON.stringify({ crv, kty, x, y }))
      .digest('base64url');
  }

  /** A proof (RFC 9449 §4.2) for `target`, with a fresh `jti` and `iat` now. */
  proof(target: ProofTarget, nowMs: number = Date.now()): string {
    const url = new URL(target.url);
    url.search = '';
    url.hash = '';
    return signJws(
      { typ: 'dpop+jwt', jwk: this.jwk },
      {
        jti: randomUUID(),
        htm: target.method,
        htu: url.href,
        iat: Math.floor(nowMs / 1000),
        ...(target.accessToken === undefined
          ? {}
          : {
              ath: createHash('sha256')
                .update(target.accessToken)
                .digest('base64url'),
            }),
        ...(target.nonce === undefined ? {} : { nonce: target.nonce }),
      },
      this.signer
    );
  }
}
