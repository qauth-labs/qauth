import { describe, expect, it } from 'vitest';

import { UseDpopNonceError } from './use-dpop-nonce.error';

describe('UseDpopNonceError (RFC 9449 §8, §12.2, #716)', () => {
  it('is the bare use_dpop_nonce code, 400, with the nonce of the DPoP-Nonce header', () => {
    const err = new UseDpopNonceError('a-fresh-nonce');
    expect(err).toBeInstanceOf(UseDpopNonceError);
    expect(err).toBeInstanceOf(Error);
    expect(err.name).toBe('UseDpopNonceError');
    expect(err.message).toBe('use_dpop_nonce');
    expect(err.statusCode).toBe(400);
    expect(err.code).toBe('USE_DPOP_NONCE');
    expect(err.nonce).toBe('a-fresh-nonce');
  });
});
