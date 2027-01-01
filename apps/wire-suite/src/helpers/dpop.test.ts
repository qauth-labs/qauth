import { EmbeddedJWK, jwtVerify } from 'jose';
import { beforeAll, describe, expect, it } from 'vitest';

import { askedNonce, dpopProof, sendWithProof } from './dpop';
import { newSigningKey, type SigningKey } from './signing-key';

const TARGET = { method: 'POST', url: 'http://localhost:3001/oauth/token?a=b' };

let key: SigningKey;

beforeAll(async () => {
  key = await newSigningKey();
});

/** What a proof says, once its signature is checked with the key it carries. */
const read = (proof: string) =>
  jwtVerify(proof, EmbeddedJWK, { typ: 'dpop+jwt' });

const asksFor = (nonce: string) =>
  new Response(JSON.stringify({ error: 'use_dpop_nonce' }), {
    status: 400,
    headers: { 'dpop-nonce': nonce },
  });

describe('dpopProof', () => {
  it('is signed by the key it carries, for the method and the URL without its query', async () => {
    const { payload, protectedHeader } = await read(
      await dpopProof(key, TARGET)
    );

    expect(protectedHeader.jwk).toEqual(key.jwk);
    expect(protectedHeader.jwk).not.toHaveProperty('d');
    expect(payload).toMatchObject({
      htm: 'POST',
      htu: 'http://localhost:3001/oauth/token',
    });
    expect(payload).not.toHaveProperty('nonce');
  });
});

describe('sendWithProof', () => {
  /** The nonces of the proofs sent, for the answers a server gives in turn. */
  async function nonces(...answers: Response[]): Promise<unknown[]> {
    const sent: unknown[] = [];
    const ids = new Set<unknown>();
    const last = answers.at(-1);
    const answered = await sendWithProof(key, TARGET, async (proof) => {
      const { payload } = await read(proof);
      sent.push(payload['nonce']);
      ids.add(payload.jti);
      return answers[sent.length - 1] ?? new Response();
    });
    expect(answered).toBe(last);
    expect(ids.size, 'a proof for each request').toBe(sent.length);
    return sent;
  }

  it('sends one request where the server asks for no nonce', async () => {
    expect(await nonces(new Response('{}'))).toEqual([undefined]);
  });

  it('sends a second with the nonce the server asks for, and no third', async () => {
    expect(await nonces(asksFor('one'), asksFor('two'))).toEqual([
      undefined,
      'one',
    ]);
  });

  it('takes the nonce of a refusal for another reason for no question, and leaves its body to be read', async () => {
    const refused = new Response(JSON.stringify({ error: 'invalid_grant' }), {
      status: 400,
      headers: { 'dpop-nonce': 'next' },
    });

    expect(await askedNonce(refused)).toBeUndefined();
    expect(await nonces(refused)).toEqual([undefined]);
    expect(await refused.json()).toEqual({ error: 'invalid_grant' });
  });
});
