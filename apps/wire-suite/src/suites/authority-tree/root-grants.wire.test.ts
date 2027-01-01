import { beforeAll, describe, expect, it } from 'vitest';

import { authorityTreeConfig } from '../../config';
import {
  AGENT_TASK_TYPE,
  allowRoot,
  exchangeForm,
  expectRefused,
  grantedToken,
  keyOfClient,
  newRoot,
  refreshForm,
  requestToken,
  rights,
  type TreeToken,
} from '../../fixtures/authority-tree';
import { LEAD, WIDGETS } from '../../fixtures/authority-tree-clients';
import { basicAuthorization } from '../../fixtures/clients';
import { clientAssertion } from '../../helpers/client-assertion';
import { dpopProof } from '../../helpers/dpop';
import { getJsonObject } from '../../helpers/http';
import { call, operationUrl } from '../../helpers/operations';
import { newSigningKey, type SigningKey } from '../../helpers/signing-key';

/**
 * How an agent gets and renews the root of an Authority Tree (ADR-014
 * "Phasing" P0a and P1a): by the code of a person's approval and by its refresh
 * token, each with a typed client assertion and a DPoP proof, and in no other
 * way.
 *
 * `lead` is registered as an agent type must be, so its own registration refuses
 * it a secret, `client_credentials` and a request without a proof as well. That
 * the server refuses them whatever a stored client says cannot be seen from
 * outside: the seed takes no such client. The auth server's
 * `agent-types.integration.test.ts` and `agent-type-dpop.integration.test.ts` have
 * it.
 */

const { baseUrl } = authorityTreeConfig();

let key: SigningKey;

beforeAll(async () => {
  key = await newSigningKey();
});

/** A client assertion of `lead` as most libraries make one: without a `typ` of its own. */
const untypedAssertion = async () => ({
  form: await clientAssertion(
    { clientId: LEAD.id, key: await keyOfClient(LEAD), issuer: baseUrl },
    { header: { typ: undefined } }
  ),
});

/** What a client with a secret would send. No agent type has one. */
const SECRET = { id: LEAD.id, secret: 'a-secret-that-nobody-gave-the-client' };

/** What every token of a root says of its tree, and for how long it is good. */
function expectRootToken({ tokens, claims }: TreeToken): void {
  expect(tokens.token_type).toBe('DPoP');
  expect(tokens.expires_in).toBeGreaterThan(0);
  expect(tokens.expires_in).toBeLessThanOrEqual(300);
  expect(Number(claims.exp) - Number(claims.iat)).toBeLessThanOrEqual(300);
  expect(claims['tree_id']).toMatch(/^[0-9a-f-]{36}$/);
  expect(claims['cnf']).toEqual({ jkt: key.thumbprint });
  // The agent itself, and nobody it acts for another agent of.
  expect(claims['act']).toEqual({
    iss: baseUrl,
    sub: LEAD.id,
    sub_profile: 'ai_agent',
  });
}

describe.each<[string, () => Promise<Readonly<Record<string, string>>>]>([
  ['authorization code', () => allowRoot()],
  ['refresh token', async () => refreshForm(await newRoot(key))],
])(
  '[POST /oauth/token] RFC 6749 §5.2 — the %s grant of an agent type',
  (_grant, newGrant) => {
    it('refuses an untyped client assertion, a client secret and a request without a DPoP proof, and then gives the token all the same, for no refusal spent the grant (§5.2; RFC 9449 §5)', async () => {
      const form = await newGrant();

      await expectRefused(
        await requestToken(LEAD, form, {
          key,
          credential: await untypedAssertion(),
        }),
        'invalid_client',
        401
      );
      await expectRefused(
        await requestToken(LEAD, form, {
          key,
          credential: {
            headers: { authorization: basicAuthorization(SECRET) },
          },
        }),
        'invalid_client',
        401
      );
      await expectRefused(
        await requestToken(LEAD, form, {
          key,
          credential: {
            form: { client_id: SECRET.id, client_secret: SECRET.secret },
          },
        }),
        'invalid_client',
        401
      );
      await expectRefused(await requestToken(LEAD, form), 'invalid_dpop_proof');

      expectRootToken(
        await grantedToken(LEAD, key, await requestToken(LEAD, form, { key }))
      );
    });
  }
);

describe('[POST /oauth/token] RFC 6749 §5.2 — what an agent type may not use', () => {
  it('refuses client_credentials with unauthorized_client: no agent acts for nobody (§5.2)', async () => {
    await expectRefused(
      await requestToken(
        LEAD,
        { grant_type: 'client_credentials', scope: 'read:notes' },
        { key }
      ),
      'unauthorized_client'
    );
  });
});

describe('[POST /oauth/token] RFC 9449 §8 — the nonce of a proof', () => {
  it('asks for a nonce it supplies in DPoP-Nonce, and takes it in a new proof with a new client assertion (§8)', async () => {
    const form = await allowRoot();
    const url = operationUrl('POST /oauth/token', undefined, baseUrl);
    const redeem = async (nonce?: string) =>
      call('POST /oauth/token', {
        baseUrl,
        headers: {
          dpop: await dpopProof(key, { method: 'POST', url }, { nonce }),
        },
        form: {
          ...form,
          ...(await clientAssertion({
            clientId: LEAD.id,
            key: await keyOfClient(LEAD),
            issuer: baseUrl,
          })),
        },
      });

    const asked = await redeem();
    const nonce = asked.headers.get('dpop-nonce');
    expect(nonce).toBeTruthy();
    await expectRefused(asked, 'use_dpop_nonce');

    expectRootToken(
      await grantedToken(LEAD, key, await redeem(nonce ?? undefined))
    );
  });
});

describe('[POST /oauth/token] RFC 9449 §5 — the token of a root', () => {
  it('has the token_type DPoP, its tree, its key and its own agent type as the one actor, and lives at most 300 seconds (§5, §6.1; RFC 8693 §4.1)', async () => {
    expectRootToken(await newRoot(key));
  });

  it('goes on with its tree and its actor when it is refreshed, and is another token (§5)', async () => {
    const root = await newRoot(key);

    const refreshed = await grantedToken(
      LEAD,
      key,
      await requestToken(LEAD, refreshForm(root), { key })
    );

    expectRootToken(refreshed);
    expect(refreshed.claims['tree_id']).toBe(root.claims['tree_id']);
    expect(refreshed.claims.jti).not.toBe(root.claims.jti);
  });

  it('carries the rights the person allowed, in the answer and in the token (RFC 9396 §7)', async () => {
    const allowed = [rights([WIDGETS], ['read', 'write'])];

    const { tokens, claims } = await newRoot(key, LEAD, { details: allowed });

    expect(tokens['authorization_details']).toEqual(allowed);
    expect(claims['authorization_details']).toEqual(allowed);
  });

  it('is exchanged under its own key alone: another key without a spawn_assertion is invalid_request (RFC 8693 §2.2.2)', async () => {
    const root = await newRoot(key);

    await expectRefused(
      await requestToken(LEAD, exchangeForm(root), {
        key: await newSigningKey(),
      }),
      'invalid_request'
    );
  });
});

describe('[GET /.well-known/oauth-authorization-server] RFC 9396 §10 — what the server advertises with the tree on', () => {
  it('lists the one type of authorization_details it takes, and the algorithms of a DPoP proof (§10; RFC 9449 §5.1)', async () => {
    const { body } = await getJsonObject(
      `${baseUrl}/.well-known/oauth-authorization-server`
    );

    expect(body['authorization_details_types_supported']).toEqual([
      AGENT_TASK_TYPE,
    ]);
    expect(body['dpop_signing_alg_values_supported']).toContain('ES256');
  });
});
