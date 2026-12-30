import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { readIdentifier } from '@qauth-labs/fastify-plugin-sign-in-engine';
import { loadVectors } from '@qauth-labs/shared-test-vectors';
import { describe, expect, it, vi } from 'vitest';

import { AUTHORIZATION_REQUEST_PARAMETERS } from './helpers/authorization-challenge-request';
import { canonicalEndUserIp, END_USER_IP_CLAIM } from './helpers/end-user-ip';
import { authorizeChallengeBodySchema } from './routes/oauth/authorize-challenge';

/**
 * The kit a first-party backend in another language is written from (#717,
 * ADR-017 Decision 13), held to the endpoint's own code: the request vectors
 * parse with the route's schema, an address is sent exactly when the server
 * reads it as one, the wire's JSON Schema names the parameters
 * of round 0 the round freezes, and the server reads each address of the
 * `first-party/end-user-ip` vectors as the vector writes it.
 */

vi.mock('../config/env', () => ({ env: {} }));

type Json = Record<string, unknown>;

const requests = loadVectors<
  { action: { identifier?: string } },
  {
    params?: Record<string, string>;
    assertion?: { claims: Json };
    error?: string;
  }
>('first-party/challenge-request');
const sent = requests.cases.flatMap(({ id, expected: { params, assertion } }) =>
  params === undefined || assertion === undefined
    ? []
    : [{ id, params, claims: assertion.claims }]
);

describe('the first-party request vectors', () => {
  it.each(sent)(
    '$id is a request the route takes, as it stands',
    ({ params, claims }) => {
      expect(authorizeChallengeBodySchema.parse(params)).toEqual(params);
      expect(canonicalEndUserIp(claims[END_USER_IP_CLAIM])).toBe(
        claims[END_USER_IP_CLAIM]
      );
    }
  );

  const typed = requests.cases.flatMap(({ id, input, expected }) =>
    input.action.identifier === undefined ||
    expected.error === 'invalid_end_user'
      ? []
      : [{ id, address: input.action.identifier.trim(), expected }]
  );

  // Sent, an address the server does not read ends the sign-in.
  it.each(typed)(
    '$id sends the address when the server reads it',
    ({ address, expected }) => {
      expect(expected.params?.['login_hint']).toBe(
        readIdentifier(address) === null ? undefined : address
      );
      if (readIdentifier(address) === null)
        expect(expected.error).toBe('invalid_format');
    }
  );

  it('hold a parameter of round 0 on the first request only', () => {
    for (const { id, params } of sent) {
      const frozen = AUTHORIZATION_REQUEST_PARAMETERS.filter(
        (name) => name in params
      );
      expect(frozen.length > 0, id).toBe(!('auth_session' in params));
    }
  });
});

describe('the end-user address vectors', () => {
  const vectors = loadVectors<Json, { ip?: string }>('first-party/end-user-ip');

  it.each(
    vectors.cases.flatMap(({ id, expected: { ip } }) =>
      ip ? [[id, ip] as const] : []
    )
  )('%s gives an address in the form the server records', (_id, ip) => {
    expect(canonicalEndUserIp(ip)).toBe(ip);
  });
});

describe('the published wire schema', () => {
  it('names the authorization request parameters the endpoint reads at round 0', () => {
    const file = '../../../docs-site/public/first-party/v1-rc.0/wire.json';
    const { $defs } = JSON.parse(
      readFileSync(resolve(__dirname, file), 'utf8')
    ) as {
      $defs: Record<string, { properties: Json }>;
    };
    expect(Object.keys($defs['startRequest']?.properties ?? {})).toEqual(
      expect.arrayContaining([...AUTHORIZATION_REQUEST_PARAMETERS])
    );
  });
});
