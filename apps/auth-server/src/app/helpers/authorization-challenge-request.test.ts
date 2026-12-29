import { readIdentifier } from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../../config/env', () => ({
  env: { NODE_ENV: 'test', REDIRECT_URI_CUSTOM_SCHEMES: [] },
}));

import { testRealm } from '../../testing/request-realm';
import {
  type ChallengeClient,
  checkChallengeRequest,
  type FrozenAuthorizationRequest,
  frozenParametersIn,
  frozenRequestOf,
} from './authorization-challenge-request';

/**
 * The authorization request of the authorization challenge endpoint (#665;
 * ADR-017 Decision 3): what round 0 freezes, what a later round may not
 * carry, and the checks the engine's rule 4 asks of it on every round.
 */

const REALM = testRealm({ id: 'realm-1', issuer: 'https://auth.example.com' });
const CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';
const LISTING = 'urn:qauth:ia:password:v1-rc.0';

const fastify = {
  repositories: {
    protectedResources: { listForRequest: vi.fn(async () => []) },
    realmScopes: { listByRealm: vi.fn(async () => []) },
  },
} as unknown as Pick<FastifyInstance, 'repositories'>;

/** An operator-flagged `native_backend` client, as authentication returns its row. */
function backendClient(
  overrides: Record<string, unknown> = {}
): ChallengeClient {
  return {
    id: 'client-row-1',
    clientId: 'notes-backend',
    clientSecretHash: '',
    enabled: true,
    suspended: false,
    grantTypes: ['authorization_code', 'refresh_token'],
    scopes: ['openid', 'profile', 'qauth:admin:users'],
    audience: null,
    tokenEndpointAuthMethod: 'private_key_jwt',
    firstPartyProfile: 'native_backend',
    firstPartyPolicy: { flows: ['login', 'register', 'reset'] },
    developerId: null,
    isAgent: false,
    dynamicRegisteredAt: null,
    metadata: null,
    environment: 'production',
    redirectUris: ['com.example.notes:/callback'],
    ...overrides,
  } as ChallengeClient;
}

/** A round 0 request that passes every check, with `overrides`. */
function request(
  overrides: Record<string, string | undefined> = {}
): FrozenAuthorizationRequest {
  return frozenRequestOf({
    response_type: 'code',
    code_challenge: CHALLENGE,
    code_challenge_method: 'S256',
    scope: 'openid profile',
    interaction_types_supported: LISTING,
    ...overrides,
  });
}

const check = (frozen: FrozenAuthorizationRequest, client = backendClient()) =>
  checkChallengeRequest(fastify, REALM, client, frozen);

describe('the frozen authorization request', () => {
  it('keeps the parameters round 0 carried, with a value, login_hint among them', () => {
    expect(
      frozenRequestOf({
        response_type: 'code',
        state: '',
        login_hint: 'alice@example.com',
        password: 'secret',
        client_assertion: 'eyJ…',
      })
    ).toEqual({ response_type: 'code', login_hint: 'alice@example.com' });
  });

  it('names the authorization-request parameters a later round carries, never login_hint', () => {
    expect(
      frozenParametersIn({
        auth_session: 'x',
        login_hint: 'alice@example.com',
        otp: '123456',
        scope: 'openid',
        redirect_uri: 'com.example.notes:/callback',
        nonce: '',
      })
    ).toEqual(['scope', 'redirect_uri']);
    expect(
      frozenParametersIn({ auth_session: 'x', password: 'secret' })
    ).toEqual([]);
  });
});

describe('checkChallengeRequest (ADR-017 Decision 3)', () => {
  it('grants a request that passes: the scopes, the PKCE challenge, state and nonce', async () => {
    const result = await check(request({ state: 's-1', nonce: 'n-1' }));
    expect(result).toEqual({
      kind: 'checked',
      grant: {
        scopes: ['openid', 'profile'],
        resources: [],
        nonce: 'n-1',
        state: 's-1',
        redirectUri: null,
        codeChallenge: CHALLENGE,
        codeChallengeMethod: 'S256',
        administrativeConsent: {
          basis: 'native_backend',
          scopes: ['openid', 'profile'],
        },
      },
      freshSignIn: false,
      listed: true,
    });
  });

  it.each<[string, Record<string, string | undefined>, string, string]>([
    [
      'no response_type (FiPA draft-04 §5.1)',
      { response_type: undefined },
      'unsupported_response_type',
      'unsupported_response_type',
    ],
    [
      'response_type=token (FiPA draft-04 §5.1)',
      { response_type: 'token' },
      'unsupported_response_type',
      'unsupported_response_type',
    ],
    [
      'no PKCE',
      { code_challenge: undefined, code_challenge_method: undefined },
      'invalid_request',
      'pkce_missing',
    ],
    [
      'a challenge without its method',
      { code_challenge_method: undefined },
      'invalid_request',
      'pkce_incomplete',
    ],
    [
      'a method without its challenge',
      { code_challenge: undefined },
      'invalid_request',
      'pkce_incomplete',
    ],
    [
      'the plain method',
      { code_challenge_method: 'plain' },
      'invalid_request',
      'pkce_method_unsupported',
    ],
    [
      'an unregistered redirect_uri',
      { redirect_uri: 'https://evil.example/cb' },
      'invalid_request',
      'redirect_uri_not_registered',
    ],
    [
      'a login_hint that is no address',
      { login_hint: 'alice' },
      'invalid_request',
      'login_hint_invalid',
    ],
    [
      'acr_values',
      { acr_values: 'urn:example:loa:2' },
      'unmet_authentication_requirements',
      'acr_values',
    ],
    ['prompt=none', { prompt: 'none' }, 'login_required', 'prompt_none'],
    [
      'none beside another prompt',
      { prompt: 'none login' },
      'invalid_request',
      'prompt_unsupported',
    ],
    [
      'an unsupported prompt',
      { prompt: 'select_account' },
      'invalid_request',
      'prompt_unsupported',
    ],
    [
      'prompt=create without openid',
      { prompt: 'create', scope: 'profile' },
      'invalid_request',
      'create_without_openid',
    ],
  ])('refuses %s', async (_case, overrides, error, reason) => {
    expect(await check(request(overrides))).toEqual({
      kind: 'refuse',
      error,
      reason,
    });
  });

  it('checks the request in order: response_type before PKCE before prompt', async () => {
    expect(
      await check(
        request({
          response_type: 'token',
          code_challenge: undefined,
          prompt: 'none',
        })
      )
    ).toMatchObject({ error: 'unsupported_response_type' });
    expect(
      await check(request({ code_challenge: undefined, prompt: 'none' }))
    ).toMatchObject({
      reason: 'pkce_incomplete',
    });
  });

  it('takes no PKCE only from a client whose operator set pkce_required false', async () => {
    const waived = backendClient({
      firstPartyPolicy: { flows: ['login'], pkce_required: false },
    });
    const result = await check(
      request({ code_challenge: undefined, code_challenge_method: undefined }),
      waived
    );
    expect(result).toMatchObject({
      kind: 'checked',
      grant: { codeChallenge: null, codeChallengeMethod: null },
    });
  });

  it('takes a redirect_uri the client registered, for the browser leg', async () => {
    expect(
      await check(request({ redirect_uri: 'com.example.notes:/callback' }))
    ).toMatchObject({
      kind: 'checked',
      grant: { redirectUri: 'com.example.notes:/callback' },
    });
  });

  it('reads login_hint as an email address, normalised', async () => {
    expect(
      await check(request({ login_hint: 'Alice@Example.COM' }))
    ).toMatchObject({
      kind: 'checked',
      loginHint: readIdentifier('Alice@Example.COM'),
    });
  });

  it.each<[string, Record<string, string | undefined>, string]>([
    ['prompt=consent', { prompt: 'consent' }, 'prompt_consent'],
    [
      'a dangerous scope',
      { scope: 'openid qauth:admin:users' },
      'consent_required',
    ],
  ])('sends %s to a browser', async (_case, overrides, reason) => {
    expect(await check(request(overrides))).toEqual({
      kind: 'redirect',
      reason,
    });
  });

  it('drops a scope the client may not have, as /oauth/authorize does', async () => {
    expect(await check(request({ scope: 'openid email' }))).toMatchObject({
      kind: 'checked',
      grant: { scopes: ['openid'] },
    });
  });

  it('marks a fresh sign-in: max_age or prompt=login', async () => {
    expect(await check(request({ max_age: '0' }))).toMatchObject({
      freshSignIn: true,
    });
    expect(await check(request({ prompt: 'login' }))).toMatchObject({
      freshSignIn: true,
    });
    expect(
      await check(request({ prompt: 'create', scope: 'openid' }))
    ).toMatchObject({
      freshSignIn: false,
    });
  });

  it('marks a request that lists no step, which the round sends to a browser', async () => {
    expect(
      await check(request({ interaction_types_supported: undefined }))
    ).toMatchObject({
      kind: 'checked',
      listed: false,
    });
  });
});
