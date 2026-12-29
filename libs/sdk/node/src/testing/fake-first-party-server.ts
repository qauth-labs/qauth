/**
 * TEST SUPPORT: {@link createFakeServer} with an authorization challenge
 * endpoint (#717). The answers are scripted, one per round; the endpoint
 * itself checks what QAuth checks on every round: the client assertion with
 * its end-user address, one use of each `auth_session`, no authorization
 * request parameter after round 0, and the DPoP nonce when it is told to ask
 * for one. Never shipped (tsconfig.npm.json leaves `src/testing/` out).
 */
import {
  decodeJwt,
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  type JWK,
} from 'jose';

import type { FetchLike } from '../lib/http.js';
import {
  createFakeServer,
  type FakeServer,
  type FakeServerOptions,
  ISSUER,
} from './fake-authorization-server.js';

/** One request the challenge endpoint got. */
export interface ChallengeRound {
  readonly body: URLSearchParams;
  readonly headers: Headers;
  /** The claims of its client assertion. */
  readonly claims: Record<string, unknown>;
  readonly header: Record<string, unknown>;
}

/** What the endpoint answers a round with. */
export type ScriptedReply = (
  round: ChallengeRound
) => Response | 'network_error' | Promise<Response | 'network_error'>;

export interface FakeFirstPartyServer extends FakeServer {
  readonly fetch: FetchLike;
  /** The private key of the client. */
  readonly signingKey: JWK;
  /** Every round the endpoint got, refused ones included. */
  readonly rounds: ChallengeRound[];
  /** Answer the next rounds with `replies`, in order. */
  script(...replies: ScriptedReply[]): void;
  /** `403 insufficient_authorization` with a new handle: `steps` are the offered ones, the first required. */
  step(steps: Readonly<Record<string, unknown>>, error?: string): ScriptedReply;
  /** `200` with a code for this sign-in. */
  code(changes?: Readonly<Record<string, unknown>>): ScriptedReply;
  /** Any other answer: `body` gets `iss`, and a new handle when `renew`. */
  answer(
    status: number,
    body: Readonly<Record<string, unknown>>,
    options?: {
      readonly headers?: Record<string, string>;
      readonly renew?: boolean;
    }
  ): ScriptedReply;
}

/** The wire name of a step. */
export const urn = (step: string): string => `urn:qauth:ia:${step}:v1-rc.0`;

const ROUND_0_ONLY = [
  'response_type',
  'code_challenge',
  'code_challenge_method',
  'scope',
  'resource',
  'nonce',
  'state',
  'prompt',
  'redirect_uri',
  'interaction_types_supported',
];

let handles = 0;

/** A new `auth_session`: 43 base64url characters. */
const newHandle = (): string => {
  handles += 1;
  return `handle-${String(handles).padStart(6, '0')}-`.padEnd(43, 'x');
};

/** Create the server, and the client's key. */
export async function createFakeFirstPartyServer(
  options: FakeServerOptions & {
    /** The nonce the challenge endpoint asks DPoP proofs to carry. */
    readonly challengeNonce?: string;
  } = {}
): Promise<FakeFirstPartyServer> {
  const { privateKey, publicKey } = await generateKeyPair('ES256', {
    extractable: true,
  });
  const kid = 'throwaway-test-first-party';
  const signingKey = { ...(await exportJWK(privateKey)), alg: 'ES256', kid };
  const endpoint = `${options.issuer ?? ISSUER}/oauth/authorize-challenge`;
  const { challengeNonce, ...rest } = options;
  const server = await createFakeServer({
    ...rest,
    clientKey: { ...(await exportJWK(publicKey)), alg: 'ES256', kid },
    metadata: {
      authorization_challenge_endpoint: endpoint,
      ...options.metadata,
    },
  });
  const rounds: ChallengeRound[] = [];
  const replies: ScriptedReply[] = [];
  const seenAssertions = new Set<unknown>();
  let live: string | undefined;
  let request: URLSearchParams | undefined;

  const json = (
    status: number,
    body: Record<string, unknown>,
    headers = {}
  ): Response =>
    Response.json({ iss: server.issuer, ...body }, { status, headers });

  async function challenge(init: RequestInit): Promise<Response> {
    const body = new URLSearchParams(init.body as string);
    const headers = new Headers(init.headers);
    const assertion = body.get('client_assertion') ?? '';
    const round: ChallengeRound = {
      body,
      headers,
      claims: decodeJwt(assertion),
      header: { ...decodeProtectedHeader(assertion) },
    };
    rounds.push(round);
    if (seenAssertions.has(round.claims['jti']))
      return json(401, { error: 'invalid_client' });
    seenAssertions.add(round.claims['jti']);
    if (challengeNonce !== undefined) {
      const proof = headers.get('dpop');
      if (proof === null) return json(400, { error: 'invalid_dpop_proof' });
      if (decodeJwt(proof)['nonce'] !== challengeNonce) {
        return json(
          400,
          { error: 'use_dpop_nonce' },
          { 'dpop-nonce': challengeNonce }
        );
      }
    }
    const presented = body.get('auth_session');
    if (presented === null) {
      request = body;
    } else {
      if (ROUND_0_ONLY.some((name) => body.has(name))) {
        return json(400, { error: 'invalid_request' });
      }
      if (presented !== live) return json(400, { error: 'invalid_session' });
    }
    const reply = replies.shift();
    if (reply === undefined)
      throw new Error('the challenge endpoint has no scripted answer left');
    const answer = await reply(round);
    if (answer === 'network_error') throw new TypeError('fetch failed');
    return answer;
  }

  return {
    ...server,
    signingKey,
    rounds,
    script(...next) {
      replies.push(...next);
    },
    step: (steps, error) => () => {
      live = newHandle();
      const offered = Object.keys(steps).map(urn);
      return json(403, {
        error: 'insufficient_authorization',
        auth_session: live,
        interaction_type_required: offered[0],
        qauth_interaction_types_offered: offered,
        qauth_interaction_params: Object.fromEntries(
          Object.entries(steps).map(([name, params]) => [urn(name), params])
        ),
        ...(error === undefined ? {} : { qauth_interaction_error: error }),
      });
    },
    code:
      (changes = {}) =>
      async () => {
        live = undefined;
        const url = new URL(`${server.issuer}/oauth/authorize`);
        for (const name of ['code_challenge', 'nonce', 'resource']) {
          const value = request?.get(name);
          if (value != null) url.searchParams.set(name, value);
        }
        const callback = new URL(await server.authorize(url.href));
        return json(200, {
          authorization_code: callback.searchParams.get('code') as string,
          ...changes,
        });
      },
    answer:
      (status, body, { headers = {}, renew = false } = {}) =>
      () => {
        if (renew) live = newHandle();
        return json(
          status,
          { ...(renew ? { auth_session: live } : {}), ...body },
          headers
        );
      },
    fetch: (input, init = {}) => {
      if (input === endpoint && init.method === 'POST') return challenge(init);
      return server.fetch(input, init);
    },
  };
}
