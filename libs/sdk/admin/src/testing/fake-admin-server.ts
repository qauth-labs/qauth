/**
 * TEST SUPPORT: the operator realm's token endpoint and the admin listener,
 * in memory, for the unit tests (#669). The token endpoint checks a DPoP
 * proof on every request and issues `DPoP` tokens bound to its key: by
 * `client_credentials` with a `private_key_jwt` assertion (RFC 7523), or by
 * exchanging a workload token once (RFC 8693). It asks for a nonce when told
 * to. The admin listener checks each call's token and proof (`ath`, `htu`,
 * the key `cnf.jkt` names, a fresh `jti`), lists realms page by page, files
 * and answers approvals, and runs `realms.imports.apply`, a security
 * operation, only with an approved approval of exactly that request, as the
 * auth server's approval gate does. Never shipped (tsconfig.npm.json leaves
 * `src/testing/` out).
 */
import {
  base64url,
  calculateJwkThumbprint,
  type CryptoKey,
  decodeProtectedHeader,
  EmbeddedJWK,
  exportJWK,
  generateKeyPair,
  type JWK,
  jwtVerify,
} from 'jose';

export const ISSUER = 'https://auth.example.com';
export const TOKEN_ENDPOINT = `${ISSUER}/oauth/token`;
export const ADMIN_URL = 'https://admin.example.com';
export const ADMIN_AUDIENCE = 'urn:qauth:aud:admin:v1-rc.0';
export const OPERATOR_REALM_ID = '0190f3a0-0000-7000-8000-000000000001';
export const CLIENT_ID = 'svc-ci-import';
/** A workload token the fake exchanges, once: shaped as a JWT, as a CI platform's is. */
export const WORKLOAD_TOKEN =
  'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyZXBvOmFjbWUvaW5mcmEifQ.d29ya2xvYWQtc2lnbmF0dXJl';
const PREFIX = '/admin/v1-rc.0/realms/';
const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';

/** One request the client made. */
export interface RecordedCall {
  readonly url: string;
  readonly method: string;
  readonly headers: Headers;
  readonly body: string;
  readonly redirect: RequestRedirect | undefined;
}

/** An approval the fake holds, in the shape `approvals.get` answers. */
export interface FakeApproval {
  id: string;
  realmId: string;
  status:
    | 'pending'
    | 'approved'
    | 'denied'
    | 'cancelled'
    | 'consumed'
    | 'expired';
  operation: string;
  method: string;
  params: Record<string, unknown>;
  query: Record<string, unknown>;
  reason: string | null;
  requester: { kind: 'service_account'; realmId: string; accountId: string };
  approvalsRequired: number;
  approvals: unknown[];
  createdAt: string;
  expiresAt: string;
  usedAt: string | null;
  approvalUrl: string;
  display: null;
  /** The filed body, kept by the fake to match the retried call (the server keeps a hash). */
  readonly filedBody: string;
}

interface IssuedToken {
  readonly jkt: string;
  readonly scope: string;
  expiresAt: number;
}

/** A response the test hands the client instead of the fake's own. */
export type Override = (call: RecordedCall) => Response | undefined;

const json = (
  status: number,
  body: unknown,
  headers: Record<string, string> = {}
) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', ...headers },
  });

let traces = 0;

/** An approval as the API answers it: without the body the fake keeps. */
function answerOf(approval: FakeApproval): Record<string, unknown> {
  const answer: Record<string, unknown> = { ...approval };
  delete answer['filedBody'];
  return answer;
}

/** An RFC 9457 problem, as the admin API answers it. */
export function problem(
  status: number,
  code: string,
  detail: string,
  headers: Record<string, string> = {}
): Response {
  traces += 1;
  const traceId = `trace-${String(traces).padStart(4, '0')}`;
  return new Response(
    JSON.stringify({
      type: `https://docs.qauth.dev/reference/errors#${code}`,
      title: code,
      status,
      detail,
      code,
      trace_id: traceId,
    }),
    {
      status,
      headers: {
        'content-type': 'application/problem+json; charset=utf-8',
        'x-request-id': traceId,
        ...headers,
      },
    }
  );
}

const sha256 = async (text: string) =>
  base64url.encode(
    new Uint8Array(
      await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
    )
  );

/** The fake, and the levers a test pulls. */
export interface FakeAdminServer {
  /** The `fetch` the client is given. */
  readonly fetch: (url: string, init: RequestInit) => Promise<Response>;
  /** Every request, in order. */
  readonly calls: RecordedCall[];
  /** The service account's private key, as a JWK. */
  readonly clientPrivateJwk: JWK;
  /** The service account's public key, which verifies its assertions. */
  readonly clientPublicKey: CryptoKey;
  /** The approvals filed, by id. */
  readonly approvals: Map<string, FakeApproval>;
  /** The realms `realms.list` pages through. */
  realms: Array<{ id: string; name: string }>;
  /** The lifetime of the tokens it issues, in seconds. */
  tokenLifetime: number;
  /** When set, the token endpoint takes only proofs with this nonce. */
  tokenNonce: string | undefined;
  /** When set, the admin listener takes only proofs with this nonce. */
  adminNonce: string | undefined;
  /** The token type it answers: `DPoP`, or anything else to test the client refuses it. */
  tokenType: string;
  /** The access tokens it issued, in order. */
  readonly issued: string[];
  /** The imports applied: the bodies `realms.imports.apply` ran with. */
  readonly applied: unknown[];
  /** Let every issued token expire now, at the listener. */
  expireTokens(): void;
  /** An approver's answer. */
  decide(approvalId: string, status: FakeApproval['status']): void;
  /** Answer requests with `override` while it returns a response. */
  override: Override | undefined;
}

export async function createFakeAdminServer(): Promise<FakeAdminServer> {
  const pair = await generateKeyPair('ES256', { extractable: true });
  const clientPrivateJwk: JWK = {
    ...(await exportJWK(pair.privateKey)),
    alg: 'ES256',
    kid: 'svc-ci-import-key-1',
  };
  const seenJtis = new Set<string>();
  const tokens = new Map<string, IssuedToken>();
  const spentWorkloadTokens = new Set<string>();
  let approvalCounter = 0;

  /** The proof's claims and key thumbprint, or why it is refused. */
  async function checkProof(
    call: RecordedCall,
    htu: string,
    accessToken: string | undefined,
    nonce: string | undefined
  ): Promise<{ jkt: string } | { refusal: string; nonce?: true }> {
    const proof = call.headers.get('dpop');
    if (proof === null) return { refusal: 'no DPoP proof' };
    let payload: Record<string, unknown>;
    let jwk: JWK;
    try {
      const header = decodeProtectedHeader(proof);
      jwk = header.jwk as JWK;
      if ('d' in jwk) return { refusal: 'the proof carries a private key' };
      ({ payload } = await jwtVerify(proof, EmbeddedJWK, {
        typ: 'dpop+jwt',
        algorithms: ['ES256', 'EdDSA'],
      }));
    } catch {
      return { refusal: 'the proof does not verify' };
    }
    if (payload['htm'] !== call.method) return { refusal: 'htm' };
    if (payload['htu'] !== htu)
      return { refusal: `htu ${String(payload['htu'])}` };
    const iat = payload['iat'];
    if (typeof iat !== 'number' || Math.abs(Date.now() / 1000 - iat) > 60) {
      return { refusal: 'iat' };
    }
    if (typeof payload['jti'] !== 'string' || seenJtis.has(payload['jti'])) {
      return { refusal: 'jti used' };
    }
    if (
      accessToken === undefined
        ? 'ath' in payload
        : payload['ath'] !== (await sha256(accessToken))
    ) {
      return { refusal: 'ath' };
    }
    if (nonce !== undefined && payload['nonce'] !== nonce)
      return { refusal: 'nonce', nonce: true };
    seenJtis.add(payload['jti']);
    return { jkt: await calculateJwkThumbprint(jwk, 'sha256') };
  }

  function issue(jkt: string, scope: string): Response {
    const accessToken = `eyJhbGciOiJFUzM4NCIsInR5cCI6ImF0K2p3dCJ9.${base64url.encode(
      crypto.getRandomValues(new Uint8Array(24))
    )}.${base64url.encode(crypto.getRandomValues(new Uint8Array(32)))}`;
    tokens.set(accessToken, {
      jkt,
      scope,
      expiresAt: Date.now() + server.tokenLifetime * 1000,
    });
    server.issued.push(accessToken);
    return json(200, {
      access_token: accessToken,
      token_type: server.tokenType,
      expires_in: server.tokenLifetime,
      scope,
    });
  }

  async function tokenEndpoint(call: RecordedCall): Promise<Response> {
    const form = new URLSearchParams(call.body);
    const proof = await checkProof(
      call,
      TOKEN_ENDPOINT,
      undefined,
      server.tokenNonce
    );
    if ('refusal' in proof) {
      return proof.nonce === true
        ? json(
            400,
            {
              error: 'use_dpop_nonce',
              error_description:
                'Authorization server requires nonce in DPoP proof',
            },
            { 'dpop-nonce': server.tokenNonce as string }
          )
        : json(400, {
            error: 'invalid_dpop_proof',
            error_description: proof.refusal,
          });
    }
    if (form.get('resource') !== ADMIN_AUDIENCE)
      return json(400, { error: 'invalid_target' });
    const scope = form.get('scope') ?? '';
    const grant = form.get('grant_type');
    if (grant === 'client_credentials') {
      const assertion = form.get('client_assertion') ?? '';
      if (
        form.get('client_id') !== CLIENT_ID ||
        form.get('client_assertion_type') !==
          'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
      ) {
        return json(401, { error: 'invalid_client' });
      }
      try {
        const { payload } = await jwtVerify(assertion, pair.publicKey, {
          issuer: CLIENT_ID,
          subject: CLIENT_ID,
          audience: ISSUER,
          typ: 'client-authentication+jwt',
          maxTokenAge: 60,
        });
        if (
          typeof payload.jti !== 'string' ||
          seenJtis.has(`assertion:${payload.jti}`)
        ) {
          throw new Error('jti');
        }
        if ((payload.exp ?? 0) - (payload.iat ?? 0) > 60)
          throw new Error('lifetime');
        seenJtis.add(`assertion:${payload.jti}`);
      } catch {
        // The real endpoint's description names no credential; this one echoes it, to test the redaction.
        return json(401, {
          error: 'invalid_client',
          error_description: `client authentication failed for ${assertion}`,
        });
      }
      return issue(proof.jkt, scope);
    }
    if (grant === TOKEN_EXCHANGE) {
      const subject = form.get('subject_token') ?? '';
      if (
        form.get('subject_token_type') !==
          'urn:ietf:params:oauth:token-type:jwt' ||
        subject !== WORKLOAD_TOKEN ||
        spentWorkloadTokens.has(subject)
      ) {
        return json(400, {
          error: 'invalid_grant',
          error_description: `the workload token ${subject} is not accepted`,
        });
      }
      spentWorkloadTokens.add(subject);
      return issue(proof.jkt, scope);
    }
    return json(400, { error: 'unsupported_grant_type' });
  }

  async function adminCall(call: RecordedCall): Promise<Response> {
    const url = new URL(call.url);
    const authorization = call.headers.get('authorization') ?? '';
    const match = /^DPoP (\S+)$/.exec(authorization);
    const token = match === null ? undefined : tokens.get(match[1] as string);
    if (match === null || token === undefined) {
      return problem(
        401,
        'invalid_access_token',
        'The request carries no admin access token this listener accepts',
        {
          'www-authenticate': 'DPoP error="invalid_token"',
        }
      );
    }
    if (token.expiresAt <= Date.now()) {
      return problem(
        401,
        'access_token_expired',
        'The request carries no admin access token this listener accepts',
        {
          'www-authenticate': 'DPoP error="invalid_token"',
        }
      );
    }
    const proof = await checkProof(
      call,
      `${ADMIN_URL}${url.pathname}`,
      match[1],
      server.adminNonce
    );
    if ('refusal' in proof) {
      return proof.nonce === true
        ? problem(401, 'invalid_dpop_proof', 'invalid_dpop_proof', {
            'www-authenticate':
              'DPoP error="use_dpop_nonce", algs="ES256 EdDSA"',
            'dpop-nonce': server.adminNonce as string,
          })
        : problem(401, 'invalid_dpop_proof', proof.refusal, {
            'www-authenticate': 'DPoP error="invalid_dpop_proof"',
          });
    }
    if (proof.jkt !== token.jkt)
      return problem(
        401,
        'invalid_access_token',
        'the proof is not of the token key'
      );
    if (!url.pathname.startsWith(PREFIX))
      return problem(404, 'not_found', 'no such route');
    const [realmId, ...rest] = url.pathname.slice(PREFIX.length).split('/');
    const route = `${call.method} ${rest.join('/')}`;

    if (route === 'GET realms') {
      const limit = Number(url.searchParams.get('limit') ?? '50');
      const start = Number(url.searchParams.get('cursor') ?? '0');
      const items = server.realms.slice(start, start + limit);
      const next =
        start + limit < server.realms.length ? String(start + limit) : null;
      return json(200, { items, nextCursor: next });
    }
    if (route === 'POST approvals') {
      const body = JSON.parse(call.body) as {
        operation: string;
        params?: Record<string, string>;
        query?: Record<string, unknown>;
        body?: unknown;
        reason?: string;
      };
      approvalCounter += 1;
      const id = `0190f3a0-0000-7000-8000-${String(approvalCounter).padStart(12, '0')}`;
      const approval: FakeApproval = {
        id,
        realmId: realmId as string,
        status: 'pending',
        operation: body.operation,
        method: 'POST',
        params: body.params ?? {},
        query: body.query ?? {},
        reason: body.reason ?? null,
        requester: {
          kind: 'service_account',
          realmId: OPERATOR_REALM_ID,
          accountId: CLIENT_ID,
        },
        approvalsRequired: 1,
        approvals: [],
        createdAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 300_000).toISOString(),
        usedAt: null,
        approvalUrl: `${ISSUER}/approvals/${realmId}/${id}`,
        display: null,
        filedBody: JSON.stringify(body.body),
      };
      server.approvals.set(id, approval);
      const answer = answerOf(approval);
      return json(201, { ...answer, eligibleApprovers: 1 });
    }
    const approvalRoute = /^GET approvals\/([^/]+)$/.exec(route);
    if (approvalRoute !== null) {
      const approval = server.approvals.get(approvalRoute[1] as string);
      if (approval === undefined || approval.realmId !== realmId) {
        return problem(404, 'not_found', 'no such approval');
      }
      const answer = answerOf(approval);
      return json(200, answer);
    }
    if (route === 'POST imports/apply') {
      if (!token.scope.split(' ').includes('qauth:admin:security')) {
        return problem(
          403,
          'insufficient_scope',
          'the token lacks qauth:admin:security'
        );
      }
      const approvalId = call.headers.get('qauth-approval');
      const approval =
        approvalId === null ? undefined : server.approvals.get(approvalId);
      if (
        approval === undefined ||
        approval.status !== 'approved' ||
        approval.operation !== 'realms.imports.apply' ||
        approval.realmId !== realmId ||
        approval.filedBody !== call.body
      ) {
        // Every refusal of the gate answers the same code.
        return problem(
          403,
          'approval_required',
          'This operation needs a human approval'
        );
      }
      approval.status = 'consumed';
      approval.usedAt = new Date().toISOString();
      server.applied.push(JSON.parse(call.body));
      return json(200, { applied: true }, { etag: '"realm-v2"' });
    }
    return problem(404, 'not_found', 'no such route');
  }

  const server: FakeAdminServer = {
    calls: [],
    clientPrivateJwk,
    clientPublicKey: pair.publicKey,
    approvals: new Map(),
    realms: [],
    tokenLifetime: 900,
    tokenNonce: undefined,
    adminNonce: undefined,
    tokenType: 'DPoP',
    issued: [],
    applied: [],
    override: undefined,
    expireTokens() {
      for (const token of tokens.values()) token.expiresAt = 0;
    },
    decide(approvalId, status) {
      const approval = server.approvals.get(approvalId);
      if (approval === undefined) throw new Error(`no approval ${approvalId}`);
      approval.status = status;
    },
    async fetch(url, init) {
      const call: RecordedCall = {
        url,
        method: init.method ?? 'GET',
        headers: new Headers(init.headers),
        body: typeof init.body === 'string' ? init.body : '',
        redirect: init.redirect,
      };
      server.calls.push(call);
      const overridden = server.override?.(call);
      if (overridden !== undefined) return overridden;
      if (url === `${ISSUER}/.well-known/openid-configuration`) {
        return json(200, { issuer: ISSUER, token_endpoint: TOKEN_ENDPOINT });
      }
      if (url === TOKEN_ENDPOINT && call.method === 'POST')
        return tokenEndpoint(call);
      if (url.startsWith(`${ADMIN_URL}/`)) return adminCall(call);
      return new Response('not found', { status: 404 });
    },
  };
  return server;
}
