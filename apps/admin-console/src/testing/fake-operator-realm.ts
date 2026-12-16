/**
 * TEST SUPPORT: an operator realm in memory, for the console's tests and its
 * browser checks (#677). It plays the two public APIs the console is a client
 * of, the way QAuth answers them:
 *
 * - OpenID Connect: discovery, JWKS, the authorization endpoint (it signs the
 *   admin in at once: the passkey ceremony is the realm's, not the console's),
 *   the token endpoint (PKCE S256, `private_key_jwt` with the console's key,
 *   DPoP-bound tokens, refresh rotation), revocation and end-session.
 * - The admin API: `realms.get`, `realms.list`, `serverInfo.get`, the
 *   security operation `clients.create`, which answers `403
 *   approval_required` until an approval it names is approved, and
 *   `approvals.create` and `approvals.get`; and the administration of
 *   admins, admin roles, service accounts and workload issuers
 *   (`fake-administration.ts`, #679), whose every change is a security
 *   operation too. Every call must carry the DPoP-bound token and a proof of
 *   its key (RFC 9449 §7); a call without one is answered `401`.
 * - The approval page an approval links to: a form whose one button
 *   approves it, as the realm's page does once the admin's passkey answered
 *   (the passkey ceremony is the ceremony app's, tested in its own suite).
 *
 * It records every request it is sent. {@link FakeOperatorRealm.handle}
 * answers a `Request`, so `checks/serve.mts` serves it over HTTP with Node
 * alone. Erasable TypeScript only, for Node's type stripping. Never shipped:
 * nothing under `src/testing/` is part of the console's build.
 */
import {
  base64url,
  calculateJwkThumbprint,
  type CryptoKey,
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  importJWK,
  type JWK,
  jwtVerify,
  SignJWT,
} from 'jose';

import { createFakeAdministration } from './fake-administration.ts';

/** The id of the operator realm the fake serves. */
export const OPERATOR_REALM_ID = '0b9c4f6e-6c3e-4c84-9d0e-5f3b7d2a1c01';
/** A second realm, which only an operator-realm admin sees. */
export const TENANT_REALM_ID = '7d1e2f3a-4b5c-4d6e-8f70-81a2b3c4d5e6';
/** The console's client id at the fake realm. */
export const FAKE_CLIENT_ID = 'admin-console';
/** The signed-in admin's account. */
export const ADMIN_SUBJECT = '5a2b3c4d-1e2f-4a3b-8c4d-5e6f7a8b9c0d';
/** The admin's name in the ID token. */
export const ADMIN_NAME = 'Ada Operator';

/** The admin API's prefix. */
const ADMIN_PREFIX = '/admin/v1-rc.0/realms/';

/** One request the console sent. */
export interface RecordedRequest {
  readonly method: string;
  readonly url: string;
  readonly headers: Headers;
  readonly body: string;
}

/** An approval as the fake files it. */
interface FakeApproval {
  readonly id: string;
  readonly realmId: string;
  readonly operation: string;
  /** The path parameters it names, other than the realm. */
  readonly params: Readonly<Record<string, string>>;
  readonly body: unknown;
  status: 'pending' | 'approved' | 'denied' | 'cancelled' | 'consumed' | 'expired';
  readonly createdAt: string;
  readonly expiresAt: string;
}

interface IssuedCode {
  readonly subject: string;
  readonly challenge: string;
  readonly nonce: string;
  readonly redirectUri: string;
  readonly maxAge: string | null;
  used: boolean;
}

interface IssuedToken {
  readonly jkt: string;
  readonly authTime: number;
  readonly expiresAt: number;
}

export interface FakeOperatorRealmOptions {
  /** The realm's issuer, its OpenID endpoints under it. */
  readonly issuer: string;
  /** The admin API's base URL: an origin, its paths under `/admin/`. */
  readonly adminApiUrl: string;
  /** The public JWK of the console's client key. */
  readonly clientKey: JWK;
  /**
   * Whether the console's realm is the operator realm (default): `false`
   * makes it a realm of its own, whose admin sees that realm alone and
   * whom the admin API refuses the server info.
   */
  readonly operator?: boolean;
  /**
   * An operator-realm admin whose grants name the tenant realm alone: the
   * admin API answers 404 on every other realm, the operator realm included.
   */
  readonly tenantGrantOnly?: boolean;
  /** Whether a second admin's approval is recommended (default) or mandatory. */
  readonly twoAdmin?: 'recommended' | 'mandatory';
  /** How many other admins could approve; 0 shows the single-admin warning. Default 1. */
  readonly eligibleApprovers?: number;
}

export interface FakeOperatorRealm {
  /** The id of the realm the console signs in to. */
  readonly realmId: string;
  /** Every request the console sent, in order. */
  readonly requests: RecordedRequest[];
  /** The `fetch` to hand the console. */
  readonly fetch: (input: string | URL | Request, init?: RequestInit) => Promise<Response>;
  /** Answer one request. */
  handle(request: Request): Promise<Response>;
  /** The authorization endpoint's answer to `authorizationUrl`: the console's callback URL. */
  authorize(authorizationUrl: string): string;
  /** Decide the approval `approvalId`, as an admin would on its approval page. */
  decide(approvalId: string, decision: 'approved' | 'denied'): void;
  /** The approvals filed so far. */
  readonly approvals: () => readonly { readonly id: string; readonly status: string }[];
  /** The clients `clients.create` made: an operation runs only once approved. */
  readonly createdClients: () => readonly unknown[];
  /** The admin accounts of `realmId`, as `admins.list` would show them and those with no grant. */
  readonly adminAccounts: (realmId: string) => readonly unknown[];
  /** Sign `subject` in at the next sign-ins, as another admin of the realm. */
  signInAs(subject: string): void;
  /** Make the admin's sign-in older than five minutes, as a security operation refuses. */
  ageSignIn(seconds: number): void;
  /** Every token the realm issued: access, refresh and ID tokens. */
  readonly issuedTokens: () => readonly string[];
  /**
   * Make the admin API answer every call `500`, with `detail` in its problem;
   * with `options`, only the call `route` names (`POST clients`), with another
   * status and code, or no answer at all (`unreachable`).
   */
  failAdminApi(detail: string, options?: AdminFailureOptions): void;
}

/** How {@link FakeOperatorRealm.failAdminApi} fails a call. */
export interface AdminFailureOptions {
  /** The call to fail, as `<method> <path after the realm>`, such as `GET server-info`. Default: every call. */
  readonly route?: string;
  /** The problem's status. Default 500. */
  readonly status?: number;
  /** The problem's code. Default `internal_error`. */
  readonly code?: string;
  /** Answer nothing: the call fails as a network failure does. */
  readonly unreachable?: boolean;
}

/** A private JWK and its public half, for the console's client. */
export async function createClientKeyPair(): Promise<{ privateJwk: JWK; publicJwk: JWK }> {
  const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true });
  const kid = 'admin-console-test-key';
  return {
    privateJwk: { ...(await exportJWK(privateKey)), alg: 'ES256', kid },
    publicJwk: { ...(await exportJWK(publicKey)), alg: 'ES256', kid },
  };
}

const problem = (status: number, code: string, title: string, extra: Record<string, string> = {}) =>
  new Response(
    JSON.stringify({ type: 'about:blank', title, status, code, traceId: 'fake-trace-0001' }),
    {
      status,
      headers: { 'content-type': 'application/problem+json', ...extra },
    }
  );

const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });

/** Create the realm and its signing key. */
export async function createFakeOperatorRealm(
  options: FakeOperatorRealmOptions
): Promise<FakeOperatorRealm> {
  const { issuer } = options;
  const adminOrigin = new URL(options.adminApiUrl).origin;
  const operator = options.operator ?? true;
  const realmId = operator ? OPERATOR_REALM_ID : TENANT_REALM_ID;
  const { privateKey, publicKey } = await generateKeyPair('ES256');
  const signingJwk = { ...(await exportJWK(publicKey)), kid: 'fake-realm-key', alg: 'ES256' };
  const clientKey = (await importJWK(options.clientKey, 'ES256')) as CryptoKey;
  const metadata = {
    issuer,
    authorization_endpoint: `${issuer}/oauth/authorize`,
    token_endpoint: `${issuer}/oauth/token`,
    revocation_endpoint: `${issuer}/oauth/revoke`,
    end_session_endpoint: `${issuer}/oauth/end-session`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    authorization_response_iss_parameter_supported: true,
    code_challenge_methods_supported: ['S256'],
    id_token_signing_alg_values_supported: ['ES256'],
    token_endpoint_auth_methods_supported: ['private_key_jwt'],
    dpop_signing_alg_values_supported: ['ES256', 'EdDSA'],
  };

  const requests: RecordedRequest[] = [];
  const codes = new Map<string, IssuedCode>();
  // Who the next sign-in signs in: the admin, unless a test asks for another.
  let nextSubject = ADMIN_SUBJECT;
  const accessTokens = new Map<string, IssuedToken>();
  const refreshTokens = new Map<string, { jkt: string; authTime: number; used: boolean }>();
  const usedProofs = new Set<string>();
  const usedAssertions = new Set<string>();
  const approvals = new Map<string, FakeApproval>();
  const createdClients: unknown[] = [];
  const issued: string[] = [];
  let adminFailure: (AdminFailureOptions & { readonly detail: string }) | undefined;
  let signInAge = 0;
  let counter = 0;
  const administration = createFakeAdministration({
    operatorRealmId: OPERATOR_REALM_ID,
    tenantRealmId: TENANT_REALM_ID,
    adminSubject: ADMIN_SUBJECT,
    issuer,
  });

  const realms = [
    {
      id: OPERATOR_REALM_ID,
      name: 'Operator',
      operator: true,
      issuer: operator ? issuer : 'https://operator.example',
    },
    {
      id: TENANT_REALM_ID,
      name: 'Acme',
      operator: false,
      issuer: operator ? 'https://acme.example' : issuer,
    },
  ].map((realm) => ({
    ...realm,
    enabled: true,
    createdAt: '2026-11-01T00:00:00.000Z',
    updatedAt: '2026-11-01T00:00:00.000Z',
    hosts: [],
    sandboxOf: null,
    sandbox: null,
    policySchemaVersion: '1',
  }));
  /** A realm as the admin API represents it, its policies as they stand. */
  const realmOf = (realm: (typeof realms)[number]) => ({
    ...realm,
    policies: administration.policiesOf(realm.id),
  });

  /** Whether the token request carries a valid assertion of the console's key. */
  async function clientAuthenticated(body: URLSearchParams): Promise<boolean> {
    const assertion = body.get('client_assertion');
    if (assertion === null) return false;
    try {
      const { payload } = await jwtVerify(assertion, clientKey, {
        issuer: FAKE_CLIENT_ID,
        subject: FAKE_CLIENT_ID,
        audience: issuer,
      });
      if (typeof payload.jti !== 'string' || usedAssertions.has(payload.jti)) return false;
      usedAssertions.add(payload.jti);
      return true;
    } catch {
      return false;
    }
  }

  /** The thumbprint of a valid DPoP proof for `method` and `url`, or `undefined`. */
  async function proofOf(
    headers: Headers,
    method: string,
    url: string,
    accessToken?: string
  ): Promise<string | undefined> {
    const proof = headers.get('dpop');
    if (proof === null) return undefined;
    try {
      const header = decodeProtectedHeader(proof);
      if (header.typ !== 'dpop+jwt' || header.jwk === undefined || 'd' in header.jwk) {
        return undefined;
      }
      const key = await importJWK(header.jwk, header.alg);
      const { payload } = await jwtVerify(proof, key, { typ: 'dpop+jwt' });
      const target = new URL(url);
      target.search = '';
      if (
        payload['htm'] !== method ||
        payload['htu'] !== target.href ||
        typeof payload.jti !== 'string' ||
        usedProofs.has(payload.jti) ||
        Math.abs((payload.iat ?? 0) - Date.now() / 1000) > 60
      ) {
        return undefined;
      }
      if (accessToken !== undefined) {
        const digest = new Uint8Array(
          await crypto.subtle.digest('SHA-256', new TextEncoder().encode(accessToken))
        );
        if (payload['ath'] !== base64url.encode(digest)) return undefined;
      }
      usedProofs.add(payload.jti);
      return await calculateJwkThumbprint(header.jwk);
    } catch {
      return undefined;
    }
  }

  function issueTokens(jkt: string, authTime: number): Record<string, unknown> {
    counter += 1;
    const accessToken = `fake-access-token-${counter}-${crypto.randomUUID()}`;
    const refreshToken = `fake-refresh-token-${counter}-${crypto.randomUUID()}`;
    accessTokens.set(accessToken, {
      jkt,
      authTime,
      expiresAt: Math.floor(Date.now() / 1000) + 900,
    });
    refreshTokens.set(refreshToken, { jkt, authTime, used: false });
    issued.push(accessToken, refreshToken);
    return {
      access_token: accessToken,
      token_type: 'DPoP',
      expires_in: 900,
      refresh_token: refreshToken,
      scope: 'openid qauth:admin:read qauth:admin:write qauth:admin:security',
    };
  }

  async function token(request: Request, text: string): Promise<Response> {
    const body = new URLSearchParams(text);
    if (!(await clientAuthenticated(body))) return json(401, { error: 'invalid_client' });
    const jkt = await proofOf(request.headers, 'POST', metadata.token_endpoint);
    if (jkt === undefined) return json(400, { error: 'invalid_dpop_proof' });
    if (body.get('grant_type') === 'refresh_token') {
      const presented = refreshTokens.get(body.get('refresh_token') ?? '');
      if (presented === undefined || presented.used || presented.jkt !== jkt) {
        return json(400, { error: 'invalid_grant' });
      }
      presented.used = true;
      return json(200, issueTokens(jkt, presented.authTime));
    }
    const code = codes.get(body.get('code') ?? '');
    const verifier = body.get('code_verifier') ?? '';
    const challenge = base64url.encode(
      new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)))
    );
    if (
      code === undefined ||
      code.used ||
      code.redirectUri !== body.get('redirect_uri') ||
      challenge !== code.challenge
    ) {
      return json(400, { error: 'invalid_grant' });
    }
    code.used = true;
    const now = Math.floor(Date.now() / 1000);
    const authTime = now - signInAge;
    const idToken = await new SignJWT({
      nonce: code.nonce,
      auth_time: authTime,
      sid: `fake-session-${counter}`,
      name: ADMIN_NAME,
      amr: ['hwk', 'user'],
    })
      .setProtectedHeader({ alg: 'ES256', typ: 'JWT', kid: 'fake-realm-key' })
      .setIssuer(issuer)
      .setSubject(code.subject)
      .setAudience(FAKE_CLIENT_ID)
      .setIssuedAt(now)
      .setExpirationTime(now + 900)
      .sign(privateKey);
    issued.push(idToken);
    return json(200, { ...issueTokens(jkt, authTime), id_token: idToken });
  }

  function authorize(authorizationUrl: string): string {
    const query = new URL(authorizationUrl).searchParams;
    counter += 1;
    const code = `fake-code-${counter}-${crypto.randomUUID()}`;
    const redirectUri = query.get('redirect_uri') ?? '';
    codes.set(code, {
      subject: nextSubject,
      challenge: query.get('code_challenge') ?? '',
      nonce: query.get('nonce') ?? '',
      redirectUri,
      maxAge: query.get('max_age'),
      used: false,
    });
    // A fresh sign-in (`max_age=0`) asks for the passkey again: the sign-in is new.
    if (query.get('max_age') === '0') signInAge = 0;
    const callback = new URL(redirectUri);
    callback.searchParams.set('code', code);
    callback.searchParams.set('state', query.get('state') ?? '');
    callback.searchParams.set('iss', issuer);
    return callback.href;
  }

  function failed(failure: AdminFailureOptions & { readonly detail: string }): Response {
    // What fetch does when nothing answers.
    if (failure.unreachable === true) throw new TypeError('fetch failed');
    const status = failure.status ?? 500;
    return new Response(
      JSON.stringify({
        type: 'about:blank',
        title: status === 500 ? 'Internal Server Error' : 'Refused',
        status,
        code: failure.code ?? 'internal_error',
        detail: failure.detail,
      }),
      { status, headers: { 'content-type': 'application/problem+json' } }
    );
  }

  /** The admin API's answer: every call DPoP-bound, then by path. */
  async function admin(request: Request, text: string): Promise<Response> {
    if (adminFailure !== undefined && adminFailure.route === undefined) {
      return failed(adminFailure);
    }
    const url = new URL(request.url);
    const [scheme, accessToken] = (request.headers.get('authorization') ?? '').split(' ');
    const held = accessTokens.get(accessToken ?? '');
    if (scheme !== 'DPoP' || held === undefined || held.expiresAt <= Date.now() / 1000) {
      return problem(401, 'invalid_token', 'Unauthorized', {
        'www-authenticate': 'DPoP error="invalid_token"',
      });
    }
    const jkt = await proofOf(request.headers, request.method, request.url, accessToken);
    if (jkt !== held.jkt) {
      return problem(401, 'invalid_dpop_proof', 'Unauthorized', {
        'www-authenticate': 'DPoP error="invalid_dpop_proof"',
      });
    }
    if (!url.pathname.startsWith(ADMIN_PREFIX)) return problem(404, 'not_found', 'Not Found');
    const [pathRealm, ...rest] = url.pathname.slice(ADMIN_PREFIX.length).split('/');
    // A realm-local admin reaches their realm alone; the operator realm's admin, every realm.
    if (pathRealm !== realmId && !(operator && realms.some((realm) => realm.id === pathRealm))) {
      return problem(404, 'not_found', 'Not Found');
    }
    if (options.tenantGrantOnly === true && pathRealm !== TENANT_REALM_ID) {
      return problem(404, 'realm_not_found', 'Not Found');
    }
    const route = `${request.method} ${rest.join('/')}`;
    if (adminFailure !== undefined && adminFailure.route === route) return failed(adminFailure);
    if (route === 'GET ') {
      const realm = realms.find((candidate) => candidate.id === pathRealm);
      return json(200, realm === undefined ? undefined : realmOf(realm), {
        etag: administration.etagOf(pathRealm as string),
      });
    }
    if (route === 'GET realms') {
      const items = operator ? realms : realms.filter((realm) => realm.id === realmId);
      return json(200, { items: items.map(realmOf), nextCursor: null });
    }
    if (route === 'GET server-info') {
      if (!operator) return problem(403, 'forbidden', 'Forbidden');
      return json(200, {
        version: '0.4.0-rc.1',
        switches: [
          {
            name: 'ADMIN_API_ENABLED',
            enabled: true,
            enabledByDefault: false,
            description: 'Serve the admin API on its own listener.',
          },
          {
            name: 'WALLET_FEDERATION_ENABLED',
            enabled: false,
            enabledByDefault: false,
            description: 'Let users sign in with a Verifiable Credential wallet.',
          },
        ],
        experimental: [
          {
            feature: 'plugin-api',
            title: 'Plugin API',
            description: 'Load AuthMethod plugins from npm packages.',
            docs: 'https://docs.qauth.dev/reference/experimental-features/#plugin-api',
          },
        ],
      });
    }
    if (route === 'POST approvals') return fileApproval(pathRealm as string, text);
    if (request.method === 'GET' && rest[0] === 'approvals' && rest.length === 2) {
      const approval = approvals.get(rest[1] as string);
      if (approval === undefined || approval.realmId !== pathRealm) {
        return problem(404, 'not_found', 'Not Found');
      }
      return json(200, approvalBody(approval));
    }
    if (route === 'POST clients') {
      return securityOperation(
        request,
        held,
        pathRealm as string,
        'clients.create',
        text,
        {},
        () => {
          const created = { id: crypto.randomUUID(), ...(JSON.parse(text) as object) };
          createdClients.push(created);
          return json(201, created);
        }
      );
    }
    let body: unknown;
    try {
      body = text === '' ? undefined : JSON.parse(text);
    } catch {
      return problem(400, 'invalid_request', 'Bad Request');
    }
    const handled = administration.route(
      request.method,
      rest,
      pathRealm as string,
      body,
      request.headers
    );
    if (handled === undefined) return problem(404, 'not_found', 'Not Found');
    if (!handled.security) return handled.run();
    return securityOperation(
      request,
      held,
      pathRealm as string,
      handled.operation,
      text,
      handled.params,
      handled.run
    );
  }

  /** A security operation: the approval it names, approved, lets `run` run once. */
  function securityOperation(
    request: Request,
    held: IssuedToken,
    pathRealm: string,
    operation: string,
    text: string,
    params: Readonly<Record<string, string>>,
    run: () => Response
  ): Response {
    if (Math.floor(Date.now() / 1000) - held.authTime > 300) {
      return problem(401, 'insufficient_user_authentication', 'Unauthorized');
    }
    const approvalId = request.headers.get('qauth-approval');
    const approval = approvalId === null ? undefined : approvals.get(approvalId);
    if (approval === undefined || approval.status !== 'approved') {
      return problem(403, 'approval_required', 'Approval required');
    }
    if (
      approval.realmId !== pathRealm ||
      approval.operation !== operation ||
      JSON.stringify(approval.params) !== JSON.stringify(params) ||
      JSON.stringify(approval.body) !== JSON.stringify(text === '' ? undefined : JSON.parse(text))
    ) {
      return problem(403, 'approval_mismatch', 'Approval mismatch');
    }
    approval.status = 'consumed';
    return run();
  }

  function fileApproval(pathRealm: string, text: string): Response {
    const body = JSON.parse(text) as {
      operation: string;
      params?: Record<string, string>;
      body?: unknown;
    };
    const id = crypto.randomUUID();
    const now = Date.now();
    const approval: FakeApproval = {
      id,
      realmId: pathRealm,
      operation: body.operation,
      params: body.params ?? {},
      body: body.body,
      status: 'pending',
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + 5 * 60_000).toISOString(),
    };
    approvals.set(id, approval);
    return json(201, approvalBody(approval));
  }

  function approvalBody(approval: FakeApproval): Record<string, unknown> {
    const twoAdmin = options.twoAdmin ?? 'recommended';
    return {
      id: approval.id,
      realmId: approval.realmId,
      status: approval.status,
      operation: approval.operation,
      method: 'POST',
      params: approval.params,
      query: {},
      reason: null,
      requester: { kind: 'human', realmId, accountId: ADMIN_SUBJECT },
      approvalsRequired: twoAdmin === 'mandatory' ? 2 : 1,
      approvals: [],
      createdAt: approval.createdAt,
      expiresAt: approval.expiresAt,
      usedAt: null,
      approvalUrl: `${issuer}/approvals/${approval.realmId}/${approval.id}`,
      display:
        approval.status === 'pending'
          ? { operation: approval.operation, title: titleOf(approval), fields: [], reason: null }
          : null,
      twoAdmin,
      eligibleApprovers: options.eligibleApprovers ?? 1,
    };
  }

  /** What the approval page calls the approval's operation. */
  function titleOf(approval: FakeApproval): string {
    return administration.titleOf(approval.operation) ?? 'Create a client';
  }

  /**
   * The approval page at `approvalUrl`: a form whose one button approves the
   * approval, as the realm's page does once the admin's passkey answered.
   */
  function approvalPage(request: Request, approvalId: string): Response {
    const approval = approvals.get(approvalId);
    if (approval === undefined) return new Response('not found', { status: 404 });
    if (request.method === 'POST' && approval.status === 'pending') approval.status = 'approved';
    const title = titleOf(approval)
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;');
    const body =
      approval.status === 'pending'
        ? `<p>Approve this request with your passkey.</p><form method="post"><button type="submit">Approve with a passkey</button></form>`
        : `<p role="status">This request is ${approval.status}. You may close this page.</p>`;
    return new Response(
      `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title></head><body><main><h1>${title}</h1>${body}</main></body></html>`,
      { status: 200, headers: { 'content-type': 'text/html; charset=utf-8' } }
    );
  }

  async function handle(request: Request): Promise<Response> {
    const text = request.method === 'GET' || request.method === 'HEAD' ? '' : await request.text();
    requests.push({
      method: request.method,
      url: request.url,
      headers: request.headers,
      body: text,
    });
    const url = new URL(request.url);
    const href = `${url.origin}${url.pathname}`;
    if (url.origin === adminOrigin && url.pathname.startsWith('/admin/')) {
      return admin(request, text);
    }
    if (href === `${issuer}/.well-known/openid-configuration`) return json(200, metadata);
    if (href.startsWith(`${issuer}/approvals/`)) {
      const [, approvalId] = href.slice(`${issuer}/approvals/`.length).split('/');
      if (approvalId !== undefined && (request.method === 'GET' || request.method === 'POST')) {
        return approvalPage(request, approvalId);
      }
    }
    if (href === metadata.jwks_uri) return json(200, { keys: [signingJwk] });
    if (href === metadata.authorization_endpoint && request.method === 'GET') {
      return new Response(null, { status: 302, headers: { location: authorize(request.url) } });
    }
    if (href === metadata.token_endpoint && request.method === 'POST') {
      return token(request, text);
    }
    if (href === metadata.revocation_endpoint && request.method === 'POST') {
      const body = new URLSearchParams(text);
      if (!(await clientAuthenticated(body))) return json(401, { error: 'invalid_client' });
      const presented = refreshTokens.get(body.get('token') ?? '');
      if (presented !== undefined) presented.used = true;
      return new Response(null, { status: 200 });
    }
    if (href === metadata.end_session_endpoint && request.method === 'GET') {
      const back = url.searchParams.get('post_logout_redirect_uri');
      return back === null
        ? new Response('signed out', { status: 200 })
        : new Response(null, { status: 302, headers: { location: back } });
    }
    return new Response('not found', { status: 404 });
  }

  return {
    realmId,
    requests,
    fetch: (input, init) =>
      handle(input instanceof Request ? input : new Request(String(input), init)),
    handle,
    authorize,
    decide(approvalId, decision) {
      const approval = approvals.get(approvalId);
      if (approval === undefined) throw new Error(`no approval ${approvalId}`);
      approval.status = decision;
    },
    approvals: () => [...approvals.values()].map(({ id, status }) => ({ id, status })),
    createdClients: () => [...createdClients],
    adminAccounts: (id) => administration.accounts(id),
    issuedTokens: () => [...issued],
    signInAs(subject) {
      nextSubject = subject;
    },
    failAdminApi(detail, options = {}) {
      adminFailure = { ...options, detail };
    },
    ageSignIn(seconds) {
      signInAge = seconds;
      for (const [token, held] of accessTokens) {
        accessTokens.set(token, { ...held, authTime: held.authTime - seconds });
      }
    },
  };
}
