/**
 * TEST SUPPORT: an operator realm in memory, for the console's tests and its
 * browser checks (#677). It plays the two public APIs the console is a client
 * of, the way QAuth answers them:
 *
 * - OpenID Connect: discovery, JWKS, the authorization endpoint (it signs the
 *   admin in at once: the passkey ceremony is the realm's, not the console's),
 *   the token endpoint (PKCE S256, `private_key_jwt` with the console's key,
 *   DPoP-bound tokens, refresh rotation), revocation and end-session.
 * - The admin API: `realms.get`, `realms.list`, `serverInfo.get`,
 *   `search.run` and `tokens.inspect` (`fake-search.ts`, #607), the realm
 *   lifecycle (`fake-realms.ts`, #1505), the
 *   security operation `clients.create`, which answers `403
 *   approval_required` until an approval it names is approved, and
 *   `approvals.create`, `approvals.get`, `approvals.list` (each request with
 *   where the caller stands towards it) and `approvals.cancel` (#680); and
 *   the administration of admins, admin roles, service accounts, workload
 *   issuers and the mandatory two-admin set (`fake-administration.ts`, #679,
 *   #680), whose every change is a security operation too. A request's
 *   requester is the admin the token was issued to. Every call must carry the DPoP-bound token and a proof of
 *   its key (RFC 9449 §7); a call without one is answered `401`.
 * - The approval page an approval links to: a form whose one button
 *   approves it, as the realm's page does once the admin's passkey answered
 *   (the passkey ceremony is the ceremony app's, tested in its own suite).
 *   Each press is one approval; the request is approved once it holds as
 *   many as it needs.
 * - A few approval requests of the operator realm, filed before the run with
 *   fixed dates (#680): the approvals screen reads the same on every run.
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

import {
  createFakeAdministration,
  type FakeAdministrationSeeds,
} from './fake-administration.ts';
import { ADVERTISED_GRANT_TYPES } from './fake-clients.ts';
import {
  createFakeRealms,
  type FakeRealm,
  realmsTitleOf,
} from './fake-realms.ts';
import type { FakeReviewNotice } from './fake-resource-servers.ts';
import { inspectionOf, searchOf } from './fake-search.ts';
import type { FakeInvitationMail } from './fake-users.ts';

/** The id of the operator realm the fake serves. */
export const OPERATOR_REALM_ID = '0b9c4f6e-6c3e-4c84-9d0e-5f3b7d2a1c01';
/** A second realm, which only an operator-realm admin sees. */
export const TENANT_REALM_ID = '7d1e2f3a-4b5c-4d6e-8f70-81a2b3c4d5e6';
/** A third realm, Globex, which holds no account (#681): only an operator-realm admin sees it. */
export const EMPTY_REALM_ID = '3e4f5a6b-7c8d-4e9f-8a0b-1c2d3e4f5a6b';
/** The console's client id at the fake realm. */
export const FAKE_CLIENT_ID = 'admin-console';
/** The signed-in admin's account. */
export const ADMIN_SUBJECT = '5a2b3c4d-1e2f-4a3b-8c4d-5e6f7a8b9c0d';
/** The admin's name in the ID token. */
export const ADMIN_NAME = 'Ada Operator';
/**
 * A second security admin of the operator realm, granted a week before 2030: it approves nothing
 * yet. Its grant names the operator realm alone, so the admin API lists it no other realm, as it
 * does to any admin in simple mode (#1505).
 */
export const SECOND_ADMIN_SUBJECT = '6c7d8e9f-0a1b-4c2d-8e3f-4a5b6c7d8e9f';
/** An operator-realm security admin whose grant names the tenant realm alone. */
export const ACME_ADMIN_SUBJECT = '2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e';

/**
 * The cookie that names the admin a browser of the browser checks is signed in as
 * (`checks/serve.mts`); the approval page gives its approval as that admin, as the realm's page
 * gives it as the admin whose passkey answered. Without it, the approval is {@link ADMIN_SUBJECT}'s.
 */
export const APPROVER_COOKIE = 'qauth-checks-admin';

/** Each admin's name in the ID token; any other account is {@link ADMIN_NAME}. */
const ADMIN_NAMES: Readonly<Record<string, string>> = {
  [SECOND_ADMIN_SUBJECT]: 'Grace Second',
  [ACME_ADMIN_SUBJECT]: 'Ines Acme',
};

/** Why a caller may not approve a request, as `approvals.list` names it. */
export type FakeCallerRefusal =
  | 'own_request'
  | 'already_approved'
  | 'not_pending'
  | 'recent_change'
  | 'requester_passkey'
  | 'shared_passkey'
  | 'no_passkey'
  | 'no_factor';

/** The realm-file import a service account filed from CI (#707), waiting for a person's approval. */
export const SERVICE_ACCOUNT_IMPORT_APPROVAL_ID =
  'e6000000-0000-4000-8000-000000000006';
/** The account of the operator realm's service account `ci-deployer`, which filed it. */
export const CI_SERVICE_ACCOUNT_USER = 'c3000000-0000-4000-8000-0000000000a1';
/** The admin API's prefix. */
const ADMIN_PREFIX = '/admin/v1-rc.0/realms/';

/** One request the console sent. */
export interface RecordedRequest {
  readonly method: string;
  readonly url: string;
  readonly headers: Headers;
  readonly body: string;
}

/** One approval a request holds. */
interface FakeGivenApproval {
  readonly accountId: string;
  readonly credential: string;
  readonly approvedAt: string;
}

/** An approval as the fake files it. */
interface FakeApproval {
  readonly id: string;
  readonly realmId: string;
  readonly operation: string;
  readonly method: string;
  /** The path parameters it names, other than the realm. */
  readonly params: Readonly<Record<string, string>>;
  readonly body: unknown;
  /** The account that filed it. */
  readonly requester: string;
  /** Whether a person or a service account filed it; a person, when absent. */
  readonly requesterKind?: 'human' | 'service_account';
  /** The requester's note, as they typed it. */
  readonly reason: string | null;
  readonly approvalsRequired: number;
  readonly approvals: FakeGivenApproval[];
  status:
    | 'pending'
    | 'approved'
    | 'denied'
    | 'cancelled'
    | 'consumed'
    | 'expired';
  readonly createdAt: string;
  readonly expiresAt: string;
  usedAt: string | null;
  /** Filed before the run (#680): {@link FakeOperatorRealm.approvals} leaves it out. */
  readonly seeded?: true;
  /** A refusal the rules here cannot reach (a passkey's), by caller. */
  readonly refusalFor?: Readonly<Record<string, FakeCallerRefusal>>;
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
  /** The admin it was issued to. */
  readonly subject: string;
  /** The sign-in it was issued in, which a refresh keeps. */
  readonly session: string;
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
  /**
   * The most realms one page of `realms.list` holds, whatever the console asks: a smaller page
   * leaves the paired sandboxes past the first page (#707). Default: every realm.
   */
  readonly realmPageSize?: number;
  /** What the realms' administration holds besides its seeds. Default: nothing. */
  readonly administration?: FakeAdministrationSeeds;
  /** Simple mode (#1505): the operator realm is the deployment's only realm. Default `false`. */
  readonly simpleMode?: boolean;
  /** No live realm has its paired sandbox yet (`fake-realms.ts`). Default `false`. */
  readonly unpaired?: boolean;
  /** The operator realm has a second service account and workload issuer. Default `false`. */
  readonly twoServiceAccounts?: boolean;
  /**
   * Whether a realm is seen by the sign-in that created it alone (`fake-realms.ts`, #1505), as the
   * browser checks need, which share the fake and run in parallel. Default `false`.
   */
  readonly privateRealms?: boolean;
  /**
   * The key the realm signs its tokens with, from {@link createSigningKeyPair}. Default: a key of its
   * own. The browser checks serve one realm for each walk of a replay behind one issuer, whose key
   * the console reads once.
   */
  readonly signingKey?: SigningKeyPair;
  /**
   * How each approval is decided as soon as it is filed, for a page whose step-up the approval page
   * is no part of. Default: it waits for {@link FakeOperatorRealm.decide} or the approval page.
   */
  readonly decidesApprovals?: 'approved' | 'denied';
  /** How long after it is filed that decision comes, in milliseconds. Default: at once. */
  readonly decidesAfter?: number;
  /** Whether the server's Authority Tree is on, and serves the agents of a user (#1730). Default `true`. */
  readonly authorityTree?: boolean;
  /**
   * The signed-in admin holds the role `viewer` alone: their token has the scope of reads, and every
   * other call is refused. Default `false`.
   */
  readonly viewer?: boolean;
  /** A service account asks each required action of an account a moment before the admin does. */
  readonly askedMeanwhile?: boolean;
}

/** The key pair a realm signs its tokens with. */
export interface SigningKeyPair {
  readonly privateKey: CryptoKey;
  readonly publicKey: CryptoKey;
}

/** What a realm's own pages show of it ({@link FakeOperatorRealm.pageSettingsOf}). */
export interface FakePageSettings {
  readonly brand: unknown;
  readonly localization: unknown;
  readonly logos: readonly {
    readonly scheme: 'light' | 'dark';
    readonly width: number;
    readonly height: number;
    readonly sha256: string;
    /** The PNG, in base64. */
    readonly image: string;
  }[];
}

export interface FakeOperatorRealm {
  /** The id of the realm the console signs in to. */
  readonly realmId: string;
  /** Every request the console sent, in order. */
  readonly requests: RecordedRequest[];
  /** The `fetch` to hand the console. */
  readonly fetch: (
    input: string | URL | Request,
    init?: RequestInit
  ) => Promise<Response>;
  /** Answer one request. */
  handle(request: Request): Promise<Response>;
  /** The authorization endpoint's answer to `authorizationUrl`: the console's callback URL. */
  authorize(authorizationUrl: string): string;
  /**
   * The logout token the realm sends the console when the newest session signed in ends elsewhere
   * (OpenID Connect Back-Channel Logout 1.0 §2.4), with `claims` in place of its own.
   */
  logoutToken(claims?: Readonly<Record<string, unknown>>): Promise<string>;
  /** Decide the approval `approvalId`, as an admin would on its approval page. */
  decide(approvalId: string, decision: 'approved' | 'denied'): void;
  /** The approvals filed so far, those filed before the run left out. */
  readonly approvals: () => readonly {
    readonly id: string;
    readonly status: string;
  }[];
  /** The approvals of every kind, as the fake holds them: who filed each and how many it holds. */
  readonly approvalRecords: () => readonly {
    readonly id: string;
    readonly realmId: string;
    readonly operation: string;
    readonly requester: string;
    readonly reason: string | null;
    readonly status: string;
    readonly approvals: number;
  }[];
  /** The clients `clients.create` made: an operation runs only once approved. */
  readonly createdClients: () => readonly unknown[];
  /** The admin accounts of `realmId`, as `admins.list` would show them and those with no grant. */
  readonly adminAccounts: (realmId: string) => readonly unknown[];
  /** The accounts of a realm (`users.*`, #681), as `users.get` answers them. */
  readonly userAccounts: (
    realmId: string
  ) => readonly Record<string, unknown>[];
  /** The set-up mails `users.create` sent, oldest first: whom to, never the link. */
  readonly invitationMails: () => readonly FakeInvitationMail[];
  /** The mails the admin API sent developers on an approval or a rejection (#705), oldest first. */
  readonly reviewNotices: () => readonly FakeReviewNotice[];
  /** The realm file `realmId` holds now (#707), as `realms.export` answers it. */
  readonly realmFileOf: (
    realmId: string
  ) => Record<string, unknown> | undefined;
  /** The bodies of the realm-file imports that ran (#707), oldest first. */
  readonly appliedImports: () => readonly Record<string, unknown>[];
  /**
   * What the realm's own pages show of it (#1599): its `brand` and `localization` policies, and
   * its logos with their bytes. An auth server reads the same for a step read; the end-to-end
   * test of the brand hands it to the ceremony app's checks.
   */
  readonly pageSettingsOf: (realmId: string) => FakePageSettings;
  /** The realm's stored brand logo of `scheme` (#695), as the admin API shows it, or `null`. */
  readonly brandLogoOf: (
    realmId: string,
    scheme: 'light' | 'dark'
  ) => Record<string, unknown> | null;
  /** Sign `subject` in at the next sign-ins, as another admin of the realm. */
  signInAs(subject: string): void;
  /** Make the admin's sign-in older than five minutes, as a security operation refuses. */
  ageSignIn(seconds: number): void;
  /** Whether this realm issued `credential`: a code, an access token or a refresh token. */
  issued(credential: string): boolean;
  /** Whether the approval `approvalId` was filed at this realm. */
  hasApproval(approvalId: string): boolean;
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
  /** The realm whose call fails. Default: whichever realm the call names. */
  readonly realm?: string;
  /** The problem's status. Default 500. */
  readonly status?: number;
  /** The problem's code. Default `internal_error`. */
  readonly code?: string;
  /** The problem's `trace_id`, which the console shows. Default: none. */
  readonly traceId?: string;
  /** Answer nothing: the call fails as a network failure does. */
  readonly unreachable?: boolean;
}

/** A key pair for {@link FakeOperatorRealmOptions.signingKey}. */
export const createSigningKeyPair = (): Promise<SigningKeyPair> =>
  generateKeyPair('ES256');

/** A private JWK and its public half, for the console's client. */
export async function createClientKeyPair(): Promise<{
  privateJwk: JWK;
  publicJwk: JWK;
}> {
  const { privateKey, publicKey } = await generateKeyPair('ES256', {
    extractable: true,
  });
  const kid = 'admin-console-test-key';
  return {
    privateJwk: { ...(await exportJWK(privateKey)), alg: 'ES256', kid },
    publicJwk: { ...(await exportJWK(publicKey)), alg: 'ES256', kid },
  };
}

const problem = (
  status: number,
  code: string,
  title: string,
  extra: Record<string, string> = {}
) =>
  new Response(
    JSON.stringify({
      type: 'about:blank',
      title,
      status,
      code,
      traceId: 'fake-trace-0001',
    }),
    {
      status,
      headers: { 'content-type': 'application/problem+json', ...extra },
    }
  );

const json = (
  status: number,
  body: unknown,
  headers: Record<string, string> = {}
) =>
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
  const { privateKey, publicKey } =
    options.signingKey ?? (await createSigningKeyPair());
  const signingJwk = {
    ...(await exportJWK(publicKey)),
    kid: 'fake-realm-key',
    alg: 'ES256',
  };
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
    // The grants the client screens offer a switch of (#701): the device grant, and no ID-JAG.
    grant_types_supported: [...ADVERTISED_GRANT_TYPES],
  };

  const requests: RecordedRequest[] = [];
  const codes = new Map<string, IssuedCode>();
  // Who the next sign-in signs in: the admin, unless a test asks for another.
  let nextSubject = ADMIN_SUBJECT;
  const accessTokens = new Map<string, IssuedToken>();
  const refreshTokens = new Map<
    string,
    {
      subject: string;
      session: string;
      jkt: string;
      authTime: number;
      used: boolean;
    }
  >();
  const usedProofs = new Set<string>();
  const usedAssertions = new Set<string>();
  const approvals = new Map<string, FakeApproval>();
  const createdClients: unknown[] = [];
  const issued: string[] = [];
  let adminFailure:
    | (AdminFailureOptions & { readonly detail: string })
    | undefined;
  let signInAge = 0;
  let counter = 0;
  /** The newest session an ID token named, by its `sid`. */
  let newestSession = '';
  const administration = createFakeAdministration({
    operatorRealmId: OPERATOR_REALM_ID,
    tenantRealmId: TENANT_REALM_ID,
    emptyRealmId: EMPTY_REALM_ID,
    adminSubject: ADMIN_SUBJECT,
    acmeAdminSubject: ACME_ADMIN_SUBJECT,
    issuer,
    seeds: options.administration ?? {},
    twoServiceAccounts: options.twoServiceAccounts === true,
    askedMeanwhile: options.askedMeanwhile === true,
    authorityTree: options.authorityTree !== false,
    viewer: options.viewer === true,
  });
  for (const seeded of seededApprovals()) approvals.set(seeded.id, seeded);

  // The deployment's realms (#707, #1505): the operator realm, Acme, Globex and their sandboxes.
  const realms = createFakeRealms({
    operatorRealmId: OPERATOR_REALM_ID,
    tenantRealmId: TENANT_REALM_ID,
    emptyRealmId: EMPTY_REALM_ID,
    issuer,
    operator,
    simpleMode: options.simpleMode === true,
    unpaired: options.unpaired === true,
    privateToSession: options.privateRealms === true,
    etagOf: administration.etagOf,
    raiseVersion: administration.raiseVersion,
  });
  /** The realms the admin of `held` reaches: every realm, or those their grant names. */
  function reachedBy(held: IssuedToken): readonly FakeRealm[] {
    const seen = realms.seenBy(held.session);
    if (!operator) return seen.filter((realm) => realm.id === realmId);
    if (options.tenantGrantOnly === true) {
      return seen.filter((realm) => realm.id === TENANT_REALM_ID);
    }
    // The second admin's grant names the operator realm alone.
    return held.subject === SECOND_ADMIN_SUBJECT
      ? seen.filter((realm) => realm.operator)
      : seen;
  }
  /** A realm as the admin API represents it, its policies as they stand. */
  const realmOf = (realm: FakeRealm) => ({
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
      if (typeof payload.jti !== 'string' || usedAssertions.has(payload.jti))
        return false;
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
      if (
        header.typ !== 'dpop+jwt' ||
        header.jwk === undefined ||
        'd' in header.jwk
      ) {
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
          await crypto.subtle.digest(
            'SHA-256',
            new TextEncoder().encode(accessToken)
          )
        );
        if (payload['ath'] !== base64url.encode(digest)) return undefined;
      }
      usedProofs.add(payload.jti);
      return await calculateJwkThumbprint(header.jwk);
    } catch {
      return undefined;
    }
  }

  function issueTokens(
    { subject, session }: Pick<IssuedToken, 'subject' | 'session'>,
    jkt: string,
    authTime: number
  ): Record<string, unknown> {
    counter += 1;
    const accessToken = `fake-access-token-${counter}-${crypto.randomUUID()}`;
    const refreshToken = `fake-refresh-token-${counter}-${crypto.randomUUID()}`;
    accessTokens.set(accessToken, {
      subject,
      session,
      jkt,
      authTime,
      expiresAt: Math.floor(Date.now() / 1000) + 900,
    });
    refreshTokens.set(refreshToken, {
      subject,
      session,
      jkt,
      authTime,
      used: false,
    });
    issued.push(accessToken, refreshToken);
    return {
      access_token: accessToken,
      token_type: 'DPoP',
      expires_in: 900,
      refresh_token: refreshToken,
      scope:
        options.viewer === true
          ? 'openid qauth:admin:read'
          : 'openid qauth:admin:read qauth:admin:write qauth:admin:security',
    };
  }

  async function token(request: Request, text: string): Promise<Response> {
    const body = new URLSearchParams(text);
    if (!(await clientAuthenticated(body)))
      return json(401, { error: 'invalid_client' });
    const jkt = await proofOf(request.headers, 'POST', metadata.token_endpoint);
    if (jkt === undefined) return json(400, { error: 'invalid_dpop_proof' });
    if (body.get('grant_type') === 'refresh_token') {
      const presented = refreshTokens.get(body.get('refresh_token') ?? '');
      if (presented === undefined || presented.used || presented.jkt !== jkt) {
        return json(400, { error: 'invalid_grant' });
      }
      presented.used = true;
      return json(200, issueTokens(presented, jkt, presented.authTime));
    }
    const code = codes.get(body.get('code') ?? '');
    const verifier = body.get('code_verifier') ?? '';
    const challenge = base64url.encode(
      new Uint8Array(
        await crypto.subtle.digest(
          'SHA-256',
          new TextEncoder().encode(verifier)
        )
      )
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
    const session = `fake-session-${counter}`;
    newestSession = session;
    const idToken = await new SignJWT({
      nonce: code.nonce,
      auth_time: authTime,
      sid: session,
      name: ADMIN_NAMES[code.subject] ?? ADMIN_NAME,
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
    return json(200, {
      ...issueTokens({ subject: code.subject, session }, jkt, authTime),
      id_token: idToken,
    });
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

  function failed(
    failure: AdminFailureOptions & { readonly detail: string }
  ): Response {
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
        ...(failure.traceId === undefined ? {} : { trace_id: failure.traceId }),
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
    const [scheme, accessToken] = (
      request.headers.get('authorization') ?? ''
    ).split(' ');
    const held = accessTokens.get(accessToken ?? '');
    if (
      scheme !== 'DPoP' ||
      held === undefined ||
      held.expiresAt <= Date.now() / 1000
    ) {
      return problem(401, 'invalid_token', 'Unauthorized', {
        'www-authenticate': 'DPoP error="invalid_token"',
      });
    }
    const jkt = await proofOf(
      request.headers,
      request.method,
      request.url,
      accessToken
    );
    if (jkt !== held.jkt) {
      return problem(401, 'invalid_dpop_proof', 'Unauthorized', {
        'www-authenticate': 'DPoP error="invalid_dpop_proof"',
      });
    }
    if (!url.pathname.startsWith(ADMIN_PREFIX))
      return problem(404, 'not_found', 'Not Found');
    const [pathRealm, ...rest] = url.pathname
      .slice(ADMIN_PREFIX.length)
      .split('/');
    // A realm-local admin reaches their realm alone; the operator realm's admin, those their
    // grants cover.
    const reached = reachedBy(held);
    const realm = reached.find((candidate) => candidate.id === pathRealm);
    if (realm === undefined) return problem(404, 'not_found', 'Not Found');
    if (options.viewer === true && request.method !== 'GET')
      return problem(403, 'forbidden', 'Forbidden');
    const route = `${request.method} ${rest.join('/')}`;
    if (
      adminFailure !== undefined &&
      adminFailure.route === route &&
      (adminFailure.realm ?? pathRealm) === pathRealm
    )
      return failed(adminFailure);
    if (route === 'GET ') {
      return json(200, realmOf(realm), {
        etag: administration.etagOf(pathRealm as string),
      });
    }
    if (route === 'GET realms') {
      // A page of `limit` realms at most, from where the cursor names.
      const from = Number(url.searchParams.get('cursor') ?? 0);
      const limit = Number(url.searchParams.get('limit') ?? 50);
      const to = from + Math.min(limit, options.realmPageSize ?? limit);
      return json(200, {
        items: reached.slice(from, to).map(realmOf),
        nextCursor: to < reached.length ? String(to) : null,
      });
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
            description:
              'Let users sign in with a Verifiable Credential wallet.',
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
    // The search box and the token inspector (#607).
    if (route === 'GET search')
      return json(200, searchOf(pathRealm as string, url.searchParams));
    if (route === 'POST tokens/inspect') {
      const inspection = inspectionOf(text);
      return inspection === undefined
        ? problem(400, 'invalid_request', 'Bad Request')
        : json(200, inspection);
    }
    if (route === 'POST approvals')
      return fileApproval(pathRealm as string, text, held.subject);
    if (route === 'GET approvals')
      return listApprovals(pathRealm as string, url, held.subject);
    if (
      request.method === 'GET' &&
      rest[0] === 'approvals' &&
      rest.length === 2
    ) {
      const approval = approvals.get(rest[1] as string);
      if (approval === undefined || approval.realmId !== pathRealm) {
        return problem(404, 'not_found', 'Not Found');
      }
      return json(200, approvalBody(approval), { etag: versionOf(approval) });
    }
    if (
      request.method === 'POST' &&
      rest[0] === 'approvals' &&
      rest.length === 3 &&
      rest[2] === 'cancel'
    ) {
      return cancelApproval(
        request,
        held,
        pathRealm as string,
        rest[1] as string
      );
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
          const created = administration.createClient(
            pathRealm as string,
            JSON.parse(text)
          );
          createdClients.push(created);
          return json(201, created, {
            etag: `"client-${String(created['id'])}-1"`,
          });
        }
      );
    }
    let body: unknown;
    try {
      body = text === '' ? undefined : JSON.parse(text);
    } catch {
      return problem(400, 'invalid_request', 'Bad Request');
    }
    const handled =
      realms.route(
        request.method,
        rest,
        pathRealm as string,
        body,
        request.headers,
        held.session
      ) ??
      administration.route(
        request.method,
        rest,
        pathRealm as string,
        body,
        request.headers,
        url.searchParams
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
      handled.run,
      handled.check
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
    run: () => Response,
    check?: () => Response | undefined
  ): Response {
    if (Math.floor(Date.now() / 1000) - held.authTime > 300) {
      return problem(401, 'insufficient_user_authentication', 'Unauthorized');
    }
    // The operation's classification refuses before the approval gate, as the admin API's does.
    const refused = check?.();
    if (refused !== undefined) return refused;
    const approvalId = request.headers.get('qauth-approval');
    const approval =
      approvalId === null ? undefined : approvals.get(approvalId);
    if (approval === undefined || approval.status !== 'approved') {
      return problem(403, 'approval_required', 'Approval required');
    }
    if (
      approval.realmId !== pathRealm ||
      approval.operation !== operation ||
      JSON.stringify(approval.params) !== JSON.stringify(params) ||
      JSON.stringify(approval.body) !==
        JSON.stringify(text === '' ? undefined : JSON.parse(text))
    ) {
      // Every refusal of an approval answers the same: the caller reads the approval for the cause.
      return problem(403, 'approval_required', 'Approval required');
    }
    approval.status = 'consumed';
    approval.usedAt = new Date().toISOString();
    return run();
  }

  function fileApproval(
    pathRealm: string,
    text: string,
    requester: string
  ): Response {
    const body = JSON.parse(text) as {
      operation: string;
      params?: Record<string, string>;
      body?: unknown;
      reason?: string;
    };
    const id = crypto.randomUUID();
    const now = Date.now();
    const required =
      options.twoAdmin === 'mandatory'
        ? 2
        : administration.approvalsRequired(
            pathRealm,
            body.operation,
            body.body
          );
    const approval: FakeApproval = {
      id,
      realmId: pathRealm,
      operation: body.operation,
      method: 'POST',
      params: body.params ?? {},
      body: body.body,
      requester,
      reason:
        typeof body.reason === 'string' && body.reason !== ''
          ? body.reason
          : null,
      approvalsRequired: required,
      approvals: [],
      status: 'pending',
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + 5 * 60_000).toISOString(),
      usedAt: null,
    };
    approvals.set(id, approval);
    const filed = json(201, approvalBody(approval));
    const decided = options.decidesApprovals;
    if (decided !== undefined) {
      if (options.decidesAfter === undefined) approval.status = decided;
      else
        setTimeout(() => {
          approval.status = decided;
        }, options.decidesAfter).unref();
    }
    return filed;
  }

  /** The approval's status as shown: one still pending past its expiry has expired. */
  function shownStatus(approval: FakeApproval): FakeApproval['status'] {
    return approval.status === 'pending' &&
      Date.parse(approval.expiresAt) <= Date.now()
      ? 'expired'
      : approval.status;
  }

  /** The approval's version, as its ETag names it and a withdrawal's `If-Match` must. */
  const versionOf = (approval: FakeApproval) =>
    `"${approval.status}.${approval.approvals.length}"`;

  function approvalBody(approval: FakeApproval): Record<string, unknown> {
    const status = shownStatus(approval);
    return {
      id: approval.id,
      realmId: approval.realmId,
      status,
      operation: approval.operation,
      method: approval.method,
      params: approval.params,
      query: {},
      reason: approval.reason,
      requester: {
        kind: approval.requesterKind ?? 'human',
        realmId,
        accountId: approval.requester,
      },
      approvalsRequired: approval.approvalsRequired,
      approvals: approval.approvals.map((given) => ({
        realmId,
        accountId: given.accountId,
        credential: given.credential,
        factor: 'passkey',
        approvedAt: given.approvedAt,
      })),
      createdAt: approval.createdAt,
      expiresAt: approval.expiresAt,
      usedAt: approval.usedAt,
      approvalUrl: `${issuer}/approvals/${approval.realmId}/${approval.id}`,
      display:
        status === 'pending'
          ? {
              operation: approval.operation,
              title: titleOf(approval),
              fields: administration.fieldsOf(
                approval.operation,
                approval.params
              ),
              reason:
                approval.reason === null
                  ? null
                  : {
                      type: 'quote',
                      source: 'requester',
                      text: approval.reason,
                    },
            }
          : null,
      twoAdmin: approval.approvalsRequired === 2 ? 'mandatory' : 'recommended',
      eligibleApprovers: options.eligibleApprovers ?? 1,
    };
  }

  /**
   * Where `caller` stands towards `approval`, as the admin API's `approvalStanding` and
   * `approvals.list` say it. The requester's own approval is one of those the request needs, so
   * another admin may read it only once they gave an approval, or while it still waits for one
   * from someone other than its requester and a grant of theirs approves on its realm.
   * `refusal` is why they may not approve it, `null` when they may; `mayGive`, whether the
   * approval page takes an approval from them now: the requester's own while it is missing, or
   * another admin's the list offers them.
   */
  function standingOf(
    approval: FakeApproval,
    caller: string
  ): {
    readonly readable: boolean;
    readonly refusal: FakeCallerRefusal | null;
    readonly mayGive: boolean;
  } {
    const isRequester = approval.requester === caller;
    const hasApproved = approval.approvals.some(
      (given) => given.accountId === caller
    );
    const approver = administration.approverOf(caller, approval.realmId);
    const fromRequester = approval.approvals.filter(
      (given) => given.accountId === approval.requester
    ).length;
    const othersGiven = approval.approvals.length - fromRequester;
    // A person's own passkey approval is one of those the request needs; a service account
    // gives none, so every approval it needs is another admin's.
    const othersNeeded =
      approval.approvalsRequired -
      ((approval.requesterKind ?? 'human') === 'human' ? 1 : 0);
    const pending = shownStatus(approval) === 'pending';
    const readable =
      isRequester ||
      hasApproved ||
      (approver?.approves === true && othersGiven < othersNeeded);
    if (isRequester) {
      return {
        readable,
        refusal: 'own_request',
        mayGive: pending && fromRequester === 0,
      };
    }
    const refusal = ((): FakeCallerRefusal | null => {
      if (hasApproved) return 'already_approved';
      if (!pending) return 'not_pending';
      const forced = approval.refusalFor?.[caller];
      if (forced !== undefined) return forced;
      if (
        approver?.approvesFrom === null ||
        approver?.approvesFrom === undefined ||
        Date.parse(approver.approvesFrom) > Date.parse(approval.createdAt)
      ) {
        return 'recent_change';
      }
      return null;
    })();
    return { readable, refusal, mayGive: readable && refusal === null };
  }

  /** `approvals.list`: the requests `caller` may read on the realm, newest first, by view and status. */
  function listApprovals(
    pathRealm: string,
    url: URL,
    caller: string
  ): Response {
    const view = url.searchParams.get('view');
    const status = url.searchParams.get('status');
    const items = [...approvals.values()]
      .filter((approval) => approval.realmId === pathRealm)
      .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
      .flatMap((approval) => {
        const standing = standingOf(approval, caller);
        if (!standing.readable) return [];
        if (view === 'mine' && approval.requester !== caller) return [];
        if (view === 'waiting' && standing.refusal !== null) return [];
        if (status !== null && shownStatus(approval) !== status) return [];
        const body = approvalBody(approval);
        delete body['twoAdmin'];
        delete body['eligibleApprovers'];
        return [
          {
            ...body,
            caller: {
              mayApprove: standing.refusal === null,
              refusal: standing.refusal,
            },
          },
        ];
      });
    return json(200, { items, nextCursor: null });
  }

  /**
   * `approvals.cancel`: its requester withdraws a pending request, on a fresh sign-in and with
   * `If-Match` naming its version. It needs no approval of its own.
   */
  function cancelApproval(
    request: Request,
    held: IssuedToken,
    pathRealm: string,
    approvalId: string
  ): Response {
    const approval = approvals.get(approvalId);
    if (
      approval === undefined ||
      approval.realmId !== pathRealm ||
      !standingOf(approval, held.subject).readable
    ) {
      return problem(404, 'not_found', 'Not Found');
    }
    if (Math.floor(Date.now() / 1000) - held.authTime > 300) {
      return problem(401, 'insufficient_user_authentication', 'Unauthorized');
    }
    if (approval.requester !== held.subject)
      return problem(403, 'forbidden', 'Forbidden');
    const ifMatch = request.headers.get('if-match');
    if (ifMatch === null)
      return problem(428, 'precondition_required', 'Precondition Required');
    if (ifMatch !== '*' && ifMatch !== versionOf(approval)) {
      return problem(412, 'precondition_failed', 'Precondition Failed');
    }
    if (shownStatus(approval) !== 'pending')
      return problem(409, 'approval_closed', 'Conflict');
    approval.status = 'cancelled';
    return json(200, approvalBody(approval), { etag: versionOf(approval) });
  }

  /**
   * The approval requests of the operator realm filed before the run, with fixed dates and an
   * expiry years ahead, so the approvals screen reads the same on every run: one the signed-in
   * admin may approve, with a note in markup; one the two-admin rule keeps them from approving
   * (their role changed in the week before it), and one whose every passkey they could approve
   * with is registered to its requester; and two of their own, one waiting for a second admin
   * and one used; and a realm-file import a service account filed from CI (#707), which a
   * person must approve, since a service account gives no approval of its own.
   */
  function seededApprovals(): FakeApproval[] {
    const FAR = '2030-01-01T09:00:00.000Z';
    const seeded = (
      id: string,
      fields: Partial<FakeApproval> &
        Pick<FakeApproval, 'operation' | 'params' | 'requester' | 'createdAt'>
    ): FakeApproval => ({
      id,
      realmId: OPERATOR_REALM_ID,
      method: 'DELETE',
      body: undefined,
      reason: null,
      approvalsRequired: 1,
      approvals: [],
      status: 'pending',
      expiresAt: FAR,
      usedAt: null,
      seeded: true,
      ...fields,
    });
    return [
      seeded('e6000000-0000-4000-8000-000000000001', {
        operation: 'users.passkeys.delete',
        params: {
          userId: '8e9f0a1b-2c3d-4e4f-8a5b-6c7d8e9f0a1b',
          credentialId: '7d5e6f7a-8b9c-4d0e-8f1a-3b4c5d6e7f80',
        },
        requester: SECOND_ADMIN_SUBJECT,
        reason: 'Lost the <b>security key</b> on the train',
        approvalsRequired: 2,
        approvals: [
          {
            accountId: SECOND_ADMIN_SUBJECT,
            credential: '4a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d',
            approvedAt: '2026-12-01T09:01:00.000Z',
          },
        ],
        createdAt: '2026-12-01T09:00:00.000Z',
      }),
      seeded('e6000000-0000-4000-8000-000000000002', {
        operation: 'users.totp.delete',
        params: { userId: '8e9f0a1b-2c3d-4e4f-8a5b-6c7d8e9f0a1b' },
        requester: SECOND_ADMIN_SUBJECT,
        approvalsRequired: 2,
        createdAt: '2026-11-05T09:00:00.000Z',
      }),
      seeded('e6000000-0000-4000-8000-000000000003', {
        operation: 'adminGrants.delete',
        params: {
          accountId: '8e9f0a1b-2c3d-4e4f-8a5b-6c7d8e9f0a1b',
          grantId: 'a1000000-0000-4000-8000-000000000003',
        },
        requester: SECOND_ADMIN_SUBJECT,
        approvalsRequired: 2,
        createdAt: '2026-11-30T09:00:00.000Z',
        refusalFor: { [ADMIN_SUBJECT]: 'requester_passkey' },
      }),
      seeded('e6000000-0000-4000-8000-000000000004', {
        operation: 'realms.policies.update',
        method: 'PATCH',
        params: {},
        body: {
          admin: { twoAdminMandatoryOperations: ['users.passkeys.delete'] },
        },
        requester: ADMIN_SUBJECT,
        reason: 'The authenticator app is not used on this realm any more',
        approvalsRequired: 2,
        approvals: [
          {
            accountId: ADMIN_SUBJECT,
            credential: '3f1e2d3c-4b5a-4968-8776-655443322110',
            approvedAt: '2026-12-02T10:01:00.000Z',
          },
        ],
        createdAt: '2026-12-02T10:00:00.000Z',
      }),
      seeded('e6000000-0000-4000-8000-000000000005', {
        operation: 'adminGrants.create',
        method: 'POST',
        params: { accountId: SECOND_ADMIN_SUBJECT },
        body: { role: { builtIn: 'security-admin' } },
        requester: ADMIN_SUBJECT,
        approvals: [
          {
            accountId: ADMIN_SUBJECT,
            credential: '3f1e2d3c-4b5a-4968-8776-655443322110',
            approvedAt: '2026-11-25T09:01:00.000Z',
          },
        ],
        status: 'consumed',
        createdAt: '2026-11-25T09:00:00.000Z',
        expiresAt: '2026-11-25T09:05:00.000Z',
        usedAt: '2026-11-25T09:02:00.000Z',
      }),
      seeded(SERVICE_ACCOUNT_IMPORT_APPROVAL_ID, {
        operation: 'realms.imports.apply',
        method: 'POST',
        params: {},
        body: {
          mode: 'apply',
          prune: false,
          planDigest: 'Xq3n0Cq8yJ1y8fK2m9mVZb3l1r4c3oJp6gQ0t5wZk2E',
          file: {
            format: 'urn:qauth:realm-file:v1-rc.0',
            realm: 'Operator',
            roles: [{ role: 'release-manager', description: 'Ships releases' }],
          },
        },
        requester: CI_SERVICE_ACCOUNT_USER,
        requesterKind: 'service_account',
        reason: 'Release 2026.12: import the release roles',
        createdAt: '2026-12-03T09:00:00.000Z',
      }),
    ];
  }

  /** What the approval page calls the approval's operation. */
  function titleOf(approval: FakeApproval): string {
    return (
      realmsTitleOf(approval.operation) ??
      administration.titleOf(approval.operation) ??
      'Create a client'
    );
  }

  /**
   * The approval page at `approvalUrl`: a form whose one button approves the
   * approval, as the realm's page does once the admin's passkey answered.
   */
  function approvalPage(request: Request, approvalId: string): Response {
    const approval = approvals.get(approvalId);
    if (approval === undefined)
      return new Response('not found', { status: 404 });
    const approver = approverOf(request);
    if (request.method === 'POST' && shownStatus(approval) === 'pending') {
      // One approval, as the admin's passkey gives it, when the two-admin rule takes it from
      // them; approved once it holds as many as it needs.
      if (!standingOf(approval, approver).mayGive) {
        return new Response('not yours to approve', { status: 403 });
      }
      approval.approvals.push({
        accountId: approver,
        credential: crypto.randomUUID(),
        approvedAt: new Date().toISOString(),
      });
      if (approval.approvals.length >= approval.approvalsRequired)
        approval.status = 'approved';
    }
    const title = titleOf(approval)
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;');
    const status = shownStatus(approval);
    const given = approval.approvals.some(
      (entry) => entry.accountId === approver
    );
    const body =
      status !== 'pending'
        ? `<p role="status">This request is ${status}. You may close this page.</p>`
        : standingOf(approval, approver).mayGive
          ? `<p>Approve this request with your passkey.</p><form method="post"><button type="submit">Approve with a passkey</button></form>`
          : `<p role="status">This request is pending: ${given ? 'your approval is in, and it waits for another admin’s' : 'it is not yours to approve'}. You may close this page.</p>`;
    return new Response(
      `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title></head><body><main><h1>${title}</h1>${body}</main></body></html>`,
      { status: 200, headers: { 'content-type': 'text/html; charset=utf-8' } }
    );
  }

  /** The admin the approval page's browser is signed in as: {@link APPROVER_COOKIE}'s, or the first. */
  function approverOf(request: Request): string {
    for (const pair of (request.headers.get('cookie') ?? '').split(';')) {
      const [name, value] = pair.trim().split('=');
      if (name === APPROVER_COOKIE && value !== undefined && value !== '')
        return value;
    }
    return ADMIN_SUBJECT;
  }

  async function handle(request: Request): Promise<Response> {
    const text =
      request.method === 'GET' || request.method === 'HEAD'
        ? ''
        : await request.text();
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
    if (href === `${issuer}/.well-known/openid-configuration`)
      return json(200, metadata);
    if (href.startsWith(`${issuer}/approvals/`)) {
      const [, approvalId] = href
        .slice(`${issuer}/approvals/`.length)
        .split('/');
      if (
        approvalId !== undefined &&
        (request.method === 'GET' || request.method === 'POST')
      ) {
        return approvalPage(request, approvalId);
      }
    }
    if (href === metadata.jwks_uri) return json(200, { keys: [signingJwk] });
    if (href === metadata.authorization_endpoint && request.method === 'GET') {
      return new Response(null, {
        status: 302,
        headers: { location: authorize(request.url) },
      });
    }
    if (href === metadata.token_endpoint && request.method === 'POST') {
      return token(request, text);
    }
    if (href === metadata.revocation_endpoint && request.method === 'POST') {
      const body = new URLSearchParams(text);
      if (!(await clientAuthenticated(body)))
        return json(401, { error: 'invalid_client' });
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
      handle(
        input instanceof Request ? input : new Request(String(input), init)
      ),
    handle,
    authorize,
    logoutToken: (claims = {}) => {
      const now = Math.floor(Date.now() / 1000);
      return new SignJWT({
        iss: issuer,
        aud: FAKE_CLIENT_ID,
        iat: now,
        exp: now + 120,
        jti: crypto.randomUUID(),
        sid: newestSession,
        events: { 'http://schemas.openid.net/event/backchannel-logout': {} },
        ...claims,
      })
        .setProtectedHeader({
          alg: 'ES256',
          typ: 'logout+jwt',
          kid: 'fake-realm-key',
        })
        .sign(privateKey);
    },
    decide(approvalId, decision) {
      const approval = approvals.get(approvalId);
      if (approval === undefined) throw new Error(`no approval ${approvalId}`);
      approval.status = decision;
    },
    approvals: () =>
      [...approvals.values()]
        .filter((approval) => approval.seeded !== true)
        .map(({ id, status }) => ({ id, status })),
    approvalRecords: () =>
      [...approvals.values()].map((approval) => ({
        id: approval.id,
        realmId: approval.realmId,
        operation: approval.operation,
        requester: approval.requester,
        reason: approval.reason,
        status: shownStatus(approval),
        approvals: approval.approvals.length,
      })),
    createdClients: () => [...createdClients],
    adminAccounts: (id) => administration.accounts(id),
    userAccounts: (id) => administration.userAccounts(id),
    invitationMails: () => administration.invitationMails(),
    reviewNotices: () => administration.reviewNotices(),
    realmFileOf: (id) => administration.realmFileOf(id),
    appliedImports: () => administration.appliedImports(),
    brandLogoOf: (id, scheme) => administration.brandLogoOf(id, scheme),
    pageSettingsOf(id) {
      const { brand, localization } = administration.policiesOf(id);
      const logos = (['light', 'dark'] as const).flatMap((scheme) => {
        const picture = administration.brandPictureOf(id, scheme);
        if (picture === undefined) return [];
        const { width, height, sha256, image } = picture;
        return [
          { scheme, width, height, sha256, image: image.toString('base64') },
        ];
      });
      return { brand, localization, logos };
    },
    issued: (credential) =>
      codes.has(credential) ||
      accessTokens.has(credential) ||
      refreshTokens.has(credential),
    hasApproval: (approvalId) => approvals.has(approvalId),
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
