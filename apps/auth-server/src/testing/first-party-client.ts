import type { FastifyInstance, LightMyRequestResponse } from 'fastify';

import {
  type ClientAssertionClaims,
  clientAssertionFields,
  type ClientAssertionKey,
} from './client-assertion';
import { pkcePair } from './e2e-harness';

/**
 * TEST SUPPORT — a first-party app's backend over raw HTTP, for the end-to-end
 * suite of ADR-017's first phase (#666).
 *
 * It is what an operator-flagged `native_backend` client does with no SDK:
 * form-encoded requests to the authorization challenge endpoint (FiPA
 * draft-04), `/oauth/token` and `/oauth/revoke`, each authenticated with a
 * fresh `private_key_jwt` assertion (RFC 7523) whose `qauth_end_user_ip`
 * names the address of the end user it acts for. Every request leaves from
 * the backend's own address, `peer`.
 *
 * A {@link FirstPartySession} is one end user's sign-in: it keeps exactly one
 * `auth_session`, the one the last answer gave (each answer's handle replaces
 * the one before; a code or a refusal leaves none), sends one round at a
 * time, and keeps the PKCE verifier its round 0 committed to for the code's
 * exchange.
 */

const FORM = { 'content-type': 'application/x-www-form-urlencoded' } as const;

/** The authorization challenge endpoint's path. */
export const AUTHORIZE_CHALLENGE_PATH = '/oauth/authorize-challenge';

/** What a backend is: its client, its key, the realm's issuer and the address it calls from. */
export interface FirstPartyBackendOptions {
  readonly app: FastifyInstance;
  readonly clientId: string;
  readonly key: ClientAssertionKey;
  /** The realm's issuer: the only `aud` the server accepts. */
  readonly audience: string;
  /** The backend's egress address, as the server sees the peer. */
  readonly peer: string;
}

/** One answer of the endpoint, and how long it took. */
export interface ChallengeAnswer {
  readonly status: number;
  readonly body: Readonly<Record<string, unknown>>;
  readonly response: LightMyRequestResponse;
  readonly elapsedMs: number;
}

/** What a sign-in session is for: one end user, and the steps the app can show. */
export interface FirstPartySessionOptions {
  /** The end user's address, which every assertion of the session names. */
  readonly endUserIp: string;
  /** The steps the app can show (`interaction_types_supported`); none lists nothing. */
  readonly listing: readonly string[];
  /** The scope of round 0: `openid email` by default. */
  readonly scope?: string;
}

/** A first-party backend, over raw HTTP. */
export class FirstPartyBackend {
  private readonly options: FirstPartyBackendOptions;

  constructor(options: FirstPartyBackendOptions) {
    this.options = options;
  }

  get clientId(): string {
    return this.options.clientId;
  }

  /** The members that authenticate the backend, naming `endUserIp` when it acts for an end user. */
  assertion(
    endUserIp?: string,
    claims: ClientAssertionClaims = {}
  ): Promise<Record<string, string>> {
    return clientAssertionFields(
      this.options.key,
      this.options.clientId,
      this.options.audience,
      {
        ...claims,
        ...(endUserIp === undefined
          ? {}
          : { extra: { qauth_end_user_ip: endUserIp, ...claims.extra } }),
      }
    );
  }

  /** A form-encoded POST from the backend's address. */
  post(
    url: string,
    form: Readonly<Record<string, string>>
  ): Promise<LightMyRequestResponse> {
    return this.options.app.inject({
      method: 'POST',
      url,
      headers: FORM,
      payload: new URLSearchParams(form).toString(),
      remoteAddress: this.options.peer,
    });
  }

  /** A GET from the backend's address. */
  get(url: string): Promise<LightMyRequestResponse> {
    return this.options.app.inject({
      method: 'GET',
      url,
      remoteAddress: this.options.peer,
    });
  }

  /** A new sign-in session of one end user. */
  session(options: FirstPartySessionOptions): FirstPartySession {
    return new FirstPartySession(this, options);
  }

  /** Exchange an authorization code at the token endpoint (`redirect_uri` only after a browser leg). */
  async exchange(
    code: string,
    verifier: string,
    redirectUri?: string
  ): Promise<LightMyRequestResponse> {
    return this.post('/oauth/token', {
      grant_type: 'authorization_code',
      code,
      code_verifier: verifier,
      ...(redirectUri === undefined ? {} : { redirect_uri: redirectUri }),
      ...(await this.assertion()),
    });
  }

  /** Refresh at the token endpoint. */
  async refresh(refreshToken: string): Promise<LightMyRequestResponse> {
    return this.post('/oauth/token', {
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      ...(await this.assertion()),
    });
  }

  /** Revoke a token (RFC 7009). */
  async revoke(token: string, hint?: 'access_token' | 'refresh_token') {
    return this.post('/oauth/revoke', {
      token,
      ...(hint === undefined ? {} : { token_type_hint: hint }),
      ...(await this.assertion()),
    });
  }
}

/** One end user's sign-in through the endpoint: one `auth_session` at a time. */
export class FirstPartySession {
  private readonly backend: FirstPartyBackend;
  private readonly options: FirstPartySessionOptions;

  /** The PKCE pair round 0 commits to. */
  readonly pkce = pkcePair();
  private handle: string | undefined;
  private spent: string | undefined;
  private busy = false;

  constructor(backend: FirstPartyBackend, options: FirstPartySessionOptions) {
    this.backend = backend;
    this.options = options;
  }

  /** The `auth_session` the next round sends, if the last answer gave one. */
  get authSession(): string | undefined {
    return this.handle;
  }

  /** The handle the last later round sent, which that round used up. */
  get spentAuthSession(): string | undefined {
    return this.spent;
  }

  /**
   * Round 0: the authorization request, PKCE and the listing, with `extra`;
   * a `null` member of `extra` is left out.
   */
  async start(
    extra: Readonly<Record<string, string | null>> = {}
  ): Promise<ChallengeAnswer> {
    if (this.handle !== undefined)
      throw new Error('this session has a transaction already');
    const form: Record<string, string | null> = {
      response_type: 'code',
      code_challenge: this.pkce.challenge,
      code_challenge_method: 'S256',
      scope: this.options.scope ?? 'openid email',
      ...(this.options.listing.length === 0
        ? {}
        : { interaction_types_supported: this.options.listing.join(',') }),
      ...extra,
    };
    return this.round(
      Object.fromEntries(
        Object.entries(form).filter(
          (entry): entry is [string, string] => entry[1] !== null
        )
      )
    );
  }

  /**
   * A later round: the session's `auth_session`, the step it answers
   * (`qauth_interaction_type`; `null` when the last 403 offered one step
   * only) and the step's fields.
   */
  async answer(
    step: string | null,
    fields: Readonly<Record<string, string>> = {}
  ): Promise<ChallengeAnswer> {
    const handle = this.handle;
    if (handle === undefined)
      throw new Error('this session holds no auth_session');
    this.spent = handle;
    return this.round({
      auth_session: handle,
      ...(step === null ? {} : { qauth_interaction_type: step }),
      ...fields,
    });
  }

  /** Exchange the code of a 200 answer for tokens. */
  async exchange(answer: ChallengeAnswer): Promise<LightMyRequestResponse> {
    const code = answer.body['authorization_code'];
    if (answer.status !== 200 || typeof code !== 'string') {
      throw new Error(`no authorization code in a ${answer.status} answer`);
    }
    return this.backend.exchange(code, this.pkce.verifier);
  }

  private async round(
    fields: Readonly<Record<string, string>>
  ): Promise<ChallengeAnswer> {
    if (this.busy)
      throw new Error('one round at a time: the last one has not answered');
    this.busy = true;
    try {
      const form = {
        ...(await this.backend.assertion(this.options.endUserIp)),
        ...fields,
      };
      const startedAt = performance.now();
      const response = await this.backend.post(AUTHORIZE_CHALLENGE_PATH, form);
      const elapsedMs = performance.now() - startedAt;
      const body = response.json() as Record<string, unknown>;
      // Each answer's handle replaces the last; an answer with none ends the transaction.
      this.handle =
        typeof body['auth_session'] === 'string'
          ? body['auth_session']
          : undefined;
      return { status: response.statusCode, body, response, elapsedMs };
    } finally {
      this.busy = false;
    }
  }
}
