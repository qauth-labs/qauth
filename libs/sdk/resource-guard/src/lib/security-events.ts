/**
 * Receiving QAuth's key-retirement security event (ADR-019 Decision 9, #668).
 *
 * When an operator retires a key that may be compromised, QAuth unpublishes
 * it at once and sends a `key-emergency-retired` security event naming its
 * `kid` on every route, its Shared Signals Framework transmitter among them:
 * a Security Event Token (SET, RFC 8417) pushed to the receiver's endpoint
 * (RFC 8935). A guard that receives one puts the `kid` on its deny-list at
 * once, instead of waiting for its JWKS cache to expire.
 *
 * A SET is acted on only after its signature verifies with a key of the
 * transmitter's JWKS (`${issuer}/ssf/jwks.json`, kept by the same cache rule
 * as the token JWKS), its `typ` is `secevent+jwt`, its `iss` is the
 * authorization server and its `aud` names this receiver. Anything else is
 * refused with RFC 8935's error answer and changes nothing.
 *
 * Once the transmitter's JWKS publishes an ML-DSA key, a SET's post-quantum
 * half is required too, by the rules of a hybrid token (`pqc.ts`), and once
 * it publishes an SLH-DSA key, its hash-based signature as well (ADR-022, the
 * 2026-12-05 amendment, #1249). Its detached signatures are fetched from the
 * issuer's reference endpoint, both in one answer (ADR-022 §4): RFC 8935 push
 * sends the SET alone, with no signature beside it.
 */

import { errors as joseErrors, type JWTPayload, jwtVerify } from 'jose';

import { IntrospectionError, InvalidTokenError } from './errors.js';
import { DeniedKidError, type JwksCache } from './jwks-cache.js';
import type { KidDenylist } from './kid-denylist.js';
import type { PqcPolicy } from './pqc.js';
import {
  type PqcSignatureReference,
  signingInputDigest,
} from './pqc-signature-reference.js';

/** The identifier of QAuth's key-retirement security event (its SSF event reference). */
export const KEY_EMERGENCY_RETIRED_EVENT =
  'urn:qauth:secevent:key-emergency-retired:v1-rc.0';

/** The explicit type of a Security Event Token (RFC 8417 §2.3). */
const SECEVENT_TYP = 'secevent+jwt';

/** The media type of a pushed SET (RFC 8935 §2). */
export const SECEVENT_MEDIA_TYPE = 'application/secevent+jwt';

/** The longest pushed SET a guard reads, in bytes. QAuth's are well under 2 KiB. */
export const SECURITY_EVENT_MAX_BYTES = 64 * 1024;

/**
 * The RFC 8935 §2.4 error codes a guard answers a pushed SET with. QAuth's
 * transmitter retries `invalid_key` and `authentication_failed`, and gives up
 * on the others.
 */
export type SecurityEventErrorCode =
  | 'invalid_request'
  | 'invalid_key'
  | 'invalid_issuer'
  | 'invalid_audience'
  | 'authentication_failed';

/**
 * A pushed SET the guard refused. It changed nothing: no `kid` was denied.
 * `statusCode` is 400 with an RFC 8935 `err` code, or 503 when the
 * transmitter's JWKS or the SET's post-quantum signature could not be
 * fetched, so the transmitter retries.
 */
export class SecurityEventError extends Error {
  readonly statusCode: 400 | 503;
  /** The RFC 8935 `err` code, or `undefined` for a 503. */
  readonly err: SecurityEventErrorCode | undefined;

  constructor(err: SecurityEventErrorCode | undefined, description: string) {
    super(description);
    this.name = 'SecurityEventError';
    this.err = err;
    this.statusCode = err === undefined ? 503 : 400;
    Object.setPrototypeOf(this, SecurityEventError.prototype);
  }
}

/** A verified SET, and what the guard did with it. */
export interface ReceivedSecurityEvent {
  /** The SET's `jti`, the event's id: a retry repeats it. */
  readonly jti: string | undefined;
  /** The event types the SET carries, in its order. */
  readonly events: string[];
  /**
   * The `kid`s the SET retired, each now on the deny-list. Empty for an
   * event the guard does not act on, which it accepts and ignores.
   */
  readonly retiredKids: string[];
}

/** A SET push, as an HTTP request carries it (RFC 8935 §2). */
export interface SecurityEventPushRequest {
  /** The request body: the compact SET. */
  readonly body: unknown;
  /** The `Content-Type` header; RFC 8935 requires `application/secevent+jwt`. */
  readonly contentType?: string | undefined;
  /** The `Authorization` header, which QAuth sends as the stream's `authorization_header`. */
  readonly authorization?: string | undefined;
}

/** The HTTP answer to a SET push (RFC 8935 §2.2, §2.3). */
export interface SecurityEventPushResponse {
  /** 202 when the SET was accepted; 400 or 503 when it was refused. */
  readonly statusCode: 202 | 400 | 503;
  /** `Content-Type` of the body, when there is one. */
  readonly contentType?: 'application/json';
  /** RFC 8935 §2.3 error object, on a 400. */
  readonly body?: {
    readonly err: SecurityEventErrorCode;
    readonly description: string;
  };
}

export interface SecurityEventReceiverOptions {
  /** The authorization server's issuer: every SET's `iss`. */
  readonly issuer: string;
  /** The receiver's `client_id`, which QAuth puts in its SETs' `aud`. */
  readonly audience: string;
  /** Accepted SET signature algorithms. */
  readonly algorithms: string[];
  /** The transmitter's JWKS. */
  readonly jwks: JwksCache;
  /** The deny-list a retirement event adds to. */
  readonly denylist: KidDenylist;
  /** The exact `Authorization` value every push must carry, if any. */
  readonly authorization?: string;
  /**
   * The post-quantum check over the transmitter's JWKS: required while it
   * publishes an `AKP` key, off while it publishes none, and the hash-based
   * signature required while it publishes an SLH-DSA key.
   */
  readonly pqc: PqcPolicy;
  /** Where a SET's detached post-quantum signatures are fetched: the issuer's reference endpoint. */
  readonly pqcSignatures: PqcSignatureReference;
}

/** Verifies pushed SETs and denies the `kid` a key-retirement event names. */
export class SecurityEventReceiver {
  readonly #options: SecurityEventReceiverOptions;
  readonly #authorization: Uint8Array | undefined;

  constructor(options: SecurityEventReceiverOptions) {
    this.#options = options;
    this.#authorization =
      options.authorization === undefined
        ? undefined
        : UTF8.encode(options.authorization);
  }

  /**
   * Verify a compact SET and act on it: a key-retirement event denies its
   * `kid` at once. Any other event that verifies is accepted and ignored.
   *
   * @throws {SecurityEventError} when the SET is refused; nothing changed.
   */
  async receive(set: string): Promise<ReceivedSecurityEvent> {
    if (
      typeof set !== 'string' ||
      set.length === 0 ||
      set.length > SECURITY_EVENT_MAX_BYTES
    ) {
      throw new SecurityEventError(
        'invalid_request',
        'the body is not a compact SET'
      );
    }
    const payload = await this.#verify(set.trim());
    const events = eventsOf(payload);
    const retiredKids: string[] = [];
    for (const [type, members] of events) {
      if (type !== KEY_EMERGENCY_RETIRED_EVENT) continue;
      const kid = members['kid'];
      if (typeof kid !== 'string' || kid.length === 0) {
        throw new SecurityEventError(
          'invalid_request',
          'the key retirement event names no kid'
        );
      }
      retiredKids.push(kid);
    }
    // Denied only once the whole SET is read, so a refused SET denies nothing.
    for (const kid of retiredKids) this.#options.denylist.deny(kid);
    return {
      jti: typeof payload.jti === 'string' ? payload.jti : undefined,
      events: events.map(([type]) => type),
      retiredKids,
    };
  }

  /**
   * Answer a SET push as RFC 8935 asks: 202 when accepted; 400 with an
   * error object, or 503 when the transmitter's JWKS is out of reach, when
   * refused. Checks the `Authorization` header first when one is configured,
   * and the media type.
   */
  async handlePush(
    request: SecurityEventPushRequest
  ): Promise<SecurityEventPushResponse> {
    try {
      if (!this.#authorized(request.authorization)) {
        throw new SecurityEventError(
          'authentication_failed',
          'the push does not carry the expected Authorization header'
        );
      }
      if (!isSecEventMediaType(request.contentType)) {
        throw new SecurityEventError(
          'invalid_request',
          `the media type is not ${SECEVENT_MEDIA_TYPE}`
        );
      }
      await this.receive(bodyText(request.body));
      return { statusCode: 202 };
    } catch (error) {
      if (!(error instanceof SecurityEventError)) throw error;
      if (error.err === undefined) return { statusCode: 503 };
      return {
        statusCode: 400,
        contentType: 'application/json',
        body: { err: error.err, description: error.message },
      };
    }
  }

  #authorized(authorization: string | undefined): boolean {
    if (this.#authorization === undefined) return true;
    if (typeof authorization !== 'string') return false;
    return constantTimeEqual(UTF8.encode(authorization), this.#authorization);
  }

  async #verify(set: string): Promise<JWTPayload> {
    const { issuer, audience, algorithms, jwks } = this.#options;
    let verified: Awaited<ReturnType<typeof jwtVerify>>;
    try {
      verified = await jwtVerify(set, jwks.getKey, {
        algorithms,
        issuer,
        audience,
        typ: SECEVENT_TYP,
      });
    } catch (error) {
      throw refusalOf(error);
    }
    await this.#verifyPostQuantum(set, verified.protectedHeader);
    return verified.payload;
  }

  /**
   * The post-quantum half, on the header the verified classical signature
   * covers: required while the transmitter's JWKS publishes an `AKP` key, the
   * hash-based signature too while it publishes an SLH-DSA key, with the
   * detached signatures fetched by reference, each time: a SET is checked
   * once, as it arrives.
   */
  async #verifyPostQuantum(
    set: string,
    protectedHeader: Readonly<Record<string, unknown>>
  ): Promise<void> {
    const { pqc, pqcSignatures } = this.#options;
    try {
      const assertion = pqc.assess(protectedHeader);
      if (assertion === null) return;
      const answer = await pqcSignatures.fetch(await signingInputDigest(set));
      await pqc.verify(set, assertion, answer.transport ?? {});
    } catch (error) {
      if (error instanceof InvalidTokenError) {
        // The transmitter's JWKS could not be fetched for a post-quantum key:
        // no verdict on the SET, so the transmitter is asked to retry.
        if (error.jwksUnavailable) {
          throw new SecurityEventError(
            undefined,
            'the transmitter key set is unavailable'
          );
        }
        throw new SecurityEventError(
          'invalid_key',
          `the SET post-quantum signature is refused: ${error.reason}`
        );
      }
      // The reference endpoint could not be asked: no verdict either.
      if (error instanceof IntrospectionError) {
        throw new SecurityEventError(
          undefined,
          'the SET post-quantum signature is unavailable'
        );
      }
      throw error;
    }
  }
}

/** The SET's events (RFC 8417 §2.2): a JSON object of event types to member objects. */
function eventsOf(
  payload: JWTPayload
): Array<[string, Record<string, unknown>]> {
  const events = payload['events'];
  if (typeof events !== 'object' || events === null || Array.isArray(events)) {
    throw new SecurityEventError(
      'invalid_request',
      'the SET carries no events object'
    );
  }
  const entries = Object.entries(events as Record<string, unknown>);
  if (entries.length === 0) {
    throw new SecurityEventError('invalid_request', 'the SET carries no event');
  }
  return entries.map(([type, members]) => {
    if (
      typeof members !== 'object' ||
      members === null ||
      Array.isArray(members)
    ) {
      throw new SecurityEventError(
        'invalid_request',
        'an event of the SET is not an object'
      );
    }
    return [type, members as Record<string, unknown>];
  });
}

/** The RFC 8935 refusal for a failed SET verification. */
function refusalOf(error: unknown): SecurityEventError {
  // jose's JWTExpired is not a JWTClaimValidationFailed: an expired SET is
  // refused, not retried.
  if (error instanceof joseErrors.JWTExpired) {
    return new SecurityEventError('invalid_request', 'the SET has expired');
  }
  if (error instanceof joseErrors.JWTClaimValidationFailed) {
    if (error.claim === 'iss') {
      return new SecurityEventError(
        'invalid_issuer',
        'the SET is not from the expected issuer'
      );
    }
    if (error.claim === 'aud') {
      return new SecurityEventError(
        'invalid_audience',
        'the SET is not for this receiver'
      );
    }
    if (error.claim === 'typ') {
      return new SecurityEventError(
        'invalid_request',
        'the token is not a SET (typ)'
      );
    }
    return new SecurityEventError(
      'invalid_request',
      'a claim of the SET is invalid'
    );
  }
  if (
    error instanceof DeniedKidError ||
    error instanceof joseErrors.JWSSignatureVerificationFailed ||
    error instanceof joseErrors.JWKSNoMatchingKey ||
    error instanceof joseErrors.JWKSMultipleMatchingKeys ||
    error instanceof joseErrors.JOSEAlgNotAllowed
  ) {
    return new SecurityEventError(
      'invalid_key',
      'the SET signature does not verify'
    );
  }
  if (
    error instanceof joseErrors.JWSInvalid ||
    error instanceof joseErrors.JWTInvalid ||
    error instanceof joseErrors.JOSENotSupported
  ) {
    return new SecurityEventError(
      'invalid_request',
      'the body is not a valid SET'
    );
  }
  // The transmitter's JWKS could not be fetched or read: no verdict on the
  // SET, so the transmitter is asked to retry.
  return new SecurityEventError(
    undefined,
    'the transmitter key set is unavailable'
  );
}

/** Whether a `Content-Type` value is `application/secevent+jwt`, parameters aside. */
function isSecEventMediaType(contentType: string | undefined): boolean {
  if (typeof contentType !== 'string') return false;
  const type = contentType.split(';', 1)[0]?.trim().toLowerCase();
  return type === SECEVENT_MEDIA_TYPE;
}

const UTF8 = new TextEncoder();

/**
 * Whether two byte strings are equal, in time that depends on their lengths
 * only: the length says how long the configured value is, and nothing else
 * leaks. Hand-written rather than `node:crypto`'s `timingSafeEqual`, so the
 * core stays free of Node built-ins, as the introspection client is.
 */
function constantTimeEqual(
  presented: Uint8Array,
  expected: Uint8Array
): boolean {
  if (presented.length !== expected.length) return false;
  let difference = 0;
  for (let index = 0; index < expected.length; index += 1) {
    difference |= (presented[index] as number) ^ (expected[index] as number);
  }
  return difference === 0;
}

/** A request body as text: a string, or bytes read as UTF-8. */
function bodyText(body: unknown): string {
  if (typeof body === 'string') return body;
  if (body instanceof Uint8Array) return new TextDecoder().decode(body);
  return '';
}
