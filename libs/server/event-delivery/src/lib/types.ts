import type { EventCategory, EventEnvelope } from '@qauth-labs/shared-events';

/**
 * The delivery role's vocabulary (ADR-019 Decisions 8 and 9, issue #460).
 *
 * The role reads the event store through a {@link DeliveryStore}, hands each
 * event to a {@link DeliveryRoute}, and signs only through the
 * {@link DeliverySigner} handle the signer role gives it. Nothing here loads,
 * reads or holds a key, and this library depends on no library that does: an
 * Nx constraint and a test (`key-isolation.test.ts`) hold that.
 */

/** A place a route delivers events to, as the route lists it. */
export interface RouteDestination {
  /** Its id within the route, such as a webhook subscription's id; 1 to 255 characters. */
  readonly id: string;
  /** The realm whose events it receives. */
  readonly realmId: string;
  /** Only events of these types. Absent: every type. An empty list matches none. */
  readonly types?: readonly string[];
  /** Only events of these categories. Absent: both. An empty list matches none. */
  readonly categories?: readonly EventCategory[];
  /**
   * Only events about one of these subjects: the envelope's `subject`, by
   * type and id. Absent: any subject, or none. An empty list matches none,
   * and an event without a subject never matches a list.
   */
  readonly subjects?: readonly EventSubjectRef[];
  /**
   * How the filters read single event types, by type, where they do not read
   * them as above: see {@link DestinationTypeRule}. The SSF route (#540) sets
   * them from each type's mapping.
   */
  readonly typeRules?: Readonly<Record<string, DestinationTypeRule>>;
  /**
   * The destination stands for every client of the realm that receives
   * back-channel logout: one that is enabled, not suspended and has a
   * `backchannel_logout_uri`. The fan-out looks up only the clients the
   * matching events name (the envelope's `client`), and each delivery's
   * destination is that client's row id, not `id`. So a cycle's work grows
   * with the events, never with the number of clients.
   */
  readonly eachClient?: 'backchannel_logout';
}

/** How a destination's filters read one event type. */
export interface DestinationTypeRule {
  /**
   * What the `subjects` filter reads for the type: the envelope's `subject`
   * (the default); its `client`, as a `client` subject with the `client_id`;
   * or `none`, so that every event of the type passes it.
   */
  readonly subjectFrom?: 'subject' | 'client' | 'none';
  /** Only events of the type whose envelope `client` is this `client_id`. */
  readonly clientId?: string;
}

/** An event's subject, as a destination's filter names it. */
export interface EventSubjectRef {
  readonly type: string;
  readonly id: string;
}

/** A destination with the kind of the route that delivers to it. */
export interface DeliveryDestination extends RouteDestination {
  readonly kind: string;
}

/** One attempt to deliver one event to one destination. */
export interface Delivery {
  /** The delivery's own id: one per destination and event, the same on every attempt. */
  readonly id: string;
  readonly destinationKind: string;
  readonly destinationId: string;
  readonly realmId: string;
  /** The event's id, the same on every attempt and route: a receiver drops a duplicate by it. */
  readonly eventId: string;
  /** This attempt, 1 for the first. */
  readonly attempt: number;
}

/** What {@link DeliverySigner.signEventToken} signs. */
export interface EventTokenRequest {
  readonly realmId: string;
  /** The token type, such as `secevent+jwt` or `logout+jwt`. */
  readonly typ: string;
  /** The claims set, without `iss`; the signer adds the realm's issuer. */
  readonly claims: Readonly<Record<string, unknown>>;
  /**
   * A logout token's algorithm (#1241): the client's
   * `id_token_signed_response_alg`, an ID-token algorithm the signer
   * checks. Absent: the realm's rule, as for its ID tokens.
   */
  readonly algorithm?: string;
}

/** A Security Event Token or a logout token, as {@link DeliverySigner.signEventToken} answers. */
export interface SignedEventToken {
  /** The compact JWS. */
  readonly token: string;
  /**
   * Its detached ML-DSA signature, base64url without padding: present exactly
   * when the token is hybrid (ADR-022 §5, #1235).
   */
  readonly pqcSignature?: string;
  /** The algorithm of `pqcSignature`, present with it. */
  readonly pqcAlg?: string;
  /**
   * Its detached SLH-DSA signature, base64url without padding: present when
   * the token's set has an SLH-DSA key (ADR-022, the 2026-12-05 amendment).
   */
  readonly pqcHbsSignature?: string;
  /** The algorithm of `pqcHbsSignature`, present with it. */
  readonly pqcHbsAlg?: string;
}

/**
 * Signing for the delivery role (ADR-019 Decision 9): it sends what is to be
 * signed and gets the signature back, and never sees a key. The signer role
 * makes the handle (`deliverySignerHandle` in
 * `@qauth-labs/fastify-plugin-event-delivery`), which calls the signer as the
 * `delivery` caller, so the signer's policy allows these three and nothing
 * else.
 */
export interface DeliverySigner {
  /**
   * The `webhook-signature` header for one message (Standard Webhooks): the
   * subscription's secrets sign `id`, `timestamp` and the exact bytes of
   * `body`, inside the signer.
   */
  signWebhook(request: {
    readonly realmId: string;
    /** The subscription whose secrets sign. */
    readonly subscriptionId: string;
    /** The `webhook-id`: the event's id, the same on every retry. */
    readonly id: string;
    /** The `webhook-timestamp` of this attempt, in whole seconds. */
    readonly timestamp: number;
    /** The body as it is sent. */
    readonly body: Uint8Array | string;
  }): Promise<string>;

  /**
   * A Security Event Token or a logout token: a compact JWS signed by the
   * realm's `event_signing` key, or for a logout token by the `token_signing`
   * key that signs its ID tokens (OpenID Connect Back-Channel Logout 1.0 §2.4).
   *
   * While hybrid signing is on the token is hybrid (ADR-022 §5, #1235): the
   * key's set signs it, and the handle keeps its detached signatures for the
   * reference endpoint, a logout token's until its `exp`, a SET's for 24 hours
   * from this attempt, before it answers. The answer carries them too, for a
   * route whose body hands them out beside the token.
   */
  signEventToken(request: EventTokenRequest): Promise<SignedEventToken>;

  /**
   * Decrypt a destination's secret that the realm's `data_at_rest` key
   * encrypted, such as the `Authorization` header an SSF receiver asked QAuth
   * to send (#410). The plaintext lives only for the attempt.
   */
  decrypt(request: {
    readonly realmId: string;
    /** The ciphertext as stored. */
    readonly ciphertext: string;
    /** The context it was encrypted under: it names the destination. */
    readonly context: string;
  }): Promise<Uint8Array>;
}

/** What a route gets beside the delivery and the event. */
export interface DeliveryContext {
  /**
   * Aborted when the attempt reaches its time limit, or when the role stops
   * and gives up waiting for it. The role stops waiting at once either way;
   * a route passes the signal on to its outbound call.
   */
  readonly signal: AbortSignal;
  /** The only way a route signs. */
  readonly signer: DeliverySigner;
}

/**
 * The longest response excerpt an attempt keeps in the delivery history, in
 * characters (#538). The role cuts a longer one to this length.
 */
export const RESPONSE_EXCERPT_MAX_LENGTH = 256;

/**
 * How one attempt ended.
 *
 * `errorClass` is a short lower-case word such as `timeout`, `http_status`
 * or `destination_blocked`, never a message: it is stored and shown in the
 * delivery history. A route never puts a secret, a token or a response body
 * in it.
 *
 * `responseExcerpt` is the start of what the destination answered, at most
 * {@link RESPONSE_EXCERPT_MAX_LENGTH} characters, kept in the delivery
 * history beside the attempt (#538): a route that keeps one makes it with
 * {@link responseExcerptOf}, and never from anything but the response.
 */
export type DeliveryOutcome =
  | {
      readonly ok: true;
      /** The status the destination answered, when it answered over HTTP. */
      readonly statusCode?: number;
      readonly responseExcerpt?: string;
    }
  | {
      readonly ok: false;
      readonly errorClass: string;
      readonly statusCode?: number;
      readonly responseExcerpt?: string;
      /**
       * `false` for a refusal no retry can change, such as a destination that
       * no longer exists: the delivery ends `failed` at once. Retried by default.
       */
      readonly retry?: boolean;
    }
  | {
      readonly ok: false;
      /**
       * The destination holds its events for now, such as a paused SSF stream
       * (SSF 1.0 §8.1.2), and nothing was sent. The attempt does not count
       * toward `maxAttempts` and records no failure; the delivery comes due
       * again after `DELIVERY_HOLD_INTERVAL_MS`.
       */
      readonly hold: true;
    };

/**
 * A delivery route: webhooks (#538), SSF streams (#410), or any later one.
 * The role finds the route of a delivery by `kind`.
 */
export interface DeliveryRoute {
  /** The route's name, such as `webhook` or `ssf`: lower case, 1 to 32 characters. */
  readonly kind: string;

  /**
   * Every enabled destination of this route. The role calls it before each
   * fan-out. When it throws, the role fans out nothing until it answers
   * again, so no destination misses an event because its listing failed.
   */
  destinations(): Promise<readonly RouteDestination[]>;

  /**
   * How far back, in milliseconds, the role starts a realm it fans out for
   * this route for the first time, or again after the realm had no
   * destination of it; at most {@link ROUTE_BACKFILL_MAX_MS}. Absent: at the
   * horizon, so a new destination receives what is committed from then on,
   * as a new webhook or SSF stream should. A route whose events are written
   * only for its destinations sets it, so an event committed before the role
   * first listed the realm (the role was down, or had not polled yet) is not
   * lost; an event already written for a destination is never written twice.
   */
  readonly backfillMs?: number;

  /**
   * Deliver one event to one destination. A throw counts as a failed attempt
   * (`route_error`) that is retried.
   */
  deliver(
    delivery: Delivery,
    event: EventEnvelope,
    context: DeliveryContext
  ): Promise<DeliveryOutcome>;

  /**
   * Called once a delivery has finished for good and the store recorded it:
   * delivered, or failed after its last attempt or on a final refusal (#538).
   * Not called for a retry or a hold, nor when the claim had lost its lease,
   * so a delivery another worker took over is not reported twice. The webhook
   * route counts a subscription's failed events with it. A throw is logged;
   * the delivery stays recorded as it is.
   */
  finished?(delivery: Delivery, finish: DeliveryFinish): Promise<void>;
}

/** How a delivery finished, as {@link DeliveryRoute.finished} hears it. */
export type DeliveryFinish =
  | {
      readonly result: 'delivered';
      readonly statusCode?: number;
      /** When the outcome was recorded, in epoch milliseconds of the role's clock. */
      readonly at: number;
    }
  | {
      readonly result: 'failed';
      readonly errorClass: string;
      readonly statusCode?: number;
      readonly at: number;
    };

/** The longest {@link DeliveryRoute.backfillMs}: 30 days. */
export const ROUTE_BACKFILL_MAX_MS = 30 * 24 * 60 * 60 * 1000;

/** A claimed delivery, as the store hands it over. */
export interface ClaimedDelivery extends Delivery {
  /** When the claim's lease runs out, in epoch milliseconds. */
  readonly lockedUntil: number;
  /** The event, or `null` when the store cannot read it. */
  readonly event: EventEnvelope | null;
  /** The owner the claim's pick named, if it named one. */
  readonly owner?: string;
}

/**
 * What the delivery history keeps of an attempt beside its outcome (#538):
 * when the role handed it to the route, and the start of the destination's
 * answer, when the route kept one.
 */
export interface DeliveryAttemptDetails {
  /** When the attempt started, in epoch milliseconds of the role's clock. */
  readonly startedAt?: number;
  /** At most {@link RESPONSE_EXCERPT_MAX_LENGTH} characters of the answer. */
  readonly responseExcerpt?: string;
}

/**
 * How an attempt ended, as the store records it. `hold` is no attempt: the
 * store gives back the attempt the claim counted, keeps the last failure as
 * it was, and makes the delivery due again at `nextAttemptAt`. Every other
 * outcome is an attempt, and the store keeps it in the delivery history.
 */
export type DeliveryAttemptRecord =
  | ({
      readonly result: 'delivered';
      readonly statusCode?: number;
    } & DeliveryAttemptDetails)
  | ({
      readonly result: 'retry';
      readonly nextAttemptAt: number;
      readonly statusCode?: number;
      readonly errorClass: string;
    } & DeliveryAttemptDetails)
  | ({
      readonly result: 'failed';
      readonly statusCode?: number;
      readonly errorClass: string;
    } & DeliveryAttemptDetails)
  | { readonly result: 'hold'; readonly nextAttemptAt: number };

/**
 * Where the role keeps its work: the delivery queue. In QAuth it is
 * `createEventDeliveriesRepository` of `@qauth-labs/infra-db`, connected as
 * the delivery role's own database user. All times are the role's clock.
 */
export interface DeliveryStore {
  fanOut(request: {
    /** The route kinds this node serves: only their positions are moved or forgotten. */
    readonly kinds: readonly string[];
    readonly destinations: readonly DeliveryDestination[];
    readonly now: number;
    readonly pageSize?: number;
    /** {@link DeliveryRoute.backfillMs}, by route kind, for the routes that set it. */
    readonly backfillMs?: Readonly<Record<string, number>>;
  }): Promise<{ readonly deliveries: number; readonly more: boolean }>;
  dueDestinations(
    kinds: readonly string[],
    now: number
  ): Promise<
    ReadonlyArray<{
      readonly kind: string;
      readonly id: string;
      /**
       * Whose event is due there, for a destination nobody of the deployment
       * set (a client that named its own address), listed once for each: the
       * role shares its slots among these owners. Left out for a destination
       * an admin set.
       */
      readonly owner?: string;
    }>
  >;
  claim(request: {
    readonly picks: ReadonlyArray<{
      readonly kind: string;
      readonly id: string;
      readonly limit: number;
      /** Take only the deliveries of this owner there. */
      readonly owner?: string;
    }>;
    readonly now: number;
    readonly leaseMs: number;
    readonly maxAttempts: number;
  }): Promise<readonly ClaimedDelivery[]>;
  /**
   * Store an attempt's outcome while the claim still holds its row. The role
   * hands back the claim as `claim` returned it, its lease end included: a
   * redelivery (#538) numbers attempts from 1 again, so only the lease tells
   * a claim of the run before it, stalled past its lease, from the new one's.
   */
  record(
    claim: DeliveryClaimRef,
    outcome: DeliveryAttemptRecord,
    now: number
  ): Promise<boolean>;
  release(
    claims: ReadonlyArray<DeliveryClaimRef>,
    now: number
  ): Promise<number>;
}

/** What names a claim to the store: its row, its attempt and, when known, its lease end. */
export interface DeliveryClaimRef {
  readonly id: string;
  readonly attempt: number;
  readonly lockedUntil?: number;
}

/**
 * How an attempt is counted: `delivered`; `retry`, failed and tried again
 * later; `failed`, failed for good.
 */
export type DeliveryAttemptResult = 'delivered' | 'retry' | 'failed';

/** Where the role counts attempts (`qauth_events_delivery_attempts_total`). */
export interface DeliveryMetrics {
  attempt(kind: string, result: DeliveryAttemptResult): void;
}

/** The part of a pino logger the role writes to; `fastify.log` fits. */
export interface DeliveryLogger {
  debug(object: object, message: string): void;
  info(object: object, message: string): void;
  warn(object: object, message: string): void;
  error(object: object, message: string): void;
}

/**
 * Time and timers, injectable so a test can move time by hand. The same
 * shape as the job runner's clock.
 */
export interface DeliveryClock {
  /** Epoch milliseconds. */
  now(): number;
  setTimeout(callback: () => void, delayMs: number): unknown;
  clearTimeout(timer: unknown): void;
}
