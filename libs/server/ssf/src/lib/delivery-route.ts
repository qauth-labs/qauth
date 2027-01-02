import {
  type EgressClient,
  type EgressLimits,
  isEgressError,
} from '@qauth-labs/server-egress';
import type {
  DeliveryOutcome,
  DeliveryRoute,
  DestinationTypeRule,
  RouteDestination,
  SignedEventToken,
} from '@qauth-labs/server-event-delivery';
import {
  EVENT_TYPES,
  type EventEnvelope,
  type EventTypeDefinition,
  type SsfEventMapping,
  ssfEventMembers,
  ssfMappingOf,
  ssfStreamVerificationRequested,
} from '@qauth-labs/shared-events';

import {
  authorizationHeaderContext,
  SECEVENT_MEDIA_TYPE,
  SECEVENT_TYP,
  SSF_DELIVERY_KIND,
  SSF_EGRESS_PURPOSE,
  SSF_POLL_METHOD,
  SSF_POLL_SET_LIFETIME_MS,
  SSF_POLL_SETS_MAX,
} from './constants';
import { eventTypesFor } from './event-types';
import { type SetClaims, setClaims, verificationSetClaims } from './set';
import { setErrorClass } from './set-errors';
import {
  type EventSubject,
  ssfSessionSubjectOf,
  ssfSubjectOf,
  type SubjectIdentifier,
} from './subjects';

/** A stream as the route lists it for the fan-out. */
export interface SsfRouteStream {
  readonly id: string;
  readonly realmId: string;
  /** The receiver's `client_id`: the SETs' `aud`. */
  readonly audience: string;
  readonly eventsRequested: readonly string[];
  /** The event store subjects of the subjects its receiver added. */
  readonly subjects: ReadonlyArray<{
    readonly type: string;
    readonly id: string;
  }>;
}

/** A stream as one delivery attempt reads it. */
export interface SsfDeliveryStream {
  readonly id: string;
  readonly realmId: string;
  /** The SETs' `aud`. */
  readonly audience: string;
  /** `delivery.method`: push or poll. */
  readonly deliveryMethod: string;
  /** Where a push stream's SETs go; `null` for poll. */
  readonly endpointUrl: string | null;
  /** The receiver's `Authorization` header, encrypted with the realm's `data_at_rest` key. */
  readonly authorizationHeader: string | null;
  readonly status: 'enabled' | 'paused' | 'disabled';
  /**
   * The SSF events its receiver requests now: a delivery the fan-out wrote
   * before the receiver dropped an event is not sent.
   */
  readonly eventsRequested: readonly string[];
  /** Its realm's switch is on, and its receiver is enabled and not suspended. */
  readonly active: boolean;
  /** The realm's issuer: the `iss` of a user's `iss_sub`; `null` when the realm has none. */
  readonly issuer: string | null;
}

/** Where the route reads its streams: the `ssfStreams` repository of `@qauth-labs/infra-db`. */
export interface SsfStreamSource {
  /** The streams the route serves: enabled and paused ones of active receivers. */
  listDestinations(): Promise<readonly SsfRouteStream[]>;
  /** One stream, whatever its status, or `undefined` when it no longer exists. */
  findForDelivery(streamId: string): Promise<SsfDeliveryStream | undefined>;
  /**
   * Whether the stream's receiver has the event store subject on the stream
   * now: a delivery the fan-out wrote before the receiver removed it is not
   * sent.
   */
  hasSubject(streamId: string, subject: EventSubject): Promise<boolean>;
}

/** Where the route keeps the SETs of poll streams: the `ssfPollSets` repository. */
export interface SsfPollSetStore {
  /** Whether at least `limit` SETs wait on the stream at `now`. */
  isFull(streamId: string, limit: number, now: number): Promise<boolean>;
  /** Keep a SET. `false` when the stream takes none any more: it was paused, changed or deleted. */
  store(set: {
    readonly streamId: string;
    readonly jti: string;
    readonly compactSet: string;
    /** The detached signatures of a hybrid SET, else `null`. */
    readonly pqcSignatures: SetSignatures | null;
    readonly now: number;
    readonly expiresAt: number;
  }): Promise<boolean>;
}

/** A hybrid SET's detached signatures with their algorithms. */
export interface SetSignatures {
  readonly pqcSignature: string;
  readonly pqcAlg: string;
  readonly pqcHbsSignature?: string;
  readonly pqcHbsAlg?: string;
}

/** Options of {@link createSsfDeliveryRoute}. */
export interface SsfDeliveryRouteOptions {
  readonly streams: SsfStreamSource;
  readonly pollSets: SsfPollSetStore;
  /** Told that a SET is kept for a poll stream, so that a poll waiting here is answered at once. */
  readonly onPollSet?: (streamId: string) => void;
  /** The SSRF-safe egress client: every push goes through it, and it checks the address again. */
  readonly egress: Pick<EgressClient, 'request'>;
  /** Caps of a push, over the route's own (no redirect, a 64 KiB answer). */
  readonly limits?: Partial<EgressLimits>;
  /** The event registry; the registry of `@qauth-labs/shared-events` unless a test sets one. */
  readonly eventTypes?: readonly EventTypeDefinition[];
}

/**
 * The error classes of the codes a receiver may stop giving without the SET
 * changing: a key it had not fetched yet, or credentials it had not set up.
 * Those are retried; any other refusal of the SET is final.
 */
const RETRIED_SET_ERRORS = new Set([
  'set_invalid_key',
  'set_authentication_failed',
  'set_access_denied',
]);

const DEFAULT_PUSH_LIMITS: Partial<EgressLimits> = {
  maxRedirects: 0,
  maxResponseBytes: 64 * 1024,
};

/** The error classes a receiver reads as `destination_unreachable`: see {@link receiverErrorClass}. */
const UNREACHABLE_ERROR_CLASSES = new Set(['destination_blocked', 'network']);

/**
 * The error class a receiver reads on its stream status (`GET /ssf/status`).
 * An endpoint QAuth refused to reach (`destination_blocked`) and one it could
 * not reach (`network`) both read `destination_unreachable`: told apart, they
 * would show a receiver which names resolve to private addresses from QAuth,
 * which the check at registration does not tell either. The delivery history,
 * the logs and the metrics keep the class as recorded.
 */
export function receiverErrorClass(errorClass: string): string {
  return UNREACHABLE_ERROR_CLASSES.has(errorClass)
    ? 'destination_unreachable'
    : errorClass;
}

/**
 * How the fan-out reads a mapped type for one stream: an event about a key or
 * the realm passes the subject filter whatever subjects the receiver added; a client's
 * credential event is matched on its client; a type sent only to its own
 * client reaches only the stream whose receiver that client is.
 */
function typeRuleOf(
  mapping: SsfEventMapping,
  audience: string
): DestinationTypeRule | undefined {
  const rule: { subjectFrom?: 'client' | 'none'; clientId?: string } = {};
  if (mapping.subject === 'client') rule.subjectFrom = 'client';
  if (mapping.subject === 'key' || mapping.subject === 'realm')
    rule.subjectFrom = 'none';
  if (mapping.clientOnly) rule.clientId = audience;
  return Object.keys(rule).length > 0 ? rule : undefined;
}

/**
 * The SET subject of a mapped event, by the mapping's `subject` (RFC 9493, SSF
 * 1.0 §3), or `undefined` when the event does not carry what it names.
 */
function subjectOf(
  mapping: SsfEventMapping,
  event: EventEnvelope,
  issuer: string | null
): SubjectIdentifier | undefined {
  switch (mapping.subject ?? 'subject') {
    case 'client':
      return event.client === undefined
        ? undefined
        : ssfSubjectOf({ type: 'client', id: event.client.id }, issuer ?? '');
    case 'key': {
      const keyId = event.data['keyId'];
      return typeof keyId === 'string'
        ? { format: 'opaque', id: keyId }
        : undefined;
    }
    case 'realm':
      // The realm is named by its issuer; a realm with none names nothing.
      return issuer === null ? undefined : { format: 'uri', uri: issuer };
    default:
      if (event.subject === undefined) return undefined;
      // A user is named under the realm's issuer; a realm with none names no user.
      if (event.subject.type === 'user' && issuer === null) return undefined;
      if (mapping.token !== undefined) {
        // One token of the user (SSF 1.0 §3.5.1, #1736), matched on the user as
        // a session is. Without its `jti` nothing is sent: the user alone would
        // say that all they have ended.
        const jti = event.data[mapping.token];
        return issuer !== null && typeof jti === 'string'
          ? { format: 'jwt_id', iss: issuer, jti }
          : undefined;
      }
      if (
        event.subject.type === 'user' &&
        mapping.session !== undefined &&
        issuer !== null
      ) {
        // A user's event that names one session sends the user and the
        // session together (SSF 1.0 §3.3, #675); the fan-out matched it on
        // the user, so every stream that added the user receives it.
        const session = event.data[mapping.session];
        if (typeof session === 'string') {
          return ssfSessionSubjectOf(event.subject.id, session, issuer);
        }
      }
      return ssfSubjectOf(event.subject, issuer ?? '');
  }
}

/**
 * The event store subject the fan-out matched a mapped event on, by the
 * mapping's `subject` (`typeRuleOf`): the envelope's subject, or its client
 * as a client subject. `null` for a key or realm event, which every stream
 * that requested it receives whatever its subjects; `undefined` when the event
 * does not carry what the mapping names.
 */
function matchedSubjectOf(
  mapping: SsfEventMapping,
  event: EventEnvelope
): EventSubject | null | undefined {
  switch (mapping.subject ?? 'subject') {
    case 'key':
    case 'realm':
      return null;
    case 'client':
      return event.client === undefined
        ? undefined
        : { type: 'client', id: event.client.id };
    default:
      return event.subject;
  }
}

/** The detached signatures to keep beside a SET; `null` when it is not hybrid. */
function signaturesOf(signed: SignedEventToken): SetSignatures | null {
  const { pqcSignature, pqcAlg, pqcHbsSignature, pqcHbsAlg } = signed;
  if (pqcSignature === undefined || pqcAlg === undefined) return null;
  return {
    pqcSignature,
    pqcAlg,
    ...(pqcHbsSignature === undefined || pqcHbsAlg === undefined
      ? {}
      : { pqcHbsSignature, pqcHbsAlg }),
  };
}

/** A refusal no retry changes: the delivery ends `failed` at once. */
const refused = (errorClass: string): DeliveryOutcome => ({
  ok: false,
  errorClass,
  retry: false,
});

/**
 * The error class of the `err` of a receiver's `400` answer (RFC 8935 §2.3).
 * A `400` without a known one, such as a proxy's error page, says nothing
 * about the SET: it is `http_status`, retried like any other status.
 */
function refusalOf(body: Buffer): string | undefined {
  try {
    const parsed: unknown = JSON.parse(body.toString('utf8'));
    return parsed !== null && typeof parsed === 'object'
      ? setErrorClass((parsed as { err?: unknown }).err)
      : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The Shared Signals Framework delivery route (SSF 1.0 §6.1, issue #410):
 * push delivery (RFC 8935) of Security Event Tokens to receivers' streams, and
 * the signing of those a receiver polls for (RFC 8936, #1659), run by the
 * delivery role (ADR-019 Decision 8).
 *
 * - **Destinations.** Every stream of an active receiver in a realm whose
 *   switch is on, `enabled` or `paused`. A stream receives the QAuth event
 *   types whose SSF events it requested, and only about the subjects its
 *   receiver added (`default_subjects: NONE`). Its verification events do
 *   not come through the fan-out: the verification endpoint writes their
 *   delivery row for that stream alone. A type's mapping can change that per
 *   type (#540): an event about a key reaches every stream that requested
 *   it, a client's credential event is matched on the client, and a type
 *   sent to its own client reaches only that client's stream.
 * - **Checked again at send time.** A delivery waits in the queue, held
 *   while its stream is paused or retried for hours: before each attempt the
 *   route reads the stream as it is now, and does not send an event whose
 *   SSF event the receiver no longer requests, or about a subject it has
 *   removed (`event_not_offered`, final).
 * - **The SET of a mapped type** (#540). The event the type's mapping names,
 *   with its members, `event_timestamp` and `initiating_entity`; `sub_id` is
 *   the subject the mapping names, a user as `iss_sub` under the realm's
 *   issuer, or, when the mapping names a session the event carries, a
 *   `complex` subject of the user and that session (#675), or the one token it
 *   names, as `jwt_id` (#1736). An event that
 *   cannot fill it, such as one without a subject, is
 *   not sent (`event_not_offered`).
 * - **The SET.** `jti` is the event id and `iat` the event's time, so every
 *   retry sends the same claims; `aud` is the receiver's `client_id`. The
 *   signer signs it with the realm's `event_signing` key and adds `iss`; the
 *   route holds no key.
 * - **The push.** A `POST` of the SET as `application/secevent+jwt` through
 *   the egress client, which checks the endpoint's addresses again at every
 *   attempt, with the receiver's `Authorization` header when it gave one,
 *   decrypted for the attempt. No redirect is followed.
 * - **The poll stream.** Nothing is sent. The signed SET is kept for the
 *   receiver, which gets it from the poll route on `api`: that role may not
 *   sign a SET. The delivery is then done, and the SET waits
 *   {@link SSF_POLL_SET_LIFETIME_MS} at most. A stream where
 *   {@link SSF_POLL_SETS_MAX} wait already is held, as a paused one is, until
 *   its receiver acknowledges some.
 * - **Outcomes.** A `2xx` delivers. A `400` with a known RFC 8935 `err` is
 *   the receiver refusing the SET: final, unless the `err` says something
 *   the receiver may fix (`invalid_key`, `authentication_failed`,
 *   `access_denied`). Any other status, a `400` without a known `err`
 *   included, a timeout or a network failure is retried on the delivery role's
 *   schedule. A paused stream's events are held: the delivery role asks
 *   again every 30 seconds without spending an attempt, and sends them once
 *   the stream is enabled. A disabled, deleted or inactive stream's
 *   deliveries end at once.
 */
export function createSsfDeliveryRoute(
  options: SsfDeliveryRouteOptions
): DeliveryRoute {
  const definitions = options.eventTypes ?? EVENT_TYPES;
  const limits = { ...DEFAULT_PUSH_LIMITS, ...options.limits };
  const mappings = new Map<string, SsfEventMapping>();
  for (const definition of definitions) {
    const mapping = ssfMappingOf(definition);
    if (mapping !== undefined) mappings.set(definition.type, mapping);
  }

  /**
   * The SET claims for `event` on `stream`, with the subject the stream must
   * still have for it to be sent (`null` when none must be), or `undefined`
   * when the stream cannot get it.
   */
  function claimsFor(
    event: EventEnvelope,
    stream: SsfDeliveryStream
  ): { claims: SetClaims; requiredSubject: EventSubject | null } | undefined {
    if (event.type === ssfStreamVerificationRequested.type) {
      // Only the stream the event names: the verification endpoint wrote this
      // row for it, and a stream never gets another stream's verification.
      if (
        event.subject?.type !== 'ssf_stream' ||
        event.subject.id !== stream.id
      )
        return undefined;
      const state =
        typeof event.data['state'] === 'string'
          ? event.data['state']
          : undefined;
      return {
        claims: verificationSetClaims(event, stream.audience, stream.id, state),
        requiredSubject: null,
      };
    }
    const mapping = mappings.get(event.type);
    if (mapping === undefined) return undefined;
    // The fan-out wrote this row when the receiver requested the event; it
    // may have dropped it since, while the row was held or retried.
    if (!stream.eventsRequested.includes(mapping.event)) return undefined;
    // The fan-out wrote this row only for the event's own client; checked
    // again, so a row written under other rules never reaches another one.
    if (mapping.clientOnly && event.client?.id !== stream.audience)
      return undefined;
    const requiredSubject = matchedSubjectOf(mapping, event);
    const subject = subjectOf(mapping, event, stream.issuer);
    const members = ssfEventMembers(mapping, event);
    if (
      requiredSubject === undefined ||
      subject === undefined ||
      members === undefined
    ) {
      return undefined;
    }
    return {
      claims: setClaims(event, stream.audience, subject, {
        [mapping.event]: members,
      }),
      requiredSubject,
    };
  }

  return {
    kind: SSF_DELIVERY_KIND,

    async destinations(): Promise<RouteDestination[]> {
      const streams = await options.streams.listDestinations();
      return streams.map((stream) => {
        const types = eventTypesFor(stream.eventsRequested, definitions);
        const typeRules: Record<string, DestinationTypeRule> = {};
        for (const type of types) {
          const mapping = mappings.get(type);
          const rule =
            mapping === undefined
              ? undefined
              : typeRuleOf(mapping, stream.audience);
          if (rule !== undefined) typeRules[type] = rule;
        }
        return {
          id: stream.id,
          realmId: stream.realmId,
          types,
          subjects: stream.subjects.map((subject) => ({
            type: subject.type,
            id: subject.id,
          })),
          ...(Object.keys(typeRules).length > 0 ? { typeRules } : {}),
        };
      });
    },

    async deliver(delivery, event, context): Promise<DeliveryOutcome> {
      const stream = await options.streams.findForDelivery(
        delivery.destinationId
      );
      if (stream === undefined) return refused('stream_deleted');
      if (
        stream.realmId !== delivery.realmId ||
        event.realm !== stream.realmId
      ) {
        return refused('realm_mismatch');
      }
      if (!stream.active) return refused('stream_inactive');
      if (stream.status === 'disabled') return refused('stream_disabled');
      // SSF 1.0 §8.1.2: a paused stream's events are held, not sent, and go
      // out once it is enabled. A hold spends no attempt, however long.
      if (stream.status === 'paused') return { ok: false, hold: true };

      const offered = claimsFor(event, stream);
      if (offered === undefined) return refused('event_not_offered');
      // The fan-out matched the event on a subject the receiver had added; it
      // may have removed it since, while the row was held or retried.
      const { claims, requiredSubject } = offered;
      if (
        requiredSubject !== null &&
        !(await options.streams.hasSubject(stream.id, requiredSubject))
      ) {
        return refused('event_not_offered');
      }

      const { endpointUrl } = stream;
      if (stream.deliveryMethod === SSF_POLL_METHOD || endpointUrl === null) {
        if (
          await options.pollSets.isFull(
            stream.id,
            SSF_POLL_SETS_MAX,
            Date.now()
          )
        ) {
          return { ok: false, hold: true };
        }
        const signed = await context.signer.signEventToken({
          realmId: stream.realmId,
          typ: SECEVENT_TYP,
          claims,
        });
        const now = Date.now();
        const kept = await options.pollSets.store({
          streamId: stream.id,
          jti: claims.jti,
          compactSet: signed.token,
          pqcSignatures: signaturesOf(signed),
          now,
          expiresAt: now + SSF_POLL_SET_LIFETIME_MS,
        });
        // Paused, changed or deleted while it was signed: the next look tells which.
        if (!kept) return { ok: false, hold: true };
        options.onPollSet?.(stream.id);
        return { ok: true };
      }

      const headers: Record<string, string> = {
        'content-type': SECEVENT_MEDIA_TYPE,
        accept: 'application/json',
      };
      if (stream.authorizationHeader !== null) {
        const plaintext = await context.signer.decrypt({
          realmId: stream.realmId,
          ciphertext: stream.authorizationHeader,
          context: authorizationHeaderContext(stream.id),
        });
        headers['authorization'] = new TextDecoder().decode(plaintext);
      }
      // Hybrid while hybrid signing is on (ADR-022 §5, #1235): RFC 8935 push
      // sends the SET itself as the body, so a receiver fetches its detached
      // signatures from the reference endpoint, which serves them for 24
      // hours from this attempt.
      const { token } = await context.signer.signEventToken({
        realmId: stream.realmId,
        typ: SECEVENT_TYP,
        claims,
      });

      let status: number;
      let body: Buffer;
      try {
        const response = await options.egress.request({
          method: 'POST',
          url: endpointUrl,
          headers,
          body: token,
          purpose: SSF_EGRESS_PURPOSE,
          // A receiver registers its own push endpoint: never an allowlist
          // destination (ADR-019 Decision 8).
          source: 'client',
          limits,
        });
        status = response.status;
        body = response.body;
      } catch (error) {
        if (!isEgressError(error)) throw error;
        if (error.outcome === 'blocked') {
          // An address may resolve elsewhere later; a URL's form never changes.
          return {
            ok: false,
            errorClass: 'destination_blocked',
            retry: error.reason === 'address',
          };
        }
        return { ok: false, errorClass: error.reason };
      }

      if (status >= 200 && status < 300)
        return { ok: true, statusCode: status };
      const refusal = status === 400 ? refusalOf(body) : undefined;
      if (refusal !== undefined) {
        return {
          ok: false,
          statusCode: status,
          errorClass: refusal,
          retry: RETRIED_SET_ERRORS.has(refusal),
        };
      }
      return { ok: false, statusCode: status, errorClass: 'http_status' };
    },
  };
}
