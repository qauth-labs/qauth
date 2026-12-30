import { SET_SIGNATURE_RETENTION_SECONDS } from '@qauth-labs/fastify-plugin-event-delivery';
import {
  pollLimit,
  type PollRequest,
  pollSetErrors,
  SSF_POLL_WAIT_MS,
  type SsfTransmitter,
} from '@qauth-labs/fastify-plugin-ssf';
import { TooManyRequestsError } from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import { keepPqcSignature, pqcSignatureTtl } from './pqc-signature-store';
import { realmRateLimitKey } from './realm-rate-limit';
import { type SsfReceiver, ssfReceiverOf } from './ssf-receiver';

const POLL_WINDOW_MS = 60_000;

/**
 * The polls one address may make of one realm in a minute, before its token is
 * read. Receivers behind one address share it, and each asks about three times
 * a minute while nothing happens.
 */
export const SSF_POLL_ADDRESS_RATE_LIMIT = {
  max: 600,
  timeWindow: POLL_WINDOW_MS,
  keyGenerator: realmRateLimitKey,
};

/** The polls one receiver may make in a minute, from whatever address. */
export const SSF_POLL_RECEIVER_LIMIT = 300;

/**
 * A hybrid SET handed out has its detached signatures served for at least this
 * long, in seconds: half of what the store keeps them. While they have longer
 * to go, a poll that gives the SET again writes nothing.
 */
const SIGNATURES_SERVED_SECONDS = SET_SIGNATURE_RETENTION_SECONDS / 2;

/** A receiver's own count of polls, whatever address it asks from. */
const ssfPollReceiverKey = (request: FastifyRequest): string => {
  const { realm, client } = ssfReceiverOf(request);
  return `ssf-poll:receiver:${realm.id}:${client.id}`;
};

/** Count a receiver's polls; past {@link SSF_POLL_RECEIVER_LIMIT} each is a 429. */
export function createSsfPollReceiverLimit(
  fastify: FastifyInstance
): (request: FastifyRequest, reply: FastifyReply) => Promise<void> {
  // None where no rate limiter is registered (RATE_LIMIT_ENABLED=false).
  if (typeof fastify.createRateLimit !== 'function')
    return async () => undefined;
  const polls = fastify.createRateLimit({
    max: SSF_POLL_RECEIVER_LIMIT,
    timeWindow: POLL_WINDOW_MS,
    keyGenerator: ssfPollReceiverKey,
  });
  return async (request, reply) => {
    const count = await polls(request);
    if (count.isAllowed || !count.isExceeded) return;
    reply.header('Retry-After', String(count.ttlInSeconds));
    throw new TooManyRequestsError();
  };
}

/** One poll of a receiver's own poll stream. */
export interface SsfPoll {
  readonly receiver: SsfReceiver;
  readonly streamId: string;
  readonly request: PollRequest;
}

/**
 * Answer a poll (RFC 8936 §2.4 and §2.5, #1659): first what it reports of
 * earlier SETs, then the SETs that wait. With none, and unless it asked for an
 * answer at once, it waits up to {@link SSF_POLL_WAIT_MS} for one.
 *
 * What it reports counts even when it is then refused a place to wait: the
 * receiver repeats it with its next poll, where an unknown `jti` is ignored.
 *
 * Nothing here signs: the delivery role signed each SET when it stored it.
 *
 * @throws TooManyRequestsError, with `Retry-After`, when it would wait and as
 *   many as may already do on the stream
 */
export async function answerSsfPoll(
  fastify: FastifyInstance,
  transmitter: SsfTransmitter,
  { receiver, streamId, request }: SsfPoll,
  reply: FastifyReply
) {
  const pollSets = fastify.repositories.ssfPollSets;
  const deadline = Date.now() + SSF_POLL_WAIT_MS;
  // Errors first: a SET the receiver both acknowledges and refuses keeps its error.
  await pollSets.fail(streamId, pollSetErrors(request), Date.now());
  await pollSets.acknowledge(streamId, request.ack ?? []);

  const read = () =>
    pollSets.read(
      {
        realmId: receiver.realm.id,
        receiverClientId: receiver.client.id,
        streamId,
      },
      pollLimit(request),
      Date.now()
    );
  let found = await read();
  const nothing = () => found.sets.length === 0 && !found.moreAvailable;
  if (nothing() && request.returnImmediately !== true) {
    const place = transmitter.polls.take(streamId);
    if (place.kind === 'busy') {
      // One of them ends within the longest wait.
      reply.header('Retry-After', String(SSF_POLL_WAIT_MS / 1000));
      throw new TooManyRequestsError(
        'Too many polls already wait on this stream'
      );
    }
    if (place.kind === 'wait') {
      const gone = clientGoneSignal(reply);
      try {
        while (nothing() && (await place.next(deadline, gone)))
          found = await read();
      } finally {
        place.done();
      }
    }
  }

  await serveSignatures(fastify, receiver.realm, streamId, found.sets);
  return {
    sets: Object.fromEntries(
      found.sets.map((set) => [set.jti, set.compactSet])
    ),
    moreAvailable: found.moreAvailable,
  };
}

/**
 * Have the reference endpoint serve the detached signatures of the SETs about
 * to be handed out. The store keeps a hybrid SET's for a day from its signing,
 * and the SET may have waited longer: its row holds them too. Those that run
 * out within {@link SIGNATURES_SERVED_SECONDS} go to the store again.
 */
async function serveSignatures(
  fastify: FastifyInstance,
  realm: { readonly id: string },
  streamId: string,
  sets: readonly {
    readonly jti: string;
    readonly compactSet: string;
    readonly hybrid: boolean;
  }[]
): Promise<void> {
  const remaining = await Promise.all(
    sets.map(async ({ compactSet, hybrid }) =>
      hybrid ? pqcSignatureTtl(fastify, compactSet) : Infinity
    )
  );
  const due = sets.filter(
    (_set, at) => (remaining[at] ?? 0) < SIGNATURES_SERVED_SECONDS
  );
  if (due.length === 0) return;
  const signatures = await fastify.repositories.ssfPollSets.signatures(
    streamId,
    due.map((set) => set.jti)
  );
  const servedUntil =
    Math.floor(Date.now() / 1000) + SET_SIGNATURE_RETENTION_SECONDS;
  await Promise.all(
    due.map(async ({ jti, compactSet }) => {
      const kept = signatures.get(jti);
      // Acknowledged, or given back to the queue, meanwhile.
      if (kept === undefined) return;
      await keepPqcSignature(
        fastify,
        realm,
        { token: compactSet, ...kept },
        servedUntil,
        SET_SIGNATURE_RETENTION_SECONDS
      );
    })
  );
}

/** A signal that aborts when the client of `reply` disconnects, or once it is answered. */
function clientGoneSignal(reply: FastifyReply): AbortSignal {
  // Not `request.signal`: a request with a body closes once its body is read.
  const controller = new AbortController();
  if (reply.raw.destroyed) controller.abort();
  reply.raw.once('close', () => controller.abort());
  return controller.signal;
}
