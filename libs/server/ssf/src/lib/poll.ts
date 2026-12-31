import { z } from 'zod';

import { SSF_POLL_ACKS_MAX, SSF_POLL_MAX_EVENTS } from './constants';
import { setErrorClass } from './set-errors';

/**
 * The poll endpoint's request and response (RFC 8936 §2.2 and §2.3, #1659).
 */

/** The longest `jti` a request may name; QAuth's own is a UUID. */
const jtiSchema = z.string().min(1).max(255);

/** An error a receiver found in a SET (RFC 8936 §2.6). */
const setErrorSchema = z.object({
  err: z
    .string()
    .min(1)
    .max(255)
    .describe('A code of the IANA "Security Event Token Error Codes".'),
  description: z
    .string()
    .max(4096)
    .optional()
    .describe('For the receiver’s own use: QAuth does not keep it.'),
});

/** The body of a poll. */
export const pollRequestSchema = z
  .object({
    maxEvents: z
      .number()
      .int()
      .min(0)
      .optional()
      .describe(
        `The most SETs to return, at most ${SSF_POLL_MAX_EVENTS}; 0 returns none.`
      ),
    returnImmediately: z
      .boolean()
      .optional()
      .describe(
        'Answer at once, with no SET when none waits. Otherwise the request waits up to 20 seconds for one.'
      ),
    ack: z
      .array(jtiSchema)
      .max(SSF_POLL_ACKS_MAX)
      .optional()
      .describe('The `jti` of each SET received; it is not sent again.'),
    setErrs: z
      .record(jtiSchema, setErrorSchema)
      .refine((errors) => Object.keys(errors).length <= SSF_POLL_ACKS_MAX, {
        message: `Too many: expected at most ${SSF_POLL_ACKS_MAX} errors`,
      })
      .optional()
      .describe(
        'The SETs the receiver found invalid, by `jti`; none is sent again.'
      ),
  })
  .describe('A poll for Security Event Tokens (RFC 8936 §2.2).');

export type PollRequest = z.infer<typeof pollRequestSchema>;

/** The answer to a poll. */
export const pollResponseSchema = z
  .object({
    sets: z
      .record(z.string(), z.string())
      .describe('Each SET, a compact JWS, by its `jti`; oldest event first.'),
    moreAvailable: z
      .boolean()
      .describe('Whether more SETs wait than this answer holds.'),
  })
  .describe('The answer to a poll (RFC 8936 §2.3).');

/** How many SETs a poll may be answered with: what it asked for, up to the limit. */
export function pollLimit(request: PollRequest): number {
  return Math.min(
    request.maxEvents ?? SSF_POLL_MAX_EVENTS,
    SSF_POLL_MAX_EVENTS
  );
}

/** The errors of a poll, each with the class the stream's status shows. */
export function pollSetErrors(
  request: PollRequest
): { jti: string; errorClass: string }[] {
  return Object.entries(request.setErrs ?? {}).map(([jti, error]) => ({
    jti,
    errorClass: setErrorClass(error.err) ?? 'set_refused',
  }));
}
