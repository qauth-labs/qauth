import { z } from 'zod';

/**
 * A client's secrets (#606), as the developer API and the admin API show
 * them: an id, a label and two times, never the value or its hash. The value
 * is in the answer that adds the secret, once; each API names that member
 * its own way (`client_secret` in the developer API, after RFC 7591;
 * `clientSecret` in the admin API, as its client create does).
 */

/** A client secret's label: what a person calls it, such as the deployment that uses it. */
export const clientSecretLabelSchema = z
  .string()
  .min(1)
  .max(64)
  .regex(
    /^[^\p{Cc}\p{Cf}]*$/u,
    'A label holds no control or invisible formatting character'
  )
  .describe(
    'A name for the secret, such as the deployment that uses it: 1 to 64 characters, no control or invisible formatting character (Unicode Cc and Cf, such as a bidirectional override). Defaults to `Secret` and the day it is added (UTC), as `Secret 2026-12-14`.'
  );

/** One of a client's secrets: masked, as every list and every retirement answers it. */
export const clientSecretSchema = z.object({
  id: z.uuid().describe("The secret's id, as its events name it."),
  label: z.string(),
  createdAt: z.iso.datetime(),
  lastUsedAt: z.iso
    .datetime()
    .nullable()
    .describe(
      'When the secret last authenticated its client, to the minute; `null` when it never has. Tells which secret a deployment still uses before one is retired.'
    ),
});

export type ClientSecretRepresentation = z.infer<typeof clientSecretSchema>;

/** The body of an add: an optional label; the server generates the secret. */
export const addClientSecretRequestSchema = z.strictObject({
  label: clientSecretLabelSchema.optional(),
});

/** The body of the legacy regeneration, which keeps working for one release (#606). */
export const regenerateClientSecretRequestSchema = z.strictObject({
  retireOlder: z
    .boolean()
    .optional()
    .describe(
      "Left out or `true`, the client's other secrets are retired with the regeneration, so only the new one works, as a regeneration always did. `false` adds the new secret beside the client's secret, and a client that holds two already is 409."
    ),
});
