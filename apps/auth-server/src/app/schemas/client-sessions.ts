import { z } from 'zod';

/**
 * A client's sessions and refresh families (#625, ADR-020 §3), as the
 * developer API and the admin API show them. A user is an opaque id and the
 * display name of the profile, never an address, and a developer sees the
 * name only of a user who shared their profile with the client; a refresh family never
 * carries a token's value or its hash; a session never carries where it was
 * used from, when it was last used, nor the other clients it served: a
 * client's developer learns nothing of what its users do elsewhere.
 */

/** The user a family or a session belongs to, as a list shows them. */
export const clientSessionUserSchema = z.object({
  id: z
    .uuid()
    .describe("The user's id: the `sub` of the tokens the client was issued."),
  displayName: z
    .string()
    .nullable()
    .describe(
      'The first and last name an admin or an import gave the user, never the display name the user gave themselves; `null` when the account has neither, and, on the developer API, when the user has not shared their profile with the client: their consent to it does not hold the `profile` scope.'
    ),
});

/** One live refresh family of a client. */
export const clientRefreshFamilySchema = z.object({
  familyId: z
    .uuid()
    .describe(
      'The refresh family: every refresh token one grant issued and its rotations.'
    ),
  user: clientSessionUserSchema,
  scopes: z
    .array(z.string())
    .describe('The scopes its live refresh token carries.'),
  createdAt: z.iso
    .datetime()
    .describe('When the grant that started the family was made.'),
  lastUsedAt: z.iso
    .datetime()
    .nullable()
    .describe(
      'When the client last used the family, to the second: when its live refresh token was issued by a refresh. `null` when the client has not refreshed it yet.'
    ),
  expiresAt: z.iso.datetime().describe('When its live refresh token expires.'),
});

/** One browser session that signed a user in to a client. */
export const clientSessionSchema = z.object({
  sessionId: z
    .uuid()
    .describe(
      'The session: the `sid` the ID tokens it issued to the client carry.'
    ),
  user: clientSessionUserSchema,
  signedInAt: z.iso
    .datetime()
    .describe('When the user signed in to QAuth with this session.'),
  firstSeenAt: z.iso
    .datetime()
    .describe('When the session first signed the user in to this client.'),
  expiresAt: z.iso.datetime().describe('When the session ends at the latest.'),
});

/** What a revocation of all of a client's access ended. */
export const clientAccessRevocationSchema = z.object({
  revokedRefreshTokens: z
    .int()
    .min(0)
    .describe(
      'How many refresh tokens it revoked, of every family of the client.'
    ),
  endedSessions: z
    .int()
    .min(0)
    .describe(
      "How many sessions' parts for the client it ended; each user stays signed in to QAuth and to other clients."
    ),
});

export type ClientRefreshFamilyRepresentation = z.infer<
  typeof clientRefreshFamilySchema
>;
export type ClientSessionRepresentation = z.infer<typeof clientSessionSchema>;
export type ClientAccessRevocationRepresentation = z.infer<
  typeof clientAccessRevocationSchema
>;
