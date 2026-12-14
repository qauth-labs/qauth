import { z } from 'zod';

/**
 * One active consent, as the account API (`/account/v1-rc.1/consents`) and
 * the developer API (`/developer/v1-rc.0/consents`) show it (#524): the grant
 * a user gave a client, in the API conventions' representation. The client is
 * named by its OAuth `client_id`, which may be a URL (a Client ID Metadata
 * Document client), and by its `client_name`.
 *
 * The deprecated `/api/consents` and `/consents` keep their own shape.
 */
export const familyConsentSchema = z.object({
  id: z.uuid(),
  client_id: z.string(),
  client_name: z.string(),
  scopes: z.array(z.string()),
  grantedAt: z.iso.datetime(),
});

export type FamilyConsent = z.infer<typeof familyConsentSchema>;

/**
 * Who a consent's client is, by the auth server's client display rules
 * (`helpers/client-display.ts`, ADR-019 Decision 6, #915): the members of the
 * Interaction API's `ClientDisplay` that a list of grants uses. What the
 * server verified comes first: `kind`, and for a `cimd` or `admin_registered`
 * client its `verifiedDomain`. `declaredName` is the name the client declared
 * about itself, stripped and capped, which a screen shows only labelled as
 * declared and never in place of the verified data. No code goes anywhere from
 * a list, so there is no `redirect`; no client is of the `federation` class
 * yet, so there are no federation members.
 */
export const consentClientSchema = z.object({
  kind: z.enum(['cimd', 'admin_registered', 'federation', 'unverified']),
  verifiedDomain: z
    .object({
      host: z.string(),
      registrableDomain: z.string(),
      sharedHosting: z.boolean(),
    })
    .optional(),
  declaredName: z.string().optional(),
  newClient: z.boolean(),
});

/**
 * One active consent as the developer API shows it: {@link familyConsentSchema}
 * and its client by the display rules (#915), which the developer portal's
 * consents page names it by. `client_name` stays for the callers that read it,
 * unstripped: it is the raw declared name, never the client's identity.
 */
export const developerConsentSchema = familyConsentSchema.extend({
  client: consentClientSchema,
});

export type DeveloperConsent = z.infer<typeof developerConsentSchema>;

/** The path parameters of one consent. */
export const consentParamsSchema = z.object({ consentId: z.uuid() });
