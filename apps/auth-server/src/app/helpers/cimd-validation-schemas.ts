import {
  CIMD_CLIENT_ID_MAX_LENGTH,
  CIMD_FINDING_CODES,
  type CimdFindingCode,
} from '@qauth-labs/shared-validation';
import { z } from 'zod';

/**
 * The request and the answer of the CIMD validator (#604), as the developer
 * API's `developer.cimd.validate` and the admin API's `cimd.validate`
 * both take and answer them.
 */

/**
 * The URL to validate. Bounded at twice the longest `client_id` QAuth takes,
 * so a URL a little too long still gets its finding (`url_too_long`).
 */
export const validateCimdRequestSchema = z.strictObject({
  url: z
    .string()
    .min(1)
    .max(CIMD_CLIENT_ID_MAX_LENGTH * 2)
    .describe(
      'The URL of the Client ID Metadata Document, as a client would send it as `client_id`.'
    ),
});

export const cimdFindingSchema = z.object({
  code: z
    .enum(
      CIMD_FINDING_CODES as unknown as [CimdFindingCode, ...CimdFindingCode[]]
    )
    .describe('What was found, as a stable name.'),
  severity: z
    .enum(['error', 'warning', 'info'])
    .describe(
      '`error`: authorization refuses the client, or cannot read its document now. `warning`: the client resolves, but QAuth ignores something the document asks for. `info`: QAuth ignores something by design.'
    ),
  field: z
    .string()
    .nullable()
    .describe(
      'The member the finding is about, such as `redirect_uris[1]`; `url` for the URL; `null` for the document or the fetch as a whole.'
    ),
  message: z
    .string()
    .describe('What QAuth found. It quotes nothing of the document.'),
  hint: z.string().describe('How to fix it.'),
});

export const cimdValidationSchema = z.object({
  verdict: z
    .enum(['accepted', 'refused', 'unavailable'])
    .describe(
      'What authorization would make of the document at the URL now, under the realm’s CIMD policy: `accepted`, the client resolves from it (a suspension an operator set still stands); `refused`, it answers `invalid_client`; `unavailable`, it cannot read the document now, and answers `503` unless it still holds a valid copy it fetched earlier.'
    ),
  findings: z
    .array(cimdFindingSchema)
    .describe('Every finding, in the order authorization checks them.'),
});
