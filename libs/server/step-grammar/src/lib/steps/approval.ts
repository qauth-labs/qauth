import { z } from 'zod';

import { defineStep } from '../grammar';
import {
  array,
  base64url,
  closedEnum,
  constant,
  displayText,
  host,
  integer,
  matching,
  object,
} from '../zod-kit';
import { webauthnResponse } from './shared';

/**
 * The approval of a security operation (#617; ADR-019 Decision 7), or of a
 * change a person asked for on their own account (#1665), as the contract's
 * `steps/approval.ts` defines it: the step of the approval page an approval's
 * `approvalUrl` opens. Only the Interaction API serves it.
 */

/** The operation id's shape: lower camelCase segments joined by `.`, as the admin API and the account API name them. */
const OPERATION_ID_PATTERN = '^[a-z][a-zA-Z0-9]*(?:\\.[a-z][a-zA-Z0-9]*)+$';

/** How a display string of an approval reaches the page; see the contract. */
const ESCAPE_RULE =
  'As the approval stored it when it was filed: a character the display rules do not show as it is (a control, format, private-use or unassigned character, a space other than U+0020) is shown escaped as `\\u{XXXX}`, a backslash doubled, and here also a markup bracket and a space at either end, so the text passes the display rule.';

/** A display string of an approval that may be empty: `''`, or bounded display text. */
function maybeEmpty(text: z.ZodType, description: string) {
  return z.xor([constant('', 'An empty value.'), text]).meta({ description });
}

/** One line of the operation, as its renderer showed it. */
const operationField = object({
  label: displayText('server', 800, `What the line shows. ${ESCAPE_RULE}`),
  value: maybeEmpty(
    displayText('server', 8000, `The value. ${ESCAPE_RULE}`),
    'The value the operation sets or acts on.'
  ),
  before: maybeEmpty(
    displayText('server', 8000, `The value it replaces. ${ESCAPE_RULE}`),
    'For a change, the value it replaces, as read from the stored state when the approval was filed (ADR-020 §5). Absent for any other line.'
  ).optional(),
});

export const approval = defineStep({
  name: 'approval',
  transports: ['interaction'],
  params: object({
    challenge: base64url(
      43,
      128,
      "The challenge, derived from the approval's `op_hash`, for this approval and this approver."
    ),
    rpId: host('The relying party ID: the realm’s host.'),
    timeout: integer(
      1000,
      300000,
      'How long the ceremony may take, in milliseconds: at most until the approval expires.'
    ),
    userVerification: constant(
      'required',
      'The server refuses an assertion without user verification.'
    ),
    operationOf: closedEnum(
      ['admin', 'account'],
      'Whose operation is approved (#1665): `account` for a change the person asked for on their own account, `admin`, or absent, for a security operation of the admin API. The page chooses its words by it, as the operation itself is personal data.'
    ).optional(),
  }),
  personal: object({
    operation: object(
      {
        id: matching(z.string().min(3).max(128), OPERATION_ID_PATTERN).meta({
          description:
            'The operation’s id: of the admin API, such as `keys.rotate`, or, for a change of the person’s own account, of the account API (#1665).',
        }),
        headline: displayText(
          'server',
          1600,
          `What the operation does, in one line. ${ESCAPE_RULE}`
        ),
        fields: array(
          operationField,
          0,
          50,
          'The operation’s lines: what it acts on and what it sets.'
        ),
      },
      'The operation, as its renderer showed the request when the approval was filed. The only account of what an approval approves.'
    ),
    note: object(
      {
        type: constant('quote', 'Quoted text, never part of the operation.'),
        source: constant('requester', 'Who wrote it: the requester.'),
        text: displayText(
          'declared',
          4000,
          `The requester's words. ${ESCAPE_RULE}`
        ),
      },
      'The note the requester gave when filing, shown as a quotation attributed to the requester and never as the operation. Absent when there is none, and always for a change of the person’s own account.'
    ).optional(),
    ownRequest: z.boolean().meta({
      description:
        'Whether the reader filed this request: its approval is then the requester’s own step-up. Always `true` for a change of the person’s own account.',
    }),
    approvalsRequired: integer(
      1,
      2,
      'How many approvals the operation needs: the requester’s own, and a second admin’s where the two-admin rule applies. Always 1 for a change of the person’s own account.'
    ),
    approvalsGiven: integer(0, 1, 'How many it holds already.'),
  }),
  answer: object({
    decision: closedEnum(
      ['approve', 'deny'],
      'Approve the operation with the passkey, or decline it for good.'
    ),
    webauthn_response: webauthnResponse(8192, 'assertion')
      .meta({
        description:
          'With `approve`, and only then: the authentication response, `PublicKeyCredential.toJSON()` (WebAuthn Level 3), as a JSON string.',
      })
      .optional(),
  }),
  errors: ['invalid_credentials'],
  amr: [],
});
