import { APPROVAL_PAGE_PATH_PREFIX } from '../identifiers';
import {
  array,
  base64url,
  closedEnum,
  closedObject,
  displayText,
  host,
  type JsonSchema,
  object,
} from '../schema-kit';
import { defineStep } from '../step-definition';
import { webauthnResponse } from './shared';
import { EXAMPLE_CHALLENGE } from './sign-in';

/**
 * The approval of a security operation (#617; ADR-019 Decision 7, ADR-020
 * §3): the step of the approval page an approval's `approvalUrl` opens.
 */

/** The operation id's shape: lower camelCase segments joined by `.`, as the admin API names them. */
const OPERATION_ID_PATTERN = '^[a-z][a-zA-Z0-9]*(?:\\.[a-z][a-zA-Z0-9]*)+$';

/**
 * How a display string of an approval reaches the page: as the approval
 * stored it, with the few characters the contract's display rule refuses
 * shown escaped (`\u{XXXX}`), as the stored text already shows every other
 * character it may not show as it is.
 */
const ESCAPE_RULE =
  'As the approval stored it when it was filed: a character the display rules do not show as it is (a control, format, private-use or unassigned character, a space other than U+0020) is shown escaped as `\\u{XXXX}`, a backslash doubled, and here also a markup bracket and a space at either end, so the text passes the display rule.';

/** A display string of an approval that may be empty: `''`, or bounded display text. */
function maybeEmpty(text: JsonSchema, description: string): JsonSchema {
  return {
    description,
    oneOf: [{ const: '', description: 'An empty value.' }, text],
  };
}

/** One line of the operation, as its renderer showed it. */
const operationField = object(
  {
    label: displayText('server', 800, `What the line shows. ${ESCAPE_RULE}`),
    value: maybeEmpty(
      displayText('server', 8000, `The value. ${ESCAPE_RULE}`),
      'The value the operation sets or acts on.'
    ),
    before: maybeEmpty(
      displayText('server', 8000, `The value it replaces. ${ESCAPE_RULE}`),
      'For a change, the value it replaces, as read from the stored state when the approval was filed (ADR-020 §5). Absent for any other line.'
    ),
  },
  ['label', 'value']
);

export const approval = defineStep({
  name: 'approval',
  transports: ['interaction'],
  summary:
    'Asks an admin to approve a security operation with a passkey, or to decline it.',
  description: `An admin's approval of a security operation (ADR-019 Decision 7): the requester's own step-up, or a second admin's approval under the two-admin rule. Filing an approval through the admin API answers with its \`approvalUrl\`, \`${APPROVAL_PAGE_PATH_PREFIX}{realmId}/{approvalId}\` on the origin of the requester's realm. Opening it, in a browser that holds a session of that realm, as an account that may give the approval now, starts an interaction at this step with its own flow cookie. Every other case gets one answer, the same for each, and no interaction: a browser with no session, an approval that is unknown, of another realm, not this account's to approve, no longer pending or expired, and a server that cannot verify an approval. The params are the WebAuthn Level 3 request options as JSON, for \`PublicKeyCredential.parseRequestOptionsFromJSON()\`, with no \`allowCredentials\`. The challenge is derived from the approval's \`op_hash\`, the hash of the canonical operation (its target, parameters, realm, requester and a nonce), so an assertion approves that operation alone, and each challenge is answered once. The personal data is the operation as its renderer showed it when the approval was filed, read from the stored approval at every read, never from the request. The requester's note comes apart, as quoted text, never as the operation. \`approve\` carries the passkey's assertion; a refused assertion comes back with \`invalid_credentials\` and a new challenge. \`deny\` declines the approval for good and carries nothing more. Either answer ends the interaction, with a redirect to a page that says how it ended; an approval that can no longer be given by then ends it as refused. A cancel decides nothing: the approval stays pending until it expires. An approval adds no \`amr\` value and signs nobody in. Approving needs JavaScript; declining works without it.`,
  params: object(
    {
      challenge: base64url(
        43,
        128,
        "The challenge, derived from the approval's `op_hash`, for this approval and this approver."
      ),
      rpId: host('The relying party ID: the realm’s host.'),
      timeout: {
        type: 'integer',
        minimum: 1000,
        maximum: 300000,
        description:
          'How long the ceremony may take, in milliseconds: at most until the approval expires.',
      },
      userVerification: {
        const: 'required',
        description:
          'The server refuses an assertion without user verification.',
      },
    },
    ['challenge', 'rpId', 'timeout', 'userVerification']
  ),
  personal: object(
    {
      operation: object(
        {
          id: {
            type: 'string',
            minLength: 3,
            maxLength: 128,
            pattern: OPERATION_ID_PATTERN,
            description:
              'The operation id of the admin API, such as `keys.rotate`.',
          },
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
        ['id', 'headline', 'fields'],
        'The operation, as its renderer showed the request when the approval was filed. The only account of what an approval approves.'
      ),
      note: object(
        {
          type: {
            const: 'quote',
            description: 'Quoted text, never part of the operation.',
          },
          source: {
            const: 'requester',
            description: 'Who wrote it: the requester.',
          },
          text: displayText(
            'declared',
            4000,
            `The requester's words. ${ESCAPE_RULE}`
          ),
        },
        ['type', 'source', 'text'],
        'The note the requester gave when filing, shown as a quotation attributed to the requester and never as the operation. Absent when there is none.'
      ),
      ownRequest: {
        type: 'boolean',
        description:
          'Whether the reader filed this request: its approval is then the requester’s own step-up.',
      },
      approvalsRequired: {
        type: 'integer',
        minimum: 1,
        maximum: 2,
        description:
          'How many approvals the operation needs: the requester’s own, and a second admin’s where the two-admin rule applies.',
      },
      approvalsGiven: {
        type: 'integer',
        minimum: 0,
        maximum: 1,
        description: 'How many it holds already.',
      },
    },
    ['operation', 'ownRequest', 'approvalsRequired', 'approvalsGiven']
  ),
  answer: closedObject(
    {
      decision: closedEnum(
        ['approve', 'deny'],
        'Approve the operation with the passkey, or decline it for good.'
      ),
      webauthn_response: {
        ...webauthnResponse(8192, 'assertion'),
        description:
          'With `approve`, and only then: the authentication response, `PublicKeyCredential.toJSON()` (WebAuthn Level 3), as a JSON string.',
      },
    },
    ['decision']
  ),
  errors: ['invalid_credentials'],
  amr: [],
  example: {
    params: {
      challenge: EXAMPLE_CHALLENGE,
      rpId: 'auth.example.com',
      timeout: 240000,
      userVerification: 'required',
    },
    answer: {
      decision: 'approve',
      webauthn_response: JSON.stringify({
        id: 'mC1lKXgSi0S3vW2mU1Nwhg',
        rawId: 'mC1lKXgSi0S3vW2mU1Nwhg',
        type: 'public-key',
        response: {
          clientDataJSON: 'eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0',
          authenticatorData:
            'SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MFAAAAAQ',
          signature: 'MEUCIQDzVOkaFj9Kf2m9VE3e3Jx1yX2w',
          userHandle: 'b2Zmc2V0LXVzZXItaGFuZGxl',
        },
        authenticatorAttachment: 'platform',
        clientExtensionResults: {},
      }),
    },
    personal: {
      operation: {
        id: 'keys.rotate',
        headline: 'Rotate the signing key signing-1',
        fields: [
          { label: 'Key', value: 'signing-1' },
          {
            label: 'Retire the old key after',
            value: '7 days',
            before: '30 days',
          },
        ],
      },
      note: { type: 'quote', source: 'requester', text: 'Quarterly rotation' },
      ownRequest: false,
      approvalsRequired: 2,
      approvalsGiven: 1,
    },
    next: {
      redirect: 'https://auth.example.com/approvals/status?result=approved',
    },
  },
});
