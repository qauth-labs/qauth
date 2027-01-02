import {
  VERBATIM_TEXT_PATTERN,
  VERBATIM_TOKEN_PATTERN,
} from '@qauth-labs/shared-interaction-contract';
import { z } from 'zod';

import { defineStep } from '../grammar';
import {
  absoluteUriWithoutFragment,
  array,
  closedEnum,
  dateTime,
  declared,
  displayText,
  EMPTY_OBJECT,
  integer,
  integerEnum,
  matching,
  object,
  sameOriginPath,
  verbatim,
} from '../zod-kit';
import { accountIdentifier, identifierPersonal } from './shared';

/**
 * The steps that decide what a signed-in person allows: consent, the device
 * authorization grant and logout. Only the Interaction API serves them.
 */

/**
 * RFC 6749 §3.3 `scope-token` (`%x21 / %x23-5B / %x5D-7E`) without `<` and
 * `>`, so no scope value reads as markup on the screen.
 */
const SCOPE_TOKEN_PATTERN = '^[!#-;=?-\\[\\]-~]+$';

/** RFC 8628 §6.1: eight characters of the base-20 consonant alphabet, shown as `XXXX-XXXX`. */
const USER_CODE_PATTERN =
  '^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$';

/** The ceiling of an Authority Tree (ADR-014 §11, #1695, #1714). */
const agentTree = object(
  {
    principal: object(
      {
        id: matching(
          z.string().max(36),
          '^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
        ).meta({
          description:
            'The agent’s id, which the ledger and introspection name it by.',
        }),
        handle: matching(
          z.string().min(2).max(63),
          '^[a-z0-9][a-z0-9-]*$'
        ).meta({
          description:
            'Its handle, unique in the realm: what tells two agents of one name apart.',
        }),
        name: displayText(
          'declared',
          100,
          'The name its owner gave it, who is the person the screen asks, stripped of what no screen may show. The handle where nothing is left of it.'
        ),
        avatar: object(
          {
            url: sameOriginPath('Where the realm origin serves the picture.'),
            width: integer(1, 1024, 'Its width in pixels.'),
            height: integer(1, 1024, 'Its height in pixels.'),
          },
          'Its picture, a PNG that the server encoded itself, for a private agent too. Absent when it has none.'
        ).optional(),
      },
      'The agent of the person’s own that the tree roots in (`agent_id`, ADR-014 §13). The screen names it, says that the person owns it, and shows its picture. Present only when the request names an agent. The server checked that it is active and that this person owns it, and checks both again when the person answers and when the code is redeemed.'
    ).optional(),
    agents: array(
      object({
        client_id: displayText('realm', 256, 'The agent’s `client_id`.'),
        name: displayText(
          'declared',
          64,
          'The name the agent is registered with. Absent when it has none that can be shown.'
        ).optional(),
      }),
      0,
      20,
      'The agents the client may start, in the operator’s order, itself among them when it may start another of its own kind. Empty when it may start none. Each is in `audience` or `resources` too: a screen names it here, and not a second time as a place where the token works.'
    ),
    max_depth: integer(
      1,
      16,
      'How many levels deep the agents may start one another below this one. No grant goes deeper.'
    ),
    ends_at: dateTime(
      'When the agent can renew its access no longer (the end of its refresh family), if the person lets the service remember the decision and does not revoke it before. The last access token may run on for its own lifetime. Absent when the realm sets no `sso_max_lifespan`: until the person revokes it. Without `remember` the agent gets no refresh token, and the grant ends with its first access token.'
    ).optional(),
    continues: z.boolean().meta({
      description:
        'Whether the grant continues one the person allowed before, for a session that was resumed: what it allows and `ends_at` are then the same as they were.',
    }),
    binding_code: verbatim(
      '^[A-Z0-9]+$',
      8,
      'A code the agent’s session shows as well (`qauth_binding_code`), so that the person can compare the two. It is an aid and proves nothing: no rule reads it.'
    ).optional(),
    purpose: verbatim(
      VERBATIM_TEXT_PATTERN,
      200,
      'What the agent says it wants to do. The agent wrote it, so the screen shows it in a box that says so, apart from the rights and never in their place.'
    ).optional(),
    task: verbatim(
      '^[a-z0-9][a-z0-9-]*$',
      64,
      'The agent’s own label for its task. No rule reads it.'
    ).optional(),
    session_ref: verbatim(
      '^[ -~]+$',
      128,
      'The id the program gives its own session, so that a person with several open can tell which one asks. It proves nothing. No token has it.'
    ).optional(),
    rights: array(
      object({
        adapters: array(
          matching(z.string().max(32), '^[a-z0-9][a-z0-9-]*$').meta({
            description: 'One credential adapter.',
          }),
          1,
          16,
          'The systems that may give the agent these rights, by the name of their credential adapter, such as `code-host`: each one the operator registered the agent for the whole entry with. Where the grant is for an agent of the person’s own (`principal`), the root ceiling of that agent holds the whole entry for each of them too.'
        ),
        locations: array(
          verbatim(VERBATIM_TOKEN_PATTERN, 512, 'One place.'),
          1,
          32,
          'Where the agent may act.'
        ),
        actions: array(
          verbatim(VERBATIM_TOKEN_PATTERN, 128, 'One action.'),
          1,
          32,
          'What it may do at each of them.'
        ),
      }),
      0,
      8,
      'The rights the agent asks for, in the order of the request. In each entry, every one of `actions` at every one of `locations`. Empty when the request asks for none. The strings are those of the system that gives access, such as a git host; QAuth compares them exactly and does not explain them.'
    ),
  },
  'What the grant allows as a whole (ADR-014 §11), to this agent and to every agent that works for it: none of them gets more. The screen shows each item of it, and no count in place of one. Present only while the server has the Authority Tree on. `purpose`, `task`, `session_ref`, `binding_code` and `rights` come from the client, as its authorization request said them: the screen shows each string as text.'
);

export const consent = defineStep({
  name: 'consent',
  transports: ['interaction'],
  params: object({
    scopes: array(
      object({
        scope: matching(z.string().min(1).max(128), SCOPE_TOKEN_PATTERN).meta({
          description:
            'The scope value (RFC 6749 §3.3), from its alphabet without `<` and `>`. A requested scope outside it never reaches this step: the request is refused first.',
        }),
        text: displayText(
          'realm',
          280,
          'The consent text for this scope in the interaction’s locale, else English: a registered protected resource’s own text for a scope it defines, otherwise the text the realm’s scope catalog holds. Absent when there is none: the screen shows the scope value.'
        ).optional(),
        sensitive: z.boolean().meta({
          description: 'Whether the realm flagged the scope as sensitive.',
        }),
        dangerous: z.boolean().meta({
          description:
            'Whether the scope is dangerous (`write:*`, `agent:admin`, `agent:exec`): it always needs consent and a fresh sign-in.',
        }),
      }),
      0,
      64,
      'The scopes asked for, in the order the screen lists them. Empty when the request asks for none, as a client of a CIMD document often does: the screen then names the client and where the code goes, and says that no scope was asked for.'
    ),
    resources: array(
      declared(
        absoluteUriWithoutFragment(
          2048,
          'One resource indicator, as the request named it. The request chose it, so the screen marks it as asked for by the app.'
        )
      ),
      0,
      16,
      'Where the tokens may be used: the resource indicators (RFC 8707) of the request.'
    ),
    audience: array(
      displayText(
        'realm',
        256,
        'One audience value, as the operator configured it, at most 256 characters as the token endpoint reads it; no markup or control character.'
      ),
      1,
      20,
      'Where the tokens may be used beside `resources`: the two lists together are exactly the tokens’ `aud`. When the request named no resource indicator, it holds the audience an operator configured for the client. For any client but the system client that leaves out the QAuth API audiences (`urn:qauth:aud:`), which a user’s token then gets only when the request names them. For an AI agent that an operator lets start other agents (ADR-014 §11), it also holds the `client_id` of the agent and of each of those, whether or not the request named resources: a screen shows both lists, and leaves out of this one the agents `agent.tree` names. For an AI agent whose approval starts a tree, and that has no audience of its own, it names the agent beside a resource that a token mapper adds. Absent when the request named resources and nothing is beside them, and when the tokens are for the client itself.'
    ).optional(),
    agent: object(
      {
        max_lifespan: integer(
          1,
          Number.MAX_SAFE_INTEGER,
          'The realm’s `sso_max_lifespan`, in seconds: the agent may keep working until the person revokes it, or until this long after they signed in, whichever comes first. Absent when the realm sets none: until the person revokes it.'
        ).optional(),
        tree: agentTree.optional(),
      },
      'Present when the client is an AI agent (ADR-014 §11, ADR-015 Decision 11): the screen says, in QAuth’s own words, that the app is an AI agent and how long it may keep working once allowed. Nothing in it comes from the client but the members of `tree` that say so.'
    ).optional(),
    remember_default: z.boolean().meta({
      description: 'Whether "remember this decision" starts checked.',
    }),
  }),
  personal: identifierPersonal,
  answer: object({
    decision: closedEnum(['allow', 'deny'], 'The decision.'),
    remember: z.boolean().default(false).meta({
      description:
        'Whether to remember an `allow` for later requests that fit it. In a form post the checkbox sends `true`, and its absence means `false`.',
    }),
  }),
  errors: [],
  amr: [],
});

export const deviceCode = defineStep({
  name: 'device_code',
  transports: ['interaction'],
  params: object({
    length: integerEnum(
      [8],
      'How many characters the code has, without the dash.'
    ),
  }),
  personal: EMPTY_OBJECT,
  answer: object({
    user_code: matching(z.string().min(1).max(32), '^[A-Za-z -]+$').meta({
      description:
        'The code as typed. The server ignores case, spaces and dashes (RFC 8628 §6.1).',
    }),
  }),
  errors: ['invalid_user_code'],
  amr: [],
});

export const deviceConfirm = defineStep({
  name: 'device_confirm',
  transports: ['interaction'],
  params: object({
    user_code: matching(z.string().min(9).max(9), USER_CODE_PATTERN).meta({
      description:
        'The code being confirmed, so the person can compare it with the device.',
    }),
    requested_at: dateTime('When the device started the request.'),
  }),
  personal: object({
    location: object(
      {
        country: matching(z.string().min(2).max(2), '^[A-Z]{2}$')
          .meta({
            description:
              'The ISO 3166-1 alpha-2 country of the requesting address.',
          })
          .optional(),
        region: displayText(
          'server',
          64,
          'The region of the requesting address.'
        ).optional(),
      },
      'Where the requesting address is, approximately. Absent when the lookup knows nothing.'
    ).optional(),
    network: object(
      {
        asn: integer(
          1,
          4294967295,
          'The autonomous system number of the requesting address.'
        ).optional(),
        name: displayText(
          'declared',
          128,
          'The name of that network, as its registrant declared it in the address registry. The registrant chose it, so the screen marks it as declared.'
        ).optional(),
      },
      'The network the request came from.'
    ).optional(),
    user_agent: displayText(
      'declared',
      256,
      'The user agent the device declared, cut and stripped. The device chose it, so the screen marks it as declared.'
    ).optional(),
  }),
  answer: object({
    decision: closedEnum(['confirm', 'deny'], 'The decision.'),
  }),
  errors: [],
  amr: [],
});

export const logoutConfirm = defineStep({
  name: 'logout_confirm',
  transports: ['interaction'],
  params: EMPTY_OBJECT,
  personal: object({
    accounts: array(
      object({
        identifier: accountIdentifier,
        current: z.boolean().meta({
          description: 'Whether this is the account the logout request is for.',
        }),
      }),
      1,
      16,
      'The accounts signed in on this browser, the one being signed out first.'
    ),
  }),
  answer: object({
    decision: closedEnum(
      ['logout', 'logout_all', 'stay'],
      'Sign out of this account, of every account on the browser, or stay signed in.'
    ),
  }),
  errors: [],
  amr: [],
});
