import {
  absoluteUriWithoutFragment,
  closedEnum,
  closedObject,
  dateTime,
  declared,
  displayText,
  EMPTY_OBJECT,
  object,
  sameOriginPath,
  verbatim,
  VERBATIM_TEXT_PATTERN,
  VERBATIM_TOKEN_PATTERN,
} from '../schema-kit';
import { defineStep } from '../step-definition';
import { accountIdentifier, identifierPersonal } from './shared';
import { EXAMPLE_REDIRECT } from './sign-in';

/**
 * The steps that decide what a signed-in person allows: consent, the device
 * authorization grant and logout. Only the Interaction API serves them. Each
 * names the client through the interaction's `client` member, built by one
 * function from the auth server's own records (#593), never from what the
 * client declared about itself.
 */

/**
 * RFC 6749 §3.3 `scope-token` (`%x21 / %x23-5B / %x5D-7E`) without `<` and
 * `>`, so no scope value reads as markup on the screen.
 */
const SCOPE_TOKEN_PATTERN = '^[!#-;=?-\\[\\]-~]+$';

/** RFC 8628 §6.1: eight characters of the base-20 consonant alphabet, shown as `XXXX-XXXX`. */
const USER_CODE_PATTERN =
  '^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$';

/**
 * The ceiling of an Authority Tree (ADR-014 §11, #1695, #1714). The step has the
 * whole of it, or the request is refused: a count or the agent's own purpose
 * never stands for a part.
 */
const agentTree = object(
  {
    principal: object(
      {
        id: {
          type: 'string',
          maxLength: 36,
          pattern: '^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$',
          description:
            'The agent’s id, which the ledger and introspection name it by.',
        },
        handle: {
          type: 'string',
          minLength: 2,
          maxLength: 63,
          pattern: '^[a-z0-9][a-z0-9-]*$',
          description:
            'Its handle, unique in the realm: what tells two agents of one name apart.',
        },
        name: displayText(
          'declared',
          100,
          'The name its owner gave it, who is the person the screen asks, stripped of what no screen may show. The handle where nothing is left of it.'
        ),
        avatar: object(
          {
            url: sameOriginPath('Where the realm origin serves the picture.'),
            width: {
              type: 'integer',
              minimum: 1,
              maximum: 1024,
              description: 'Its width in pixels.',
            },
            height: {
              type: 'integer',
              minimum: 1,
              maximum: 1024,
              description: 'Its height in pixels.',
            },
          },
          ['url', 'width', 'height'],
          'Its picture, a PNG that the server encoded itself, for a private agent too. Absent when it has none.'
        ),
      },
      ['id', 'handle', 'name'],
      'The agent of the person’s own that the tree roots in (`agent_id`, ADR-014 §13). The screen names it, says that the person owns it, and shows its picture. Present only when the request names an agent. The server checked that it is active and that this person owns it, and checks both again when the person answers and when the code is redeemed.'
    ),
    agents: {
      type: 'array',
      description:
        'The agents the client may start, in the operator’s order, itself among them when it may start another of its own kind. Empty when it may start none. Each is in `audience` or `resources` too: a screen names it here, and not a second time as a place where the token works.',
      minItems: 0,
      maxItems: 20,
      items: object(
        {
          client_id: displayText('realm', 256, 'The agent’s `client_id`.'),
          name: displayText(
            'declared',
            64,
            'The name the agent is registered with. Absent when it has none that can be shown.'
          ),
        },
        ['client_id']
      ),
    },
    max_depth: {
      type: 'integer',
      minimum: 1,
      maximum: 16,
      description:
        'How many levels deep the agents may start one another below this one. No grant goes deeper.',
    },
    ends_at: dateTime(
      'When the agent can renew its access no longer (the end of its refresh family), if the person lets the service remember the decision and does not revoke it before. The last access token may run on for its own lifetime. Absent when the realm sets no `sso_max_lifespan`: until the person revokes it. Without `remember` the agent gets no refresh token, and the grant ends with its first access token.'
    ),
    continues: {
      type: 'boolean',
      description:
        'Whether the grant continues one the person allowed before, for a session that was resumed: what it allows and `ends_at` are then the same as they were.',
    },
    binding_code: verbatim(
      '^[A-Z0-9]+$',
      8,
      'A code the agent’s session shows as well (`qauth_binding_code`), so that the person can compare the two. It is an aid and proves nothing: no rule reads it.'
    ),
    purpose: verbatim(
      VERBATIM_TEXT_PATTERN,
      200,
      'What the agent says it wants to do. The agent wrote it, so the screen shows it in a box that says so, apart from the rights and never in their place.'
    ),
    task: verbatim(
      '^[a-z0-9][a-z0-9-]*$',
      64,
      'The agent’s own label for its task. No rule reads it.'
    ),
    session_ref: verbatim(
      '^[ -~]+$',
      128,
      'The id the program gives its own session, so that a person with several open can tell which one asks. It proves nothing. No token has it.'
    ),
    rights: {
      type: 'array',
      description:
        'The rights the agent asks for, in the order of the request. In each entry, every one of `actions` at every one of `locations`. Empty when the request asks for none. The strings are those of the system that gives access, such as a git host; QAuth compares them exactly and does not explain them.',
      minItems: 0,
      maxItems: 8,
      items: object(
        {
          adapters: {
            type: 'array',
            description:
              'The systems that may give the agent these rights, by the name of their credential adapter, such as `code-host`: each one the operator registered the agent for the whole entry with. Where the grant is for an agent of the person’s own (`principal`), the root ceiling of that agent holds the whole entry for each of them too.',
            minItems: 1,
            maxItems: 16,
            items: {
              type: 'string',
              maxLength: 32,
              pattern: '^[a-z0-9][a-z0-9-]*$',
              description: 'One credential adapter.',
            },
          },
          locations: {
            type: 'array',
            description: 'Where the agent may act.',
            minItems: 1,
            maxItems: 32,
            items: verbatim(VERBATIM_TOKEN_PATTERN, 512, 'One place.'),
          },
          actions: {
            type: 'array',
            description: 'What it may do at each of them.',
            minItems: 1,
            maxItems: 32,
            items: verbatim(VERBATIM_TOKEN_PATTERN, 128, 'One action.'),
          },
        },
        ['adapters', 'locations', 'actions']
      ),
    },
  },
  ['agents', 'max_depth', 'continues', 'rights'],
  'What the grant allows as a whole (ADR-014 §11), to this agent and to every agent that works for it: none of them gets more. The screen shows each item of it, and no count in place of one. Present only while the server has the Authority Tree on. `purpose`, `task`, `session_ref`, `binding_code` and `rights` come from the client, as its authorization request said them: the screen shows each string as text.'
);

export const consent = defineStep({
  name: 'consent',
  transports: ['interaction'],
  summary: 'Asks the person to allow or deny what the client asks for.',
  description:
    'The OAuth consent decision (#629). The interaction’s `client` names the client, verified domain first (ADR-019 Decision 6), and an AI agent is named as one in QAuth’s own words (ADR-014 §11). The grant is exactly the scope set shown here, which the interaction holds: the answer cannot add a scope. A dangerous scope and `prompt=consent` always reach this step, and an AI agent never skips it; a first-party client may skip it only through the administrative waiver (ADR-017 Decision 9). Works without JavaScript.',
  params: object(
    {
      scopes: {
        type: 'array',
        description:
          'The scopes asked for, in the order the screen lists them. Empty when the request asks for none, as a client of a CIMD document often does: the screen then names the client and where the code goes, and says that no scope was asked for.',
        minItems: 0,
        maxItems: 64,
        items: object(
          {
            scope: {
              type: 'string',
              minLength: 1,
              maxLength: 128,
              pattern: SCOPE_TOKEN_PATTERN,
              description:
                'The scope value (RFC 6749 §3.3), from its alphabet without `<` and `>`. A requested scope outside it never reaches this step: the request is refused first.',
            },
            text: displayText(
              'realm',
              280,
              'The consent text for this scope in the interaction’s locale, else English: a registered protected resource’s own text for a scope it defines, otherwise the text the realm’s scope catalog holds. Absent when there is none: the screen shows the scope value.'
            ),
            sensitive: {
              type: 'boolean',
              description: 'Whether the realm flagged the scope as sensitive.',
            },
            dangerous: {
              type: 'boolean',
              description:
                'Whether the scope is dangerous (`write:*`, `agent:admin`, `agent:exec`): it always needs consent and a fresh sign-in.',
            },
          },
          ['scope', 'sensitive', 'dangerous']
        ),
      },
      resources: {
        type: 'array',
        description:
          'Where the tokens may be used: the resource indicators (RFC 8707) of the request.',
        minItems: 0,
        maxItems: 16,
        items: declared(
          absoluteUriWithoutFragment(
            2048,
            'One resource indicator, as the request named it. The request chose it, so the screen marks it as asked for by the app.'
          )
        ),
      },
      audience: {
        type: 'array',
        description:
          'Where the tokens may be used beside `resources`: the two lists together are exactly the tokens’ `aud`. When the request named no resource indicator, it holds the audience an operator configured for the client. For any client but the system client that leaves out the QAuth API audiences (`urn:qauth:aud:`), which a user’s token then gets only when the request names them. For an AI agent that an operator lets start other agents (ADR-014 §11), it also holds the `client_id` of the agent and of each of those, whether or not the request named resources: a screen shows both lists, and leaves out of this one the agents `agent.tree` names. For an AI agent whose approval starts a tree, and that has no audience of its own, it names the agent beside a resource that a token mapper adds. Absent when the request named resources and nothing is beside them, and when the tokens are for the client itself.',
        minItems: 1,
        maxItems: 20,
        items: displayText(
          'realm',
          256,
          'One audience value, as the operator configured it, at most 256 characters as the token endpoint reads it; no markup or control character.'
        ),
      },
      agent: object(
        {
          max_lifespan: {
            type: 'integer',
            minimum: 1,
            maximum: Number.MAX_SAFE_INTEGER,
            description:
              'The realm’s `sso_max_lifespan`, in seconds: the agent may keep working until the person revokes it, or until this long after they signed in, whichever comes first. Absent when the realm sets none: until the person revokes it.',
          },
          tree: agentTree,
        },
        [],
        'Present when the client is an AI agent (ADR-014 §11, ADR-015 Decision 11): the screen says, in QAuth’s own words, that the app is an AI agent and how long it may keep working once allowed. Nothing in it comes from the client but the members of `tree` that say so.'
      ),
      remember_default: {
        type: 'boolean',
        description: 'Whether "remember this decision" starts checked.',
      },
    },
    ['scopes', 'resources', 'remember_default']
  ),
  personal: identifierPersonal,
  answer: closedObject(
    {
      decision: closedEnum(['allow', 'deny'], 'The decision.'),
      remember: {
        type: 'boolean',
        default: false,
        description:
          'Whether to remember an `allow` for later requests that fit it. In a form post the checkbox sends `true`, and its absence means `false`.',
      },
    },
    ['decision']
  ),
  errors: [],
  amr: [],
  example: {
    params: {
      scopes: [
        { scope: 'openid', sensitive: false, dangerous: false },
        {
          scope: 'notes:read',
          text: 'Read your notes',
          sensitive: false,
          dangerous: false,
        },
        {
          scope: 'write:notes',
          text: 'Change and delete your notes',
          sensitive: true,
          dangerous: true,
        },
      ],
      resources: ['https://notes.example.com/'],
      remember_default: true,
    },
    answer: { decision: 'allow', remember: true },
    personal: { identifier: 'alice@example.com' },
    next: { redirect: EXAMPLE_REDIRECT },
  },
});

export const deviceCode = defineStep({
  name: 'device_code',
  transports: ['interaction'],
  summary: 'Asks for the code the device shows.',
  description:
    'Code entry for the OAuth 2.0 device authorization grant (RFC 8628 §3.3). Unknown, expired and used codes give the same `invalid_user_code`. Entry is rate-limited per code, per session and per address. A person who arrives through `verification_uri_complete` skips this step and still confirms on `device_confirm` (ADR-020 §3). Works without JavaScript.',
  params: object(
    {
      length: {
        type: 'integer',
        enum: [8],
        description: 'How many characters the code has, without the dash.',
      },
    },
    ['length']
  ),
  personal: EMPTY_OBJECT,
  answer: closedObject(
    {
      user_code: {
        type: 'string',
        minLength: 1,
        maxLength: 32,
        pattern: '^[A-Za-z -]+$',
        description:
          'The code as typed. The server ignores case, spaces and dashes (RFC 8628 §6.1).',
      },
    },
    ['user_code']
  ),
  errors: ['invalid_user_code'],
  amr: [],
  example: {
    params: { length: 8 },
    answer: { user_code: 'wdjb-mjht' },
    next: { step: 'device_confirm' },
  },
});

export const deviceConfirm = defineStep({
  name: 'device_confirm',
  transports: ['interaction'],
  summary: 'Asks the person to confirm the device in front of them.',
  description:
    'The explicit confirmation of a device authorization, always asked, also after `verification_uri_complete` (ADR-020 §3). The screen warns that nobody else should have given the person the code, and shows where the request came from: the requesting device’s approximate location, network and user agent, which are personal data, and its start time. The consent step always follows, even for a client that may skip consent elsewhere. The device details come with the personal data: a page’s script shows them before the page offers `confirm`, and a page without JavaScript links to them as plain text above it (`GET /interaction/v1-rc.0/{interactionId}/device-details`). Works without JavaScript.',
  params: object(
    {
      user_code: {
        type: 'string',
        minLength: 9,
        maxLength: 9,
        pattern: USER_CODE_PATTERN,
        description:
          'The code being confirmed, so the person can compare it with the device.',
      },
      requested_at: dateTime('When the device started the request.'),
    },
    ['user_code', 'requested_at']
  ),
  personal: object(
    {
      location: object(
        {
          country: {
            type: 'string',
            minLength: 2,
            maxLength: 2,
            pattern: '^[A-Z]{2}$',
            description:
              'The ISO 3166-1 alpha-2 country of the requesting address.',
          },
          region: displayText(
            'server',
            64,
            'The region of the requesting address.'
          ),
        },
        [],
        'Where the requesting address is, approximately. Absent when the lookup knows nothing.'
      ),
      network: object(
        {
          asn: {
            type: 'integer',
            minimum: 1,
            maximum: 4294967295,
            description:
              'The autonomous system number of the requesting address.',
          },
          name: displayText(
            'declared',
            128,
            'The name of that network, as its registrant declared it in the address registry. The registrant chose it, so the screen marks it as declared.'
          ),
        },
        [],
        'The network the request came from.'
      ),
      user_agent: displayText(
        'declared',
        256,
        'The user agent the device declared, cut and stripped. The device chose it, so the screen marks it as declared.'
      ),
    },
    []
  ),
  answer: closedObject(
    { decision: closedEnum(['confirm', 'deny'], 'The decision.') },
    ['decision']
  ),
  errors: [],
  amr: [],
  example: {
    params: { user_code: 'WDJB-MJHT', requested_at: '2026-10-26T09:29:12Z' },
    answer: { decision: 'confirm' },
    personal: {
      location: { country: 'DE', region: 'Bavaria' },
      network: { asn: 64500, name: 'Example Broadband' },
      user_agent: 'ExampleTV/4.2 (Linux; Android 14)',
    },
    next: { step: 'consent' },
  },
});

export const logoutConfirm = defineStep({
  name: 'logout_confirm',
  transports: ['interaction'],
  summary: 'Asks the person to confirm signing out.',
  description:
    'The confirmation of an RP-initiated logout (ADR-019 Decision 4). The interaction’s `client` names the app that asked, when the request identified one. A browser may hold several accounts’ sessions, so the person signs out of this account or of every account on the browser (ADR-019 Decision 3). Works without JavaScript, without the account list.',
  params: EMPTY_OBJECT,
  personal: object(
    {
      accounts: {
        type: 'array',
        description:
          'The accounts signed in on this browser, the one being signed out first.',
        minItems: 1,
        maxItems: 16,
        items: object(
          {
            identifier: accountIdentifier,
            current: {
              type: 'boolean',
              description:
                'Whether this is the account the logout request is for.',
            },
          },
          ['identifier', 'current']
        ),
      },
    },
    ['accounts']
  ),
  answer: closedObject(
    {
      decision: closedEnum(
        ['logout', 'logout_all', 'stay'],
        'Sign out of this account, of every account on the browser, or stay signed in.'
      ),
    },
    ['decision']
  ),
  errors: [],
  amr: [],
  example: {
    params: {},
    answer: { decision: 'logout' },
    personal: {
      accounts: [
        { identifier: 'alice@example.com', current: true },
        { identifier: 'alice@work.example', current: false },
      ],
    },
    next: { redirect: 'https://app.example.com/signed-out?state=b8f2c1' },
  },
});
