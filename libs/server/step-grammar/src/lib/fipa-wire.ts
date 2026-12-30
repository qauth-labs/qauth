import type { JsonSchema } from '@qauth-labs/shared-interaction-contract';

import { MAX_INTERACTION_TYPES_SUPPORTED } from './fipa-mapper';
import { toJsonSchemaPart } from './json-schema';
import {
  FIPA_STEP_NAMES,
  type FipaStepName,
  grammarStep,
  STEP_URNS,
} from './steps';

/**
 * The wire of the authorization challenge endpoint as one JSON Schema (#717,
 * ADR-017 Decision 13), for a backend in a language QAuth has no SDK for: it
 * generates its types from this file. Every step's params and answer come from
 * the step grammar, which the endpoint itself runs, so the document and the
 * server cannot drift apart; `fipa-wire.test.ts` holds the published copy
 * equal to it, and the auth server's tests hold the request's parameters equal
 * to the route's.
 *
 * It is experimental, as the endpoint is (ADR-018 §4).
 */

/** Where the published copy lives, from the repository root. */
export const FIPA_WIRE_PATH =
  'apps/docs-site/public/first-party/v1-rc.0/wire.json';

/** The errors that end a request for good, beside the ones with a definition of their own. */
const REFUSALS = [
  'invalid_request',
  'invalid_client',
  'unauthorized_client',
  'invalid_scope',
  'invalid_target',
  'unsupported_response_type',
  'unmet_authentication_requirements',
  'login_required',
  'invalid_dpop_proof',
  'use_dpop_nonce',
] as const;

const ref = (name: string): JsonSchema => ({ $ref: `#/$defs/${name}` });

const text = (maxLength: number, description: string): JsonSchema => ({
  type: 'string',
  minLength: 1,
  maxLength,
  description,
});

const closed = (
  description: string,
  properties: Record<string, JsonSchema>,
  optional: readonly string[] = []
): JsonSchema => ({
  type: 'object',
  description,
  properties,
  required: Object.keys(properties).filter((name) => !optional.includes(name)),
  additionalProperties: false,
});

/** The client authentication every request carries. */
const CLIENT_AUTHENTICATION: Record<string, JsonSchema> = {
  client_id: text(
    2048,
    'The client’s id. Optional: the assertion names it too.'
  ),
  client_assertion_type: {
    const: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
  },
  client_assertion: text(
    8192,
    'A JWT the client signs for this one request; `clientAssertion` holds its claims.'
  ),
};

const AUTH_SESSION: JsonSchema = {
  type: 'string',
  pattern: '^[A-Za-z0-9_-]{43}$',
  description: 'The handle of the next round. It is good for one request.',
};

const definitionOf = (kind: 'params' | 'answer', name: FipaStepName) =>
  `${name}_${kind}`;

/** The request that answers step `name` on a later round. */
function continueRequest(name: FipaStepName): JsonSchema {
  const answer = toJsonSchemaPart(grammarStep(name).answer) as {
    properties?: Record<string, JsonSchema>;
    required?: string[];
  };
  const fields = answer.properties ?? {};
  return closed(
    `Answers the step \`${name}\`.`,
    {
      ...CLIENT_AUTHENTICATION,
      auth_session: {
        ...AUTH_SESSION,
        description: 'The handle of the last answer.',
      },
      qauth_interaction_type: { const: STEP_URNS[name] },
      ...fields,
    },
    [
      'client_id',
      ...Object.keys(fields).filter(
        (field) => !answer.required?.includes(field)
      ),
    ]
  );
}

/** The rule of `qauth_interaction_error`: the required step's closed set, or none at all. */
function errorRule(name: FipaStepName): JsonSchema {
  const { errors } = grammarStep(name);
  return {
    if: {
      type: 'object',
      properties: { interaction_type_required: { const: STEP_URNS[name] } },
      required: ['interaction_type_required'],
    },
    then: {
      type: 'object',
      properties: {
        qauth_interaction_error:
          errors.length === 0 ? false : { enum: [...errors] },
      },
    },
  };
}

/** The rule of `qauth_interaction_params`: a member for every offered step, an empty one included. */
function paramsRule(name: FipaStepName): JsonSchema {
  const urn = STEP_URNS[name];
  return {
    if: {
      type: 'object',
      properties: {
        qauth_interaction_types_offered: {
          type: 'array',
          contains: { const: urn },
        },
      },
      required: ['qauth_interaction_types_offered'],
    },
    then: {
      type: 'object',
      properties: {
        qauth_interaction_params: {
          type: 'object',
          properties: { [urn]: true },
          required: [urn],
        },
      },
    },
  };
}

/** The JSON Schema of the wire. */
export function fipaWireSchema(): JsonSchema {
  const urns = FIPA_STEP_NAMES.map((name) => STEP_URNS[name]);
  const iss: JsonSchema = {
    type: 'string',
    format: 'uri',
    description:
      'The realm’s issuer. Compare it with the issuer you configured before anything else in the answer is used.',
  };
  const definitions: Record<string, JsonSchema> = {
    stepName: { enum: urns, description: 'The steps this endpoint may serve.' },
    clientAssertion: {
      type: 'object',
      description:
        'The claims of `client_assertion`. Its header holds `alg`, `kid` and `"typ": "client-authentication+jwt"`.',
      properties: {
        iss: text(2048, 'The client’s id.'),
        sub: text(2048, 'The client’s id again.'),
        aud: {
          type: 'string',
          format: 'uri',
          description: 'The issuer, as the only audience.',
        },
        iat: { type: 'integer', description: 'Now, in Unix seconds.' },
        exp: {
          type: 'integer',
          description: 'At most 60 seconds after `iat`.',
        },
        jti: text(256, 'Fresh and unpredictable for every request.'),
        qauth_end_user_ip: text(
          45,
          'The address the user’s app connected to your backend from: an IPv4 or IPv6 literal (ADR-017 Decision 7).'
        ),
      },
      required: ['iss', 'sub', 'aud', 'iat', 'exp', 'jti', 'qauth_end_user_ip'],
    },
    startRequest: {
      type: 'object',
      description:
        'Round 0: the authorization request, and the steps the app can show. This is what a client sends; the endpoint also takes a request without PKCE from a client an operator freed from it. `prompt=create` starts a registration, and `qauth_interaction_type` with the step `password_reset` a reset. It may answer the first step at once: `qauth_interaction_type` names the step, and the members of its answer stand beside it. A parameter is sent once, and never empty.',
      properties: {
        ...CLIENT_AUTHENTICATION,
        response_type: { const: 'code' },
        code_challenge: {
          type: 'string',
          pattern: '^[A-Za-z0-9_-]{43}$',
          description: 'BASE64URL(SHA256(code_verifier)), RFC 7636 §4.2.',
        },
        code_challenge_method: { const: 'S256' },
        scope: text(
          2048,
          'Space-separated. With `openid`, the token response has an ID token.'
        ),
        resource: text(
          2048,
          'The API the access token is for: an absolute URI, no fragment.'
        ),
        nonce: text(2048, 'Comes back in the ID token.'),
        state: text(2048, 'Bound to the code, and never sent back.'),
        login_hint: text(254, 'The user’s email address.'),
        max_age: { type: 'string', pattern: '^[0-9]{1,9}$' },
        acr_values: text(
          2048,
          'Refused with `unmet_authentication_requirements`.'
        ),
        prompt: text(256, '`create`, `login`, `consent` or `none`.'),
        redirect_uri: text(
          2048,
          'Registered, for the browser leg. It binds the code.'
        ),
        interaction_types_supported: text(
          1024,
          `The step names the app can show, comma-separated, at most ${MAX_INTERACTION_TYPES_SUPPORTED}. Without it, every answer is \`redirect_to_web\`.`
        ),
        qauth_interaction_type: ref('stepName'),
      },
      required: [
        'client_assertion_type',
        'client_assertion',
        'response_type',
        'code_challenge',
        'code_challenge_method',
        'interaction_types_supported',
      ],
      not: {
        type: 'object',
        anyOf: ['auth_session', 'dpop_jkt', 'request', 'request_uri'].map(
          (name) => ({
            required: [name],
          })
        ),
      },
      additionalProperties: { type: 'string', maxLength: 16_384 },
    },
    continueRequest: {
      description:
        'Every later round: the handle, the step and its answer. Always name the step, though the endpoint can tell it when it offered one alone. No parameter of the authorization request is sent again.',
      oneOf: FIPA_STEP_NAMES.map(continueRequest),
    },
    request: {
      description:
        'A request, as the JSON object of its form fields: `POST`, `application/x-www-form-urlencoded`, at most 16 KiB.',
      oneOf: [ref('startRequest'), ref('continueRequest')],
    },
    authorizationCode: closed(
      '`200`: the sign-in is done. Redeem the code within 60 seconds.',
      {
        authorization_code: text(2048, 'Good for one token request.'),
        iss,
      }
    ),
    insufficientAuthorization: {
      ...closed(
        '`403`: the next step, or the same one again with `qauth_interaction_error`.',
        {
          error: { const: 'insufficient_authorization' },
          iss,
          auth_session: AUTH_SESSION,
          interaction_type_required: ref('stepName'),
          qauth_interaction_types_offered: {
            type: 'array',
            items: ref('stepName'),
            minItems: 1,
            maxItems: urns.length,
            uniqueItems: true,
            description:
              'Every step that may be answered next; the first is the required one.',
          },
          qauth_interaction_params: {
            type: 'object',
            description:
              'What the screen of each offered step needs, by step name.',
            properties: Object.fromEntries(
              FIPA_STEP_NAMES.map((name) => [
                STEP_URNS[name],
                ref(definitionOf('params', name)),
              ])
            ),
            additionalProperties: false,
          },
          qauth_interaction_error: {
            enum: [
              ...new Set(
                FIPA_STEP_NAMES.flatMap((name) => [...grammarStep(name).errors])
              ),
            ],
            description: 'Why the last answer was refused.',
          },
        },
        ['qauth_interaction_error']
      ),
      allOf: FIPA_STEP_NAMES.flatMap((name) => [
        errorRule(name),
        paramsRule(name),
      ]),
    },
    redirectToWeb: closed(
      '`403`: the sign-in goes on in the system browser, as a new authorization request with `prompt=login`.',
      { error: { const: 'redirect_to_web' }, iss }
    ),
    invalidSession: closed('`400`: the sign-in is over. Start another one.', {
      error: { const: 'invalid_session' },
      iss,
    }),
    temporarilyUnavailable: closed(
      '`429` for a throttle, `503` for an outage, both with `Retry-After` in seconds. A `429` that used the handle up carries the next one; a later round’s `429` without one leaves the handle good. A `503` never carries one, and may have ended the sign-in: start another one.',
      {
        error: { const: 'temporarily_unavailable' },
        iss,
        auth_session: AUTH_SESSION,
      },
      ['auth_session']
    ),
    serverError: closed(
      '`500`: the server failed. It may have ended the sign-in: start another one.',
      { error: { const: 'server_error' }, iss }
    ),
    refusal: closed(
      '`401` for `invalid_client`, `413` for a body over 16 KiB, `400` for the rest: the request or the client’s set-up is wrong. `use_dpop_nonce` comes with a `DPoP-Nonce` header, and is the one answer after which the same request goes again, with a new proof and a new assertion.',
      { error: { enum: [...REFUSALS] }, iss }
    ),
    response: {
      description:
        'An answer. Tell the errors apart by `error`, not by the status. It never carries `error_description`.',
      oneOf: [
        'authorizationCode',
        'insufficientAuthorization',
        'redirectToWeb',
        'invalidSession',
        'temporarilyUnavailable',
        'serverError',
        'refusal',
      ].map(ref),
    },
  };
  for (const name of FIPA_STEP_NAMES) {
    definitions[definitionOf('params', name)] = toJsonSchemaPart(
      grammarStep(name).params
    );
    definitions[definitionOf('answer', name)] = toJsonSchemaPart(
      grammarStep(name).answer
    );
  }
  return {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    $id: 'https://docs.qauth.dev/first-party/v1-rc.0/wire.json',
    title: 'The authorization challenge endpoint',
    description:
      'Experimental. Every message between a first-party app’s backend and `POST /oauth/authorize-challenge` (ADR-017 Decision 3): the request as its form fields, and the JSON answer. https://docs.qauth.dev/integrate/first-party-login/ explains them.',
    oneOf: [ref('request'), ref('response')],
    $defs: definitions,
  };
}
