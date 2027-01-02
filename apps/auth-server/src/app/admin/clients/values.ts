import { CLIENT_SIGN_IN_POLICY_SCHEMA } from '@qauth-labs/fastify-plugin-realm-policy';
import {
  agentRightsSchema,
  boundedArray,
  boundedRecord,
  CLIENT_JWK_MAX_MEMBERS,
  CLIENT_JWKS_MAX_KEYS,
  FIRST_PARTY_FLOWS,
  FIRST_PARTY_PROFILES,
  FIRST_PARTY_REASON_MAX_LENGTH,
  idTokenSignedResponseAlgSchema,
  protectedResourceIndicatorProblem,
  SPAWN_ALLOWLIST_MAX_ENTRIES,
} from '@qauth-labs/shared-validation';
import { z } from 'zod';

import { ENVIRONMENTS } from '../../helpers/environment-policy';
import { AGENT_MODES } from '../../helpers/scope-modes';
import { pointerToken } from '../secrets/secret-members';
import type { ClientFieldProblem, PatchableClientField } from './fields';
import {
  type AdminClient,
  CLIENT_ACCESS_TOKEN_LIFESPAN_MAX,
  CLIENT_AUTH_METHODS,
  CLIENT_DESCRIPTION_MAX_LENGTH,
  CLIENT_GRANT_TYPES,
  CLIENT_INTROSPECTION_RATE_LIMIT_MAX,
  CLIENT_LIST_MAX,
  CLIENT_REFRESH_TOKEN_LIFESPAN_MAX,
  CLIENT_RESPONSE_TYPES,
  CLIENT_URI_MAX_LENGTH,
  PRIVATE_JWK_MEMBERS,
} from './representation';

/**
 * THE VALUES A CLIENT'S MEMBERS TAKE (ADR-020 §3, issues #632 and #1851): how
 * many entries a list holds, the form of each entry and how long a text is.
 *
 * `clients.create` and `clients.update` build their body schemas from
 * {@link CLIENT_VALUE_SCHEMAS} (`./routes.ts`), and a realm-file import holds
 * the clients it writes to the same schemas ({@link clientValueProblems}). The
 * rules across members, and those that read the realm, are
 * `clientSettingsProblems` (`./operations.ts`).
 *
 * Kept apart from the routes, which import the pipeline: the import's
 * definition reads it, and the operation registry imports that definition.
 */

/** RFC 6749 §3.3: a scope token. */
const scopeToken = z
  .string()
  .min(1)
  .max(255)
  .regex(
    /^[\x21\x23-\x5b\x5d-\x7e]+$/,
    'a scope is printable ASCII with no space, " or \\'
  );

const uri = z.string().min(1).max(CLIENT_URI_MAX_LENGTH);
const uriList = boundedArray(z.array(uri), CLIENT_LIST_MAX);
const scopeList = boundedArray(z.array(scopeToken), CLIENT_LIST_MAX);
export const firstPartyFlowsSchema = boundedArray(
  z.array(z.enum(FIRST_PARTY_FLOWS)).min(1),
  FIRST_PARTY_FLOWS.length
);

/** A client_id, as the realm file takes one. */
const clientIdToken = z.string().min(1).max(255);

/** A resource a client may report about (ADR-014 §7), by the rules of a registered resource. */
const eventAudience = z.string().superRefine((value, context) => {
  const problem = protectedResourceIndicatorProblem(value);
  if (problem !== undefined) {
    context.addIssue({
      code: 'custom',
      message: `an entry of eventAudiences ${problem}`,
    });
  }
});

/**
 * A public JWK: a key with a private member is refused here, before an
 * approval of the request is filed and shows it.
 */
const publicJwk = boundedRecord(
  z.record(z.string(), z.unknown()),
  CLIENT_JWK_MAX_MEMBERS
).refine(
  (key) => !Object.keys(key).some((member) => PRIVATE_JWK_MEMBERS.has(member)),
  {
    message:
      'a key holds a private member (d, p, q, dp, dq, qi, oth or k): send the public key only',
  }
);

/**
 * A client's own sign-in policy (#1511) in a body: each member may be left
 * out, and `null` leaves it to the realm.
 */
export const signInPolicyPatchSchema = z.strictObject({
  methods: CLIENT_SIGN_IN_POLICY_SCHEMA.shape.methods.optional(),
  mfa: CLIENT_SIGN_IN_POLICY_SCHEMA.shape.mfa.optional(),
  passkeyFirst: CLIENT_SIGN_IN_POLICY_SCHEMA.shape.passkeyFirst.optional(),
  stepUp: CLIENT_SIGN_IN_POLICY_SCHEMA.shape.stepUp
    .partial()
    .nullable()
    .optional(),
});

/**
 * Each member a create or an update takes, by its value. The keys are the
 * patchable fields of the field table (`./fields.ts`): a field the table
 * makes patchable has a schema here, or the build fails.
 */
export const CLIENT_VALUE_SCHEMAS = {
  name: z.string().min(1).max(255),
  description: z.string().max(CLIENT_DESCRIPTION_MAX_LENGTH),
  redirectUris: uriList,
  postLogoutRedirectUris: uriList,
  backchannelLogoutUri: uri,
  backchannelLogoutSessionRequired: z.boolean(),
  scopes: scopeList,
  clientCredentialsScopes: scopeList,
  grantTypes: boundedArray(
    z.array(z.enum(CLIENT_GRANT_TYPES)).min(1),
    CLIENT_GRANT_TYPES.length
  ),
  responseTypes: boundedArray(
    z.array(z.enum(CLIENT_RESPONSE_TYPES)),
    CLIENT_RESPONSE_TYPES.length
  ),
  tokenEndpointAuthMethod: z.enum(CLIENT_AUTH_METHODS),
  jwks: z.strictObject({
    keys: boundedArray(z.array(publicJwk).min(1), CLIENT_JWKS_MAX_KEYS),
  }),
  jwksUri: uri,
  requirePkce: z.boolean(),
  dpopBoundAccessTokens: z.boolean(),
  environment: z.enum(ENVIRONMENTS),
  isAgent: z.boolean(),
  maxAgentMode: z.enum(AGENT_MODES),
  spawnAllowlist: boundedArray(
    z.array(clientIdToken),
    SPAWN_ALLOWLIST_MAX_ENTRIES
  ),
  registeredRights: agentRightsSchema,
  eventAudiences: boundedArray(z.array(eventAudience), CLIENT_LIST_MAX),
  verifiedDomain: z.string().min(1).max(253),
  firstPartyProfile: z.enum(FIRST_PARTY_PROFILES),
  firstPartyPolicy: z.strictObject({
    flows: firstPartyFlowsSchema.optional(),
    emailCodeAfterPassword: z.boolean().optional(),
    pkceRequired: z.boolean().optional(),
  }),
  firstPartyReason: z.string().min(1).max(FIRST_PARTY_REASON_MAX_LENGTH),
  accessTokenLifespanSeconds: z
    .int()
    .min(1)
    .max(CLIENT_ACCESS_TOKEN_LIFESPAN_MAX),
  refreshTokenLifespanSeconds: z
    .int()
    .min(1)
    .max(CLIENT_REFRESH_TOKEN_LIFESPAN_MAX),
  introspectionRateLimit: z
    .int()
    .min(1)
    .max(CLIENT_INTROSPECTION_RATE_LIMIT_MAX),
  idTokenSignedResponseAlg: idTokenSignedResponseAlgSchema,
  signInPolicy: signInPolicyPatchSchema,
} satisfies Record<PatchableClientField, z.ZodType>;

/**
 * What the value rules refuse of the members `names` of `client`, each a JSON
 * Pointer into the representation and a message: empty when nothing. A member
 * that is `null` holds its default, and one no request sets has no rule here.
 */
export function clientValueProblems(
  client: AdminClient,
  names: Iterable<string>
): ClientFieldProblem[] {
  const problems: ClientFieldProblem[] = [];
  for (const name of names) {
    if (!Object.hasOwn(CLIENT_VALUE_SCHEMAS, name)) continue;
    const member = name as PatchableClientField;
    if (client[member] === null) continue;
    const parsed = CLIENT_VALUE_SCHEMAS[member].safeParse(client[member]);
    for (const issue of parsed.error?.issues ?? []) {
      problems.push({
        pointer: `/${[member, ...issue.path.map(String)].map(pointerToken).join('/')}`,
        message: issue.message,
      });
    }
  }
  return problems;
}
