import {
  clientSignInPolicyIssues,
  type RealmSignInSettings,
} from '@qauth-labs/fastify-plugin-realm-policy';
import { urlCredentialPaths } from '@qauth-labs/realm-file';
import { InvalidClientError, NotFoundError } from '@qauth-labs/shared-errors';
import {
  AGENT_TYPE_RULE_SETTINGS,
  agentRightsSchema,
  agentTypeProblems,
  backchannelLogoutUriProblem,
  firstPartyPolicySchema,
  InvalidVerifiedDomainError,
  isAgentType,
  isNativeBrowserLegRedirectUri,
  normaliseVerifiedDomain,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import {
  ClientManagedByDocumentError,
  ClientOfServiceAccountError,
} from '../../helpers/admin-client-errors';
import type {
  AdminOperationDefinition,
  Classification,
  ClassifyInput,
  RenderedField,
  RenderedOperation,
  RenderInput,
} from '../../helpers/admin-operations';
import { UnprocessableContentError } from '../../helpers/api-request-errors';
import { parseClientJwkSet } from '../../helpers/client-jwks';
import { assertTakesSecret } from '../../helpers/client-secret-rules';
import {
  validatePostLogoutRedirectUri,
  validateRedirectUri,
} from '../../helpers/dynamic-client-registration';
import { resolveEnvironmentPolicy } from '../../helpers/environment-policy';
import { tokenLifetimesOf } from '../../helpers/realm-policy-readers';
import type { RealmRow } from '../../helpers/request-realm';
import { refuseAdminClientAuthority } from '../administration/operations';
import {
  eventAudiencesProblem,
  registeredRightsProblem,
  spawnAllowlistProblems,
} from './agent-type-rules';
import {
  type AgentTypeNames,
  CLIENT_HEADER_LINES,
  type ClientChangeLines,
  clientChangeLines,
  clientCreateLines,
  CREATE_HEADER_LINES,
  shownValue,
} from './approval-lines';
import {
  ADMIN_CLIENT_PERMISSION,
  type AppliedClientPatch,
  applyClientPatch,
  changedClientFields,
  classifyClientPatch,
  type ClientFieldProblem,
  holdsAdminScope,
} from './fields';
import {
  type AdminClient,
  adminClientOf,
  adminClientVersion,
  CLIENT_URI_MAX_LENGTH,
  storedFirstPartyPolicy,
} from './representation';

/**
 * THE CLIENT OPERATIONS OF THE ADMIN API (ADR-020 §3 and its Appendix,
 * ADR-019 Decision 7, ADR-012, ADR-008; issue #632): list and read every
 * client of a realm, whoever owns it, register one, change it, preview a
 * change, delete it, and suspend it or lift its suspension.
 *
 * - `clients.list`, `clients.get` and `clients.preview` are reads
 *   (`clients.read`). The developer API keeps its own list, of a developer's
 *   own clients only (ADR-012 Decision 4).
 * - `clients.update` patches the client with a JSON Merge Patch and needs
 *   what its change needs, field by field (`./fields.ts`): a security change
 *   needs `clients.security`, so `qauth:admin:security` and an approval, with
 *   the field's effects; any other `clients.write`. A patch of both needs
 *   both, and one approval. Every patch needs `clients.read` too: it answers
 *   the client. `clients.preview` answers what the same patch would change
 *   and need, and writes nothing (#589). A security change an approver could
 *   not be shown in full is refused with 422 (`./approval-lines.ts`).
 * - `clients.create` and `clients.delete` are security operations on every
 *   request (`admin-operations-reserved.ts`), and so is `clients.enable`:
 *   lifting a suspension gives the client its tokens back. `clients.disable`,
 *   the suspension, only takes them away: a write, unless the client holds
 *   an admin scope.
 * - `clients.secrets.list` lists a client's secrets (#606), never a value or
 *   a hash (`clients.read`). `clients.secrets.create` adds one, answered
 *   once: whoever holds it obtains the client's tokens, so it is a security
 *   operation with the effect `token-content` on every request
 *   (`admin-operations-reserved.ts`), filed against the client's version.
 *   `clients.secrets.delete` retires one: it only takes a credential away, a
 *   write (`clients.write`), unless the client holds an admin scope, against
 *   the client's version as a suspension is. A client holds one or two.
 * - `clients.refreshFamilies.list` and `clients.sessions.list` list the
 *   client's live refresh families and the sessions that signed a user in to
 *   it (#625), never a token, a hash or an address (`clients.read`).
 *   `clients.refreshFamilies.delete` revokes one family and
 *   `clients.sessions.delete` ends the client's part of one session: each
 *   only takes access away from one user, a write (`clients.write`).
 *   `clients.sessions.revokeAll` revokes every family and ends the client's
 *   part of every session at once: every user of the client must sign in
 *   to it again, so it is a security operation with the effect `bulk-revocation`
 *   on every request (ADR-020 §3, `admin-operations-reserved.ts`), filed
 *   against the client's version.
 * - Every change of a client that holds an admin scope (`qauth:admin:*`) is
 *   a security change with the effect `administration`: a narrowing of the
 *   admin console's client by a write could leave no token able to undo it.
 *
 * A client registered from a Client ID Metadata Document (CIMD) is read-only
 * (ADR-012 Decision 3): its document is where it is changed, and every
 * resolution rewrites the row from it. An update, its preview and a deletion
 * of one are refused with 409, naming the document. Its suspension is not in
 * the document, so `clients.disable` and `clients.enable` take one too: they
 * are the operator's switch for every client.
 *
 * `clients.update`, `clients.delete`, `clients.enable` and `clients.disable`
 * read the client (`loadState`): its version is the client's `ETag`, which the request names
 * in `If-Match`, and an approval approves the request against that version
 * only. A client of another realm is 404, as one that does not exist.
 */

/** The ids of the client operations. */
export const CLIENT_OPERATION_IDS = Object.freeze({
  list: 'clients.list',
  get: 'clients.get',
  create: 'clients.create',
  update: 'clients.update',
  preview: 'clients.preview',
  delete: 'clients.delete',
  enable: 'clients.enable',
  disable: 'clients.disable',
  secretsList: 'clients.secrets.list',
  secretsCreate: 'clients.secrets.create',
  secretsDelete: 'clients.secrets.delete',
  refreshFamiliesList: 'clients.refreshFamilies.list',
  refreshFamiliesDelete: 'clients.refreshFamilies.delete',
  sessionsList: 'clients.sessions.list',
  sessionsDelete: 'clients.sessions.delete',
  sessionsRevokeAll: 'clients.sessions.revokeAll',
} as const);

/** The repositories the state reads, with the transaction they read in. */
type StateServer = Pick<FastifyInstance, 'repositories'>;
type Transaction = Parameters<
  FastifyInstance['repositories']['oauthClients']['findById']
>[2];

/** RFC 9562: the form of the id the admin API names a client by. */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * The client `id` of the realm, as the admin API shows it, read in `tx` when
 * given.
 *
 * @throws NotFoundError when the realm has no such client: one of another
 *   realm is not found either
 */
export async function readClientState(
  server: StateServer,
  realmId: string,
  id: string,
  tx?: Transaction
): Promise<AdminClient> {
  if (!UUID.test(id)) throw new NotFoundError('OAuthClient', id);
  const row = await server.repositories.oauthClients.findById(realmId, id, tx);
  if (row === undefined) throw new NotFoundError('OAuthClient', id);
  return adminClientOf(row);
}

/**
 * Refuse a change of a client whose settings come from its Client ID
 * Metadata Document (ADR-012 Decision 3).
 *
 * @throws ClientManagedByDocumentError naming the document
 */
export function refuseDocumentClient(
  client: Pick<AdminClient, 'metadataDocument'>
): void {
  if (client.metadataDocument !== null) {
    throw new ClientManagedByDocumentError(client.metadataDocument);
  }
}

/** What the checks of a client's settings read beside the client itself. */
export interface ClientCheckContext {
  /** The private-use redirect URI schemes the deployment allows (`REDIRECT_URI_CUSTOM_SCHEMES`). */
  readonly customSchemes: readonly string[];
  /** The realm's access token lifetime for a client in `environment`. */
  realmAccessLifetime(environment: AdminClient['environment']): number;
  /** The realm's refresh token lifetime. */
  readonly realmRefreshLifetime: number;
  /**
   * The algorithms the realm signs ID tokens with now (#1241): the only
   * values a client's `idTokenSignedResponseAlg` takes.
   */
  readonly idTokenSigningAlgorithms: readonly string[];
  /** The realm's own sign-in policy, which a client's may only be stricter than (#1511). */
  readonly realmSignIn: RealmSignInSettings;
  /**
   * `AUTHORITY_TREE_ENABLED`: whether an agent type is held to the tree's rules
   * (#1673), and has DPoP on by default (`ClientPatchOptions`, #1691).
   */
  readonly authorityTreeEnabled: boolean;
  /**
   * The agent types there are once the change is made, among those the client's
   * `spawnAllowlist` names ({@link listedAgentTypes}): an entry is one of them
   * (#1741). Left out where something else holds the list to the realm: an
   * import's plan does, by what the whole file makes of it.
   */
  readonly agentTypes?: ReadonlySet<string>;
}

/**
 * The agent types of the realm among those `before` and `after` list in
 * `spawnAllowlist`, by `client_id`, each with its name, once the client is
 * `after`: a client may name itself in the change that makes it an agent type.
 */
export async function listedAgentTypes(
  server: StateServer,
  realmId: string,
  before: AdminClient,
  after: AdminClient,
  tx?: Transaction
): Promise<AgentTypeNames> {
  const rows = await server.repositories.oauthClients.agentTypesAmong(
    realmId,
    [...before.spawnAllowlist, ...after.spawnAllowlist],
    tx
  );
  const names = new Map(rows.map(({ clientId, name }) => [clientId, name]));
  if (isAgentType(after)) names.set(after.client_id, after.name);
  else names.delete(after.client_id);
  return Object.fromEntries(names);
}

/** The members of a client that an operator writes resources in by their URL (#1741). */
type ResourceMember = 'registeredRights' | 'eventAudiences';

/**
 * Each URL with a user name or password among the places of an agent type's
 * rights and the resources a client may report about. They are secrets, which an
 * approval would show to all who read it, and a realm file refuses such a URL,
 * so the realm could not be exported. No message repeats the URL.
 */
export function urlCredentialProblems(
  settings: Partial<Record<ResourceMember, unknown>>
): {
  readonly path: readonly [ResourceMember, ...(string | number)[]];
  readonly message: string;
}[] {
  return (['registeredRights', 'eventAudiences'] as const).flatMap((member) =>
    urlCredentialPaths(settings[member]).map((path) => ({
      path: [member, ...path] as const,
      message:
        'carries a user name or password, which are secrets: write the URL without them',
    }))
  );
}

/** The context of the checks, for the realm `realm` of the request. */
export async function clientCheckContext(
  request: FastifyRequest,
  realm: RealmRow
): Promise<ClientCheckContext> {
  // Imported here, not with the module: the operation registry imports it,
  // and the environment is read and checked at import.
  const { env } = await import('../../../config/env');
  const lifetimes = tokenLifetimesOf(request.server, realm);
  return {
    customSchemes: env.REDIRECT_URI_CUSTOM_SCHEMES,
    realmAccessLifetime: (environment) =>
      resolveEnvironmentPolicy({ environment }, realm)
        .accessTokenLifespanTier === 'long'
        ? lifetimes.developmentAccessTokenLifespanSeconds
        : lifetimes.accessTokenLifespanSeconds,
    realmRefreshLifetime: lifetimes.refreshTokenLifespanSeconds,
    idTokenSigningAlgorithms:
      await request.server.jwtUtils.getIdTokenSigningAlgorithms(realm),
    realmSignIn: request.server.policyStore.ofRealm(realm).policies.signIn,
    authorityTreeEnabled: env.AUTHORITY_TREE_ENABLED,
  };
}

/** The description of a refusal a registration validator throws. */
function refusalOf(error: unknown): string {
  if (typeof error === 'object' && error !== null) {
    const description = (error as { errorDescription?: unknown })
      .errorDescription;
    if (typeof description === 'string' && description !== '')
      return description;
    const message = (error as { message?: unknown }).message;
    if (typeof message === 'string' && message !== '') return message;
  }
  return 'is not valid';
}

/** Whether `uri` is an absolute `https` URL with no credentials and no fragment. */
function isHttpsUri(uri: string): boolean {
  if (uri.length > CLIENT_URI_MAX_LENGTH || /[\s]/.test(uri)) return false;
  try {
    const url = new URL(uri);
    return (
      url.protocol === 'https:' &&
      url.username === '' &&
      url.password === '' &&
      url.hash === '' &&
      !uri.includes('#')
    );
  } catch {
    return false;
  }
}

/**
 * Whether the grants send a user through a browser redirect, and so need a
 * redirect URI: the authorization code grant, or a refresh token that only it
 * can start. A device client's refresh tokens come from the device
 * authorization grant (RFC 8628, #659), which redirects to no client.
 */
export function grantsNeedRedirectUri(grants: readonly string[]): boolean {
  return (
    grants.includes('authorization_code') ||
    (grants.includes('refresh_token') &&
      !grants.includes('urn:ietf:params:oauth:grant-type:device_code'))
  );
}

/**
 * What is wrong with the settings `applied` gives a client, each as a JSON
 * Pointer into the body and a message: empty when nothing is. A member's own
 * checks run when the request names it (`all` for a creation); the rules
 * across members run when it names any member they read, so a stored value an
 * earlier release allowed does not block an unrelated change. The database
 * CHECKs hold first-party trust on every path besides (#631).
 */
export function clientSettingsProblems(
  applied: AppliedClientPatch,
  context: ClientCheckContext,
  all = false
): ClientFieldProblem[] {
  const { client } = applied;
  const named = (...names: (keyof AdminClient)[]): boolean =>
    all || names.some((name) => applied.named.has(name));
  const problems: ClientFieldProblem[] = [...applied.problems];
  const refuse = (pointer: string, message: string) =>
    problems.push({ pointer, message });

  if (named('name') && client.name.trim() === '')
    refuse('/name', 'name is blank');

  if (named('redirectUris')) {
    client.redirectUris.forEach((uri, index) => {
      try {
        validateRedirectUri(uri, context.customSchemes);
      } catch (error) {
        refuse(`/redirectUris/${index}`, refusalOf(error));
      }
    });
  }
  if (named('postLogoutRedirectUris')) {
    client.postLogoutRedirectUris.forEach((uri, index) => {
      try {
        validatePostLogoutRedirectUri(uri, context.customSchemes);
      } catch (error) {
        refuse(`/postLogoutRedirectUris/${index}`, refusalOf(error));
      }
    });
  }
  if (named('backchannelLogoutUri') && client.backchannelLogoutUri !== null) {
    const problem = backchannelLogoutUriProblem(client.backchannelLogoutUri);
    if (problem !== undefined)
      refuse('/backchannelLogoutUri', `backchannelLogoutUri ${problem}`);
  }
  // #1241: an algorithm the realm cannot sign ID tokens with now is never
  // stored, to be refused at every token request.
  if (
    named('idTokenSignedResponseAlg') &&
    client.idTokenSignedResponseAlg !== null &&
    !context.idTokenSigningAlgorithms.includes(client.idTokenSignedResponseAlg)
  ) {
    refuse(
      '/idTokenSignedResponseAlg',
      `idTokenSignedResponseAlg must be one of the algorithms this realm signs ID tokens with: ${context.idTokenSigningAlgorithms.join(', ')}`
    );
  }
  if (
    named('jwksUri') &&
    client.jwksUri !== null &&
    !isHttpsUri(client.jwksUri)
  ) {
    refuse(
      '/jwksUri',
      'jwksUri must be an absolute https URL with no credentials and no fragment'
    );
  }
  if (named('jwks') && client.jwks !== null) {
    try {
      parseClientJwkSet(client.jwks, 'jwks');
    } catch (error) {
      if (!(error instanceof InvalidClientError)) throw error;
      refuse('/jwks', error.message);
    }
  }

  // RFC 7591 §2: one key set, and a private_key_jwt client needs one.
  if (named('jwks', 'jwksUri', 'tokenEndpointAuthMethod')) {
    if (client.jwks !== null && client.jwksUri !== null) {
      refuse(
        '/jwks',
        'jwks and jwksUri are mutually exclusive (RFC 7591 §2): set at most one'
      );
    }
    if (
      client.tokenEndpointAuthMethod === 'private_key_jwt' &&
      client.jwks === null &&
      client.jwksUri === null
    ) {
      refuse(
        '/tokenEndpointAuthMethod',
        'private_key_jwt requires jwks or jwksUri'
      );
    }
  }

  // The grant and response rules of every registration path.
  if (
    named(
      'grantTypes',
      'responseTypes',
      'tokenEndpointAuthMethod',
      'redirectUris'
    )
  ) {
    const grants: readonly string[] = client.grantTypes;
    const responses: readonly string[] = client.responseTypes;
    if (grants.includes('authorization_code') && !responses.includes('code')) {
      refuse(
        '/responseTypes',
        'the authorization_code grant requires the code response type'
      );
    }
    if (!grants.includes('authorization_code') && responses.length > 0) {
      refuse(
        '/responseTypes',
        'a response type requires the authorization_code grant'
      );
    }
    if (
      client.tokenEndpointAuthMethod === 'none' &&
      grants.includes('client_credentials')
    ) {
      refuse(
        '/tokenEndpointAuthMethod',
        'the client_credentials grant requires a confidential client: tokenEndpointAuthMethod must not be none'
      );
    }
    if (grantsNeedRedirectUri(grants) && client.redirectUris.length === 0) {
      refuse(
        '/redirectUris',
        'a client with the authorization_code grant, or the refresh_token grant without the device_code grant, needs a redirect URI'
      );
    }
  }

  // #891: the list narrows `scopes` for the client_credentials grant.
  if (
    named('clientCredentialsScopes', 'scopes', 'grantTypes') &&
    client.clientCredentialsScopes
  ) {
    if (client.clientCredentialsScopes.length === 0) {
      refuse(
        '/clientCredentialsScopes',
        'clientCredentialsScopes is empty: to let the client get no token as itself, remove the client_credentials grant'
      );
    }
    if (
      !(client.grantTypes as readonly string[]).includes('client_credentials')
    ) {
      refuse(
        '/clientCredentialsScopes',
        'clientCredentialsScopes applies only to a client with the client_credentials grant'
      );
    }
    const held = new Set(client.scopes);
    for (const scope of client.clientCredentialsScopes) {
      if (!held.has(scope)) {
        refuse(
          '/clientCredentialsScopes',
          `${scope} is not in scopes: the list names only scopes the client holds`
        );
      }
    }
  }

  // ADR-017 Decision 2 (#631), in the operator's own terms first.
  if (
    named(
      'firstPartyProfile',
      'firstPartyPolicy',
      'firstPartyReason',
      'tokenEndpointAuthMethod',
      'isAgent',
      'grantTypes',
      'redirectUris'
    )
  ) {
    firstPartyProblems(client).forEach(({ pointer, message }) =>
      refuse(pointer, message)
    );
  }

  // ADR-014 §1, §3 and §4(e) (#1673, #1691): while the Authority Tree is on, no
  // agent type is stored that it would refuse. The rules are the readiness report's.
  if (context.authorityTreeEnabled && named(...AGENT_TYPE_RULE_SETTINGS)) {
    for (const { field, message } of agentTypeProblems(client)) {
      refuse(`/${field}`, message);
    }
  }

  // ADR-014 §5, §7 and §11 (#1741), by the functions a realm file is held to. An
  // entry of the list is looked at when the patch names the list: one that
  // stopped being an agent type blocks no other change of the client.
  if (named('spawnAllowlist', 'isAgent', 'maxAgentMode')) {
    for (const { place, message } of spawnAllowlistProblems(
      client,
      named('spawnAllowlist') ? context.agentTypes : undefined
    )) {
      refuse(
        place === undefined ? '/spawnAllowlist' : `/spawnAllowlist/${place}`,
        message
      );
    }
  }
  if (named('registeredRights', 'isAgent', 'maxAgentMode')) {
    const problem = registeredRightsProblem(client);
    if (problem !== undefined) refuse('/registeredRights', problem);
  }
  if (named('registeredRights')) {
    // A patch is merged into what is stored, so the whole is checked here.
    const { error } = agentRightsSchema.safeParse(client.registeredRights);
    for (const issue of error?.issues ?? []) {
      refuse(
        ['/registeredRights', ...issue.path.map(String)].join('/'),
        issue.message
      );
    }
  }
  if (named('eventAudiences', 'tokenEndpointAuthMethod')) {
    const problem = eventAudiencesProblem(client);
    if (problem !== undefined) refuse('/eventAudiences', problem);
  }
  for (const { path, message } of urlCredentialProblems(client)) {
    if (named(path[0])) refuse(`/${path.join('/')}`, message);
  }

  // ADR-019 Decision 6 (#593): only an operator-provisioned client takes one.
  if (named('verifiedDomain') && client.verifiedDomain !== null) {
    try {
      normaliseVerifiedDomain(client.verifiedDomain);
      if (!client.provisionedByOperator) {
        refuse(
          '/verifiedDomain',
          'only a client an operator provisioned takes a verified domain: a developer or the client itself registered this one'
        );
      }
    } catch (error) {
      if (!(error instanceof InvalidVerifiedDomainError)) throw error;
      refuse('/verifiedDomain', error.message);
    }
  }

  // ADR-020 §3: a client's own lifetime is never longer than the realm's.
  // The environment picks the realm's tier, so a change of it is checked too.
  if (
    named('accessTokenLifespanSeconds', 'environment') &&
    client.accessTokenLifespanSeconds !== null
  ) {
    const realm = context.realmAccessLifetime(client.environment);
    if (client.accessTokenLifespanSeconds > realm) {
      refuse(
        '/accessTokenLifespanSeconds',
        `accessTokenLifespanSeconds is longer than the realm's access token lifetime for this environment, ${realm} seconds: a client's own lifetime may only be shorter`
      );
    }
  }
  if (
    named('refreshTokenLifespanSeconds') &&
    client.refreshTokenLifespanSeconds !== null
  ) {
    const realm = context.realmRefreshLifetime;
    if (client.refreshTokenLifespanSeconds > realm) {
      refuse(
        '/refreshTokenLifespanSeconds',
        `refreshTokenLifespanSeconds is longer than the realm's refresh token lifetime, ${realm} seconds: a client's own lifetime may only be shorter`
      );
    }
  }

  // ADR-020 §2 B (#1511): a client's own sign-in policy is never looser than
  // the realm's. Checked when it is set: a realm tightened later leaves the
  // stored value, and every sign-in takes the stricter of the two.
  if (named('signInPolicy') && client.signInPolicy !== null) {
    for (const { path, message } of clientSignInPolicyIssues(
      client.signInPolicy,
      context.realmSignIn
    )) {
      refuse(
        `/signInPolicy/${path.replace('.', '/')}`,
        `signInPolicy.${path} ${message}`
      );
    }
  }
  // An admin signs in with a passkey alone (ADR-020 §2 B): without it, no
  // one could obtain the admin token that would undo the change.
  if (
    named('signInPolicy', 'scopes') &&
    holdsAdminScope(client) &&
    client.signInPolicy?.methods?.includes('passkey') === false
  ) {
    refuse(
      '/signInPolicy/methods',
      'signInPolicy.methods must keep passkey for a client that obtains admin tokens: admins sign in with nothing else'
    );
  }
  return problems;
}

/** What first-party trust needs of a client (ADR-017 Decision 2, the seed manifest's rules). */
function firstPartyProblems(client: AdminClient): ClientFieldProblem[] {
  const problems: ClientFieldProblem[] = [];
  const refuse = (pointer: string, message: string) =>
    problems.push({ pointer, message });
  const profile = client.firstPartyProfile;
  if (profile === null) {
    if (client.firstPartyPolicy !== null) {
      refuse(
        '/firstPartyPolicy',
        'firstPartyPolicy applies only to the native_backend profile'
      );
    }
    if (client.firstPartyReason !== null) {
      refuse(
        '/firstPartyReason',
        'firstPartyReason applies only together with a profile'
      );
    }
    return problems;
  }
  if (client.developerId !== null) {
    refuse(
      '/firstPartyProfile',
      'a client a developer owns is never first party'
    );
  }
  if (client.dynamicallyRegistered) {
    refuse(
      '/firstPartyProfile',
      'a client that registered itself is never first party'
    );
  }
  if (client.isAgent)
    refuse('/firstPartyProfile', 'an agent is never first party');
  if (client.tokenEndpointAuthMethod !== 'private_key_jwt') {
    refuse(
      '/tokenEndpointAuthMethod',
      'a first-party client authenticates with private_key_jwt: never with a secret, nor as a public client'
    );
  }
  if (
    client.firstPartyReason === null ||
    client.firstPartyReason.trim() === ''
  ) {
    refuse(
      '/firstPartyReason',
      "a first-party profile needs a written reason: why this deployment's operator controls the app and users see it under the operator's brand"
    );
  }
  if (profile === 'web_redirect') {
    if (client.firstPartyPolicy !== null) {
      refuse(
        '/firstPartyPolicy',
        'firstPartyPolicy applies only to the native_backend profile'
      );
    }
    return problems;
  }
  if (client.firstPartyPolicy?.emailCodeAfterPassword === true) {
    refuse(
      '/firstPartyPolicy/emailCodeAfterPassword',
      'emailCodeAfterPassword is not available yet: set it to false'
    );
  } else if (
    !firstPartyPolicySchema.safeParse(
      storedFirstPartyPolicy(client.firstPartyPolicy ?? {})
    ).success
  ) {
    refuse(
      '/firstPartyPolicy',
      'firstPartyPolicy is not a valid native_backend policy'
    );
  }
  if (
    !(client.grantTypes as readonly string[]).includes('authorization_code')
  ) {
    refuse(
      '/grantTypes',
      'the native_backend profile requires the authorization_code grant'
    );
  }
  if (!client.redirectUris.some(isNativeBrowserLegRedirectUri)) {
    refuse(
      '/redirectUris',
      'the native_backend profile needs a redirect URI for the browser leg: an https URI, a private-use scheme in reverse domain-name form or an http loopback IP literal'
    );
  }
  return problems;
}

/** The message of a refused change of a client's settings. */
export const CLIENT_SETTINGS_REFUSED_MESSAGE =
  'The client settings were refused.';

/**
 * Refuse settings the checks refuse ({@link clientSettingsProblems}).
 *
 * @throws UnprocessableContentError naming each refused member
 */
export function assertClientSettings(
  applied: AppliedClientPatch,
  context: ClientCheckContext,
  all = false
): void {
  const problems = clientSettingsProblems(applied, context, all);
  if (problems.length > 0) {
    throw new UnprocessableContentError(
      problems,
      CLIENT_SETTINGS_REFUSED_MESSAGE
    );
  }
}

/** The caller the authority stage resolved, read off the pipeline's state. */
function pipelineCaller(request: FastifyRequest, operationId: string) {
  // Not through the pipeline module, which imports the registry.
  const caller = request.adminPipeline?.authority;
  if (caller === undefined) {
    throw new Error(
      `${operationId} reads its client only behind the admin pipeline`
    );
  }
  return caller;
}

/** The client the request's path names, in the caller's realm. */
async function clientOfRequest(
  request: FastifyRequest,
  input: ClassifyInput,
  operationId: string
): Promise<AdminClient> {
  const caller = pipelineCaller(request, operationId);
  const { clientId } = (input.params ?? {}) as { clientId?: unknown };
  if (typeof clientId !== 'string')
    throw new NotFoundError('OAuthClient', String(clientId));
  // Inside a handler, the
  // read takes the handler's transaction (#887).
  return readClientState(
    request.server,
    caller.targetRealm.id,
    clientId,
    request.adminPipeline?.transaction
  );
}

/**
 * What `clients.update` reads: the client, and the names of the agent types its
 * change lists, which its approver is shown (#1741). The names are no part of
 * the client, so not of the version a change is bound to either.
 */
export type ClientUpdateState = AdminClient & {
  readonly agentTypeNames?: AgentTypeNames;
};

/**
 * `clients.update`'s `loadState`: the client the path names, once the patch
 * is checked against it. A CIMD client and a service account's (#522) are
 * refused with 409, a patch the checks refuse with 422, and a change of a
 * client that obtains admin tokens by a caller who holds less than the
 * realm's admins with 403, before it is classified or filed for an approval.
 */
async function loadClientUpdateState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<ClientUpdateState> {
  const state = await clientOfRequest(
    request,
    input,
    CLIENT_OPERATION_IDS.update
  );
  refuseDocumentClient(state);
  const caller = pipelineCaller(request, CLIENT_OPERATION_IDS.update);
  await refuseServiceAccountClient(request, caller.targetRealm.id, state.id);
  const context = await clientCheckContext(request, caller.targetRealm);
  const applied = applyClientPatch(state, input.body, context);
  const agentTypeNames = await assertChangedClient(
    request,
    caller.targetRealm.id,
    state,
    applied,
    context,
    request.adminPipeline?.transaction
  );
  assertShownInFull(input, state, applied, agentTypeNames);
  await refuseAdminClientChange(request, state, applied.client);
  return { ...state, agentTypeNames };
}

/**
 * Hold the change `applied` of the client `state` to the checks, with the agent
 * types its list names read in `tx`, and answer their names. `all` for a
 * creation, whose `state` is a client at every default.
 *
 * @throws UnprocessableContentError naming each refused member
 */
export async function assertChangedClient(
  request: FastifyRequest,
  realmId: string,
  state: AdminClient,
  applied: AppliedClientPatch,
  context: ClientCheckContext,
  tx?: Transaction,
  all = false
): Promise<AgentTypeNames> {
  const names = await listedAgentTypes(
    request.server,
    realmId,
    state,
    applied.client,
    tx
  );
  assertClientSettings(
    applied,
    { ...context, agentTypes: new Set(Object.keys(names)) },
    all
  );
  return names;
}

/** The message of a security change too large to show an approver in full. */
export const CLIENT_CHANGE_NOT_SHOWN_MESSAGE =
  'The change cannot be shown to an approver in full: file it as smaller changes.';

/**
 * Refuse a security change an approver could not be shown in full
 * (`./approval-lines.ts`): every value whole, in at most the lines one
 * approval holds. A write needs no approval, so it is not held to it.
 *
 * @throws UnprocessableContentError naming each member that does not fit
 */
export function assertShownInFull(
  input: ClassifyInput,
  state: AdminClient,
  applied: AppliedClientPatch,
  names: AgentTypeNames = {}
): void {
  if (classifyClientPatch(input, state).class !== 'security') return;
  const { problems } = clientChangeLines(
    state,
    applied.client,
    CLIENT_HEADER_LINES,
    names
  );
  if (problems.length > 0) {
    throw new UnprocessableContentError(
      problems,
      CLIENT_CHANGE_NOT_SHOWN_MESSAGE
    );
  }
}

/**
 * Refuse to change or delete the client a service account binds (#522), with
 * 409: only the operations of service accounts manage it. Read in the
 * handler's transaction when there is one.
 *
 * @throws ClientOfServiceAccountError when a service account binds the client
 */
export async function refuseServiceAccountClient(
  request: FastifyRequest,
  realmId: string,
  clientRowId: string
): Promise<void> {
  const bound = await request.server.repositories.serviceAccounts.findByClient(
    realmId,
    clientRowId,
    request.adminPipeline?.transaction
  );
  if (bound !== undefined) throw new ClientOfServiceAccountError();
}

/**
 * Refuse a change from `before` to `after` of a client that obtains admin
 * tokens, or would, to a caller without `admins.security`, and when an admin
 * of the realm holds more than the caller (`refuseAdminClientAuthority`). Read in the handler's transaction when
 * there is one.
 *
 * @throws ForbiddenError naming the permissions the caller lacks
 */
export async function refuseAdminClientChange(
  request: FastifyRequest,
  before: AdminClient,
  after: AdminClient
): Promise<void> {
  if (!holdsAdminScope(before) && !holdsAdminScope(after)) return;
  if (changedClientFields(before, after).length === 0) return;
  const caller = pipelineCaller(request, CLIENT_OPERATION_IDS.update);
  await refuseAdminClientAuthority(
    request.server,
    caller,
    caller.targetRealm,
    request.adminPipeline?.transaction
  );
}

/**
 * `clients.delete`'s `loadState`: the client, which must be neither a CIMD
 * client nor a service account's (#522). Both are refused before the
 * request is classified or filed for an approval.
 */
async function loadClientDeleteState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<AdminClient> {
  const state = await clientOfRequest(
    request,
    input,
    CLIENT_OPERATION_IDS.delete
  );
  refuseDocumentClient(state);
  await refuseServiceAccountClient(
    request,
    pipelineCaller(request, CLIENT_OPERATION_IDS.delete).targetRealm.id,
    state.id
  );
  return state;
}

/** `clients.enable`'s `loadState`: the client, a CIMD one included. */
async function loadClientEnableState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<AdminClient> {
  return clientOfRequest(request, input, CLIENT_OPERATION_IDS.enable);
}

/** `clients.disable`'s `loadState`: the client, a CIMD one included. */
async function loadClientDisableState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<AdminClient> {
  return clientOfRequest(request, input, CLIENT_OPERATION_IDS.disable);
}

/**
 * `clients.secrets.create`'s `loadState`: the client, which must take a
 * secret: one that does not is refused before the request is classified or
 * filed for an approval. Whether it holds two already is the handler's to
 * check, under the client's lock: the registry, which the approval routes
 * load too, reads no secret.
 */
async function loadClientSecretCreateState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<AdminClient> {
  const state = await clientOfRequest(
    request,
    input,
    CLIENT_OPERATION_IDS.secretsCreate
  );
  assertTakesSecret(state);
  return state;
}

/**
 * `clients.secrets.delete`'s `loadState`: the client whose secret is retired,
 * which its classification reads (`classifyClientSecretDelete`).
 */
async function loadClientSecretDeleteState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<AdminClient> {
  return clientOfRequest(request, input, CLIENT_OPERATION_IDS.secretsDelete);
}

/**
 * `clients.sessions.revokeAll`'s `loadState`: the client whose access is
 * revoked, which its approver is shown.
 */
async function loadClientSessionsRevokeAllState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<AdminClient> {
  return clientOfRequest(
    request,
    input,
    CLIENT_OPERATION_IDS.sessionsRevokeAll
  );
}

/**
 * The classification of a suspension: a write, which only takes tokens
 * away, unless the client holds an admin scope (`holdsAdminScope`).
 * Suspending that one stops every new admin token, the ones that could lift
 * the suspension too: a security change with the effect `administration`.
 */
export function classifyClientDisable(state: AdminClient): Classification {
  return holdsAdminScope(state)
    ? {
        class: 'security',
        effects: ['administration'],
        permissions: ['clients.security'],
      }
    : { class: 'write', effects: [], permissions: ['clients.write'] };
}

/**
 * The classification of a secret's retirement, as a suspension's: a write,
 * which only takes a credential away, unless the client holds an admin scope.
 * Retiring the secret such a client's deployments still use can leave no
 * admin token able to undo it: a security change with the effect
 * `administration`.
 */
export function classifyClientSecretDelete(state: AdminClient): Classification {
  return classifyClientDisable(state);
}

/** The version of a client state, as `stateVersion` gives it. */
const clientStateVersion = (state: unknown): string =>
  adminClientVersion(state as AdminClient);

/** The version of what `clients.update` read: the client's, whatever its agent types are called. */
function clientUpdateStateVersion(state: unknown): string {
  const { agentTypeNames: _names, ...client } = state as ClientUpdateState;
  return adminClientVersion(client);
}

/** The client an approval is about, as its first lines (`CLIENT_HEADER_LINES`). */
function clientLines(client: AdminClient): RenderedField[] {
  return [
    { label: 'client', value: `${client.client_id} (${client.name})` },
    {
      label: 'owner',
      value:
        client.developerId === null
          ? 'no developer: an operator or an admin manages it'
          : `developer ${client.developerId}`,
    },
  ];
}

/**
 * The lines a change shows, or an error: the state check refuses a change
 * that cannot be shown in full before it is filed, so a renderer meets none.
 */
function shownLines(lines: ClientChangeLines): readonly RenderedField[] {
  if (lines.problems.length > 0) {
    throw new Error(
      lines.problems.map((problem) => problem.message).join('; ')
    );
  }
  return lines.fields;
}

/**
 * What an approver is shown of a client update: the client, and each field
 * the patch changes against the client as it stood when the approval was
 * filed (`RenderInput.state`): a list as each entry it removes and adds, a
 * key set as its keys, any other field beside the value it replaces, and an
 * agent type the client may start with its name. Every value is shown whole
 * (`./approval-lines.ts`).
 */
function renderClientUpdate(input: RenderInput): RenderedOperation {
  const state = input.state as ClientUpdateState | undefined;
  if (state === undefined) {
    throw new Error(
      'A client update is shown against the client it was filed against'
    );
  }
  const { client } = applyClientPatch(state, input.body);
  const fields = shownLines(
    clientChangeLines(state, client, CLIENT_HEADER_LINES, state.agentTypeNames)
  );
  return {
    title: 'Change the settings of a client',
    fields: [...clientLines(state), ...fields],
  };
}

/** The settings of a new client an approver is shown, each whole, in the table's order. */
function renderClientCreate(input: RenderInput): RenderedOperation {
  const fields = shownLines(clientCreateLines(input.body, CREATE_HEADER_LINES));
  return {
    title: 'Register a client',
    fields: [
      {
        label: 'effect',
        value:
          'A new client no developer owns, provisioned by the operator. A client that authenticates with a secret gets one, returned once to the admin who registers it.',
      },
      ...fields,
    ],
  };
}

/** A list, whole when it fits a line, or how many entries it holds. */
function listLine(label: string, values: readonly string[]): RenderedField {
  const whole = shownValue(values);
  return {
    label,
    value: whole.length <= 900 ? whole : `${values.length} entries`,
  };
}

/** What an approver is shown of a deletion: the client, as it stood. */
function renderClientDelete(input: RenderInput): RenderedOperation {
  const state = input.state as AdminClient | undefined;
  if (state === undefined) {
    throw new Error(
      'A deletion is shown against the client it was filed against'
    );
  }
  return {
    title: 'Delete a client',
    fields: [
      ...clientLines(state),
      listLine('grant types', state.grantTypes),
      listLine('redirect URIs', state.redirectUris),
      {
        label: 'effect',
        value:
          'The client is removed with its authorization codes, refresh tokens, consents and API keys: it obtains no token again.',
      },
    ],
  };
}

/** What an approver is shown of lifting a suspension. */
function renderClientEnable(input: RenderInput): RenderedOperation {
  const state = input.state as AdminClient | undefined;
  if (state === undefined) {
    throw new Error(
      'An enable is shown against the client it was filed against'
    );
  }
  return {
    title: 'Enable a client',
    fields: [
      ...clientLines(state),
      {
        label: 'now',
        value: state.suspended
          ? `suspended since ${state.suspendedAt ?? 'an unknown time'}`
          : state.enabled
            ? 'not suspended'
            : 'switched off by its owner',
      },
      {
        label: 'effect',
        value:
          state.developerId === null
            ? 'The suspension is lifted and the client is switched on: it obtains tokens again.'
            : "The suspension is lifted: the client obtains tokens again while its owner's switch is on.",
      },
    ],
  };
}

/** What an approver is shown of suspending a client that holds an admin scope. */
function renderClientDisable(input: RenderInput): RenderedOperation {
  const state = input.state as AdminClient | undefined;
  if (state === undefined) {
    throw new Error(
      'A suspension is shown against the client it was filed against'
    );
  }
  return {
    title: 'Suspend a client that obtains admin tokens',
    fields: [
      ...clientLines(state),
      listLine(
        'admin scopes',
        state.scopes.filter((scope) => scope.startsWith('qauth:admin:'))
      ),
      {
        label: 'effect',
        value:
          'The client obtains no token until clients.enable lifts the suspension: no new admin token is issued through it, the ones that could lift the suspension included.',
      },
    ],
  };
}

/** What an approver is shown of a secret retired from a client that obtains admin tokens. */
function renderClientSecretDelete(input: RenderInput): RenderedOperation {
  const state = input.state as AdminClient | undefined;
  if (state === undefined) {
    throw new Error(
      'A retirement is shown against the client it was filed against'
    );
  }
  const { secretId } = (input.params ?? {}) as { secretId?: unknown };
  return {
    title: 'Retire a secret of a client that obtains admin tokens',
    fields: [
      ...clientLines(state),
      listLine(
        'admin scopes',
        state.scopes.filter((scope) => scope.startsWith('qauth:admin:'))
      ),
      {
        label: 'secret',
        value: typeof secretId === 'string' ? secretId : String(secretId),
      },
      {
        label: 'effect',
        value:
          "The secret no longer authenticates the client; a deployment that still uses it obtains no admin token until it has the client's other secret.",
      },
    ],
  };
}

/** What an approver is shown of a secret added to a client: the client and the secret's label. */
function renderClientSecretCreate(input: RenderInput): RenderedOperation {
  const state = input.state as AdminClient | undefined;
  if (state === undefined) {
    throw new Error(
      'A secret is shown against the client it was filed against'
    );
  }
  const label = (input.body as { label?: unknown } | null | undefined)?.label;
  return {
    title: 'Add a secret to a client',
    fields: [
      ...clientLines(state),
      {
        label: 'secret label',
        value:
          typeof label === 'string'
            ? label
            : 'none given: Secret and the day it is added',
      },
      {
        label: 'effect',
        value:
          "A new secret authenticates the client beside the one it holds, until one is retired. It is returned once, to the admin who adds it: whoever holds it obtains the client's tokens.",
      },
    ],
  };
}

/** What an approver is shown of revoking all of a client's access. */
function renderClientSessionsRevokeAll(input: RenderInput): RenderedOperation {
  const state = input.state as AdminClient | undefined;
  if (state === undefined) {
    throw new Error(
      "A revocation of a client's access is shown against the client it was filed against"
    );
  }
  return {
    title: 'Revoke every session and refresh family of a client',
    fields: [
      ...clientLines(state),
      {
        label: 'effect',
        value:
          'Every refresh token of the client is revoked, its unredeemed authorization codes are spent, and its part of every session ends, each told to the client by back-channel logout: every user of the client must sign in to it again. They stay signed in to QAuth and to other clients.',
      },
    ],
  };
}

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const CLIENT_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: CLIENT_OPERATION_IDS.list,
      class: 'read',
      effects: [],
      permissions: ['clients.read'],
      description:
        'List every client of a realm, whoever owns it, newest first, one page at a time, optionally those whose client_id or name holds a search text; never a secret.',
    },
    {
      id: CLIENT_OPERATION_IDS.get,
      class: 'read',
      effects: [],
      permissions: ['clients.read'],
      description:
        'Read a client of a realm, whoever owns it, with its ETag; never a secret.',
    },
    {
      id: CLIENT_OPERATION_IDS.create,
      class: 'security',
      changes: 'client',
      effects: ['token-content'],
      permissions: ['clients.security'],
      description:
        'Register a client no developer owns, provisioned by the operator, with its redirect URIs, authentication method and trust; a secret, for a client that authenticates with one, is answered once.',
      render: renderClientCreate,
    },
    {
      id: CLIENT_OPERATION_IDS.update,
      class: 'security',
      changes: 'client',
      effects: [
        'token-content',
        'posture-loosening',
        'credential-path',
        'administration',
      ],
      permissions: [
        'clients.write',
        'clients.security',
        'clients.read',
        ADMIN_CLIENT_PERMISSION,
      ],
      conditionalPermissions: [ADMIN_CLIENT_PERMISSION],
      description:
        "Change a client with a JSON Merge Patch against the version it names; each field it changes needs what the client field table says, and every change of a client that holds an admin scope is a security change that needs admins.security too, and that no admin makes who holds less than the realm's admins; a security change needs an approval; a CIMD client and a service account's are refused; it answers the client, so it needs clients.read too.",
      loadState: loadClientUpdateState,
      stateVersion: clientUpdateStateVersion,
      classify: (request: ClassifyInput, state: unknown) =>
        classifyClientPatch(request, state as AdminClient),
      render: renderClientUpdate,
    } as AdminOperationDefinition,
    {
      id: CLIENT_OPERATION_IDS.preview,
      class: 'read',
      effects: [],
      permissions: ['clients.read'],
      description:
        'Preview a change of a client: what the patch clients.update takes would change, field by field, each before and after with its direction, class, effects and scopes, and what the save would need, its approval included; it writes nothing.',
    },
    {
      id: CLIENT_OPERATION_IDS.delete,
      class: 'security',
      changes: 'client',
      effects: ['token-content'],
      permissions: ['clients.security'],
      description:
        'Delete a client with its refresh tokens, consents and API keys, against the version it names; a CIMD client is refused.',
      loadState: loadClientDeleteState,
      stateVersion: clientStateVersion,
      render: renderClientDelete,
    } as AdminOperationDefinition,
    {
      id: CLIENT_OPERATION_IDS.enable,
      class: 'security',
      changes: 'client',
      effects: ['token-content'],
      permissions: ['clients.security'],
      description:
        "Lift a client's suspension, against the version it names, and switch on a client no developer owns: it obtains tokens again.",
      loadState: loadClientEnableState,
      stateVersion: clientStateVersion,
      render: renderClientEnable,
    } as AdminOperationDefinition,
    {
      id: CLIENT_OPERATION_IDS.disable,
      class: 'security',
      changes: 'client',
      effects: ['administration'],
      permissions: ['clients.write', 'clients.security'],
      description:
        'Suspend a client, against the version it names: it obtains no token until clients.enable lifts the suspension, and its owner cannot lift it; its refresh tokens and unredeemed codes end with the suspension, so lifting it brings none back; a write, unless the client holds an admin scope.',
      loadState: loadClientDisableState,
      stateVersion: clientStateVersion,
      classify: (_request: ClassifyInput, state: unknown) =>
        classifyClientDisable(state as AdminClient),
      render: renderClientDisable,
    } as AdminOperationDefinition,
    {
      id: CLIENT_OPERATION_IDS.secretsList,
      class: 'read',
      effects: [],
      permissions: ['clients.read'],
      description:
        "List a client's secrets, newest first: each one's id, label, when it was added and when it last authenticated the client; never a value or a hash.",
    },
    {
      id: CLIENT_OPERATION_IDS.secretsCreate,
      class: 'security',
      changes: 'client',
      effects: ['token-content'],
      permissions: ['clients.security'],
      description:
        'Add a secret to a client that authenticates with one, against the version it names: it authenticates the client beside the one it holds, and is answered once; a client holds at most two.',
      loadState: loadClientSecretCreateState,
      stateVersion: clientStateVersion,
      render: renderClientSecretCreate,
    } as AdminOperationDefinition,
    {
      id: CLIENT_OPERATION_IDS.secretsDelete,
      class: 'security',
      changes: 'client',
      effects: ['administration'],
      permissions: ['clients.write', 'clients.security'],
      description:
        "Retire one of a client's secrets, against the version of the client it names: from then on it no longer authenticates the client; the client's only secret is refused; a write, unless the client holds an admin scope.",
      loadState: loadClientSecretDeleteState,
      stateVersion: clientStateVersion,
      classify: (_request: ClassifyInput, state: unknown) =>
        classifyClientSecretDelete(state as AdminClient),
      render: renderClientSecretDelete,
    } as AdminOperationDefinition,
    {
      id: CLIENT_OPERATION_IDS.refreshFamiliesList,
      class: 'read',
      effects: [],
      permissions: ['clients.read'],
      description:
        "List a client's live refresh families, newest first: each one's id, user (an id and a display name), scopes, start, last use and expiry; never a token or a hash.",
    },
    {
      id: CLIENT_OPERATION_IDS.refreshFamiliesDelete,
      class: 'write',
      changes: 'client',
      effects: [],
      permissions: ['clients.write'],
      description:
        "Revoke one of a client's refresh families: each of its refresh tokens answers invalid_grant from then on; the user stays signed in to QAuth.",
    },
    {
      id: CLIENT_OPERATION_IDS.sessionsList,
      class: 'read',
      effects: [],
      permissions: ['clients.read'],
      description:
        "List the sessions that signed a user in to a client and are not revoked, newest first: each one's id, user (an id and a display name), sign-in, first use with the client and end.",
    },
    {
      id: CLIENT_OPERATION_IDS.sessionsDelete,
      class: 'write',
      changes: 'client',
      effects: [],
      permissions: ['clients.write'],
      description:
        "End a client's part of one session: its codes for the client are spent, the families its sign-in opened for the client revoked, and the client told by back-channel logout; the session stays live for other clients.",
    },
    {
      id: CLIENT_OPERATION_IDS.sessionsRevokeAll,
      class: 'security',
      changes: 'client',
      effects: ['bulk-revocation'],
      permissions: ['clients.security'],
      description:
        'Revoke every refresh family of a client and end its part of every session, against the version of the client it names: every user of the client must sign in to it again.',
      loadState: loadClientSessionsRevokeAllState,
      stateVersion: clientStateVersion,
      render: renderClientSessionsRevokeAll,
    } as AdminOperationDefinition,
  ]);
