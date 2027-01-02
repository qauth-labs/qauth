import type { BrowserSession } from '@qauth-labs/fastify-plugin-sessions';
import {
  interactionPersonalView,
  interactionStepView,
  type UpstreamProviderEntry,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import {
  ceremonyPagePath,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import { MINT_TRANSACTION } from '../constants';
import type { AuthorizeQuery } from '../schemas/oauth';
import { accountPoliciesOf } from './account-policies';
import { accountCredentialRefusal } from './account-validity';
import { tellOfAgentGrant } from './agent-grant-notice';
import { asksForSetUp, asksForWalletLink } from './authorization-actions';
import { mintAuthorizationCode } from './authorization-code';
import {
  authorizationErrorLocation,
  type AuthorizationErrorParams,
} from './authorization-error';
import {
  type AuthorizationOutcome,
  type AuthorizationTarget,
  checkAuthorizationRequest,
  decideAuthorization,
  requestedGrant,
} from './authorization-request';
import {
  type AuthorizationSubject,
  isRegisteredSubject,
  subjectAuthTimeMs,
  subjectEnforcesDangerousStepUp,
  subjectGrant,
} from './authorization-subject';
import { liveBrowserSession } from './browser-session';
import { cimdPolicyOf } from './cimd-policy';
import {
  findExceedingAgentScopesForClient,
  spawningOf,
  unlistedReservedAudiences,
  userGrantDefaultAudience,
} from './client-auth';
import { clientDisplay } from './client-display';
import { isAgentClient } from './client-resolution';
import { unmetClientSignInPolicy } from './client-sign-in-session';
import { forcesLoginPrompt } from './consent';
import type { EngineMailer } from './engine-mail';
import {
  continueInteraction,
  type InteractionContinuation,
  type StartInteractionInput,
  type SwitchedSignInStart,
} from './interaction';
import {
  IDENTIFIER_STEP,
  type InteractionPersonalData,
  type InteractionRequest,
  type InteractionStep,
  type InteractionTransaction,
} from './interaction-record';
import { interactionCancelRedirect } from './interaction-redirect';
import { asksForSignInAgain } from './interaction-switch';
import { consentAudienceOf } from './mapped-audiences';
import { buildRedirectUrl } from './oauth-redirect';
import type { PasskeyFirstStarter } from './passkey-first';
import {
  grantRequestedScopes,
  registeredResourcesOf,
  resourceScopeDisplay,
  scopesOfParameter,
  uiLocalesOf,
} from './protected-resources';
import { buildRealmUrl, realmIssuer } from './realm-url';
import { refreshFamilyEnd } from './refresh-family';
import { registrationSwitchAllowed } from './registration';
import { requestRealm } from './request-realm';
import {
  findRootAgent,
  lockRootAgent,
  type RootAgentRefusal,
} from './root-agent';
import { shownRootAgent } from './root-agent-display';
import {
  catalogScopeDisplay,
  scopeCatalogOf,
  SYSTEM_SCOPE_CATALOG,
  withCatalogCeiling,
} from './scope-catalog';
import { highestAgentModeInScopes } from './scope-modes';
import { readSessionSideRecord } from './session-side-record';
import { stepUpWindowMs } from './sign-in-policy';
import { evaluateStepUp, isDangerousScope, parsePromptMode } from './step-up';
import {
  approvalStartsTree,
  showedCeiling,
  shownEnd,
  shownTree,
  type TreeCeiling,
  treeCeiling,
} from './tree-ceiling';
import { offeredUpstreamProviders } from './upstream-providers';
import { emitUserEvent, type UserEventOptions } from './user-events';
import { resolveWalletLoginCapabilityIn } from './wallet-login-request';
import { walletLinkStep, walletResultStep } from './wallet-steps';

/**
 * THE AUTHORIZATION REQUEST'S INTERACTIONS (#628, ADR-019 Decision 6): where
 * a person must act, `/oauth/authorize` starts an interaction and redirects
 * to the ceremony page with the interaction id only. No URL carries
 * the authorization request's parameters: the interaction record holds the
 * validated request.
 *
 * - **Sign-in** ({@link AuthorizationOutcome} `sign_in`): the identifier step,
 *   with an empty transaction; the request's `login_hint`, when the step's
 *   personal data can show it, is the identifier field's prefill. A sign-in
 *   the request asks for again over a signed-in browser, with no
 *   `login_hint`, pre-fills the account of the session it carries in (#619).
 * - **Consent** (`consent`): the consent step, with the requested scopes and
 *   resources, bound to the browser session the request came with, and the
 *   client's display data (#593). The scope set the step shows is the one the
 *   interaction holds, and the only one an `allow` grants
 *   ({@link finishConsent}, #629).
 *
 * An interaction started for a browser that is already signed in, a consent
 * or a sign-in the request asks for again (`max_age`, `prompt=login`, a
 * dangerous scope), records that browser session as carried in
 * (`carriedSession`, #964): "Not you?" ends it when the screen shows its
 * account, as it ends a session a sign-in during the interaction started
 * (#896), and the account chooser's "Use another account" does not
 * (`switchInteractionUser`). Such a sign-in, and a consent for a signed-in
 * browser, offer "Use another account" (`add_account`) beside every step,
 * which ends no session; every step offers "Not you?" (`identifier`) once its
 * screen shows an account, the consent included (`interaction-switch.ts`).
 * The new interaction a switch starts begins at {@link switchedSignInStep}.
 *
 * When the interaction finishes, {@link finishAuthorization} decides the
 * request again, as the endpoint does, for the session the interaction holds,
 * and issues the code (`mintAuthorizationCode`) or starts the next interaction
 * of the request. It runs only after the interaction ended: the code is never
 * minted while the interaction is still answerable, and a finish the expiry
 * sweep beat issues nothing (`answerInteraction` refuses it first). When the
 * person cancels, {@link cancelAuthorization} checks the request again the
 * same way before it sends the browser to the client. When the person answers
 * the consent step, {@link finishConsent} decides the answer, once the
 * interaction has ended (#629).
 */

/** The consent step's name (`urn:qauth:ia:consent:v1-rc.0`). */
export const CONSENT_STEP = stepUrn('consent');

/** The `upstream` step's name (`urn:qauth:ia:upstream:v1-rc.0`, #639). */
export const UPSTREAM_STEP = stepUrn('upstream');

/** The path marker that turns a sign-in into a registration (`urn:qauth:ia:register:v1-rc.0`, #1079). */
export const REGISTER_STEP = stepUrn('register');

/** The path marker that turns a registration back into a sign-in (`urn:qauth:ia:sign_in:v1-rc.0`, #1079). */
export const SIGN_IN_STEP = stepUrn('sign_in');

/**
 * The identifier step every sign-in of an authorization request starts at,
 * with the realm's upstream providers beside it (#639): the `upstream`
 * alternative and its list, as the engine's first round offers them. A list
 * the step cannot show leaves the alternative out. With `register`, the
 * switch to a registration comes last (#1079), as the engine offers it
 * under the registration's gate; with `signIn`, the step is a
 * registration's address step, and the way back to the sign-in is its one
 * alternative.
 */
export function identifierStep(
  providers: readonly UpstreamProviderEntry[] = [],
  options: { readonly register?: boolean; readonly signIn?: boolean } = {}
): InteractionStep {
  const markers = [
    ...(options.register === true ? [REGISTER_STEP] : []),
    ...(options.signIn === true ? [SIGN_IN_STEP] : []),
  ];
  const step: InteractionStep = {
    name: IDENTIFIER_STEP,
    params: {},
    alternatives: markers,
  };
  if (providers.length === 0) return step;
  const offered: InteractionStep = {
    ...step,
    alternatives: [UPSTREAM_STEP, ...markers],
    alternativeParams: {
      [UPSTREAM_STEP]: { providers: providers.map((entry) => ({ ...entry })) },
    },
  };
  try {
    interactionStepView(offered);
  } catch {
    return step;
  }
  return offered;
}

/**
 * The identifier step's personal data for `loginHint` (OpenID Connect Core 1.0
 * §3.1.2.1): the hint as the identifier field's prefill when the step's
 * personal data can hold it (a display value, ADR-019 Decision 6), and
 * nothing otherwise. A prefill only: the person answers the identifier step
 * as always, with the hint or with another identifier.
 */
export function identifierPrefill(
  loginHint: string | undefined
): InteractionPersonalData {
  if (loginHint === undefined) return {};
  const personal = { login_hint: loginHint };
  try {
    interactionPersonalView(identifierStep(), personal);
  } catch {
    return {};
  }
  return personal;
}

/**
 * The identifier step's personal data for a sign-in the request asks for
 * again over a signed-in browser (#619): the identifier the carried session's
 * user signed in with (the session's side record, #230, as the consent step
 * reads it), as the identifier field's prefill when the step's personal data
 * can hold it, and nothing otherwise. Personal data: only the browser holding
 * the flow cookie reads it.
 *
 * A convenience, never a condition of the sign-in: a side record that cannot
 * be read (Redis down) pre-fills nothing, as the account chooser lists an
 * account without its identifier then (`candidatesOf`), and the warning
 * carries no identifier.
 */
async function carriedSessionPrefill(
  fastify: FastifyInstance,
  session: BrowserSession
): Promise<InteractionPersonalData> {
  const side = await readSessionSideRecord(fastify, session).catch(
    (error: unknown) => {
      fastify.log.warn(
        { err: error, realmId: session.realmId },
        'the carried session could not be read; the sign-in asked for again pre-fills nothing'
      );
      return null;
    }
  );
  return side?.identifier === undefined
    ? {}
    : identifierPrefill(side.identifier);
}

/**
 * How the interaction a user switch starts begins (#619): as
 * `/oauth/authorize` starts the request's sign-in for a browser with no
 * session. That is the engine's first round while passkey sign-in is on
 * (`passkeyFirst`, #651), so the passkey is offered here too, else the
 * identifier step ({@link authorizationInteractionStart}), with the realm's
 * upstream providers and the switch to a registration under its gate, read
 * now. The request is checked again first, as the endpoint
 * checks it, for the client the gate reads; a request the checks now refuse
 * (a `dpop_jkt` that DPoP, switched on since, cannot read) still switches,
 * and is refused when it finishes. Its personal data, the request's
 * `login_hint`, is not taken: a switch pre-fills nothing.
 *
 * @throws InvalidRequestError or UnauthorizedClientError, as the endpoint,
 *   when the client or its redirect URI no longer qualify
 */
export async function switchedSignInStep(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  held: InteractionRequest,
  passkeyFirst: PasskeyFirstStarter | undefined
): Promise<SwitchedSignInStart> {
  const checked = await checkAuthorizationRequest(fastify, request, held);
  const realm = requestRealm(request);
  const target =
    checked.kind === 'checked'
      ? checked.target
      : {
          realm,
          iss: realmIssuer(realm),
          client: checked.client,
          agentTask: null,
          bindingCode: null,
        };
  const start = await authorizationInteractionStart(
    fastify,
    { kind: 'sign_in' },
    held,
    target,
    null
  );
  // `authorizationInteractionStart` answers an error only for a consent.
  if ('error' in start) throw new Error('a sign-in start is never refused');
  const first = await passkeyFirst?.(request, reply, realm, held, false);
  return first ?? { step: start.step };
}

/**
 * The interaction `prompt=create` starts (#640; ADR-017 Decision 8): the
 * identifier step, with no upstream provider beside it (a registration sets a
 * password), `login_hint` as its prefill, and the way back to the sign-in
 * beside it (#1079). Its transaction is empty: the engine's rounds are a
 * registration's because the request it holds asks for `create`, until the
 * person answers `sign_in`. A browser that is already signed in carries its
 * session in, as a sign-in does (#964), and keeps it: a registration creates
 * no session.
 */
export function registrationInteractionStart(
  query: AuthorizeQuery,
  session: BrowserSession | null
): AuthorizationInteractionStart {
  return {
    step: identifierStep([], { signIn: true }),
    personal: identifierPrefill(query.login_hint),
    ...(session === null
      ? {}
      : { carriedSession: { userId: session.userId, sid: session.sid } }),
  };
}

/**
 * The authorization request without `prompt=create` (#640): once the
 * interaction that registered the account (or signed in the address's owner)
 * finished, the request is decided as an ordinary one, and a next interaction
 * of it (a consent, a sign-in a dangerous scope asks for) is not a
 * registration again.
 */
export function withoutCreatePrompt(
  query: InteractionRequest
): InteractionRequest {
  if (query.prompt !== 'create') return query;
  const held = { ...query };
  delete held.prompt;
  return held;
}

/**
 * The authorization request without `prompt=select_account` (#657): once an
 * interaction of the request finished, the account it goes on with was
 * chosen, at the account chooser or in the sign-in its "Use another account"
 * started, and the request is decided for that account as one with no
 * prompt. A next interaction of it (a consent, a sign-in `max_age` or a
 * dangerous scope asks for again) is not the chooser's.
 */
export function withoutSelectAccountPrompt(
  query: InteractionRequest
): InteractionRequest {
  if (query.prompt !== 'select_account') return query;
  const held = { ...query };
  delete held.prompt;
  return held;
}

/** What the consent step shows, beside the scopes and resources the request comes to. */
export interface ConsentStepSubject {
  /**
   * The tokens' `aud` when the request names no resource, from the audience an
   * operator configured for the client, as `/oauth/token` resolves it
   * (`userGrantDefaultAudience`): empty when the tokens are for the client
   * itself.
   */
  readonly clientAudience: readonly string[];
  /**
   * What the tokens' `aud` holds beside that, or beside the resources the
   * request names, when the approval starts an Authority Tree
   * (`spawningOf`, #1687). Left out, or empty, for any other.
   */
  readonly spawnAudience?: readonly string[];
  /** Whether the client is an AI agent (`isAgentClient`, fail-closed). */
  readonly agent: boolean;
  /** The ceiling of the Authority Tree the approval starts (#1714). Left out when it starts none. */
  readonly tree?: TreeCeiling;
  /** The realm's `sso_max_lifespan`, in seconds, `null` when it sets none. */
  readonly ssoMaxLifespan: number | null;
  /**
   * A registered protected resource's text and sensitivity for one of its
   * scopes the request is granted (#1087), the text in the interaction's
   * locale; `undefined` for any other scope, which keeps QAuth's own text.
   */
  readonly resourceScope?: (
    scope: string
  ) =>
    | { readonly text: string | undefined; readonly sensitive: boolean }
    | undefined;
  /**
   * The realm's scope catalog's text and sensitivity for a scope it holds
   * (#702), the text in the interaction's locale, English when it has none
   * in it; `undefined` for a scope the catalog does not hold, which shows its
   * value. A registered resource's own text comes first. Left out, the
   * catalog every realm starts with: the system scopes, with QAuth's texts.
   */
  readonly catalogScope?: (
    scope: string
  ) =>
    | { readonly text: string | undefined; readonly sensitive: boolean }
    | undefined;
}

/** How many values of the tokens' `aud` a consent step shows, when it shows more than the resources. */
const CONSENT_AUDIENCE_MAX = 20;

/** The catalog every realm starts with: the system scopes, with QAuth's texts in English. */
const shippedCatalogScope = (scope: string) =>
  catalogScopeDisplay(scope, SYSTEM_SCOPE_CATALOG, []);

/**
 * The consent step for `scopes` at `resources` (#629), or the error the
 * request gets when the step cannot show them: more scopes or resources than
 * it lists, a scope outside its alphabet (the contract: "A requested scope
 * outside it never reaches this step: the request is refused first"), or an
 * audience it cannot carry.
 *
 * - Each scope carries the text the realm's scope catalog holds for it
 *   (#702), and whether the catalog flags it as sensitive; a registered
 *   protected resource's scope (#1087) the resource's text and flag
 *   instead. Each text is in the interaction's locale, English when it has
 *   none in it, and a scope with none shows its value. Whether a scope is
 *   dangerous is the server's own classification (`isDangerousScope`).
 * - `audience`: where the tokens may be used when the request names no
 *   resource, exactly the `aud` `/oauth/token` gives them from the client's
 *   configured audience (the resources are the audience otherwise). For an
 *   agent type that may start others (ADR-014 §11, #1687), also itself and
 *   those types, beside the resources too: resources and audience together are
 *   then the `aud` the approval gives, and no more than
 *   {@link CONSENT_AUDIENCE_MAX} values.
 * - `agent`: present for an AI agent client (ADR-014 §11): the screen names it
 *   as one in QAuth's words, and says how long it may keep working, from the
 *   realm's `sso_max_lifespan`. Its `tree` is the ceiling of the tree the
 *   approval starts (#1695, #1714): the whole of it, or the request is refused.
 * - "Remember this decision" starts checked.
 */
export function consentStep(
  scopes: readonly string[],
  resources: readonly string[],
  subject: ConsentStepSubject
):
  | InteractionStep
  | 'invalid_scope'
  | 'invalid_target'
  | 'invalid_authorization_details' {
  const beside = [
    ...new Set([
      ...(resources.length === 0 ? subject.clientAudience : []),
      ...(subject.spawnAudience ?? []),
    ]),
  ].filter((value) => !resources.includes(value));
  const audience = beside.length > 0 ? beside : undefined;
  const { tree } = subject;
  const step = (where: {
    readonly resources: readonly string[];
    readonly audience?: readonly string[];
    readonly tree?: TreeCeiling;
  }): InteractionStep => ({
    name: CONSENT_STEP,
    params: {
      scopes: scopes.map((scope) => {
        const shown =
          subject.resourceScope?.(scope) ??
          (subject.catalogScope ?? shippedCatalogScope)(scope);
        const text = shown?.text;
        return {
          scope,
          ...(text === undefined ? {} : { text }),
          sensitive: shown?.sensitive ?? false,
          dangerous: isDangerousScope(scope),
        };
      }),
      resources: [...where.resources],
      ...(where.audience === undefined
        ? {}
        : { audience: [...where.audience] }),
      ...(subject.agent
        ? {
            agent: {
              ...(subject.ssoMaxLifespan === null
                ? {}
                : { max_lifespan: subject.ssoMaxLifespan }),
              ...(where.tree === undefined ? {} : { tree: { ...where.tree } }),
            },
          }
        : {}),
      remember_default: true,
    },
    alternatives: [],
  });
  const shows = (candidate: InteractionStep): boolean => {
    try {
      interactionStepView(candidate);
      return true;
    } catch {
      return false;
    }
  };
  if (!shows(step({ resources: [] }))) return 'invalid_scope';
  if (
    audience !== undefined &&
    resources.length + audience.length > CONSENT_AUDIENCE_MAX
  )
    return 'invalid_target';
  const where = {
    resources,
    ...(audience === undefined ? {} : { audience }),
  };
  const full = step(where);
  if (!shows(full)) return 'invalid_target';
  if (tree === undefined) return full;
  const withTree = step({ ...where, tree });
  return shows(withTree) ? withTree : 'invalid_authorization_details';
}

/** The first step of the interaction an outcome that needs the person starts. */
export type AuthorizationInteractionStart = Pick<
  StartInteractionInput,
  'step' | 'personal' | 'transaction' | 'carriedSession' | 'client'
>;

/**
 * The consent step's personal data: the identifier the user signed in with
 * (the session's side record, #230), when the step's personal data can hold
 * it, and nothing otherwise. Personal data: only the personal-data read
 * returns it, to the browser holding the flow cookie.
 */
export async function consentPersonal(
  fastify: FastifyInstance,
  step: InteractionStep,
  session: BrowserSession
): Promise<InteractionPersonalData> {
  const { identifier } = await readSessionSideRecord(fastify, session);
  if (identifier === undefined) return {};
  const personal = { identifier };
  try {
    interactionPersonalView(step, personal);
  } catch {
    return {};
  }
  return personal;
}

/**
 * When the refresh family of an approval `subject` gives now ends, in epoch
 * milliseconds, as `/oauth/token` will reckon it: `null` in a realm without
 * `sso_max_lifespan`, where nothing but a revocation has to end it. A person who
 * just registered has no session: one the realm started now would end as the
 * family's limit does.
 */
const familyEndOf = (
  { ssoMaxLifespan }: Pick<AuthorizationTarget['realm'], 'ssoMaxLifespan'>,
  subject: AuthorizationSubject
): number | null =>
  refreshFamilyEnd(
    Date.now(),
    ssoMaxLifespan,
    isRegisteredSubject(subject) ? null : subject.expiresAt
  );

/** What {@link requestedConsentStep} made of a request. */
type RequestedConsentStep =
  | {
      readonly step: InteractionStep;
      /** What its audience has for the agents the client may start (#1687). */
      readonly spawnAudience: readonly string[];
      readonly error?: never;
    }
  | {
      readonly error: AuthorizationErrorParams;
      readonly step?: never;
      readonly spawnAudience?: never;
    };

/**
 * The consent step for what a request asks for, or the error for the client's
 * `redirect_uri` when the step cannot show it whole.
 *
 * @param endsAt - when the refresh family of the approval would end, which the
 *   step shows for a tree
 */
async function requestedConsentStep(
  fastify: FastifyInstance,
  asked: Pick<
    Extract<AuthorizationOutcome, { kind: 'consent' }>,
    'scopes' | 'resources' | 'agent'
  >,
  query: Pick<AuthorizeQuery, 'state' | 'ui_locales'>,
  {
    realm,
    iss,
    client,
    agentTask,
    bindingCode,
  }: Pick<
    AuthorizationTarget,
    'realm' | 'iss' | 'client' | 'agentTask' | 'bindingCode'
  >,
  endsAt: number | null
): Promise<RequestedConsentStep> {
  // A registered protected resource's own words for its scopes (#1087), and
  // the realm's scope catalog's for every other scope it holds (#702), in the
  // request's `ui_locales` (OpenID Connect Core 1.0 §3.1.2.1).
  const registered = await registeredResourcesOf(fastify, realm.id, asked);
  const catalog = await scopeCatalogOf(fastify, realm.id);
  const locales = uiLocalesOf(query.ui_locales);
  // The agent types its tokens may be exchanged by (#1687), as the code grant
  // adds them.
  const { audience: spawnAudience, agents } = await spawningOf(
    fastify,
    realm.id,
    client
  );
  const step = consentStep(asked.scopes, asked.resources, {
    // With what the realm's audience mappers add (#703): every place they work.
    clientAudience: await consentAudienceOf(fastify, {
      realmId: realm.id,
      client,
      scopes: asked.scopes,
      defaultAudience: userGrantDefaultAudience(client),
      resources: asked.resources,
      namesClient: approvalStartsTree(client),
    }),
    spawnAudience,
    agent: isAgentClient(client),
    ...(approvalStartsTree(client)
      ? {
          tree: treeCeiling({
            client,
            ...(asked.agent === null
              ? {}
              : {
                  principal: await shownRootAgent(fastify, asked.agent),
                  rootCeiling: asked.agent.rootCeiling,
                }),
            agents,
            agentTask,
            bindingCode,
            endsAt,
          }),
        }
      : {}),
    ssoMaxLifespan: realm.ssoMaxLifespan,
    resourceScope: (scope) =>
      resourceScopeDisplay(scope, client, asked.resources, registered, locales),
    catalogScope: (scope) => catalogScopeDisplay(scope, catalog, locales),
  });
  if (typeof step !== 'string') return { step, spawnAudience };
  return {
    error: {
      error: step,
      error_description:
        step === 'invalid_scope'
          ? 'the requested scopes cannot be shown for consent'
          : step === 'invalid_authorization_details'
            ? 'the authorization_details cannot be shown for consent'
            : asked.resources.length > 0
              ? 'the requested resources cannot be shown for consent'
              : // No resource named: the client's configured audience is what the step could not carry.
                "the client's audience cannot be shown for consent",
      state: query.state ?? undefined,
      iss,
    },
  };
}

/**
 * The refusal of a request whose approval would start a tree the consent step
 * cannot show whole (ADR-014 §11, #1714), `null` when it can, and for every
 * request that starts none. Recorded as `authorization.failed`. What decides it
 * is the client's and the request's alone, so the endpoint asks before it reads
 * who is signed in: the client gets the error at its `redirect_uri`, and the
 * answer says nothing about the browser's accounts.
 * {@link authorizationInteractionStart} asks again.
 */
export async function unshowableTree(
  fastify: FastifyInstance,
  request: FastifyRequest,
  target: AuthorizationTarget,
  query: AuthorizeQuery
): Promise<AuthorizationErrorParams | null> {
  if (!approvalStartsTree(target.client)) return null;
  const shown = await requestedConsentStep(
    fastify,
    // The agent the request names is not in it: whether it is the person's is
    // not known yet, and the step can show every agent.
    { ...(await requestedGrant(fastify, target, query)), agent: null },
    query,
    target,
    null
  );
  if (shown.error === undefined) return null;
  await emitUserEvent(
    request,
    'urn:qauth:event:authorization.failed:v1-rc.0',
    { error: shown.error.error, reason: CONSENT_STEP_UNSHOWABLE },
    target.clientEvent
  );
  return shown.error;
}

/** The reason of a request refused because the consent step cannot show it. */
const CONSENT_STEP_UNSHOWABLE = 'consent_step_unshowable';

/**
 * The interaction a `sign_in` or `consent` outcome starts: its first step,
 * its personal data, its transaction, the browser session it is started for
 * (#964) and, for a consent, the client's display data (#593); or the error
 * for the client's `redirect_uri` when the consent step cannot show the
 * request. A sign-in's first step offers the switch to a registration while
 * {@link registrationSwitchAllowed} holds (#1079). Its prefill is the
 * request's `login_hint`, or, for a sign-in the request asks for again over
 * a signed-in browser with none (`asksForSignInAgain`), the identifier of the
 * session it carries in (#619).
 *
 * @param session - the browser session the request came with, `null` for a
 *   browser that is not signed in, or the user an interaction just registered
 *   (#640), who has no session; a consent is for it, and a consent outcome
 *   always has one
 * @param options.linking - the sign-in is one to link an upstream account
 *   (`qauth_link`, #670): it never offers a registration
 * @throws InvalidRequestError when the consent step cannot show where the
 *   code goes (`clientDisplay`)
 */
export async function authorizationInteractionStart(
  fastify: FastifyInstance,
  outcome: Extract<AuthorizationOutcome, { kind: 'sign_in' | 'consent' }>,
  query: AuthorizeQuery,
  target: Pick<
    AuthorizationTarget,
    'realm' | 'iss' | 'client' | 'agentTask' | 'bindingCode'
  >,
  session: AuthorizationSubject | null,
  options: { readonly linking?: boolean } = {}
): Promise<
  AuthorizationInteractionStart | { readonly error: AuthorizationErrorParams }
> {
  // A registered user has no session to carry in.
  const carried =
    session === null || isRegisteredSubject(session)
      ? {}
      : { carriedSession: { userId: session.userId, sid: session.sid } };
  if (outcome.kind === 'sign_in') {
    const providers = await offeredUpstreamProviders(fastify, {
      realmId: target.realm.id,
      clientId: target.client.clientId,
    });
    // A sign-in the request asks for again over a signed-in browser, with no
    // `login_hint` (#619): the carried session's account is pre-selected.
    const preselect =
      query.login_hint === undefined &&
      session !== null &&
      !isRegisteredSubject(session) &&
      asksForSignInAgain({
        request: query,
        carried: true,
        linking: options.linking === true,
      });
    // The switch to a registration (#1079), under the gate the engine reads
    // again on every round; never on a sign-in to link an upstream account,
    // nor on one of a request that asks for a set-up (#1108).
    const register =
      options.linking !== true &&
      !asksForSetUp(query) &&
      registrationSwitchAllowed(
        () => accountPoliciesOf(fastify, target.realm),
        target.client,
        query
      );
    return {
      step: identifierStep(providers, { register }),
      personal: preselect
        ? await carriedSessionPrefill(fastify, session)
        : identifierPrefill(query.login_hint),
      ...carried,
    };
  }
  if (session === null) {
    // `decideAuthorization` answers `consent` only for a session.
    throw new Error('a consent interaction is for a signed-in browser');
  }
  const { client } = target;
  // ADR-019 Decision 6 (#593): who the client is, from the server's own
  // records, kept with the interaction so every read of the step shows what
  // it started with. First, since a redirect it cannot show
  // refuses the step, and no error is sent to it.
  const display = clientDisplay(client, {
    redirectUri: query.redirect_uri,
    cimdPolicy: () => cimdPolicyOf(fastify, target.realm),
  });
  const shown = await requestedConsentStep(
    fastify,
    outcome,
    query,
    target,
    familyEndOf(target.realm, session)
  );
  if (shown.error !== undefined) return { error: shown.error };
  const { step } = shown;
  if (isRegisteredSubject(session)) {
    // The consent of a user just registered (#640): for the account, with no
    // session and no authentication time, as the registration finished.
    return {
      step,
      personal: {},
      transaction: { userId: session.userId, amr: [], registered: true },
      client: display,
    };
  }
  const transaction: InteractionTransaction = {
    userId: session.userId,
    sid: session.sid,
    authTime: session.authTime,
    amr: [],
  };
  return {
    step,
    personal: await consentPersonal(fastify, step, session),
    transaction,
    client: display,
    ...carried,
  };
}

/**
 * Record the refusal of a request the consent step cannot show, as the
 * endpoint records every other refusal (`authorization.failed`), for the
 * signed-in user the consent was for.
 */
export async function recordUnshowableConsent(
  request: FastifyRequest,
  target: AuthorizationTarget,
  session: { readonly userId: string },
  error: AuthorizationErrorParams
): Promise<void> {
  await emitUserEvent(
    request,
    'urn:qauth:event:authorization.failed:v1-rc.0',
    { error: error.error, reason: CONSENT_STEP_UNSHOWABLE },
    {
      realmId: target.realm.id,
      userId: session.userId,
      clientId: target.client.clientId,
      actor: 'user',
    }
  );
}

/** What an interaction that finished hands back (`answerInteraction` `finished`). */
export interface FinishedAuthorization {
  readonly request: InteractionRequest;
  readonly transaction: InteractionTransaction;
  readonly continuation: InteractionContinuation;
}

/**
 * Who an interaction's transaction decides the request for: the browser
 * session it holds, while it is live, still its user's and the account may
 * still use it; or the account it registered (#640) or reset (#642), while
 * the account is enabled and no reset came after (its session epoch, read
 * from Postgres, is still the one the transaction finished at). `null`
 * otherwise, and for a transaction in which nobody signed in.
 */
async function transactionSubject(
  fastify: FastifyInstance,
  realmId: string,
  transaction: InteractionTransaction
): Promise<AuthorizationSubject | null> {
  if (transaction.userId === undefined) return null;
  if (transaction.registered === true) {
    const user = await fastify.repositories.users.findById(
      realmId,
      transaction.userId
    );
    // An account disabled since it was registered gets nothing; the request
    // goes on at a sign-in, which refuses it.
    if (
      user === undefined ||
      accountCredentialRefusal(user, Date.now()) !== null
    )
      return null;
    // A reset since the interaction finished ended whatever it finished: a
    // consent still pending is no longer decided for the account.
    const epoch = await fastify.repositories.userSessionEpochs.find(
      realmId,
      transaction.userId
    );
    if ((epoch?.epoch ?? 0) > (transaction.sessionEpoch ?? 0)) return null;
    // A new account's epoch is 0; a reset advanced the account's past it
    // (#642). Which one names the code's logout-only session (#1144).
    return {
      registered: true,
      realmId,
      userId: transaction.userId,
      finishedBy:
        (transaction.sessionEpoch ?? 0) > 0 ? 'reset' : 'registration',
    };
  }
  if (transaction.sid === undefined) return null;
  return liveBrowserSession(
    fastify,
    realmId,
    transaction.sid,
    transaction.userId
  );
}

/**
 * Finish the authorization request of an interaction that just finished
 * (#628): check it again as the endpoint checks it (the client may have been
 * disabled since, or its redirect URI removed), decide it for the session the
 * interaction holds, and return where the browser goes:
 *
 * - the client's `redirect_uri` with the code, `state` and `iss` (RFC 9207),
 *   minted by `mintAuthorizationCode` under the consent and the session;
 * - the client's `redirect_uri` with an error, `state` and `iss`, for a client
 *   an operator provisioned; for any other client, the issuer's own page that
 *   shows the error, as at the endpoint ({@link authorizationErrorLocation}).
 *   What the person answered themselves, a cancel or a consent, goes to the
 *   `redirect_uri`;
 * - the ceremony page of the request's next interaction, when the person must
 *   act again: a consent after the sign-in, a sign-in again when the session
 *   ended meanwhile, or the wallet link the request asks for
 *   ({@link continueAtWalletLink}).
 *
 * @throws InvalidRequestError or UnauthorizedClientError, as the endpoint,
 *   when the client or its redirect URI no longer qualify: no redirect goes
 *   to a URI the client no longer holds
 */
export async function finishAuthorization(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  finishedInteraction: FinishedAuthorization
): Promise<string> {
  // A registration's request is an ordinary one from here (#640), and so is
  // one whose account was chosen (#657).
  const finished: FinishedAuthorization = {
    ...finishedInteraction,
    request: withoutSelectAccountPrompt(
      withoutCreatePrompt(finishedInteraction.request)
    ),
  };
  const query = finished.request;
  const checked = await checkAuthorizationRequest(fastify, request, query);
  if (checked.kind === 'refused') {
    return authorizationErrorLocation(
      fastify,
      request,
      checked.client,
      query.redirect_uri,
      checked.params
    );
  }
  const { target } = checked;
  const session = await transactionSubject(
    fastify,
    target.realm.id,
    finished.transaction
  );
  if (
    session !== null &&
    query.hinted_sub !== undefined &&
    query.hinted_sub !== session.userId
  ) {
    return hintedAccountMismatch(fastify, request, target, query, session);
  }
  if (
    asksForWalletLink(query) &&
    session !== null &&
    !isRegisteredSubject(session)
  ) {
    return continueAtWalletLink(request, reply, finished, target, session);
  }
  const outcome = await decideAuthorization(
    fastify,
    request,
    target,
    query,
    session
  );
  return continueAuthorization(
    fastify,
    request,
    reply,
    finished,
    target,
    session,
    outcome
  );
}

/**
 * The answer to a request whose `id_token_hint` names another account than the
 * one that finished its interaction: `login_required`, and no code (OpenID
 * Connect Core 1.0 §3.1.2.1). The person stays signed in here; the client asks
 * again without the hint to go on with that account.
 */
async function hintedAccountMismatch(
  fastify: FastifyInstance,
  request: FastifyRequest,
  target: AuthorizationTarget,
  query: InteractionRequest,
  session: AuthorizationSubject
): Promise<string> {
  await emitUserEvent(
    request,
    'urn:qauth:event:step_up.required:v1-rc.0',
    { reason: 'id_token_hint_other_account', error: 'login_required' },
    {
      realmId: target.realm.id,
      userId: session.userId,
      clientId: target.client.clientId,
      actor: 'user',
    }
  );
  return authorizationErrorLocation(
    fastify,
    request,
    target.client,
    query.redirect_uri,
    {
      error: 'login_required',
      error_description:
        'another account than the one the id_token_hint names signed in',
      state: query.state ?? undefined,
      iss: target.iss,
    }
  );
}

/**
 * Go on from the fresh sign-in of a request with `qauth_action=link_wallet`
 * (#1507) to its wallet link: the ceremony app's link page, in the request's
 * next interaction, for the browser session that sign-in just made. The link
 * is bound to that session, as one started at `/interaction/v1-rc.0/wallet/link`
 * is to the browser's (`linkingUserOf`), and it comes before the request is
 * decided: no code is minted, and no consent asked for, until it is over.
 * A realm that stopped taking wallets during the sign-in says so on the same
 * page, and the request goes on from there.
 */
async function continueAtWalletLink(
  request: FastifyRequest,
  reply: FastifyReply,
  finished: FinishedAuthorization,
  target: AuthorizationTarget,
  session: BrowserSession
): Promise<string> {
  const offered =
    (await resolveWalletLoginCapabilityIn(request.server, target.realm)) !==
    undefined;
  const next = await continueInteraction(
    request,
    reply,
    finished.continuation,
    {
      request: finished.request,
      step: offered
        ? walletLinkStep()
        : walletResultStep('link', 'unavailable'),
      transaction: {
        userId: session.userId,
        sid: session.sid,
        authTime: session.authTime,
        amr: [],
      },
      carriedSession: { userId: session.userId, sid: session.sid },
    }
  );
  return buildRealmUrl(target.realm, ceremonyPagePath(next.id));
}

/**
 * Where the browser goes for what the request of a finished interaction came
 * to: the client's `redirect_uri` with the code or an error, the issuer's page
 * of an error ({@link authorizationErrorLocation}), or the ceremony page of the
 * request's next interaction, started on the same reply
 * ({@link continueInteraction}).
 */
async function continueAuthorization(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  finished: FinishedAuthorization,
  target: AuthorizationTarget,
  session: AuthorizationSubject | null,
  outcome: AuthorizationOutcome
): Promise<string> {
  const query = finished.request;
  switch (outcome.kind) {
    case 'code':
      return outcome.location;
    case 'error':
      return authorizationErrorLocation(
        fastify,
        request,
        target.client,
        query.redirect_uri,
        outcome.params
      );
    case 'sign_in':
    case 'consent': {
      const start = await authorizationInteractionStart(
        fastify,
        outcome,
        query,
        target,
        session
      );
      if ('error' in start) {
        // `authorizationInteractionStart` answers an error only for a consent,
        // which is always for a session.
        if (session !== null)
          await recordUnshowableConsent(request, target, session, start.error);
        return authorizationErrorLocation(
          fastify,
          request,
          target.client,
          query.redirect_uri,
          start.error
        );
      }
      const next = await continueInteraction(
        request,
        reply,
        finished.continuation,
        {
          request: query,
          ...start,
        }
      );
      return buildRealmUrl(target.realm, ceremonyPagePath(next.id));
    }
  }
}

/** The person's answer to the consent step, as the step grammar read it. */
export interface ConsentAnswer {
  readonly decision: 'allow' | 'deny';
  /** Whether to remember an `allow` for later requests that fit it. */
  readonly remember: boolean;
}

/** A consent interaction that finished: the step it showed, and the answer. */
export interface FinishedConsent extends FinishedAuthorization {
  /** The consent step the interaction held: what the person saw. */
  readonly step: InteractionStep;
  readonly answer: ConsentAnswer;
}

/** The scope values a consent step shows, in its order. */
function shownScopes(step: InteractionStep): string[] {
  const scopes = step.params['scopes'] as readonly { readonly scope: string }[];
  return scopes.map((entry) => entry.scope);
}

/** The resource indicators a consent step shows. */
function shownResources(step: InteractionStep): string[] {
  return [...(step.params['resources'] as readonly string[])];
}

/** The values of the tokens' `aud` a consent step shows. */
function shownAudience(step: InteractionStep): readonly string[] {
  return [
    ...shownResources(step),
    ...((step.params['audience'] as readonly string[] | undefined) ?? []),
  ];
}

/** Whether a consent step named its client as an AI agent. */
function shownAsAgent(step: InteractionStep): boolean {
  return step.params['agent'] !== undefined;
}

/** The earlier of two times, either of which may be none. */
const earlier = (a: number | null, b: number | null): number | null =>
  a === null || b === null ? (a ?? b) : Math.min(a, b);

/** Order-independent equality of two scope or resource sets. */
function sameSet(a: readonly string[], b: readonly string[]): boolean {
  const left = new Set(a);
  const right = new Set(b);
  return (
    left.size === right.size && [...right].every((value) => left.has(value))
  );
}

/**
 * Decide the person's answer to the consent step (#629, ADR-019 Decision 6),
 * once the interaction has ended (`answerInteraction` `finished`), and return
 * where the browser goes.
 *
 * 1. The request is checked again, as the endpoint checks it
 *    (`checkAuthorizationRequest`).
 * 2. `deny`: `consent.denied`, and `access_denied` with `state` and `iss`.
 * 3. `allow`, for the browser session the interaction holds, read again with
 *    its account: none left, and the request needs a sign-in, which a new
 *    interaction starts.
 * 4. The agent scope cap (ADR-007 §2), the QAuth API audiences (#509) and the
 *    agent the request names (#1696) with its root ceiling (#1705), checked again:
 *    `invalid_scope`, `invalid_target`, `invalid_request` or
 *    `invalid_authorization_details`, no code.
 * 5. A client that changed whether it is an AI agent since the step was shown
 *    gets nothing, and neither does one whose tree may do something else by now:
 *    the agent it roots in, the agents it may start, its rights, its depth or where
 *    its tokens work. The request is decided again, so the person sees the step
 *    the client needs now (ADR-014 §11).
 * 6. The grant is the scope set the step showed, which the interaction holds,
 *    never a field of the answer; it must still be in the client's allowlist,
 *    and the resources must be the request's (`consent_scope_mismatch`,
 *    `consent_resource_mismatch`).
 * 7. The step-up gate on the mint path (ADR-007 §2): a sign-in too old for
 *    what is granted (a dangerous scope, `prompt=login`, `max_age`, a
 *    `native_backend` client) gets no code, and the request continues at a
 *    fresh sign-in.
 * 8. The code (`mintAuthorizationCode`), the remembered grant and the events
 *    (`step_up.elevated` for a dangerous scope, `consent.granted`) commit in
 *    one transaction (#549): a session that ended under the request leaves
 *    none of them, and the request continues at a sign-in.
 * 9. An approval that starts an Authority Tree (ADR-014 §1) says so in its
 *    `consent.granted` (`startsTree`), and the account's owner is told by mail
 *    once it has committed, unless the realm switched that off (#1688).
 *
 * @param mailer - tells the account's owner of a new agent grant
 * @throws InvalidRequestError or UnauthorizedClientError, as the endpoint,
 *   when the client or its redirect URI no longer qualify: no redirect goes
 *   to a URI the client no longer holds
 */
export async function finishConsent(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  finishedConsent: FinishedConsent,
  mailer: Pick<EngineMailer, 'sendUncounted'>
): Promise<string> {
  // A registration's request is an ordinary one from here (#640), and so is
  // one whose account was chosen (#657).
  const finished = {
    ...finishedConsent,
    request: withoutSelectAccountPrompt(
      withoutCreatePrompt(finishedConsent.request)
    ),
  };
  const query = finished.request;
  const { transaction, step, answer } = finished;
  const userId = transaction.userId;
  if (userId === undefined) {
    // `authorizationInteractionStart` starts a consent only for a session.
    throw new Error('a consent interaction is for a signed-in user');
  }
  const checked = await checkAuthorizationRequest(fastify, request, query);
  const realm = requestRealm(request);
  const iss = realmIssuer(realm);
  const state = query.state ?? undefined;
  const userEvent: UserEventOptions = {
    realmId: realm.id,
    userId,
    clientId: (checked.kind === 'checked'
      ? checked.target.client
      : checked.client
    ).clientId,
    actor: 'user',
  };

  // RFC 6749 §4.1.2.1: the person declined. A request the checks now refuse
  // (a dpop_jkt that DPoP, switched on since, cannot read) still has a
  // redirect URI the client holds: the person's decision stands, as a
  // cancel's does.
  if (answer.decision === 'deny') {
    await emitUserEvent(
      request,
      'urn:qauth:event:consent.denied:v1-rc.0',
      { error: 'access_denied' },
      userEvent
    );
    return buildRedirectUrl(query.redirect_uri, {
      error: 'access_denied',
      error_description: 'User denied the authorization request.',
      state,
      iss,
    });
  }
  if (checked.kind === 'refused')
    return buildRedirectUrl(query.redirect_uri, checked.params);
  const { target } = checked;
  const { client, policy } = target;

  // The session again, with its account: one disabled since cannot consent.
  // The request goes on at a sign-in, as one with no session does. A user
  // just registered (#640) consents for the account, with no session.
  const session = await transactionSubject(fastify, realm.id, transaction);
  if (session === null) {
    return continueAuthorization(
      fastify,
      request,
      reply,
      finished,
      target,
      null,
      {
        kind: 'sign_in',
      }
    );
  }

  /** Refuse the grant: `consent.denied` and the error at the client's `redirect_uri`. */
  const refuse = async (
    error: RootAgentRefusal['error'] | 'invalid_target',
    reason: string,
    errorDescription: string,
    outsideRights?: RootAgentRefusal['outsideRights']
  ): Promise<string> => {
    await emitUserEvent(
      request,
      'urn:qauth:event:consent.denied:v1-rc.0',
      {
        error,
        reason,
        ...(outsideRights === undefined ? {} : { outsideRights }),
      },
      userEvent
    );
    return buildRedirectUrl(query.redirect_uri, {
      error,
      error_description: errorDescription,
      state,
      iss,
    });
  };

  // ADR-007 §2 (#184): the agent scope-mode cap, on the path that mints the
  // code, against the request the interaction holds. Deny-by-default: a
  // non-agent client asking for an agent mode is refused too.
  if (findExceedingAgentScopesForClient(query.scope, client).length > 0) {
    return refuse(
      'invalid_scope',
      'agent_scope_mode_exceeded',
      'requested scope exceeds the agent scope mode for this client'
    );
  }

  // #509: a QAuth API audience is issued only to a client that lists it; an
  // operator may have removed it since the step was shown.
  const resources = query.resource ?? [];
  if (unlistedReservedAudiences(client, resources).length > 0) {
    return refuse(
      'invalid_target',
      'reserved_audience_not_listed',
      'a QAuth API audience is issued only to a client that lists it'
    );
  }

  // ADR-014 §13 (#1696): the agent the tree roots in, as it is now. Its owner may
  // have deactivated it or lowered its ceiling, a scope or a right of it (#1705),
  // while the person read.
  const agentUse = {
    realmId: realm.id,
    userId,
    scopes: scopesOfParameter(query.scope),
    details: target.agentTask?.details,
    client,
  };
  const named = await findRootAgent(request, target.agentName, agentUse);
  if (named.refused !== undefined) {
    const { error, reason, problem, outsideRights } = named.refused;
    return refuse(error, reason, problem, outsideRights);
  }
  const { agent } = named;

  // ADR-014 §11: a code is minted only for the client and the tree the step
  // showed. A CIMD document can change `is_agent` while the step is shown
  // (#845): an agent the step did not name as one, or a client it named as one
  // that is no longer, gets nothing. An operator can change what the tree may do
  // (#1714): an agent type put on the client's list or taken off it, a right
  // another credential adapter gives, a place its tokens work. And the handle the
  // request names may be another agent's by now (#1696). Either way the
  // request is decided again, so the person sees the step the client needs now.
  const startsTree = approvalStartsTree(client);
  const now = startsTree
    ? await requestedConsentStep(
        fastify,
        { scopes: shownScopes(step), resources, agent },
        query,
        target,
        null
      )
    : undefined;
  const spawnAudience = now?.spawnAudience ?? [];
  if (
    shownAsAgent(step) !== isAgentClient(client) ||
    !showedCeiling(step, now?.step && shownTree(now.step)) ||
    (now !== undefined &&
      !(now.step && sameSet(shownAudience(step), shownAudience(now.step))))
  ) {
    request.log.warn(
      {
        realmId: realm.id,
        clientId: client.clientId,
        shownAsAgent: shownAsAgent(step),
      },
      'the client changed what it is, or what its tree may do, since its consent step; deciding the request again'
    );
    const outcome = await decideAuthorization(
      fastify,
      request,
      target,
      query,
      session
    );
    return continueAuthorization(
      fastify,
      request,
      reply,
      finished,
      target,
      session,
      outcome
    );
  }

  // Scope-presentation integrity (#150): the grant is the scope set the step
  // showed, which the interaction holds; the answer carries no scope. Each of
  // them must still be in the client's allowlist, or for a registered
  // protected resource's scope still granted by a resource the request names
  // (#1087): an owner who removed one since the step was shown, or an
  // operator who closed the resource to the client, gets no code for it. So
  // does one whose realm's scope catalog closed a scope to the client (#702).
  const scopes = shownScopes(step);
  const registered = await registeredResourcesOf(fastify, realm.id, {
    resources,
    scopes,
  });
  const allowlist = withCatalogCeiling(
    client,
    await scopeCatalogOf(fastify, realm.id)
  );
  if (
    !sameSet(
      grantRequestedScopes(scopes.join(' '), allowlist, resources, registered),
      scopes
    )
  ) {
    return refuse(
      'invalid_scope',
      'consent_scope_mismatch',
      'a scope the consent step showed is no longer allowed for the client'
    );
  }
  // RFC 8707: the resources the step named, which become the token's `aud`,
  // are the request's.
  if (!sameSet(shownResources(step), resources)) {
    return refuse(
      'invalid_target',
      'consent_resource_mismatch',
      'the consent step showed other resources than the request names'
    );
  }
  // ADR-007 §2 (#185): the step-up gate on the mint path. The sign-in must be
  // fresh enough for every scope about to be granted (prior consent is not
  // consulted), for `prompt=login` and `max_age`, and for a `native_backend`
  // client, whose request asks for a fresh login whatever it says (ADR-017
  // Decision 9). A stale one gets no code: the person signs in again, in a
  // new interaction that carries the session in, and the request is decided
  // again after it.
  const prompt = parsePromptMode(query.prompt);
  const forcedLogin = forcesLoginPrompt(client);
  const stepUp = evaluateStepUp({
    requestedScopes: scopes,
    priorConsentScopes: [],
    prompt,
    maxAgeSeconds: query.max_age ?? null,
    authTimeMs: subjectAuthTimeMs(session),
    nowMs: Date.now(),
    freshAuthWindowMs: await stepUpWindowMs(fastify, {
      realmId: target.realm.id,
      clientId: client.clientId,
    }),
    // ADR-008 §5 (#197): a development client is spared the dangerous-scope
    // rule only; `prompt` and `max_age` hold everywhere. A registration
    // (#640) never is: no sign-in authenticated it.
    enforceDangerousStepUp: subjectEnforcesDangerousStepUp(session, policy),
    forceFreshLogin: forcedLogin,
  });
  // The client's own sign-in policy (#1511), as it is now: an admin may have
  // tightened it since the request was decided. A sign-in that does not meet
  // it gets no code either.
  const unmet = await unmetClientSignInPolicy(fastify, client, session);
  if (stepUp.requiresFreshLogin || unmet !== null) {
    await emitUserEvent(
      request,
      'urn:qauth:event:step_up.required:v1-rc.0',
      {
        reason: forcedLogin
          ? 'native_profile_login_required'
          : (unmet ?? 'fresh_authentication_required'),
        ...(stepUp.dangerous.length > 0
          ? { dangerousScopes: stepUp.dangerous }
          : {}),
        ...(prompt === null ? {} : { prompt }),
        ...(query.max_age === undefined ? {} : { maxAge: query.max_age }),
      },
      userEvent
    );
    return continueAuthorization(
      fastify,
      request,
      reply,
      finished,
      target,
      session,
      {
        kind: 'sign_in',
      }
    );
  }

  // The code, the session's record of this client (#549), the remembered
  // grant and the events commit together, in one READ COMMITTED transaction
  // (`MINT_TRANSACTION`). A sign-out that committed first leaves no live
  // session, and nothing is written. A grant that is not remembered is
  // one-time: /oauth/token mints a refresh token only under a stored consent,
  // and for an agent client only for a code whose answer remembered it
  // (#916).
  const dangerous = scopes.filter(isDangerousScope);
  const approval = {
    // The step named the client an agent, which the check above holds it
    // still is (#845).
    agentClient: isAgentClient(client),
    // #958: the user answered the consent step.
    consentBasis: 'user',
  } as const;
  // The owner of a new tree is told here and not where `/oauth/token` starts it:
  // only this request comes from the browser of whoever approved the agent, and
  // its device and place are what the owner can judge it by. The code is redeemed
  // by the agent's own server.
  const subject = subjectGrant(session, { realm, request });
  const minted = await fastify.db.transaction(async (tx) => {
    // #1704: whoever ends what the agent may do locks its row and spends its codes. So
    // this code is among them, or it is issued after that, to an agent that may still
    // have one.
    const refused =
      agent === null
        ? undefined
        : await lockRootAgent(fastify, agent.id, agentUse, tx);
    if (refused !== undefined) return { refused };
    const outcome = await mintAuthorizationCode(
      fastify,
      {
        // A code of the redirect flow (ADR-017 Decision 10, #664).
        issuedVia: 'authorize',
        oauthClientId: client.id,
        userId,
        redirectUri: query.redirect_uri,
        codeChallenge: query.code_challenge,
        codeChallengeMethod: query.code_challenge_method,
        nonce: query.nonce ?? null,
        // The session's `auth_time`, `acr`, end and `sid`, or none of the
        // authentication for a user just registered or reset (#640; ADR-017
        // Decision 10), and a logout-only session's `sid` (#1144).
        ...subject,
        // #1714: no family ends later than the step said, while the realm
        // sets a limit.
        sessionExpiresAt: earlier(subject.sessionExpiresAt, shownEnd(step)),
        scopes,
        resource: [...resources],
        state: query.state ?? null,
        // RFC 9449 §10 (#480): the DPoP key the token request must prove.
        dpopJkt: target.dpopJkt,
        // #916: the answer's "remember". An agent's code answered without
        // it gets no refresh token, whatever consent is stored already.
        remembered: answer.remember,
        ...approval,
        agentTask: target.agentTask,
        // #1696: the agent the step named, as the check above holds.
        agentId: agent?.id ?? null,
        // #1687: what the step showed, as the check above holds.
        spawnAudience: spawnAudience.length > 0 ? spawnAudience : null,
      },
      tx
    );
    if (outcome === 'session_ended') return outcome;
    if (answer.remember) {
      await fastify.repositories.oauthConsents.upsertGrant(
        realm.id,
        userId,
        client.id,
        scopes,
        [...resources],
        tx
      );
    }
    // ADR-007 §2 (#185, #186): a grant of a dangerous scope is recorded as an
    // elevation, with the fresh sign-in's time, and the agent's scope mode
    // when the client is an agent.
    if (dangerous.length > 0) {
      // The step-up gate above sends a registration (#640) to a sign-in
      // before any dangerous scope: reaching here without one is a bug, and
      // the transaction rolls back.
      if (isRegisteredSubject(session)) {
        throw new Error(
          'a dangerous scope granted to a registration without a sign-in'
        );
      }
      const scopeMode = isAgentClient(client)
        ? highestAgentModeInScopes(scopes)
        : null;
      await emitUserEvent(
        request,
        'urn:qauth:event:step_up.elevated:v1-rc.0',
        {
          scopes,
          dangerousScopes: dangerous,
          ...(scopeMode === null ? {} : { scopeMode }),
          authenticatedAt: new Date(session.authTime).toISOString(),
        },
        { ...userEvent, tx }
      );
    }
    await emitUserEvent(
      request,
      'urn:qauth:event:consent.granted:v1-rc.0',
      {
        scopes,
        remembered: answer.remember,
        ...(dangerous.length > 0 ? { dangerousScopes: dangerous } : {}),
        ...(startsTree ? { startsTree } : {}),
      },
      { ...userEvent, tx }
    );
    return outcome;
  }, MINT_TRANSACTION);

  if (minted === 'session_ended') {
    // The session ended under the request: the answer a request arriving
    // after the sign-out gets, a sign-in.
    await emitUserEvent(
      request,
      'urn:qauth:event:authorization.failed:v1-rc.0',
      { error: 'login_required', reason: 'session_ended_during_authorization' },
      userEvent
    );
    return continueAuthorization(
      fastify,
      request,
      reply,
      finished,
      target,
      null,
      {
        kind: 'sign_in',
      }
    );
  }
  if ('refused' in minted) {
    const { error, reason, problem, outsideRights } = minted.refused;
    return refuse(error, reason, problem, outsideRights);
  }
  if (startsTree)
    await tellOfAgentGrant(fastify, request, mailer, {
      userId,
      client,
      remembered: answer.remember,
    });
  return buildRedirectUrl(query.redirect_uri, {
    code: minted.code,
    state,
    iss: target.iss,
  });
}

/**
 * Where a cancelled interaction of an authorization request ends (#616,
 * #628): the client's `redirect_uri` with `error=access_denied`, its `state`
 * and `iss`, once the request is checked again as the endpoint checks it, as
 * {@link finishAuthorization} does. The interaction may have started long
 * before (`INTERACTION_TTL`): a client disabled since, or a redirect URI
 * removed since, gets no redirect.
 *
 * @throws InvalidRequestError or UnauthorizedClientError, as the endpoint,
 *   when the client or its redirect URI no longer qualify
 */
export async function cancelAuthorization(
  fastify: FastifyInstance,
  request: FastifyRequest,
  cancelled: InteractionRequest
): Promise<string> {
  // A `refused` request (a dpop_jkt DPoP, switched on since, cannot read)
  // still has a redirect URI the client holds: the person's cancel stands.
  await checkAuthorizationRequest(fastify, request, cancelled);
  return interactionCancelRedirect(requestRealm(request), cancelled);
}
