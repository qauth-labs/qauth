/**
 * The versioned names of the Interaction API v1 contract (ADR-019 Decision 6,
 * ADR-018 §5, ADR-017 Decision 3).
 *
 * Until QAuth 1.0.0 every QAuth-defined version is a release candidate: the API
 * is served at `/interaction/v1-rc.<M>` and every step is named
 * `urn:qauth:ia:<name>:v1-rc.<M>`. A breaking change before 1.0.0 raises `<M>`
 * for the path and every step name together, so one label never names two
 * contracts. The release that ships 1.0.0 drops the suffix: `/interaction/v1`
 * and `urn:qauth:ia:<name>:v1`.
 */

/** The major version and its release-candidate number. */
export const INTERACTION_API_MAJOR = 1;
export const INTERACTION_API_RC = 0;

/**
 * `v1-rc.0`: the version label of the path, the step names and the published
 * files. Its type is the literal, so a step name's type can carry it (#591).
 */
export const INTERACTION_API_VERSION =
  `v${INTERACTION_API_MAJOR}-rc.${INTERACTION_API_RC}` as const;

/** The path prefix every operation of this version is served under. */
export const INTERACTION_API_PREFIX = `/interaction/${INTERACTION_API_VERSION}`;

/**
 * Reserved for the auth server's own wallet routes (ADR-013, #620), which a
 * browser is sent to and no page calls: the same-device redirect a wallet
 * follows after its presentation ({@link WALLET_RETURN_PATH}) and the start of
 * a wallet link ({@link WALLET_LINK_START_PATH}). They need QAuth's cookies,
 * which the proxy strips under `/ui/`. No operation of this document sits
 * under it.
 */
export const WALLET_RETURN_PREFIX = `${INTERACTION_API_PREFIX}/wallet/`;

/**
 * Where a wallet on this device brings the browser back (ADR-013), with the
 * single-use Response Code as `response_code`.
 */
export const WALLET_RETURN_PATH = `${WALLET_RETURN_PREFIX}return`;

/**
 * The link a signed-in person opens to add a wallet credential to their
 * account (#620): it starts an interaction at the `wallet_link` step for the
 * browser's session, after a sign-in when it has none, and sends the browser
 * to the ceremony page.
 */
export const WALLET_LINK_START_PATH = `${WALLET_RETURN_PREFIX}link`;

/**
 * Reserved for the auth server's own start of an upstream identity provider
 * (#639, #709), which a browser is sent to and no page calls: it needs
 * QAuth's cookies, which the proxy strips under `/ui/`, as the wallet routes
 * do. No operation of this document sits under it.
 */
export const UPSTREAM_START_PREFIX = `${INTERACTION_API_PREFIX}/upstream/`;

/**
 * Where the authorization endpoint sends a browser whose request routes to an
 * upstream provider (`qauth_upstream`, `qauth_link`): it starts the provider
 * of `type` in the interaction, and leads the browser on to it.
 */
export function upstreamStartPath(type: string, interactionId: string): string {
  return `${UPSTREAM_START_PREFIX}${encodeURIComponent(type)}/start?interaction=${encodeURIComponent(interactionId)}`;
}

/**
 * The auth server's own page an account ceremony with no app to go back to
 * ends on (#709), when the realm names no ceremony error page: `?result=`
 * says how it ended.
 */
export const ACCOUNT_STATUS_PATH = `${INTERACTION_API_PREFIX}/account/status`;

/** The fixed path the auth server serves this document at. */
export const INTERACTION_OPENAPI_PATH = `${INTERACTION_API_PREFIX}/openapi.json`;

/**
 * Where the ceremony app shows an interaction (#616, ADR-019 Decision 6): one
 * page per interaction under the realm origin's `/ui/`, which reads the
 * opaque id from its own path and nothing else, and reads the current step
 * from the Interaction API. The authorization endpoint redirects there (#628),
 * and a form post's answer `303`s there for the next step.
 */
export const CEREMONY_PAGE_PREFIX = '/ui/interaction/';

/**
 * The path of the ceremony page of `interactionId`, without the realm origin.
 * The id is an interaction id (43 base64url characters), so it needs no
 * encoding; anything else is refused.
 *
 * @throws Error when `interactionId` is not an interaction id
 */
export function ceremonyPagePath(interactionId: string): string {
  if (!/^[A-Za-z0-9_-]{43}$/.test(interactionId)) {
    throw new Error('a ceremony page path names an interaction id');
  }
  return `${CEREMONY_PAGE_PREFIX}${interactionId}`;
}

/**
 * The page the break-glass CLI's enrolment URL opens (#602, #621): on the
 * realm origin, with the one-time token in its fragment,
 * `/ui/admin-enrolment#token=…`. The ceremony app serves it, as it serves the
 * ceremony page, and starts the enrolment from it
 * ({@link ADMIN_ENROLMENT_START_PATH}).
 */
export const ADMIN_ENROLMENT_PAGE_PATH = '/ui/admin-enrolment';

/**
 * Where the enrolment page posts the token (#621): the auth server's form
 * post, outside `/ui/`, that starts an interaction at the `admin_enrolment`
 * step in the browser that posts it and sets its flow cookie.
 */
export const ADMIN_ENROLMENT_START_PATH = '/auth/admin-enrolment';

/**
 * The approval page (#617; ADR-019 Decision 7): an approval's `approvalUrl`
 * is `/approvals/{realmId}/{approvalId}` on the origin of the requester's
 * realm, a link to the auth server, not to `/ui/`. Opening it starts an
 * interaction at the `approval` step in that browser, and sends it to the
 * ceremony page.
 */
export const APPROVAL_PAGE_PATH_PREFIX = '/approvals/';

/**
 * The approval page of a change a person asked for on their own account
 * (#1665): its `approvalUrl` is `/approvals/account/{approvalId}` on the
 * origin of the account's realm. No realm id is `account`, so the two kinds
 * of link never meet.
 */
export const ACCOUNT_APPROVAL_PAGE_PATH_PREFIX = '/approvals/account/';

/**
 * The auth server's own page an approval ends on, when the realm names no
 * ceremony error page: `?result=` says how it ended.
 */
export const APPROVAL_STATUS_PATH = '/approvals/status';

/**
 * The device code-entry page (#660; RFC 8628 §3.3): the verification URI a
 * device authorization response names, `{issuer}/device`, a link to the auth
 * server, not to `/ui/`. Opening it starts an interaction at the
 * `device_code` step, or at `device_confirm` when `verification_uri_complete`
 * brought a user code, and sends the browser to the ceremony page with the
 * interaction id alone: no ceremony URL carries the user code.
 */
export const DEVICE_VERIFICATION_PATH = '/device';

/**
 * The auth server's own page a device code entry ends on, when the realm
 * names no ceremony error page: `?result=` says how it ended.
 */
export const DEVICE_STATUS_PATH = '/device/status';

/** The flow cookie that binds an interaction to the browser that started it (#592). */
export const FLOW_COOKIE_NAME = '__Host-qauth_flow';

/** The `urn:qauth:ia:` namespace of step names. */
export const STEP_URN_PREFIX = 'urn:qauth:ia:';

/** A step's short name: lower-case ASCII, digits and `_`, starting with a letter. */
export const STEP_NAME_PATTERN = /^[a-z][a-z0-9_]{0,62}$/;

/** The step name `urn:qauth:ia:<name>:v1-rc.0` for a short name. */
export function stepUrn(name: string): string {
  if (!STEP_NAME_PATTERN.test(name))
    throw new Error(`not a step name: ${name}`);
  return `${STEP_URN_PREFIX}${name}:${INTERACTION_API_VERSION}`;
}

/**
 * The pattern every step name of this version matches, as a JSON Schema
 * `pattern`: the namespace, a short name and this version's label.
 */
export const STEP_URN_SCHEMA_PATTERN = `^urn:qauth:ia:[a-z][a-z0-9_]{0,62}:${INTERACTION_API_VERSION.replace('.', '\\.')}$`;
