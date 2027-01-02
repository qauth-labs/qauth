/**
 * The reserved `urn:qauth:aud:` audience namespace (ADR-019 Decision 7, issue
 * #509).
 *
 * QAuth's API families take tokens for their own audiences:
 * `urn:qauth:aud:admin:v1-rc.0`, `urn:qauth:aud:account:v1-rc.1` and
 * `urn:qauth:aud:developer:v1-rc.1`. Every value in the namespace is QAuth's,
 * so no client obtains one on its own say-so, by the rule the reserved
 * `qauth:` scopes follow: dynamic registration and Client ID Metadata
 * Documents never store one (an `audience` or `resource` there is ignored), an
 * operator cannot grant one to a CIMD client through the seed manifest, and
 * the token endpoint issues one only to a client an operator set up to list
 * it in its `audience`, never to a CIMD or dynamically registered client.
 *
 * The prefix is matched after any leading whitespace and without regard to the
 * case of its ASCII letters. RFC 8141 makes `urn` and the namespace id
 * case-insensitive, and QAuth owns the rest of the prefix, so
 * `URN:QAuth:aud:` names the same reserved value. Without the `u` flag, `i`
 * folds no character outside ASCII onto an ASCII letter, so the match does not
 * depend on a locale.
 */

/** The prefix of every audience QAuth defines. */
export const RESERVED_AUDIENCE_PREFIX = 'urn:qauth:aud:';

/**
 * The developer API's audience (ADR-019 Decision 7, #524): the audience of
 * the system client, so of the developer portal's token. The auth server's
 * `API_FAMILY_AUDIENCES.developer` is this value; it is here so the system
 * client's provisioner (`@qauth-labs/infra-db/system-client`), which the
 * migration runner bundles without the auth server, writes the same one.
 */
export const DEVELOPER_API_AUDIENCE = 'urn:qauth:aud:developer:v1-rc.1';

/**
 * The admin API's audience (ADR-019 Decision 7, #509): the auth server's
 * `API_FAMILY_AUDIENCES.admin`. It is here so the service accounts
 * repository (`@qauth-labs/infra-db`, #522) gives a service account's client
 * the same one without the auth server.
 */
export const ADMIN_API_AUDIENCE = 'urn:qauth:aud:admin:v1-rc.0';

/**
 * The account API's audience (ADR-019 Decision 7, #588): the auth server's
 * `API_FAMILY_AUDIENCES.account` and the account contract's
 * `ACCOUNT_API_AUDIENCE`. It is here so the account console client's
 * provisioner (`@qauth-labs/infra-db/system-client`, #684), which the
 * migration runner bundles without the auth server, writes the same one.
 */
export const ACCOUNT_API_AUDIENCE = 'urn:qauth:aud:account:v1-rc.1';

/**
 * The credential service's audience (ADR-014 §9, #1716): the one `aud` of a token
 * that an agent exchanges for a credential of an outside platform. Only an operator
 * lists it in an agent type's `audience`. The service compares it with a token's
 * `aud` exactly, and a token for it alone is always bound to a key:
 * `AGENT_BEARER_LEAF_RESOURCES` takes no value of this namespace.
 */
export const CREDENTIAL_SERVICE_AUDIENCE = 'urn:qauth:aud:credentials:v1-rc.0';

const RESERVED_AUDIENCE = /^\s*urn:qauth:aud:/i;

/** Whether `value` is an audience in QAuth's reserved namespace, in any case. */
export function isReservedAudience(value: string): boolean {
  return RESERVED_AUDIENCE.test(value);
}
