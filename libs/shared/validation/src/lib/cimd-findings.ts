import type { z } from 'zod';

import { backchannelLogoutUriProblem } from './backchannel-logout-uri';
import {
  CIMD_CLIENT_ID_MAX_LENGTH,
  CIMD_TOKEN_EXCHANGE_GRANT_TYPE,
  type CimdAuthMethod,
  type CimdClientIdProblem,
  cimdClientIdProblem,
  type CimdDocument,
  cimdDocumentSchema,
  type CimdGrantType,
  cimdHostRefusal,
  type CimdTrustPolicy,
  isSupportedCimdGrantType,
} from './cimd-document';
import { redirectUriProblem, type RedirectUriRule } from './redirect-uri';

/**
 * The CIMD validator's findings (#604, ADR-020 §3): every rule QAuth applies
 * to a Client ID Metadata Document and its URL, each problem with a code, a
 * severity, the member it is about and a hint at the fix.
 *
 * One list of rules serves three readers. The authorization path refuses a
 * client at the first `error` finding, in the order the findings come, with
 * the finding's `reason` in its log; the developer API's `cimd.validate`
 * operation and the CLI's `qauth cimd validate` show every finding. So a
 * document the validator passes is a document authorization accepts, and the
 * other way round.
 *
 * A finding never quotes the document: its `message` and `hint` are fixed
 * text, with at most a number QAuth chose (a size limit) or the HTTP status
 * the URL answered, and its `field` names a member of the document schema,
 * never a member the document made up. So the validator tells nothing about
 * a URL beyond whether it holds a document QAuth would take.
 */

/**
 * How much a finding matters:
 *
 * - `error`: authorization refuses the client, or cannot read its document
 *   now;
 * - `warning`: the client resolves, but QAuth ignores something the document
 *   asks for, which is most likely a mistake;
 * - `info`: QAuth ignores something by design, such as a grant type another
 *   authorization server uses.
 */
export type CimdFindingSeverity = 'error' | 'warning' | 'info';

/** Every finding code, in no particular order. */
export const CIMD_FINDING_CODES = [
  // The URL (CIMD -03 §3).
  'url_too_long',
  'url_characters',
  'url_unparseable',
  'url_not_https',
  'url_not_normal_form',
  'url_userinfo',
  'url_no_path',
  'url_fragment',
  // The realm's policy (#534, #696, CIMD -03 §10.1).
  'cimd_disabled',
  'client_id_reserved',
  'host_denied',
  'host_not_trusted',
  // The fetch (ADR-019 Decision 8).
  'fetch_address_not_public',
  'fetch_redirect',
  'fetch_refused',
  'fetch_timeout',
  'fetch_network',
  'fetch_busy',
  'document_too_large',
  'http_status',
  'http_unavailable',
  'document_not_json',
  // The document.
  'document_not_object',
  'required_field_missing',
  'field_invalid',
  'field_ignored',
  'jwks_key_refused',
  'client_id_mismatch',
  'redirect_uri_line_break',
  'redirect_uri_characters',
  'redirect_uri_unparseable',
  'redirect_uri_fragment',
  'redirect_uri_target',
  'redirect_uri_http_not_loopback',
  'redirect_uri_scheme',
  'redirect_uri_response_parameter',
  'post_logout_redirect_uris_ignored',
  'backchannel_logout_uri_ignored',
  'grant_types_unsupported',
  'grant_type_ignored',
  'response_types_unsupported',
  'response_type_ignored',
  'jwks_and_jwks_uri',
  'auth_method_not_listed',
  'private_key_jwt_without_keys',
  'auth_method_unsupported',
  'auth_method_ignored',
  'jwks_ignored',
  'token_exchange_ignored',
  'token_exchange_only',
  'scope_ignored',
] as const;

/** A finding's code: what was found, as a stable name. */
export type CimdFindingCode = (typeof CIMD_FINDING_CODES)[number];

/** One problem the validator found, as the developer API and the CLI show it. */
export interface CimdFinding {
  readonly code: CimdFindingCode;
  readonly severity: CimdFindingSeverity;
  /**
   * The member of the document the finding is about, as a path such as
   * `redirect_uris[1]` or `jwks.keys[0]`; `url` for the URL itself; `null` for
   * the document or the fetch as a whole.
   */
  readonly field: string | null;
  /** What QAuth found. */
  readonly message: string;
  /** How to fix it. */
  readonly hint: string;
}

/**
 * A finding with the server's own wording for its log (`reason`), the
 * `errorDescription` of the `invalid_client` the authorization path throws. It
 * may quote the document (a refused redirect URI), so it never leaves the
 * server: {@link toCimdFinding} drops it.
 */
export interface CimdRuleFinding extends CimdFinding {
  readonly reason: string;
}

/** The finding without the server's `reason`, as a caller may be shown it. */
export function toCimdFinding(finding: CimdRuleFinding): CimdFinding {
  const { code, severity, field, message, hint } = finding;
  return { code, severity, field, message, hint };
}

/**
 * The verdict of a list of findings, as authorization would reach it:
 * `refused` when it refuses the client, `unavailable` when it cannot read the
 * document now (the authorization and token endpoints answer `503` unless
 * they still hold a valid copy fetched earlier, CIMD -03 §6.1), `accepted`
 * when the client resolves from the document. A suspension an operator set
 * on the client is not the document's, and is not judged here.
 */
export type CimdVerdict = 'accepted' | 'refused' | 'unavailable';

/**
 * Findings authorization answers `503` for, not `invalid_client`: those of a
 * fetch that may pass, and an address that is not public, which it answers as
 * a host that does not resolve.
 */
const TRANSIENT_CODES: ReadonlySet<CimdFindingCode> = new Set<CimdFindingCode>([
  'fetch_address_not_public',
  'fetch_timeout',
  'fetch_network',
  'fetch_busy',
  'http_unavailable',
]);

/** The {@link CimdVerdict} of `findings`. */
export function cimdVerdict(findings: readonly CimdFinding[]): CimdVerdict {
  const errors = findings.filter((finding) => finding.severity === 'error');
  if (errors.length === 0) return 'accepted';
  return errors.some((finding) => TRANSIENT_CODES.has(finding.code))
    ? 'unavailable'
    : 'refused';
}

/** Whether authorization answers `503` for a finding, not `invalid_client` (CIMD -03 §6.1). */
export function isTransientCimdFinding(finding: CimdFinding): boolean {
  return TRANSIENT_CODES.has(finding.code);
}

function finding(
  code: CimdFindingCode,
  severity: CimdFindingSeverity,
  field: string | null,
  message: string,
  hint: string,
  reason: string
): CimdRuleFinding {
  return { code, severity, field, message, hint, reason };
}

// --- The URL ---------------------------------------------------------------

const URL_FINDINGS: Readonly<
  Record<CimdClientIdProblem, readonly [CimdFindingCode, string, string]>
> = {
  too_long: [
    'url_too_long',
    `The URL is longer than ${CIMD_CLIENT_ID_MAX_LENGTH} characters.`,
    `Use a shorter URL: QAuth takes a client_id of at most ${CIMD_CLIENT_ID_MAX_LENGTH} characters.`,
  ],
  characters: [
    'url_characters',
    'The URL holds a space or a character outside printable ASCII.',
    'Percent-encode the character, and write an internationalised host name in its xn-- form.',
  ],
  unparseable: [
    'url_unparseable',
    'The URL is not an absolute URL.',
    'Give the full https URL of the document, such as https://app.example.com/oauth/client.json.',
  ],
  not_https: [
    'url_not_https',
    'The URL does not use https.',
    'Serve the document over https: QAuth fetches a client metadata document over no other scheme.',
  ],
  not_normal_form: [
    'url_not_normal_form',
    'The URL is not written the way it is fetched: a URL parser would rewrite it.',
    'Write a lower-case scheme and host, leave out the default port :443 and any . or .. segment, and percent-encode what a URL parser would encode. QAuth compares client_id with the URL as a string and never normalises it.',
  ],
  userinfo: [
    'url_userinfo',
    'The URL carries a user name or a password.',
    'Remove the user name and the password from the URL.',
  ],
  no_path: [
    'url_no_path',
    'The URL has no path.',
    'Serve the document at a path, such as /oauth/client.json: a bare origin is not a client_id.',
  ],
  fragment: [
    'url_fragment',
    'The URL carries a fragment.',
    'Remove the fragment, an empty # included.',
  ],
};

/**
 * The finding of a URL that is not a CIMD `client_id` (CIMD -03 §3), or none.
 * Authorization treats such a `client_id` as an unknown client, so nothing is
 * fetched.
 */
export function cimdUrlFindings(url: string): CimdRuleFinding[] {
  const problem = cimdClientIdProblem(url);
  if (problem === undefined) return [];
  const [code, message, hint] = URL_FINDINGS[problem];
  return [finding(code, 'error', 'url', message, hint, 'invalid_client')];
}

// --- The realm's policy ----------------------------------------------------

/** The finding of a realm that switched CIMD off (#534). */
export function cimdDisabledFinding(): CimdRuleFinding {
  return finding(
    'cimd_disabled',
    'error',
    null,
    'This realm takes no URL as a client_id: its client registration policy switches CIMD off.',
    "Ask the realm's administrator to switch CIMD on, or register the client another way.",
    'invalid_client'
  );
}

/**
 * The finding of a URL that names a party the realm trusts or is (CIMD -03
 * §10.1, #1178): the realm's issuer, an ID-JAG issuer the deployment trusts or
 * a protected resource registered in the realm.
 */
export function cimdReservedClientIdFinding(): CimdRuleFinding {
  return finding(
    'client_id_reserved',
    'error',
    'url',
    'The URL is the identifier of a party this realm trusts: its own issuer, an ID-JAG issuer it trusts, or a protected resource registered in it.',
    'Serve the document at a URL of its own, apart from every issuer and resource identifier.',
    'cimd_client_id_confusable'
  );
}

/**
 * The finding of a host the realm's trust policy refuses (#534, #696), or
 * none. Authorization fetches nothing for such a host.
 */
export function cimdTrustPolicyFindings(
  host: string,
  policy: CimdTrustPolicy
): CimdRuleFinding[] {
  const refusal = cimdHostRefusal(host, policy);
  if (refusal === 'denied') {
    return [
      finding(
        'host_denied',
        'error',
        'url',
        "The realm's CIMD policy denies this host.",
        "Serve the document from another host, or ask the realm's administrator why the host is denied.",
        'client_id host is on the CIMD denylist'
      ),
    ];
  }
  if (refusal === 'not_trusted') {
    return [
      finding(
        'host_not_trusted',
        'error',
        'url',
        'This realm takes CIMD clients only from the hosts on its allow list, and this host is not on it.',
        "Ask the realm's administrator to add the host to the allow list, or serve the document from a host on it.",
        'client_id host is not in the CIMD trust allowlist'
      ),
    ];
  }
  return [];
}

// --- The fetch -------------------------------------------------------------

/**
 * Why the document could not be read: the fetch of the egress client (or of
 * the CLI) refused or failed, or the answer was no JSON document.
 *
 * - `address`: the host is, or resolves to, an address that is not public;
 * - `redirect`: the URL answered a redirect, which is never followed;
 * - `refused`: another check of the fetch refused the URL;
 * - `size`: the answer is larger than `maxBytes`;
 * - `timeout`, `network`, `busy`: the fetch failed for a reason that may pass;
 * - `status`: an answer other than `200`;
 * - `not_json`: an answer that is not JSON.
 */
export type CimdFetchProblem =
  | {
      readonly kind:
        | 'address'
        | 'redirect'
        | 'refused'
        | 'timeout'
        | 'network'
        | 'busy';
    }
  | { readonly kind: 'size'; readonly maxBytes: number }
  | { readonly kind: 'status'; readonly status: number }
  | { readonly kind: 'not_json' };

/** The finding of a fetch that did not give QAuth a JSON document. */
export function cimdFetchFinding(problem: CimdFetchProblem): CimdRuleFinding {
  switch (problem.kind) {
    case 'address':
      return finding(
        'fetch_address_not_public',
        'error',
        'url',
        "The host is, or resolves to, an address that is not public: a private, loopback, link-local or otherwise reserved one. QAuth never fetches a client's metadata document from such an address, not even for a development client.",
        'Serve the document from a host with a public address.',
        'CIMD fetch blocked: the host has an address that is not public'
      );
    case 'redirect':
      return finding(
        'fetch_redirect',
        'error',
        'url',
        "The URL answered with a redirect, and QAuth follows none when it fetches a client's metadata document.",
        'Serve the document at the URL itself, with a 200 answer.',
        'CIMD fetch blocked: a redirect'
      );
    case 'refused':
      return finding(
        'fetch_refused',
        'error',
        'url',
        'QAuth refused to fetch the URL.',
        'Give an https URL without a user name or a password.',
        'CIMD fetch blocked'
      );
    case 'size':
      return finding(
        'document_too_large',
        'error',
        null,
        `The document is larger than ${problem.maxBytes} bytes, the most QAuth reads.`,
        'Make the document smaller: leave out the members QAuth does not read, or publish the keys at a jwks_uri.',
        'CIMD document fetch failed: size'
      );
    case 'timeout':
      return finding(
        'fetch_timeout',
        'error',
        null,
        'QAuth could not read the document in time.',
        'Make sure the host answers quickly, then try again.',
        'CIMD document fetch failed: timeout'
      );
    case 'network':
      return finding(
        'fetch_network',
        'error',
        null,
        'QAuth could not reach the host: its name did not resolve, or the connection or the TLS handshake failed.',
        'Check the host name, its DNS records and its TLS certificate, then try again.',
        'CIMD document fetch failed: network'
      );
    case 'busy':
      return finding(
        'fetch_busy',
        'error',
        null,
        'QAuth had no room to fetch the document now.',
        'Try again in a moment.',
        'CIMD document fetch failed: busy'
      );
    case 'status':
      return problem.status === 429 ||
        (problem.status >= 500 && problem.status <= 599)
        ? finding(
            'http_unavailable',
            'error',
            null,
            `The URL answered HTTP ${problem.status}, an answer that may pass.`,
            'Check the server that hosts the document, then try again.',
            `CIMD document fetch returned ${problem.status}`
          )
        : finding(
            'http_status',
            'error',
            null,
            `The URL answered HTTP ${problem.status}, not 200.`,
            'Serve the document at the URL with a 200 answer.',
            `CIMD document fetch returned ${problem.status}`
          );
    case 'not_json':
      return finding(
        'document_not_json',
        'error',
        null,
        'The answer is not JSON.',
        'Serve the document as a JSON object.',
        'CIMD document is not valid JSON'
      );
  }
}

// --- The document ----------------------------------------------------------

/** Options of the document rules. */
export interface CimdDocumentRuleOptions {
  /**
   * The bare redirect URI schemes the deployment lists
   * (`REDIRECT_URI_CUSTOM_SCHEMES`, #774), without any it may never list. The
   * CLI, with no server to ask, passes none.
   */
  readonly allowedRedirectSchemes: readonly string[];
}

/** What a document makes of its client: the values authorization materialises. */
export interface CimdClientShape {
  readonly grantTypes: CimdGrantType[];
  readonly responseTypes: 'code'[];
  readonly tokenEndpointAuthMethod: CimdAuthMethod;
  readonly redirectUris: string[];
  /** `[]` when the document names none, or any QAuth refuses (#675). */
  readonly postLogoutRedirectUris: string[];
  /** `null` when the document names none, or one of a form QAuth refuses (#624). */
  readonly backchannelLogoutUri: string | null;
}

/** The reason authorization logs for a document the schema refuses. */
const SCHEMA_REASON = 'CIMD document is missing required fields';

/** The members of the document schema, the only names a finding's `field` holds. */
const DOCUMENT_MEMBERS: ReadonlySet<string> = new Set(
  Object.keys(cimdDocumentSchema.shape)
);

/** The names a `field` path may hold inside `jwks`: the set's `keys` and the members QAuth reads. */
const JWKS_MEMBERS: ReadonlySet<string> = new Set([
  'keys',
  'kty',
  'kid',
  'alg',
  'use',
  'key_ops',
  'crv',
  'x',
  'y',
  'n',
  'e',
]);

/** The members a document must have. */
const REQUIRED_MEMBERS: Readonly<Record<string, string>> = {
  client_id: "Add client_id, equal to the document's URL.",
  client_name:
    'Add client_name, the name people see when they are asked to consent.',
  redirect_uris:
    'Add redirect_uris, the URIs QAuth may send the authorization response to.',
};

/**
 * The members the schema reads as absent when their value is not one it takes
 * (`.catch(undefined)`): they are newer than the documents already served, so
 * a bad value costs the client the member, not the document.
 */
const TOLERATED_MEMBERS: Readonly<Record<string, string>> = {
  post_logout_redirect_uris:
    'a list of at most 20 URIs of at most 2048 characters',
  backchannel_logout_uri: 'a URI of at most 2048 characters',
  backchannel_logout_session_required: 'true or false',
};

/**
 * `path` as a `field`, such as `redirect_uris[1]` or `jwks.keys[0].x`, cut
 * before the first name the schema does not know: a member the document made
 * up is never echoed.
 */
function fieldOf(path: readonly PropertyKey[]): string | null {
  let field = '';
  for (const [index, segment] of path.entries()) {
    if (typeof segment === 'number') {
      field += `[${segment}]`;
      continue;
    }
    if (typeof segment !== 'string') break;
    const known =
      index === 0 ? DOCUMENT_MEMBERS.has(segment) : JWKS_MEMBERS.has(segment);
    if (!known || (index > 0 && path[0] !== 'jwks')) break;
    field += index === 0 ? segment : `.${segment}`;
  }
  return field === '' ? null : field;
}

/** What a schema issue says is wrong, in words that quote no value. */
function issueProblem(issue: z.core.$ZodIssue): string {
  switch (issue.code) {
    case 'invalid_type':
      return `must be ${issue.expected === 'array' ? 'a list' : `${/^[aeiou]/.test(issue.expected) ? 'an' : 'a'} ${issue.expected}`}`;
    case 'too_big':
      return issue.origin === 'array'
        ? `must have at most ${String(issue.maximum)} entries`
        : `must be at most ${String(issue.maximum)} characters`;
    case 'too_small':
      return issue.origin === 'array'
        ? `must have at least ${String(issue.minimum)} ${Number(issue.minimum) === 1 ? 'entry' : 'entries'}`
        : 'must not be empty';
    default:
      return 'is not a value QAuth reads';
  }
}

/** The findings of the schema's issues: one per member and kind. */
function schemaFindings(
  raw: Readonly<Record<string, unknown>>,
  issues: readonly z.core.$ZodIssue[]
): CimdRuleFinding[] {
  const findings = new Map<string, CimdRuleFinding>();
  for (const issue of issues) {
    const field = fieldOf(issue.path);
    const top = issue.path[0];
    let result: CimdRuleFinding;
    if (
      issue.path.length === 1 &&
      typeof top === 'string' &&
      Object.hasOwn(REQUIRED_MEMBERS, top) &&
      raw[top] === undefined
    ) {
      result = finding(
        'required_field_missing',
        'error',
        top,
        `The document has no ${top}.`,
        REQUIRED_MEMBERS[top] ?? '',
        SCHEMA_REASON
      );
    } else if (issue.code === 'custom' && top === 'jwks') {
      // The key rule's own refusals: fixed text naming members of a closed
      // list (`clientJwkSetSchema`), never a value.
      result = finding(
        'jwks_key_refused',
        'error',
        field,
        issue.message,
        /private half/.test(issue.message)
          ? "Rotate the key: its private half is published. Publish only a key's public members."
          : 'Publish only public asymmetric keys, each with the members its type needs.',
        SCHEMA_REASON
      );
    } else {
      const name = field ?? 'The document';
      result = finding(
        'field_invalid',
        'error',
        field,
        `${name} ${issueProblem(issue)}.`,
        `Give ${field ?? 'the member'} a value of the type and length QAuth reads, or leave it out if it is optional.`,
        SCHEMA_REASON
      );
    }
    // Keyed by the message too: one member may draw distinct refusals (an
    // `oct` key that publishes `k` is both symmetric and a published private
    // half), and each keeps its own fix.
    findings.set(
      `${result.code}:${result.field ?? ''}:${result.message}`,
      result
    );
  }
  return [...findings.values()];
}

/** The `client_id_mismatch` finding (CIMD -03 §6.1). */
function clientIdMismatchFinding(): CimdRuleFinding {
  return finding(
    'client_id_mismatch',
    'error',
    'client_id',
    'client_id in the document is not, byte for byte, the URL it was fetched from.',
    "Set client_id to exactly the document's URL. While they differ, QAuth refuses the client and revokes its refresh tokens.",
    'CIMD client_id does not match the document URL'
  );
}

/** The findings of a document QAuth fetched from `url`, and the document it reads, if it reads one. */
export interface CimdDocumentFindings {
  readonly findings: CimdRuleFinding[];
  /**
   * The document as the schema reads it, when the schema takes it: unknown
   * members dropped, and a tolerated member whose value it refuses read as
   * absent. Present even when a later rule refused it.
   */
  readonly document?: CimdDocument;
}

/**
 * Every finding of the JSON value `json` QAuth fetched from `url`: the
 * document's shape, its `client_id` against the URL, and then
 * {@link cimdClientFindings}. The order is the authorization path's: a
 * `client_id_mismatch` comes first, then the schema's findings, then the
 * client's.
 */
export function cimdDocumentFindings(
  url: string,
  json: unknown,
  options: CimdDocumentRuleOptions
): CimdDocumentFindings {
  if (typeof json !== 'object' || json === null || Array.isArray(json)) {
    return {
      findings: [
        finding(
          'document_not_object',
          'error',
          null,
          'The document is not a JSON object.',
          'Serve the document as a JSON object.',
          SCHEMA_REASON
        ),
      ],
    };
  }
  const raw = json as Readonly<Record<string, unknown>>;
  const parsed = cimdDocumentSchema.safeParse(raw);
  if (!parsed.success) {
    // A document that names another `client_id` is a mismatch, whatever else
    // is wrong with it: the client's refresh tokens are revoked for it.
    const named = raw['client_id'];
    const mismatch =
      typeof named === 'string' && named !== url
        ? [clientIdMismatchFinding()]
        : [];
    return {
      findings: [...mismatch, ...schemaFindings(raw, parsed.error.issues)],
    };
  }

  const document = parsed.data;
  const findings: CimdRuleFinding[] = [];
  if (document.client_id !== url) findings.push(clientIdMismatchFinding());
  for (const [member, expected] of Object.entries(TOLERATED_MEMBERS)) {
    if (
      raw[member] !== undefined &&
      document[member as keyof CimdDocument] === undefined
    ) {
      findings.push(
        finding(
          'field_ignored',
          'warning',
          member,
          `${member} is not ${expected}, so QAuth ignores it.`,
          `Correct ${member}, or leave it out.`,
          'ignored'
        )
      );
    }
  }
  findings.push(...cimdClientFindings(document, options).findings);
  return { findings, document };
}

const REDIRECT_URI_FINDINGS: Readonly<
  Record<RedirectUriRule, readonly [CimdFindingCode, string, string]>
> = {
  line_break: [
    'redirect_uri_line_break',
    'The redirect URI holds a tab or a line break.',
    'Remove the tab or the line break.',
  ],
  characters: [
    'redirect_uri_characters',
    'The redirect URI holds a space or a character outside printable ASCII.',
    'Percent-encode the character, and write an internationalised host name in its xn-- form.',
  ],
  unparseable: [
    'redirect_uri_unparseable',
    'The redirect URI is not an absolute URI.',
    'Write the whole URI, its scheme included.',
  ],
  fragment: [
    'redirect_uri_fragment',
    'The redirect URI carries a fragment.',
    'Remove the fragment (RFC 6749 §3.1.2).',
  ],
  target: [
    'redirect_uri_target',
    'The redirect URI names no host QAuth can show people: no DNS name of valid labels, IPv4 address or loopback address, or a scheme longer than 64 characters.',
    'Use a DNS host name, an IPv4 address or a loopback address, and a scheme of at most 64 characters.',
  ],
  http_not_loopback: [
    'redirect_uri_http_not_loopback',
    'The redirect URI uses plain http to a host that is not a loopback address.',
    'Use https, or plain http only to 127.0.0.1, [::1] or localhost (RFC 8252 §7.3).',
  ],
  scheme: [
    'redirect_uri_scheme',
    'The redirect URI uses a scheme QAuth sends no authorization response to.',
    'Use https, http to a loopback host, or a private-use scheme such as com.example.app: (RFC 8252 §7.1). A scheme without a period works only when the deployment lists it in REDIRECT_URI_CUSTOM_SCHEMES.',
  ],
  response_parameter: [
    'redirect_uri_response_parameter',
    "The redirect URI's query carries a parameter of the authorization response: code, state, iss, error, error_description or error_uri.",
    'Remove that parameter from the query (OAuth 2.1 §2.3).',
  ],
};

/**
 * The rules authorization applies to a document the schema took (the
 * materialisation of its client), as findings, and the client's shape when no
 * finding is an error. Errors come in the order authorization checks: the
 * grant types, the response types, the redirect URIs, `jwks` against
 * `jwks_uri`, the authentication method, and the token-exchange grant.
 */
export function cimdClientFindings(
  doc: CimdDocument,
  options: CimdDocumentRuleOptions
): { findings: CimdRuleFinding[]; client?: CimdClientShape } {
  const findings: CimdRuleFinding[] = [];

  // RFC 7591 §2 tolerance: a document describes the client across every
  // authorization server it talks to, so a value QAuth does not implement is
  // ignored; a list with nothing QAuth implements is refused.
  const declaredGrants = doc.grant_types ?? [];
  const supportedGrants = declaredGrants.filter(isSupportedCimdGrantType);
  declaredGrants.forEach((grant, index) => {
    if (isSupportedCimdGrantType(grant)) return;
    findings.push(
      finding(
        'grant_type_ignored',
        'info',
        `grant_types[${index}]`,
        'QAuth does not support this grant type for a CIMD client, and ignores it.',
        'Nothing to fix when another authorization server uses it.',
        'ignored'
      )
    );
  });
  if (declaredGrants.length > 0 && supportedGrants.length === 0) {
    findings.push(
      finding(
        'grant_types_unsupported',
        'error',
        'grant_types',
        'grant_types names no grant type QAuth supports for a CIMD client.',
        'List authorization_code (and refresh_token), or leave grant_types out.',
        'CIMD document declares no supported grant types'
      )
    );
  }
  const defaultedGrants: CimdGrantType[] =
    supportedGrants.length > 0
      ? supportedGrants
      : ['authorization_code', 'refresh_token'];

  const declaredResponses = doc.response_types ?? [];
  declaredResponses.forEach((type, index) => {
    if (type === 'code') return;
    findings.push(
      finding(
        'response_type_ignored',
        'info',
        `response_types[${index}]`,
        'QAuth answers only the code response type, and ignores this one.',
        'Nothing to fix when another authorization server uses it.',
        'ignored'
      )
    );
  });
  const supportedResponses = declaredResponses.filter(
    (value): value is 'code' => value === 'code'
  );
  if (declaredResponses.length > 0 && supportedResponses.length === 0) {
    findings.push(
      finding(
        'response_types_unsupported',
        'error',
        'response_types',
        'response_types names no response type QAuth supports.',
        'List code, or leave response_types out.',
        'CIMD document declares no supported response types'
      )
    );
  }

  // The redirect URIs clear the bar of every other source of registered URIs
  // (ANT-2026-D0XJAT8S): one URI registration would refuse makes the whole
  // document unusable (the maintainer's decision of 2026-10-19).
  doc.redirect_uris.forEach((uri, index) => {
    const problem = redirectUriProblem(uri, options.allowedRedirectSchemes, {
      authorizationResponse: true,
    });
    if (problem === undefined) return;
    const [code, message, hint] = REDIRECT_URI_FINDINGS[problem.rule];
    findings.push(
      finding(
        code,
        'error',
        `redirect_uris[${index}]`,
        message,
        hint,
        `CIMD document refused: invalid_redirect_uri: ${problem.description}`
      )
    );
  });

  // The same bar for where the end-session route may send the browser (#675),
  // short of refusing the document: one entry it refuses costs the client the
  // whole list.
  let postLogoutRedirectUris = [...(doc.post_logout_redirect_uris ?? [])];
  for (const [index, uri] of postLogoutRedirectUris.entries()) {
    const problem = redirectUriProblem(uri, options.allowedRedirectSchemes, {
      authorizationResponse: false,
    });
    if (problem === undefined) continue;
    const [, message] = REDIRECT_URI_FINDINGS[problem.rule];
    findings.push(
      finding(
        'post_logout_redirect_uris_ignored',
        'warning',
        `post_logout_redirect_uris[${index}]`,
        `${message.replace('The redirect URI', 'This post-logout redirect URI')} So QAuth ignores every post_logout_redirect_uris entry, and never redirects after a logout.`,
        'Make every entry a URI that could be a redirect URI.',
        'ignored'
      )
    );
    postLogoutRedirectUris = [];
    break;
  }

  // Back-Channel Logout 1.0 §2.2 (#624): a URI of a form QAuth refuses costs
  // the client its logout tokens, not the document.
  let backchannelLogoutUri: string | null = null;
  if (doc.backchannel_logout_uri !== undefined) {
    const problem = backchannelLogoutUriProblem(doc.backchannel_logout_uri);
    if (problem === undefined) {
      backchannelLogoutUri = doc.backchannel_logout_uri;
    } else {
      findings.push(
        backchannelLogoutUriIgnoredFinding(`backchannel_logout_uri ${problem}.`)
      );
    }
  }

  if (doc.scope !== undefined) {
    findings.push(
      finding(
        'scope_ignored',
        'info',
        'scope',
        "QAuth grants a CIMD client no scope from its document: the realm's operator grants them.",
        'Nothing to fix. Ask the operator for the scopes the client needs.',
        'ignored'
      )
    );
  }

  // RFC 7591 §2: both key forms at once leaves it ambiguous which is
  // authoritative.
  if (doc.jwks !== undefined && doc.jwks_uri !== undefined) {
    findings.push(
      finding(
        'jwks_and_jwks_uri',
        'error',
        'jwks',
        'The document has both jwks and jwks_uri.',
        'Keep one of them (RFC 7591 §2).',
        'CIMD document: jwks and jwks_uri are mutually exclusive (RFC 7591 §2)'
      )
    );
  }

  const method = cimdAuthMethodFindings(doc);
  findings.push(...method.findings);

  const errorsSoFar = findings.some((entry) => entry.severity === 'error');
  if (method.method === undefined) return { findings };

  // RFC 8693 token exchange needs a confidential client: a public CIMD client
  // could never use it, so it is dropped, and a document left with nothing is
  // refused (#381).
  const usesPrivateKeyJwt = method.method === 'private_key_jwt';
  const grantTypes = usesPrivateKeyJwt
    ? defaultedGrants
    : defaultedGrants.filter(
        (grant) => grant !== CIMD_TOKEN_EXCHANGE_GRANT_TYPE
      );
  if (!usesPrivateKeyJwt) {
    declaredGrants.forEach((grant, index) => {
      if (grant !== CIMD_TOKEN_EXCHANGE_GRANT_TYPE) return;
      findings.push(
        finding(
          'token_exchange_ignored',
          'warning',
          `grant_types[${index}]`,
          'Token exchange needs a confidential client, and this client is public, so QAuth ignores the grant.',
          'Offer private_key_jwt with a key set when the client exchanges tokens.',
          'ignored'
        )
      );
    });
  }
  if (grantTypes.length === 0) {
    findings.push(
      finding(
        'token_exchange_only',
        'error',
        'grant_types',
        'The only grant type left is token exchange, which needs a confidential client.',
        'Add authorization_code, or offer private_key_jwt with a key set.',
        'CIMD document declares only the token-exchange grant, which requires a confidential client'
      )
    );
  }
  if (
    !usesPrivateKeyJwt &&
    (doc.jwks !== undefined || doc.jwks_uri !== undefined)
  ) {
    findings.push(
      finding(
        'jwks_ignored',
        'warning',
        doc.jwks !== undefined ? 'jwks' : 'jwks_uri',
        'The document publishes keys but offers no private_key_jwt, so QAuth ignores the keys and the client is public.',
        'Add private_key_jwt to token_endpoint_auth_methods_supported, or remove the keys.',
        'ignored'
      )
    );
  }

  if (errorsSoFar || grantTypes.length === 0) return { findings };
  return {
    findings,
    client: {
      grantTypes,
      responseTypes:
        supportedResponses.length > 0 ? supportedResponses : ['code'],
      tokenEndpointAuthMethod: method.method,
      redirectUris: [...doc.redirect_uris],
      postLogoutRedirectUris,
      backchannelLogoutUri,
    },
  };
}

/** The finding of a `backchannel_logout_uri` QAuth ignores, `message` saying why. */
export function backchannelLogoutUriIgnoredFinding(
  message: string
): CimdRuleFinding {
  return finding(
    'backchannel_logout_uri_ignored',
    'warning',
    'backchannel_logout_uri',
    `${message} So QAuth ignores it, and sends the client no logout token.`,
    'Use an https URI on a host with a public address, without a fragment, a user name or a password.',
    'ignored'
  );
}

/** Whether `value` is an absolute `https` URL, the only kind the egress client fetches. */
function isHttpsUrl(value: string): boolean {
  return URL.canParse(value) && new URL(value).protocol === 'https:';
}

/**
 * The token endpoint authentication method of the client a document describes
 * (CIMD -03 §5, #1178), with its findings.
 *
 * - The methods are `token_endpoint_auth_methods_supported` when the document
 *   has it (RP Metadata Choices 1.0 §2), else the singular
 *   `token_endpoint_auth_method`, else `none`: never RFC 7591's
 *   `client_secret_basic` default.
 * - When both are present, the singular value must be one of the list.
 * - QAuth picks `private_key_jwt` when the client offers it, and the document
 *   must then publish `jwks` or an https `jwks_uri`. Otherwise `none`.
 * - A document that leaves QAuth no method it supports is refused.
 *
 * `method` is absent when a finding is an error.
 */
export function cimdAuthMethodFindings(
  doc: Pick<
    CimdDocument,
    | 'token_endpoint_auth_methods_supported'
    | 'token_endpoint_auth_method'
    | 'jwks'
    | 'jwks_uri'
  >
): { findings: CimdRuleFinding[]; method?: CimdAuthMethod } {
  const supported = doc.token_endpoint_auth_methods_supported;
  const single = doc.token_endpoint_auth_method;
  if (
    supported !== undefined &&
    single !== undefined &&
    !supported.includes(single)
  ) {
    return {
      findings: [
        finding(
          'auth_method_not_listed',
          'error',
          'token_endpoint_auth_method',
          'token_endpoint_auth_method is not one of token_endpoint_auth_methods_supported.',
          'Make it one of the list, or leave it out: QAuth reads the list.',
          'CIMD document refused: token_endpoint_auth_method is not one of token_endpoint_auth_methods_supported'
        ),
      ],
    };
  }
  const listField =
    supported !== undefined
      ? 'token_endpoint_auth_methods_supported'
      : 'token_endpoint_auth_method';
  const declared: readonly string[] =
    supported ?? (single === undefined ? ['none'] : [single]);
  let method: CimdAuthMethod | undefined;
  if (declared.includes('private_key_jwt')) {
    // -03 §5: the key the assertion is verified with comes from the document;
    // the egress client fetches https only.
    if (
      doc.jwks === undefined &&
      (doc.jwks_uri === undefined || !isHttpsUrl(doc.jwks_uri))
    ) {
      return {
        findings: [
          finding(
            'private_key_jwt_without_keys',
            'error',
            doc.jwks_uri === undefined ? 'jwks' : 'jwks_uri',
            'The document offers private_key_jwt but publishes no jwks and no https jwks_uri.',
            "Publish the client's public keys in jwks or at an https jwks_uri, or stop offering private_key_jwt.",
            'CIMD document refused: private_key_jwt without jwks or an https jwks_uri'
          ),
        ],
      };
    }
    method = 'private_key_jwt';
  } else if (declared.includes('none')) {
    method = 'none';
  } else {
    return {
      findings: [
        finding(
          'auth_method_unsupported',
          'error',
          listField,
          'The document offers no client authentication method QAuth supports for a CIMD client.',
          'Offer none (a public client, with PKCE) or private_key_jwt. A method built on a shared secret cannot work: a CIMD client never registered one.',
          'CIMD document refused: no token endpoint authentication method QAuth supports'
        ),
      ],
    };
  }
  const findings: CimdRuleFinding[] = [];
  if (supported !== undefined) {
    supported.forEach((value, index) => {
      if (
        value === method ||
        (value === 'none' && method === 'private_key_jwt')
      )
        return;
      findings.push(
        finding(
          'auth_method_ignored',
          'info',
          `token_endpoint_auth_methods_supported[${index}]`,
          'QAuth does not use this authentication method for a CIMD client, and ignores it.',
          'Nothing to fix when another authorization server uses it.',
          'ignored'
        )
      );
    });
  }
  return { findings, method };
}
