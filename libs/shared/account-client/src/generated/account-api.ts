/**
 * The typed client of the QAuth Account API v1-rc.1, generated from
 * `apps/docs-site/public/account/v1-rc.1/openapi.json` by
 * `pnpm exec nx run shared-account-client:generate`. Do not edit it by
 * hand: the tests fail while it differs from what the generator writes.
 */

import {
  type AccountClientOptions,
  type CallInit,
  callOperation,
  checkBaseUrl,
} from '../lib/runtime';

/** The version label of the document this client was generated from. */
export const ACCOUNT_API_VERSION = 'v1-rc.1';

/** An RFC 9457 problem details document with a stable `code` and a `trace_id`, and no prose: no `detail`, no `instance`, and field errors as reason codes. */
export interface Problem {
  /** RFC 9457 §3.1.1: `https://docs.qauth.dev/reference/problem-types/#` followed by the type’s slug. Not for branching. */
  type: string;
  /** The problem type’s title (RFC 9457 §3.1.3), the same in every document with this code. Not for branching, and not for a screen. */
  title: string;
  /** The HTTP status, repeated. */
  status: number;
  /** The error. Each error response of an operation lists the codes it may carry (`x-qauth-problem-codes`). A console shows its own text for it, and treats a code it does not know by its HTTP status: a minor release may add codes (ADR-019 Decision 7). */
  code:
    | 'bad_request'
    | 'validation_error'
    | 'invalid_cursor'
    | 'invalid_current_password'
    | 'invalid_code'
    | 'unauthorized'
    | 'access_token_expired'
    | 'invalid_access_token'
    | 'invalid_dpop_proof'
    | 'insufficient_user_authentication'
    | 'forbidden'
    | 'approval_required'
    | 'account_not_verified'
    | 'delegated_token_refused'
    | 'disabled_by_realm'
    | 'not_found'
    | 'conflict'
    | 'last_credential'
    | 'second_factor_required'
    | 'passkey_required'
    | 'precondition_failed'
    | 'content_too_large'
    | 'unsupported_media_type'
    | 'misdirected_request'
    | 'unprocessable_content'
    | 'weak_password'
    | 'precondition_required'
    | 'too_many_requests'
    | 'internal_error'
    | 'service_unavailable'
    | (string & {});
  /** The id the server logged the request under. A console shows it, so an operator can find the failure. */
  trace_id: string;
  /** With `validation_error` and `unprocessable_content`: each refused field and why. */
  errors?: FieldError[];
  /** With `weak_password`: why the new password was refused. */
  reasons?: Array<
    | 'too_short'
    | 'too_long'
    | 'blocklisted'
    | 'too_weak'
    | 'breached'
    | (string & {})
  >;
  /** With `insufficient_user_authentication`: the `max_age` of the challenge (RFC 9470 §3), in seconds. Send the person to the authorization endpoint with it, then repeat the call. */
  max_age?: number;
  /** Never sent: no prose. */
  detail?: never;
  /** Never sent. */
  instance?: never;
}

/** One refused field. */
export interface FieldError {
  /** An RFC 6901 JSON Pointer into the request body, or `/<name>` for a query or path parameter. */
  pointer: string;
  /** Why the field was refused. A console shows its own text, or the message the realm’s profile schema gives the field’s validator. */
  reason:
    | 'required'
    | 'unknown'
    | 'read_only'
    | 'too_short'
    | 'too_long'
    | 'invalid_format'
    | 'not_allowed'
    | (string & {});
}

/** The person’s profile. */
export interface Profile {
  /** The fields the realm’s profile schema lets the person read, in its order. Never an identifier, the contact address or a claim the server sets itself (`sub`, `email`, `email_verified` and the others of ADR-020 fork E). */
  fields: ProfileField[];
  /** The groups the person belongs to, by name, read only: the first 200 of them. The `ETag` covers the fields alone, so a group an admin adds makes no pending change stale. */
  groups: Group[];
}

/** One field of the realm’s user profile schema, with the person’s value. Which fields exist, their types, rules and who may edit them are the realm’s (ADR-020, fork E); the contract shows them as a generic list. */
export interface ProfileField {
  /** The field’s name in the realm’s profile schema, such as `givenName`. */
  name: string;
  /** The field’s label, from the realm’s profile schema. */
  label: string;
  /** The field’s help text, from the realm’s profile schema. */
  help?: string;
  /** How the console asks for the value: free of markup in one line (`text`), an RFC 3339 full date (`date`), or one of `options` (`choice`). A console shows a type it does not know as read-only text. */
  type: 'text' | 'date' | 'choice' | (string & {});
  /** Whether the realm requires a value. */
  required: boolean;
  /** Whether the person may change it. A field only an admin edits, or one the server verified, is not. */
  editable: boolean;
  /** Whether the server verified the value, such as from a wallet’s credential. The value is then the verified one, whoever else gave the field another. */
  verified?: boolean;
  /** For `text`: the shortest value the field accepts, when the realm sets one. */
  minLength?: number;
  /** The longest value the field accepts. */
  maxLength: number;
  /** For `text`: the form the value takes, when the realm asks for one: a mail address (`email`) or a web address that starts with `http://` or `https://` (`url`). Such a value is an attribute like any other: a mail address here is never one the account signs in with, nor one the server verified. */
  format?: 'email' | 'url' | (string & {});
  /** For `date`: the earliest day the field accepts, when the realm sets one. */
  min?: string;
  /** For `date`: the latest day the field accepts, when the realm sets one. */
  max?: string;
  /** For `choice`: the values the field accepts. */
  options?: Array<{
    /** The value stored when the person picks it. */
    value: string;
    /** The option’s label. */
    label: string;
  }>;
  /** The value, or `null` when the field is empty. */
  value: string | null;
}

/** A group the person belongs to. Read only: an admin assigns groups. */
export interface Group {
  /** The group’s id. */
  id: string;
  /** The group’s name, as the realm’s admins set it. */
  name: string;
}

/** A JSON Merge Patch (RFC 7396) of the profile’s values. */
export interface ProfilePatch {
  /** New values by field name. `null` empties a field. A field the person may not edit, or one the schema does not hold, is refused with `unprocessable_content`. */
  fields?: {
    [key: string]: string | null;
  };
}

/** Every way the person can sign in, at a glance. */
export interface SignInMethods {
  password: {
    /** Whether the account has a password. A passkey-only account has none. */
    set: boolean;
    /** When it was last set; `null` without one, and for a password set before the server recorded the time. */
    changedAt: string | null;
    /** The fewest characters a new password may have, counted as Unicode code points after NFC normalisation: the realm’s password policy, which a change applies. A client shows it beside the new password. */
    minLength: number;
    /** The longest a new password may be, counted in UTF-16 code units (as JavaScript’s `length` and an HTML `maxlength` count): a character outside the Basic Multilingual Plane, such as an emoji, counts as two. */
    maxLength: number;
  };
  passkeys: {
    /** How many passkeys are bound. */
    count: number;
    /** Whether the realm offers passkeys: a person can add one, through the authorization endpoint’s `qauth_action=setup_passkey`. Without it a client offers none to add. */
    available: boolean;
  };
  totp: {
    /** Whether an authenticator app (TOTP) is bound. */
    enabled: boolean;
  };
  recoveryCodes: {
    /** How many unused recovery codes are left. */
    remaining: number;
  };
  linkedAccounts: {
    /** How many upstream accounts and wallets are linked. The upstream accounts are listed under Linked accounts, the wallets under Wallets. */
    count: number;
    /** The upstream identity providers the realm offers at sign-in, in its order. A person links an account at one through the authorization endpoint’s `qauth_link=<provider>`; an account holds at most one of each provider. */
    providers: LinkableProvider[];
  };
  wallets: {
    /** How many of the linked accounts are wallets. */
    count: number;
    /** Whether the realm offers wallet sign-in: a person can link a wallet, through the authorization endpoint’s `qauth_action=link_wallet`. Without it a client shows nothing about wallets. */
    available: boolean;
  };
  /** Whether the account has a contact address. Without one, security notices go only to the security log. */
  hasContactAddress: boolean;
  /** The `amr` value a fresh authentication must hold: the account’s strongest bound factor. `pop` with a passkey bound, else `otp` with TOTP, else `pwd` (ADR-017 Decision 8). */
  freshAuthenticationFactor: 'pop' | 'otp' | 'pwd';
}

/** A password change. */
export interface PasswordChangeRequest {
  /** The password the account has now. */
  currentPassword: string;
  /** The new password. The realm’s password policy and breach list apply. */
  newPassword: string;
}

/** A bound passkey. */
export interface Passkey {
  /** The passkey’s id: QAuth’s own, never the WebAuthn credential id. */
  id: string;
  /** The name the person gave it. */
  nickname: string;
  /** The authenticator’s maker, from its AAGUID and the server’s list. Absent when unknown. */
  provider?: string;
  /** Whether the passkey syncs to other devices (the WebAuthn backup state). */
  backedUp: boolean;
  /** When it was added. */
  createdAt: string;
  /** When it last signed in; `null` if never. */
  lastUsedAt: string | null;
}

/** A page of the account’s passkeys, newest first. */
export interface PasskeyPage {
  /** This page’s items, at most `limit`. */
  items: Passkey[];
  /** The cursor of the next page; `null` on the last page. */
  nextCursor: string | null;
}

/** A JSON Merge Patch (RFC 7396) of a passkey: its name. */
export interface PasskeyPatch {
  /** The new name. */
  nickname?: string;
}

/** A started authenticator-app enrolment. Nothing is bound until it is confirmed with a first code. */
export interface TotpEnrollment {
  /** The shared secret, base32 (RFC 4648 §6) without padding: 160 bits. Shown once, for typing by hand; never sent again. */
  secret: string;
  /** The same secret as an `otpauth://totp/` URI with the realm as issuer, for the QR code. Shown once. */
  otpauthUri: string;
  /** Fixed (ADR-020 §3). */
  algorithm: 'SHA1';
  /** Fixed (ADR-020 §3). */
  digits: 6;
  /** Seconds per time step. Fixed (ADR-020 §3). */
  period: 30;
  /** When the enrolment lapses unless confirmed. */
  expiresAt: string;
  /** Whether confirming also needs a code mailed to the account’s address. Always `not_required`: the account decides, never a channel, so a verified account binds its first second factor after the fresh sign-in alone and no binding asks for a mailed code (ADR-017 Decision 8, amended 2026-11-08). `required` stays reserved. */
  emailCode: 'required' | 'not_required';
}

/** The confirmation of an authenticator-app enrolment. */
export interface TotpConfirmRequest {
  /** The first code the authenticator app shows. */
  code: string;
  /** A code mailed to the account’s address, when the enrolment asks for one. None does today (`emailCode: not_required`); one sent is ignored. */
  emailCode?: string;
}

/** A bound authenticator app. `recoveryCodes` is present when it was the account’s first second factor, which issues the first set. */
export interface TotpConfirmResult {
  /** When the authenticator app was bound. */
  enabledAt: string;
  recoveryCodes?: RecoveryCodeSet;
}

/** A new set of recovery codes (ADR-017 Decision 8). */
export interface RecoveryCodeSet {
  /** The ten codes. Shown once: the server keeps only their hashes. */
  codes: string[];
  /** When the set was issued. Every earlier set stopped working then. */
  issuedAt: string;
}

/** The account’s recovery codes, without the codes. */
export interface RecoveryCodeStatus {
  /** How many unused codes are left. */
  remaining: number;
  /** When the current set was issued; `null` without one. */
  issuedAt: string | null;
}

/** An upstream identity provider the realm offers at sign-in. */
export interface LinkableProvider {
  /** The provider, by its type, such as `oidc_corp`: the value `qauth_link` takes. */
  provider: string;
  /** The provider’s name as the operator set it. */
  providerName: string;
}

/** An upstream account linked to the account (#670): the person can sign in through its provider. */
export interface LinkedAccount {
  /** The linked account’s id: QAuth’s own, never the identity’s subject at the provider. */
  id: string;
  /** The upstream identity provider, by its type, such as `oidc_corp`. */
  provider: string;
  /** The provider’s name as the operator set it. Absent when the provider is no longer configured. */
  providerName?: string;
  /** What the person knows their account at the provider by: the email address, the user name or the name the provider gave when it was linked. The provider said it and nothing verified it, so it is text to show, never an identifier. Absent when the provider gave none, and for an account linked before the server kept it. */
  label?: string;
  /** When it was linked. */
  createdAt: string;
}

/** A page of the account’s linked upstream accounts, newest first. */
export interface LinkedAccountPage {
  /** This page’s items, at most `limit`. */
  items: LinkedAccount[];
  /** The cursor of the next page; `null` on the last page. */
  nextCursor: string | null;
}

/** A wallet linked to the account: the person can sign in by presenting its credential. */
export interface Wallet {
  /** The linked wallet’s id: QAuth’s own, never an identifier of the credential. */
  id: string;
  /** The type of the credential the wallet presented when it was linked, such as `urn:eudi:pid:1`. Absent when it cannot be shown as text. */
  credentialType?: string;
  /** The issuer of that credential, as the server validated it. Absent when it cannot be shown as text. */
  issuer?: string;
  /** When it was linked, or last linked again. By default an account keeps one wallet: a credential linked later takes its place, keeps its `id` and moves this time, as linking the same one again does. */
  linkedAt: string;
}

/** A page of the account’s linked wallets, newest first. */
export interface WalletPage {
  /** This page’s items, at most `limit`. */
  items: Wallet[];
  /** The cursor of the next page; `null` on the last page. */
  nextCursor: string | null;
}

/** A browser session of the account. `location` is absent when unknown. */
export interface Session {
  /** The session’s id: its record’s, never the cookie value. */
  id: string;
  /** Whether the token in this request was issued through this session (its `sid`). */
  current: boolean;
  /** When the session started. */
  createdAt: string;
  /** When it was last used. */
  lastSeenAt: string;
  device: Device;
  location?: Location;
}

/** A page of the account’s sessions, most recently used first. */
export interface SessionPage {
  /** This page’s items, at most `limit`. */
  items: Session[];
  /** The cursor of the next page; `null` on the last page. */
  nextCursor: string | null;
}

/** The device a session or an entry came from. */
export interface Device {
  /** A label from the user agent, such as `Firefox on Linux`. The device declared it. */
  label: string;
}

/** An approximate location from an offline address database. Never the address itself. */
export interface Location {
  /** The country, ISO 3166-1 alpha-2. */
  country: string;
  /** The region, when known. */
  region?: string;
  /** The city, when known. */
  city?: string;
}

/** "Sign out everywhere". */
export interface EndAllSessionsRequest {
  /** Keep the session this request’s token was issued through. Default: end it too. */
  keepCurrent?: boolean;
}

/** What happened. A closed list: a console may branch on every value. Each kind is built from QAuth events (the event types the docs page names). */
export type SecurityLogKind =
  | 'signed_in'
  | 'new_device'
  | 'second_factor_failed'
  | 'session_ended'
  | 'password_changed'
  | 'credential_added'
  | 'credential_removed'
  | 'credential_disabled'
  | 'recovery_code_used'
  | 'recovery_codes_regenerated'
  | 'recovery_codes_failed'
  | 'send_ceiling_reached'
  | 'identifier_changed'
  | 'setup_link_issued'
  | 'account_linked'
  | 'account_unlinked'
  | 'consent_granted'
  | 'consent_revoked';

/** One entry of the security log. `device`, `location` and `client` are present when the event recorded them; the raw IP address never is. */
export interface SecurityLogEntry {
  /** The entry’s id: the id of the event it was built from. */
  id: string;
  kind: SecurityLogKind;
  /** When it happened. */
  occurredAt: string;
  /** Who caused it, as CAEP 1.0 §2 names it: the person, an admin, a realm policy, or QAuth itself (a credential disabled after too many attempts). */
  initiator: 'user' | 'admin' | 'policy' | 'system';
  /** Whether it came through an act-chain token: an admin or an agent acting for the person (ADR-019 Decision 7). */
  delegated: boolean;
  device?: Device;
  location?: Location;
  client?: ClientReference;
  /** For `credential_added`, `credential_removed` and `credential_disabled`: which credential. `recovery_codes` is the set of recovery codes an admin removed (`credential_removed`). */
  credentialType?: 'password' | 'passkey' | 'totp' | 'recovery_codes';
  /** For `consent_granted`, and only when true: the app is an AI agent, and this approval started a new Authority Tree. It is what the `new_agent_grant` notice tells. */
  newAgentGrant?: boolean;
  /** Whether "this wasn’t me" may be reported on it: a sign-in not yet reported. */
  reportable: boolean;
}

/** A page of the security log, newest first. */
export interface SecurityLogPage {
  /** This page’s items, at most `limit`. */
  items: SecurityLogEntry[];
  /** The cursor of the next page; `null` on the last page. */
  nextCursor: string | null;
}

/** The app an entry concerns. */
export interface ClientReference {
  /** The app’s OAuth `client_id`. A console makes it a link only when it is an `https` URL. */
  client_id: string;
  /** The name the app declared about itself. */
  client_name?: string;
}

/** The account’s identifier and contact address. In 1.0 an identifier is an email address (ADR-017). */
export interface Addresses {
  /** The address the account signs in with; `null` for an account with none, such as a passkey-only account. */
  signInAddress: string | null;
  /** Where notices go: the sign-in address, or a contact address added to an account without one; `null` when there is none. */
  contactAddress: string | null;
  /** Whether the realm lets the person change the sign-in address (`blocked`: only an admin can). */
  signInAddressChange: 'allowed' | 'blocked';
}

/** The start of an address change. An 8-digit code goes to the new address. */
export interface AddressChangeRequest {
  /** Which address changes: the one the account signs in with, or the contact address of an account that signs in without one. */
  use: 'sign_in' | 'contact';
  /** The new address. */
  address: string;
}

/** A started address change. The answer is the same whether or not the new address belongs to another account. */
export interface AddressChange {
  /** Which address changes: the one the account signs in with, or the contact address of an account that signs in without one. */
  use: 'sign_in' | 'contact';
  /** When the mailed code lapses. */
  expiresAt: string;
}

/** The confirmation of an address change. */
export interface AddressChangeConfirmRequest {
  /** The code mailed to the new address. */
  code: string;
}

/** A connected app: an active consent the person gave. A console names the app by `client`, the verified display data; `client_name` is what the app declared about itself, never its identity (ADR-019 Decision 6). */
export interface Consent {
  /** The consent’s id. */
  id: string;
  /** The app’s OAuth `client_id`, which may be a URL (a Client ID Metadata Document client). A console makes it a link only when it is an `https` URL. */
  client_id: string;
  /** The name the app declared about itself. */
  client_name: string;
  client?: ConnectedApp;
  /** The scopes the person granted. */
  scopes: string[];
  /** When the consent was last given: a new grant to the same app moves it, and keeps its place in the list. */
  grantedAt: string;
}

/** Who the app is, by the client display rules of ADR-019 Decision 6, as the auth server’s own records say: what the server verified comes first. A console that is given none shows the app as unverified. */
export interface ConnectedApp {
  /** How the app is known, which decides what is verified: a Client ID Metadata Document client (the host of its client id URL), a client an admin registered (the domain the admin set), a federation client, or a dynamically registered or developer-portal client (nothing: a console says the app is unverified). */
  kind: 'cimd' | 'admin_registered' | 'federation' | 'unverified';
  /** For `cimd` and `admin_registered`: the verified domain, which a console shows first. A console shows an app without one as unverified. */
  verifiedDomain?: {
    /** The verified host, in ASCII (punycode) form. */
    host: string;
    /** The part of `host` a console highlights: its registrable domain. */
    registrableDomain: string;
    /** Whether `host` sits under a shared-hosting suffix, from the private section of the Public Suffix List: a console flags it. */
    sharedHosting: boolean;
  };
  /** The name the app declared about itself: length-capped and stripped. A console marks it as declared and never shows it above or instead of the verified data. */
  declaredName?: string;
  /** Whether the app is new to the realm: it registered itself, or, for an app known by its client id URL, the realm first stored it, within the last days the server is set to (30 by default). A console says so in words that are true of both: an app known by its URL did not register itself. */
  newClient: boolean;
}

/** A page of connected apps, by when each consent was first given, newest first. */
export interface ConsentPage {
  /** This page’s items, at most `limit`. */
  items: Consent[];
  /** The cursor of the next page; `null` on the last page. */
  nextCursor: string | null;
}

/** An agent the person owns (ADR-014 §13): a record a tree can root in. It is no account and no client, and it holds no credential. */
export interface Agent {
  /** The agent’s id. */
  id: string;
  /** The agent’s name in the realm. No other agent of the realm has it, and none gets it once this one is gone. */
  handle: string;
  /** Whether the handle can change no more: the agent is bound to a platform, or was. */
  handleFixed: boolean;
  /** The name people read. */
  displayName: string;
  /** What the agent does; `null` for none. */
  description: string | null;
  /** Who may see the agent’s profile: everybody, or, when `private`, nobody but its owner. */
  profileVisibility: 'public' | 'private';
  /** Whether a new Authority Tree may root in it. An agent is never deleted: it is deactivated. */
  active: boolean;
  rootCeiling: AgentRootCeiling;
  /** When it was created. */
  createdAt: string;
  /** When its owner last changed it. */
  updatedAt: string;
}

/** The most an Authority Tree that roots in the agent may ask for. What it does not name is not allowed, and the consent screen decides within it. The order of a list says nothing. As JSON it is at most 16384 bytes. */
export interface AgentRootCeiling {
  /** The scopes. */
  scopes: string[];
  /** The rights, by credential adapter. */
  rights: {
    [key: string]: {
      /** Where the agent may act. */
      locations: string[];
      /** What the agent may do there. */
      actions: string[];
    };
  };
}

/** A page of the person’s agents, newest first. */
export interface AgentPage {
  /** This page’s items, at most `limit`. */
  items: Agent[];
  /** The cursor of the next page; `null` on the last page. */
  nextCursor: string | null;
}

/** A new agent. Without a `rootCeiling` no tree can root in it, and this API raises none afterwards: a change only lowers it. */
export interface AgentCreateRequest {
  /** The agent’s name in the realm: 2 to 63 lower-case letters, digits and `-`, not starting with `-`, and nothing that reads as a UUID. */
  handle: string;
  /** The name people read. */
  displayName: string;
  /** What the agent does; `null` for none. */
  description?: string | null;
  /** Who may see the agent’s profile: everybody, or, when `private`, nobody but its owner. */
  profileVisibility?: 'public' | 'private';
  rootCeiling?: AgentRootCeiling;
}

/** A JSON Merge Patch (RFC 7396) of an agent. */
export interface AgentPatch {
  /** The new handle, until the agent is bound to a platform for the first time. The old one is free for others at once. */
  handle?: string;
  /** The name people read. */
  displayName?: string;
  /** What the agent does; `null` for none. */
  description?: string | null;
  /** Who may see the agent’s profile: everybody, or, when `private`, nobody but its owner. */
  profileVisibility?: 'public' | 'private';
  /** A lower ceiling. A list replaces the stored one, and what is left out stays. */
  rootCeiling?: {
    /** The scopes. */
    scopes?: string[];
    /** The changed rights, by credential adapter. */
    rights?: {
      [key: string]: {
        /** Where the agent may act. */
        locations?: string[];
        /** What the agent may do there. */
        actions?: string[];
      } | null;
    };
  };
}

/** What kind of agent it is: the client its tokens are issued to. `client` says who that is, and is absent once the client is deleted. */
export interface AgentType {
  /** The client’s OAuth `client_id`. A console makes it a link only when it is an `https` URL. */
  client_id: string;
  client?: ConnectedApp;
}

/** A session of an agent that acts for the person, or did: an Authority Tree (ADR-014), which starts when the person approves the agent and holds every agent that one started. */
export interface AgentSession {
  /** The session’s id: the `tree_id` of each of its tokens. It is public and grants nothing. */
  treeId: string;
  agentType: AgentType;
  /** The agent of the person the session is rooted in; `null` when its approval named none. */
  agent: {
    /** The agent’s id. */
    id: string;
    /** The agent’s name in the realm. */
    handle: string;
    /** The name people read. */
    displayName: string;
  } | null;
  /** The id the agent gave its own session, so that the person can tell which one it is; `null` when it gave none. The agent wrote it, and no rule reads it. */
  sessionRef: string | null;
  /** `live`: a token of it works, or its refresh token gets a new one. `ended`: the whole session was ended. `expired`: it ran out. */
  state: 'live' | 'expired' | 'ended';
  /** How many of its nodes hold a token that works. An ID-JAG, a token for another authorization server, has a node of its own and is not counted. */
  liveNodes: number;
  /** When it started: when its first token was issued. */
  startedAt: string;
  /** When it was ended, or when the last of its tokens expired; `null` while it is live. */
  endedAt: string | null;
  /** The refresh token that keeps the session going; `null` when it has none that works, so that it ends with its last token. */
  refreshFamily: {
    /** When the session gets no new token any more, whatever it does; `null` when nothing sets such an end, so that it goes on until it is ended or lies unused too long. */
    endsAt: string | null;
  } | null;
}

/** A page of the person’s agent sessions, the live ones first, then the newest first. */
export interface AgentSessionPage {
  /** This page’s items, at most `limit`. */
  items: AgentSession[];
  /** The cursor of the next page; `null` on the last page. */
  nextCursor: string | null;
}

/** One session, with a page of its nodes. */
export interface AgentSessionDetail {
  session: AgentSession;
  /** This page’s nodes, by depth and then by start, at most `limit`. */
  nodes: AgentNode[];
  /** How many nodes the session has, those of the other pages among them. */
  nodeCount: number;
  /** The cursor of the next page of nodes; `null` on the last page. */
  nextCursor: string | null;
}

/** A node of a session: one agent, or one process of it, which holds its tokens under a key of its own. An ID-JAG, a token for another authorization server, has a node to itself. `keyThumbprint`, `scopes` and `authorizationDetails` are for the person alone: `x-qauth-not-for-logs` says that no caller writes them to a log. */
export interface AgentNode {
  /** The node’s id. */
  nodeId: string;
  /** The node that started it; `null` for the root. Old tokens are deleted, so it may be a node the session does not list any more. */
  parentNodeId: string | null;
  agentType: AgentType;
  /** The RFC 7638 thumbprint of the DPoP key that holds its tokens; `null` when none does. */
  keyThumbprint: string | null;
  /** How many nodes are above it: 0 for the root. */
  depth: number;
  /** `live`: a token of it works. `ended`: it was ended, by itself or with a node above it. `expired`: the last of its tokens expired. The root gets a new one with the session’s refresh token. */
  state: 'live' | 'expired' | 'ended';
  /** The scopes of the newest token it was started, renewed or refreshed with. A narrower one of its own may hold less. */
  scopes: string[];
  /** What that token may do and where; empty when it names nothing. */
  authorizationDetails: AgentTaskDetail[];
  /** When it started: when its oldest token that is still kept was issued. */
  startedAt: string;
  /** When it was ended, or when the last of its tokens expired; `null` while it is live. */
  endedAt: string | null;
  /** Who or what ended it; `null` when nothing but time did. */
  endedBy: {
    /** The person themself, a client that revoked a token of its own, a node of the session, itself or one above it, an admin, or QAuth. */
    type: 'user' | 'client' | 'node' | 'admin' | 'system';
    /** For `client`: its OAuth `client_id`. A console makes it a link only when it is an `https` URL. */
    client_id?: string;
    /** For `node`: its id. */
    nodeId?: string;
  } | null;
  /** Why it was ended; `null` when nothing but time ended it. `client_revocation`: a client revoked a token of its own (RFC 7009). `node_revocation`: a node of the session ended it, itself or one above it. `owner_revocation`: the person ended it through this API. Any other value says what the refresh token of the session was revoked for, which ends the whole session: `consent_revoked`, for one, when access of the app was withdrawn. `endedBy` is then `system`, whoever did that, but where somebody else withdrew that access for the person it names them: `admin`, or `client` for an agent of theirs. */
  endReason:
    | 'client_revocation'
    | 'node_revocation'
    | 'owner_revocation'
    | 'code_replay'
    | 'device_code_replay'
    | 'replay_detected'
    | 'consent_revoked'
    | 'client_access_revoked'
    | 'session_ended'
    | 'logout'
    | 'admin_signed_out'
    | 'realm_signed_out'
    | 'password_changed'
    | 'password_reset'
    | 'identifier_changed'
    | 'new_credential_removed'
    | 'credentials_removed'
    | 'linked_account_removed'
    | 'account_disabled'
    | 'user_disabled'
    | 'issued_before_disablement'
    | 'client_suspended'
    | 'issued_before_client_suspension'
    | 'client_deleted'
    | 'agent_mode_lowered'
    | 'account_deleted'
    | 'cimd_client_id_mismatch'
    | 'first_party_profile_removed'
    | 'administrative_consent_lapsed'
    | 'key_retired'
    | 'family_expired'
    | 'authority_tree_off'
    | 'rotated'
    | 'unknown'
    | (string & {})
    | null;
  /** Its 20 newest tokens, newest first. `account.agentSessions.nodeTokens.list` lists every one. */
  tokens: AgentToken[];
  /** How many tokens it has. A token is kept for 90 days after it expired, unless the operator set another time. */
  tokenCount: number;
}

/** What an agent may do and where, as its token has it in `authorization_details` (RFC 9396, ADR-014 §5). The strings are those of the system that gives access, such as a git host. */
export interface AgentTaskDetail {
  /** The one type of `authorization_details` QAuth knows. */
  type: 'https://schemas.qauth.dev/agent-task/v1-rc.0';
  /** What the agent says it wants to do. The agent wrote it: a console shows it apart from the rights and never in their place. */
  purpose?: string;
  /** The agent’s own label for its task. No rule reads it. */
  task?: string;
  /** The `jti` of the token that started the agent. QAuth wrote it. */
  caused_by?: string;
  /** Where the agent may act. */
  locations?: string[];
  /** What it may do at each of them. */
  actions?: string[];
}

/** A token of a node, never the token itself. */
export interface AgentToken {
  /** The token’s id, its `jti`. It is public and grants nothing; `account.agentTokens.revoke` takes it. */
  jti: string;
  /** How the token came to be: the first one of the session, a refresh, the start or the renewal of an agent by another, a narrower one of its own, an ID-JAG for another authorization server, or one with a right the person approved on its own. */
  kind: 'root' | 'refresh' | 'spawn' | 'narrow' | 'id-jag' | 'elevation';
  /** What the token is for: its `aud`. */
  audience: string[];
  /** When it was issued. */
  issuedAt: string;
  /** When it expires, if nothing ended it before. */
  expiresAt: string;
}

/** A page of the tokens of one node, newest first. */
export interface AgentTokenPage {
  /** This page’s items, at most `limit`. */
  items: AgentToken[];
  /** The cursor of the next page; `null` on the last page. */
  nextCursor: string | null;
}

/** What the call ended. */
export interface AgentSessionEnd {
  /** How many nodes ended: every one that had not been ended before. One whose last token had expired is among them, since it gets no token again now, and so is the node of an ID-JAG. 0 when nothing was left to end, and for an id that names nothing of the person’s: the answer does not say which. */
  endedNodes: number;
  /** When the last of their tokens expires; `null` when none of them was still valid. QAuth refuses them from now on. Until then a resource server that checks a token by its signature alone may take one. */
  lastTokenExpiresAt: string | null;
}

/** What the end of everything ended. */
export interface AgentSessionsEnd {
  /** How many sessions ended: every one that was live. 0 when none was. An agent that held a refresh token in no session lost that too, and is not counted. */
  endedSessions: number;
  /** How many nodes of those sessions ended, counted as for one session. */
  endedNodes: number;
  /** When the last token of those sessions expires; `null` when none of them was still valid. QAuth refuses them from now on. Until then a resource server that checks a token by its signature alone may take one. */
  lastTokenExpiresAt: string | null;
}

/** The call an approval is for. */
export interface ApprovalRequest {
  /** The operation to approve, by its `operationId`: one whose `x-qauth-approval` is `passkey`. */
  operation: string;
  /** Its path parameters, by name. */
  params?: {
    [key: string]: string;
  };
  /** Its query, by name. */
  query?: {
    [key: string]: string;
  };
  /** Its body, exactly as it will be sent. It may hold a secret, such as a key: it is neither stored nor logged. */
  body?: unknown;
}

/** A person’s approval of one call of an operation. */
export interface Approval {
  /** The approval’s id, which the call names in `QAuth-Approval`. */
  id: string;
  /** The operation it is for. */
  operation: string;
  /** `pending`: it waits for the person. `approved`: the person approved it with a passkey, and the call may use it once. `declined`: the person declined it. `withdrawn`: it was taken back. `used`: the operation ran on it. `expired`: its time ran out unused. */
  status:
    | 'pending'
    | 'approved'
    | 'declined'
    | 'withdrawn'
    | 'used'
    | 'expired';
  /** QAuth’s approval page on the realm’s origin. The person opens it in any browser where they are signed in to the realm, on another device too. */
  approvalUrl: string;
  /** When it was filed. */
  createdAt: string;
  /** When it stops counting, used or not: 300 seconds after it was filed. */
  expiresAt: string;
  /** When the operation ran on it; `null` until then. */
  usedAt: string | null;
}

/** What deleting the account removes. Audit and event records stay, apart from the account (ADR-018 §3). */
export interface DeletionPreview {
  /** Whether the person can delete the account themselves. `false` when the realm turned self-deletion off, and for an account only an admin deletes whatever the realm says: one that holds an admin role, owns the client of a service account, or signs in only through a linked account or wallet, which proves no factor. `false` too for an account that owns an agent, which nobody deletes. */
  allowed: boolean;
  /** Sessions that end. */
  sessions: number;
  /** Consents that go, with their refresh tokens. */
  consents: number;
  /** Sign-in methods that go: the password, each passkey, TOTP, the recovery codes as one, and each linked account or wallet. */
  credentials: number;
  /** Developer clients the account owns, which go with it. */
  clients: number;
  /** API keys of those clients, which stop working. */
  apiKeys: number;
}

/** An account deletion. */
export interface DeletionRequest {
  /** Sent only after the person typed the confirmation the console asked for, in their language. The constant keeps a stray call from deleting. */
  confirmation: 'delete-account';
}

/** The security notices the account receives. Which may be switched off is the realm’s setting (ADR-020 §3); this version reads them. */
export interface NotificationPreferences {
  /** Where notices go: the contact address, or only the security log for an account without one. */
  delivery: 'email' | 'security_log';
  /** Every notice the server sends, in a fixed order. */
  notices: NoticePreference[];
}

/** One security notice. */
export interface NoticePreference {
  /** The notice. A minor release may add notices; a console shows one it does not know by its `mandatory` and `enabled` alone. */
  notice:
    | 'new_device'
    | 'new_agent_grant'
    | 'password_changed'
    | 'credential_disabled'
    | 'credential_added'
    | 'credential_removed'
    | 'recovery_code_used'
    | 'recovery_codes_regenerated'
    | 'recovery_codes_failed'
    | 'send_ceiling_reached'
    | 'second_factor_failed'
    | 'identifier_changed'
    | 'setup_link_issued'
    | 'account_linked'
    | 'account_unlinked'
    | 'account_deleted'
    | (string & {});
  /** Whether it always goes out: no setting switches it off. */
  mandatory: boolean;
  /** Whether the account receives it now. */
  enabled: boolean;
}

/** The realm’s own texts for messages of QAuth’s account console, by locale and message key (ADR-020 fork F, #1599). An admin sets them in the realm’s `localization` policy; they are the same for every account of the realm. */
export interface TextOverrides {
  /** The texts by locale; empty when the realm overrides none. A console shows a message as the realm’s text for its page’s own locale, compared without regard to case, and as its own when the realm has none or the page cannot format it. */
  overrides: {
    [key: string]: {
      [key: string]: string;
    };
  };
}

/** Every operation: its method, path, request (path, query and header parameters, body) and response bodies by status. */
export interface Operations {
  'account.profile.get': {
    method: 'GET';
    path: '/account/v1-rc.1/profile';
    request: Record<string, never>;
    responses: {
      200: Profile;
      400: Problem;
      401: Problem;
      403: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.profile.update': {
    method: 'PATCH';
    path: '/account/v1-rc.1/profile';
    request: { headers: { 'If-Match': string }; body: ProfilePatch };
    responses: {
      200: Profile;
      400: Problem;
      401: Problem;
      403: Problem;
      412: Problem;
      413: Problem;
      415: Problem;
      421: Problem;
      422: Problem;
      428: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.signInMethods.get': {
    method: 'GET';
    path: '/account/v1-rc.1/sign-in-methods';
    request: Record<string, never>;
    responses: {
      200: SignInMethods;
      400: Problem;
      401: Problem;
      403: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.password.change': {
    method: 'POST';
    path: '/account/v1-rc.1/password/change';
    request: { body: PasswordChangeRequest };
    responses: {
      204: undefined;
      400: Problem;
      401: Problem;
      403: Problem;
      404: Problem;
      413: Problem;
      415: Problem;
      421: Problem;
      422: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.passkeys.list': {
    method: 'GET';
    path: '/account/v1-rc.1/passkeys';
    request: { query?: { limit?: number; cursor?: string } };
    responses: {
      200: PasskeyPage;
      400: Problem;
      401: Problem;
      403: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.passkeys.get': {
    method: 'GET';
    path: '/account/v1-rc.1/passkeys/{passkeyId}';
    request: { path: { passkeyId: string } };
    responses: {
      200: Passkey;
      400: Problem;
      401: Problem;
      403: Problem;
      404: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.passkeys.update': {
    method: 'PATCH';
    path: '/account/v1-rc.1/passkeys/{passkeyId}';
    request: {
      path: { passkeyId: string };
      headers: { 'If-Match': string };
      body: PasskeyPatch;
    };
    responses: {
      200: Passkey;
      400: Problem;
      401: Problem;
      403: Problem;
      404: Problem;
      412: Problem;
      413: Problem;
      415: Problem;
      421: Problem;
      422: Problem;
      428: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.passkeys.delete': {
    method: 'DELETE';
    path: '/account/v1-rc.1/passkeys/{passkeyId}';
    request: { path: { passkeyId: string } };
    responses: {
      204: undefined;
      400: Problem;
      401: Problem;
      403: Problem;
      404: Problem;
      409: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.totp.enrollment.create': {
    method: 'POST';
    path: '/account/v1-rc.1/totp/enrollment';
    request: Record<string, never>;
    responses: {
      201: TotpEnrollment;
      400: Problem;
      401: Problem;
      403: Problem;
      409: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.totp.enrollment.confirm': {
    method: 'POST';
    path: '/account/v1-rc.1/totp/enrollment/confirm';
    request: { body: TotpConfirmRequest };
    responses: {
      200: TotpConfirmResult;
      400: Problem;
      401: Problem;
      403: Problem;
      404: Problem;
      413: Problem;
      415: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.totp.delete': {
    method: 'DELETE';
    path: '/account/v1-rc.1/totp';
    request: Record<string, never>;
    responses: {
      204: undefined;
      400: Problem;
      401: Problem;
      403: Problem;
      404: Problem;
      409: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.recoveryCodes.get': {
    method: 'GET';
    path: '/account/v1-rc.1/recovery-codes';
    request: Record<string, never>;
    responses: {
      200: RecoveryCodeStatus;
      400: Problem;
      401: Problem;
      403: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.recoveryCodes.regenerate': {
    method: 'POST';
    path: '/account/v1-rc.1/recovery-codes/regenerate';
    request: Record<string, never>;
    responses: {
      200: RecoveryCodeSet;
      400: Problem;
      401: Problem;
      403: Problem;
      409: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.linkedAccounts.list': {
    method: 'GET';
    path: '/account/v1-rc.1/linked-accounts';
    request: { query?: { limit?: number; cursor?: string } };
    responses: {
      200: LinkedAccountPage;
      400: Problem;
      401: Problem;
      403: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.linkedAccounts.delete': {
    method: 'DELETE';
    path: '/account/v1-rc.1/linked-accounts/{linkedAccountId}';
    request: { path: { linkedAccountId: string } };
    responses: {
      204: undefined;
      400: Problem;
      401: Problem;
      403: Problem;
      404: Problem;
      409: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.wallets.list': {
    method: 'GET';
    path: '/account/v1-rc.1/wallets';
    request: { query?: { limit?: number; cursor?: string } };
    responses: {
      200: WalletPage;
      400: Problem;
      401: Problem;
      403: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.wallets.delete': {
    method: 'DELETE';
    path: '/account/v1-rc.1/wallets/{walletId}';
    request: { path: { walletId: string } };
    responses: {
      204: undefined;
      400: Problem;
      401: Problem;
      403: Problem;
      404: Problem;
      409: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.sessions.list': {
    method: 'GET';
    path: '/account/v1-rc.1/sessions';
    request: { query?: { limit?: number; cursor?: string } };
    responses: {
      200: SessionPage;
      400: Problem;
      401: Problem;
      403: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.sessions.delete': {
    method: 'DELETE';
    path: '/account/v1-rc.1/sessions/{sessionId}';
    request: { path: { sessionId: string } };
    responses: {
      204: undefined;
      400: Problem;
      401: Problem;
      403: Problem;
      404: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.sessions.endAll': {
    method: 'POST';
    path: '/account/v1-rc.1/sessions/end-all';
    request: { body?: EndAllSessionsRequest };
    responses: {
      204: undefined;
      400: Problem;
      401: Problem;
      403: Problem;
      413: Problem;
      415: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.securityLog.list': {
    method: 'GET';
    path: '/account/v1-rc.1/security-log';
    request: {
      query?: { limit?: number; cursor?: string; kind?: SecurityLogKind };
    };
    responses: {
      200: SecurityLogPage;
      400: Problem;
      401: Problem;
      403: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.securityLog.report': {
    method: 'POST';
    path: '/account/v1-rc.1/security-log/{entryId}/report';
    request: { path: { entryId: string } };
    responses: {
      204: undefined;
      400: Problem;
      401: Problem;
      403: Problem;
      404: Problem;
      409: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.addresses.get': {
    method: 'GET';
    path: '/account/v1-rc.1/addresses';
    request: Record<string, never>;
    responses: {
      200: Addresses;
      400: Problem;
      401: Problem;
      403: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.addressChange.create': {
    method: 'POST';
    path: '/account/v1-rc.1/address-change';
    request: { body: AddressChangeRequest };
    responses: {
      202: AddressChange;
      400: Problem;
      401: Problem;
      403: Problem;
      409: Problem;
      413: Problem;
      415: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.addressChange.confirm': {
    method: 'POST';
    path: '/account/v1-rc.1/address-change/confirm';
    request: { body: AddressChangeConfirmRequest };
    responses: {
      200: Addresses;
      400: Problem;
      401: Problem;
      403: Problem;
      404: Problem;
      409: Problem;
      413: Problem;
      415: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.consents.list': {
    method: 'GET';
    path: '/account/v1-rc.1/consents';
    request: { query?: { limit?: number; cursor?: string } };
    responses: {
      200: ConsentPage;
      400: Problem;
      401: Problem;
      403: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.consents.delete': {
    method: 'DELETE';
    path: '/account/v1-rc.1/consents/{consentId}';
    request: { path: { consentId: string } };
    responses: {
      204: undefined;
      400: Problem;
      401: Problem;
      403: Problem;
      404: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.agents.list': {
    method: 'GET';
    path: '/account/v1-rc.1/agents';
    request: { query?: { limit?: number; cursor?: string } };
    responses: {
      200: AgentPage;
      400: Problem;
      401: Problem;
      403: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.agents.create': {
    method: 'POST';
    path: '/account/v1-rc.1/agents';
    request: { body: AgentCreateRequest };
    responses: {
      201: Agent;
      400: Problem;
      401: Problem;
      403: Problem;
      409: Problem;
      413: Problem;
      415: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.agents.get': {
    method: 'GET';
    path: '/account/v1-rc.1/agents/{agentId}';
    request: { path: { agentId: string } };
    responses: {
      200: Agent;
      400: Problem;
      401: Problem;
      403: Problem;
      404: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.agents.update': {
    method: 'PATCH';
    path: '/account/v1-rc.1/agents/{agentId}';
    request: {
      path: { agentId: string };
      headers: { 'If-Match': string };
      body: AgentPatch;
    };
    responses: {
      200: Agent;
      400: Problem;
      401: Problem;
      403: Problem;
      404: Problem;
      409: Problem;
      412: Problem;
      413: Problem;
      415: Problem;
      421: Problem;
      422: Problem;
      428: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.agents.deactivate': {
    method: 'POST';
    path: '/account/v1-rc.1/agents/{agentId}/deactivate';
    request: { path: { agentId: string } };
    responses: {
      200: Agent;
      400: Problem;
      401: Problem;
      403: Problem;
      404: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.agents.reactivate': {
    method: 'POST';
    path: '/account/v1-rc.1/agents/{agentId}/reactivate';
    request: { path: { agentId: string } };
    responses: {
      200: Agent;
      400: Problem;
      401: Problem;
      403: Problem;
      404: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.agentSessions.list': {
    method: 'GET';
    path: '/account/v1-rc.1/agent-sessions';
    request: { query?: { limit?: number; cursor?: string } };
    responses: {
      200: AgentSessionPage;
      400: Problem;
      401: Problem;
      403: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.agentSessions.get': {
    method: 'GET';
    path: '/account/v1-rc.1/agent-sessions/{treeId}';
    request: {
      path: { treeId: string };
      query?: { limit?: number; cursor?: string };
    };
    responses: {
      200: AgentSessionDetail;
      400: Problem;
      401: Problem;
      403: Problem;
      404: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.agentSessions.nodeTokens.list': {
    method: 'GET';
    path: '/account/v1-rc.1/agent-sessions/{treeId}/nodes/{nodeId}/tokens';
    request: {
      path: { treeId: string; nodeId: string };
      query?: { limit?: number; cursor?: string };
    };
    responses: {
      200: AgentTokenPage;
      400: Problem;
      401: Problem;
      403: Problem;
      404: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.agentSessions.revoke': {
    method: 'POST';
    path: '/account/v1-rc.1/agent-sessions/{treeId}/revoke';
    request: { path: { treeId: string } };
    responses: {
      200: AgentSessionEnd;
      400: Problem;
      401: Problem;
      403: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.agentSessions.revokeAll': {
    method: 'POST';
    path: '/account/v1-rc.1/agent-sessions/revoke-all';
    request: Record<string, never>;
    responses: {
      200: AgentSessionsEnd;
      400: Problem;
      401: Problem;
      403: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.agentTokens.revoke': {
    method: 'POST';
    path: '/account/v1-rc.1/agent-tokens/{jti}/revoke';
    request: { path: { jti: string } };
    responses: {
      200: AgentSessionEnd;
      400: Problem;
      401: Problem;
      403: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.approvals.create': {
    method: 'POST';
    path: '/account/v1-rc.1/approvals';
    request: { body: ApprovalRequest };
    responses: {
      201: Approval;
      400: Problem;
      401: Problem;
      403: Problem;
      404: Problem;
      409: Problem;
      413: Problem;
      415: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.approvals.get': {
    method: 'GET';
    path: '/account/v1-rc.1/approvals/{approvalId}';
    request: { path: { approvalId: string } };
    responses: {
      200: Approval;
      400: Problem;
      401: Problem;
      403: Problem;
      404: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.approvals.withdraw': {
    method: 'DELETE';
    path: '/account/v1-rc.1/approvals/{approvalId}';
    request: { path: { approvalId: string } };
    responses: {
      204: undefined;
      400: Problem;
      401: Problem;
      403: Problem;
      404: Problem;
      409: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.deletion.get': {
    method: 'GET';
    path: '/account/v1-rc.1/deletion';
    request: Record<string, never>;
    responses: {
      200: DeletionPreview;
      400: Problem;
      401: Problem;
      403: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.deletion.create': {
    method: 'POST';
    path: '/account/v1-rc.1/deletion';
    request: { body: DeletionRequest };
    responses: {
      204: undefined;
      400: Problem;
      401: Problem;
      403: Problem;
      409: Problem;
      413: Problem;
      415: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.notificationPreferences.get': {
    method: 'GET';
    path: '/account/v1-rc.1/notification-preferences';
    request: Record<string, never>;
    responses: {
      200: NotificationPreferences;
      400: Problem;
      401: Problem;
      403: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
  'account.textOverrides.get': {
    method: 'GET';
    path: '/account/v1-rc.1/text-overrides';
    request: Record<string, never>;
    responses: {
      200: TextOverrides;
      400: Problem;
      401: Problem;
      403: Problem;
      421: Problem;
      429: Problem;
      500: Problem;
      503: Problem;
    };
  };
}

/** What each operation needs, from the document: parameters, the body's media type, and what it asks of the token. */
export const OPERATIONS = {
  'account.profile.get': {
    method: 'GET',
    path: '/account/v1-rc.1/profile',
    pathPatterns: {},
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'accepted',
    statuses: [200, 400, 401, 403, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.profile.update': {
    method: 'PATCH',
    path: '/account/v1-rc.1/profile',
    pathPatterns: {},
    query: [],
    headers: ['If-Match'],
    bodyMediaType: 'application/merge-patch+json',
    freshAuthentication: 'none',
    actChain: 'accepted',
    statuses: [200, 400, 401, 403, 412, 413, 415, 421, 422, 428, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.signInMethods.get': {
    method: 'GET',
    path: '/account/v1-rc.1/sign-in-methods',
    pathPatterns: {},
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'accepted',
    statuses: [200, 400, 401, 403, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.password.change': {
    method: 'POST',
    path: '/account/v1-rc.1/password/change',
    pathPatterns: {},
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    freshAuthentication: 'strongest-factor',
    actChain: 'refused',
    statuses: [204, 400, 401, 403, 404, 413, 415, 421, 422, 429, 500, 503],
    emptyStatuses: [204],
  },
  'account.passkeys.list': {
    method: 'GET',
    path: '/account/v1-rc.1/passkeys',
    pathPatterns: {},
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'accepted',
    statuses: [200, 400, 401, 403, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.passkeys.get': {
    method: 'GET',
    path: '/account/v1-rc.1/passkeys/{passkeyId}',
    pathPatterns: {
      passkeyId:
        '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'accepted',
    statuses: [200, 400, 401, 403, 404, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.passkeys.update': {
    method: 'PATCH',
    path: '/account/v1-rc.1/passkeys/{passkeyId}',
    pathPatterns: {
      passkeyId:
        '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    },
    query: [],
    headers: ['If-Match'],
    bodyMediaType: 'application/merge-patch+json',
    freshAuthentication: 'none',
    actChain: 'refused',
    statuses: [
      200, 400, 401, 403, 404, 412, 413, 415, 421, 422, 428, 429, 500, 503,
    ],
    emptyStatuses: [],
  },
  'account.passkeys.delete': {
    method: 'DELETE',
    path: '/account/v1-rc.1/passkeys/{passkeyId}',
    pathPatterns: {
      passkeyId:
        '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'strongest-factor-or-recovery-code',
    actChain: 'refused',
    statuses: [204, 400, 401, 403, 404, 409, 421, 429, 500, 503],
    emptyStatuses: [204],
  },
  'account.totp.enrollment.create': {
    method: 'POST',
    path: '/account/v1-rc.1/totp/enrollment',
    pathPatterns: {},
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'strongest-factor-or-recovery-code',
    actChain: 'refused',
    statuses: [201, 400, 401, 403, 409, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.totp.enrollment.confirm': {
    method: 'POST',
    path: '/account/v1-rc.1/totp/enrollment/confirm',
    pathPatterns: {},
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    freshAuthentication: 'strongest-factor-or-recovery-code',
    actChain: 'refused',
    statuses: [200, 400, 401, 403, 404, 413, 415, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.totp.delete': {
    method: 'DELETE',
    path: '/account/v1-rc.1/totp',
    pathPatterns: {},
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'strongest-factor-or-recovery-code',
    actChain: 'refused',
    statuses: [204, 400, 401, 403, 404, 409, 421, 429, 500, 503],
    emptyStatuses: [204],
  },
  'account.recoveryCodes.get': {
    method: 'GET',
    path: '/account/v1-rc.1/recovery-codes',
    pathPatterns: {},
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'accepted',
    statuses: [200, 400, 401, 403, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.recoveryCodes.regenerate': {
    method: 'POST',
    path: '/account/v1-rc.1/recovery-codes/regenerate',
    pathPatterns: {},
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'strongest-factor',
    actChain: 'refused',
    statuses: [200, 400, 401, 403, 409, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.linkedAccounts.list': {
    method: 'GET',
    path: '/account/v1-rc.1/linked-accounts',
    pathPatterns: {},
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'accepted',
    statuses: [200, 400, 401, 403, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.linkedAccounts.delete': {
    method: 'DELETE',
    path: '/account/v1-rc.1/linked-accounts/{linkedAccountId}',
    pathPatterns: {
      linkedAccountId:
        '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'strongest-factor',
    actChain: 'refused',
    statuses: [204, 400, 401, 403, 404, 409, 421, 429, 500, 503],
    emptyStatuses: [204],
  },
  'account.wallets.list': {
    method: 'GET',
    path: '/account/v1-rc.1/wallets',
    pathPatterns: {},
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'accepted',
    statuses: [200, 400, 401, 403, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.wallets.delete': {
    method: 'DELETE',
    path: '/account/v1-rc.1/wallets/{walletId}',
    pathPatterns: {
      walletId:
        '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'strongest-factor',
    actChain: 'refused',
    statuses: [204, 400, 401, 403, 404, 409, 421, 429, 500, 503],
    emptyStatuses: [204],
  },
  'account.sessions.list': {
    method: 'GET',
    path: '/account/v1-rc.1/sessions',
    pathPatterns: {},
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'accepted',
    statuses: [200, 400, 401, 403, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.sessions.delete': {
    method: 'DELETE',
    path: '/account/v1-rc.1/sessions/{sessionId}',
    pathPatterns: {
      sessionId:
        '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'accepted',
    statuses: [204, 400, 401, 403, 404, 421, 429, 500, 503],
    emptyStatuses: [204],
  },
  'account.sessions.endAll': {
    method: 'POST',
    path: '/account/v1-rc.1/sessions/end-all',
    pathPatterns: {},
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    freshAuthentication: 'none',
    actChain: 'accepted',
    statuses: [204, 400, 401, 403, 413, 415, 421, 429, 500, 503],
    emptyStatuses: [204],
  },
  'account.securityLog.list': {
    method: 'GET',
    path: '/account/v1-rc.1/security-log',
    pathPatterns: {},
    query: ['limit', 'cursor', 'kind'],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'accepted',
    statuses: [200, 400, 401, 403, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.securityLog.report': {
    method: 'POST',
    path: '/account/v1-rc.1/security-log/{entryId}/report',
    pathPatterns: {
      entryId: '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'refused',
    statuses: [204, 400, 401, 403, 404, 409, 421, 429, 500, 503],
    emptyStatuses: [204],
  },
  'account.addresses.get': {
    method: 'GET',
    path: '/account/v1-rc.1/addresses',
    pathPatterns: {},
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'accepted',
    statuses: [200, 400, 401, 403, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.addressChange.create': {
    method: 'POST',
    path: '/account/v1-rc.1/address-change',
    pathPatterns: {},
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    freshAuthentication: 'strongest-factor',
    actChain: 'refused',
    statuses: [202, 400, 401, 403, 409, 413, 415, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.addressChange.confirm': {
    method: 'POST',
    path: '/account/v1-rc.1/address-change/confirm',
    pathPatterns: {},
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    freshAuthentication: 'strongest-factor',
    actChain: 'refused',
    statuses: [200, 400, 401, 403, 404, 409, 413, 415, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.consents.list': {
    method: 'GET',
    path: '/account/v1-rc.1/consents',
    pathPatterns: {},
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'accepted',
    statuses: [200, 400, 401, 403, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.consents.delete': {
    method: 'DELETE',
    path: '/account/v1-rc.1/consents/{consentId}',
    pathPatterns: {
      consentId:
        '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'accepted',
    statuses: [204, 400, 401, 403, 404, 421, 429, 500, 503],
    emptyStatuses: [204],
  },
  'account.agents.list': {
    method: 'GET',
    path: '/account/v1-rc.1/agents',
    pathPatterns: {},
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'refused',
    statuses: [200, 400, 401, 403, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.agents.create': {
    method: 'POST',
    path: '/account/v1-rc.1/agents',
    pathPatterns: {},
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    freshAuthentication: 'strongest-factor',
    actChain: 'refused',
    statuses: [201, 400, 401, 403, 409, 413, 415, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.agents.get': {
    method: 'GET',
    path: '/account/v1-rc.1/agents/{agentId}',
    pathPatterns: {
      agentId: '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'refused',
    statuses: [200, 400, 401, 403, 404, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.agents.update': {
    method: 'PATCH',
    path: '/account/v1-rc.1/agents/{agentId}',
    pathPatterns: {
      agentId: '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    },
    query: [],
    headers: ['If-Match'],
    bodyMediaType: 'application/merge-patch+json',
    freshAuthentication: 'none',
    actChain: 'refused',
    statuses: [
      200, 400, 401, 403, 404, 409, 412, 413, 415, 421, 422, 428, 429, 500, 503,
    ],
    emptyStatuses: [],
  },
  'account.agents.deactivate': {
    method: 'POST',
    path: '/account/v1-rc.1/agents/{agentId}/deactivate',
    pathPatterns: {
      agentId: '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'refused',
    statuses: [200, 400, 401, 403, 404, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.agents.reactivate': {
    method: 'POST',
    path: '/account/v1-rc.1/agents/{agentId}/reactivate',
    pathPatterns: {
      agentId: '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'refused',
    statuses: [200, 400, 401, 403, 404, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.agentSessions.list': {
    method: 'GET',
    path: '/account/v1-rc.1/agent-sessions',
    pathPatterns: {},
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'refused',
    statuses: [200, 400, 401, 403, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.agentSessions.get': {
    method: 'GET',
    path: '/account/v1-rc.1/agent-sessions/{treeId}',
    pathPatterns: {
      treeId: '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'refused',
    statuses: [200, 400, 401, 403, 404, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.agentSessions.nodeTokens.list': {
    method: 'GET',
    path: '/account/v1-rc.1/agent-sessions/{treeId}/nodes/{nodeId}/tokens',
    pathPatterns: {
      treeId: '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
      nodeId: '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    },
    query: ['limit', 'cursor'],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'refused',
    statuses: [200, 400, 401, 403, 404, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.agentSessions.revoke': {
    method: 'POST',
    path: '/account/v1-rc.1/agent-sessions/{treeId}/revoke',
    pathPatterns: {
      treeId: '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'refused',
    statuses: [200, 400, 401, 403, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.agentSessions.revokeAll': {
    method: 'POST',
    path: '/account/v1-rc.1/agent-sessions/revoke-all',
    pathPatterns: {},
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'refused',
    statuses: [200, 400, 401, 403, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.agentTokens.revoke': {
    method: 'POST',
    path: '/account/v1-rc.1/agent-tokens/{jti}/revoke',
    pathPatterns: {
      jti: '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'refused',
    statuses: [200, 400, 401, 403, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.approvals.create': {
    method: 'POST',
    path: '/account/v1-rc.1/approvals',
    pathPatterns: {},
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    freshAuthentication: 'none',
    actChain: 'refused',
    statuses: [201, 400, 401, 403, 404, 409, 413, 415, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.approvals.get': {
    method: 'GET',
    path: '/account/v1-rc.1/approvals/{approvalId}',
    pathPatterns: {
      approvalId:
        '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'refused',
    statuses: [200, 400, 401, 403, 404, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.approvals.withdraw': {
    method: 'DELETE',
    path: '/account/v1-rc.1/approvals/{approvalId}',
    pathPatterns: {
      approvalId:
        '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    },
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'refused',
    statuses: [204, 400, 401, 403, 404, 409, 421, 429, 500, 503],
    emptyStatuses: [204],
  },
  'account.deletion.get': {
    method: 'GET',
    path: '/account/v1-rc.1/deletion',
    pathPatterns: {},
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'accepted',
    statuses: [200, 400, 401, 403, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.deletion.create': {
    method: 'POST',
    path: '/account/v1-rc.1/deletion',
    pathPatterns: {},
    query: [],
    headers: [],
    bodyMediaType: 'application/json',
    freshAuthentication: 'strongest-factor',
    actChain: 'refused',
    statuses: [204, 400, 401, 403, 409, 413, 415, 421, 429, 500, 503],
    emptyStatuses: [204],
  },
  'account.notificationPreferences.get': {
    method: 'GET',
    path: '/account/v1-rc.1/notification-preferences',
    pathPatterns: {},
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'accepted',
    statuses: [200, 400, 401, 403, 421, 429, 500, 503],
    emptyStatuses: [],
  },
  'account.textOverrides.get': {
    method: 'GET',
    path: '/account/v1-rc.1/text-overrides',
    pathPatterns: {},
    query: [],
    headers: [],
    bodyMediaType: undefined,
    freshAuthentication: 'none',
    actChain: 'accepted',
    statuses: [200, 400, 401, 403, 421, 429, 500, 503],
    emptyStatuses: [],
  },
} as const;

/**
 * A client of the account API, for a backend that holds the person's access
 * token, such as the account console's. `baseUrl` is the auth server's origin
 * for the realm; the token goes to it alone.
 *
 * @throws TypeError when `baseUrl` is not an `https` origin (`http` only on a loopback host)
 */
export function createAccountClient(options: AccountClientOptions) {
  checkBaseUrl(options.baseUrl);
  return {
    /** Read the profile: `account.profile.get`. */
    profileGet: (
      request: Operations['account.profile.get']['request'] = {},
      init?: CallInit
    ) =>
      callOperation<Operations['account.profile.get']>(
        options,
        OPERATIONS['account.profile.get'],
        request,
        init
      ),
    /** Update the profile: `account.profile.update`. */
    profileUpdate: (
      request: Operations['account.profile.update']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.profile.update']>(
        options,
        OPERATIONS['account.profile.update'],
        request,
        init
      ),
    /** Read the sign-in methods: `account.signInMethods.get`. */
    signInMethodsGet: (
      request: Operations['account.signInMethods.get']['request'] = {},
      init?: CallInit
    ) =>
      callOperation<Operations['account.signInMethods.get']>(
        options,
        OPERATIONS['account.signInMethods.get'],
        request,
        init
      ),
    /** Change the password: `account.password.change`. */
    passwordChange: (
      request: Operations['account.password.change']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.password.change']>(
        options,
        OPERATIONS['account.password.change'],
        request,
        init
      ),
    /** List the passkeys: `account.passkeys.list`. */
    passkeysList: (
      request: Operations['account.passkeys.list']['request'] = {},
      init?: CallInit
    ) =>
      callOperation<Operations['account.passkeys.list']>(
        options,
        OPERATIONS['account.passkeys.list'],
        request,
        init
      ),
    /** Read a passkey: `account.passkeys.get`. */
    passkeysGet: (
      request: Operations['account.passkeys.get']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.passkeys.get']>(
        options,
        OPERATIONS['account.passkeys.get'],
        request,
        init
      ),
    /** Rename a passkey: `account.passkeys.update`. */
    passkeysUpdate: (
      request: Operations['account.passkeys.update']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.passkeys.update']>(
        options,
        OPERATIONS['account.passkeys.update'],
        request,
        init
      ),
    /** Remove a passkey: `account.passkeys.delete`. */
    passkeysDelete: (
      request: Operations['account.passkeys.delete']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.passkeys.delete']>(
        options,
        OPERATIONS['account.passkeys.delete'],
        request,
        init
      ),
    /** Start an authenticator-app enrolment: `account.totp.enrollment.create`. */
    totpEnrollmentCreate: (
      request: Operations['account.totp.enrollment.create']['request'] = {},
      init?: CallInit
    ) =>
      callOperation<Operations['account.totp.enrollment.create']>(
        options,
        OPERATIONS['account.totp.enrollment.create'],
        request,
        init
      ),
    /** Confirm an authenticator-app enrolment: `account.totp.enrollment.confirm`. */
    totpEnrollmentConfirm: (
      request: Operations['account.totp.enrollment.confirm']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.totp.enrollment.confirm']>(
        options,
        OPERATIONS['account.totp.enrollment.confirm'],
        request,
        init
      ),
    /** Remove the authenticator app: `account.totp.delete`. */
    totpDelete: (
      request: Operations['account.totp.delete']['request'] = {},
      init?: CallInit
    ) =>
      callOperation<Operations['account.totp.delete']>(
        options,
        OPERATIONS['account.totp.delete'],
        request,
        init
      ),
    /** Read the recovery codes’ status: `account.recoveryCodes.get`. */
    recoveryCodesGet: (
      request: Operations['account.recoveryCodes.get']['request'] = {},
      init?: CallInit
    ) =>
      callOperation<Operations['account.recoveryCodes.get']>(
        options,
        OPERATIONS['account.recoveryCodes.get'],
        request,
        init
      ),
    /** Regenerate the recovery codes: `account.recoveryCodes.regenerate`. */
    recoveryCodesRegenerate: (
      request: Operations['account.recoveryCodes.regenerate']['request'] = {},
      init?: CallInit
    ) =>
      callOperation<Operations['account.recoveryCodes.regenerate']>(
        options,
        OPERATIONS['account.recoveryCodes.regenerate'],
        request,
        init
      ),
    /** List the linked upstream accounts: `account.linkedAccounts.list`. */
    linkedAccountsList: (
      request: Operations['account.linkedAccounts.list']['request'] = {},
      init?: CallInit
    ) =>
      callOperation<Operations['account.linkedAccounts.list']>(
        options,
        OPERATIONS['account.linkedAccounts.list'],
        request,
        init
      ),
    /** Unlink an upstream account: `account.linkedAccounts.delete`. */
    linkedAccountsDelete: (
      request: Operations['account.linkedAccounts.delete']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.linkedAccounts.delete']>(
        options,
        OPERATIONS['account.linkedAccounts.delete'],
        request,
        init
      ),
    /** List the linked wallets: `account.wallets.list`. */
    walletsList: (
      request: Operations['account.wallets.list']['request'] = {},
      init?: CallInit
    ) =>
      callOperation<Operations['account.wallets.list']>(
        options,
        OPERATIONS['account.wallets.list'],
        request,
        init
      ),
    /** Unlink a wallet: `account.wallets.delete`. */
    walletsDelete: (
      request: Operations['account.wallets.delete']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.wallets.delete']>(
        options,
        OPERATIONS['account.wallets.delete'],
        request,
        init
      ),
    /** List the sessions: `account.sessions.list`. */
    sessionsList: (
      request: Operations['account.sessions.list']['request'] = {},
      init?: CallInit
    ) =>
      callOperation<Operations['account.sessions.list']>(
        options,
        OPERATIONS['account.sessions.list'],
        request,
        init
      ),
    /** End a session: `account.sessions.delete`. */
    sessionsDelete: (
      request: Operations['account.sessions.delete']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.sessions.delete']>(
        options,
        OPERATIONS['account.sessions.delete'],
        request,
        init
      ),
    /** Sign out everywhere: `account.sessions.endAll`. */
    sessionsEndAll: (
      request: Operations['account.sessions.endAll']['request'] = {},
      init?: CallInit
    ) =>
      callOperation<Operations['account.sessions.endAll']>(
        options,
        OPERATIONS['account.sessions.endAll'],
        request,
        init
      ),
    /** List the security log: `account.securityLog.list`. */
    securityLogList: (
      request: Operations['account.securityLog.list']['request'] = {},
      init?: CallInit
    ) =>
      callOperation<Operations['account.securityLog.list']>(
        options,
        OPERATIONS['account.securityLog.list'],
        request,
        init
      ),
    /** Report "this wasn’t me": `account.securityLog.report`. */
    securityLogReport: (
      request: Operations['account.securityLog.report']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.securityLog.report']>(
        options,
        OPERATIONS['account.securityLog.report'],
        request,
        init
      ),
    /** Read the addresses: `account.addresses.get`. */
    addressesGet: (
      request: Operations['account.addresses.get']['request'] = {},
      init?: CallInit
    ) =>
      callOperation<Operations['account.addresses.get']>(
        options,
        OPERATIONS['account.addresses.get'],
        request,
        init
      ),
    /** Start an address change: `account.addressChange.create`. */
    addressChangeCreate: (
      request: Operations['account.addressChange.create']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.addressChange.create']>(
        options,
        OPERATIONS['account.addressChange.create'],
        request,
        init
      ),
    /** Confirm an address change: `account.addressChange.confirm`. */
    addressChangeConfirm: (
      request: Operations['account.addressChange.confirm']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.addressChange.confirm']>(
        options,
        OPERATIONS['account.addressChange.confirm'],
        request,
        init
      ),
    /** List the connected apps: `account.consents.list`. */
    consentsList: (
      request: Operations['account.consents.list']['request'] = {},
      init?: CallInit
    ) =>
      callOperation<Operations['account.consents.list']>(
        options,
        OPERATIONS['account.consents.list'],
        request,
        init
      ),
    /** Disconnect an app: `account.consents.delete`. */
    consentsDelete: (
      request: Operations['account.consents.delete']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.consents.delete']>(
        options,
        OPERATIONS['account.consents.delete'],
        request,
        init
      ),
    /** List the agents: `account.agents.list`. */
    agentsList: (
      request: Operations['account.agents.list']['request'] = {},
      init?: CallInit
    ) =>
      callOperation<Operations['account.agents.list']>(
        options,
        OPERATIONS['account.agents.list'],
        request,
        init
      ),
    /** Create an agent: `account.agents.create`. */
    agentsCreate: (
      request: Operations['account.agents.create']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.agents.create']>(
        options,
        OPERATIONS['account.agents.create'],
        request,
        init
      ),
    /** Read an agent: `account.agents.get`. */
    agentsGet: (
      request: Operations['account.agents.get']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.agents.get']>(
        options,
        OPERATIONS['account.agents.get'],
        request,
        init
      ),
    /** Change an agent: `account.agents.update`. */
    agentsUpdate: (
      request: Operations['account.agents.update']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.agents.update']>(
        options,
        OPERATIONS['account.agents.update'],
        request,
        init
      ),
    /** Deactivate an agent: `account.agents.deactivate`. */
    agentsDeactivate: (
      request: Operations['account.agents.deactivate']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.agents.deactivate']>(
        options,
        OPERATIONS['account.agents.deactivate'],
        request,
        init
      ),
    /** Reactivate an agent: `account.agents.reactivate`. */
    agentsReactivate: (
      request: Operations['account.agents.reactivate']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.agents.reactivate']>(
        options,
        OPERATIONS['account.agents.reactivate'],
        request,
        init
      ),
    /** List the agent sessions: `account.agentSessions.list`. */
    agentSessionsList: (
      request: Operations['account.agentSessions.list']['request'] = {},
      init?: CallInit
    ) =>
      callOperation<Operations['account.agentSessions.list']>(
        options,
        OPERATIONS['account.agentSessions.list'],
        request,
        init
      ),
    /** Look into an agent session: `account.agentSessions.get`. */
    agentSessionsGet: (
      request: Operations['account.agentSessions.get']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.agentSessions.get']>(
        options,
        OPERATIONS['account.agentSessions.get'],
        request,
        init
      ),
    /** List the tokens of a node: `account.agentSessions.nodeTokens.list`. */
    agentSessionsNodeTokensList: (
      request: Operations['account.agentSessions.nodeTokens.list']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.agentSessions.nodeTokens.list']>(
        options,
        OPERATIONS['account.agentSessions.nodeTokens.list'],
        request,
        init
      ),
    /** End an agent session: `account.agentSessions.revoke`. */
    agentSessionsRevoke: (
      request: Operations['account.agentSessions.revoke']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.agentSessions.revoke']>(
        options,
        OPERATIONS['account.agentSessions.revoke'],
        request,
        init
      ),
    /** End every agent session: `account.agentSessions.revokeAll`. */
    agentSessionsRevokeAll: (
      request: Operations['account.agentSessions.revokeAll']['request'] = {},
      init?: CallInit
    ) =>
      callOperation<Operations['account.agentSessions.revokeAll']>(
        options,
        OPERATIONS['account.agentSessions.revokeAll'],
        request,
        init
      ),
    /** End a node by one of its tokens: `account.agentTokens.revoke`. */
    agentTokensRevoke: (
      request: Operations['account.agentTokens.revoke']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.agentTokens.revoke']>(
        options,
        OPERATIONS['account.agentTokens.revoke'],
        request,
        init
      ),
    /** File an approval: `account.approvals.create`. */
    approvalsCreate: (
      request: Operations['account.approvals.create']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.approvals.create']>(
        options,
        OPERATIONS['account.approvals.create'],
        request,
        init
      ),
    /** Read where an approval stands: `account.approvals.get`. */
    approvalsGet: (
      request: Operations['account.approvals.get']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.approvals.get']>(
        options,
        OPERATIONS['account.approvals.get'],
        request,
        init
      ),
    /** Withdraw an approval: `account.approvals.withdraw`. */
    approvalsWithdraw: (
      request: Operations['account.approvals.withdraw']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.approvals.withdraw']>(
        options,
        OPERATIONS['account.approvals.withdraw'],
        request,
        init
      ),
    /** Preview the deletion: `account.deletion.get`. */
    deletionGet: (
      request: Operations['account.deletion.get']['request'] = {},
      init?: CallInit
    ) =>
      callOperation<Operations['account.deletion.get']>(
        options,
        OPERATIONS['account.deletion.get'],
        request,
        init
      ),
    /** Delete the account: `account.deletion.create`. */
    deletionCreate: (
      request: Operations['account.deletion.create']['request'],
      init?: CallInit
    ) =>
      callOperation<Operations['account.deletion.create']>(
        options,
        OPERATIONS['account.deletion.create'],
        request,
        init
      ),
    /** Read the notification preferences: `account.notificationPreferences.get`. */
    notificationPreferencesGet: (
      request: Operations['account.notificationPreferences.get']['request'] = {},
      init?: CallInit
    ) =>
      callOperation<Operations['account.notificationPreferences.get']>(
        options,
        OPERATIONS['account.notificationPreferences.get'],
        request,
        init
      ),
    /** Read the realm’s texts for the console: `account.textOverrides.get`. */
    textOverridesGet: (
      request: Operations['account.textOverrides.get']['request'] = {},
      init?: CallInit
    ) =>
      callOperation<Operations['account.textOverrides.get']>(
        options,
        OPERATIONS['account.textOverrides.get'],
        request,
        init
      ),
  };
}

export type AccountClient = ReturnType<typeof createAccountClient>;
