/**
 * TEST SUPPORT: a realm in memory, for the account console's tests and its
 * browser checks (#684). It plays the two public APIs the console is a client
 * of, the way QAuth answers them:
 *
 * - OpenID Connect: discovery, JWKS, the authorization endpoint (it signs the
 *   person in at once: the sign-in ceremony is the realm's, not the
 *   console's), the token endpoint (PKCE S256, `private_key_jwt` with the
 *   console's key, Bearer tokens, refresh rotation), revocation and
 *   end-session.
 * - The account API, under `/account/v1-rc.1/` on the issuer's origin: every
 *   call must carry a live access token; a read answers at once, and a change
 *   answers the fresh-authentication challenge of ACC-02 (`401
 *   insufficient_user_authentication`, `max_age="300"`, RFC 9470 §3) while
 *   the token's sign-in is older than five minutes, as `account.password.change`
 *   and the other credential operations do. It reads each person's sign-in
 *   methods (`/sign-in-methods`) and changes their password
 *   (`/password/change`) as QAuth does (#685): a wrong current password, a
 *   new one too short or on its breach list, and, once changed, every
 *   refresh token of the person ended. It lists, ends and signs out each
 *   person's sessions as QAuth does (#688), with no fresh sign-in asked:
 *   one session per person for the browser the console signs in through,
 *   kept across its sign-ins while it lives, as the realm's session cookie
 *   keeps it, and fixed others of the person's; the access token of a code
 *   names its session in `sid`, a refreshed one names none. It lists, reads,
 *   renames and removes each person's passkeys as QAuth does (#686): a read
 *   with its `ETag`, a rename as a JSON Merge Patch under `If-Match` with no
 *   fresh sign-in asked, a removal with one, refused for the account's last
 *   way to sign in (`last_credential`). Its authorization endpoint answers a
 *   passkey set-up (`qauth_action=setup_passkey`) by binding a new passkey
 *   to the person, unless a test has it decline. It sets up and removes each
 *   person's authenticator app and makes their recovery codes as QAuth does
 *   (#687), each with a fresh sign-in asked: a set-up binds nothing until a
 *   first code checks (RFC 6238, SHA-1, six digits, 30 seconds, a step of
 *   tolerance) and lapses in ten minutes; the account's first second factor
 *   answers its first set of ten codes; a new set stops the old one; the
 *   last second factor a test requires is refused (`second_factor_required`).
 *   It lists each person's security log and takes "this wasn't me" on a
 *   sign-in as QAuth does (#689), with no fresh sign-in asked: a page at a
 *   time, the newest first, of one kind when asked, with entries of every
 *   kind for the person and a sign-in entry for each new session of the
 *   browser the console signs in through; a report ends the session the
 *   sign-in started, with its refresh tokens, and is refused for an entry
 *   that is not the person's (`not_found`), or not a sign-in not yet
 *   reported, or the sign-in of the session the token names (`conflict`),
 *   which the log never offers to report.
 *   It reads each person's profile and changes it as QAuth does (#698), with
 *   no fresh sign-in asked: the fields of the realm's profile schema with
 *   their values, and the person's groups, under an `ETag` of the fields
 *   alone; a change is a JSON Merge Patch under `If-Match`, whole or
 *   nothing, refused `precondition_failed` when the profile changed since,
 *   and `unprocessable_content` naming each refused field and why.
 *   It reads each person's addresses and changes them as QAuth does (#690),
 *   each change with a fresh sign-in asked: an account with a password
 *   changes the address it signs in with (`use: sign_in`), one without adds
 *   or changes its contact address (`use: contact`), the other use and the
 *   address the account has already are a `conflict`, a realm a test has
 *   block it refuses a sign-in address change (`disabled_by_realm`), and its
 *   capped sender sends at most {@link FAKE_ADDRESS_CODE_CAP} codes per
 *   person (`too_many_requests`, `Retry-After`). A start mails an 8-digit
 *   code to the new address, valid ten minutes, and answers the same when
 *   the address is another account's, whose owner is mailed the "account
 *   already exists" notice instead, and no code goes out. The code completes
 *   the change: a wrong one is `invalid_code` and the fifth ends it; one that
 *   lapsed or ended is `not_found`; an address another account took since
 *   is a `conflict`. The old address is mailed the "address changed" notice;
 *   a new sign-in address ends the person's other sessions and every
 *   refresh token of theirs. What it mails is kept in its mailbox
 *   ({@link FakeAccountRealm.mailbox}).
 *   It lists each person's consents and removes one as QAuth does (#691),
 *   with no fresh sign-in asked: a page at a time, each app named by the
 *   client display rules, and a consent that is another person's, or was
 *   removed before, is `not_found`.
 *   It says what deleting an account removes and deletes it as QAuth does
 *   (#692), the deletion with a fresh sign-in asked: a request that does not
 *   confirm is a `validation_error`, and a realm a test has keep deletion for
 *   an admin refuses it (`disabled_by_realm`). A deletion ends the account's
 *   sessions, its access and refresh tokens and its consents, and mails its
 *   address, if any, the "account deleted" notice; its tokens are then no
 *   tokens of anyone's.
 *   It lists and removes each person's linked accounts and wallets as QAuth
 *   does (#1507), a removal with a fresh sign-in asked, refused for the
 *   account's last way to sign in (`last_credential`), and says in the sign-in
 *   methods which providers it offers and whether it offers wallet sign-in,
 *   none and off until a test says so ({@link FakeAccountRealm.offerLinks}).
 *   Its authorization endpoint answers a link (`qauth_link=<type>`,
 *   `qauth_action=link_wallet`) by binding an account at the provider, or a
 *   wallet when the person has a password, unless a test has it decline; a
 *   test may have the person cancel a sign-in instead (`access_denied`).
 *   It asks a passkey approval for one operation, which stands for those of
 *   later issues (#1665): {@link APPROVED_OPERATION}, `PUT
 *   /agents/{agentId}/root-ceiling`, with a fresh sign-in asked first. Without
 *   an approval that fits, it is `approval_required` and changes nothing. An
 *   approval is filed at `/approvals` for the operation, its path parameters
 *   and its body as they are, and for the agent as it stands: one of other
 *   values, or filed before the agent changed, does not fit. It is given or
 *   declined by a test ({@link FakeAccountRealm.answerApproval}), lives five
 *   minutes, is used once and is withdrawn while it is open; it reads as
 *   unknown to another person. An account with no passkey cannot file one
 *   (`passkey_required`).
 * - For a browser (`browser`, the browser checks' server alone): the person a
 *   {@link FAKE_REALM_PERSON_COOKIE} cookie names signs in, so a check can
 *   sign in a person of its own, and the passkey set-up is a page on
 *   `passkeyOrigin` where the browser's authenticator creates the passkey
 *   (WebAuthn, `navigator.credentials.create`) before the realm binds one
 *   and sends the browser back. The realm checks no attestation: the
 *   realm's own ceremony is tested with the realm. A link is a page too, the
 *   mock provider's or the mock wallet's, whose buttons link the person's
 *   account there or cancel. Its mailbox is a page,
 *   `/mailbox`, which lists what it mailed about the person the cookie names,
 *   the newest first, so a check can read the code a change sent.
 *
 * It records every request it is sent. {@link FakeAccountRealm.handle} answers
 * a `Request`, so `checks/serve.mts` serves it over HTTP with Node alone.
 * Erasable TypeScript only, for Node's type stripping. Never shipped: nothing
 * under `src/testing/` is part of the console's build.
 */
import { Buffer } from 'node:buffer';
import { createHash, createHmac, randomBytes, randomInt } from 'node:crypto';

import {
  base64url,
  type CryptoKey,
  exportJWK,
  generateKeyPair,
  importJWK,
  type JWK,
  jwtVerify,
  SignJWT,
} from 'jose';

import { SECURITY_LOG_KINDS } from '../components/security-log-data.ts';
import {
  FAKE_PROFILE,
  type FakeProfile,
  type FakeProfileField,
} from './fake-profile.ts';

export { FAKE_PROFILE, type FakeProfile, type FakeProfileField };

/** The console's client id at the fake realm. */
export const FAKE_CLIENT_ID = 'account-console';
/** The signed-in person's account. */
export const PERSON_SUBJECT = '2f6b8a1c-3d4e-4f5a-8b6c-7d8e9f0a1b2c';
/** Another person of the realm. */
export const OTHER_SUBJECT = '9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d';
/** The person's name in the ID token. */
export const PERSON_NAME = 'Ada Lovelace';

/**
 * The cookie, on the realm's origin, that names the person a browser signs in
 * as (a UUID), with the `browser` option: none signs in the person.
 */
export const FAKE_REALM_PERSON_COOKIE = 'fake-realm-person';

/** The cookie of a browser the realm asks before a sign-in, on a page of its own (the `browser` option). */
export const FAKE_REALM_ASKS_COOKIE = 'fake-realm-asks';

/** The fake realm's passkey set-up page, with the `browser` option. */
const SET_UP_PAGE_PATH = '/setup-passkey';

/** The page where the mock provider or wallet asks before it links, with the `browser` option. */
const LINK_PAGE_PATH = '/link';

/** The page of the realm's mailbox, for a browser. */
export const MAILBOX_PAGE_PATH = '/mailbox';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** The account API's prefix, on the issuer's origin. */
export const ACCOUNT_PREFIX = '/account/v1-rc.1/';

/** The one operation of the fake account API that needs a passkey approval. */
export const APPROVED_OPERATION = 'account.agents.rootCeiling.update';

/** How long the realm's approvals live, in milliseconds. */
export const FAKE_APPROVAL_LIFETIME_MS = 5 * 60_000;

/** An approval the account API holds. */
export interface FakeApproval {
  readonly id: string;
  readonly subject: string;
  readonly operation: string;
  /** The operation and the request it was filed for, and the agent's version then. */
  readonly binding: string;
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly status:
    | 'pending'
    | 'approved'
    | 'declined'
    | 'withdrawn'
    | 'used'
    | 'expired';
  readonly usedAt: number | null;
}

/** RFC 4648 base32's alphabet: an authenticator app's key and a recovery code are written in it. */
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** `bytes` in base32, without padding. */
function base32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let text = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      text += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  return bits > 0 ? text + BASE32[(value << (5 - bits)) & 31] : text;
}

/**
 * The code an authenticator app shows for `secret` (base32) at `at`
 * (milliseconds), RFC 6238 as ADR-020 §3 fixes it: HMAC-SHA-1, six digits,
 * 30-second steps. `step` moves it a step before or after.
 */
export function fakeTotpCode(
  secret: string,
  at = Date.now(),
  step = 0
): string {
  let bits = 0;
  let value = 0;
  const key: number[] = [];
  for (const char of secret) {
    value = (value << 5) | BASE32.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      key.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 30_000) + step));
  const mac = createHmac('sha1', Buffer.from(key)).update(counter).digest();
  const offset = (mac[mac.length - 1] ?? 0) & 15;
  const code = (mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return String(code).padStart(6, '0');
}

/** How long a set-up waits for its first code, as QAuth's does: ten minutes. */
const TOTP_ENROLMENT_MS = 10 * 60_000;

/** When the fake realm's recovery codes of a person given some were made. */
export const FAKE_RECOVERY_CODES_ISSUED_AT = '2026-11-18T16:45:12Z';

/** The trace id of the account API's problem answers. */
export const FAKE_TRACE_ID = '4c1d7e2a-9b3f-4a6e-8d5c-2f1e0a9b8c7d';

/** How recent a sign-in a change needs, in seconds: the account API's rule. */
const FRESH_SECONDS = 300;

/** Every person's password at the fake realm, until they change it. */
export const FAKE_PASSWORD = 'violet-anchor-meadow-41';

/** A password long enough that is on the fake realm's breach list. */
export const FAKE_LISTED_PASSWORD = 'qwertyuiopasdfghjkl';

/** The shortest new password the fake realm takes: QAuth's default policy. */
export const FAKE_MIN_LENGTH = 15;

/** When the person's password was set, until they change it: a fixed day, so every run of the UI checks shows the same page. */
export const FAKE_PASSWORD_SET_AT = '2026-08-14T17:02:45Z';

/** When the browser's session at the fake realm started and was last used: fixed, so every run of the UI checks shows the same page. */
export const FAKE_SESSION_STARTED_AT = '2026-12-21T08:14:05Z';
export const FAKE_SESSION_LAST_SEEN_AT = '2026-12-21T08:31:40Z';

/** The person's session on a phone, which the console may end. */
export const PHONE_SESSION_ID = '7c1e5a2b-4d3f-4b6a-9e8d-2f1a0b9c8d7e';
/** The person's session on another computer, where the realm knows no location. */
export const LAPTOP_SESSION_ID = 'a4b3c2d1-e5f6-4a7b-8c9d-0e1f2a3b4c5d';
/** Another person's session, which the person may not end. */
export const OTHER_PERSON_SESSION_ID = '5e6f7a8b-9c0d-4e1f-a2b3-c4d5e6f7a8b9';

/** A session at the fake realm, as `GET /sessions` lists it. */
interface FakeSession {
  readonly id: string;
  readonly subject: string;
  readonly createdAt: string;
  readonly lastSeenAt: string;
  readonly device: string;
  readonly location?: { readonly country: string; readonly region?: string };
  ended: boolean;
}

/** The sessions every fake realm starts with: the person's phone and laptop, and another person's. */
function seededSessions(): FakeSession[] {
  return [
    {
      id: PHONE_SESSION_ID,
      subject: PERSON_SUBJECT,
      createdAt: '2026-12-18T22:05:10Z',
      lastSeenAt: '2026-12-20T23:41:00Z',
      device: 'Safari on iPhone',
      location: { country: 'JP', region: 'Tokyo' },
      ended: false,
    },
    {
      id: LAPTOP_SESSION_ID,
      subject: PERSON_SUBJECT,
      createdAt: '2026-11-30T09:12:00Z',
      lastSeenAt: '2026-12-02T17:45:30Z',
      device: 'Edge on Windows',
      ended: false,
    },
    {
      id: OTHER_PERSON_SESSION_ID,
      subject: OTHER_SUBJECT,
      createdAt: '2026-12-01T10:00:00Z',
      lastSeenAt: '2026-12-01T10:30:00Z',
      device: 'Chrome on Android',
      ended: false,
    },
  ];
}

/** An entry of a person's security log at the fake realm, as `GET /security-log` lists it. */
interface FakeLogEntry {
  readonly id: string;
  readonly subject: string;
  readonly kind: (typeof SECURITY_LOG_KINDS)[number];
  readonly occurredAt: string;
  readonly initiator?: 'admin' | 'policy' | 'system';
  readonly delegated?: true;
  readonly device?: string;
  readonly location?: {
    readonly country: string;
    readonly region?: string;
    readonly city?: string;
  };
  readonly client?: {
    readonly client_id: string;
    readonly client_name?: string;
  };
  readonly credentialType?: 'password' | 'passkey' | 'totp' | 'recovery_codes';
  /** For a sign-in: the session it started, which a report ends. */
  readonly session?: string;
  /** For a sign-in: whether it was reported. */
  reported?: boolean;
}

/** The phone's sign-in of the person's log: from a new device, the phone's session's. */
export const PHONE_SIGN_IN_ENTRY_ID = 'e0000005-1a2b-4c3d-8e4f-5a6b7c8d9e0f';
/** The laptop's sign-in of the person's log, its session's. */
export const LAPTOP_SIGN_IN_ENTRY_ID = 'e0000018-1a2b-4c3d-8e4f-5a6b7c8d9e0f';
/** A sign-in of the person's log that was reported already. */
export const REPORTED_SIGN_IN_ENTRY_ID = 'e0000019-1a2b-4c3d-8e4f-5a6b7c8d9e0f';
/** The person's password change, which is no sign-in. */
export const PASSWORD_CHANGED_ENTRY_ID = 'e0000008-1a2b-4c3d-8e4f-5a6b7c8d9e0f';
/** The oldest entry of the person's log: a sign-in from a new device, on the second page. */
export const OLDEST_ENTRY_ID = 'e0000023-1a2b-4c3d-8e4f-5a6b7c8d9e0f';
/** Another person's sign-in. */
export const OTHER_PERSON_ENTRY_ID = 'f0000001-1a2b-4c3d-8e4f-5a6b7c8d9e0f';

/** How many entries the person's log holds besides the sign-ins of the console's browser. */
export const FAKE_LOG_SEEDED = 24;

const BERLIN = { country: 'DE', region: 'Berlin', city: 'Berlin' } as const;
const SHIBUYA = { country: 'JP', region: 'Tokyo', city: 'Shibuya' } as const;

/**
 * The security logs every fake realm starts with: the person's, with an entry
 * of every kind, of which three are sign-ins not yet reported (the phone's
 * and the laptop's, each of its session, and an old one) and one reported
 * already; and another person's sign-in.
 */
function seededLog(): FakeLogEntry[] {
  const id = (n: number) =>
    `e${String(n).padStart(7, '0')}-1a2b-4c3d-8e4f-5a6b7c8d9e0f`;
  const person = PERSON_SUBJECT;
  return [
    {
      id: id(1),
      subject: person,
      kind: 'second_factor_failed',
      occurredAt: '2026-12-20T23:58:12Z',
      device: 'Chrome on Windows',
      location: { country: 'BR', region: 'São Paulo', city: 'São Paulo' },
    },
    {
      id: id(2),
      subject: person,
      kind: 'consent_granted',
      occurredAt: '2026-12-20T14:02:33Z',
      device: 'Firefox on Linux',
      location: BERLIN,
      client: {
        client_id: 'https://notes.example.com',
        client_name: 'Example Notes',
      },
    },
    {
      id: id(3),
      subject: person,
      kind: 'session_ended',
      occurredAt: '2026-12-20T09:30:00Z',
      device: 'Edge on Windows',
    },
    {
      id: id(4),
      subject: person,
      kind: 'credential_added',
      occurredAt: '2026-12-18T22:07:45Z',
      device: 'Safari on iPhone',
      location: SHIBUYA,
      credentialType: 'passkey',
    },
    {
      id: PHONE_SIGN_IN_ENTRY_ID,
      subject: person,
      kind: 'new_device',
      occurredAt: '2026-12-18T22:05:10Z',
      device: 'Safari on iPhone',
      location: SHIBUYA,
      session: PHONE_SESSION_ID,
      reported: false,
    },
    {
      id: id(6),
      subject: person,
      kind: 'recovery_codes_regenerated',
      occurredAt: '2026-12-15T10:20:00Z',
      device: 'Firefox on Linux',
      location: BERLIN,
    },
    {
      id: id(7),
      subject: person,
      kind: 'recovery_code_used',
      occurredAt: '2026-12-12T07:45:10Z',
      device: 'Edge on Windows',
      location: { country: 'NL', region: 'North Holland', city: 'Amsterdam' },
    },
    {
      id: PASSWORD_CHANGED_ENTRY_ID,
      subject: person,
      kind: 'password_changed',
      occurredAt: '2026-12-10T18:00:00Z',
      device: 'Firefox on Linux',
      location: BERLIN,
    },
    {
      id: id(9),
      subject: person,
      kind: 'credential_removed',
      occurredAt: '2026-12-08T12:00:00Z',
      device: 'Firefox on Linux',
      credentialType: 'totp',
    },
    {
      id: id(10),
      subject: person,
      kind: 'credential_disabled',
      occurredAt: '2026-12-05T03:12:00Z',
      initiator: 'system',
      credentialType: 'password',
    },
    {
      id: id(11),
      subject: person,
      kind: 'recovery_codes_failed',
      occurredAt: '2026-12-05T03:10:00Z',
      initiator: 'system',
    },
    {
      id: id(12),
      subject: person,
      kind: 'send_ceiling_reached',
      occurredAt: '2026-12-04T21:00:00Z',
      initiator: 'system',
    },
    {
      id: id(13),
      subject: person,
      kind: 'identifier_changed',
      occurredAt: '2026-12-03T16:40:00Z',
      initiator: 'admin',
    },
    {
      id: id(14),
      subject: person,
      kind: 'setup_link_issued',
      occurredAt: '2026-12-03T16:35:00Z',
      initiator: 'admin',
    },
    {
      id: id(15),
      subject: person,
      kind: 'account_linked',
      occurredAt: '2026-12-02T17:45:30Z',
      device: 'Edge on Windows',
    },
    {
      id: id(16),
      subject: person,
      kind: 'account_unlinked',
      occurredAt: '2026-12-01T11:00:00Z',
      device: 'Edge on Windows',
    },
    {
      id: id(17),
      subject: person,
      kind: 'consent_revoked',
      occurredAt: '2026-11-30T19:20:00Z',
      delegated: true,
      client: { client_id: 'calendar-sync', client_name: 'Calendar Sync' },
    },
    {
      id: LAPTOP_SIGN_IN_ENTRY_ID,
      subject: person,
      kind: 'signed_in',
      occurredAt: '2026-11-30T09:12:00Z',
      device: 'Edge on Windows',
      session: LAPTOP_SESSION_ID,
      reported: false,
    },
    {
      id: REPORTED_SIGN_IN_ENTRY_ID,
      subject: person,
      kind: 'signed_in',
      occurredAt: '2026-11-20T08:00:00Z',
      device: 'Chrome on Android',
      location: { country: 'US' },
      reported: true,
    },
    {
      id: id(20),
      subject: person,
      kind: 'credential_added',
      occurredAt: FAKE_RECOVERY_CODES_ISSUED_AT,
      device: 'Firefox on Linux',
      location: BERLIN,
      credentialType: 'totp',
    },
    {
      id: id(21),
      subject: person,
      kind: 'consent_granted',
      occurredAt: '2026-11-15T12:00:00Z',
      initiator: 'policy',
      client: { client_id: 'cli-tool' },
    },
    {
      id: id(24),
      subject: person,
      kind: 'credential_removed',
      occurredAt: '2026-11-10T09:00:00Z',
      initiator: 'admin',
      credentialType: 'recovery_codes',
    },
    {
      id: id(22),
      subject: person,
      kind: 'credential_added',
      occurredAt: FAKE_PASSWORD_SET_AT,
      device: 'Firefox on Linux',
      location: BERLIN,
      credentialType: 'password',
    },
    {
      id: OLDEST_ENTRY_ID,
      subject: person,
      kind: 'new_device',
      occurredAt: '2026-08-14T17:00:00Z',
      device: 'Firefox on Linux',
      location: BERLIN,
      reported: false,
    },
    {
      id: OTHER_PERSON_ENTRY_ID,
      subject: OTHER_SUBJECT,
      kind: 'signed_in',
      occurredAt: '2026-12-01T10:00:00Z',
      device: 'Chrome on Android',
      session: OTHER_PERSON_SESSION_ID,
      reported: false,
    },
  ];
}

/** A passkey of a person, as the fake realm answers it. */
export interface FakePasskey {
  readonly id: string;
  readonly nickname: string;
  readonly provider?: string;
  readonly backedUp: boolean;
  readonly createdAt: string;
  readonly lastUsedAt: string | null;
}

/** The address a person with a password signs in with, until a change: notices go there too. */
export const FAKE_ADDRESS = 'person@example.com';

/** The contact address of a person who signs in without a password, while their methods say they have one. */
export const FAKE_CONTACT_ADDRESS = 'notices@example.com';

/** The address {@link OTHER_SUBJECT} signs in with: another account's. */
export const OTHER_ADDRESS = 'grace@example.com';

/** How many codes the fake realm's capped sender sends for one person: past it, `too_many_requests`. */
export const FAKE_ADDRESS_CODE_CAP = 5;

/** How long a mailed code works: the account API's ten minutes. */
const ADDRESS_CODE_MS = 10 * 60_000;

/** The wrong codes that end a started change: the fifth. */
const ADDRESS_CODE_ATTEMPTS = 5;

/** One mail the fake realm sent. */
export interface FakeMail {
  /** The address it went to. */
  readonly to: string;
  /** The account it is about. */
  readonly account: string;
  readonly kind:
    | 'address-code'
    | 'account-exists'
    | 'address-changed'
    | 'account-deleted';
  /** The code of an `address-code` mail. */
  readonly code?: string;
}

/** When the fake realm's set-up binds a passkey. */
export const FAKE_PASSKEY_CREATED_AT = '2026-12-21T08:20:00Z';

/** A provider the fake realm offers at sign-in, as `/sign-in-methods` names one. */
export interface FakeProvider {
  readonly provider: string;
  readonly providerName: string;
}

/** An account at another provider linked to a person's; its answer names the provider while it is offered. */
export interface FakeLinkedAccount {
  readonly id: string;
  readonly provider: string;
  readonly label?: string;
  readonly createdAt: string;
}

/** A person's linked wallet, as the fake realm answers one. */
export interface FakeWallet {
  readonly id: string;
  readonly credentialType?: string;
  readonly issuer?: string;
  readonly linkedAt: string;
}

/** When the fake realm links an account or a wallet. */
export const FAKE_LINKED_AT = '2026-12-22T09:15:00Z';

/** What the mock provider knows the person's account by. */
export const FAKE_LINK_LABEL = 'ada@work.example';

/** A person's sign-in methods, as a test sets them; the realm adds what it offers to link. */
export interface FakeSignInMethods {
  readonly password: {
    readonly set: boolean;
    readonly changedAt: string | null;
    readonly minLength: number;
    readonly maxLength: number;
  };
  readonly passkeys: { readonly count: number; readonly available: boolean };
  readonly totp: { readonly enabled: boolean };
  readonly recoveryCodes: { readonly remaining: number };
  readonly linkedAccounts: { readonly count: number };
  readonly hasContactAddress: boolean;
  readonly freshAuthenticationFactor: 'pop' | 'otp' | 'pwd';
}

/** Every person's sign-in methods until a test sets others: a password alone, passkeys offered. */
export const DEFAULT_SIGN_IN_METHODS: FakeSignInMethods = Object.freeze({
  password: {
    set: true,
    changedAt: FAKE_PASSWORD_SET_AT,
    minLength: FAKE_MIN_LENGTH,
    maxLength: 256,
  },
  passkeys: { count: 0, available: true },
  totp: { enabled: false },
  recoveryCodes: { remaining: 0 },
  linkedAccounts: { count: 0 },
  hasContactAddress: true,
  freshAuthenticationFactor: 'pwd',
});

/** A consent of a person at the fake realm, as `GET /consents` answers it. */
export interface FakeConsent {
  readonly id: string;
  readonly client_id: string;
  readonly client_name: string;
  readonly client: {
    readonly kind: 'cimd' | 'admin_registered' | 'federation' | 'unverified';
    readonly verifiedDomain?: {
      readonly host: string;
      readonly registrableDomain: string;
      readonly sharedHosting: boolean;
    };
    readonly declaredName?: string;
    readonly newClient: boolean;
  };
  readonly scopes: readonly string[];
  readonly grantedAt: string;
}

/** The consent of an app that registered itself: nothing about it is verified, and it is new. */
export const PRINTER_CONSENT_ID = 'c0000001-1a2b-4c3d-8e4f-5a6b7c8d9e0f';
/** The consent of an app whose details are published at its own host. */
export const NOTES_CONSENT_ID = 'c0000002-1a2b-4c3d-8e4f-5a6b7c8d9e0f';
/** The consent of an app an admin of the realm registered. */
export const DASHBOARD_CONSENT_ID = 'c0000003-1a2b-4c3d-8e4f-5a6b7c8d9e0f';
/** The consent of an app whose host is on a shared hosting service. */
export const SHARED_CONSENT_ID = 'c0000004-1a2b-4c3d-8e4f-5a6b7c8d9e0f';
/** Another person's consent, which the person may not remove. */
export const OTHER_PERSON_CONSENT_ID = 'd0000001-1a2b-4c3d-8e4f-5a6b7c8d9e0f';

/** The consents every person but {@link OTHER_SUBJECT} starts with, the newest first. */
const SEEDED_CONSENTS: readonly FakeConsent[] = [
  {
    id: PRINTER_CONSENT_ID,
    client_id: 'dcr-1a2b3c4d5e6f',
    client_name: 'Photo Printer',
    client: {
      kind: 'unverified',
      declaredName: 'Photo Printer',
      newClient: true,
    },
    scopes: ['openid', 'photos:read'],
    grantedAt: '2026-12-19T19:41:10Z',
  },
  {
    id: NOTES_CONSENT_ID,
    client_id: 'https://notes.example.com/oauth/client.json',
    client_name: 'Example Notes',
    client: {
      kind: 'cimd',
      verifiedDomain: {
        host: 'notes.example.com',
        registrableDomain: 'example.com',
        sharedHosting: false,
      },
      declaredName: 'Example Notes',
      newClient: false,
    },
    scopes: ['openid', 'profile', 'email', 'offline_access'],
    grantedAt: '2026-12-12T15:03:27Z',
  },
  {
    id: DASHBOARD_CONSENT_ID,
    client_id: 'team-dashboard',
    client_name: 'Team Dashboard',
    client: {
      kind: 'admin_registered',
      verifiedDomain: {
        host: 'dashboard.example.org',
        registrableDomain: 'example.org',
        sharedHosting: false,
      },
      declaredName: 'Team Dashboard',
      newClient: false,
    },
    scopes: ['openid', 'agent:readonly', 'reports:read'],
    grantedAt: '2026-11-04T09:30:00Z',
  },
  {
    id: SHARED_CONSENT_ID,
    client_id: 'https://quick-tasks.pages.example/client.json',
    client_name: 'Quick Tasks',
    client: {
      kind: 'cimd',
      verifiedDomain: {
        host: 'quick-tasks.pages.example',
        registrableDomain: 'quick-tasks.pages.example',
        sharedHosting: true,
      },
      declaredName: 'Quick Tasks',
      newClient: false,
    },
    scopes: ['openid', 'email'],
    grantedAt: '2026-10-02T06:20:00Z',
  },
];

/** The other person's one consent. */
const OTHER_CONSENTS: readonly FakeConsent[] = [
  {
    id: OTHER_PERSON_CONSENT_ID,
    client_id: 'dcr-9f8e7d6c5b4a',
    client_name: 'Private Journal',
    client: {
      kind: 'unverified',
      declaredName: 'Private Journal',
      newClient: false,
    },
    scopes: ['openid'],
    grantedAt: '2026-12-01T10:05:00Z',
  },
];

/** One request the console sent. */
export interface RecordedRequest {
  readonly method: string;
  readonly url: string;
  readonly headers: Headers;
  readonly body: string;
}

/** A change the account API made. */
export interface PerformedChange {
  readonly subject: string;
  readonly method: string;
  readonly path: string;
  readonly body: unknown;
}

interface IssuedCode {
  readonly subject: string;
  /** The browser's session at the realm the sign-in came through. */
  readonly sid: string;
  readonly challenge: string;
  readonly nonce: string;
  readonly redirectUri: string;
  /** How many seconds in the past its sign-in is dated. */
  readonly backdate: number;
  used: boolean;
}

interface IssuedToken {
  readonly subject: string;
  readonly authTime: number;
  readonly expiresAt: number;
  /** The session a code's token came through; a refreshed token names none. */
  readonly sid?: string;
}

/** A realm's own texts, by locale and message key. */
export type FakeTextOverrides = Readonly<
  Record<string, Readonly<Record<string, string>>>
>;

export interface FakeAccountRealmOptions {
  /** The realm's issuer, its OpenID endpoints under it and the account API on its origin. */
  readonly issuer: string;
  /** The public JWK of the console's client key. */
  readonly clientKey: JWK;
  /**
   * How recent a sign-in a change needs, in seconds: five minutes, the
   * account API's rule, by default. The browser checks, which sign in once
   * and run for longer, give a longer one.
   */
  readonly freshSeconds?: number;
  /**
   * How long an access token lives, in seconds: fifteen minutes, as QAuth's,
   * by default. A refreshed token names no session, so past it the person's
   * log no longer marks the console's sign-in as this browser's; the browser
   * checks, whose run outlasts fifteen minutes, give a longer one.
   */
  readonly tokenSeconds?: number;
  /**
   * The realm's pages a browser goes through, for the browser checks: the
   * person the {@link FAKE_REALM_PERSON_COOKIE} cookie names signs in, and a
   * passkey set-up is a page on `passkeyOrigin` (the realm's origin by a host
   * name, since WebAuthn takes no IP address as the relying party), where the
   * browser's authenticator creates the passkey. Without it the realm binds
   * the passkey as it answers the authorization request.
   */
  readonly browser?: { readonly passkeyOrigin: string };
}

export interface FakeAccountRealm {
  /** Every request the console sent, in order. */
  readonly requests: RecordedRequest[];
  /** The `fetch` to hand the console. */
  readonly fetch: (
    input: string | URL | Request,
    init?: RequestInit
  ) => Promise<Response>;
  /** Answer one request. */
  handle(request: Request): Promise<Response>;
  /** The authorization endpoint's answer to `authorizationUrl`: the console's callback URL. */
  authorize(authorizationUrl: string): string;
  /** Sign `subject` in at the next sign-ins. */
  signInAs(subject: string): void;
  /** Make the person's sign-in `seconds` older, as a change refuses past five minutes. */
  ageSignIn(seconds: number): void;
  /** Every token the realm issued: access, refresh and ID tokens. */
  readonly issuedTokens: () => readonly string[];
  /** The refresh tokens revoked so far. */
  readonly revokedTokens: () => readonly string[];
  /** The changes the account API made, in order. */
  readonly changes: () => readonly PerformedChange[];
  /** Make the account API answer every call `status` (default 503), or nothing at all (`unreachable`). */
  failAccountApi(options?: {
    readonly status?: number;
    readonly unreachable?: boolean;
  }): void;
  /**
   * Give `subject` the sessions and the security log the person of the tests
   * starts with, each with an id of its own.
   */
  giveHistory(subject: string): void;
  /** Give `subject` these sign-in methods, from now on. */
  setSignInMethods(subject: string, methods: FakeSignInMethods): void;
  /** `subject`'s password now. */
  passwordOf(subject: string): string;
  /** The ids of `subject`'s live sessions, in no order. */
  liveSessions(subject: string): readonly string[];
  /** The browser's live session at the realm for `subject`, which a new sign-in reuses. */
  browserSession(subject: string): string | undefined;
  /** Whether `refreshToken` was issued and has not been used or revoked. */
  refreshTokenLive(refreshToken: string): boolean;
  /**
   * Whether the access token of a code names its session in `sid` from now
   * on, as QAuth's does (the default); `false` makes it as a refreshed one.
   */
  nameSessionInTokens(named: boolean): void;
  /**
   * Give `subject` these passkeys, from now on: their sign-in methods then
   * count them. A person a test gives none and who adds none keeps the count
   * of their sign-in methods.
   */
  setPasskeys(subject: string, passkeys: readonly FakePasskey[]): void;
  /** `subject`'s passkeys now, the newest first. */
  passkeysOf(subject: string): readonly FakePasskey[];
  /**
   * Whether the passkey set-ups from now on bind no passkey, as when the
   * person stops before their device creates one, or the account is not
   * claimed yet; the code comes back all the same.
   */
  declinePasskeySetUps(declined: boolean): void;
  /** What the realm offers to link from now on: its providers, in order, and wallet sign-in. */
  offerLinks(offers: {
    readonly providers: readonly FakeProvider[];
    readonly wallets: boolean;
  }): void;
  /** Give `subject` these accounts at other providers, from now on. */
  setLinkedAccounts(
    subject: string,
    accounts: readonly FakeLinkedAccount[]
  ): void;
  /** `subject`'s linked accounts now, the newest first. */
  linkedAccountsOf(subject: string): readonly FakeLinkedAccount[];
  /** Give `subject` these wallets, from now on. */
  setWallets(subject: string, wallets: readonly FakeWallet[]): void;
  /** `subject`'s linked wallets now, the newest first. */
  walletsOf(subject: string): readonly FakeWallet[];
  /**
   * Whether the links from now on bind nothing, as when the credential could
   * not be accepted; the code comes back all the same.
   */
  declineLinks(declined: boolean): void;
  /** Whether the person cancels the sign-ins from now on: the realm answers `access_denied`, with no code. */
  cancelSignIns(cancelled: boolean): void;
  /** Date the sign-ins from now on `seconds` in the past, in their tokens and their ID token's `auth_time`. */
  backdateSignIns(seconds: number): void;
  /** The secret of `subject`'s set-up of an authenticator app waiting for its first code, if any. */
  totpEnrolmentOf(subject: string): string | undefined;
  /** The codes of `subject`'s current recovery code set, used or not; none without one. */
  recoveryCodesOf(subject: string): readonly string[];
  /**
   * Whether the realm requires a second factor of `subject` from now on: the
   * account API then refuses to remove the last one (`second_factor_required`).
   */
  requireSecondFactor(subject: string, required: boolean): void;
  /** `subject`'s profile now, as `/profile` answers it. */
  profileOf(subject: string): FakeProfile;
  /** Give `subject` this profile, from now on. */
  setProfile(subject: string, profile: FakeProfile): void;
  /**
   * The realm's own texts from now on (#1599), by locale and message key, as `/text-overrides`
   * answers them; none at first. With `subject`, for that person's pages alone: the browser
   * checks share the realm, and only the check of the texts is to see them.
   */
  setTextOverrides(overrides: FakeTextOverrides, subject?: string): void;
  /** `subject`'s addresses now, as `/addresses` answers them. */
  addressesOf(subject: string): {
    readonly signInAddress: string | null;
    readonly contactAddress: string | null;
  };
  /** Give `subject` these addresses, from now on. */
  setAddresses(
    subject: string,
    addresses: {
      readonly signInAddress: string | null;
      readonly contactAddress: string | null;
    }
  ): void;
  /** Whether the realm lets only an admin change a sign-in address from now on (`accounts.allowIdentifierChange` off). */
  blockAddressChanges(blocked: boolean): void;
  /** The code of `subject`'s started address change, if one waits and its code went out. */
  addressCodeOf(subject: string): string | undefined;
  /** Every mail the realm sent, in order. */
  mailbox(): readonly FakeMail[];
  /** `subject`'s consents now, the newest first. */
  consentsOf(subject: string): readonly FakeConsent[];
  /** Give `subject` these consents, from now on. */
  setConsents(subject: string, consents: readonly FakeConsent[]): void;
  /** Whether only an admin deletes an account from now on (`accounts.allowSelfDeletion` off). */
  blockSelfDeletion(blocked: boolean): void;
  /** Give `subject` this many clients and API keys of their own as a developer, from now on. */
  setDeveloperOwned(
    subject: string,
    owned: { readonly clients: number; readonly apiKeys: number }
  ): void;
  /** Whether `subject` deleted their account. */
  accountDeleted(subject: string): boolean;
  /** `subject`'s approvals as they stand now, in the order they were filed. */
  approvalsOf(subject: string): readonly FakeApproval[];
  /** The person approves or declines the pending approval `id` on the realm's page, in any browser. */
  answerApproval(id: string, answer: 'approved' | 'declined'): void;
}

/** A private JWK and its public half, for the console's client. */
export async function createClientKeyPair(): Promise<{
  privateJwk: JWK;
  publicJwk: JWK;
}> {
  const { privateKey, publicKey } = await generateKeyPair('ES256', {
    extractable: true,
  });
  const kid = 'account-console-test-key';
  return {
    privateJwk: { ...(await exportJWK(privateKey)), alg: 'ES256', kid },
    publicJwk: { ...(await exportJWK(publicKey)), alg: 'ES256', kid },
  };
}

const json = (
  status: number,
  body: unknown,
  headers: Record<string, string> = {}
) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });

const redirect = (location: string) =>
  new Response(null, { status: 302, headers: { location } });

const problem = (
  status: number,
  code: string,
  title: string,
  extra: Record<string, unknown> = {},
  headers: Record<string, string> = {}
) =>
  new Response(
    JSON.stringify({
      type: 'about:blank',
      title,
      status,
      code,
      trace_id: FAKE_TRACE_ID,
      ...extra,
    }),
    {
      status,
      headers: { 'content-type': 'application/problem+json', ...headers },
    }
  );

/** Why the account API refuses `value` for `field` (`FIELD_ERROR_REASONS` of its contract), if it does. */
function profileRefusal(
  field: FakeProfileField | undefined,
  value: string | null
): string | undefined {
  if (field === undefined) return 'unknown';
  if (!field.editable) return 'read_only';
  if (value === null) return field.required ? 'required' : undefined;
  if (value.length < (field.minLength ?? 1)) return 'too_short';
  if (value.length > field.maxLength) return 'too_long';
  if (/[<>]/.test(value)) return 'invalid_format';
  if (field.format === 'url' && !/^https?:\/\/[^\s/]+/.test(value))
    return 'invalid_format';
  if (field.type === 'date') {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return 'invalid_format';
    if (value < (field.min ?? value) || value > (field.max ?? value))
      return 'not_allowed';
  }
  if (
    field.options !== undefined &&
    !field.options.some((option) => option.value === value)
  ) {
    return 'not_allowed';
  }
  return undefined;
}

/** Create the realm and its signing key. */
export async function createFakeAccountRealm(
  options: FakeAccountRealmOptions
): Promise<FakeAccountRealm> {
  const { issuer } = options;
  const freshSeconds = options.freshSeconds ?? FRESH_SECONDS;
  const tokenSeconds = options.tokenSeconds ?? 900;
  const accountOrigin = new URL(issuer).origin;
  const { privateKey, publicKey } = await generateKeyPair('ES256');
  const signingJwk = {
    ...(await exportJWK(publicKey)),
    kid: 'fake-realm-key',
    alg: 'ES256',
  };
  const clientKey = (await importJWK(options.clientKey, 'ES256')) as CryptoKey;
  const metadata = {
    issuer,
    authorization_endpoint: `${issuer}/oauth/authorize`,
    token_endpoint: `${issuer}/oauth/token`,
    revocation_endpoint: `${issuer}/oauth/revoke`,
    end_session_endpoint: `${issuer}/oauth/end-session`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    authorization_response_iss_parameter_supported: true,
    code_challenge_methods_supported: ['S256'],
    id_token_signing_alg_values_supported: ['ES256'],
    token_endpoint_auth_methods_supported: ['private_key_jwt'],
  };

  const requests: RecordedRequest[] = [];
  const codes = new Map<string, IssuedCode>();
  let nextSubject = PERSON_SUBJECT;
  const accessTokens = new Map<string, IssuedToken>();
  const refreshTokens = new Map<
    string,
    { subject: string; authTime: number; used: boolean; sid?: string }
  >();
  const sessions: FakeSession[] = seededSessions();
  const log: FakeLogEntry[] = seededLog();
  /** The browser's session for each person, while it lives. */
  const browserSessions = new Map<string, string>();
  let namesSession = true;
  const usedAssertions = new Set<string>();
  const issued: string[] = [];
  const revoked: string[] = [];
  const changes: PerformedChange[] = [];
  const methodsOf = new Map<string, FakeSignInMethods>();
  const passwords = new Map<string, string>();
  const signInMethods = (subject: string) =>
    methodsOf.get(subject) ?? DEFAULT_SIGN_IN_METHODS;
  const passwordOf = (subject: string) =>
    passwords.get(subject) ?? FAKE_PASSWORD;
  let failure:
    | { readonly status?: number; readonly unreachable?: boolean }
    | undefined;
  let counter = 0;
  const passkeys = new Map<string, FakePasskey[]>();
  let setUpsDeclined = false;
  let offers: {
    readonly providers: readonly FakeProvider[];
    readonly wallets: boolean;
  } = {
    providers: [],
    wallets: false,
  };
  /** Each person's linked accounts and wallets, once a test or a link gave any. */
  const linkedAccounts = new Map<string, readonly FakeLinkedAccount[]>();
  const wallets = new Map<string, readonly FakeWallet[]>();
  let linksDeclined = false;
  let signInsCancelled = false;
  let backdate = 0;
  /** Each person's authenticator app, once the realm changed it: when it was added, or `null` once removed. */
  const totpApps = new Map<string, string | null>();
  /** Each person's set-up waiting for its first code. */
  const enrolments = new Map<
    string,
    { readonly secret: string; readonly expiresAt: number }
  >();
  /** Each person's recovery code set, once the realm made one. */
  const recoverySets = new Map<
    string,
    {
      readonly codes: readonly string[];
      readonly issuedAt: string;
      used: number;
    }
  >();
  const secondFactorRequired = new Set<string>();
  /** Each person's profile, once a test or a change set it. */
  const profiles = new Map<string, FakeProfile>();
  const profileHeld = (subject: string) =>
    profiles.get(subject) ?? FAKE_PROFILE;
  /** Each person's addresses, once a test or a change set them. */
  const addresses = new Map<
    string,
    {
      readonly signInAddress: string | null;
      readonly contactAddress: string | null;
    }
  >([
    [
      OTHER_SUBJECT,
      { signInAddress: OTHER_ADDRESS, contactAddress: OTHER_ADDRESS },
    ],
  ]);
  /** Each person's started address change, waiting for its code. */
  const addressChanges = new Map<
    string,
    {
      readonly use: 'sign_in' | 'contact';
      readonly address: string;
      /** `null` when the address is another account's: no code went out. */
      readonly code: string | null;
      readonly expiresAt: number;
      attempts: number;
    }
  >();
  /** How many codes the capped sender sent for each person. */
  const codesSent = new Map<string, number>();
  const mail: FakeMail[] = [];
  let addressChangesBlocked = false;
  let textOverrides: FakeTextOverrides = {};
  const textOverridesOf = new Map<string, FakeTextOverrides>();
  /** `subject`'s addresses: as set, else as their sign-in methods say. */
  const addressesHeld = (subject: string) => {
    const set = addresses.get(subject);
    if (set !== undefined) return set;
    const methods = signInMethods(subject);
    return methods.password.set
      ? { signInAddress: FAKE_ADDRESS, contactAddress: FAKE_ADDRESS }
      : {
          signInAddress: null,
          contactAddress: methods.hasContactAddress
            ? FAKE_CONTACT_ADDRESS
            : null,
        };
  };
  /** The account other than `subject` that signs in with `address`, if any. */
  const holderOf = (subject: string, address: string): string | undefined =>
    [...addresses].find(
      ([other, held]) =>
        other !== subject && held.signInAddress?.toLowerCase() === address
    )?.[0];
  /** Whether `subject` has an authenticator app: as the realm changed it, else as a test set it. */
  const totpOn = (subject: string): boolean => {
    const app = totpApps.get(subject);
    return app === undefined
      ? signInMethods(subject).totp.enabled
      : app !== null;
  };
  let selfDeletionBlocked = false;
  /** What each developer owns, once a test said so. */
  const developerOwned = new Map<
    string,
    { readonly clients: number; readonly apiKeys: number }
  >();
  const deletedAccounts = new Set<string>();
  const approvals = new Map<string, FakeApproval>();
  /** How often each agent's ceiling changed: an approval fits the agent as it was. */
  const agentVersions = new Map<string, number>();
  /** `subject`'s passkeys, the newest first. */
  const consents = new Map<string, readonly FakeConsent[]>();
  const consentsHeld = (subject: string): readonly FakeConsent[] =>
    consents.get(subject) ??
    (subject === OTHER_SUBJECT ? OTHER_CONSENTS : SEEDED_CONSENTS);
  const passkeysHeld = (subject: string): readonly FakePasskey[] =>
    [...(passkeys.get(subject) ?? [])].sort(
      (a, b) =>
        b.createdAt.localeCompare(a.createdAt) || b.id.localeCompare(a.id)
    );
  /** `subject`'s linked accounts and wallets, the newest first. */
  const linkedHeld = (subject: string): readonly FakeLinkedAccount[] =>
    [...(linkedAccounts.get(subject) ?? [])].sort((a, b) =>
      b.createdAt.localeCompare(a.createdAt)
    );
  const walletsHeld = (subject: string): readonly FakeWallet[] =>
    [...(wallets.get(subject) ?? [])].sort((a, b) =>
      b.linkedAt.localeCompare(a.linkedAt)
    );
  /**
   * `subject`'s sign-in methods, their passkeys and links counted once the
   * realm keeps any for them, with what the realm offers to link.
   */
  const methodsAnswered = (subject: string) => {
    const methods = signInMethods(subject);
    const held = passkeys.get(subject);
    const set = recoverySets.get(subject);
    return {
      ...methods,
      ...(held === undefined
        ? {}
        : { passkeys: { ...methods.passkeys, count: held.length } }),
      totp: { enabled: totpOn(subject) },
      ...(set === undefined
        ? {}
        : { recoveryCodes: { remaining: set.codes.length - set.used } }),
      linkedAccounts: {
        count:
          linkedAccounts.has(subject) || wallets.has(subject)
            ? linkedHeld(subject).length + walletsHeld(subject).length
            : methods.linkedAccounts.count,
        providers: offers.providers,
      },
      wallets: {
        count: walletsHeld(subject).length,
        available: offers.wallets,
      },
    };
  };

  /** Whether the request carries a valid assertion of the console's key. */
  async function clientAuthenticated(body: URLSearchParams): Promise<boolean> {
    const assertion = body.get('client_assertion');
    if (
      assertion === null ||
      body.get('client_assertion_type') !==
        'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
    ) {
      return false;
    }
    try {
      const { payload } = await jwtVerify(assertion, clientKey, {
        issuer: FAKE_CLIENT_ID,
        subject: FAKE_CLIENT_ID,
        audience: issuer,
      });
      if (typeof payload.jti !== 'string' || usedAssertions.has(payload.jti))
        return false;
      usedAssertions.add(payload.jti);
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Tokens for `subject`. `sid` is the session the sign-in came through: a
   * code's access token names it, as QAuth's account token does; a refreshed
   * one (`named: false`) does not, though its family keeps it.
   */
  function issueTokens(
    subject: string,
    authTime: number,
    sid?: string,
    named = true
  ): Record<string, unknown> {
    counter += 1;
    const accessToken = `fake-access-token-${counter}-${crypto.randomUUID()}`;
    const refreshToken = `fake-refresh-token-${counter}-${crypto.randomUUID()}`;
    accessTokens.set(accessToken, {
      subject,
      authTime,
      expiresAt: Math.floor(Date.now() / 1000) + tokenSeconds,
      ...(sid !== undefined && named ? { sid } : {}),
    });
    refreshTokens.set(refreshToken, {
      subject,
      authTime,
      used: false,
      ...(sid === undefined ? {} : { sid }),
    });
    issued.push(accessToken, refreshToken);
    return {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: tokenSeconds,
      refresh_token: refreshToken,
      scope: 'openid qauth:account:read qauth:account:write',
    };
  }

  async function token(text: string): Promise<Response> {
    const body = new URLSearchParams(text);
    if (!(await clientAuthenticated(body)))
      return json(401, { error: 'invalid_client' });
    if (body.get('grant_type') === 'refresh_token') {
      const presented = refreshTokens.get(body.get('refresh_token') ?? '');
      if (presented === undefined || presented.used)
        return json(400, { error: 'invalid_grant' });
      presented.used = true;
      return json(
        200,
        issueTokens(presented.subject, presented.authTime, presented.sid, false)
      );
    }
    const code = codes.get(body.get('code') ?? '');
    const verifier = body.get('code_verifier') ?? '';
    const challenge = base64url.encode(
      new Uint8Array(
        await crypto.subtle.digest(
          'SHA-256',
          new TextEncoder().encode(verifier)
        )
      )
    );
    if (
      code === undefined ||
      code.used ||
      code.redirectUri !== body.get('redirect_uri') ||
      challenge !== code.challenge
    ) {
      return json(400, { error: 'invalid_grant' });
    }
    code.used = true;
    const now = Math.floor(Date.now() / 1000) - code.backdate;
    const idToken = await new SignJWT({
      nonce: code.nonce,
      auth_time: now,
      sid: code.sid,
      name: PERSON_NAME,
      amr: ['pwd'],
    })
      .setProtectedHeader({ alg: 'ES256', typ: 'JWT', kid: 'fake-realm-key' })
      .setIssuer(issuer)
      .setSubject(code.subject)
      .setAudience(FAKE_CLIENT_ID)
      .setIssuedAt(now + code.backdate)
      .setExpirationTime(now + code.backdate + tokenSeconds)
      .sign(privateKey);
    issued.push(idToken);
    return json(200, {
      ...issueTokens(code.subject, now, code.sid, namesSession),
      id_token: idToken,
    });
  }

  /** A code for `subject`, and the callback that carries it. */
  function issueCode(query: URLSearchParams, subject: string): string {
    counter += 1;
    const code = `fake-code-${counter}-${crypto.randomUUID()}`;
    const redirectUri = query.get('redirect_uri') ?? '';
    codes.set(code, {
      subject,
      sid: browserSessionFor(subject),
      challenge: query.get('code_challenge') ?? '',
      nonce: query.get('nonce') ?? '',
      redirectUri,
      backdate,
      used: false,
    });
    const callback = new URL(redirectUri);
    callback.searchParams.set('code', code);
    callback.searchParams.set('state', query.get('state') ?? '');
    callback.searchParams.set('iss', issuer);
    return callback.href;
  }

  /** The callback of a sign-in the person cancelled: `access_denied`, and no code. */
  function cancelledCallback(query: URLSearchParams): string {
    const callback = new URL(query.get('redirect_uri') ?? '');
    callback.searchParams.set('error', 'access_denied');
    callback.searchParams.set('state', query.get('state') ?? '');
    callback.searchParams.set('iss', issuer);
    return callback.href;
  }

  /** What an authorization request asks to link: a provider the realm offers, a wallet, or nothing. */
  function linkAsked(
    query: URLSearchParams
  ): FakeProvider | 'wallet' | undefined {
    if (query.get('qauth_action') === 'link_wallet')
      return offers.wallets ? 'wallet' : undefined;
    return offers.providers.find(
      ({ provider }) => provider === query.get('qauth_link')
    );
  }

  /**
   * Link `target` to `subject`'s account, as the realm's pages do once the
   * person proved both: an account at a provider they have none of yet, or a
   * wallet when they have a password, in place of the one they have, as QAuth
   * links one by default (one wallet for each account, ADR-009); nothing while
   * a test has links decline.
   */
  function link(subject: string, target: FakeProvider | 'wallet'): void {
    if (linksDeclined) return;
    if (target === 'wallet') {
      if (!signInMethods(subject).password.set) return;
      const [replaced, ...others] = walletsHeld(subject);
      const id = replaced?.id ?? crypto.randomUUID();
      wallets.set(subject, [
        ...others,
        {
          id,
          credentialType: 'urn:eudi:pid:1',
          issuer: 'https://pid.example',
          linkedAt: FAKE_LINKED_AT,
        },
      ]);
      changes.push({
        subject,
        method: 'LINK',
        path: `/wallets/${id}`,
        body: undefined,
      });
      return;
    }
    const id = crypto.randomUUID();
    const { provider } = target;
    const held = linkedHeld(subject);
    if (held.some((account) => account.provider === provider)) return;
    linkedAccounts.set(subject, [
      ...held,
      { id, provider, label: FAKE_LINK_LABEL, createdAt: FAKE_LINKED_AT },
    ]);
    changes.push({
      subject,
      method: 'LINK',
      path: `/linked-accounts/${id}`,
      body: undefined,
    });
  }

  function authorize(authorizationUrl: string): string {
    const query = new URL(authorizationUrl).searchParams;
    if (signInsCancelled) return cancelledCallback(query);
    const callback = issueCode(query, nextSubject);
    if (query.get('qauth_action') === 'setup_passkey')
      setUpPasskey(nextSubject);
    const target = linkAsked(query);
    if (target !== undefined) link(nextSubject, target);
    return callback;
  }

  /** The links and the sign-ins a browser is asked about, by the id its page carries. */
  const linking = new Map<
    string,
    {
      readonly flow: string;
      readonly subject: string;
      readonly target: FakeProvider | 'wallet' | 'signIn';
      readonly query: URLSearchParams;
    }
  >();

  /** The set-ups a browser is on, by the id its page carries. */
  const setUps = new Map<
    string,
    {
      readonly flow: string;
      readonly subject: string;
      readonly callback: string;
    }
  >();

  /** The person a browser's {@link FAKE_REALM_PERSON_COOKIE} names, else the person. */
  function personOf(request: Request): string {
    for (const pair of (request.headers.get('cookie') ?? '').split(';')) {
      const [name, value] = pair.trim().split('=');
      if (
        name === FAKE_REALM_PERSON_COOKIE &&
        value !== undefined &&
        UUID.test(value)
      ) {
        return value;
      }
    }
    return nextSubject;
  }

  /**
   * The authorization endpoint, for a browser (the `browser` option): the
   * person its cookie names signs in at once; a passkey set-up goes on to
   * the set-up page first, and a link to the mock provider's or wallet's. One
   * that holds {@link FAKE_REALM_ASKS_COOKIE} is asked first.
   */
  function authorizeBrowser(request: Request, passkeyOrigin: string): Response {
    const query = new URL(request.url).searchParams;
    const subject = personOf(request);
    const asks = (request.headers.get('cookie') ?? '')
      .split(';')
      .some((pair) => pair.trim().startsWith(`${FAKE_REALM_ASKS_COOKIE}=`));
    const target = linkAsked(query) ?? (asks ? 'signIn' : undefined);
    if (target !== undefined) {
      const id = crypto.randomUUID();
      linking.set(id, { flow: id, subject, target, query });
      return redirect(`${accountOrigin}${LINK_PAGE_PATH}?flow=${id}`);
    }
    const callback = issueCode(query, subject);
    if (query.get('qauth_action') !== 'setup_passkey')
      return redirect(callback);
    const flow = crypto.randomUUID();
    setUps.set(flow, { flow, subject, callback });
    return redirect(`${passkeyOrigin}${SET_UP_PAGE_PATH}?flow=${flow}`);
  }

  const escape = (text: string) =>
    text.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);

  /**
   * The mock provider's page, the mock wallet's, or the realm's own before a
   * sign-in: Continue links the person's account there, or signs them in, and
   * Cancel does neither. Either way the browser
   * goes back to the console's callback.
   */
  function linkPage(flow: string): Response {
    const asked = linking.get(flow);
    if (asked === undefined) return new Response('not found', { status: 404 });
    const name =
      asked.target === 'wallet'
        ? 'Mock wallet'
        : asked.target === 'signIn'
          ? 'Sign in'
          : escape(asked.target.providerName);
    return new Response(
      `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>${name}</title></head>
<body>
<main>
<h1>${name}</h1>
<form method="post" action="${LINK_PAGE_PATH}">
<input type="hidden" name="flow" value="${asked.flow}">
<button type="submit" name="answer" value="continue">Continue</button>
<button type="submit" name="answer" value="cancel">Cancel</button>
</form>
</main>
</body>
</html>
`,
      {
        status: 200,
        headers: {
          'content-type': 'text/html; charset=utf-8',
          'cache-control': 'no-store',
        },
      }
    );
  }

  /** The link page's post: the account or the wallet linked, unless cancelled, then the callback. */
  function linkAnswered(text: string): Response {
    const form = new URLSearchParams(text);
    const asked = linking.get(form.get('flow') ?? '');
    if (asked === undefined) return new Response('not found', { status: 404 });
    linking.delete(asked.flow);
    const cancelled = form.get('answer') !== 'continue';
    if (!cancelled && asked.target !== 'signIn')
      link(asked.subject, asked.target);
    return new Response(null, {
      status: 303,
      headers: {
        location: cancelled
          ? cancelledCallback(asked.query)
          : issueCode(asked.query, asked.subject),
      },
    });
  }

  /**
   * The mailbox page: what the realm mailed about `subject`, the newest
   * first, each with its kind, its address and its code, if any.
   */
  function mailboxPage(subject: string): Response {
    const items = mail
      .filter((sent) => sent.account === subject)
      .reverse()
      .map(
        (sent) =>
          `<li data-mail="${sent.kind}">${escape(sent.to)}${
            sent.code === undefined
              ? ''
              : ` <code data-mail-code="">${sent.code}</code>`
          }</li>`
      )
      .join('');
    return new Response(
      `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Mailbox</title></head>
<body><main><h1>Mailbox</h1><ul>${items}</ul></main></body>
</html>`,
      {
        status: 200,
        headers: {
          'content-type': 'text/html; charset=utf-8',
          'cache-control': 'no-store',
        },
      }
    );
  }

  /**
   * The set-up page: Create a passkey asks the browser's authenticator for a
   * new credential of the page's host, then posts its id; Not now posts none.
   * Either way the browser goes back to the console's callback.
   */
  function setUpPage(flow: string): Response {
    // The page carries the id the realm made, never the query's text.
    const setUp = setUps.get(flow);
    if (setUp === undefined) return new Response('not found', { status: 404 });
    const html = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Create a passkey</title></head>
<body>
<main>
<h1>Create a passkey</h1>
<form method="post" action="${SET_UP_PAGE_PATH}">
<input type="hidden" name="flow" value="${setUp.flow}">
<input type="hidden" name="credential" value="">
<button type="button" id="create">Create a passkey</button>
<button type="submit">Not now</button>
</form>
<p id="failed" hidden>The passkey was not created.</p>
</main>
<script>
const form = document.querySelector('form');
const bytes = (count) => crypto.getRandomValues(new Uint8Array(count));
document.getElementById('create').addEventListener('click', async () => {
  try {
    const credential = await navigator.credentials.create({
      publicKey: {
        rp: { id: location.hostname, name: 'Fake realm' },
        user: { id: bytes(16), name: 'ada@example.com', displayName: 'Ada Lovelace' },
        challenge: bytes(32),
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
      },
    });
    form.elements.credential.value = credential.id;
    form.submit();
  } catch {
    document.getElementById('failed').hidden = false;
  }
});
</script>
</body>
</html>
`;
    return new Response(html, {
      status: 200,
      headers: {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
      },
    });
  }

  /** The set-up page's post: a passkey bound when the browser created one, then the callback. */
  function setUpDone(text: string): Response {
    const form = new URLSearchParams(text);
    const flow = form.get('flow') ?? '';
    const setUp = setUps.get(flow);
    if (setUp === undefined) return new Response('not found', { status: 404 });
    setUps.delete(flow);
    if ((form.get('credential') ?? '') !== '') setUpPasskey(setUp.subject);
    return new Response(null, {
      status: 303,
      headers: { location: setUp.callback },
    });
  }

  /**
   * The realm's passkey set-up, as its pages run it once the person signed
   * in again: a new passkey bound to `subject`, unless a test has the set-ups
   * decline or the realm offers no passkeys.
   */
  function setUpPasskey(subject: string): void {
    if (setUpsDeclined || !signInMethods(subject).passkeys.available) return;
    const id = crypto.randomUUID();
    const held = passkeys.get(subject) ?? [];
    passkeys.set(subject, [
      ...held,
      {
        id,
        nickname: 'Firefox on Linux',
        backedUp: false,
        createdAt: FAKE_PASSKEY_CREATED_AT,
        lastUsedAt: null,
      },
    ]);
    changes.push({
      subject,
      method: 'SETUP',
      path: `/passkeys/${id}`,
      body: undefined,
    });
  }

  /**
   * `GET /linked-accounts` and `GET /wallets`, as QAuth answers them: `items`,
   * the newest first, a page at a time.
   */
  function listLinks(
    items: readonly unknown[],
    query: URLSearchParams
  ): Response {
    const limitText = query.get('limit') ?? '50';
    const limit = /^\d{1,3}$/.test(limitText) ? Number(limitText) : 0;
    if (limit < 1 || limit > 200)
      return problem(400, 'validation_error', 'Bad Request');
    const cursor = query.get('cursor');
    const offset =
      cursor === null
        ? 0
        : Number(Buffer.from(cursor, 'base64url').toString('utf8') || 'none');
    if (!Number.isInteger(offset) || offset < 0) {
      return problem(400, 'invalid_cursor', 'Bad Request');
    }
    return json(
      200,
      {
        items: items.slice(offset, offset + limit),
        nextCursor:
          offset + limit < items.length
            ? Buffer.from(String(offset + limit), 'utf8').toString('base64url')
            : null,
      },
      { 'cache-control': 'no-store' }
    );
  }

  /**
   * `DELETE /linked-accounts/{id}` and `DELETE /wallets/{id}`, as QAuth
   * answers them: a recent sign-in, then a link that is not the person's is
   * not found, and the account's last way to sign in is kept.
   */
  function removeLink(held: IssuedToken, path: string): Response {
    const challenged = freshChallenge(held);
    if (challenged !== undefined) return challenged;
    const { subject } = held;
    const [, list, id] =
      /^\/(linked-accounts|wallets)\/([0-9a-f-]{36})$/.exec(path) ?? [];
    const accounts = linkedHeld(subject);
    const cards = walletsHeld(subject);
    if (
      !(list === 'wallets' ? cards : accounts).some(
        (candidate) => candidate.id === id
      )
    ) {
      return problem(404, 'not_found', 'Not Found');
    }
    const methods = methodsAnswered(subject);
    if (
      !methods.password.set &&
      methods.passkeys.count === 0 &&
      methods.linkedAccounts.count === 1
    ) {
      return problem(409, 'last_credential', 'Conflict');
    }
    if (list === 'wallets') {
      wallets.set(
        subject,
        cards.filter((candidate) => candidate.id !== id)
      );
    } else {
      linkedAccounts.set(
        subject,
        accounts.filter((candidate) => candidate.id !== id)
      );
    }
    changes.push({ subject, method: 'DELETE', path, body: undefined });
    return new Response(null, {
      status: 204,
      headers: { 'cache-control': 'no-store' },
    });
  }

  /** A passkey's strong `ETag`, from its name, as QAuth's changes with its representation. */
  const passkeyTag = (passkey: FakePasskey) =>
    `"${base64url.encode(new TextEncoder().encode(`${passkey.id}:${passkey.nickname}`))}"`;

  /** `GET /passkeys`, as QAuth answers it: the newest first, a page at a time. */
  function listPasskeys(held: IssuedToken, query: URLSearchParams): Response {
    const limitText = query.get('limit') ?? '50';
    const limit = /^\d{1,3}$/.test(limitText) ? Number(limitText) : 0;
    if (limit < 1 || limit > 200)
      return problem(400, 'validation_error', 'Bad Request');
    const cursor = query.get('cursor');
    let offset: number;
    try {
      offset = cursor === null ? 0 : Number(atob(cursor));
    } catch {
      offset = Number.NaN;
    }
    if (!Number.isInteger(offset) || offset < 0) {
      return problem(400, 'invalid_cursor', 'Bad Request');
    }
    const all = passkeysHeld(held.subject);
    return json(
      200,
      {
        items: all.slice(offset, offset + limit),
        nextCursor:
          offset + limit < all.length ? btoa(String(offset + limit)) : null,
      },
      { 'cache-control': 'no-store' }
    );
  }

  /**
   * `GET`, `PATCH` and `DELETE /passkeys/{id}`, as QAuth answers them: a read
   * with its `ETag`; a rename with no fresh sign-in asked, as JSON Merge
   * Patch under `If-Match` (415, 428, 412); a removal after a recent sign-in,
   * refused for the account's last way to sign in. Another person's passkey
   * is not found, as one that never was.
   */
  function onePasskey(
    held: IssuedToken,
    request: Request,
    path: string,
    text: string
  ): Response {
    const id = /^\/passkeys\/([0-9a-f-]{36})$/.exec(path)?.[1];
    const mine = passkeys.get(held.subject) ?? [];
    const passkey = mine.find((candidate) => candidate.id === id);
    if (id === undefined || passkey === undefined)
      return problem(404, 'not_found', 'Not Found');
    if (request.method === 'GET') {
      return json(200, passkey, {
        etag: passkeyTag(passkey),
        'cache-control': 'no-store',
      });
    }
    if (request.method === 'PATCH') {
      if (
        request.headers.get('content-type') !== 'application/merge-patch+json'
      ) {
        return problem(415, 'unsupported_media_type', 'Unsupported Media Type');
      }
      const match = request.headers.get('if-match');
      if (match === null)
        return problem(428, 'precondition_required', 'Precondition Required');
      if (match !== passkeyTag(passkey)) {
        return problem(412, 'precondition_failed', 'Precondition Failed');
      }
      const body = JSON.parse(text) as Record<string, unknown>;
      const nickname = body['nickname'];
      if (
        typeof nickname !== 'string' ||
        nickname.length < 1 ||
        nickname.length > 64
      ) {
        return problem(400, 'validation_error', 'Bad Request', {
          errors: [{ field: 'nickname', reason: 'invalid' }],
        });
      }
      const renamed = { ...passkey, nickname };
      passkeys.set(
        held.subject,
        mine.map((candidate) => (candidate.id === id ? renamed : candidate))
      );
      changes.push({ subject: held.subject, method: 'PATCH', path, body });
      return json(200, renamed, {
        etag: passkeyTag(renamed),
        'cache-control': 'no-store',
      });
    }
    if (request.method !== 'DELETE')
      return problem(405, 'method_not_allowed', 'Method Not Allowed');
    const challenged = freshChallenge(held);
    if (challenged !== undefined) return challenged;
    const methods = methodsAnswered(held.subject);
    if (
      !methods.password.set &&
      mine.length === 1 &&
      methods.linkedAccounts.count === 0
    ) {
      return problem(409, 'last_credential', 'Conflict');
    }
    passkeys.set(
      held.subject,
      mine.filter((candidate) => candidate.id !== id)
    );
    changes.push({
      subject: held.subject,
      method: 'DELETE',
      path,
      body: undefined,
    });
    return new Response(null, {
      status: 204,
      headers: { 'cache-control': 'no-store' },
    });
  }

  /** The profile's strong `ETag`: a digest of its fields. The groups are not the person's to change. */
  const profileTag = ({ fields }: FakeProfile) =>
    `"${createHash('sha256').update(JSON.stringify(fields)).digest('base64url')}"`;

  /** `GET` and `PATCH /profile`, as QAuth answers them. */
  function profile(
    held: IssuedToken,
    request: Request,
    text: string
  ): Response {
    const current = profileHeld(held.subject);
    const answer = (shown: FakeProfile) =>
      json(200, shown, {
        etag: profileTag(shown),
        'cache-control': 'no-store',
      });
    if (request.method === 'GET') return answer(current);
    if (
      request.headers.get('content-type') !== 'application/merge-patch+json'
    ) {
      return problem(415, 'unsupported_media_type', 'Unsupported Media Type');
    }
    const match = request.headers.get('if-match');
    if (match === null)
      return problem(428, 'precondition_required', 'Precondition Required');
    if (match !== profileTag(current)) {
      return problem(412, 'precondition_failed', 'Precondition Failed');
    }
    const body = JSON.parse(text) as {
      readonly fields?: Record<string, string | null>;
    };
    const change = body.fields;
    if (change === undefined)
      return problem(400, 'validation_error', 'Bad Request');
    const errors = Object.entries(change).flatMap(([name, value]) => {
      const reason = profileRefusal(
        current.fields.find((field) => field.name === name),
        value
      );
      return reason === undefined
        ? []
        : [
            {
              pointer: `/fields/${name}`,
              message: 'The value was refused.',
              reason,
            },
          ];
    });
    if (errors.length > 0) {
      return problem(422, 'unprocessable_content', 'Unprocessable Content', {
        errors,
      });
    }
    const changed = {
      ...current,
      fields: current.fields.map((field) => ({
        ...field,
        value: Object.hasOwn(change, field.name)
          ? (change[field.name] ?? null)
          : field.value,
      })),
    };
    profiles.set(held.subject, changed);
    changes.push({
      subject: held.subject,
      method: 'PATCH',
      path: '/profile',
      body,
    });
    return answer(changed);
  }

  /** The fresh-authentication challenge, while the token's sign-in is older than the rule. */
  function freshChallenge(held: IssuedToken): Response | undefined {
    if (Math.floor(Date.now() / 1000) - held.authTime <= freshSeconds)
      return undefined;
    return problem(
      401,
      'insufficient_user_authentication',
      'Insufficient user authentication',
      { max_age: freshSeconds },
      {
        'www-authenticate': `Bearer error="insufficient_user_authentication", max_age="${freshSeconds}"`,
      }
    );
  }

  /**
   * The browser's live session at the realm for `subject`: the one it signed
   * in through before, while it lives, else a new one, as the realm's session
   * cookie keeps one across sign-ins.
   */
  function browserSessionFor(subject: string): string {
    const live = browserSessions.get(subject);
    if (
      live !== undefined &&
      sessions.some((session) => session.id === live && !session.ended)
    ) {
      return live;
    }
    const id = crypto.randomUUID();
    sessions.push({
      id,
      subject,
      createdAt: FAKE_SESSION_STARTED_AT,
      lastSeenAt: FAKE_SESSION_LAST_SEEN_AT,
      device: 'Firefox on Linux',
      location: { country: 'DE', region: 'Berlin' },
      ended: false,
    });
    // A new session is a sign-in, the newest entry of the person's log.
    log.push({
      id: crypto.randomUUID(),
      subject,
      kind: 'signed_in',
      occurredAt: FAKE_SESSION_STARTED_AT,
      device: 'Firefox on Linux',
      location: BERLIN,
      session: id,
      reported: false,
    });
    browserSessions.set(subject, id);
    return id;
  }

  /** End `session`: the refresh tokens its sign-ins started end with it. */
  function endSession(session: FakeSession): void {
    session.ended = true;
    for (const token of refreshTokens.values()) {
      if (token.sid === session.id) token.used = true;
    }
  }

  /** `GET /sessions`, as QAuth answers it: the live ones, the most recently used first. */
  function listSessions(held: IssuedToken, query: URLSearchParams): Response {
    const limitText = query.get('limit') ?? '20';
    const limit = /^\d{1,3}$/.test(limitText) ? Number(limitText) : 0;
    if (limit < 1 || limit > 100)
      return problem(400, 'validation_error', 'Bad Request');
    const cursor = query.get('cursor');
    let offset: number;
    try {
      offset = cursor === null ? 0 : Number(atob(cursor));
    } catch {
      offset = Number.NaN;
    }
    if (!Number.isInteger(offset) || offset < 0) {
      return problem(400, 'invalid_cursor', 'Bad Request');
    }
    const live = sessions
      .filter((session) => session.subject === held.subject && !session.ended)
      .sort((a, b) => b.lastSeenAt.localeCompare(a.lastSeenAt));
    const page = live.slice(offset, offset + limit);
    return json(
      200,
      {
        items: page.map((session) => ({
          id: session.id,
          current: session.id === held.sid,
          createdAt: session.createdAt,
          lastSeenAt: session.lastSeenAt,
          device: { label: session.device },
          ...(session.location === undefined
            ? {}
            : { location: session.location }),
        })),
        nextCursor:
          offset + limit < live.length ? btoa(String(offset + limit)) : null,
      },
      { 'cache-control': 'no-store' }
    );
  }

  /** `DELETE /sessions/{id}` and `POST /sessions/end-all`, as QAuth answers them. */
  function changeSessions(
    held: IssuedToken,
    method: string,
    path: string,
    body: unknown
  ): Response {
    if (method === 'POST' && path === '/sessions/end-all') {
      const keepCurrent =
        typeof body === 'object' &&
        body !== null &&
        (body as Record<string, unknown>)['keepCurrent'];
      if (keepCurrent !== undefined && typeof keepCurrent !== 'boolean') {
        return problem(400, 'validation_error', 'Bad Request');
      }
      const keep = keepCurrent === true ? held.sid : undefined;
      for (const session of sessions) {
        if (
          session.subject === held.subject &&
          !session.ended &&
          session.id !== keep
        ) {
          endSession(session);
        }
      }
      // Every refresh-token family of the person ends, the caller's own too.
      for (const token of refreshTokens.values()) {
        if (token.subject === held.subject) token.used = true;
      }
      changes.push({ subject: held.subject, method, path, body });
      return new Response(null, {
        status: 204,
        headers: { 'cache-control': 'no-store' },
      });
    }
    const id =
      method === 'DELETE'
        ? /^\/sessions\/([0-9a-f-]{36})$/.exec(path)?.[1]
        : undefined;
    if (id === undefined) return problem(404, 'not_found', 'Not Found');
    // Another person's session, or one that has ended, is not found, as one that never was.
    const session = sessions.find(
      (candidate) =>
        candidate.id === id &&
        candidate.subject === held.subject &&
        !candidate.ended
    );
    if (session === undefined) return problem(404, 'not_found', 'Not Found');
    endSession(session);
    changes.push({ subject: held.subject, method, path, body });
    return new Response(null, {
      status: 204,
      headers: { 'cache-control': 'no-store' },
    });
  }

  /**
   * Whether "this wasn't me" may be reported on `entry`: a sign-in not yet
   * reported, and not the one of the session the token names, which the
   * caller runs through.
   */
  function reportable(held: IssuedToken, entry: FakeLogEntry): boolean {
    return (
      entry.reported === false &&
      (held.sid === undefined || entry.session !== held.sid)
    );
  }

  /**
   * `GET /security-log`, as QAuth answers it: the person's entries, the newest
   * first, of one kind when asked, a page at a time; the cursor names where
   * the next page starts (base64url, opaque to the console).
   */
  function listSecurityLog(
    held: IssuedToken,
    query: URLSearchParams
  ): Response {
    const limitText = query.get('limit') ?? '50';
    const limit = /^\d{1,3}$/.test(limitText) ? Number(limitText) : 0;
    const kind = query.get('kind');
    if (
      limit < 1 ||
      limit > 200 ||
      (kind !== null &&
        !(SECURITY_LOG_KINDS as readonly string[]).includes(kind))
    ) {
      return problem(400, 'validation_error', 'Bad Request');
    }
    const cursor = query.get('cursor');
    const offset =
      cursor === null
        ? 0
        : /^[A-Za-z0-9_-]{1,512}$/.test(cursor)
          ? Number(Buffer.from(cursor, 'base64url').toString('utf8'))
          : Number.NaN;
    if (!Number.isInteger(offset) || offset < 0) {
      return problem(400, 'invalid_cursor', 'Bad Request');
    }
    // The newest first; of two at the same time, the one recorded last.
    const theirs = [...log]
      .reverse()
      .filter(
        (entry) =>
          entry.subject === held.subject &&
          (kind === null || entry.kind === kind)
      )
      .sort((a, b) => b.occurredAt.localeCompare(a.occurredAt));
    const page = theirs.slice(offset, offset + limit);
    return json(
      200,
      {
        items: page.map((entry) => ({
          id: entry.id,
          kind: entry.kind,
          occurredAt: entry.occurredAt,
          initiator: entry.initiator ?? 'user',
          delegated: entry.delegated === true,
          ...(entry.device === undefined
            ? {}
            : { device: { label: entry.device } }),
          ...(entry.location === undefined ? {} : { location: entry.location }),
          ...(entry.client === undefined ? {} : { client: entry.client }),
          ...(entry.credentialType === undefined
            ? {}
            : { credentialType: entry.credentialType }),
          reportable: reportable(held, entry),
        })),
        nextCursor:
          offset + limit < theirs.length
            ? Buffer.from(String(offset + limit), 'utf8').toString('base64url')
            : null,
      },
      { 'cache-control': 'no-store' }
    );
  }

  /**
   * `POST /security-log/{entryId}/report`, as QAuth answers it: the session
   * the sign-in started ends with its refresh tokens. Another person's entry,
   * or one that never was, is not found; one that is no sign-in, or was
   * reported already, is a conflict.
   */
  function reportEntry(held: IssuedToken, path: string): Response {
    const id = /^\/security-log\/([0-9a-f-]{36})\/report$/.exec(path)?.[1];
    const entry = log.find(
      (candidate) => candidate.id === id && candidate.subject === held.subject
    );
    if (entry === undefined) return problem(404, 'not_found', 'Not Found');
    if (!reportable(held, entry)) return problem(409, 'conflict', 'Conflict');
    entry.reported = true;
    const session = sessions.find(
      (candidate) => candidate.id === entry.session && !candidate.ended
    );
    if (session !== undefined) endSession(session);
    changes.push({
      subject: held.subject,
      method: 'POST',
      path,
      body: undefined,
    });
    return new Response(null, {
      status: 204,
      headers: { 'cache-control': 'no-store' },
    });
  }

  /**
   * `GET /consents`, as QAuth answers it: the person's, the newest first, a
   * page at a time; the cursor names where the next page starts (base64url,
   * opaque to the console).
   */
  function listConsents(held: IssuedToken, query: URLSearchParams): Response {
    const limitText = query.get('limit') ?? '50';
    const limit = /^\d{1,3}$/.test(limitText) ? Number(limitText) : 0;
    if (limit < 1 || limit > 200)
      return problem(400, 'validation_error', 'Bad Request');
    const cursor = query.get('cursor');
    const offset =
      cursor === null
        ? 0
        : Number(Buffer.from(cursor, 'base64url').toString('utf8') || 'none');
    if (!Number.isInteger(offset) || offset < 0) {
      return problem(400, 'invalid_cursor', 'Bad Request');
    }
    const theirs = consentsHeld(held.subject);
    return json(
      200,
      {
        items: theirs.slice(offset, offset + limit),
        nextCursor:
          offset + limit < theirs.length
            ? Buffer.from(String(offset + limit), 'utf8').toString('base64url')
            : null,
      },
      { 'cache-control': 'no-store' }
    );
  }

  /**
   * `DELETE /consents/{consentId}`, as QAuth answers it. Another person's
   * consent, or one removed before, is not found, as one that never was.
   */
  function removeConsent(held: IssuedToken, path: string): Response {
    const id = path.slice('/consents/'.length);
    const theirs = consentsHeld(held.subject);
    if (!theirs.some((consent) => consent.id === id)) {
      return problem(404, 'not_found', 'Not Found');
    }
    consents.set(
      held.subject,
      theirs.filter((consent) => consent.id !== id)
    );
    changes.push({
      subject: held.subject,
      method: 'DELETE',
      path,
      body: undefined,
    });
    return new Response(null, {
      status: 204,
      headers: { 'cache-control': 'no-store' },
    });
  }

  /** `GET /deletion`, as QAuth answers it: whether the person may delete the account, and what goes. */
  function previewDeletion(held: IssuedToken): Response {
    const { subject } = held;
    const methods = methodsAnswered(subject);
    return json(
      200,
      {
        allowed: !selfDeletionBlocked,
        sessions: sessions.filter(
          (session) => session.subject === subject && !session.ended
        ).length,
        consents: consentsHeld(subject).length,
        credentials:
          (methods.password.set ? 1 : 0) +
          methods.passkeys.count +
          (methods.totp.enabled ? 1 : 0) +
          (methods.recoveryCodes.remaining > 0 ? 1 : 0) +
          methods.linkedAccounts.count,
        ...(developerOwned.get(subject) ?? { clients: 0, apiKeys: 0 }),
      },
      { 'cache-control': 'no-store' }
    );
  }

  /**
   * `POST /deletion`, as QAuth answers it: a recent sign-in, the
   * confirmation, the realm's rule, then the account and everything of it.
   */
  function deleteAccount(held: IssuedToken, text: string): Response {
    const challenged = freshChallenge(held);
    if (challenged !== undefined) return challenged;
    const { subject } = held;
    let body: unknown;
    try {
      body = JSON.parse(text);
    } catch {
      body = undefined;
    }
    if (JSON.stringify(body) !== '{"confirmation":"delete-account"}') {
      return problem(400, 'validation_error', 'Bad Request', {
        errors: [{ field: 'confirmation', reason: 'invalid' }],
      });
    }
    if (selfDeletionBlocked)
      return problem(403, 'disabled_by_realm', 'Forbidden');
    const { contactAddress } = addressesHeld(subject);
    for (const session of sessions) {
      if (session.subject === subject && !session.ended) endSession(session);
    }
    for (const token of refreshTokens.values()) {
      if (token.subject === subject) token.used = true;
    }
    for (const [token, value] of accessTokens) {
      if (value.subject === subject) accessTokens.delete(token);
    }
    consents.set(subject, []);
    deletedAccounts.add(subject);
    if (contactAddress !== null) {
      mail.push({
        to: contactAddress,
        account: subject,
        kind: 'account-deleted',
      });
    }
    changes.push({ subject, method: 'POST', path: '/deletion', body });
    return new Response(null, {
      status: 204,
      headers: { 'cache-control': 'no-store' },
    });
  }

  /** The approval `id`, expired once its time is over. */
  function approvalNow(id: string): FakeApproval | undefined {
    const held = approvals.get(id);
    return held !== undefined &&
      (held.status === 'pending' || held.status === 'approved') &&
      held.expiresAt <= Date.now()
      ? { ...held, status: 'expired' }
      : held;
  }

  /** What an approval of this change is bound to. */
  const approvalBinding = (subject: string, agentId: string, body: unknown) =>
    JSON.stringify([
      APPROVED_OPERATION,
      agentId,
      body,
      agentVersions.get(`${subject} ${agentId}`) ?? 0,
    ]);

  /** `/approvals`: file one, read one, take one back. */
  function onApprovals(
    held: IssuedToken,
    method: string,
    path: string,
    text: string
  ): Response {
    const answer = (status: number, approval: FakeApproval) =>
      json(
        status,
        {
          id: approval.id,
          status: approval.status,
          operation: approval.operation,
          createdAt: new Date(approval.createdAt).toISOString(),
          expiresAt: new Date(approval.expiresAt).toISOString(),
          usedAt:
            approval.usedAt === null
              ? null
              : new Date(approval.usedAt).toISOString(),
          approvalUrl: `${issuer}/approve/${approval.id}`,
        },
        { 'cache-control': 'no-store' }
      );
    if (method === 'POST' && path === '/approvals') {
      const asked = JSON.parse(text) as {
        readonly operation?: unknown;
        readonly params?: Readonly<Record<string, unknown>>;
        readonly body?: unknown;
      };
      const agentId = asked.params?.['agentId'];
      if (
        asked.operation !== APPROVED_OPERATION ||
        typeof agentId !== 'string' ||
        // Printable ASCII, with no space and no angle bracket.
        !/^[!-;=?-~]+$/.test(agentId) ||
        (asked.body !== undefined &&
          (typeof asked.body !== 'object' ||
            asked.body === null ||
            Array.isArray(asked.body)))
      ) {
        return problem(400, 'validation_error', 'Validation failed');
      }
      if (methodsAnswered(held.subject).passkeys.count === 0) {
        return problem(409, 'passkey_required', 'Passkey required');
      }
      const now = Date.now();
      const filed: FakeApproval = {
        id: crypto.randomUUID(),
        subject: held.subject,
        operation: APPROVED_OPERATION,
        binding: approvalBinding(held.subject, agentId, asked.body),
        createdAt: now,
        expiresAt: now + FAKE_APPROVAL_LIFETIME_MS,
        status: 'pending',
        usedAt: null,
      };
      approvals.set(filed.id, filed);
      return answer(201, filed);
    }
    const approval = approvalNow(path.slice('/approvals/'.length));
    if (approval === undefined || approval.subject !== held.subject)
      return problem(404, 'not_found', 'Not Found');
    if (method === 'GET') return answer(200, approval);
    if (method !== 'DELETE') return problem(404, 'not_found', 'Not Found');
    if (approval.status !== 'pending' && approval.status !== 'approved')
      return problem(409, 'conflict', 'Conflict');
    approvals.set(approval.id, { ...approval, status: 'withdrawn' });
    return new Response(null, { status: 204 });
  }

  /** {@link APPROVED_OPERATION}: a recent sign-in, then an approval that fits, used with the change. */
  function changeCeiling(
    held: IssuedToken,
    request: Request,
    path: string,
    text: string
  ): Response {
    const challenged = freshChallenge(held);
    if (challenged !== undefined) return challenged;
    const body: unknown = text === '' ? undefined : JSON.parse(text);
    const agentId = decodeURIComponent(path.split('/')[2] ?? '');
    const approval = approvalNow(request.headers.get('qauth-approval') ?? '');
    if (
      approval === undefined ||
      approval.status !== 'approved' ||
      approval.subject !== held.subject ||
      approval.binding !== approvalBinding(held.subject, agentId, body)
    ) {
      return problem(403, 'approval_required', 'Approval required');
    }
    approvals.set(approval.id, {
      ...approval,
      status: 'used',
      usedAt: Date.now(),
    });
    const agent = `${held.subject} ${agentId}`;
    agentVersions.set(agent, (agentVersions.get(agent) ?? 0) + 1);
    changes.push({ subject: held.subject, method: 'PUT', path, body });
    return json(200, { agentId });
  }

  /** The account API: a live Bearer token, then a read at once or a change with a recent sign-in. */
  function account(request: Request, text: string): Response {
    if (failure !== undefined) {
      // What fetch does when nothing answers.
      if (failure.unreachable === true) throw new TypeError('fetch failed');
      return problem(
        failure.status ?? 503,
        'service_unavailable',
        'Service Unavailable'
      );
    }
    const [scheme, accessToken] = (
      request.headers.get('authorization') ?? ''
    ).split(' ');
    const held = accessTokens.get(accessToken ?? '');
    if (
      scheme !== 'Bearer' ||
      held === undefined ||
      held.expiresAt <= Date.now() / 1000
    ) {
      return problem(
        401,
        'invalid_token',
        'Unauthorized',
        {},
        {
          'www-authenticate': 'Bearer error="invalid_token"',
        }
      );
    }
    const url = new URL(request.url);
    const path = url.pathname.slice(ACCOUNT_PREFIX.length - 1);
    if (request.method === 'GET' && path === '/sessions')
      return listSessions(held, url.searchParams);
    if (request.method === 'GET' && path === '/security-log') {
      return listSecurityLog(held, url.searchParams);
    }
    // A report asks for no recent sign-in: it only takes access away.
    if (request.method === 'POST' && path.startsWith('/security-log/')) {
      return reportEntry(held, path);
    }
    if (request.method === 'GET' && path === '/consents') {
      return listConsents(held, url.searchParams);
    }
    // Removing an app's access asks for no recent sign-in either.
    if (request.method === 'DELETE' && path.startsWith('/consents/')) {
      return removeConsent(held, path);
    }
    // Ending a session asks for no recent sign-in: it only takes access away.
    if (
      path === '/sessions/end-all' ||
      (request.method === 'DELETE' && path.startsWith('/sessions/'))
    ) {
      return changeSessions(
        held,
        request.method,
        path,
        text === '' ? undefined : (JSON.parse(text) as unknown)
      );
    }
    if (
      path === '/profile' &&
      (request.method === 'GET' || request.method === 'PATCH')
    ) {
      return profile(held, request, text);
    }
    if (request.method === 'GET' && path === '/text-overrides') {
      const overrides = textOverridesOf.get(held.subject) ?? textOverrides;
      return json(200, { overrides }, { 'cache-control': 'no-store' });
    }
    if (request.method === 'GET' && path === '/sign-in-methods') {
      return json(200, methodsAnswered(held.subject), {
        'cache-control': 'no-store',
      });
    }
    if (request.method === 'GET' && path === '/addresses') {
      return json(
        200,
        {
          ...addressesHeld(held.subject),
          signInAddressChange: addressChangesBlocked ? 'blocked' : 'allowed',
        },
        { 'cache-control': 'no-store' }
      );
    }
    if (request.method === 'POST' && path.startsWith('/address-change')) {
      return changeAddress(held, path, text);
    }
    if (request.method === 'GET' && path === '/deletion')
      return previewDeletion(held);
    if (request.method === 'POST' && path === '/deletion')
      return deleteAccount(held, text);
    if (request.method === 'GET' && path === '/passkeys') {
      return listPasskeys(held, url.searchParams);
    }
    if (path.startsWith('/passkeys/'))
      return onePasskey(held, request, path, text);
    if (request.method === 'GET' && path === '/linked-accounts') {
      return listLinks(
        linkedHeld(held.subject).map((account) => {
          const offered = offers.providers.find(
            ({ provider }) => provider === account.provider
          );
          return offered === undefined
            ? account
            : { ...account, providerName: offered.providerName };
        }),
        url.searchParams
      );
    }
    if (request.method === 'GET' && path === '/wallets') {
      return listLinks(walletsHeld(held.subject), url.searchParams);
    }
    if (
      request.method === 'DELETE' &&
      /^\/(?:linked-accounts|wallets)\//.test(path)
    ) {
      return removeLink(held, path);
    }
    if (request.method === 'GET' && path === '/recovery-codes') {
      const set = recoverySets.get(held.subject);
      const remaining = methodsAnswered(held.subject).recoveryCodes.remaining;
      return json(
        200,
        {
          remaining,
          issuedAt:
            set?.issuedAt ??
            (remaining > 0 ? FAKE_RECOVERY_CODES_ISSUED_AT : null),
        },
        { 'cache-control': 'no-store' }
      );
    }
    if (
      (request.method === 'POST' && path.startsWith('/totp/enrollment')) ||
      (request.method === 'DELETE' && path === '/totp') ||
      (request.method === 'POST' && path === '/recovery-codes/regenerate')
    ) {
      return secondFactors(held, request.method, path, text);
    }
    if (path === '/approvals' || path.startsWith('/approvals/'))
      return onApprovals(held, request.method, path, text);
    if (
      request.method === 'PUT' &&
      /^\/agents\/[^/]+\/root-ceiling$/.test(path)
    ) {
      return changeCeiling(held, request, path, text);
    }
    if (request.method === 'GET') return problem(404, 'not_found', 'Not Found');
    // The challenge comes before the body is read, as QAuth's guard runs first.
    const challenged = freshChallenge(held);
    if (challenged !== undefined) return challenged;
    const body: unknown = text === '' ? undefined : JSON.parse(text);
    if (request.method === 'POST' && path === '/password/change') {
      return changePassword(held.subject, body);
    }
    changes.push({ subject: held.subject, method: request.method, path, body });
    return json(200, { changed: path });
  }

  /** A new recovery code set for `subject`, which stops the old one. */
  function newRecoverySet(subject: string): {
    codes: string[];
    issuedAt: string;
  } {
    const codes = Array.from({ length: 10 }, () =>
      (base32(randomBytes(10)).match(/.{4}/g) ?? []).join('-')
    );
    const issuedAt = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
    recoverySets.set(subject, { codes, issuedAt, used: 0 });
    return { codes, issuedAt };
  }

  /**
   * The authenticator app's set-up and removal and a new recovery code set,
   * as QAuth answers them (#1109): each asks for a recent sign-in first, as
   * QAuth's guard does, before it reads the body.
   */
  function secondFactors(
    held: IssuedToken,
    method: string,
    path: string,
    text: string
  ): Response {
    const challenged = freshChallenge(held);
    if (challenged !== undefined) return challenged;
    const { subject } = held;
    const noStore = { 'cache-control': 'no-store' };
    /** Whether the account has no second factor yet: a new one is its first. */
    const firstFactor = () =>
      !totpOn(subject) && methodsAnswered(subject).passkeys.count === 0;
    if (path === '/totp/enrollment') {
      if (text !== '') return problem(400, 'validation_error', 'Bad Request');
      if (totpOn(subject)) return problem(409, 'conflict', 'Conflict');
      const secret = base32(randomBytes(20));
      const expiresAt = Date.now() + TOTP_ENROLMENT_MS;
      enrolments.set(subject, { secret, expiresAt });
      return json(
        201,
        {
          secret,
          otpauthUri: `otpauth://totp/Fake%20Realm:person%40example.com?secret=${secret}&issuer=Fake%20Realm&algorithm=SHA1&digits=6&period=30`,
          algorithm: 'SHA1',
          digits: 6,
          period: 30,
          expiresAt: new Date(expiresAt).toISOString(),
          emailCode: 'not_required',
        },
        noStore
      );
    }
    if (path === '/totp/enrollment/confirm') {
      let body: unknown;
      try {
        body = JSON.parse(text);
      } catch {
        return problem(400, 'validation_error', 'Bad Request');
      }
      const code = (body as Record<string, unknown> | null)?.['code'];
      if (typeof code !== 'string' || !/^\d{6}$/.test(code)) {
        return problem(400, 'validation_error', 'Bad Request');
      }
      const enrolment = enrolments.get(subject);
      if (enrolment === undefined || enrolment.expiresAt <= Date.now()) {
        enrolments.delete(subject);
        return problem(404, 'not_found', 'Not Found');
      }
      if (
        ![-1, 0, 1].some(
          (step) => fakeTotpCode(enrolment.secret, Date.now(), step) === code
        )
      ) {
        return problem(400, 'invalid_code', 'Bad Request');
      }
      const first = firstFactor();
      enrolments.delete(subject);
      const enabledAt = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
      totpApps.set(subject, enabledAt);
      changes.push({ subject, method: 'POST', path, body: undefined });
      return json(
        200,
        {
          enabledAt,
          ...(first ? { recoveryCodes: newRecoverySet(subject) } : {}),
        },
        noStore
      );
    }
    if (path === '/totp') {
      if (!totpOn(subject)) return problem(404, 'not_found', 'Not Found');
      if (
        secondFactorRequired.has(subject) &&
        methodsAnswered(subject).passkeys.count === 0
      ) {
        return problem(409, 'second_factor_required', 'Conflict');
      }
      totpApps.set(subject, null);
      changes.push({ subject, method, path, body: undefined });
      return new Response(null, { status: 204, headers: noStore });
    }
    // POST /recovery-codes/regenerate
    if (firstFactor()) return problem(409, 'conflict', 'Conflict');
    const set = newRecoverySet(subject);
    changes.push({ subject, method, path, body: undefined });
    return json(200, set, noStore);
  }

  /**
   * `POST /address-change` and its `/confirm`, as QAuth answers them (#690):
   * each asks for a recent sign-in first, as QAuth's guard does, before it
   * reads the body.
   */
  function changeAddress(
    held: IssuedToken,
    path: string,
    text: string
  ): Response {
    const challenged = freshChallenge(held);
    if (challenged !== undefined) return challenged;
    const { subject } = held;
    const noStore = { 'cache-control': 'no-store' };
    let body: Record<string, unknown> = {};
    try {
      const parsed: unknown = JSON.parse(text);
      if (
        typeof parsed === 'object' &&
        parsed !== null &&
        !Array.isArray(parsed)
      ) {
        body = parsed as Record<string, unknown>;
      }
    } catch {
      return problem(400, 'validation_error', 'Bad Request');
    }
    const before = addressesHeld(subject);
    if (path === '/address-change') {
      const { use, address } = body;
      if (
        (use !== 'sign_in' && use !== 'contact') ||
        typeof address !== 'string' ||
        address.length > 254 ||
        !/^[^\s@<>]{1,64}@[^\s@<>.][^\s@<>]{0,252}$/u.test(address) ||
        Object.keys(body).length !== 2
      ) {
        return problem(400, 'validation_error', 'Bad Request', {
          errors: [{ field: 'address', reason: 'invalid' }],
        });
      }
      const password = signInMethods(subject).password.set;
      if ((use === 'sign_in') !== password)
        return problem(409, 'conflict', 'Conflict');
      if (use === 'sign_in' && addressChangesBlocked) {
        return problem(403, 'disabled_by_realm', 'Forbidden');
      }
      const normalised = address.toLowerCase();
      const current =
        use === 'sign_in' ? before.signInAddress : before.contactAddress;
      if (current?.toLowerCase() === normalised)
        return problem(409, 'conflict', 'Conflict');
      const sent = codesSent.get(subject) ?? 0;
      if (sent >= FAKE_ADDRESS_CODE_CAP) {
        return problem(
          429,
          'too_many_requests',
          'Too Many Requests',
          {},
          { 'retry-after': '600' }
        );
      }
      codesSent.set(subject, sent + 1);
      // The same answer either way: another account's owner is told instead, and no code goes out.
      const holder = holderOf(subject, normalised);
      let code: string | null = null;
      if (holder === undefined) {
        code = String(randomInt(100_000_000)).padStart(8, '0');
        mail.push({
          to: normalised,
          account: subject,
          kind: 'address-code',
          code,
        });
      } else {
        mail.push({ to: normalised, account: holder, kind: 'account-exists' });
      }
      const expiresAt = Date.now() + ADDRESS_CODE_MS;
      addressChanges.set(subject, {
        use,
        address: normalised,
        code,
        expiresAt,
        attempts: 0,
      });
      return json(
        202,
        {
          use,
          expiresAt: new Date(expiresAt)
            .toISOString()
            .replace(/\.\d{3}Z$/, 'Z'),
        },
        noStore
      );
    }
    if (path !== '/address-change/confirm')
      return problem(404, 'not_found', 'Not Found');
    const { code } = body;
    if (
      typeof code !== 'string' ||
      !/^\d{8}$/.test(code) ||
      Object.keys(body).length !== 1
    ) {
      return problem(400, 'validation_error', 'Bad Request');
    }
    const change = addressChanges.get(subject);
    if (change === undefined || change.expiresAt <= Date.now()) {
      addressChanges.delete(subject);
      return problem(404, 'not_found', 'Not Found');
    }
    if (change.use === 'sign_in' && addressChangesBlocked) {
      return problem(403, 'disabled_by_realm', 'Forbidden');
    }
    if (change.code === null || change.code !== code) {
      change.attempts += 1;
      if (change.attempts >= ADDRESS_CODE_ATTEMPTS)
        addressChanges.delete(subject);
      return problem(400, 'invalid_code', 'Bad Request');
    }
    addressChanges.delete(subject);
    if (holderOf(subject, change.address) !== undefined)
      return problem(409, 'conflict', 'Conflict');
    const old = before.contactAddress;
    const after =
      change.use === 'sign_in'
        ? { signInAddress: change.address, contactAddress: change.address }
        : {
            signInAddress: before.signInAddress,
            contactAddress: change.address,
          };
    addresses.set(subject, after);
    if (change.use === 'contact') {
      methodsOf.set(subject, {
        ...signInMethods(subject),
        hasContactAddress: true,
      });
    }
    if (old !== null)
      mail.push({ to: old, account: subject, kind: 'address-changed' });
    if (change.use === 'sign_in') {
      // Every other session of the person ends, and every refresh token of theirs, the caller's own too.
      for (const session of sessions) {
        if (
          session.subject === subject &&
          !session.ended &&
          session.id !== held.sid
        ) {
          endSession(session);
        }
      }
      for (const token of refreshTokens.values()) {
        if (token.subject === subject) token.used = true;
      }
    }
    changes.push({ subject, method: 'POST', path, body: undefined });
    return json(
      200,
      {
        ...after,
        signInAddressChange: addressChangesBlocked ? 'blocked' : 'allowed',
      },
      noStore
    );
  }

  /** `POST /password/change`, as QAuth answers it. */
  function changePassword(subject: string, body: unknown): Response {
    const { currentPassword, newPassword } = (body ?? {}) as Record<
      string,
      unknown
    >;
    if (
      typeof currentPassword !== 'string' ||
      typeof newPassword !== 'string'
    ) {
      return problem(400, 'validation_error', 'Bad Request', {
        errors: [{ field: 'newPassword', reason: 'required' }],
      });
    }
    const methods = signInMethods(subject);
    if (!methods.password.set) return problem(404, 'not_found', 'Not Found');
    if (currentPassword !== passwordOf(subject)) {
      return problem(400, 'invalid_current_password', 'Bad Request');
    }
    const reasons = [
      ...(Array.from(newPassword).length < methods.password.minLength
        ? ['too_short']
        : []),
      ...(newPassword === FAKE_LISTED_PASSWORD ? ['breached'] : []),
    ];
    if (reasons.length > 0) {
      return problem(422, 'weak_password', 'Unprocessable Content', {
        reasons,
      });
    }
    passwords.set(subject, newPassword);
    methodsOf.set(subject, {
      ...methods,
      password: { ...methods.password, changedAt: new Date().toISOString() },
    });
    // Every refresh-token family of the person ends, the caller's own too.
    for (const token of refreshTokens.values()) {
      if (token.subject === subject) token.used = true;
    }
    changes.push({ subject, method: 'POST', path: '/password/change', body });
    return new Response(null, {
      status: 204,
      headers: { 'cache-control': 'no-store' },
    });
  }

  async function handle(request: Request): Promise<Response> {
    const text =
      request.method === 'GET' || request.method === 'HEAD'
        ? ''
        : await request.text();
    requests.push({
      method: request.method,
      url: request.url,
      headers: request.headers,
      body: text,
    });
    const url = new URL(request.url);
    const href = `${url.origin}${url.pathname}`;
    if (
      url.origin === accountOrigin &&
      url.pathname.startsWith(ACCOUNT_PREFIX)
    ) {
      return account(request, text);
    }
    if (href === `${issuer}/.well-known/openid-configuration`)
      return json(200, metadata);
    if (href === metadata.jwks_uri) return json(200, { keys: [signingJwk] });
    if (href === metadata.authorization_endpoint && request.method === 'GET') {
      return options.browser === undefined
        ? redirect(authorize(request.url))
        : authorizeBrowser(request, options.browser.passkeyOrigin);
    }
    if (options.browser !== undefined && url.pathname === MAILBOX_PAGE_PATH) {
      if (request.method === 'GET') return mailboxPage(personOf(request));
    }
    if (options.browser !== undefined && url.pathname === LINK_PAGE_PATH) {
      if (request.method === 'GET')
        return linkPage(url.searchParams.get('flow') ?? '');
      if (request.method === 'POST') return linkAnswered(text);
    }
    if (options.browser !== undefined && url.pathname === SET_UP_PAGE_PATH) {
      if (request.method === 'GET')
        return setUpPage(url.searchParams.get('flow') ?? '');
      if (request.method === 'POST') return setUpDone(text);
    }
    if (href === metadata.token_endpoint && request.method === 'POST')
      return token(text);
    if (href === metadata.revocation_endpoint && request.method === 'POST') {
      const body = new URLSearchParams(text);
      if (!(await clientAuthenticated(body)))
        return json(401, { error: 'invalid_client' });
      const presented = refreshTokens.get(body.get('token') ?? '');
      if (presented !== undefined) {
        presented.used = true;
        revoked.push(body.get('token') ?? '');
      }
      return new Response(null, { status: 200 });
    }
    if (href === metadata.end_session_endpoint && request.method === 'GET') {
      const back = url.searchParams.get('post_logout_redirect_uri');
      return back === null
        ? new Response('signed out', { status: 200 })
        : new Response(null, { status: 302, headers: { location: back } });
    }
    return new Response('not found', { status: 404 });
  }

  return {
    requests,
    fetch: (input, init) =>
      handle(
        input instanceof Request ? input : new Request(String(input), init)
      ),
    handle,
    authorize,
    signInAs(subject) {
      nextSubject = subject;
    },
    ageSignIn(seconds) {
      for (const [held, value] of accessTokens) {
        accessTokens.set(held, {
          ...value,
          authTime: value.authTime - seconds,
        });
      }
      for (const value of refreshTokens.values()) value.authTime -= seconds;
    },
    issuedTokens: () => [...issued],
    revokedTokens: () => [...revoked],
    changes: () => [...changes],
    failAccountApi(failOptions = {}) {
      failure = failOptions;
    },
    giveHistory(subject) {
      const ids = new Map<string, string>();
      for (const session of seededSessions()) {
        if (session.subject !== PERSON_SUBJECT) continue;
        ids.set(session.id, crypto.randomUUID());
        sessions.push({
          ...session,
          id: ids.get(session.id) ?? '',
          subject,
        });
      }
      for (const entry of seededLog()) {
        if (entry.subject !== PERSON_SUBJECT) continue;
        const session =
          entry.session === undefined ? undefined : ids.get(entry.session);
        log.push({
          ...entry,
          id: crypto.randomUUID(),
          subject,
          ...(session === undefined ? {} : { session }),
        });
      }
    },
    setSignInMethods(subject, methods) {
      methodsOf.set(subject, methods);
    },
    passwordOf,
    liveSessions: (subject) =>
      sessions
        .filter((session) => session.subject === subject && !session.ended)
        .map((session) => session.id),
    browserSession(subject) {
      const live = browserSessions.get(subject);
      return sessions.some((session) => session.id === live && !session.ended)
        ? live
        : undefined;
    },
    refreshTokenLive: (refreshToken) =>
      refreshTokens.get(refreshToken)?.used === false,
    nameSessionInTokens(named) {
      namesSession = named;
    },
    setPasskeys(subject, list) {
      passkeys.set(subject, [...list]);
    },
    passkeysOf: passkeysHeld,
    declinePasskeySetUps(declined) {
      setUpsDeclined = declined;
    },
    offerLinks(offered) {
      offers = offered;
    },
    setLinkedAccounts(subject, list) {
      linkedAccounts.set(subject, [...list]);
    },
    linkedAccountsOf: linkedHeld,
    setWallets(subject, list) {
      wallets.set(subject, [...list]);
    },
    walletsOf: walletsHeld,
    declineLinks(declined) {
      linksDeclined = declined;
    },
    cancelSignIns(cancelled) {
      signInsCancelled = cancelled;
    },
    backdateSignIns(seconds) {
      backdate = seconds;
    },
    totpEnrolmentOf: (subject) => enrolments.get(subject)?.secret,
    recoveryCodesOf: (subject) => recoverySets.get(subject)?.codes ?? [],
    requireSecondFactor(subject, required) {
      if (required) secondFactorRequired.add(subject);
      else secondFactorRequired.delete(subject);
    },
    profileOf: profileHeld,
    setProfile(subject, set) {
      profiles.set(subject, set);
    },
    addressesOf: addressesHeld,
    setAddresses(subject, set) {
      addresses.set(subject, { ...set });
    },
    setTextOverrides(overrides, subject) {
      if (subject === undefined) textOverrides = overrides;
      else textOverridesOf.set(subject, overrides);
    },
    blockAddressChanges(blocked) {
      addressChangesBlocked = blocked;
    },
    addressCodeOf(subject) {
      const change = addressChanges.get(subject);
      return change === undefined || change.code === null
        ? undefined
        : change.code;
    },
    mailbox: () => [...mail],
    consentsOf: consentsHeld,
    setConsents(subject, list) {
      consents.set(subject, [...list]);
    },
    blockSelfDeletion(blocked) {
      selfDeletionBlocked = blocked;
    },
    setDeveloperOwned(subject, owned) {
      developerOwned.set(subject, { ...owned });
    },
    accountDeleted: (subject) => deletedAccounts.has(subject),
    approvalsOf: (subject) =>
      [...approvals.keys()].flatMap((id) => {
        const approval = approvalNow(id);
        return approval?.subject === subject ? [approval] : [];
      }),
    answerApproval(id, answer) {
      const approval = approvalNow(id);
      if (approval?.status !== 'pending')
        throw new Error('the approval is not pending');
      approvals.set(id, { ...approval, status: answer });
    },
  };
}
