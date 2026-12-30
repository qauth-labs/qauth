import { scanValues } from '@qauth-labs/shared-events';
import {
  groupNameSchema,
  type ImportHashRefusal,
  importHashRefusal,
  isKeptAccountId,
  normalizeEmail,
  personNameSchema,
  roleNameSchema,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

/**
 * ONE LINE OF AN IMPORT FILE (`db:import-users`, issue #648; ADR-017 Decision
 * 12): a JSON object that says who the account was at the source, and what
 * makes it importable here.
 *
 * ```json
 * {"email":"ada@example.com","identity_proved":true,"password_hash":"$argon2id$v=19$m=…","source_subject":"24400320"}
 * ```
 *
 * It may also say which id the account keeps, what the person is called and
 * that the account is disabled (#1341), and carry what the person has besides
 * a password (#1343): an authenticator app, their identities at the realm's
 * upstream providers, what they must do at the next sign-in, their roles and
 * groups, and values of the realm's profile fields. A person who signs in
 * through an upstream provider alone has no password hash. The CLI's realm
 * converter writes such records (`UserRecord` in `apps/cli`).
 *
 * The object is strict: a member this release does not know is refused, never
 * dropped, so a file written for a later release cannot lose a field in
 * silence.
 */

/** Text with no control character and no lone surrogate, which the database refuses. */
const PLAIN_TEXT = /^[^\p{Cc}\p{Cs}]+$/u;

/** Text shaped like a password hash (`$argon2id$…`, `$2b$…`), such as a column read by mistake. */
const PASSWORD_HASH_SHAPE = /^\$[0-9A-Za-z-]+\$/;

/** The most characters of an address, as the account API takes a new one. */
const EMAIL_MAX_LENGTH = 254;

/** An action a user may owe, as the repository stores it. */
type UserRequiredAction = Parameters<
  FastifyInstance['repositories']['userRequiredActions']['remove']
>[2];

/** What a record may ask of the person at the next sign-in (#635, #700). */
const REQUIRED_ACTIONS = [
  'update_password',
  'setup_mfa',
  'setup_passkey',
  'complete_profile',
] as const satisfies readonly UserRequiredAction[];

/**
 * The secret of a TOTP credential QAuth can use as it is: 20 bytes, the one
 * length it writes and opens (`TOTP_SECRET_BYTES`), in unpadded upper-case
 * base32. The other parameters are fixed, so a record has no member for them:
 * HMAC-SHA-1, six digits and a period of 30 seconds.
 */
const TOTP_SECRET = /^[A-Z2-7]{32}$/;

/** An upstream provider's alias in QAuth: its type is `oidc_<alias>` (`UPSTREAM_OIDC_TYPE_PATTERN`). */
const PROVIDER_ALIAS = /^[a-z0-9][a-z0-9_]{0,57}$/;

/** The most entries of one list of a record, so that no record grows a batch without bound. */
const LIST_MAX = 1000;

const distinct = (keys: readonly string[]): boolean =>
  new Set(keys).size === keys.length;

const roleSchema = z.strictObject({
  role: roleNameSchema,
  /** The `client_id` of a client role's client; without it, a role of the realm. */
  client_id: z.string().min(1).max(255).regex(PLAIN_TEXT).optional(),
});

const upstreamLinkSchema = z.strictObject({
  alias: z.string().regex(PROVIDER_ALIAS),
  /** The person's `sub` at the provider, never a user name or an address of theirs. */
  subject: z.string().min(1).max(255).regex(PLAIN_TEXT),
  /**
   * The issuer the subject is of. Given, the realm's provider must have it: a
   * subject of another issuer is another person.
   */
  issuer: z.string().min(1).max(2048).regex(PLAIN_TEXT).optional(),
});

const importRecordSchema = z
  .strictObject({
    /**
     * The address, which becomes the account's sign-in identifier (ADR-002).
     * Its length is checked first: the format check of `z.email()` runs before
     * a `.max()` chained onto it.
     */
    email: z.string().max(EMAIL_MAX_LENGTH, { abort: true }).check(z.email()),
    /** Whether the source proved the account's primary identity (ADR-017 Decision 12). */
    identity_proved: z.boolean(),
    /** Left out for a person who signs in through an upstream provider alone (#1343). */
    password_hash: z.string().optional(),
    /**
     * The account's identifier at the source, such as its `sub` there: at most
     * 255 characters, as an OpenID Connect `sub` is
     * (`openid-connect-core-1_0@live §2`). It is written into the account's
     * event, which holds neither the address nor a secret, so a record may carry
     * no address of its own here, nor a value shaped like a password hash (with
     * or without white space before it), a token or a key.
     */
    source_subject: z
      .string()
      .min(1)
      .max(255)
      .regex(PLAIN_TEXT)
      .refine(
        (value) =>
          !PASSWORD_HASH_SHAPE.test(value.trimStart()) &&
          scanValues(value).length === 0
      )
      .optional(),
    /**
     * The id the account keeps: it becomes `users.id`, and so the `sub`
     * (ADR-017 F1d). Without it the database allots a UUIDv7.
     */
    id: z.string().refine(isKeptAccountId).optional(),
    first_name: personNameSchema.optional(),
    last_name: personNameSchema.optional(),
    /** `false` for an account that is disabled at the source: it is created disabled. */
    enabled: z.boolean().optional(),
    totp_secret: z.string().regex(TOTP_SECRET).optional(),
    /** One identity per provider, as an account holds one. */
    upstream_links: z
      .array(upstreamLinkSchema)
      .max(LIST_MAX)
      .refine((links) => distinct(links.map(({ alias }) => alias)))
      .optional(),
    required_actions: z
      .array(z.enum(REQUIRED_ACTIONS))
      .max(LIST_MAX)
      .refine(distinct)
      .optional(),
    roles: z
      .array(roleSchema)
      .max(LIST_MAX)
      .refine((roles) =>
        distinct(
          roles.map(({ role, client_id }) => JSON.stringify([role, client_id]))
        )
      )
      .optional(),
    /** Every group the account is in. Without it the account joins the realm's default groups. */
    groups: z.array(groupNameSchema).max(LIST_MAX).refine(distinct).optional(),
    /**
     * Values by the name of a profile field. Whether the realm has the field
     * and takes the value is asked of its schema later, so that one the realm
     * does not know leaves the value out and not the person.
     */
    attributes: z.record(z.string().min(1).max(255), z.string()).optional(),
  })
  .refine(
    ({ email, source_subject }) =>
      source_subject === undefined ||
      normalizeEmail(source_subject) !== normalizeEmail(email),
    { path: ['source_subject'] }
  )
  // A way to sign in: a password, or an identity at a provider.
  .refine(
    ({ password_hash, upstream_links }) =>
      password_hash !== undefined || (upstream_links ?? []).length > 0,
    { path: ['password_hash'] }
  );

/** A person's identity at an upstream provider, as a record names it. */
export interface ImportUpstreamLink {
  readonly alias: string;
  readonly subject: string;
  readonly issuer?: string;
}

/** A role a record gives, as the realm file names one. */
export interface ImportRole {
  readonly role: string;
  readonly clientId?: string;
}

/** A record that can be imported. */
export interface ImportRecord {
  /** Normalized: the credential's `external_sub`. */
  readonly email: string;
  readonly identityProved: boolean;
  /** Absent only from a record with an upstream link. */
  readonly passwordHash?: string;
  readonly sourceSubject?: string;
  /** The id the account is created under; a new one when absent. */
  readonly id?: string;
  readonly firstName?: string;
  readonly lastName?: string;
  readonly enabled: boolean;
  /** In base32. */
  readonly totpSecret?: string;
  readonly upstreamLinks?: readonly ImportUpstreamLink[];
  readonly requiredActions?: readonly UserRequiredAction[];
  readonly roles?: readonly ImportRole[];
  /** Every group of the account; absent, the realm's default groups. */
  readonly groups?: readonly string[];
  readonly attributes?: Readonly<Record<string, string>>;
}

/** Why a line is refused before the database is asked. */
export type RecordRefusal =
  | 'invalid_json'
  | 'unknown_member'
  | 'invalid_record'
  | ImportHashRefusal;

/** What identifies the record of a refused line, as far as it could be read. */
export interface RefusedRecord {
  readonly reason: RecordRefusal;
  /** Of `invalid_record`: the members that are missing or wrong. */
  readonly members?: readonly string[];
  readonly email?: string;
  readonly sourceSubject?: string;
}

export type ParsedRecord =
  | { readonly record: ImportRecord }
  | { readonly refused: RefusedRecord };

/** Read one line. Nothing of a refused line but its address and source subject is kept. */
export function parseImportRecord(line: string): ParsedRecord {
  let raw: unknown;
  try {
    raw = JSON.parse(line);
  } catch {
    return { refused: { reason: 'invalid_json' } };
  }

  const parsed = importRecordSchema.safeParse(raw);
  if (!parsed.success) {
    const { issues } = parsed.error;
    const members = [
      ...new Set(
        issues.flatMap((issue) =>
          issue.path.length === 0 ? [] : [String(issue.path[0])]
        )
      ),
    ];
    const reason = issues.some((issue) => issue.code === 'unrecognized_keys')
      ? 'unknown_member'
      : 'invalid_record';
    return {
      refused: {
        reason,
        ...(reason === 'invalid_record' && members.length > 0
          ? { members }
          : {}),
        ...identityOf(raw),
      },
    };
  }

  const {
    email,
    identity_proved,
    password_hash,
    source_subject,
    id,
    first_name,
    last_name,
  } = parsed.data;
  const {
    totp_secret,
    upstream_links,
    required_actions,
    roles,
    groups,
    attributes,
  } = parsed.data;
  const refusal =
    password_hash === undefined ? undefined : importHashRefusal(password_hash);
  if (refusal !== undefined)
    return { refused: { reason: refusal, ...identityOf(raw) } };
  return {
    record: {
      email: normalizeEmail(email),
      identityProved: identity_proved,
      ...(password_hash === undefined ? {} : { passwordHash: password_hash }),
      ...(source_subject === undefined
        ? {}
        : { sourceSubject: source_subject }),
      ...(id === undefined ? {} : { id }),
      ...(first_name === undefined ? {} : { firstName: first_name }),
      ...(last_name === undefined ? {} : { lastName: last_name }),
      enabled: parsed.data.enabled ?? true,
      ...(totp_secret === undefined ? {} : { totpSecret: totp_secret }),
      ...(upstream_links === undefined
        ? {}
        : { upstreamLinks: upstream_links }),
      ...(required_actions === undefined
        ? {}
        : { requiredActions: required_actions }),
      ...(roles === undefined
        ? {}
        : {
            roles: roles.map(({ role, client_id }) => ({
              role,
              ...(client_id === undefined ? {} : { clientId: client_id }),
            })),
          }),
      ...(groups === undefined ? {} : { groups }),
      ...(attributes === undefined ? {} : { attributes }),
    },
  };
}

/** The address and the source subject of a refused record, each only when it is valid by itself. */
function identityOf(
  raw: unknown
): Pick<RefusedRecord, 'email' | 'sourceSubject'> {
  if (typeof raw !== 'object' || raw === null) return {};
  const { email, source_subject } = raw as Record<string, unknown>;
  const address = importRecordSchema.shape.email.safeParse(email);
  const subject =
    importRecordSchema.shape.source_subject.safeParse(source_subject);
  return {
    ...(address.success ? { email: normalizeEmail(address.data) } : {}),
    ...(subject.success && subject.data !== undefined
      ? { sourceSubject: subject.data }
      : {}),
  };
}
