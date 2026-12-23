import { scanValues } from '@qauth-labs/shared-events';
import { isKeptAccountId, normalizeEmail, personNameSchema } from '@qauth-labs/shared-validation';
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
 * that the account is disabled (#1341). The CLI's realm converter writes such
 * records (`UserRecord` in `apps/cli`).
 *
 * The object is strict: a member this release does not know is refused, never
 * dropped, so a file written for a later release cannot lose a field in
 * silence.
 */

/**
 * The most a hash may cost to verify. Every sign-in to the account, a wrong
 * password's included, runs the hash's own parameters on the auth server, so
 * the file must not choose a cost that lets a few requests exhaust it.
 * Memory is four times QAuth's default (`PASSWORD_MEMORY_COST`, 64 MiB); time
 * and parallelism are the password hasher's own limits.
 */
export const IMPORT_HASH_LIMITS = Object.freeze({
  /** KiB. */
  memoryCost: 262_144,
  timeCost: 10,
  parallelism: 255,
});

/** The salt and the tag, in bytes: a shorter tag is matched by a guess, a longer one buys nothing. */
const SALT_BYTES = Object.freeze({ min: 8, max: 64 });
const TAG_BYTES = Object.freeze({ min: 16, max: 64 });

/**
 * An Argon2id hash in the PHC string format, of Argon2 version 1.3 (`v=19`),
 * as `@node-rs/argon2` writes and reads it: the parameters in this order, no
 * leading zero, and unpadded base64.
 */
const ARGON2ID_PHC =
  /^\$argon2id\$v=19\$m=([1-9]\d{0,9}),t=([1-9]\d{0,9}),p=([1-9]\d{0,9})\$([A-Za-z0-9+/]{1,88})\$([A-Za-z0-9+/]{1,88})$/;

/** The bytes of unpadded base64, or `undefined` for text no encoder writes. */
function base64Bytes(text: string): number | undefined {
  const bytes = Buffer.from(text, 'base64');
  return bytes.toString('base64').replace(/=+$/, '') === text ? bytes.length : undefined;
}

/** Why a hash is not taken over: another format, or a cost or size past the limits. */
export type HashRefusal = 'unsupported_hash' | 'hash_out_of_limits';

/** Whether `hash` can be taken over as it is; the reason when it cannot. */
export function hashRefusal(hash: string): HashRefusal | undefined {
  const match = ARGON2ID_PHC.exec(hash);
  if (match === null) return 'unsupported_hash';
  const [memoryCost, timeCost, parallelism] = match.slice(1, 4).map(Number) as [
    number,
    number,
    number,
  ];
  const salt = base64Bytes(match[4] as string);
  const tag = base64Bytes(match[5] as string);
  // Argon2 needs 8 KiB per lane; a hash that says less verifies nothing.
  if (salt === undefined || tag === undefined || memoryCost < 8 * parallelism) {
    return 'unsupported_hash';
  }
  const within =
    memoryCost <= IMPORT_HASH_LIMITS.memoryCost &&
    timeCost <= IMPORT_HASH_LIMITS.timeCost &&
    parallelism <= IMPORT_HASH_LIMITS.parallelism &&
    salt >= SALT_BYTES.min &&
    salt <= SALT_BYTES.max &&
    tag >= TAG_BYTES.min &&
    tag <= TAG_BYTES.max;
  return within ? undefined : 'hash_out_of_limits';
}

/** Text with no control character and no lone surrogate, which the database refuses. */
const PLAIN_TEXT = /^[^\p{Cc}\p{Cs}]+$/u;

/** Text shaped like a password hash (`$argon2id$…`, `$2b$…`), such as a column read by mistake. */
const PASSWORD_HASH_SHAPE = /^\$[0-9A-Za-z-]+\$/;

/** The most characters of an address, as the account API takes a new one. */
const EMAIL_MAX_LENGTH = 254;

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
    password_hash: z.string(),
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
        (value) => !PASSWORD_HASH_SHAPE.test(value.trimStart()) && scanValues(value).length === 0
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
  })
  .refine(
    ({ email, source_subject }) =>
      source_subject === undefined || normalizeEmail(source_subject) !== normalizeEmail(email),
    { path: ['source_subject'] }
  );

/** A record that can be imported. */
export interface ImportRecord {
  /** Normalized: the credential's `external_sub`. */
  readonly email: string;
  readonly identityProved: boolean;
  readonly passwordHash: string;
  readonly sourceSubject?: string;
  /** The id the account is created under; a new one when absent. */
  readonly id?: string;
  readonly firstName?: string;
  readonly lastName?: string;
  readonly enabled: boolean;
}

/** Why a line is refused before the database is asked. */
export type RecordRefusal = 'invalid_json' | 'unknown_member' | 'invalid_record' | HashRefusal;

/** What identifies the record of a refused line, as far as it could be read. */
export interface RefusedRecord {
  readonly reason: RecordRefusal;
  /** Of `invalid_record`: the members that are missing or wrong. */
  readonly members?: readonly string[];
  readonly email?: string;
  readonly sourceSubject?: string;
}

export type ParsedRecord = { readonly record: ImportRecord } | { readonly refused: RefusedRecord };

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
        issues.flatMap((issue) => (issue.path.length === 0 ? [] : [String(issue.path[0])]))
      ),
    ];
    const reason = issues.some((issue) => issue.code === 'unrecognized_keys')
      ? 'unknown_member'
      : 'invalid_record';
    return {
      refused: {
        reason,
        ...(reason === 'invalid_record' && members.length > 0 ? { members } : {}),
        ...identityOf(raw),
      },
    };
  }

  const { email, identity_proved, password_hash, source_subject, id, first_name, last_name } =
    parsed.data;
  const refusal = hashRefusal(password_hash);
  if (refusal !== undefined) return { refused: { reason: refusal, ...identityOf(raw) } };
  return {
    record: {
      email: normalizeEmail(email),
      identityProved: identity_proved,
      passwordHash: password_hash,
      ...(source_subject === undefined ? {} : { sourceSubject: source_subject }),
      ...(id === undefined ? {} : { id }),
      ...(first_name === undefined ? {} : { firstName: first_name }),
      ...(last_name === undefined ? {} : { lastName: last_name }),
      enabled: parsed.data.enabled ?? true,
    },
  };
}

/** The address and the source subject of a refused record, each only when it is valid by itself. */
function identityOf(raw: unknown): Pick<RefusedRecord, 'email' | 'sourceSubject'> {
  if (typeof raw !== 'object' || raw === null) return {};
  const { email, source_subject } = raw as Record<string, unknown>;
  const address = importRecordSchema.shape.email.safeParse(email);
  const subject = importRecordSchema.shape.source_subject.safeParse(source_subject);
  return {
    ...(address.success ? { email: normalizeEmail(address.data) } : {}),
    ...(subject.success && subject.data !== undefined ? { sourceSubject: subject.data } : {}),
  };
}
