import { scanValues } from '@qauth-labs/shared-events';
import {
  type ImportHashRefusal,
  importHashRefusal,
  isKeptAccountId,
  normalizeEmail,
  personNameSchema,
} from '@qauth-labs/shared-validation';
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
  const refusal = importHashRefusal(password_hash);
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
