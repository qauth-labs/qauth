import { createHash, randomBytes } from 'node:crypto';

import { takeValue } from '@qauth-labs/fastify-plugin-cache';
import { UPSTREAM_ACCOUNT_LABEL_MAX_LENGTH } from '@qauth-labs/fastify-plugin-federation';
import { signInTransactionSchema } from '@qauth-labs/fastify-plugin-sign-in-engine';
import {
  LOCALE_TAG_MAX_LENGTH,
  LOCALE_TAG_PATTERN,
  RETRY_AFTER_MAX_SECONDS,
  STEP_NOTICES,
  stepByUrn,
  type StepNotice,
  stepUrn,
  TRACE_ID_MAX_LENGTH,
  TRACE_ID_PATTERN,
  WALLET_LINK_START_PATH,
} from '@qauth-labs/shared-interaction-contract';
import {
  lengthOf,
  PROFILE_FIELD_NAME_PATTERN,
  PROFILE_MAX_FIELDS,
  PROFILE_VALUE_MAX_LENGTH,
} from '@qauth-labs/shared-user-profile';
import { agentTaskRequestSchema } from '@qauth-labs/shared-validation';
import type { FastifyBaseLogger, FastifyInstance } from 'fastify';
import { z } from 'zod';

import {
  INTERACTION_MAX_RECORD_BYTES,
  INTERACTION_MAX_REQUEST_BYTES,
  INTERACTION_SWEEP_GRACE_MS,
  INTERACTION_UNANSWERED_TTL_MS,
  REDIS_KEYS,
} from '../constants';
import { logoutRequestSchema } from '../schemas/end-session';
import { authorizeQuerySchema, bindingCodeSchema } from '../schemas/oauth';
import {
  openRecoveryCodes,
  type RecoveryCodesOwner,
  sealRecoveryCodes,
} from './recovery-codes-at-rest';

/**
 * THE INTERACTION RECORD (#592, ADR-019 Decision 6): the server-side state of
 * one browser ceremony of the Interaction API, kept in Redis.
 *
 * - **Id.** 32 CSPRNG bytes, base64url (43 characters), handed to the browser
 *   once. Redis keys the record by the id's SHA-256 ({@link interactionIdHash}),
 *   so the id itself is stored nowhere.
 * - **Purpose.** What the interaction is for: an authorization request at the
 *   authorization endpoint (`authorization`), an RP-initiated logout's
 *   confirmation at the end-session endpoint (`logout`, #675), or the start a
 *   mailed pass carries (`mailed_pass`, #637). Each holds its own request.
 * - **State.** A bounded snapshot of the validated request, the
 *   engine transaction (who has been proved, how and when), the browser
 *   session the interaction started for when there was one, the current step
 *   and its personal data, the flow-cookie binding (a hash, `flow-cookie.ts`),
 *   the creation time and an absolute expiry. A revision counts the written
 *   states, so an answer is bound to the step view it answers. Beside them,
 *   the sign-in engine's own transaction (#616), which the engine hands back
 *   each round and trusts once it is well formed, so it stays server-side,
 *   and the key the step's CSRF value is derived from
 *   (`interaction-csrf.ts`), which never leaves the server.
 * - **Expiry.** Absolute, `INTERACTION_TTL` after creation; an answer never
 *   extends it. An interaction nobody has answered ends sooner, at
 *   {@link INTERACTION_UNANSWERED_TTL_MS} after creation, and the first answer
 *   the server processes lifts that deadline to the absolute expiry
 *   ({@link interactionDeadline}). The server refuses an expired record on
 *   every read. Redis keeps it {@link INTERACTION_SWEEP_GRACE_MS} past its
 *   deadline so the expiry sweep can audit it, and an expiry index
 *   ({@link REDIS_KEYS.INTERACTION_EXPIRY_INDEX}) lists every live record by
 *   its deadline for that sweep.
 * - **Turn.** Beside the record, Redis holds the record's turn: the revision
 *   that may be answered next. An answer takes the turn with `GETDEL` and
 *   writes the next state with the next turn (`interaction.ts`): of two
 *   concurrent answers, only the one that took the turn is processed. The
 *   record itself stays readable meanwhile, so a step read or a second answer
 *   that arrives while the engine works sees the interaction, not an expired
 *   one.
 *
 * This module holds the shape and the Redis commands; `interaction.ts` holds
 * the rules (binding, expiry, audit) on top of them.
 */

/** The Redis client the auth server's cache plugin decorates. */
type Redis = FastifyInstance['redis'];

/**
 * What a write of a record needs: Redis, and the signer that seals the codes
 * of a new recovery-code set before they reach it (#1869).
 */
export type InteractionStore = Pick<FastifyInstance, 'redis' | 'signer'>;

/** CSPRNG bytes per interaction id; 32 bytes are 43 base64url characters. */
const INTERACTION_ID_BYTES = 32;

/** Exactly what `randomBytes(32).toString('base64url')` produces. */
const INTERACTION_ID_PATTERN = /^[A-Za-z0-9_-]{43}$/;

/**
 * The record format. A record of another version reads as absent. Version 2
 * (#616) added the CSRF key, the sign-in engine's transaction and the params
 * of the alternatives. The optional `carriedSession` (#964) joined version 2
 * without a new version: a record without it reads as before, and a server
 * from before it reads a record that holds it as absent, as any record it
 * cannot parse. The optional `client` (#629) joined version 2 the same way,
 * and so did an authorization record's optional `upstreamLink` (#670), and
 * the optional `restartNotice` (#1081), and the optional `traceId` (#1106),
 * and the optional `locale` (#1365), and the optional `noticeRetryAfter`
 * (#1369), and the optional `walletFlow` (#620), and the optional `mapped` of
 * an upstream link (#713), and its optional `trust` (#714), and the optional
 * `sealedCodes` (#1869).
 */
export const INTERACTION_RECORD_VERSION = 2;

/** The identifier step: where an interaction starts again after a user switch. */
export const IDENTIFIER_STEP = stepUrn('identifier');

/**
 * The account chooser (`prompt=select_account`, #658): a user switch made at
 * this step is "Use another account", which ends no session (#964).
 */
export const SELECT_ACCOUNT_STEP = stepUrn('select_account');

/** A new interaction id. */
export function mintInteractionId(): string {
  return randomBytes(INTERACTION_ID_BYTES).toString('base64url');
}

/** Cheap shape guard, so a junk path segment never reaches Redis. */
export function isInteractionId(value: unknown): value is string {
  return typeof value === 'string' && INTERACTION_ID_PATTERN.test(value);
}

/** What the record is keyed by: the SHA-256 of the id, hex. */
export function interactionIdHash(id: string): string {
  return createHash('sha256').update(id).digest('hex');
}

/** A step name of the Interaction API that the contract defines. */
const stepNameSchema = z
  .string()
  .max(96)
  .refine(
    (name) => stepByUrn(name) !== undefined,
    'not a step of the Interaction API'
  );

/**
 * A JSON object a step carries: its params or its personal data. Their shape
 * is the step grammar's (#591); the record bounds only their size, through
 * {@link INTERACTION_MAX_RECORD_BYTES}.
 */
const stepDataSchema = z.record(z.string().max(64), z.unknown());

/**
 * The current step as the engine asks for it: its name, its params (what any
 * reader of the interaction id may see, never personal data), the steps
 * offered beside it with the params of each that has any, and the error of a
 * refused answer, from the step's closed error set.
 */
export const interactionStepSchema = z
  .strictObject({
    name: stepNameSchema,
    params: stepDataSchema,
    alternatives: z.array(stepNameSchema).max(15),
    /** The params of the alternatives that have any, by step name (#616). */
    alternativeParams: z.record(z.string().max(96), stepDataSchema).optional(),
    error: z
      .string()
      .regex(/^[a-z][a-z0-9_]{0,63}$/)
      .optional(),
  })
  .superRefine((step, context) => {
    if (step.alternatives.includes(step.name)) {
      context.addIssue({
        code: 'custom',
        message: 'the current step is not its own alternative',
      });
    }
    if (new Set(step.alternatives).size !== step.alternatives.length) {
      context.addIssue({
        code: 'custom',
        message: 'an alternative is listed twice',
      });
    }
    for (const name of Object.keys(step.alternativeParams ?? {})) {
      if (!step.alternatives.includes(name)) {
        context.addIssue({
          code: 'custom',
          message: 'params of a step that is no alternative',
        });
      }
    }
    const errors = stepByUrn(step.name)?.errors ?? [];
    if (step.error !== undefined && !errors.includes(step.error)) {
      context.addIssue({
        code: 'custom',
        message: 'the error is not one of the step’s errors',
      });
    }
  });

export type InteractionStep = z.infer<typeof interactionStepSchema>;

/** The personal data of the current step: only the flow cookie's holder reads it. */
export type InteractionPersonalData = z.infer<typeof stepDataSchema>;

/** The TOTP set-up step (#653): its secret is shown, and never kept. */
export const TOTP_SETUP_STEP = stepUrn('totp_setup');

/**
 * The step that shows a new recovery-code set (#649): its codes are shown
 * once (#650), and a read takes them (`readInteractionPersonalData`). Until
 * then the record holds them sealed (#1869, {@link heldRecoveryCodes}).
 */
export const RECOVERY_CODES_STEP = stepUrn('recovery_codes');

/** The person's profile details, last in a sign-in or a registration (#1506). */
export const PROFILE_STEP = stepUrn('profile');

/**
 * The most a record keeps of what the person typed in a refused `profile`
 * answer, as JSON: a few long values fit, so a mistake in one field loses
 * none of the others. Past it the form starts again from the known values.
 */
const KEPT_PROFILE_VALUES_MAX_BYTES = 8 * 1024;

/**
 * The step a record keeps: as it is, but for the `profile` step's fields
 * (#1506). They are the realm's schema, which may be larger than a record
 * allows, and every read of the step takes them from the realm
 * (`shownProfileStep`).
 */
export function keptStep(step: InteractionStep): InteractionStep {
  return step.name === PROFILE_STEP
    ? { ...step, params: { ...step.params, fields: [] } }
    : step;
}

/** What a record never keeps of the set-up step's personal data: the secret and its URI. */
const UNKEPT_TOTP_SETUP_DATA: ReadonlySet<string> = new Set([
  'secret',
  'otpauth_uri',
]);

/**
 * What a record keeps of a step's personal data: all of it, but for the TOTP
 * set-up's secret and its `otpauth://` URI (#653: the secret is never stored
 * in clear), and the `profile` step's values (#1506), of which it keeps only
 * what a refused answer typed. A read of the step's personal data builds them
 * again, from the ciphertext the sign-in transaction holds and from the
 * account (`readInteractionPersonalData`).
 */
export function keptPersonalData(
  step: Pick<InteractionStep, 'name' | 'params'>,
  personal: InteractionPersonalData
): InteractionPersonalData {
  if (step.name === PROFILE_STEP) {
    const { values, ...rest } = personal;
    return values !== undefined &&
      step.params['rejected'] !== undefined &&
      Buffer.byteLength(JSON.stringify(values), 'utf8') <=
        KEPT_PROFILE_VALUES_MAX_BYTES
      ? { ...rest, values }
      : rest;
  }
  if (step.name !== TOTP_SETUP_STEP) return personal;
  return Object.fromEntries(
    Object.entries(personal).filter(([key]) => !UNKEPT_TOTP_SETUP_DATA.has(key))
  );
}

/**
 * The engine transaction: what has been proved in this interaction, and for
 * whom. One subject per transaction (ADR-017): once `userId` is set it never
 * changes, and a user switch starts a new interaction with an empty one.
 */
export const interactionTransactionSchema = z.strictObject({
  /** The user an answer proved, once one did. */
  userId: z.uuid().optional(),
  /** The browser session that authentication created (`sid`). */
  sid: z.uuid().optional(),
  /** When the user authenticated, in epoch milliseconds. */
  authTime: z.int().positive().optional(),
  /** The RFC 8176 `amr` values the answers proved, in order. */
  amr: z
    .array(z.string().regex(/^[a-z][a-z0-9_]{0,31}$/))
    .max(16)
    .readonly(),
  /**
   * The user was registered, not authenticated (#640; ADR-017 Decisions 8
   * and 10): `userId` is the new account, and there is no browser session and
   * no `auth_time`. A password reset (#642) finishes the same way: the
   * mailbox proved the account, not a factor. The authorization request is
   * decided for that account, and its code carries neither `amr` nor
   * `auth_time`. Its code names a logout-only session the mint writes
   * (#1144), so the account's session endings reach the client.
   */
  registered: z.literal(true).optional(),
  /**
   * With `registered`: the account's session epoch when the interaction
   * finished (#642), 0 for a new account. A later reset of the account
   * advances it, and the request is then no longer decided for the account:
   * it asks for a sign-in. Joined version 2 without a new version: a record
   * without it reads as epoch 0.
   */
  sessionEpoch: z.int().nonnegative().optional(),
});

export type InteractionTransaction = z.infer<
  typeof interactionTransactionSchema
>;

/**
 * The browser session an interaction started for (#964): the one the
 * authorization request came with, when the browser was already signed in.
 * Not something the interaction proved: the transaction holds that. A user
 * switch ("Not you?") ends it when the screen shows its account: the
 * consent's user, or, while nobody has signed in during the interaction, the
 * account the sign-in's identifier names. The account chooser's "Use another
 * account" does not.
 */
export const carriedSessionSchema = z.strictObject({
  userId: z.uuid(),
  sid: z.uuid(),
});

export type CarriedSession = z.infer<typeof carriedSessionSchema>;

/** An upstream provider's type, the AuthMethod `type` (`oidc_corp`). */
const upstreamProviderTypeSchema = z.string().regex(/^[a-z][a-z0-9_]{0,62}$/);

/** The identity a provider proved, which the link attaches. */
const linkedIdentityFields = {
  /** The provider's type. */
  provider: upstreamProviderTypeSchema,
  /** Its display name, for the screens: the provider entry's. */
  name: z.string().min(1).max(64),
  /** The provider's subject. */
  externalSub: z.string().min(1).max(255),
  /** The issuer that named the subject. */
  iss: z.string().min(1).max(2048),
  /**
   * What the provider trusted when it proved the identity (#714,
   * `upstream-provider-trust.ts`): the identity joins no account once that
   * changed. Joined version 2 without a new version: a record without it is
   * taken while the provider exists.
   */
  trust: z
    .string()
    .regex(/^[A-Za-z0-9_-]{43}$/)
    .optional(),
  /**
   * What the person knows the identity by, such as an email address, as the
   * provider gave it (`upstreamAccountLabel`, #1507): the credential keeps
   * it for the account's own lists. Joined version 2 without a new version:
   * a record without it links an identity with none.
   */
  label: z.string().min(1).max(UPSTREAM_ACCOUNT_LABEL_MAX_LENGTH).optional(),
  /** The label is an email address the provider verified (`labelsVerifiedAddress`). */
  labelVerified: z.literal(true).optional(),
};

/**
 * What the provider said of the person, kept while they choose: a new
 * account starts with these attributes; an account the identity joins gets
 * none of them, only what the claim mappers gave (`mapped`). Bounded by the
 * AuthMethod contract's key pattern and value length, and as a whole by
 * {@link UPSTREAM_LINK_ATTRIBUTES_MAX_BYTES}.
 */
const keptAttributeSchema = z.strictObject({
  attrKey: z.string().regex(/^[a-z][a-z0-9_]{0,63}$/),
  attrValue: z.string().min(1).max(8192),
  verified: z.boolean(),
  /** When the attribute must be checked again, in epoch milliseconds. */
  expiresAt: z.int().nonnegative().optional(),
});

/** The most a `choosing` link keeps of the provider's attributes, as JSON. */
export const UPSTREAM_LINK_ATTRIBUTES_MAX_BYTES = 16 * 1024;

/** The attributes a `choosing` link keeps: at most 32. */
const keptAttributesSchema = z.array(keptAttributeSchema).max(32);

export type KeptUpstreamAttribute = z.infer<typeof keptAttributeSchema>;

/**
 * Whether a `choosing` link can keep `attributes` for a new account (#670):
 * they fit its schema and its byte budget. The AuthMethod contract allows
 * more (an empty value, any number of attributes), so a provider's answer
 * that does not fit offers no new account rather than failing the write.
 */
export function keepsUpstreamAttributes(
  attributes: readonly KeptUpstreamAttribute[]
): boolean {
  return (
    keptAttributesSchema.safeParse(attributes).success &&
    Buffer.byteLength(JSON.stringify(attributes), 'utf8') <=
      UPSTREAM_LINK_ATTRIBUTES_MAX_BYTES
  );
}

/**
 * An attribute the provider's claim mappers gave (#713), for the account the
 * identity starts or joins: a profile field's name and its value, as the
 * profile schema bounds both. It holds no verified flag: a mapped attribute
 * never is.
 */
const keptMappedAttributeSchema = z.strictObject({
  attribute: z.string().regex(PROFILE_FIELD_NAME_PATTERN),
  value: z
    .string()
    .min(1)
    .refine((value) => lengthOf(value) <= PROFILE_VALUE_MAX_LENGTH),
});

/**
 * The mapped attributes a link keeps: one per profile field at most. Joined
 * version 2 without a new version: a record without them maps none.
 */
const keptMappedAttributesSchema = z
  .array(keptMappedAttributeSchema)
  .max(PROFILE_MAX_FIELDS);

export type KeptMappedAttribute = z.infer<typeof keptMappedAttributeSchema>;

/**
 * The mapped attributes a link keeps beside `attributes` (#713): as many, in
 * their order, as fit what the provider's own attributes leave of
 * {@link UPSTREAM_LINK_ATTRIBUTES_MAX_BYTES}. One that does not fit is left
 * out, and written at the account's next sign-in through the provider: a
 * mapper never keeps a person from an account.
 */
export function keptMappedAttributes(
  attributes: readonly KeptUpstreamAttribute[],
  mapped: readonly KeptMappedAttribute[]
): KeptMappedAttribute[] {
  let left =
    UPSTREAM_LINK_ATTRIBUTES_MAX_BYTES -
    Buffer.byteLength(JSON.stringify(attributes), 'utf8');
  const kept: KeptMappedAttribute[] = [];
  for (const { attribute, value } of mapped) {
    // The comma or bracket beside it is the one byte more.
    const size =
      Buffer.byteLength(JSON.stringify({ attribute, value }), 'utf8') + 1;
    if (size > left) continue;
    left -= size;
    kept.push({ attribute, value });
  }
  return kept;
}

/**
 * An upstream identity on its way to an existing account (#670; ADR-020 §3):
 *
 * - `requested`: the authorization request asked to link an account of
 *   `provider` (`qauth_link`), before the provider proved one;
 * - `choosing`: the provider proved an identity no account holds, and the
 *   `upstream_link` step says which account at the provider it is and asks
 *   whether it starts a new account or joins an existing one; for a
 *   `requested` link it offers the existing one alone;
 * - `signing_in`: the person signs in to the existing account in this
 *   interaction. The identity attaches once that sign-in finishes the
 *   interaction (`routes/interaction-api.ts`).
 *
 * The identity is the provider's own word, from its callback in this
 * browser; only the server writes it.
 */
export const upstreamLinkSchema = z.discriminatedUnion('state', [
  z.strictObject({
    state: z.literal('requested'),
    provider: upstreamProviderTypeSchema,
  }),
  z.strictObject({
    state: z.literal('choosing'),
    ...linkedIdentityFields,
    /** Whether the step offered a new account: the realm allowed sign-up when it was shown. */
    create: z.boolean(),
    /** The provider showed that it signed the person in for this start (`helpers/new-sign-in.ts`). */
    fresh: z.literal(true).optional(),
    /** The provider's attributes, for a new account; none when it is not offered. */
    attributes: keptAttributesSchema,
    /** What the provider's claim mappers gave (#713), for the account either choice leads to. */
    mapped: keptMappedAttributesSchema.optional(),
  }),
  z.strictObject({
    state: z.literal('signing_in'),
    ...linkedIdentityFields,
    /** What the provider's claim mappers gave (#713), written once the identity attached. */
    mapped: keptMappedAttributesSchema.optional(),
  }),
]);

export type UpstreamLink = z.infer<typeof upstreamLinkSchema>;

/**
 * The validated authorization request an interaction is for (ADR-019 Decision 6, #628),
 * with the `sub` its `id_token_hint` named once the endpoint verified it: the ID
 * token is not held. The request is finished for that account alone (OpenID
 * Connect Core 1.0 §3.1.2.1). And with what its `authorization_details` asked
 * for once the endpoint read them (#1695), in place of the text the client sent,
 * which is never held. No request parameter sets either: the endpoint's own
 * schema drops every name it does not know. A `qauth_binding_code` is held as the
 * endpoint took it, so none that it ignored is (#1714).
 */
export const interactionRequestSchema = authorizeQuerySchema
  .omit({ authorization_details: true, qauth_binding_code: true })
  .extend({
    qauth_binding_code: bindingCodeSchema.optional(),
    hinted_sub: z.string().min(1).max(255).optional(),
    agent_task: agentTaskRequestSchema.optional(),
  });

export type InteractionRequest = z.infer<typeof interactionRequestSchema>;

/** The checked logout request a `logout` interaction is for (#675). */
export type { LogoutRequest } from '../schemas/end-session';

/**
 * A reference to a wallet presentation in progress (#620): the handle its flow
 * record is kept under. It opens nothing on its own: the browser must also
 * hold the flow's binder (`__Host-qauth_wallet_flow`, ADR-013).
 */
export const walletFlowReferenceSchema = z.strictObject({
  handle: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
});

export type WalletFlowReference = z.infer<typeof walletFlowReferenceSchema>;

/**
 * The longest a sealed recovery-code set may be: about four times what the ten
 * codes of a set take with the longest `kid`.
 */
const SEALED_CODES_MAX_LENGTH = 2_048;

/** What every record holds, whatever its purpose. */
const recordFields = {
  v: z.literal(INTERACTION_RECORD_VERSION),
  /**
   * The interaction's audit reference: a random UUID that names it in events
   * and in the expiry index. Not derived from the id, and opens nothing.
   */
  ref: z.uuid(),
  realmId: z.uuid(),
  step: interactionStepSchema,
  personal: stepDataSchema,
  transaction: interactionTransactionSchema,
  /**
   * The browser session the interaction started for, when there was one
   * (#964). A `logout` interaction always has one: the session it ends.
   */
  carriedSession: carriedSessionSchema.optional(),
  /**
   * Who the client is, as the step read shows it (#629, ADR-019 Decision 6):
   * the contract's `ClientDisplay`, computed from the auth server's own
   * records (`clientDisplay`, #593) when the interaction started, for a step
   * that names its client, the consent step. Only the server writes it.
   */
  client: stepDataSchema.optional(),
  /** The SHA-256 (base64url) of the flow secret the record is bound to. */
  flowBinding: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  /**
   * The key each step's CSRF value is derived from (`interaction-csrf.ts`,
   * #616): 32 random bytes, base64url, made with the record and never sent.
   */
  csrfKey: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  /**
   * The sign-in engine's transaction (#614, #616): what its rounds proved so
   * far, `null` before its first round and once it completed. The engine
   * trusts it once it is well formed, so only the server writes it.
   */
  signInTransaction: signInTransactionSchema.nullable(),
  /**
   * The notice of this revision's step, kept for the next step read after a
   * form post: why the sign-in went back to its first step (#1081), or that
   * the answer took a recovery code (#650), or why the server refused a form
   * post to this step (#1369, `noteAnswerRefusal`). That read shows it once,
   * by taking its turn ({@link takeRestartNotice}). A JSON answer's result
   * shows it itself, and the record keeps none. The next state drops it.
   */
  restartNotice: z.enum(STEP_NOTICES).optional(),
  /**
   * With the notice `throttled` (#1369): the wait the refused form post's
   * `Retry-After` named, in seconds, which the read that shows the notice
   * returns as `retryAfter`. Dropped with the notice.
   */
  noticeRetryAfter: z.int().min(1).max(RETRY_AFTER_MAX_SECONDS).optional(),
  /**
   * The id the server logged the request under that wrote the current step
   * with an `error` (#1106; ADR-019 Decision 7): an answer the engine
   * refused, or an upstream provider's callback that came back refused. The
   * step read shows it as `trace_id` while the step holds its `error`; a
   * next state drops it, and writes its own.
   */
  traceId: z
    .string()
    .max(TRACE_ID_MAX_LENGTH)
    .regex(new RegExp(TRACE_ID_PATTERN))
    .optional(),
  /**
   * The language the person chose for the interaction's pages (#1365), as
   * the Interaction API's language choice took it: one BCP 47 tag in the
   * form the contract carries. The step read returns it as `chosenLocale`.
   * It answers no step, so writing it keeps the revision; the interaction
   * that continues the same request takes it over.
   */
  locale: z
    .string()
    .max(LOCALE_TAG_MAX_LENGTH)
    .regex(new RegExp(LOCALE_TAG_PATTERN))
    .optional(),
  /**
   * The wallet presentation the current step shows (#620), by the handle of
   * its flow record (`wallet-login-flow.ts`), which holds the request and ends
   * with it. Only a `wallet_presentation` step has one: the next state drops
   * it, unless it shows the same presentation again.
   */
  walletFlow: walletFlowReferenceSchema.optional(),
  /**
   * The codes of the new recovery-code set the current step shows (#1869): a
   * ciphertext of the realm's `data_at_rest` key for this account, which
   * every write makes from the step's codes ({@link withSealedCodes}), so
   * `personal` never holds them. Only a `recovery_codes` step whose codes
   * nobody has read has one: the read that shows them drops it, and so does
   * the next state. A record an earlier release wrote has none, and holds the
   * codes in `personal`.
   */
  sealedCodes: z.string().min(1).max(SEALED_CODES_MAX_LENGTH).optional(),
  revision: z.int().min(0).max(1_000_000),
  createdAt: z.int().positive(),
  expiresAt: z.int().positive(),
};

/** An interaction for an authorization request (#628). */
const authorizationRecordSchema = z.strictObject({
  ...recordFields,
  purpose: z.literal('authorization'),
  request: interactionRequestSchema,
  /** An upstream identity on its way to an existing account (#670), while there is one. */
  upstreamLink: upstreamLinkSchema.optional(),
});

/**
 * An interaction for an RP-initiated logout's confirmation (#675): the
 * `logout_confirm` step, the checked logout request, and the browser session
 * it ends (`carriedSession`). The record format is the same version: a server
 * from before it reads a `logout` record as absent, as any record it cannot
 * parse.
 */
const logoutRecordSchema = z.strictObject({
  ...recordFields,
  purpose: z.literal('logout'),
  request: logoutRequestSchema,
});

/** The starts a mailed pass takes past the per-address send tiers (#637). */
export const MAILED_PASS_FLOWS = ['reset', 'register'] as const;

/**
 * What a `mailed_pass` interaction holds (#637): the start its pass is for,
 * the pass's hash (`mailPassHash`, base64url SHA-256), never the pass, and
 * the address HMAC the pass is bound to, never the address. The start hands
 * the hash to the send caps on every code it mails, and mails only that
 * address; once it finishes, the pass is spent.
 */
export const mailedPassRequestSchema = z.strictObject({
  flow: z.enum(MAILED_PASS_FLOWS),
  passHash: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  addressHmac: z.string().regex(/^[A-Za-z0-9_-]{1,64}$/),
});

export type MailedPassRequest = z.infer<typeof mailedPassRequestSchema>;

/**
 * An interaction a mailed pass link opened (#637, ADR-017 Decision 5): the
 * link of a send-ceiling or password-disabled notice starts it in the
 * browser that opened it, with its own flow cookie, and holds the pass for
 * the reset or registration start it carries. It names no client. The
 * record format is the same version: a server from before it reads a
 * `mailed_pass` record as absent, as any record it cannot parse.
 */
const mailedPassRecordSchema = z.strictObject({
  ...recordFields,
  purpose: z.literal('mailed_pass'),
  request: mailedPassRequestSchema,
});

/**
 * What an account interaction is for (#844): the ceremonies of an account
 * that no authorization request started, on the sign-in engine with no client.
 *
 * - `sign_in`: a browser signs in on its way to a wallet link (#620) or a
 *   device code entry (#660), or after an account set-up or a mailed reset.
 * - `wallet`: the link of a wallet credential to the account the browser is
 *   signed in to (#620). It asks for no sign-in: its transaction is the
 *   browser session's.
 */
export const ACCOUNT_INTENTS = ['sign_in', 'wallet'] as const;

/**
 * Where an account interaction may go on to once it finishes: the start of a
 * wallet link, for the sign-in a signed-out browser makes on its way to it
 * (#620). A fixed list, which no request names.
 */
export const ACCOUNT_CONTINUE_PATHS = [WALLET_LINK_START_PATH] as const;

export type AccountContinuePath = (typeof ACCOUNT_CONTINUE_PATHS)[number];

/**
 * A user code as the device authorization store normalizes it (#659): eight
 * characters of its alphabet, without the dash. The alphabet is the store's
 * (`helpers/device-authorization.ts`); a code outside it names nothing.
 */
const deviceUserCodeSchema = z.string().regex(/^[BCDFGHJKLMNPQRSTVWXZ]{8}$/);

/**
 * The code entry a sign-in on the way to the device code-entry page carries
 * (#660): the browser opened `{issuer}/device` signed out, and is sent through
 * the sign-in first. `userCode`: the user code `verification_uri_complete`
 * brought, normalized, held here so that no ceremony URL carries it.
 * `clientId`: the device's client, once the entry named it, when the browser's
 * sign-in did not meet that client's own sign-in policy (#1511): this sign-in
 * runs under it. Absent, it runs under the realm's alone.
 * `newSignIn`: the code entry sent the browser back for a sign-in recent enough
 * to grant what the device asks, so it must be a new one.
 */
export const accountDeviceEntrySchema = z.strictObject({
  newSignIn: z.literal(true).optional(),
  userCode: deviceUserCodeSchema.optional(),
  clientId: z.string().min(1).max(255).optional(),
});

/** What an `account` interaction holds (#844): its intent and where it goes on to. */
export const accountRequestSchema = z.strictObject({
  intent: z.enum(ACCOUNT_INTENTS),
  /**
   * Where the browser goes once it finishes. Absent, it ends on the page that
   * says how it ended, as no app is waiting for the person.
   */
  returnTo: z.enum(ACCOUNT_CONTINUE_PATHS).optional(),
  /**
   * A sign-in the device code-entry page sent the browser through (#660):
   * once it finishes, the code entry starts for the account it signed in; a
   * cancel ends the code entry. Absent for every other interaction.
   */
  device: accountDeviceEntrySchema.optional(),
});

export type AccountRequest = z.infer<typeof accountRequestSchema>;

/**
 * An interaction of an account that no authorization request started (#844):
 * a sign-in or a wallet link, for no client. The browser session it started
 * for, when there was one, is the carried session. The record format is the same version: a server from before it
 * reads an `account` record as absent, as any record it cannot parse.
 */
const accountRecordSchema = z.strictObject({
  ...recordFields,
  purpose: z.literal('account'),
  request: accountRequestSchema,
  /**
   * The upstream identity its sign-in joins to the account (#670), while there
   * is one: a provider picked at the sign-in proved one no account holds.
   */
  upstreamLink: upstreamLinkSchema.optional(),
});

/**
 * What an `admin_enrolment` interaction holds (#621; ADR-019 Decision 7): the
 * one-time enrolment the browser's token named and the account it enrols,
 * as the start read them. Never the token, nor its hash: the transaction
 * that stores the passkey redeems the enrolment by its id, once.
 *
 * - `ceremony`: 32 random bytes, base64url, that key the WebAuthn
 *   registration's state in Redis. Made at the start, never sent.
 * - `userHandle`: the account's WebAuthn user handle, made at the start, so
 *   a new ceremony after a refused answer names the same one.
 */
export const adminEnrolmentRequestSchema = z.strictObject({
  enrolmentId: z.uuid(),
  userId: z.uuid(),
  ceremony: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  userHandle: z.string().regex(/^[A-Za-z0-9_-]{1,86}$/),
});

export type AdminEnrolmentRequest = z.infer<typeof adminEnrolmentRequestSchema>;

/**
 * An interaction the token of an admin enrolment URL started (#621): the
 * `admin_enrolment` step alone, for no client, whose answer stores the
 * account's first passkey. Its transaction stays empty: nobody signs in. The
 * record format is the same version: a server from before it reads an
 * `admin_enrolment` record as absent, as any record it cannot parse.
 */
const adminEnrolmentRecordSchema = z.strictObject({
  ...recordFields,
  purpose: z.literal('admin_enrolment'),
  request: adminEnrolmentRequestSchema,
});

/**
 * What an `account_setup` interaction holds (#1388; ADR-019 Decision 7,
 * ADR-020 §3): the set-up link the browser opened and the account it sets
 * up, as the start read them. Never the token, nor its hash: the transaction
 * that stores the credential redeems the link by its id, once.
 *
 * - `delivery`: how the link went out, which no write of it changes: a
 *   mailed one proves its address, a copied one none.
 * - `address`: the address the link held, which a password set up through
 *   it signs in with. Absent for a link with none, or whose address another
 *   account signs in with: the step then offers no password.
 * - `ceremony`, `userHandle`: present while the step offers a passkey. The
 *   ceremony is 32 random bytes, base64url, that key the WebAuthn
 *   registration's state in Redis, never sent; the handle is the account's
 *   WebAuthn user handle, so a new ceremony after a refused answer names the
 *   same one.
 * - `reset`: present for a link of an account that holds a password, which
 *   replaces it (a reset): `address` is then the address the password signs
 *   in with, and the step is `new_password`; no passkey is offered.
 */
export const accountSetupRequestSchema = z
  .strictObject({
    linkId: z.uuid(),
    userId: z.uuid(),
    delivery: z.enum(['mail', 'copy']),
    address: z.string().min(1).max(320).optional(),
    ceremony: z
      .string()
      .regex(/^[A-Za-z0-9_-]{43}$/)
      .optional(),
    userHandle: z
      .string()
      .regex(/^[A-Za-z0-9_-]{1,86}$/)
      .optional(),
    reset: z.literal(true).optional(),
  })
  .refine(
    (held) => (held.ceremony === undefined) === (held.userHandle === undefined),
    {
      message: 'a passkey ceremony holds both its key and its user handle',
    }
  )
  .refine((held) => held.address !== undefined || held.ceremony !== undefined, {
    message: 'a set-up offers a password or a passkey',
  })
  .refine(
    (held) =>
      held.reset !== true ||
      (held.address !== undefined && held.ceremony === undefined),
    {
      message:
        'a reset sets a new password for the address the password signs in with',
    }
  );

export type AccountSetupRequest = z.infer<typeof accountSetupRequestSchema>;

/**
 * An interaction a set-up link started (#1388): the `account_setup` step
 * alone, for no client, whose answer stores the account's password or
 * passkey. Its transaction stays empty: nobody signs in. The record format is
 * the same version: a server from before it reads an `account_setup` record
 * as absent, as any record it cannot parse.
 */
const accountSetupRecordSchema = z.strictObject({
  ...recordFields,
  purpose: z.literal('account_setup'),
  request: accountSetupRequestSchema,
});

/**
 * What an `approval` interaction holds (#617; ADR-019 Decision 7): the
 * approval its URL named, and the browser session that opened it, as the
 * start read them. Never the operation or its display: every read takes them
 * from the stored approval.
 *
 * - `realmId`, `approvalId`: the realm the approval acts on and its id, as
 *   the URL named them, which the engine reads the approval by.
 * - `approverRealmId`, `approverId`, `sid`: the session's realm, account and
 *   id. An answer decides only while the browser's active session is still
 *   this one.
 * - `sessionIssuedAtMs`: when that session was issued, which the engine
 *   compares with the account's last disablement (#748).
 * - `operationOf`: `account` for an approval of an operation on the person's own
 *   account (#1665), which has an engine of its own; absent for an admin's. A
 *   server from before it reads such a record as absent.
 */
export const approvalRequestSchema = z.strictObject({
  realmId: z.uuid(),
  approvalId: z.uuid(),
  approverRealmId: z.uuid(),
  approverId: z.uuid(),
  sid: z.string().min(1).max(128),
  sessionIssuedAtMs: z.int().nonnegative(),
  operationOf: z.literal('account').optional(),
});

export type ApprovalRequest = z.infer<typeof approvalRequestSchema>;

/**
 * An interaction an approval's URL started (#617): the `approval` step alone,
 * for no client, whose answer gives or declines the approval. Its
 * transaction stays empty: nobody signs in. The record format is the same
 * version: a server from before it reads an `approval` record as absent, as
 * any record it cannot parse.
 */
const approvalRecordSchema = z.strictObject({
  ...recordFields,
  purpose: z.literal('approval'),
  request: approvalRequestSchema,
});

/**
 * What a `device` interaction holds (#660; RFC 8628 §3.3, ADR-020 §3): the
 * code entry of the device authorization grant, for a signed-in browser.
 *
 * - `entry`: the `device_code` step, before a user code named an
 *   authorization.
 * - `found`: the device authorization a user code named, by its device code's
 *   hash, under which every key of it is held, and its id, so a record
 *   written again under the same hash is not taken for it; the client it
 *   names; and the user code itself, normalized, which the `device_confirm`
 *   step shows so the person can compare it with the device. The user code
 *   lives as long as the authorization (5 minutes by default), and the
 *   interaction never outlives it.
 */
export const deviceRequestSchema = z.discriminatedUnion('phase', [
  z.strictObject({ phase: z.literal('entry') }),
  z.strictObject({
    phase: z.literal('found'),
    client_id: z.string().min(1).max(2048),
    userCode: deviceUserCodeSchema,
    codeHash: z.string().regex(/^[0-9a-f]{64}$/),
    authorizationId: z.uuid(),
  }),
]);

export type DeviceRequest = z.infer<typeof deviceRequestSchema>;

/**
 * An interaction the device code-entry page started (#660): the code entry,
 * the explicit confirmation of the device, then the consent, each in an
 * interaction of its own, for the browser session the transaction holds.
 * Nobody signs in within it: a browser that is signed out signs in first, in
 * an `account` interaction. The record format is the same version: a server
 * from before it reads a `device` record as absent, as any record it cannot
 * parse.
 */
const deviceRecordSchema = z.strictObject({
  ...recordFields,
  purpose: z.literal('device'),
  request: deviceRequestSchema,
});

export const interactionRecordSchema = z.discriminatedUnion('purpose', [
  authorizationRecordSchema,
  logoutRecordSchema,
  mailedPassRecordSchema,
  accountRecordSchema,
  adminEnrolmentRecordSchema,
  accountSetupRecordSchema,
  approvalRecordSchema,
  deviceRecordSchema,
]);

export type InteractionRecord = z.infer<typeof interactionRecordSchema>;

/** A record of an authorization request's interaction. */
export type AuthorizationInteractionRecord = Extract<
  InteractionRecord,
  { purpose: 'authorization' }
>;

/** A record of a logout confirmation's interaction (#675). */
export type LogoutInteractionRecord = Extract<
  InteractionRecord,
  { purpose: 'logout' }
>;

/** A record of an interaction a mailed pass link opened (#637). */
export type MailedPassInteractionRecord = Extract<
  InteractionRecord,
  { purpose: 'mailed_pass' }
>;

/** A record of an account interaction, which no app's request started (#844). */
export type AccountInteractionRecord = Extract<
  InteractionRecord,
  { purpose: 'account' }
>;

/** A record of an admin enrolment's interaction (#621). */
export type AdminEnrolmentInteractionRecord = Extract<
  InteractionRecord,
  { purpose: 'admin_enrolment' }
>;

/** A record of an account set-up's interaction (#1388). */
export type AccountSetupInteractionRecord = Extract<
  InteractionRecord,
  { purpose: 'account_setup' }
>;

/** A record of an approval's interaction (#617). */
export type ApprovalInteractionRecord = Extract<
  InteractionRecord,
  { purpose: 'approval' }
>;

/** A record of a device code entry's interaction (#660). */
export type DeviceInteractionRecord = Extract<
  InteractionRecord,
  { purpose: 'device' }
>;

/** What {@link requestClientIdOf} reads: a record's request, or one shaped like it. */
type RequestHolder = {
  readonly request:
    | { readonly client_id?: string }
    | MailedPassRequest
    | AccountRequest
    | AdminEnrolmentRequest
    | AccountSetupRequest
    | ApprovalRequest
    | DeviceRequest;
};

/**
 * The client the record's request names, if any: a mailed pass's, an account
 * page's, an admin enrolment's, an account set-up's and an approval's name
 * none, nor does a device code entry before a user code named its
 * authorization (#660).
 */
export function requestClientIdOf(record: RequestHolder): string | undefined {
  return 'client_id' in record.request ? record.request.client_id : undefined;
}

/**
 * The longest `client_id` an event names (the event envelope's `client.id`,
 * the `events.client_id` column). A registered client's id always fits; a
 * longer one, which only a client the authorization endpoint did not resolve
 * could carry, is left out of the event rather than failing it.
 */
export const EVENT_CLIENT_ID_MAX_LENGTH = 255;

/**
 * The client the sign-in engine binds the transactions of an account
 * interaction to (#844): no OAuth client started it, and the engine's
 * transaction names one. A URN, which no registered client's id
 * (server-made) or a CIMD client's (an `https` URL) can be, so no client's
 * settings ever apply to these sign-ins. No event names it: an account
 * interaction's events name no client ({@link eventClientIdOfEngineClient}).
 */
export const ACCOUNT_PAGES_ENGINE_CLIENT_ID = 'urn:qauth:account-pages';

/**
 * The client the sign-in engine binds the transactions of an interaction a
 * mailed pass link opened to (#637; ADR-017 Decision 5): the reset or
 * registration start the pass carries runs on the hosted pages for no OAuth
 * client. A URN, as {@link ACCOUNT_PAGES_ENGINE_CLIENT_ID} is, so no client's
 * settings ever apply to it. Its gates are the hosted pages' own: the reset's
 * while they are on, the registration's while the realm offers sign-up too
 * (`interaction-engines.ts`). No event names it.
 */
export const MAILED_PASS_ENGINE_CLIENT_ID = 'urn:qauth:mailed-pass';

/**
 * The client an event names for the client a sign-in engine round ran for:
 * none for an account interaction's ({@link ACCOUNT_PAGES_ENGINE_CLIENT_ID}) and a
 * mailed pass's ({@link MAILED_PASS_ENGINE_CLIENT_ID}), and none for an id
 * longer than an event carries.
 */
export function eventClientIdOfEngineClient(clientId: string): string | null {
  if (
    clientId === ACCOUNT_PAGES_ENGINE_CLIENT_ID ||
    clientId === MAILED_PASS_ENGINE_CLIENT_ID
  ) {
    return null;
  }
  return clientId.length <= EVENT_CLIENT_ID_MAX_LENGTH ? clientId : null;
}

/**
 * The record's `client_id` for an event, or `null` when it names none (a
 * logout request that named no client, a mailed pass's) or it does not fit
 * one.
 */
export function eventClientIdOf(record: RequestHolder): string | null {
  const clientId = requestClientIdOf(record);
  return clientId !== undefined && clientId.length <= EVENT_CLIENT_ID_MAX_LENGTH
    ? clientId
    : null;
}

/**
 * The user an interaction's events name: the one its transaction proved or is
 * for, or, for a logout, the account of the session it ends (#675), for an
 * account interaction, the account of the session it started for
 * (#844), for an admin enrolment, the account it enrols (#621), for an
 * account set-up, the account it sets up (#1388), and for an approval, the
 * account that opened it (#617).
 */
export function eventUserIdOf(record: InteractionRecord): string | null {
  const proved = record.transaction.userId;
  if (proved !== undefined) return proved;
  if (record.purpose === 'admin_enrolment') return record.request.userId;
  if (record.purpose === 'account_setup') return record.request.userId;
  if (record.purpose === 'approval') return record.request.approverId;
  return record.purpose === 'logout' || record.purpose === 'account'
    ? (record.carriedSession?.userId ?? null)
    : null;
}

/**
 * The authorization request is too large to hold through a ceremony
 * ({@link INTERACTION_MAX_REQUEST_BYTES}): the caller's doing, refused when the
 * interaction is created.
 */
export class InteractionRequestTooLargeError extends Error {
  constructor() {
    super(
      `authorization request is larger than ${INTERACTION_MAX_REQUEST_BYTES} bytes`
    );
    this.name = 'InteractionRequestTooLargeError';
  }
}

/** The record too large to store: the engine's step data does not fit. */
export class InteractionRecordTooLargeError extends Error {
  constructor() {
    super(
      `interaction state is larger than ${INTERACTION_MAX_RECORD_BYTES} bytes`
    );
    this.name = 'InteractionRecordTooLargeError';
  }
}

/** The account whose codes a `recovery_codes` step shows: the one the sign-in proved. */
function recoveryCodesOwner(record: InteractionRecord): RecoveryCodesOwner {
  const userId = record.signInTransaction?.subject;
  if (userId === undefined)
    throw new Error('a recovery_codes step with no account');
  return { realmId: record.realmId, userId };
}

/**
 * `record` with the codes of a new recovery-code set sealed (#1869): what the
 * engine handed over with the step, or what a record of an earlier release
 * still holds in clear when it is written again. Every other record is
 * returned as it is.
 *
 * @throws what the signer throws: nothing is written then
 */
async function withSealedCodes(
  signer: InteractionStore['signer'],
  record: InteractionRecord
): Promise<InteractionRecord> {
  if (record.step.name !== RECOVERY_CODES_STEP) return record;
  const { codes, ...personal } = record.personal;
  if (codes === undefined) return record;
  const sealedCodes = await sealRecoveryCodes(
    signer,
    recoveryCodesOwner(record),
    codes
  );
  return { ...record, personal, sealedCodes };
}

/**
 * The personal data of a `recovery_codes` step whose codes nobody has read
 * (#1869): the codes opened from the record's ciphertext, or as a record of
 * an earlier release holds them.
 *
 * @throws what the signer throws
 */
export async function heldRecoveryCodes(
  signer: InteractionStore['signer'],
  record: InteractionRecord
): Promise<InteractionPersonalData> {
  if (record.sealedCodes === undefined) return record.personal;
  const codes = await openRecoveryCodes(
    signer,
    recoveryCodesOwner(record),
    record.sealedCodes
  );
  return { ...record.personal, codes };
}

/**
 * The record as stored, refused when its request is larger than
 * {@link INTERACTION_MAX_REQUEST_BYTES} or the whole is larger than
 * {@link INTERACTION_MAX_RECORD_BYTES}. Its personal data is what
 * {@link keptPersonalData} keeps, never a TOTP secret, and its step is what
 * {@link keptStep} keeps. The codes of a new recovery-code set are sealed
 * first ({@link withSealedCodes}), so the limit holds with the ciphertext.
 */
async function serialize(
  signer: InteractionStore['signer'],
  unsealed: InteractionRecord
): Promise<string> {
  const record = await withSealedCodes(signer, unsealed);
  const parsed = interactionRecordSchema.parse({
    ...record,
    step: keptStep(record.step),
    personal: keptPersonalData(record.step, record.personal),
  });
  if (
    Buffer.byteLength(JSON.stringify(parsed.request), 'utf8') >
    INTERACTION_MAX_REQUEST_BYTES
  ) {
    throw new InteractionRequestTooLargeError();
  }
  const serialized = JSON.stringify(parsed);
  if (Buffer.byteLength(serialized, 'utf8') > INTERACTION_MAX_RECORD_BYTES) {
    throw new InteractionRecordTooLargeError();
  }
  return serialized;
}

function recordKey(realmId: string, idHash: string): string {
  return REDIS_KEYS.INTERACTION(realmId, idHash);
}

function turnKey(realmId: string, idHash: string): string {
  return REDIS_KEYS.INTERACTION_TURN(realmId, idHash);
}

function noticeKey(realmId: string, idHash: string): string {
  return REDIS_KEYS.INTERACTION_NOTICE(realmId, idHash);
}

/** The record's member in the expiry index. */
function indexMember(
  record: Pick<InteractionRecord, 'realmId' | 'ref'>,
  idHash: string
): string {
  return `${record.realmId}:${record.ref}:${idHash}`;
}

/** What {@link interactionDeadline} reads of a record. */
type DeadlineFields = Pick<
  InteractionRecord,
  'revision' | 'createdAt' | 'expiresAt'
>;

/**
 * When the interaction expires: the moment from which the server refuses it
 * and the expiry sweep reports it, and the score of its expiry-index member.
 *
 * Its absolute expiry once an answer has been processed (revision 1 or
 * later). While nobody has answered it (revision 0), whichever comes first of
 * {@link INTERACTION_UNANSWERED_TTL_MS} after its creation and its absolute
 * expiry: starting an interaction takes no account, so an abandoned one must
 * not hold its record in Redis for the whole `INTERACTION_TTL`. The absolute
 * expiry never moves.
 */
export function interactionDeadline(record: DeadlineFields): number {
  if (record.revision > 0) return record.expiresAt;
  return Math.min(
    record.createdAt + INTERACTION_UNANSWERED_TTL_MS,
    record.expiresAt
  );
}

/** When Redis drops the record: a grace after its deadline, for the sweep. */
function redisDeadline(record: DeadlineFields): number {
  return interactionDeadline(record) + INTERACTION_SWEEP_GRACE_MS;
}

/** Throw the first failed command of a `MULTI`, which reports failures in its results. */
function assertExecuted(results: [Error | null, unknown][] | null): unknown[] {
  if (results === null) throw new Error('the Redis transaction was discarded');
  const failed = results.find(([error]) => error !== null);
  if (failed) throw failed[0];
  return results.map(([, value]) => value);
}

/**
 * Store a new interaction, its first turn (revision 0) and its member of the
 * expiry index, in one `MULTI`, all three with the short deadline of an
 * unanswered interaction ({@link interactionDeadline}). `SET NX`: an id is
 * never reused, so a record that exists is a failure. A record that starts
 * with a notice, which the interaction it continues left (#650), gives its
 * one read a turn of its own in the same `MULTI`, as
 * {@link writeInteractionState} does.
 */
export async function insertInteraction(
  { redis, signer }: InteractionStore,
  idHash: string,
  record: InteractionRecord
): Promise<void> {
  const serialized = await serialize(signer, record);
  const deadline = redisDeadline(record);
  const transaction = redis
    .multi()
    .set(recordKey(record.realmId, idHash), serialized, 'PXAT', deadline, 'NX')
    .set(
      turnKey(record.realmId, idHash),
      String(record.revision),
      'PXAT',
      deadline
    )
    .zadd(
      REDIS_KEYS.INTERACTION_EXPIRY_INDEX(),
      interactionDeadline(record),
      indexMember(record, idHash)
    );
  if (record.restartNotice !== undefined) {
    transaction.set(
      noticeKey(record.realmId, idHash),
      String(record.revision),
      'PXAT',
      deadline
    );
  }
  const [stored] = assertExecuted(await transaction.exec());
  if (stored !== 'OK')
    throw new Error('an interaction with this id already exists');
}

/**
 * Write the next state of an interaction whose turn the caller took, and give
 * the new revision its turn, in one `MULTI`. The record is written only over
 * the one that is there (`XX`): a record the expiry sweep or a cancel removed
 * meanwhile is not brought back. `false` when it was gone.
 *
 * The record, its turn and its expiry-index member move to the deadline
 * {@link interactionDeadline} derives from the state's revision: an answered
 * state (revision 1 or later) has the absolute expiry, so the first processed
 * answer lifts the short deadline of an unanswered interaction. A write that
 * answers nothing keeps the revision, and with it the deadline it had: the
 * language a person chose (#1365) at revision 0 keeps the short one. Never
 * derive the deadline here from anything but the revision, or such a write
 * would extend an interaction nobody answered. The member is moved only if it is
 * there (`ZADD XX`), so one the sweep claimed is not listed again.
 *
 * A state that keeps a restart notice (#1081) gives its one read a turn of
 * its own, in the same `MULTI`; any other state takes back the turn of an
 * earlier notice nobody read.
 */
export async function writeInteractionState(
  { redis, signer }: InteractionStore,
  idHash: string,
  record: InteractionRecord
): Promise<boolean> {
  const serialized = await serialize(signer, record);
  const deadline = redisDeadline(record);
  const transaction = redis
    .multi()
    .set(recordKey(record.realmId, idHash), serialized, 'PXAT', deadline, 'XX')
    .set(
      turnKey(record.realmId, idHash),
      String(record.revision),
      'PXAT',
      deadline,
      'NX'
    )
    .zadd(
      REDIS_KEYS.INTERACTION_EXPIRY_INDEX(),
      'XX',
      interactionDeadline(record),
      indexMember(record, idHash)
    );
  if (record.restartNotice === undefined)
    transaction.del(noticeKey(record.realmId, idHash));
  else
    transaction.set(
      noticeKey(record.realmId, idHash),
      String(record.revision),
      'PXAT',
      deadline
    );
  const [stored] = assertExecuted(await transaction.exec());
  if (stored === 'OK') return true;
  // No record to write over: the turn just set opens nothing, so drop it.
  await redis.del(turnKey(record.realmId, idHash));
  return false;
}

/** Parse a stored record; anything else reads as absent. */
function parseRecord(
  raw: string | null,
  log: FastifyBaseLogger
): InteractionRecord | null {
  if (raw === null) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    log.warn('interaction record is not JSON; treated as absent');
    return null;
  }
  const result = interactionRecordSchema.safeParse(parsed);
  if (!result.success) {
    log.warn('interaction record does not match its schema; treated as absent');
    return null;
  }
  return result.data;
}

/** Read a record without changing it, or `null`. */
export async function readInteractionRecord(
  redis: Redis,
  log: FastifyBaseLogger,
  realmId: string,
  idHash: string
): Promise<InteractionRecord | null> {
  return parseRecord(await redis.get(recordKey(realmId, idHash)), log);
}

const turnSchema = z.int().min(0);

/**
 * The notice a record keeps (#1081, #650), for its one read: the notice's
 * turn is taken with `GETDEL`, and the notice is shown only when that turn
 * names the record's revision. A record without a notice costs no Redis
 * command; a second read, or a read of a later state, finds no turn.
 */
export async function takeRestartNotice(
  redis: Redis,
  log: FastifyBaseLogger,
  record: Pick<InteractionRecord, 'realmId' | 'revision' | 'restartNotice'>,
  idHash: string
): Promise<StepNotice | undefined> {
  if (record.restartNotice === undefined) return undefined;
  const turn = await takeValue(
    redis,
    noticeKey(record.realmId, idHash),
    log,
    turnSchema
  );
  return turn === record.revision ? record.restartNotice : undefined;
}

/**
 * Take the interaction's turn: read the revision that may be answered and
 * delete it in one `GETDEL`, so no one else can take it. `null` when there is
 * none: another request took it, or the interaction ended.
 */
export async function takeInteractionTurn(
  redis: Redis,
  log: FastifyBaseLogger,
  realmId: string,
  idHash: string
): Promise<number | null> {
  // A turn that does not parse is logged with its key, which holds the realm
  // and the id's hash, never the id.
  return takeValue(redis, turnKey(realmId, idHash), log, turnSchema);
}

/**
 * Give a turn back that the caller took but may not use, unless another turn
 * is there. Only for a turn taken moments ago: the record's deadline bounds it.
 */
export async function returnInteractionTurn(
  redis: Redis,
  record: Pick<InteractionRecord, 'realmId'> & DeadlineFields,
  idHash: string,
  revision: number
): Promise<void> {
  await redis.set(
    turnKey(record.realmId, idHash),
    String(revision),
    'PXAT',
    redisDeadline(record),
    'NX'
  );
}

/**
 * Remove an interaction for good: its record, its turn and its member of the
 * expiry index, once it finished, was cancelled or was replaced by a user
 * switch.
 *
 * @returns whether this call took the member out of the index. `false` means
 *   the expiry sweep claimed the interaction first and reports it expired: the
 *   caller must treat it as expired, not as finished or cancelled.
 */
export async function deleteInteraction(
  redis: Redis,
  record: Pick<InteractionRecord, 'realmId' | 'ref'>,
  idHash: string
): Promise<boolean> {
  const [, unlisted] = assertExecuted(
    await redis
      .multi()
      .del(
        recordKey(record.realmId, idHash),
        turnKey(record.realmId, idHash),
        noticeKey(record.realmId, idHash)
      )
      .zrem(REDIS_KEYS.INTERACTION_EXPIRY_INDEX(), indexMember(record, idHash))
      .exec()
  );
  return unlisted === 1;
}

/** An index member the expiry sweep may claim: its member string and its expiry. */
export interface ExpiryIndexEntry {
  readonly member: string;
  /**
   * When the interaction expired, the member's score: its absolute expiry, or
   * the deadline of an unanswered one ({@link interactionDeadline}).
   */
  readonly expiresAt: number;
}

/** One expired interaction the sweep claimed. */
export interface ExpiredInteraction extends ExpiryIndexEntry {
  readonly realmId: string;
  readonly ref: string;
  readonly idHash: string;
  /** The record, when Redis still held it. */
  readonly record: InteractionRecord | null;
}

/** An index member's parts, or `null` for one this module did not write. */
function parseIndexMember(
  member: string
): { realmId: string; ref: string; idHash: string } | null {
  const uuid = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
  const [, realmId, ref, idHash] =
    new RegExp(`^(${uuid}):(${uuid}):([0-9a-f]{64})$`).exec(member) ?? [];
  if (realmId === undefined || ref === undefined || idHash === undefined)
    return null;
  return { realmId, ref, idHash };
}

/** Up to `limit` index entries whose expiry is at or before `now`, soonest first. */
export async function expiredInteractionEntries(
  redis: Redis,
  now: number,
  limit: number
): Promise<ExpiryIndexEntry[]> {
  const flat = await redis.zrangebyscore(
    REDIS_KEYS.INTERACTION_EXPIRY_INDEX(),
    '-inf',
    now,
    'WITHSCORES',
    'LIMIT',
    0,
    limit
  );
  const entries: ExpiryIndexEntry[] = [];
  for (let index = 0; index + 1 < flat.length; index += 2) {
    const member = flat[index];
    if (member === undefined) break;
    entries.push({ member, expiresAt: Number(flat[index + 1]) });
  }
  return entries;
}

/**
 * Claim one expired interaction for the sweep: take its member out of the
 * expiry index (`ZREM`), its turn (`DEL`) and its record (`GETDEL`) in one
 * `MULTI`, so the three go together or not at all. A connection that fails
 * mid-claim can never leave the member gone from the index with the record
 * still there and no event written: the claim either happened whole, and the
 * caller writes the event, or did not happen, and the next run claims it.
 *
 * Only the caller whose `ZREM` removed the member claims it, so of two sweeps
 * (or a sweep and an interaction that finishes, which removes the member
 * itself in its own `MULTI`) only one reports it. Whoever removed the member
 * removed the turn and the record with it, so a `MULTI` that lost the race
 * finds neither and takes nothing that is not its own. Once the turn is gone
 * no answer can start on the record any more; the record is present when the
 * interaction was still waiting, and absent when Redis already dropped it or
 * the engine failed on it.
 *
 * @returns `null` when someone else claimed the member, or it is not one this
 *   module writes (then it is dropped)
 */
export async function claimExpiredInteraction(
  redis: Redis,
  log: FastifyBaseLogger,
  entry: ExpiryIndexEntry
): Promise<ExpiredInteraction | null> {
  const index = REDIS_KEYS.INTERACTION_EXPIRY_INDEX();
  const parts = parseIndexMember(entry.member);
  if (parts === null) {
    if ((await redis.zrem(index, entry.member)) === 1) {
      log.warn(
        'interaction expiry index held a member it cannot read; removed'
      );
    }
    return null;
  }
  const [unlisted, , raw] = assertExecuted(
    await redis
      .multi()
      .zrem(index, entry.member)
      .del(
        turnKey(parts.realmId, parts.idHash),
        noticeKey(parts.realmId, parts.idHash)
      )
      .getdel(recordKey(parts.realmId, parts.idHash))
      .exec()
  );
  if (unlisted !== 1) return null;
  // A record that does not parse reads as absent: the expiry is still
  // reported, without its step.
  return { ...entry, ...parts, record: parseRecord(raw as string | null, log) };
}

/**
 * Undo {@link claimExpiredInteraction} when its audit could not be written:
 * the member goes back into the index and the record back into Redis (with no
 * turn: it can never be answered), in one `MULTI`, so the next run claims it
 * again with its step. The record is past its expiry, so no request can use it
 * meanwhile.
 *
 * The record goes back as it was read rather than through the size checks of
 * a write: it was within them when it was written, and a relist that refused
 * it would leave the member out of the index too.
 */
export async function relistExpiredInteraction(
  redis: Redis,
  expired: ExpiredInteraction
): Promise<void> {
  const transaction = redis
    .multi()
    .zadd(
      REDIS_KEYS.INTERACTION_EXPIRY_INDEX(),
      expired.expiresAt,
      expired.member
    );
  if (expired.record !== null) {
    transaction.set(
      recordKey(expired.realmId, expired.idHash),
      JSON.stringify(expired.record),
      'PXAT',
      redisDeadline(expired.record),
      'NX'
    );
  }
  assertExecuted(await transaction.exec());
}
