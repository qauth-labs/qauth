import {
  checkTokenMapper,
  MAX_TOKEN_MAPPERS_PER_ATTACHMENT,
  type TokenMapper,
  type TokenMapperProblem,
} from '@qauth-labs/shared-claim-mappers';
import {
  and,
  asc,
  count,
  eq,
  gt,
  inArray,
  isNotNull,
  ne,
  or,
  sql,
} from 'drizzle-orm';

import type { DbClient } from '../../types';
import { oauthClients } from '../schema/core';
import { protectedResources } from '../schema/protected-resources';
import { realmScopes } from '../schema/realm-scopes';
import { EPOCH_MS_NOW } from '../schema/sql-helpers';
import { tokenMappers } from '../schema/token-mappers';

/**
 * The token mappers of a realm (ADR-020 fork E, #703): `token_mappers`. Each
 * is one mapper of the mapper language, attached to a client of the realm or
 * to a scope of its catalog.
 *
 * Every write checks the mapper first, with `checkTokenMapper` of
 * `@qauth-labs/shared-claim-mappers` against the resources the realm has
 * registered and approved, read in the same transaction: a mapper that
 * writes a claim the server sets itself, an audience mapper for a resource
 * the realm has not registered, and any other fault are refused, and the
 * canonical form of a mapper that passed is what is stored. The claim step
 * checks every row again before it applies it.
 *
 * The admin operations of #704 call `create`, `update` and `delete`, and the
 * realm-file import and export read `listByRealm`; the token endpoint and
 * the userinfo endpoint read `listForToken`.
 */

/** One token mapper of a realm. */
export interface TokenMapperRecord {
  readonly id: string;
  readonly realmId: string;
  /** The client it is attached to; `null` for a scope's mapper. */
  readonly oauthClientId: string | null;
  /** The catalog scope it is attached to; `null` for a client's mapper. */
  readonly realmScopeId: string | null;
  readonly name: string;
  /**
   * The mapper as it is stored. Typed `unknown`, not {@link TokenMapper}: a
   * row written by an earlier release may fail today's check, so every
   * reader checks it before it uses it.
   */
  readonly definition: unknown;
  /** Raised by one with every write. */
  readonly version: number;
  readonly createdAt: number;
  readonly updatedAt: number;
}

/** What a mapper is attached to: a client of the realm, or a scope of its catalog. */
export type TokenMapperAttachment =
  | { readonly oauthClientId: string; readonly realmScopeId?: undefined }
  | { readonly realmScopeId: string; readonly oauthClientId?: undefined };

/** What a write sets. */
export interface TokenMapperSettings {
  /** What an admin calls it: 1 to {@link MAX_TOKEN_MAPPER_NAME_LENGTH} characters of one line. */
  readonly name: string;
  /** The mapper, checked before it is stored. */
  readonly definition: unknown;
}

/** The longest name of a mapper. */
export const MAX_TOKEN_MAPPER_NAME_LENGTH = 100;

/** Why a write was refused. */
export type TokenMapperWriteRefusal =
  /** The mapper, or its name, failed the check: {@link TokenMapperWriteResult} holds the problems. */
  | 'invalid'
  /** The client or the scope is not of the realm, or the mapper is gone or at another version. */
  | 'not_found'
  /** Another mapper of the same client or scope has the name. */
  | 'name_taken'
  /** The client or the scope holds {@link MAX_TOKEN_MAPPERS_PER_ATTACHMENT} mappers. */
  | 'limit_reached';

/** What a write did: the stored row, or why it was refused. */
export type TokenMapperWriteResult =
  | { readonly ok: true; readonly mapper: TokenMapperRecord }
  | {
      readonly ok: false;
      readonly reason: TokenMapperWriteRefusal;
      /** The problems the check found, when {@link reason} is `invalid`. */
      readonly problems: readonly TokenMapperProblem[];
    };

/** What a token is issued for, as the mappers that apply to it are chosen. */
export interface TokenMapperSelection {
  /** The client's row id (`oauth_clients.id`), whose mappers apply to every token of it. */
  readonly oauthClientId: string;
  /** The scopes granted, matched exactly against the realm's catalog. */
  readonly scopes: readonly string[];
}

/** The token mapper repository (#703). Every method takes the realm first. */
/** Whether `error` is a unique violation, as drizzle wraps the driver's error. */
function isUniqueViolation(error: unknown): boolean {
  const cause = (error as { cause?: { code?: unknown } } | null)?.cause;
  const code = cause?.code ?? (error as { code?: unknown } | null)?.code;
  return code === '23505';
}

export interface TokenMappersRepository {
  /** The mappers of one client or one scope of the realm, by name. */
  listByAttachment(
    realmId: string,
    attachment: TokenMapperAttachment,
    tx?: DbClient
  ): Promise<TokenMapperRecord[]>;
  /**
   * One page of the mappers of one client or one scope of the realm (#704),
   * in the order the claim step applies them: by creation, then by id. Reads
   * `limit` rows after the position `after` names.
   */
  pageByAttachment(
    realmId: string,
    attachment: TokenMapperAttachment,
    page: {
      readonly limit: number;
      readonly after?: { readonly at: number; readonly id: string };
    },
    tx?: DbClient
  ): Promise<TokenMapperRecord[]>;
  /**
   * Every mapper of the realm, of every client and every scope, by id: what
   * the realm-file import compares a file with and the export writes (#704).
   */
  listByRealm(realmId: string, tx?: DbClient): Promise<TokenMapperRecord[]>;
  /** The mapper `id` of the realm, or `undefined`. */
  findById(
    realmId: string,
    id: string,
    tx?: DbClient
  ): Promise<TokenMapperRecord | undefined>;
  /**
   * The mappers that apply to a token of the client for the scopes: the
   * client's own, then those of each granted scope of the catalog, each by
   * creation, the order the claim step applies them in. A scope the catalog
   * does not hold has no mappers.
   */
  listForToken(
    realmId: string,
    selection: TokenMapperSelection,
    tx?: DbClient
  ): Promise<TokenMapperRecord[]>;
  /** The resource indicators the realm registered and approved, which an audience mapper may name. */
  registeredResources(realmId: string, tx?: DbClient): Promise<Set<string>>;
  /** Check the mapper and attach it to the client or the scope, at version 1. */
  create(
    realmId: string,
    attachment: TokenMapperAttachment,
    settings: TokenMapperSettings,
    tx?: DbClient
  ): Promise<TokenMapperWriteResult>;
  /**
   * Check the mapper and replace the name and the definition of the mapper
   * `id` while it is at `expectedVersion`, raising its version by one. Its
   * attachment never changes.
   */
  update(
    realmId: string,
    id: string,
    settings: TokenMapperSettings,
    expectedVersion: number,
    tx?: DbClient
  ): Promise<TokenMapperWriteResult>;
  /** Remove the mapper `id` while it is at `expectedVersion`. Answers whether a row was removed. */
  delete(
    realmId: string,
    id: string,
    expectedVersion: number,
    tx?: DbClient
  ): Promise<boolean>;
}

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Refuse an id Postgres would refuse with an error (22P02) before it reaches it. */
const isUuid = (value: unknown): value is string =>
  typeof value === 'string' && UUID_PATTERN.test(value);

const isVersion = (value: unknown): value is number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 1;

/** One line of text: no control character, no surrounding white space. */
const isMapperName = (value: unknown): value is string =>
  typeof value === 'string' &&
  value.length >= 1 &&
  value.length <= MAX_TOKEN_MAPPER_NAME_LENGTH &&
  value.trim() === value &&
  !Array.from(value).some((character) => {
    const code = character.codePointAt(0) ?? 0;
    return (
      code < 0x20 ||
      (code >= 0x7f && code <= 0x9f) ||
      code === 0x2028 ||
      code === 0x2029
    );
  });

const NAME_PROBLEM: TokenMapperProblem = {
  path: ['name'],
  code: 'invalid_value',
  message: `is a name: 1 to ${MAX_TOKEN_MAPPER_NAME_LENGTH} characters of one line, with no white space around it`,
};

const refused = (
  reason: TokenMapperWriteRefusal,
  problems: readonly TokenMapperProblem[] = []
): TokenMapperWriteResult => ({ ok: false, reason, problems });

/**
 * Factory for the token mapper repository (#703).
 *
 * @param defaultDb - The database a call without a transaction runs on.
 */
export function createTokenMappersRepository(
  defaultDb: DbClient
): TokenMappersRepository {
  const ofRealm = (realmId: string, id: string) =>
    and(eq(tokenMappers.realmId, realmId), eq(tokenMappers.id, id));

  const ofAttachment = (attachment: TokenMapperAttachment) =>
    attachment.oauthClientId !== undefined
      ? eq(tokenMappers.oauthClientId, attachment.oauthClientId)
      : eq(tokenMappers.realmScopeId, attachment.realmScopeId);

  async function registeredResources(
    realmId: string,
    db: DbClient
  ): Promise<Set<string>> {
    if (!isUuid(realmId)) return new Set();
    const rows = await db
      .select({ resource: protectedResources.resource })
      .from(protectedResources)
      .where(
        and(
          eq(protectedResources.realmId, realmId),
          eq(protectedResources.status, 'approved')
        )
      );
    return new Set(rows.map((row) => row.resource));
  }

  /** The canonical mapper of `settings`, or why it is refused. */
  async function checked(
    realmId: string,
    settings: TokenMapperSettings,
    db: DbClient
  ): Promise<
    | { ok: true; name: string; mapper: TokenMapper }
    | { ok: false; result: TokenMapperWriteResult }
  > {
    const problems: TokenMapperProblem[] = [];
    if (!isMapperName(settings.name)) problems.push(NAME_PROBLEM);
    const check = checkTokenMapper(settings.definition, {
      registeredResources: await registeredResources(realmId, db),
    });
    if (!check.ok) {
      problems.push(
        ...check.problems.map((problem) => ({
          ...problem,
          path: ['definition', ...problem.path],
        }))
      );
    }
    if (!check.ok || problems.length > 0)
      return { ok: false, result: refused('invalid', problems) };
    return { ok: true, name: settings.name, mapper: check.mapper };
  }

  /** Whether the client or the scope is of the realm. */
  async function attachmentExists(
    realmId: string,
    attachment: TokenMapperAttachment,
    db: DbClient
  ): Promise<boolean> {
    if (attachment.oauthClientId !== undefined) {
      if (!isUuid(attachment.oauthClientId)) return false;
      const [row] = await db
        .select({ id: oauthClients.id })
        .from(oauthClients)
        .where(
          and(
            eq(oauthClients.realmId, realmId),
            eq(oauthClients.id, attachment.oauthClientId)
          )
        )
        .limit(1);
      return row !== undefined;
    }
    if (!isUuid(attachment.realmScopeId)) return false;
    const [row] = await db
      .select({ id: realmScopes.id })
      .from(realmScopes)
      .where(
        and(
          eq(realmScopes.realmId, realmId),
          eq(realmScopes.id, attachment.realmScopeId)
        )
      )
      .limit(1);
    return row !== undefined;
  }

  return {
    async listByAttachment(realmId, attachment, tx) {
      if (!isUuid(realmId)) return [];
      const id = attachment.oauthClientId ?? attachment.realmScopeId;
      if (!isUuid(id)) return [];
      return (tx ?? defaultDb)
        .select()
        .from(tokenMappers)
        .where(and(eq(tokenMappers.realmId, realmId), ofAttachment(attachment)))
        .orderBy(asc(tokenMappers.name), asc(tokenMappers.id));
    },

    async pageByAttachment(realmId, attachment, page, tx) {
      if (!isUuid(realmId)) return [];
      const id = attachment.oauthClientId ?? attachment.realmScopeId;
      if (!isUuid(id)) return [];
      const after = page.after;
      if (after !== undefined && !isUuid(after.id)) return [];
      if (!Number.isSafeInteger(page.limit) || page.limit < 1) return [];
      return (tx ?? defaultDb)
        .select()
        .from(tokenMappers)
        .where(
          and(
            eq(tokenMappers.realmId, realmId),
            ofAttachment(attachment),
            after === undefined
              ? undefined
              : or(
                  gt(tokenMappers.createdAt, after.at),
                  and(
                    eq(tokenMappers.createdAt, after.at),
                    gt(tokenMappers.id, after.id)
                  )
                )
          )
        )
        .orderBy(asc(tokenMappers.createdAt), asc(tokenMappers.id))
        .limit(page.limit);
    },

    async listByRealm(realmId, tx) {
      if (!isUuid(realmId)) return [];
      return (tx ?? defaultDb)
        .select()
        .from(tokenMappers)
        .where(eq(tokenMappers.realmId, realmId))
        .orderBy(asc(tokenMappers.id));
    },

    async findById(realmId, id, tx) {
      if (!isUuid(realmId) || !isUuid(id)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select()
        .from(tokenMappers)
        .where(ofRealm(realmId, id))
        .limit(1);
      return row;
    },

    async listForToken(realmId, selection, tx) {
      if (!isUuid(realmId)) return [];
      const scopes = [
        ...new Set(
          selection.scopes.filter((scope) => typeof scope === 'string')
        ),
      ];
      const ofClient = isUuid(selection.oauthClientId)
        ? eq(tokenMappers.oauthClientId, selection.oauthClientId)
        : undefined;
      const ofScopes =
        scopes.length > 0
          ? inArray(
              tokenMappers.realmScopeId,
              (tx ?? defaultDb)
                .select({ id: realmScopes.id })
                .from(realmScopes)
                .where(
                  and(
                    eq(realmScopes.realmId, realmId),
                    inArray(realmScopes.scope, scopes)
                  )
                )
            )
          : undefined;
      if (ofClient === undefined && ofScopes === undefined) return [];
      return (tx ?? defaultDb)
        .select()
        .from(tokenMappers)
        .where(and(eq(tokenMappers.realmId, realmId), or(ofClient, ofScopes)))
        .orderBy(
          // The client's mappers first, then the scopes'.
          sql`(${tokenMappers.oauthClientId} IS NULL)`,
          asc(tokenMappers.createdAt),
          asc(tokenMappers.id)
        );
    },

    async registeredResources(realmId, tx) {
      return registeredResources(realmId, tx ?? defaultDb);
    },

    async create(realmId, attachment, settings, tx) {
      const db = tx ?? defaultDb;
      if (
        !isUuid(realmId) ||
        !(await attachmentExists(realmId, attachment, db))
      ) {
        return refused('not_found');
      }
      const check = await checked(realmId, settings, db);
      if (!check.ok) return check.result;
      const [held] = await db
        .select({ count: count() })
        .from(tokenMappers)
        .where(
          and(eq(tokenMappers.realmId, realmId), ofAttachment(attachment))
        );
      if ((held?.count ?? 0) >= MAX_TOKEN_MAPPERS_PER_ATTACHMENT)
        return refused('limit_reached');
      const [row] = await db
        .insert(tokenMappers)
        .values({
          realmId,
          oauthClientId: attachment.oauthClientId ?? null,
          realmScopeId: attachment.realmScopeId ?? null,
          name: check.name,
          definition: { ...check.mapper },
        })
        .onConflictDoNothing()
        .returning();
      return row === undefined
        ? refused('name_taken')
        : { ok: true, mapper: row };
    },

    async update(realmId, id, settings, expectedVersion, tx) {
      const db = tx ?? defaultDb;
      if (!isUuid(realmId) || !isUuid(id) || !isVersion(expectedVersion))
        return refused('not_found');
      const check = await checked(realmId, settings, db);
      if (!check.ok) return check.result;
      const [current] = await db
        .select({
          oauthClientId: tokenMappers.oauthClientId,
          realmScopeId: tokenMappers.realmScopeId,
        })
        .from(tokenMappers)
        .where(
          and(ofRealm(realmId, id), eq(tokenMappers.version, expectedVersion))
        )
        .limit(1);
      if (current === undefined) return refused('not_found');
      // Another mapper of the same client or scope with the name.
      const [clash] = await db
        .select({ id: tokenMappers.id })
        .from(tokenMappers)
        .where(
          and(
            eq(tokenMappers.realmId, realmId),
            ne(tokenMappers.id, id),
            eq(tokenMappers.name, check.name),
            current.oauthClientId !== null
              ? and(
                  isNotNull(tokenMappers.oauthClientId),
                  eq(tokenMappers.oauthClientId, current.oauthClientId)
                )
              : eq(tokenMappers.realmScopeId, current.realmScopeId as string)
          )
        )
        .limit(1);
      if (clash !== undefined) return refused('name_taken');
      try {
        const [row] = await db
          .update(tokenMappers)
          .set({
            name: check.name,
            definition: { ...check.mapper },
            version: sql`${tokenMappers.version} + 1`,
            updatedAt: EPOCH_MS_NOW,
          })
          .where(
            and(ofRealm(realmId, id), eq(tokenMappers.version, expectedVersion))
          )
          .returning();
        return row === undefined
          ? refused('not_found')
          : { ok: true, mapper: row };
      } catch (error) {
        // A rename that raced another to the same name since the read above:
        // the attachment's unique name index refuses the second.
        if (isUniqueViolation(error)) return refused('name_taken');
        throw error;
      }
    },

    async delete(realmId, id, expectedVersion, tx) {
      if (!isUuid(realmId) || !isUuid(id) || !isVersion(expectedVersion))
        return false;
      const removed = await (tx ?? defaultDb)
        .delete(tokenMappers)
        .where(
          and(ofRealm(realmId, id), eq(tokenMappers.version, expectedVersion))
        )
        .returning({ id: tokenMappers.id });
      return removed.length > 0;
    },
  };
}
