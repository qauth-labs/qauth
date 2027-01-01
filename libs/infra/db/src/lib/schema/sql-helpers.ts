import { type SQL, sql } from 'drizzle-orm';
import { type AnyPgColumn, customType } from 'drizzle-orm/pg-core';

export const EPOCH_MS_NOW = sql`(EXTRACT(EPOCH FROM NOW())::bigint * 1000)`;

export const JSONB_EMPTY_ARRAY = sql`'[]'::jsonb`;

export const JSONB_EMPTY_OBJECT = sql`'{}'::jsonb`;

/**
 * For a CHECK: whether a `jsonb` column holds a list, of strings alone.
 * `strict`, since the default mode looks into a nested list and takes `[["x"]]`.
 */
export const isListOfStrings = (column: AnyPgColumn): SQL =>
  sql`(jsonb_typeof(${column}) = 'array' AND NOT jsonb_path_exists(${column}, 'strict $[*] ? (@.type() != "string")'))`;

/** For a CHECK: whether a `jsonb` column holds a list with something in it. */
export const isFilledList = (column: AnyPgColumn): SQL =>
  sql`(jsonb_typeof(${column}) = 'array' AND ${column} <> '[]'::jsonb)`;

/**
 * Postgres `bytea`, read and written as a Node `Buffer` (node-postgres hands
 * `bytea` back as a `Buffer` and binds a `Buffer` parameter as `bytea`).
 * drizzle-orm has no built-in `bytea` column.
 */
export const bytea = customType<{ data: Buffer; driverData: Buffer }>({
  dataType() {
    return 'bytea';
  },
});
