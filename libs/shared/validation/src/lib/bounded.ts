import { z } from 'zod';

/**
 * COUNTED BEFORE PARSED: the lists and the free-form objects of a request.
 *
 * Zod parses every member of a `z.record` before it runs a check on the whole,
 * and each failing member is an issue of its own, so the caller rather than the
 * schema chooses how many issues a request produces: a 1 MB body yields
 * ~120 000, a good part of a second of event-loop time before the error handler
 * copies them again. A record has no bound of its own, and one written as a
 * refinement runs too late. An array has `.max()`, which Zod 4.6 reads before
 * the elements, but only while no other check stands before it: `.max()` after a
 * `.refine()` is late again, and nothing says so.
 *
 * {@link boundedArray} and {@link boundedRecord} look at the count first, in
 * whatever order the checks are written: a value over the bound is one issue,
 * and no member is looked at.
 *
 * Every array and every object of free member names in a request schema goes
 * through one of them.
 *
 * Each is a Zod type of its own and not a `z.preprocess` step, for two
 * reasons. A schema that a request and an answer share (a mapper's
 * definition, a realm policy) also encodes the answer, which a preprocess
 * step cannot do. And whatever reads the type of a schema, such as the admin
 * listener's boot check of secret members or the policy registry, still finds
 * an array or a record. A copy (`.refine()`, `.meta()`) keeps the bound.
 */

/** The definition of a schema that counts first: the plain type's, and its bound. */
type CountedDef<Def> = Def & {
  readonly maxMembers: number;
  readonly tooManyMessage?: string;
};

/**
 * Make `schema` refuse a value `tooMany` has an issue for, before it parses
 * any member. The value is then aborted, so no check chained onto the schema
 * runs on it either.
 */
function countFirst(
  schema: z.core.$ZodType,
  tooMany: (value: unknown) => z.core.$ZodRawIssue | undefined
): void {
  const parse = schema._zod.parse.bind(schema._zod);
  schema._zod.parse = (payload, context) => {
    const issue = tooMany(payload.value);
    if (issue === undefined) return parse(payload, context);
    payload.issues.push(issue);
    payload.aborted = true;
    return payload;
  };
}

const CountedArray = /* @__PURE__ */ z.core.$constructor<
  z.ZodArray,
  CountedDef<z.core.$ZodArrayDef>
>('CountedArray', (schema, def) => {
  z.ZodArray.init(schema, def);
  countFirst(schema, (value) =>
    Array.isArray(value) && value.length > def.maxMembers
      ? {
          code: 'too_big',
          origin: 'array',
          maximum: def.maxMembers,
          inclusive: true,
          input: value,
          inst: schema,
        }
      : undefined
  );
});

const CountedRecord = /* @__PURE__ */ z.core.$constructor<
  z.ZodRecord,
  CountedDef<z.core.$ZodRecordDef>
>('CountedRecord', (schema, def) => {
  z.ZodRecord.init(schema, def);
  countFirst(schema, (value) =>
    typeof value === 'object' &&
    value !== null &&
    Object.keys(value).length > def.maxMembers
      ? {
          code: 'custom',
          message: def.tooManyMessage ?? `At most ${def.maxMembers} members`,
          input: value,
          inst: schema,
        }
      : undefined
  );
});

/**
 * `array`, held to at most `max` elements, which are counted BEFORE any is
 * parsed: a longer array is one `too_big` issue, the one `.max()` reports.
 *
 * It publishes `maxItems`. Give `array` its other checks (`.min()`,
 * `.refine()`) first, and no `.max()` of its own.
 */
export function boundedArray<T extends z.ZodArray>(array: T, max: number): T {
  const counted = new CountedArray({ ...array._zod.def, maxMembers: max });
  // As a copy Zod makes: it keeps what `.meta()` said of the original.
  counted._zod.parent = array;
  return counted.max(max) as unknown as T;
}

/**
 * `record`, held to at most `max` members, which are counted BEFORE any is
 * parsed: more is one issue, whose message is `message` when it is given.
 *
 * It publishes `maxProperties`, which Zod has no check to derive from.
 */
export function boundedRecord<T extends z.ZodRecord>(
  record: T,
  max: number,
  message?: string
): T {
  const counted = new CountedRecord({
    ...record._zod.def,
    maxMembers: max,
    ...(message === undefined ? {} : { tooManyMessage: message }),
  });
  counted._zod.parent = record;
  return counted.meta({ maxProperties: max }) as unknown as T;
}
