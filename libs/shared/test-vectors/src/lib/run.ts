import type { VectorFile } from './format';

/**
 * The TypeScript vector runner (#597, ADR-018 §6).
 *
 * An SDK provides an adapter: one function per vector family (a family is one
 * vector file, named by its id, such as `jwt/access-token`). The function
 * takes a case's `input` and returns the outcome the SDK computes from it, in
 * the shape the file's description gives `expected`, a stable error code
 * included. The runner calls it once per case, in file order, one case at a
 * time, and compares what it returns with `expected` as JSON values.
 *
 * `test-vectors/SDKS.md` states the same contract for any language; this
 * module is the TypeScript runner of it.
 */

/** A JSON object: what a case's `input` and `expected` hold. */
export type JsonObject = Record<string, unknown>;

/** One family's function: the case's input in, the outcome out. */
export type VectorAdapter = (
  input: JsonObject
) => JsonObject | Promise<JsonObject>;

/** An SDK's adapter: its function for each family it claims, keyed by the family's id. */
export type VectorAdapters = Readonly<Record<string, VectorAdapter>>;

/** One place where the adapter's outcome differs from `expected`. */
export interface ValueDifference {
  /**
   * Where, from the root of `expected`: `reason`, `claims.aud`,
   * `results[1].valid`; empty for the outcome as a whole.
   */
  readonly path: string;
  /** What `expected` holds there; `undefined` when it has no such member. */
  readonly expected: unknown;
  /** What the outcome holds there; `undefined` when it has no such member. */
  readonly actual: unknown;
}

/** The result of one case. */
export interface CaseResult {
  /** The case's id. */
  readonly id: string;
  readonly passed: boolean;
  /** Every difference from `expected`; empty for a pass and for an `error`. */
  readonly differences: readonly ValueDifference[];
  /** Set when the adapter threw, or returned something that is not a JSON object. */
  readonly error?: string;
}

/** The results of one vector file run through one adapter. */
export interface FamilyRunReport {
  /** The family: the vector file's id. */
  readonly family: string;
  readonly cases: readonly CaseResult[];
}

function isPlainObject(value: unknown): value is JsonObject {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function memberPath(path: string, key: string): string {
  return /^[A-Za-z_$][\w$]*$/.test(key)
    ? `${path === '' ? '' : `${path}.`}${key}`
    : `${path}[${JSON.stringify(key)}]`;
}

/**
 * Every difference between two JSON values, compared as JSON: objects member
 * by member whatever their order, arrays element by element, and anything
 * else with `===`. Arrays of different lengths are one difference, at the
 * array. A missing member and an extra one are each a difference.
 */
export function jsonDifferences(
  expected: unknown,
  actual: unknown,
  path = ''
): ValueDifference[] {
  if (Array.isArray(expected) && Array.isArray(actual)) {
    if (expected.length !== actual.length) return [{ path, expected, actual }];
    return expected.flatMap((item, index) =>
      jsonDifferences(item, actual[index], `${path}[${index}]`)
    );
  }
  if (isPlainObject(expected) && isPlainObject(actual)) {
    const keys = [...Object.keys(expected)];
    for (const key of Object.keys(actual))
      if (!(key in expected)) keys.push(key);
    return keys.flatMap((key) =>
      jsonDifferences(expected[key], actual[key], memberPath(path, key))
    );
  }
  return expected === actual ? [] : [{ path, expected, actual }];
}

/**
 * The outcome as JSON would carry it: a member whose value is `undefined` is
 * no member, and a value with no JSON form is refused.
 */
function asJson(outcome: unknown): JsonObject {
  if (!isPlainObject(outcome)) {
    const kind = Array.isArray(outcome)
      ? 'an array'
      : outcome === null
        ? 'null'
        : typeof outcome;
    throw new Error(`the adapter returned ${kind}, not a JSON object`);
  }
  let text: string;
  try {
    text = JSON.stringify(outcome);
  } catch (error) {
    throw new Error(
      `the adapter returned a value with no JSON form: ${(error as Error).message}`,
      {
        cause: error,
      }
    );
  }
  return JSON.parse(text) as JsonObject;
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Run every case of a vector file through one adapter function, one case at a
 * time and in file order, so an adapter may set process-wide state (such as a
 * fixed clock) for the length of a case. Each case gets its own copy of
 * `input`. Never throws for a failing case: a thrown error or a value that is
 * not a JSON object fails that case with `error` set.
 */
export async function runVectorFile(
  file: VectorFile,
  adapter: VectorAdapter
): Promise<FamilyRunReport> {
  const cases: CaseResult[] = [];
  for (const vectorCase of file.cases) {
    let outcome: JsonObject;
    try {
      outcome = asJson(
        await adapter(structuredClone(vectorCase.input) as JsonObject)
      );
    } catch (error) {
      cases.push({
        id: vectorCase.id,
        passed: false,
        differences: [],
        error: messageOf(error),
      });
      continue;
    }
    const differences = jsonDifferences(vectorCase.expected, outcome);
    cases.push({
      id: vectorCase.id,
      passed: differences.length === 0,
      differences,
    });
  }
  return { family: file.id, cases };
}

/** A value as one line of a report; `undefined` is a missing member. */
function show(value: unknown): string {
  if (value === undefined) return '(no member)';
  const text = JSON.stringify(value);
  return text.length > 200 ? `${text.slice(0, 197)}...` : text;
}

/**
 * One line per failing case: the family, the case id and what differs, such
 * as `jwt/access-token wrong-audience: reason: expected "aud", got "iss"`.
 * Empty when every case passed.
 */
export function describeFailures(report: FamilyRunReport): string[] {
  const lines: string[] = [];
  for (const result of report.cases) {
    if (result.passed) continue;
    const where = `${report.family} ${result.id}`;
    if (result.error !== undefined) {
      lines.push(`${where}: ${result.error}`);
      continue;
    }
    for (const { path, expected, actual } of result.differences) {
      lines.push(
        `${where}: ${path === '' ? '(outcome)' : path}: expected ${show(expected)}, got ${show(actual)}`
      );
    }
  }
  return lines;
}
