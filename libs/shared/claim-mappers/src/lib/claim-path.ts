/**
 * A CLAIM PATH (issue #703): where a value sits in a claim set, as the list of
 * member names from the top: `['department']` is the top-level claim
 * `department`, `['realm_access', 'roles']` the member `roles` of the claim
 * `realm_access`. A token mapper writes its value at one; an upstream mapper
 * (#713) reads the upstream claim at one. A list, not a dotted string, so a
 * name that holds a dot (`https://example.com/roles`) needs no escape.
 *
 * Each name is 1 to {@link MAX_CLAIM_NAME_LENGTH} printable ASCII characters
 * other than a space, `"`, `\`, `<`, `>` and a backquote, and none is
 * `__proto__`, `constructor` or `prototype`, so a path never reaches an
 * object's prototype when it is written.
 */
export type ClaimPath = readonly string[];

/** The most names a {@link ClaimPath} holds. */
export const MAX_CLAIM_PATH_DEPTH = 4;

/** The longest name of a {@link ClaimPath}. */
export const MAX_CLAIM_NAME_LENGTH = 128;

/** The characters of a name: printable ASCII but space, `"`, `<`, `>`, `\` and a backquote. */
const NAME = /^[\x21\x23-\x3b\x3d\x3f-\x5b\x5d-\x5f\x61-\x7e]+$/;

const PROTOTYPE_NAMES: ReadonlySet<string> = new Set([
  '__proto__',
  'constructor',
  'prototype',
]);

/** Whether `value` is one name of a {@link ClaimPath}. */
export function isClaimName(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length >= 1 &&
    value.length <= MAX_CLAIM_NAME_LENGTH &&
    NAME.test(value) &&
    !PROTOTYPE_NAMES.has(value)
  );
}

/** Whether `value` is a {@link ClaimPath}. */
export function isClaimPath(value: unknown): value is ClaimPath {
  return (
    Array.isArray(value) &&
    value.length >= 1 &&
    value.length <= MAX_CLAIM_PATH_DEPTH &&
    value.every(isClaimName)
  );
}

/** A plain JSON object: not null, not a list. */
export function isJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * The value at `path` in `source`, a claim set: `undefined` when a member on
 * the way is missing or is not an object. Only own members are read, never
 * one an object inherits.
 */
export function readClaimPath(source: unknown, path: ClaimPath): unknown {
  let current: unknown = source;
  for (const name of path) {
    if (
      !isJsonObject(current) ||
      !Object.prototype.hasOwnProperty.call(current, name)
    ) {
      return undefined;
    }
    current = current[name];
  }
  return current;
}

/** A path as a person reads it: its names joined with `.`. */
export function formatClaimPath(path: ClaimPath): string {
  return path.join('.');
}
