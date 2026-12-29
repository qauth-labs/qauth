/**
 * THE TRANSFORMS OF THE MAPPER LANGUAGE (issue #703): a fixed list, never
 * code. An attribute mapper may change the attribute's value by one before it
 * writes the claim, and an upstream mapper (#713) the upstream claim's value
 * before it writes the attribute.
 *
 * - `trim`: a string without its leading and trailing white space.
 * - `lowercase` and `uppercase`: a string in lower or upper case, the same in
 *   every locale.
 * - `first`: the first item of a list; any other value as it is.
 *
 * `trim`, `lowercase` and `uppercase` change each string of a list, and give
 * no value for anything that is not a string or a list of strings. A string
 * left empty is no value. No value stays no value: a missing claim maps to
 * nothing.
 */
export const CLAIM_TRANSFORMS = Object.freeze([
  'trim',
  'lowercase',
  'uppercase',
  'first',
] as const);

/** One of {@link CLAIM_TRANSFORMS}. */
export type ClaimTransform = (typeof CLAIM_TRANSFORMS)[number];

/** Whether `value` names one of {@link CLAIM_TRANSFORMS}. */
export function isClaimTransform(value: unknown): value is ClaimTransform {
  return CLAIM_TRANSFORMS.some((transform) => transform === value);
}

const STRING_TRANSFORMS: Readonly<
  Record<Exclude<ClaimTransform, 'first'>, (value: string) => string>
> = {
  trim: (value) => value.trim(),
  lowercase: (value) => value.toLowerCase(),
  uppercase: (value) => value.toUpperCase(),
};

/**
 * `value` changed by `transform`, or as it is when there is none;
 * `undefined` when the transform gives no value.
 */
export function applyClaimTransform(
  value: unknown,
  transform?: ClaimTransform
): unknown {
  if (value === undefined || transform === undefined) return value;
  if (transform === 'first') return Array.isArray(value) ? value[0] : value;
  const change = STRING_TRANSFORMS[transform];
  if (typeof value === 'string') {
    const changed = change(value);
    return changed.length > 0 ? changed : undefined;
  }
  if (Array.isArray(value) && value.every((item) => typeof item === 'string')) {
    const changed = value.map(change).filter((item) => item.length > 0);
    return changed.length > 0 ? changed : undefined;
  }
  return undefined;
}
