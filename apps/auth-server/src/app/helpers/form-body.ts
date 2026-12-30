import { parse } from 'node:querystring';

import { BadRequestError } from '@qauth-labs/shared-errors';

/** The most fields a form post may carry: far more than any endpoint's schema names. */
export const FORM_BODY_MAX_FIELDS = 1000;

/**
 * Parse an `application/x-www-form-urlencoded` body of the public routes. The
 * fields are counted before any is decoded, and a body with more than
 * {@link FORM_BODY_MAX_FIELDS} is refused with 400.
 *
 * @throws {BadRequestError} for a body with too many fields
 */
export function parseFormBody(body: string): Record<string, unknown> {
  let fields = 1;
  for (let at = body.indexOf('&'); at !== -1; at = body.indexOf('&', at + 1)) {
    fields += 1;
    if (fields > FORM_BODY_MAX_FIELDS)
      throw new BadRequestError('The form has too many fields.');
  }
  // No key limit of its own: `parse` would drop the fields past it silently.
  return parse(body, '&', '=', { maxKeys: 0 });
}
