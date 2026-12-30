import { isDeepStrictEqual } from 'node:util';

import { ANY_CLIENT } from '@qauth-labs/shared-validation';

import type { ChangeDirection } from '../change-preview';
import type { AdminResourceServer } from './representation';

/**
 * Which way a change of a resource server moves (#1087, #605): the rules the
 * admin API's preview rates a change by, and the developer API's rule of
 * when a change returns an approved resource server to pending. Kept apart
 * from the preview, which reads the operation registry, so the developer API
 * reads them without it.
 */

/** Which way a change of the scopes moves. */
export function scopesDirection(
  before: AdminResourceServer['scopes'],
  after: AdminResourceServer['scopes']
): ChangeDirection {
  const was = new Map(before.map((entry) => [entry.scope, entry]));
  const now = new Map(after.map((entry) => [entry.scope, entry]));
  let tightened = false;
  for (const entry of after) {
    const old = was.get(entry.scope);
    if (old === undefined) return 'loosening';
    if (old.sensitive && !entry.sensitive) return 'loosening';
    if (!isDeepStrictEqual(old.text, entry.text)) return 'loosening';
    if (!old.sensitive && entry.sensitive) tightened = true;
  }
  if (before.some((entry) => !now.has(entry.scope))) tightened = true;
  return tightened ? 'tightening' : 'neutral';
}

/** Which way a change of who may ask for the scopes moves. */
export function clientsDirection(
  before: AdminResourceServer['clients'],
  after: AdminResourceServer['clients']
): ChangeDirection {
  if (before === ANY_CLIENT)
    return after === ANY_CLIENT ? 'neutral' : 'tightening';
  if (after === ANY_CLIENT) return 'loosening';
  if (after.some((clientId) => !before.includes(clientId))) return 'loosening';
  return before.some((clientId) => !after.includes(clientId))
    ? 'tightening'
    : 'neutral';
}

/**
 * Which way a change of the status moves (#605): to `approved` puts the
 * resource server in force, a loosening; from it takes it out, a tightening;
 * to `disabled` stops every token for its URL, a tightening, and from it to
 * another state not in force may let them be issued again, a loosening.
 */
export function statusDirection(
  before: AdminResourceServer['status'],
  after: AdminResourceServer['status']
): ChangeDirection {
  if (before === after) return 'neutral';
  if (after === 'approved') return 'loosening';
  if (before === 'approved' || after === 'disabled') return 'tightening';
  return before === 'disabled' ? 'loosening' : 'neutral';
}
