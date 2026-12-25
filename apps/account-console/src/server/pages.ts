import type { MessageOverrides } from '@qauth-labs/ui/i18n';

import { currentRequest } from './request-context';
import { loadTextOverrides } from './text-overrides';

/** What the root route loads for every page. */
export interface RootData {
  readonly traceId: string;
  readonly locale: string;
  /** The realm's own texts for the page's messages in `locale`, when it has any (#1599). */
  readonly overrides?: MessageOverrides;
}

/**
 * The root route's data, loaded on the server only: the request's trace id,
 * for the not-found and error pages, its locale, for the document's `lang`
 * and `dir` and every text, and the realm's own texts in it. The root route
 * never loads it again in the browser (`shouldReload: false`), so the page
 * keeps the trace id, the locale and the texts of the request that rendered
 * it.
 */
export async function loadRoot(): Promise<RootData> {
  const { traceId, locale } = currentRequest();
  const overrides = await loadTextOverrides();
  return { traceId, locale, ...(overrides === undefined ? {} : { overrides }) };
}

/**
 * The signed-out page's data, loaded on the server only: whether the console
 * can sign anyone in, that is, whether its sign-in settings are given.
 */
export function loadSignedOut(): { readonly signInSetUp: boolean } {
  return { signInSetUp: currentRequest().settings !== undefined };
}
