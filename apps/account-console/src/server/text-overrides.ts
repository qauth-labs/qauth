import { SessionError } from '@qauth-labs/node';
import type { MessageOverrides } from '@qauth-labs/ui/i18n';

import { AccountApiError, accountApiOf } from './account-api';
import { currentRequest } from './request-context';

/**
 * THE REALM'S OWN TEXTS (#1599, ADR-020 fork F), on the server only: the
 * texts an admin of the realm wrote for messages of the console (`account.`)
 * and of the components it shares (`ui.`), which the account API gives a
 * signed-in person's page (`account.textOverrides.get`).
 */

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** The texts for `locale` in the account API's answer, whose tags compare without regard to case. */
function textsFor(
  answer: unknown,
  locale: string
): MessageOverrides | undefined {
  const overrides = isObject(answer) ? answer['overrides'] : undefined;
  if (!isObject(overrides)) return undefined;
  for (const [tag, texts] of Object.entries(overrides)) {
    if (tag.toLowerCase() === locale.toLowerCase() && isObject(texts))
      return texts;
  }
  return undefined;
}

/**
 * The realm's texts for the request's page, in its locale; none when the
 * realm has none for it.
 *
 * A page with nobody signed in has no token to ask with, so the signed-out
 * page shows QAuth's own texts. So does a page whose read of them fails: the
 * texts are words on a page that works without them. An ended session is not
 * logged here, since the page's own loader sends the browser to the
 * signed-out page for it; any other failure is.
 */
export async function loadTextOverrides(): Promise<
  MessageOverrides | undefined
> {
  const { signedIn, settings, locale, log, traceId } = currentRequest();
  if (signedIn === undefined || settings === undefined) return undefined;
  try {
    const person = await signedIn();
    if (person === undefined) return undefined;
    const { data } = await accountApiOf(
      person.session,
      settings.accountApiUrl
    ).call('GET', '/text-overrides');
    return textsFor(data, locale);
  } catch (error) {
    if (error instanceof SessionError) return undefined;
    if (error instanceof AccountApiError && error.status === 401)
      return undefined;
    log(
      'warn',
      'the realm’s texts could not be read, so the page shows QAuth’s own',
      {
        traceId,
        ...(error instanceof AccountApiError
          ? {
              status: error.status,
              ...(error.traceId === undefined
                ? {}
                : { upstreamTraceId: error.traceId }),
            }
          : {
              error: error instanceof Error ? error.name : 'a non-error value',
            }),
      }
    );
    return undefined;
  }
}
