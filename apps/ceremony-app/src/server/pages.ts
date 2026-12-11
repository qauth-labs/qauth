import type { Interaction } from '@qauth-labs/shared-interaction-client';
import { type Translator, translatorFor } from '@qauth-labs/ui/i18n';

import { type PageBrand, pageBrand } from '../brand';
import type { CeremonyErrorKind } from '../components/ceremony-error';
import { INTERACTION_ID_PATTERN, isTraceId } from '../contract';
import { screenFor } from '../screens/registry';
import { interactionApiUrl } from './config';
import { createStepReader, type StepRead } from './interaction-api';
import { currentRequest } from './request-context';

/**
 * What the ceremony app's routes load, on the server only: each route wraps
 * its loader in `createServerOnlyFn`, so none of this reaches the client
 * build. A loader that answers with an error sets the page's HTTP status in
 * the request context; the render callback (`render.tsx`) sends it.
 */

/** An error page: which one, and the trace id it shows. */
export interface ErrorPageData {
  readonly kind: 'error';
  readonly error: CeremonyErrorKind;
  readonly traceId: string;
}

/** What the start page renders from a step read. */
export interface StepPageData {
  readonly kind: 'step';
  /** The interaction id of the page's path, which the step read accepted. */
  readonly interactionId: string;
  readonly interaction: Interaction;
  /** What the page shows of the step read's brand block. */
  readonly brand: PageBrand;
  /** The request's trace id, for the error page of a step with no screen. */
  readonly traceId: string;
}

/** What the start page renders: the current step, or an error page. */
export type StartPageData = StepPageData | ErrorPageData;

/**
 * The root route's data: the request's trace id, for the not-found and error
 * pages, and its locale, for the document's `lang` and `dir` and every text.
 */
export function loadRoot(): { readonly traceId: string; readonly locale: string } {
  const { traceId, locale } = currentRequest();
  return { traceId, locale };
}

/**
 * The translator of the request's locale, for a route's `head` (its page
 * title), which renders outside the page's components.
 */
export function requestTranslator(): Translator {
  return translatorFor(currentRequest().locale);
}

/**
 * Read the current step of `interactionId` from the Interaction API at
 * `INTERACTION_API_URL`.
 */
export function readStep(interactionId: string): Promise<StepRead> {
  return createStepReader({ baseUrl: interactionApiUrl() })(interactionId);
}

function errorPage(error: CeremonyErrorKind, status: number): ErrorPageData {
  const request = currentRequest();
  request.status = status;
  return { kind: 'error', error, traceId: request.traceId };
}

/**
 * The start page's data (`/ui/interaction/{id}`): the current step, read with
 * the interaction id from the page's path and nothing else (ADR-019 Decision
 * 5). Its query is never read, so `return_to`, `redirect_uri`, `client_id` or
 * any other parameter cannot change what the page shows or where it leads.
 *
 * Each read the app sends is counted against the browser's step-read limit
 * first (`step-read-limit.ts`); a browser past it gets the rate-limited page,
 * with `Retry-After`, and no read. A step the app has no screen for is logged,
 * once per page, so an operator sees an app older than its auth server.
 */
export async function loadStartPage(
  interactionId: string,
  read: (interactionId: string) => Promise<StepRead> = readStep
): Promise<StartPageData> {
  const request = currentRequest();
  const { log, traceId } = request;
  if (INTERACTION_ID_PATTERN.test(interactionId)) {
    const decision = request.stepReadLimit(request.client);
    if (!decision.allowed) {
      if (decision.firstRefusal) {
        log('warn', 'refused a step read: the browser has spent its step reads for now', {
          traceId,
          client: request.client,
        });
      }
      request.headers = { ...request.headers, 'retry-after': String(decision.retryAfterSeconds) };
      return errorPage('rate-limited', 429);
    }
  }
  const result = await read(interactionId);
  switch (result.kind) {
    case 'step': {
      const { interaction } = result;
      if (screenFor(interaction.step, interaction.params, interaction.alternatives) === undefined) {
        log('warn', 'the current step has no screen in this ceremony app', {
          traceId,
          step: interaction.step,
        });
      }
      return {
        kind: 'step',
        interactionId,
        interaction,
        brand: pageBrand(interaction.brand, {
          locale: request.locale,
          host: request.host,
          ...(Array.isArray(interaction.uiLocales) ? { uiLocales: interaction.uiLocales } : {}),
        }),
        traceId,
      };
    }
    case 'ended':
      return errorPage('ended', 410);
    case 'refused':
      if (result.status === 429) return errorPage('rate-limited', 429);
      log('error', 'the Interaction API refused a step read', {
        traceId,
        status: result.status,
        code: result.code,
        apiTraceId: result.apiTraceId,
      });
      return errorPage('unavailable', 503);
    case 'unreachable':
      log('error', 'the Interaction API did not answer a step read', {
        traceId,
        reason: result.reason,
      });
      return errorPage('unavailable', 502);
  }
}

/**
 * The error page's data (`/ui/error`, the page a realm may name in its
 * `ceremonyApp.errorPage` policy): the trace id the auth server sent in
 * `trace_id`, when it is one, or this request's own. Of the query it reads
 * that member alone, as text (the contract's `ERROR_PAGE_RULES`).
 */
export function loadErrorPage(searchStr: string): ErrorPageData {
  const sent = new URLSearchParams(searchStr).get('trace_id');
  return {
    kind: 'error',
    error: 'nothing-to-continue',
    traceId: isTraceId(sent) ? sent : currentRequest().traceId,
  };
}
