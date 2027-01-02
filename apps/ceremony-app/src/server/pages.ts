import type { Interaction } from '@qauth-labs/shared-interaction-client';
import {
  type MessageOverrides,
  resolveLocale,
  type Translator,
  translatorFor,
} from '@qauth-labs/ui/i18n';

import { type PageBrand, pageBrand } from '../brand';
import type { CeremonyErrorKind } from '../components/ceremony-error';
import {
  ERROR_PAGE_CODE,
  ERROR_PAGE_PARAMETER,
  INTERACTION_ID_PATTERN,
  isTraceId,
} from '../contract';
import { screenFor } from '../screens/registry';
import { CAPTCHA_STEP } from '../screens/sign-up/steps';
import { withProviderIcons } from '../screens/upstream/provider-icons';
import { pageTextOverrides } from '../text-overrides';
import {
  challengeFrameUrl,
  isHostedChallengeProvider,
} from './challenge-frame';
import { challengeOrigin, interactionApiUrl } from './config';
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
  /** The app a sign-out did not send the browser back to, as text (`/ui/error` alone). */
  readonly host?: string;
  /** The page's own path, for the link that opens it again (`other-site` alone). */
  readonly continueTo?: string;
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
  /**
   * The locale the page is shown in: the language the person chose for the
   * interaction (`chosenLocale`, #1365) when the app has it installed, else
   * the request's (`resolveLocale`). The document's `lang` and every text
   * take it.
   */
  readonly locale: string;
  /** The realm's own texts for the page's messages in `locale`, when it has any (#1599). */
  readonly overrides?: MessageOverrides;
  /** The locales the app has installed, which the language picker offers. */
  readonly locales: readonly string[];
  /**
   * The hosted bot challenge's frame on the challenge host, for a `captcha`
   * step of a hosted provider the frame can render, while
   * `CEREMONY_CHALLENGE_ORIGIN` names the host (#1021). Without it, such a
   * step shows its error state.
   */
  readonly challengeFrame?: string;
}

/**
 * The frame of a hosted challenge on the challenge host at `origin`, for a
 * read at the `captcha` step of a hosted provider the frame can render; else
 * none.
 */
function hostedChallengeFrame(
  interaction: Interaction,
  origin: string | undefined
): string | undefined {
  if (origin === undefined || interaction.step !== CAPTCHA_STEP)
    return undefined;
  const params = interaction.params[CAPTCHA_STEP];
  if (params?.provider !== 'hosted' || !isHostedChallengeProvider(params.name))
    return undefined;
  // A challenge host that is the page's own host would run the provider's script on the realm
  // origin, beside the pages where secrets are typed: none is framed, and the step shows its
  // error state.
  if (new URL(origin).host === currentRequest().host.toLowerCase())
    return undefined;
  return challengeFrameUrl(origin);
}

/** What the start page renders: the current step, or an error page. */
export type StartPageData = StepPageData | ErrorPageData;

/**
 * The root route's data: the request's trace id, for the not-found and error
 * pages, and its locale, for the document's `lang` and `dir` and every text.
 * A step page's own data names the locale its step read chose
 * (`StepPageData.locale`), which the document takes instead.
 */
export function loadRoot(): {
  readonly traceId: string;
  readonly locale: string;
} {
  const { traceId, locale } = currentRequest();
  return { traceId, locale };
}

/**
 * The translator of the request's locale, for a route's `head` (its page
 * title), which renders outside the page's components: on a step page, the
 * locale its step read chose with the realm's texts for it, which the loader
 * set before the head renders.
 */
export function requestTranslator(): Translator {
  const { locale, overrides } = currentRequest();
  return translatorFor(locale, overrides);
}

/**
 * Read the current step of `interactionId` from the Interaction API at
 * `INTERACTION_API_URL`.
 */
export function readStep(interactionId: string): Promise<StepRead> {
  return createStepReader({ baseUrl: interactionApiUrl() })(interactionId);
}

/**
 * An error page with `status`. It shows the `trace_id` of the Interaction
 * API's problem when the API sent one it can carry (#708): the id the auth
 * server logged the read under, which an operator finds in its log. Else it
 * shows this request's own id, which this app logs.
 */
function errorPage(
  error: CeremonyErrorKind,
  status: number,
  apiTraceId?: string
): ErrorPageData {
  const request = currentRequest();
  request.status = status;
  return {
    kind: 'error',
    error,
    traceId: isTraceId(apiTraceId) ? apiTraceId : request.traceId,
  };
}

/**
 * The start page's data (`/ui/interaction/{id}`): the current step, read with
 * the interaction id from the page's path and nothing else (ADR-019 Decision
 * 5). Its query is never read, so `return_to`, `redirect_uri`, `client_id` or
 * any other parameter cannot change what the page shows or where it leads,
 * and `lang`, `locale` or `ui_locales` cannot change its language: the page
 * is shown in the language the person chose for the interaction, which the
 * step read returns (`chosenLocale`, #1365), when the app has it installed,
 * else in the request's.
 *
 * Each read the app sends is counted against the browser's step-read limit
 * first (`step-read-limit.ts`); a browser past it gets the rate-limited page,
 * with `Retry-After`, and no read. Past the count of the pages other sites
 * opened, the page links to itself instead: the person goes on with a click. A step the app has no screen for is logged,
 * once per page, so an operator sees an app older than its auth server.
 */
export async function loadStartPage(
  interactionId: string,
  read: (interactionId: string) => Promise<StepRead> = readStep,
  frameOrigin: string | undefined = challengeOrigin()
): Promise<StartPageData> {
  const request = currentRequest();
  const { log, traceId } = request;
  if (INTERACTION_ID_PATTERN.test(interactionId)) {
    const decision = request.stepReadLimit(request.client);
    if (!decision.allowed) {
      if (decision.firstRefusal) {
        log(
          'warn',
          'refused a step read: the browser has spent its step reads for now',
          {
            traceId,
            client: request.client,
          }
        );
      }
      request.headers = {
        ...request.headers,
        'retry-after': String(decision.retryAfterSeconds),
      };
      return request.fromAnotherSite
        ? {
            ...errorPage('other-site', 429),
            continueTo: `/ui/interaction/${interactionId}`,
          }
        : errorPage('rate-limited', 429);
    }
  }
  const result = await read(interactionId);
  switch (result.kind) {
    case 'step': {
      const { interaction } = result;
      if (screenFor(interaction.step, interaction.params) === undefined) {
        log('warn', 'the current step has no screen in this ceremony app', {
          traceId,
          step: interaction.step,
        });
      }
      const challengeFrame = hostedChallengeFrame(interaction, frameOrigin);
      // The person's choice first, then the request's languages: always a
      // locale the app has installed, so a choice it has none for changes nothing.
      const locale = resolveLocale({
        chosen:
          typeof interaction.chosenLocale === 'string'
            ? interaction.chosenLocale
            : null,
        acceptLanguage: request.acceptLanguage,
        installed: request.locales,
      });
      request.locale = locale;
      const overrides = pageTextOverrides(interaction, locale);
      if (overrides !== undefined) request.overrides = overrides;
      return {
        kind: 'step',
        interactionId,
        interaction: withProviderIcons(interaction, request.host),
        locale,
        ...(overrides === undefined ? {} : { overrides }),
        locales: request.locales,
        brand: pageBrand(interaction.brand, {
          locale,
          host: request.host,
          ...(Array.isArray(interaction.uiLocales)
            ? { uiLocales: interaction.uiLocales }
            : {}),
        }),
        traceId,
        ...(challengeFrame === undefined ? {} : { challengeFrame }),
      };
    }
    case 'ended':
      return errorPage('ended', 410, result.apiTraceId);
    case 'refused':
      if (result.status === 429)
        return errorPage('rate-limited', 429, result.apiTraceId);
      log('error', 'the Interaction API refused a step read', {
        traceId,
        status: result.status,
        code: result.code,
        apiTraceId: result.apiTraceId,
      });
      return errorPage('unavailable', 503, result.apiTraceId);
    case 'unreachable':
      log('error', 'the Interaction API did not answer a step read', {
        traceId,
        reason: result.reason,
      });
      return errorPage('unavailable', 502);
  }
}

/**
 * A host as the error page's `host` carries it: a DNS name in ASCII form, or
 * an IP literal, with an optional port. Anything else is not shown.
 */
const HOST_PATTERN =
  /^(?:(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]{2,45}\])(?::[0-9]{1,5})?$/;

/** The longest host the page shows: a DNS name's 253 characters and a port. */
const HOST_MAX_LENGTH = 259;

/** `value` when it is a host the page may show as text, else `undefined`. */
function shownHost(value: string | null): string | undefined {
  if (
    value === null ||
    value.length > HOST_MAX_LENGTH ||
    !HOST_PATTERN.test(value)
  ) {
    return undefined;
  }
  return value.toLowerCase();
}

/**
 * Which page `/ui/error` shows for its query (#708, #1374, #622): the code,
 * and for a finished sign-out whether the browser is signed out and of how
 * many accounts; for a finished approval how it ended, and for a refused one
 * whether the browser was signed in, each in the words of a change the person
 * asked for on their own account where `operation_of` says so, with what the
 * account lacks (#1665); for a finished admin enrolment whether
 * the passkey was stored; for a device's code entry, and for an account
 * ceremony no app started (#709), how it ended. Every other code, and a code
 * whose facts are missing or not ones the contract gives, shows the general
 * page.
 */
function errorPageKind(query: URLSearchParams): CeremonyErrorKind {
  const ofAccount = query.get(ERROR_PAGE_PARAMETER.operationOf) === 'account';
  switch (query.get(ERROR_PAGE_PARAMETER.code)) {
    case ERROR_PAGE_CODE.interactionExpired:
      return 'ended';
    case ERROR_PAGE_CODE.authorizationRefused:
      return query.get(ERROR_PAGE_PARAMETER.reason) === 'client'
        ? 'client'
        : 'invalid-request';
    case ERROR_PAGE_CODE.tooManyRequests:
      return 'too-many-requests';
    case ERROR_PAGE_CODE.logoutRefused:
      return 'logout-refused';
    case ERROR_PAGE_CODE.logoutFinished: {
      const signedOut = query.get(ERROR_PAGE_PARAMETER.signedOut);
      const accounts = query.get(ERROR_PAGE_PARAMETER.accounts);
      if (signedOut === 'false')
        return accounts === 'one' ? 'signed-out-one' : 'signed-in';
      if (signedOut !== 'true') return 'nothing-to-continue';
      return accounts === 'all' ? 'signed-out-all' : 'signed-out';
    }
    case ERROR_PAGE_CODE.approvalFinished:
      switch (query.get(ERROR_PAGE_PARAMETER.result)) {
        case 'approved':
          return ofAccount ? 'account-approval-approved' : 'approval-approved';
        case 'denied':
          return ofAccount ? 'account-approval-denied' : 'approval-denied';
        case 'cancelled':
          return ofAccount
            ? 'account-approval-cancelled'
            : 'approval-cancelled';
        default:
          return 'nothing-to-continue';
      }
    case ERROR_PAGE_CODE.deviceFinished:
      switch (query.get(ERROR_PAGE_PARAMETER.result)) {
        case 'approved':
          return 'device-approved';
        case 'denied':
          return 'device-denied';
        case 'cancelled':
          return 'device-cancelled';
        case 'expired':
          return 'device-expired';
        case 'refused':
          return 'device-refused';
        default:
          return 'nothing-to-continue';
      }
    case ERROR_PAGE_CODE.accountFinished:
      switch (query.get(ERROR_PAGE_PARAMETER.result)) {
        case 'signed_in':
          return 'account-signed-in';
        case 'closed':
          return 'account-closed';
        case 'cancelled':
          return 'account-cancelled';
        case 'refused':
          return 'account-refused';
        default:
          return 'nothing-to-continue';
      }
    case ERROR_PAGE_CODE.approvalRefused: {
      const signedOut = query.get(ERROR_PAGE_PARAMETER.signedIn) === 'false';
      if (!ofAccount)
        return signedOut ? 'approval-sign-in' : 'approval-refused';
      if (signedOut) return 'account-approval-sign-in';
      switch (query.get(ERROR_PAGE_PARAMETER.reason)) {
        case 'passkey_required':
          return 'account-approval-no-passkey';
        case 'account_not_verified':
          return 'account-approval-not-verified';
        default:
          return 'account-approval-refused';
      }
    }
    case ERROR_PAGE_CODE.adminEnrolmentFinished: {
      const enrolled = query.get(ERROR_PAGE_PARAMETER.enrolled);
      if (enrolled === 'true') return 'admin-enrolled';
      return enrolled === 'false'
        ? 'admin-enrolment-cancelled'
        : 'nothing-to-continue';
    }
    case ERROR_PAGE_CODE.adminEnrolmentRefused:
      return 'admin-enrolment-refused';
    default:
      return 'nothing-to-continue';
  }
}

/**
 * The error page's data (`/ui/error`, the page a realm may name in its
 * `ceremonyApp.errorPage` policy): the page its `code` and facts name
 * (#708), the trace id the auth server sent in `trace_id`, when it is one,
 * or this request's own, and for a signed-out page the app's `host`, when it
 * is one. Every member is read as text (the contract's `ERROR_PAGE_RULES`):
 * none becomes a link, a form or a redirect.
 */
export function loadErrorPage(searchStr: string): ErrorPageData {
  const query = new URLSearchParams(searchStr);
  const sent = query.get(ERROR_PAGE_PARAMETER.traceId);
  const error = errorPageKind(query);
  const host =
    error === 'signed-out'
      ? shownHost(query.get(ERROR_PAGE_PARAMETER.host))
      : undefined;
  return {
    kind: 'error',
    error,
    traceId: isTraceId(sent) ? sent : currentRequest().traceId,
    ...(host === undefined ? {} : { host }),
  };
}
