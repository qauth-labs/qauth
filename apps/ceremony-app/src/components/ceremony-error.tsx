import { buttonVariants, ErrorPage } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';

import type { PageBrand } from '../brand';
import { CeremonyShell } from './ceremony-shell';

/**
 * The error and info pages of the ceremony app, each with its own text. From
 * `invalid-request` on, they are the endings the realm's error page
 * (`/ui/error`) shows by the code and the facts the auth server sends (#708,
 * #1374, #622): a refused authorization request (`invalid-request`,
 * `client`), one over the rate limit (`too-many-requests`), a refused
 * sign-out, how a sign-out ended, how an approval ended or why its link was
 * refused, also of a change a person asked for on their own account
 * (`account-approval-*`, #1665), how an admin enrolment ended or that its link was refused, how a
 * device's code entry ended (#661), and how an account ceremony no app started
 * ended (#709).
 */
export const CEREMONY_ERROR_KINDS = [
  'qauth-cookie',
  'not-found',
  'ended',
  'rate-limited',
  'other-site',
  'unavailable',
  'unknown-step',
  'nothing-to-continue',
  'invalid-request',
  'client',
  'too-many-requests',
  'logout-refused',
  'signed-out',
  'signed-out-all',
  'signed-out-one',
  'signed-in',
  'approval-approved',
  'approval-denied',
  'approval-cancelled',
  'approval-refused',
  'approval-sign-in',
  'account-approval-approved',
  'account-approval-denied',
  'account-approval-cancelled',
  'account-approval-refused',
  'account-approval-sign-in',
  'account-approval-no-passkey',
  'account-approval-not-verified',
  'admin-enrolled',
  'admin-enrolment-cancelled',
  'admin-enrolment-refused',
  'device-approved',
  'device-denied',
  'device-cancelled',
  'device-expired',
  'device-refused',
  'account-signed-in',
  'account-closed',
  'account-cancelled',
  'account-refused',
] as const;

/** One of {@link CEREMONY_ERROR_KINDS}. */
export type CeremonyErrorKind = (typeof CEREMONY_ERROR_KINDS)[number];

export interface ErrorText {
  readonly title: string;
  readonly description: string;
  readonly action: string;
}

/**
 * What each error page says (ADR-020 §3: what happened, what to do, and the
 * trace id), from the message catalog (`ceremony.error.*`) in the page's
 * locale. None names a cause a visitor could use: no internal name, no status
 * of another service, no client id, no URI.
 *
 * `host` is the app a sign-out did not send the browser back to, which the
 * signed-out page names as text (the contract's `host`); the other pages
 * ignore it.
 */
export function errorText(
  t: Translator['t'],
  kind: CeremonyErrorKind,
  host?: string
): ErrorText {
  switch (kind) {
    // A QAuth cookie reached the app: the proxy in front of it does not strip
    // them (ADR-019 Decision 5), so sign-in cannot work until the operator
    // fixes it.
    case 'qauth-cookie':
      return {
        title: t('ceremony.error.qauth-cookie.title'),
        description: t('ceremony.error.qauth-cookie.description'),
        action: t('ceremony.error.qauth-cookie.action'),
      };
    case 'not-found':
      return {
        title: t('ceremony.error.not-found.title'),
        description: t('ceremony.error.not-found.description'),
        action: t('ceremony.error.not-found.action'),
      };
    case 'ended':
      return {
        title: t('ceremony.error.ended.title'),
        description: t('ceremony.error.ended.description'),
        action: t('ceremony.error.ended.action'),
      };
    case 'rate-limited':
      return {
        title: t('ceremony.error.rate-limited.title'),
        description: t('ceremony.error.rate-limited.description'),
        action: t('ceremony.error.rate-limited.action'),
      };
    // Other sites opened too many sign-in pages in this browser: the person
    // goes on by opening this one from here.
    case 'other-site':
      return {
        title: t('ceremony.error.other-site.title'),
        description: t('ceremony.error.other-site.description'),
        action: t('ceremony.error.other-site.action'),
      };
    case 'unavailable':
      return {
        title: t('ceremony.error.unavailable.title'),
        description: t('ceremony.error.unavailable.description'),
        action: t('ceremony.error.unavailable.action'),
      };
    // A step read this app has no screen for: a step of a newer contract, or
    // one whose screen has not been built (`screens/registry.ts`). The person
    // cannot go on here; the operator sees the step in the log.
    case 'unknown-step':
      return {
        title: t('ceremony.error.unknown-step.title'),
        description: t('ceremony.error.unknown-step.description'),
        action: t('ceremony.error.unknown-step.action'),
      };
    // The realm's error page (`/ui/error`) for a code it has no text of its
    // own for, as the contract allows: a code or facts it does not know.
    case 'nothing-to-continue':
      return {
        title: t('ceremony.error.nothing-to-continue.title'),
        description: t('ceremony.error.nothing-to-continue.description'),
        action: t('ceremony.error.nothing-to-continue.action'),
      };
    // An authorization request refused for its redirect URI: the page says
    // only that the request is not valid, and offers no link back, since the
    // redirect URI is what is under suspicion (RFC 6749 §4.1.2.1).
    case 'invalid-request':
      return {
        title: t('ceremony.error.invalid-request.title'),
        description: t('ceremony.error.invalid-request.description'),
        action: t('ceremony.error.invalid-request.action'),
      };
    // An unknown, refused, disabled or suspended client, or one not
    // registered for the code flow: the page does not say which.
    case 'client':
      return {
        title: t('ceremony.error.client.title'),
        description: t('ceremony.error.client.description'),
        action: t('ceremony.error.client.action'),
      };
    // An authorization request over the endpoint's rate limit (#1374): this
    // page is not the request, so reloading it retries nothing; the person
    // starts again from the app once the window has passed.
    case 'too-many-requests':
      return {
        title: t('ceremony.error.too-many-requests.title'),
        description: t('ceremony.error.too-many-requests.description'),
        action: t('ceremony.error.too-many-requests.action'),
      };
    case 'logout-refused':
      return {
        title: t('ceremony.error.logout-refused.title'),
        description: t('ceremony.error.logout-refused.description'),
        action: t('ceremony.error.logout-refused.action'),
      };
    case 'signed-out':
      return {
        title: t('ceremony.error.signed-out.title'),
        description: t('ceremony.error.signed-out.description'),
        action:
          host === undefined
            ? t('ceremony.error.signed-out.action')
            : t('ceremony.error.signed-out.action-host', { site: host }),
      };
    case 'signed-out-all':
      return {
        title: t('ceremony.error.signed-out-all.title'),
        description: t('ceremony.error.signed-out-all.description'),
        action: t('ceremony.error.signed-out-all.action'),
      };
    case 'signed-out-one':
      return {
        title: t('ceremony.error.signed-out-one.title'),
        description: t('ceremony.error.signed-out-one.description'),
        action: t('ceremony.error.signed-out-one.action'),
      };
    case 'signed-in':
      return {
        title: t('ceremony.error.signed-in.title'),
        description: t('ceremony.error.signed-in.description'),
        action: t('ceremony.error.signed-in.action'),
      };
    // How an approval ended (#622): the query is display data anyone can
    // write, so each page says what its code claims and nothing more.
    case 'approval-approved':
      return {
        title: t('ceremony.error.approval-approved.title'),
        description: t('ceremony.error.approval-approved.description'),
        action: t('ceremony.error.approval-approved.action'),
      };
    case 'approval-denied':
      return {
        title: t('ceremony.error.approval-denied.title'),
        description: t('ceremony.error.approval-denied.description'),
        action: t('ceremony.error.approval-denied.action'),
      };
    case 'approval-cancelled':
      return {
        title: t('ceremony.error.approval-cancelled.title'),
        description: t('ceremony.error.approval-cancelled.description'),
        action: t('ceremony.error.approval-cancelled.action'),
      };
    // An approval link that decided nothing: one page whatever the reason,
    // so an approval id cannot be probed; only a browser with no session is
    // told to sign in first.
    case 'approval-refused':
      return {
        title: t('ceremony.error.approval-refused.title'),
        description: t('ceremony.error.approval-refused.description'),
        action: t('ceremony.error.approval-refused.action'),
      };
    case 'approval-sign-in':
      return {
        title: t('ceremony.error.approval-sign-in.title'),
        description: t('ceremony.error.approval-sign-in.description'),
        action: t('ceremony.error.approval-sign-in.action'),
      };
    // The same for a change the person asked for on their own account (#1665), whose pages speak
    // of no one else. The last two tell them what the account lacks.
    case 'account-approval-approved':
      return {
        title: t('ceremony.error.account-approval-approved.title'),
        description: t('ceremony.error.account-approval-approved.description'),
        action: t('ceremony.error.account-approval-approved.action'),
      };
    case 'account-approval-denied':
      return {
        title: t('ceremony.error.account-approval-denied.title'),
        description: t('ceremony.error.account-approval-denied.description'),
        action: t('ceremony.error.account-approval-denied.action'),
      };
    case 'account-approval-cancelled':
      return {
        title: t('ceremony.error.account-approval-cancelled.title'),
        description: t('ceremony.error.account-approval-cancelled.description'),
        action: t('ceremony.error.account-approval-cancelled.action'),
      };
    case 'account-approval-refused':
      return {
        title: t('ceremony.error.account-approval-refused.title'),
        description: t('ceremony.error.account-approval-refused.description'),
        action: t('ceremony.error.account-approval-refused.action'),
      };
    case 'account-approval-sign-in':
      return {
        title: t('ceremony.error.account-approval-sign-in.title'),
        description: t('ceremony.error.account-approval-sign-in.description'),
        action: t('ceremony.error.account-approval-sign-in.action'),
      };
    case 'account-approval-no-passkey':
      return {
        title: t('ceremony.error.account-approval-no-passkey.title'),
        description: t(
          'ceremony.error.account-approval-no-passkey.description'
        ),
        action: t('ceremony.error.account-approval-no-passkey.action'),
      };
    case 'account-approval-not-verified':
      return {
        title: t('ceremony.error.account-approval-not-verified.title'),
        description: t(
          'ceremony.error.account-approval-not-verified.description'
        ),
        action: t('ceremony.error.account-approval-not-verified.action'),
      };
    // How an admin enrolment ended (#622): the account's passkey is stored,
    // with the 7 days before it may approve another admin's request, or the
    // person cancelled; or the link registered nothing, whatever the reason.
    case 'admin-enrolled':
      return {
        title: t('ceremony.error.admin-enrolled.title'),
        description: t('ceremony.error.admin-enrolled.description'),
        action: t('ceremony.error.admin-enrolled.action'),
      };
    case 'admin-enrolment-cancelled':
      return {
        title: t('ceremony.error.admin-enrolment-cancelled.title'),
        description: t('ceremony.error.admin-enrolment-cancelled.description'),
        action: t('ceremony.error.admin-enrolment-cancelled.action'),
      };
    case 'admin-enrolment-refused':
      return {
        title: t('ceremony.error.admin-enrolment-refused.title'),
        description: t('ceremony.error.admin-enrolment-refused.description'),
        action: t('ceremony.error.admin-enrolment-refused.action'),
      };
    // How a device's code entry ended (#661). The query is display data anyone can write, so
    // the pages name no app and no code. `cancelled` is a sign-in given up before the code.
    case 'device-approved':
      return {
        title: t('ceremony.error.device-approved.title'),
        description: t('ceremony.error.device-approved.description'),
        action: t('ceremony.error.device-approved.action'),
      };
    case 'device-denied':
      return {
        title: t('ceremony.error.device-denied.title'),
        description: t('ceremony.error.device-denied.description'),
        action: t('ceremony.error.device-denied.action'),
      };
    case 'device-cancelled':
      return {
        title: t('ceremony.error.device-cancelled.title'),
        description: t('ceremony.error.device-cancelled.description'),
        action: t('ceremony.error.device-cancelled.action'),
      };
    case 'device-expired':
      return {
        title: t('ceremony.error.device-expired.title'),
        description: t('ceremony.error.device-expired.description'),
        action: t('ceremony.error.device-expired.action'),
      };
    case 'device-refused':
      return {
        title: t('ceremony.error.device-refused.title'),
        description: t('ceremony.error.device-refused.description'),
        action: t('ceremony.error.device-refused.action'),
      };
    // How an account ceremony no app started ended (#709). The auth server's own page for a realm
    // that names no error page says the same (`answerAccountStatus`): keep the two in line.
    case 'account-signed-in':
      return {
        title: t('ceremony.error.account-signed-in.title'),
        description: t('ceremony.error.account-signed-in.description'),
        action: t('ceremony.error.account-signed-in.action'),
      };
    case 'account-closed':
      return {
        title: t('ceremony.error.account-closed.title'),
        description: t('ceremony.error.account-closed.description'),
        action: t('ceremony.error.account-closed.action'),
      };
    case 'account-cancelled':
      return {
        title: t('ceremony.error.account-cancelled.title'),
        description: t('ceremony.error.account-cancelled.description'),
        action: t('ceremony.error.account-cancelled.action'),
      };
    case 'account-refused':
      return {
        title: t('ceremony.error.account-refused.title'),
        description: t('ceremony.error.account-refused.description'),
        action: t('ceremony.error.account-refused.action'),
      };
  }
}

/** The page title of an error page: its heading. */
export function errorTitle(
  translator: Translator,
  kind: CeremonyErrorKind
): string {
  return errorText(translator.t, kind).title;
}

export interface CeremonyErrorProps {
  readonly kind: CeremonyErrorKind;
  readonly traceId: string;
  /** The realm's brand, when a step read gave one; the app's defaults otherwise. */
  readonly brand?: PageBrand;
  /** The current step's name, when a step read gave one. */
  readonly step?: string;
  /** A detail for support, shown as text: never anything an attacker could use. */
  readonly detail?: string;
  /** The app a sign-out did not send the browser back to, shown as text on `signed-out`. */
  readonly host?: string;
  /** The path of the page to open again, as a link: the start page's own, on `other-site`. */
  readonly continueTo?: string;
}

/**
 * One error page of the ceremony app: `libs/ui`'s `ErrorPage` in the page
 * shell, with the button that copies the trace id, which the page's script
 * (`enhance/copy.js`) shows. Without it the trace id is still selected whole
 * by one click.
 */
export function CeremonyError({
  kind,
  traceId,
  brand,
  step,
  detail,
  host,
  continueTo,
}: CeremonyErrorProps) {
  const { t } = useTranslator();
  return (
    <CeremonyShell brand={brand} step={step}>
      <ErrorPage
        {...errorText(t, kind, host)}
        traceId={traceId}
        copyable
        {...(detail === undefined ? {} : { detail })}
      />
      {continueTo === undefined ? null : (
        <a href={continueTo} className={buttonVariants({ variant: 'default' })}>
          {t('ceremony.error.other-site.continue')}
        </a>
      )}
    </CeremonyShell>
  );
}
