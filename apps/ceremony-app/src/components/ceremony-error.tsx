import { ErrorPage } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';

import type { PageBrand } from '../brand';
import { CeremonyShell } from './ceremony-shell';

/** The error pages of the ceremony app, each with its own text. */
export type CeremonyErrorKind =
  | 'qauth-cookie'
  | 'not-found'
  | 'ended'
  | 'rate-limited'
  | 'unavailable'
  | 'unknown-step'
  | 'nothing-to-continue';

export interface ErrorText {
  readonly title: string;
  readonly description: string;
  readonly action: string;
}

/**
 * What each error page says (ADR-020 §3: what happened, what to do, and the
 * trace id), from the message catalog (`ceremony.error.*`) in the page's
 * locale. None names a cause a visitor could use: no internal name, no status
 * of another service.
 */
export function errorText(t: Translator['t'], kind: CeremonyErrorKind): ErrorText {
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
    // The realm's error page (`/ui/error`), for an ending that leaves no
    // interaction to show. The contract's codes get their own texts with the
    // sign-in screens; until then every code shows this general one, as the
    // contract allows for a code a page does not know.
    case 'nothing-to-continue':
      return {
        title: t('ceremony.error.nothing-to-continue.title'),
        description: t('ceremony.error.nothing-to-continue.description'),
        action: t('ceremony.error.nothing-to-continue.action'),
      };
  }
}

/** The page title of an error page: its heading. */
export function errorTitle(translator: Translator, kind: CeremonyErrorKind): string {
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
}

/** One error page of the ceremony app: `libs/ui`'s `ErrorPage` in the page shell. */
export function CeremonyError({ kind, traceId, brand, step, detail }: CeremonyErrorProps) {
  const { t } = useTranslator();
  return (
    <CeremonyShell brand={brand} step={step}>
      <ErrorPage
        {...errorText(t, kind)}
        traceId={traceId}
        {...(detail === undefined ? {} : { detail })}
      />
    </CeremonyShell>
  );
}
