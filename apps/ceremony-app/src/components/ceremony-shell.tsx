import { Button, Link, PageShell, Text } from '@qauth-labs/ui';
import { LanguagePicker, type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import type { ReactNode } from 'react';

import { DEFAULT_PAGE_BRAND, type PageBrand, type PageLinkKind } from '../brand';
import { CSRF_MEMBER, localePath } from '../contract';

/** `urn:qauth:ia:<name>:v1-rc.<M>`: a step name of the contract this app was built on. */
const STEP_URN = /^urn:qauth:ia:([a-z][a-z0-9_]{0,62}):v1-rc\.0$/;

/** A step's short name (`identifier`), or `unknown` for a name of another contract. */
export function stepShortName(step: string): string {
  return STEP_URN.exec(step)?.[1] ?? 'unknown';
}

export interface CeremonyShellProps {
  /** The realm's brand, from the step read; the app's defaults for a page with none. */
  readonly brand?: PageBrand;
  /** The current step's name, for a page of a step read: `data-step` on the page. */
  readonly step?: string;
  /**
   * The language picker of a page of a step read (#1365): the interaction it
   * keeps the choice for, the step's CSRF value, the page's locale and the
   * locales the app has installed. None on a page without an interaction, such
   * as an error page: a choice there has nothing to be kept on.
   */
  readonly language?: ShellLanguage;
  readonly children: ReactNode;
}

/** What the page shell's language picker posts, and what it offers. */
export interface ShellLanguage {
  readonly interactionId: string;
  readonly csrf: string;
  /** The page's locale. */
  readonly current: string;
  /** The locales the app has installed: one alone draws no picker. */
  readonly locales: readonly string[];
}

/**
 * The page around every ceremony screen and error page: the realm's logo or
 * name above, its notice, its links and the dark mode switch below (ADR-019
 * Decision 5's theme tier, ADR-020 §5 criteria 7 and 10). Phone first: one
 * column, `libs/ui`'s `PageShell`.
 *
 * The switch is a real button that stays hidden until the page's script
 * (`enhance/theme.js`) shows it; without JavaScript the page follows the
 * system's colour scheme. A realm that turned dark mode off gets no switch.
 *
 * A page of a step read draws the language picker there too, once the app has
 * more than one locale installed (#1365, ADR-020 fork F): a form whose buttons
 * post the chosen language with the step's CSRF value to the Interaction API
 * (`interactions.locale.set`), which keeps it on the interaction and sends the
 * browser back to the page. No script, no cookie, no query parameter: the
 * page's language comes from the step read, never from its address.
 */
export function CeremonyShell({
  brand = DEFAULT_PAGE_BRAND,
  step,
  language,
  children,
}: CeremonyShellProps) {
  const { t } = useTranslator();
  return (
    <PageShell
      header={
        brand.logo !== undefined || brand.name !== undefined ? <BrandMark brand={brand} /> : null
      }
      footer={<ShellFooter brand={brand} language={language} t={t} />}
      data-step={step === undefined ? undefined : stepShortName(step)}
    >
      {children}
    </PageShell>
  );
}

/**
 * The realm's name and notice break inside a word that does not fit the line
 * (a long URL in the notice, a name of one long word), so a phone's 360 px
 * never scrolls sideways.
 */
const REALM_TEXT_WRAP = 'wrap-anywhere';

/**
 * `lang` and `dir="auto"` for the realm's strings when they are in a language
 * other than the page's, so a screen reader reads them in it and a
 * right-to-left one runs its own way.
 */
function stringsLanguage(brand: PageBrand): { lang?: string; dir?: 'auto' } {
  return brand.stringsLang === undefined ? {} : { lang: brand.stringsLang, dir: 'auto' };
}

/** The realm's logo, with its name as the text alternative, or its name as text. */
function BrandMark({ brand }: { brand: PageBrand }) {
  const { logo, name } = brand;
  const language = stringsLanguage(brand);
  if (logo === undefined) {
    return (
      <Text className={`font-semibold ${REALM_TEXT_WRAP}`} {...language}>
        {name}
      </Text>
    );
  }
  return (
    <>
      {/* Lazy: the browser loads only the logo the page shows, not the hidden one. */}
      <img
        loading="lazy"
        {...(language.lang === undefined ? {} : { lang: language.lang })}
        src={logo.light.src}
        width={logo.light.width}
        height={logo.light.height}
        alt={name ?? ''}
        className={
          logo.dark === undefined ? 'h-10 w-auto max-w-full' : 'h-10 w-auto max-w-full dark:hidden'
        }
      />
      {logo.dark === undefined ? null : (
        <img
          loading="lazy"
          {...(language.lang === undefined ? {} : { lang: language.lang })}
          src={logo.dark.src}
          width={logo.dark.width}
          height={logo.dark.height}
          alt={name ?? ''}
          className="hidden h-10 w-auto max-w-full dark:block"
        />
      )}
    </>
  );
}

function linkText(t: Translator['t'], kind: PageLinkKind): string {
  switch (kind) {
    case 'terms':
      return t('ceremony.shell.terms');
    case 'privacy':
      return t('ceremony.shell.privacy');
    case 'help':
      return t('ceremony.shell.help');
  }
}

function ShellFooter({
  brand,
  language,
  t,
}: {
  brand: PageBrand;
  language: ShellLanguage | undefined;
  t: Translator['t'];
}) {
  return (
    <div className="flex flex-col items-start gap-3">
      {brand.footer === undefined ? null : (
        <Text tone="muted" size="sm" className={REALM_TEXT_WRAP} {...stringsLanguage(brand)}>
          {brand.footer}
        </Text>
      )}
      {brand.links.length === 0 ? null : (
        <nav aria-label={t('ceremony.shell.links-label')}>
          <ul className="flex flex-wrap gap-x-5 gap-y-1">
            {brand.links.map((link) => (
              <li key={link.kind}>
                <Link href={link.href} className="inline-flex min-h-10 items-center text-sm">
                  {linkText(t, link.kind)}
                </Link>
              </li>
            ))}
          </ul>
        </nav>
      )}
      {language === undefined ? null : (
        <LanguagePicker
          current={language.current}
          locales={language.locales}
          action={localePath(language.interactionId)}
          fields={{ [CSRF_MEMBER]: language.csrf }}
        />
      )}
      {brand.darkMode ? (
        <Button
          type="button"
          variant="link"
          size="sm"
          hidden
          aria-pressed="false"
          data-theme-toggle=""
          className="min-h-10"
        >
          {t('ceremony.shell.dark-mode')}
        </Button>
      ) : null}
    </div>
  );
}
