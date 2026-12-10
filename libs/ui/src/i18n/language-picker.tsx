import { Link } from '../primitives/link';
import { useTranslator } from './context';
import { installedLocales } from './locales';

/**
 * A language's name in that language, as a person who reads it looks for it: `Deutsch`, `English`,
 * `Français`. The tag itself when the platform has no name for it.
 */
export function languageName(locale: string): string {
  try {
    const name = new Intl.DisplayNames([locale], { type: 'language' }).of(locale);
    if (name === undefined || name === '') return locale;
    return name.charAt(0).toLocaleUpperCase(locale) + name.slice(1);
  } catch {
    return locale;
  }
}

export interface LanguagePickerProps {
  /** The page's locale: its link is marked as the current one. */
  current: string;
  /**
   * The address of this page in another locale. How a link carries the choice is not decided
   * yet: a page's locale comes from `Accept-Language` and the realm's default alone, never from a
   * cookie or a query parameter (`resolveLocale`), and a link must not let a crafted address
   * choose the language of someone else's sign-in page. No app renders the picker while 1.0
   * installs English alone.
   */
  hrefFor: (locale: string) => string;
  /** The locales to offer, in this order. Default {@link installedLocales}. */
  locales?: readonly string[];
  /** The name of the list's navigation landmark. Default "Language", from the catalog. */
  label?: string;
}

/**
 * The language picker (ADR-020 fork F): a link to the page in each installed locale, each named
 * in its own language and marked with its `lang` and `hreflang`. It renders nothing while one
 * locale is installed, as in a deployment that ships English only, and only links: no script,
 * no form, no cookie.
 *
 * **Role:** a `navigation` named by `label`, holding a list of `link`s; the current locale's has
 * `aria-current="true"`.
 *
 * **Keyboard:** Tab reaches each link; Enter follows it.
 *
 * **States:** default; focus (the focus ring of base.css); none (one locale).
 */
export function LanguagePicker({
  current,
  hrefFor,
  locales = installedLocales(),
  label,
}: LanguagePickerProps) {
  const { t } = useTranslator();
  if (locales.length < 2) return null;
  return (
    <nav aria-label={label ?? t('ui.language-picker.label')}>
      <ul className="flex flex-wrap gap-x-5 gap-y-1">
        {locales.map((locale) => (
          <li key={locale}>
            <Link
              href={hrefFor(locale)}
              hrefLang={locale}
              lang={locale}
              aria-current={locale === current ? 'true' : undefined}
              className="inline-flex min-h-10 items-center text-sm aria-[current=true]:font-semibold"
            >
              {languageName(locale)}
            </Link>
          </li>
        ))}
      </ul>
    </nav>
  );
}
