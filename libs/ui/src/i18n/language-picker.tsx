import { Button } from '../primitives/button';
import { useTranslator } from './context';
import { installedLocales } from './locales';

/**
 * A language's name in that language, as a person who reads it looks for it: `Deutsch`, `English`,
 * `Français`. The tag itself when the platform has no name for it.
 */
export function languageName(locale: string): string {
  try {
    const name = new Intl.DisplayNames([locale], { type: 'language' }).of(
      locale
    );
    if (name === undefined || name === '') return locale;
    return name.charAt(0).toLocaleUpperCase(locale) + name.slice(1);
  } catch {
    return locale;
  }
}

/** The form field that carries the chosen locale, as the Interaction API's language choice reads it. */
export const LANGUAGE_PICKER_FIELD = 'locale';

export interface LanguagePickerProps {
  /** The page's locale: its button is marked as the current one. */
  current: string;
  /**
   * Where the form posts the choice: an operation that keeps it for what the person is doing, such
   * as the Interaction API's `interactions.locale.set` for one interaction (#1365), and answers
   * with the page again. The page then takes its language from what that operation kept, never
   * from its own address.
   */
  action: string;
  /**
   * The hidden fields the post carries beside the choice, such as the interaction's CSRF value:
   * `{ csrf: value }`.
   */
  fields: Readonly<Record<string, string>>;
  /** The locales to offer, in this order. Default {@link installedLocales}. */
  locales?: readonly string[];
  /** The form's name. Default "Language", from the catalog. */
  label?: string;
}

/**
 * The language picker (ADR-020 fork F): a form with one submit button per installed locale, each
 * named in its own language and marked with its `lang`. A button posts its locale as
 * {@link LANGUAGE_PICKER_FIELD}, with `fields`, to `action` as a plain form post, so the picker
 * works with JavaScript off. It renders nothing while one locale is installed, as in a deployment
 * that ships English only: no form, no button. No script, no cookie, no query parameter.
 *
 * **Role:** a `form` named by `label`, holding a list of `button`s; the current locale's has
 * `aria-current="true"`.
 *
 * **Keyboard:** Tab reaches each button; Enter or Space posts its locale.
 *
 * **States:** default; focus (the focus ring of base.css); current (`aria-current`, bold); none
 * (one locale).
 */
export function LanguagePicker({
  current,
  action,
  fields,
  locales = installedLocales(),
  label,
}: LanguagePickerProps) {
  const { t } = useTranslator();
  if (locales.length < 2) return null;
  return (
    <form
      method="post"
      action={action}
      encType="application/x-www-form-urlencoded"
      aria-label={label ?? t('ui.language-picker.label')}
    >
      {Object.entries(fields).map(([name, value]) => (
        <input key={name} type="hidden" name={name} value={value} />
      ))}
      <ul className="flex flex-wrap gap-x-5 gap-y-1">
        {locales.map((locale) => (
          <li key={locale}>
            <Button
              type="submit"
              variant="link"
              name={LANGUAGE_PICKER_FIELD}
              value={locale}
              lang={locale}
              aria-current={locale === current ? 'true' : undefined}
              className="min-h-10 text-sm font-normal underline aria-[current=true]:font-semibold"
            >
              {languageName(locale)}
            </Button>
          </li>
        ))}
      </ul>
    </form>
  );
}
