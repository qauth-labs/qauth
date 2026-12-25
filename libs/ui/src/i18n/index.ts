/**
 * The translation layer of `@qauth-labs/ui` (ADR-020 fork F, #574): every text of a page comes
 * from a message catalog (`libs/ui/locales/<locale>.json`), so a language is added by adding a
 * catalog, with no change to a page. 1.0 ships English only.
 *
 * A server resolves the page's locale from the request ({@link resolveLocale}: `Accept-Language`,
 * then the realm's default, never a cookie), sets the document's `lang` and `dir`, and renders the
 * page inside an {@link I18nProvider}; components take their text from {@link useTranslator}.
 * Messages are ICU MessageFormat, formatted by FormatJS's `intl-messageformat` with the
 * platform's `Intl`, so a page translates on the server with no script. It imports no component
 * library: the ceremony app, which never hydrates, uses it as the static entry's components do.
 */
export {
  type Catalog,
  type CatalogEntry,
  isMessageKey,
  MESSAGE_KEYS,
  type MessageKey,
  SOURCE_CATALOG,
  SOURCE_LOCALE,
} from './catalog';
export { I18nProvider, type I18nProviderProps, useTranslator } from './context';
export {
  LANGUAGE_PICKER_FIELD,
  languageName,
  LanguagePicker,
  type LanguagePickerProps,
} from './language-picker';
export {
  catalogOf,
  installedLocales,
  type InstalledLocalesOptions,
  PSEUDO_LOCALE,
  type TextDirection,
  textDirection,
} from './locales';
export { pseudoLocalize } from './pseudo';
export {
  type LocaleRequest,
  lookupLocale,
  parseAcceptLanguage,
  resolveLocale,
} from './resolve-locale';
export {
  MAX_OVERRIDE_LENGTH,
  type MessageOverrides,
  type Messages,
  messageTags,
  overrideText,
  type ResolvedMessage,
  resolveMessages,
} from './resolve-messages';
export {
  createTranslator,
  type MessageValue,
  type MessageValues,
  type RichTag,
  type RichValues,
  type Translator,
  translatorFor,
} from './translator';
