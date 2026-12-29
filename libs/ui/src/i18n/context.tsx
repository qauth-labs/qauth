import { createContext, type ReactNode, useContext, useMemo } from 'react';

import { SOURCE_LOCALE } from './catalog';
import type { MessageOverrides } from './resolve-messages';
import { type Translator, translatorFor } from './translator';

const I18nContext = createContext<Translator | undefined>(undefined);

export interface I18nProviderProps {
  /** The page's locale, as {@link resolveLocale} chose it on the server. */
  locale: string;
  /** The realm's own text for messages in this locale, which wins over the catalog's. */
  overrides?: MessageOverrides | null;
  children: ReactNode;
}

/**
 * Gives every component below it the page's {@link Translator}: the locale's catalog with the
 * realm's overrides. It holds no state and runs no effect, so it renders the same on the server,
 * with no script, as in the browser.
 */
export function I18nProvider({
  locale,
  overrides,
  children,
}: I18nProviderProps) {
  const translator = useMemo(
    () => translatorFor(locale, overrides),
    [locale, overrides]
  );
  return (
    <I18nContext.Provider value={translator}>{children}</I18nContext.Provider>
  );
}

/**
 * The page's translator, from the nearest {@link I18nProvider}. Outside one, the English
 * catalog's, so a component of libs/ui renders its English text in an app that has not set a
 * locale up (the developer portal, the gallery, a test).
 */
export function useTranslator(): Translator {
  return useContext(I18nContext) ?? translatorFor(SOURCE_LOCALE);
}
