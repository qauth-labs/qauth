import type { MessageFormatElement } from '@formatjs/icu-messageformat-parser';
import { IntlMessageFormat } from 'intl-messageformat';
import { createElement, Fragment, type ReactNode } from 'react';

import { type MessageKey, SOURCE_CATALOG, SOURCE_LOCALE } from './catalog';
import { installedLocales, type TextDirection, textDirection } from './locales';
import { type Messages, resolveMessages } from './resolve-messages';

/** A value of a message's argument: `{label}`, `{count, plural, …}`, `{when, date}`. */
export type MessageValue = string | number | bigint | boolean | Date | null | undefined;

export type MessageValues = Readonly<Record<string, MessageValue>>;

/** What a rich message does with the text inside one of its tags: `<strong>` → `<strong>`. */
export type RichTag = (chunks: ReactNode[]) => ReactNode;

export type RichValues = Readonly<Record<string, MessageValue | RichTag>>;

/**
 * Formats the messages of one page in one locale. Everything it returns is text or React
 * elements, which React writes as text, never as HTML.
 */
export interface Translator {
  /** The locale the page is shown in, for its `lang`. */
  readonly locale: string;
  /** Its direction, for the page's `dir`. */
  readonly dir: TextDirection;
  /**
   * The message `key` as plain text, its arguments filled from `values`. Tags in the message are
   * not read: a message with tags is formatted with {@link rich}.
   */
  t(key: MessageKey, values?: MessageValues): string;
  /**
   * The message `key` with its tags (`<strong>…</strong>`) rendered by the functions of the same
   * name in `values`, as React nodes. A tag the message holds and `values` lacks is an error.
   */
  rich(key: MessageKey, values: RichValues): ReactNode;
  /** A date or time in the page's locale (`Intl.DateTimeFormat`). */
  formatDate(value: Date | number, options?: Intl.DateTimeFormatOptions): string;
  /** A number in the page's locale (`Intl.NumberFormat`). */
  formatNumber(value: number | bigint, options?: Intl.NumberFormatOptions): string;
}

type Formatted = string | ReactNode | (string | ReactNode)[];

/**
 * A translator for `locale`, formatting `messages` (by default the locale's catalog, through
 * {@link resolveMessages}). A message that fails to format in the locale, as one of a community
 * catalog with a broken argument could, is formatted from the English catalog instead; one that
 * fails in English too throws, since its caller passed the wrong values.
 */
export function createTranslator(
  locale: string = SOURCE_LOCALE,
  messages: Messages = resolveMessages(locale)
): Translator {
  const plain = new Map<MessageKey, IntlMessageFormat>();
  const tagged = new Map<MessageKey, IntlMessageFormat>();
  const dateFormats = new Map<string, Intl.DateTimeFormat>();
  const numberFormats = new Map<string, Intl.NumberFormat>();

  function compiled(key: MessageKey, withTags: boolean): IntlMessageFormat {
    const cache = withTags ? tagged : plain;
    let format = cache.get(key);
    if (format === undefined) {
      const message = messages[key];
      format = new IntlMessageFormat(
        typeof message === 'string' ? message : (message as MessageFormatElement[]),
        locale,
        undefined,
        { ignoreTag: !withTags }
      );
      cache.set(key, format);
    }
    return format;
  }

  function format(key: MessageKey, values: RichValues | undefined, withTags: boolean): Formatted {
    const run = (formatter: IntlMessageFormat): Formatted =>
      formatter.format<ReactNode>(values as Record<string, MessageValue | RichTag>);
    try {
      return run(compiled(key, withTags));
    } catch (error) {
      if (messages[key] === SOURCE_CATALOG[key].message) throw error;
      return run(
        new IntlMessageFormat(SOURCE_CATALOG[key].message, locale, undefined, {
          ignoreTag: !withTags,
        })
      );
    }
  }

  return {
    locale,
    dir: textDirection(locale),
    t(key, values) {
      const result = format(key, values, false);
      return Array.isArray(result) ? result.join('') : String(result);
    },
    rich(key, values) {
      const result = format(key, values, true);
      if (!Array.isArray(result)) return result;
      // Each part gets a key, as React asks of an array of children.
      return result.map((part, index) => createElement(Fragment, { key: index }, part));
    },
    formatDate(value, options = {}) {
      const id = JSON.stringify(options);
      let formatter = dateFormats.get(id);
      if (formatter === undefined) {
        formatter = new Intl.DateTimeFormat(locale, options);
        dateFormats.set(id, formatter);
      }
      return formatter.format(value);
    },
    formatNumber(value, options = {}) {
      const id = JSON.stringify(options);
      let formatter = numberFormats.get(id);
      if (formatter === undefined) {
        formatter = new Intl.NumberFormat(locale, options);
        numberFormats.set(id, formatter);
      }
      return formatter.format(value);
    },
  };
}

/** One translator per installed locale without overrides, made once. */
const translators = new Map<string, Translator>();

/**
 * The translator of `locale` with its catalog's messages and no override. A locale of
 * {@link installedLocales} (the test locale included) gets one made once and kept; any other
 * gets a new one each time, so callers cannot fill the cache.
 */
export function translatorFor(locale: string = SOURCE_LOCALE): Translator {
  if (!installedLocales({ pseudo: true }).includes(locale)) return createTranslator(locale);
  let translator = translators.get(locale);
  if (translator === undefined) {
    translator = createTranslator(locale);
    translators.set(locale, translator);
  }
  return translator;
}
