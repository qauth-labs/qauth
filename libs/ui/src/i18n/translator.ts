import {
  type MessageFormatElement,
  TYPE,
} from '@formatjs/icu-messageformat-parser';
import { IntlMessageFormat } from 'intl-messageformat';
import { createElement, Fragment, type ReactNode } from 'react';

import { type MessageKey, SOURCE_CATALOG, SOURCE_LOCALE } from './catalog';
import { installedLocales, type TextDirection, textDirection } from './locales';
import {
  type MessageOverrides,
  type Messages,
  type ResolvedMessage,
  resolveMessages,
} from './resolve-messages';

/** A value of a message's argument: `{label}`, `{count, plural, …}`, `{when, date}`. */
export type MessageValue =
  | string
  | number
  | bigint
  | boolean
  | Date
  | null
  | undefined;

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
  readonly t: (key: MessageKey, values?: MessageValues) => string;
  /**
   * The message `key` with its tags (`<strong>…</strong>`) rendered by the functions of the same
   * name in `values`, as React nodes. A tag the message holds and `values` lacks is an error.
   */
  readonly rich: (key: MessageKey, values: RichValues) => ReactNode;
  /** A date or time in the page's locale (`Intl.DateTimeFormat`). */
  readonly formatDate: (
    value: Date | number,
    options?: Intl.DateTimeFormatOptions
  ) => string;
  /** A number in the page's locale (`Intl.NumberFormat`). */
  readonly formatNumber: (
    value: number | bigint,
    options?: Intl.NumberFormatOptions
  ) => string;
}

type Formatted = string | ReactNode | (string | ReactNode)[];

/** The names a parsed message takes: its arguments and its tags, at any depth. */
interface Placeholders {
  readonly args: Set<string>;
  readonly tags: Set<string>;
}

function placeholdersOf(
  elements: readonly MessageFormatElement[],
  found: Placeholders = { args: new Set(), tags: new Set() }
): Placeholders {
  for (const element of elements) {
    if (element.type === TYPE.literal || element.type === TYPE.pound) continue;
    if (element.type === TYPE.tag) {
      found.tags.add(element.value);
      placeholdersOf(element.children, found);
      continue;
    }
    found.args.add(element.value);
    if (element.type === TYPE.select || element.type === TYPE.plural) {
      for (const option of Object.values(element.options))
        placeholdersOf(option.value, found);
    }
  }
  return found;
}

/** One of the messages a key may be shown as. */
interface Candidate {
  readonly format: IntlMessageFormat;
  /** An override's arguments, each of which the page must pass a value for. */
  readonly args?: ReadonlySet<string>;
}

/** Whether `values` gives every argument of an override a value, a tag's function not being one. */
const passesAll = (
  args: ReadonlySet<string>,
  values: RichValues | undefined
): boolean =>
  [...args].every(
    (name) =>
      values !== undefined &&
      Object.hasOwn(values, name) &&
      typeof values[name] !== 'function'
  );

const sameNames = (a: ReadonlySet<string>, b: ReadonlySet<string>): boolean =>
  a.size === b.size && [...a].every((name) => b.has(name));

/**
 * A translator for `locale`, formatting `messages` (by default the locale's catalog, through
 * {@link resolveMessages}). A message that cannot be formatted gives way to the next one there is:
 *
 * 1. a realm's override, unless it is not valid ICU MessageFormat, names an argument the page
 *    passes no value for, fails to format, or lacks a tag of its message: the page fills that
 *    element in (`Sent to <account></account>`), and its script looks for it;
 * 2. the locale's own catalog message, unless it fails, as one of a community catalog with a
 *    broken argument could;
 * 3. the English message. One that fails too throws, since its caller passed the wrong values.
 */
export function createTranslator(
  locale: string = SOURCE_LOCALE,
  messages: Messages = resolveMessages(locale)
): Translator {
  const catalog = resolveMessages(locale);
  const plain = new Map<MessageKey, readonly Candidate[]>();
  const tagged = new Map<MessageKey, readonly Candidate[]>();
  const dateFormats = new Map<string, Intl.DateTimeFormat>();
  const numberFormats = new Map<string, Intl.NumberFormat>();

  function compile(
    message: ResolvedMessage,
    withTags: boolean
  ): IntlMessageFormat {
    return new IntlMessageFormat(
      typeof message === 'string'
        ? message
        : (message as MessageFormatElement[]),
      locale,
      undefined,
      { ignoreTag: !withTags }
    );
  }

  /** The messages `key` may be shown as, in the order of the list above. */
  function candidates(
    key: MessageKey,
    withTags: boolean
  ): readonly Candidate[] {
    const cache = withTags ? tagged : plain;
    const cached = cache.get(key);
    if (cached !== undefined) return cached;
    const source = compile(SOURCE_CATALOG[key].message, withTags);
    const found: Candidate[] = [];
    if (messages[key] !== catalog[key]) {
      try {
        const override = compile(messages[key], withTags);
        const { args, tags } = placeholdersOf(override.getAst());
        if (sameNames(tags, placeholdersOf(source.getAst()).tags)) {
          found.push({ format: override, args });
        }
      } catch {
        // Not ICU MessageFormat: the message the override would replace is shown.
      }
    }
    if (catalog[key] !== SOURCE_CATALOG[key].message) {
      try {
        found.push({ format: compile(catalog[key], withTags) });
      } catch {
        // A catalog's broken message: the English one is shown.
      }
    }
    found.push({ format: source });
    cache.set(key, found);
    return found;
  }

  function format(
    key: MessageKey,
    values: RichValues | undefined,
    withTags: boolean
  ): Formatted {
    let failure: unknown;
    for (const candidate of candidates(key, withTags)) {
      if (candidate.args !== undefined && !passesAll(candidate.args, values))
        continue;
      try {
        return candidate.format.format<ReactNode>(
          values as Record<string, MessageValue | RichTag>
        );
      } catch (error) {
        failure = error;
      }
    }
    throw failure;
  }

  return {
    locale,
    dir: textDirection(locale),
    t(key, values) {
      // Without tags no part is a React element.
      const result = format(key, values, false) as string | string[];
      return Array.isArray(result) ? result.join('') : String(result);
    },
    rich(key, values) {
      const result = format(key, values, true);
      if (!Array.isArray(result)) return result;
      // Each part gets a key, as React asks of an array of children.
      return result.map((part, index) =>
        createElement(Fragment, { key: index }, part)
      );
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
 * The translator of `locale`: its catalog's messages, and a realm's `overrides` for the locale
 * over them when there are any. Without overrides, a locale of {@link installedLocales} (the test
 * locale included) gets one made once and kept; any other gets a new one each time, so callers
 * cannot fill the cache.
 */
export function translatorFor(
  locale: string = SOURCE_LOCALE,
  overrides?: MessageOverrides | null
): Translator {
  if (overrides !== undefined && overrides !== null) {
    return createTranslator(locale, resolveMessages(locale, overrides));
  }
  if (!installedLocales({ pseudo: true }).includes(locale))
    return createTranslator(locale);
  let translator = translators.get(locale);
  if (translator === undefined) {
    translator = createTranslator(locale);
    translators.set(locale, translator);
  }
  return translator;
}
