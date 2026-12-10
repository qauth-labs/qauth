import {
  createLiteralElement,
  type MessageFormatElement,
} from '@formatjs/icu-messageformat-parser';

import {
  isMessageKey,
  MESSAGE_KEYS,
  type MessageKey,
  SOURCE_CATALOG,
  SOURCE_LOCALE,
} from './catalog';
import { catalogOf, PSEUDO_LOCALE } from './locales';
import { pseudoLocalize } from './pseudo';

/**
 * A message ready to format: the ICU MessageFormat text of a catalog, or an already parsed
 * message (the test locale's, and an override's, which is one piece of literal text).
 */
export type ResolvedMessage = string | readonly MessageFormatElement[];

/** Every message of a page, by key: what a {@link Translator} formats. */
export type Messages = Readonly<Record<MessageKey, ResolvedMessage>>;

/**
 * A realm's own strings for one locale, keyed by message key: the per-locale strings of the
 * brand settings (ADR-020 fork C). They come from storage another area owns, so nothing about
 * their shape is trusted: a value that is not a string, and a key the catalog does not have,
 * are ignored.
 */
export type MessageOverrides = Readonly<Record<string, unknown>>;

/** The longest override, in characters (code points): longer text is cut off. */
export const MAX_OVERRIDE_LENGTH = 500;

/**
 * An HTML or XML tag, comment, doctype or processing instruction. A `<` that starts no tag,
 * such as the one in `a < b`, is not one, so text that only mentions the sign keeps it.
 */
const MARKUP = /<(?:\/?[A-Za-z][^<>]*|!--[\s\S]*?--|![^<>]*|\?[^<>]*)>/g;

/**
 * An override as plain text: every tag taken out, until none is left (so `<<b>i>` does not
 * leave an `<i>` behind), surrounding space trimmed and the result cut to
 * {@link MAX_OVERRIDE_LENGTH} characters. The page writes it as text, never as HTML, and it is
 * never read as ICU MessageFormat: braces, `#` and apostrophes show as they are written.
 */
export function overrideText(value: string): string {
  let text = value;
  for (let previous = ''; previous !== text;) {
    previous = text;
    text = text.replace(MARKUP, '');
  }
  return Array.from(text.trim()).slice(0, MAX_OVERRIDE_LENGTH).join('').trim();
}

/**
 * The messages of each locale without overrides, made once. Only a registered locale and the
 * test locale get an entry of their own; any other shows English, so the cache holds a few
 * entries whatever locales callers ask for.
 */
const cache = new Map<string, Messages>();

function catalogMessages(requested: string): Messages {
  const catalog = catalogOf(requested);
  const locale = catalog !== undefined || requested === PSEUDO_LOCALE ? requested : SOURCE_LOCALE;
  const cached = cache.get(locale);
  if (cached !== undefined) return cached;
  const messages = Object.freeze(
    Object.fromEntries(
      MESSAGE_KEYS.map((key) => {
        if (locale === PSEUDO_LOCALE) return [key, pseudoLocalize(SOURCE_CATALOG[key].message)];
        // A catalog that has not translated a message yet shows the English one.
        const entry = catalog !== undefined && Object.hasOwn(catalog, key) ? catalog[key] : null;
        return [key, entry?.message ?? SOURCE_CATALOG[key].message];
      })
    ) as Record<MessageKey, ResolvedMessage>
  );
  cache.set(locale, messages);
  return messages;
}

/**
 * The messages a page in `locale` shows. Each comes from that locale's catalog, or from the
 * English one when the locale has no catalog or its catalog lacks the message; the test locale's
 * are made from the English ones. A realm's `overrides` for the locale win over the catalog, as
 * plain text only:
 *
 * - a key the English catalog does not have is ignored, and so is a value that is not a string;
 * - HTML tags are stripped, and the text is cut to {@link MAX_OVERRIDE_LENGTH} characters;
 * - an override that is empty once stripped keeps the catalog's message;
 * - it is one literal, never parsed as ICU MessageFormat, so it takes no arguments: an override
 *   of a message with arguments replaces the whole message with its text.
 */
export function resolveMessages(locale: string, overrides?: MessageOverrides | null): Messages {
  const messages = catalogMessages(locale);
  if (overrides === null || overrides === undefined) return messages;
  const resolved: Record<MessageKey, ResolvedMessage> = { ...messages };
  for (const [key, value] of Object.entries(overrides)) {
    if (!isMessageKey(key) || typeof value !== 'string') continue;
    const text = overrideText(value);
    if (text !== '') resolved[key] = [createLiteralElement(text)];
  }
  return Object.freeze(resolved);
}
