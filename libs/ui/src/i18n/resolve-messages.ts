import type { MessageFormatElement } from '@formatjs/icu-messageformat-parser';

import {
  MESSAGE_KEYS,
  type MessageKey,
  SOURCE_CATALOG,
  SOURCE_LOCALE,
} from './catalog';
import { catalogOf, PSEUDO_LOCALE } from './locales';
import { pseudoLocalize } from './pseudo';

/**
 * A message ready to format: the ICU MessageFormat text of a catalog or of an override, or an
 * already parsed message (the test locale's).
 */
export type ResolvedMessage = string | readonly MessageFormatElement[];

/** Every message of a page, by key: what a {@link Translator} formats. */
export type Messages = Readonly<Record<MessageKey, ResolvedMessage>>;

/**
 * A realm's own text for the messages of one locale, keyed by message key: its
 * `localization.overrides` policy (ADR-020 fork F). They come from storage another area owns, so
 * nothing about their shape is trusted: a value that is not a string, and a key the catalog does
 * not have, are ignored. Only the catalog's keys are read, so a large object costs no more than a
 * small one.
 */
export type MessageOverrides = Readonly<Record<string, unknown>>;

/** The longest override, in characters (code points), as the policy bounds it: longer text is cut off. */
export const MAX_OVERRIDE_LENGTH = 1000;

/**
 * How much of an override's raw value is read, in UTF-16 code units: room for the longest
 * override and its markup, and little enough that stripping stays cheap whatever the value holds
 * (a comment never closed, tags nested a thousand deep).
 */
const MAX_OVERRIDE_INPUT = MAX_OVERRIDE_LENGTH * 4;

/**
 * Passes of tag stripping. Text that still holds a tag after them is markup built to outlast
 * stripping, and loses every `<` and `>` instead.
 */
const MAX_STRIP_PASSES = 8;

/**
 * An HTML or XML tag, comment, doctype or processing instruction. A `<` that starts no tag,
 * such as the one in `a < b`, is not one, so text that only mentions the sign keeps it.
 */
const MARKUP = /<(?:\/?[A-Za-z][^<>]*|!--[\s\S]*?--|![^<>]*|\?[^<>]*)>/g;

/** A tag of a message, opening or closing, with nothing but its name: `<account>`, `</account>`. */
const MESSAGE_TAG = /^<\/?([a-z][a-z0-9-]*)>$/;
/** The same anywhere in a text. A name holds no `<`, so a text of any length is read once. */
const MESSAGE_TAGS = /<\/?([a-z][a-z0-9-]*)>/g;

const NO_TAGS: ReadonlySet<string> = new Set();

/** The names of the tags `message` holds, such as `account` in `Sent to <account></account>`. */
export function messageTags(message: string): ReadonlySet<string> {
  const names = new Set<string>();
  for (const [, name] of message.matchAll(MESSAGE_TAGS)) {
    if (name !== undefined) names.add(name);
  }
  return names;
}

/**
 * An override's text, ready to be read as ICU MessageFormat: the first
 * {@link MAX_OVERRIDE_INPUT} code units of the value, every tag taken out until none is left (so
 * `<<b>i>` does not leave an `<i>` behind), surrounding space trimmed and the result cut to
 * {@link MAX_OVERRIDE_LENGTH} characters. Only the tags `keep` names stay, and only with no
 * attribute: those of the message the override replaces, which its page renders itself.
 *
 * It is not escaped text: a `<` that starts no complete tag (`a < b`) and `&` stay. React writes
 * it as text; any other consumer escapes it for its own output first.
 */
export function overrideText(
  value: string,
  keep: ReadonlySet<string> = NO_TAGS
): string {
  let text = value.slice(0, MAX_OVERRIDE_INPUT);
  // Cutting the raw value may split a surrogate pair: drop its lone first half.
  if (/[\uD800-\uDBFF]$/u.test(text)) text = text.slice(0, -1);
  const strip = (tag: string) => {
    const name = MESSAGE_TAG.exec(tag)?.[1];
    return name !== undefined && keep.has(name) ? tag : '';
  };
  for (let pass = 1; ; pass += 1) {
    const stripped = text.replace(MARKUP, strip);
    if (stripped === text) break;
    text = stripped;
    if (pass === MAX_STRIP_PASSES) {
      text = text.replace(/[<>]/g, '');
      break;
    }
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
  const locale =
    catalog !== undefined || requested === PSEUDO_LOCALE
      ? requested
      : SOURCE_LOCALE;
  const cached = cache.get(locale);
  if (cached !== undefined) return cached;
  const messages = Object.freeze(
    Object.fromEntries(
      MESSAGE_KEYS.map((key) => {
        if (locale === PSEUDO_LOCALE)
          return [key, pseudoLocalize(SOURCE_CATALOG[key].message)];
        // A catalog that has not translated a message yet shows the English one.
        const entry =
          catalog !== undefined && Object.hasOwn(catalog, key)
            ? catalog[key]
            : null;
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
 * are made from the English ones. A realm's `overrides` for the locale win over the catalog:
 *
 * - a key the English catalog does not have is ignored, and so is a value that is not a string;
 * - the tags the message itself holds stay, every other tag is stripped, and the text is cut to
 *   {@link MAX_OVERRIDE_LENGTH} characters ({@link overrideText});
 * - an override that is empty once stripped keeps the catalog's message.
 *
 * An override is ICU MessageFormat, as the message it replaces: `{label}` takes the message's
 * argument. It is not parsed here. The translator parses it when its message is first shown, and
 * shows the catalog's own message where the override cannot be formatted (`createTranslator`).
 */
export function resolveMessages(
  locale: string,
  overrides?: MessageOverrides | null
): Messages {
  const messages = catalogMessages(locale);
  if (typeof overrides !== 'object' || overrides === null) return messages;
  const resolved: Record<MessageKey, ResolvedMessage> = { ...messages };
  for (const key of MESSAGE_KEYS) {
    if (!Object.hasOwn(overrides, key)) continue;
    const value = overrides[key];
    if (typeof value !== 'string') continue;
    const text = overrideText(value, messageTags(SOURCE_CATALOG[key].message));
    if (text !== '') resolved[key] = text;
  }
  return Object.freeze(resolved);
}
