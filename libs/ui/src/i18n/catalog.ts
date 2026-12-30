import en from '../../locales/en.json';

/**
 * One message of a catalog: its text in ICU MessageFormat (arguments in braces, plurals and
 * selects, `<tag>` around words a component styles), and a note for translators that says where
 * it appears and what its arguments are.
 */
export interface CatalogEntry {
  readonly message: string;
  readonly description: string;
}

/** A message catalog: `libs/ui/locales/<locale>.json`, keyed by message key. */
export type Catalog = Readonly<Record<string, CatalogEntry>>;

/**
 * The key of a message: a stable, dot-separated name such as `ceremony.error.ended.title`, whose
 * first part names the surface (`ui` for the components of libs/ui). The English catalog defines
 * the keys, so a key it does not hold is a type error.
 */
export type MessageKey = keyof typeof en;

/** The locale QAuth's own text is written in. Every other catalog translates this one. */
export const SOURCE_LOCALE = 'en';

/** The English catalog, `libs/ui/locales/en.json`: the source of every message and its key. */
export const SOURCE_CATALOG: Readonly<Record<MessageKey, CatalogEntry>> = en;

/** Whether `key` names a message of the English catalog. */
export function isMessageKey(key: string): key is MessageKey {
  return Object.hasOwn(SOURCE_CATALOG, key);
}

/** Every message key, in the English catalog's order. */
export const MESSAGE_KEYS = Object.keys(
  SOURCE_CATALOG
) as readonly MessageKey[];
