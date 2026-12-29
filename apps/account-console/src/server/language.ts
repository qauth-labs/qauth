import type { SignedInPerson } from './console-auth';

/**
 * THE LANGUAGE A PERSON CHOSE (#698; ADR-020 fork F): the profile page's
 * language picker posts to {@link LANGUAGE_PATH}, and the console shows that
 * person its pages in the language from then on, before their browser's
 * `Accept-Language` (`resolveLocale` of `@qauth-labs/ui/i18n`).
 *
 * The console's server keeps the choice, in memory, as it keeps its sessions:
 * no cookie and no address carries one, so neither another site nor a crafted
 * link chooses a person's language. It lives until the server restarts, which
 * ends the sessions too, or until {@link MAX_LANGUAGE_CHOICES} later choices.
 * While one language is installed there is no picker, and nothing is kept.
 */

/** Where the language picker posts the choice: a form post from the console's own pages. */
export const LANGUAGE_PATH = '/actions/language';

/** The most choices kept; past it, the one made longest ago goes. */
export const MAX_LANGUAGE_CHOICES = 10_000;

/** The languages the signed-in people of this server chose. */
export interface LanguageChoices {
  /** The language `person` chose, if any. */
  of(person: SignedInPerson): string | undefined;
  /** Keep `locale` as the language of `person`. */
  choose(person: SignedInPerson, locale: string): void;
  /** Drop the choice of `person`, whose account is gone. */
  forget(person: SignedInPerson): void;
}

/** Whose choice it is: the person's, in each of their sessions; a session without a subject keeps its own. */
const ownerOf = ({ session }: SignedInPerson) =>
  session.sub ?? `session:${session.id}`;

/** Keep the choices in this process's memory. */
export function createLanguageChoices(
  max: number = MAX_LANGUAGE_CHOICES
): LanguageChoices {
  const chosen = new Map<string, string>();
  return {
    of: (person) => chosen.get(ownerOf(person)),
    choose(person, locale) {
      const owner = ownerOf(person);
      // A Map keeps the order of insertion: the newest choice goes last.
      chosen.delete(owner);
      chosen.set(owner, locale);
      const [oldest] = chosen.keys();
      if (chosen.size > max && oldest !== undefined) chosen.delete(oldest);
    },
    forget(person) {
      chosen.delete(ownerOf(person));
    },
  };
}
