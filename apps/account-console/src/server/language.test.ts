import { describe, expect, it } from 'vitest';

import type { SignedInPerson } from './console-auth';
import { createLanguageChoices } from './language';

const person = (id: string, sub?: string) =>
  ({ session: { id, sub } }) as unknown as SignedInPerson;

describe('the languages people chose', () => {
  it('are each person’s, in every session of theirs, until dropped', () => {
    const choices = createLanguageChoices();
    choices.choose(person('laptop', 'ada'), 'de');
    expect(choices.of(person('phone', 'ada'))).toBe('de');
    expect(choices.of(person('phone', 'grace'))).toBeUndefined();
    choices.forget(person('phone', 'ada'));
    expect(choices.of(person('laptop', 'ada'))).toBeUndefined();
  });

  it('are the session’s alone when its token names no person', () => {
    const choices = createLanguageChoices();
    choices.choose(person('laptop'), 'de');
    expect(choices.of(person('laptop'))).toBe('de');
    expect(choices.of(person('phone'))).toBeUndefined();
  });

  it('are bounded: the one made longest ago goes first', () => {
    const choices = createLanguageChoices(2);
    choices.choose(person('a', 'ada'), 'de');
    choices.choose(person('b', 'grace'), 'fr');
    choices.choose(person('a', 'ada'), 'fr');
    choices.choose(person('c', 'mary'), 'de');
    expect(choices.of(person('b', 'grace'))).toBeUndefined();
    expect(choices.of(person('a', 'ada'))).toBe('fr');
    expect(choices.of(person('c', 'mary'))).toBe('de');
  });
});
