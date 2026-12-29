import { describe, expect, it } from 'vitest';

import { personNameSchema } from './person-name';

describe('personNameSchema', () => {
  it.each(['Ada', 'Ayşe Nur', "O'Neil-Smith", '山田', 'x'.repeat(255)])(
    'takes %s',
    (name) => {
      expect(personNameSchema.safeParse(name).success).toBe(true);
    }
  );

  it.each([
    ['nothing', ''],
    ['more than 255 characters', 'x'.repeat(256)],
    ['a second line', 'Ada\nLovelace'],
    ['a character that shows as nothing', 'Ada\u202eecalevoL'],
    ['half a character', 'Ada\ud800'],
  ])('refuses %s', (_, name) => {
    expect(personNameSchema.safeParse(name).success).toBe(false);
  });
});
