import { describe, expect, it } from 'vitest';

import { returnedRow } from './returned-row';

describe('returnedRow', () => {
  it('gives the first row', () => {
    expect(returnedRow([{ id: 'a' }, { id: 'b' }], 'users.create')).toEqual({
      id: 'a',
    });
  });

  it('refuses a statement that returned no row, and names it', () => {
    expect(() => returnedRow([], 'users.create')).toThrow(
      'users.create: no row was returned'
    );
  });
});
