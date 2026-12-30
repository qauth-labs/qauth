import { describe, expect, it } from 'vitest';

import { mailedCodeIn } from './mail';

describe('mailedCodeIn', () => {
  it('finds the eight digits on a line of their own, leading zero included', () => {
    expect(
      mailedCodeIn('Enter this code:\r\n\r\n01234567\r\n\r\nIt works once.\r\n')
    ).toBe('01234567');
  });

  it('ignores a number in a sentence and one of another length', () => {
    expect(
      mailedCodeIn('Order 12345678 is on its way.\n1234567\n123456789\n')
    ).toBeUndefined();
  });
});
