import { describe, expect, it } from 'vitest';

import { mailedCodeIn } from './mail.js';

describe('mailedCodeIn', () => {
  it('reads the eight digits on a line of their own, leading zero included', () => {
    expect(
      mailedCodeIn('Enter this code:\r\n\r\n01234567\r\n\r\nIt works once.\r\n')
    ).toBe('01234567');
  });

  it('takes no number in a sentence, nor one of another length', () => {
    expect(
      mailedCodeIn('Order 12345678 is on its way.\n1234567\n123456789\n')
    ).toBeUndefined();
  });
});
