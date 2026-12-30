import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { isKeptAccountId } from './kept-account-id';

describe('isKeptAccountId (#1341)', () => {
  it.each([
    ['version 4', '9f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f'],
    ['version 7', '0192f1c4-4444-7000-8000-000000000004'],
    ['version 1', 'c232ab00-9414-11ec-b3c8-9f6bdeced846'],
  ])('takes a UUID of %s, which the APIs take too', (_, id) => {
    expect(isKeptAccountId(id)).toBe(true);
    expect(z.uuid().safeParse(id).success).toBe(true);
  });

  it.each([
    ['upper case', '9F1C2D3E-4B5A-4C6D-8E7F-0A1B2C3D4E5F'],
    ['no hyphens', '9f1c2d3e4b5a4c6d8e7f0a1b2c3d4e5f'],
    ['the nil UUID', '00000000-0000-0000-0000-000000000000'],
    ['the max UUID', 'ffffffff-ffff-ffff-ffff-ffffffffffff'],
    [
      'a variant RFC 9562 does not have',
      '9f1c2d3e-4b5a-4c6d-0e7f-0a1b2c3d4e5f',
    ],
    [
      'a version RFC 9562 does not have',
      '9f1c2d3e-4b5a-9c6d-8e7f-0a1b2c3d4e5f',
    ],
    ['text after it', '9f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f\n'],
    ['a name', 'user-1'],
    ['nothing', ''],
  ])('refuses %s', (_, id) => {
    expect(isKeptAccountId(id)).toBe(false);
  });
});
