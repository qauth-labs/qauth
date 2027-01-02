import { describe, expect, it } from 'vitest';

import { operationAt } from './operations';

describe('operationAt', () => {
  it('puts a value in place of each parameter of the path, encoded', () => {
    expect(
      operationAt('GET /a/{id}/b/{name}/c', { id: '7', name: 'x/y' })
    ).toBe('GET /a/7/b/x%2Fy/c');
  });

  it('names the parameter that has no value', () => {
    expect(() => operationAt('GET /a/{id}', {})).toThrow(/parameter id/);
  });
});
