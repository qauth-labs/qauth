import { describe, expect, it } from 'vitest';

import { readPortalConfig } from './config';

describe('readPortalConfig', () => {
  it('reads the auth-server’s address', () => {
    expect(
      readPortalConfig({
        AUTH_SERVER_URL: 'http://auth-server:3001',
        PORT: '3000',
      })
    ).toEqual({
      AUTH_SERVER_URL: 'http://auth-server:3001',
    });
  });

  it.each([
    ['missing', {}],
    ['empty', { AUTH_SERVER_URL: '' }],
  ])('refuses an address that is %s, naming the variable', (_, variables) => {
    expect(() => readPortalConfig(variables)).toThrow(
      'Missing required environment variable: AUTH_SERVER_URL'
    );
  });
});
