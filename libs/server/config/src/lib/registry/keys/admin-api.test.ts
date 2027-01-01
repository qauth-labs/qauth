import { describe, expect, it } from 'vitest';

import { adminApiEnvSchema } from '../../schemas/admin-api';
import { CONFIG_KEY_REGISTRY, SERVER_CONFIG_KEYS } from '.';

/** The admin API's listener keys (issues #511, #520, #1931) in the configuration registry (ADR-018 §5). */

describe('the admin listener keys', () => {
  const entries = [
    'ADMIN_API_BASE_URL',
    'ADMIN_API_ENABLED',
    'ADMIN_API_HOST',
    'ADMIN_API_PORT',
    'ADMIN_API_TRUST_PROXY',
  ].map((name) => CONFIG_KEY_REGISTRY.find((key) => key.name === name));

  it('registers all five as stable deployment keys of the server', () => {
    for (const entry of entries) {
      expect(entry).toMatchObject({
        tier: 'stable',
        role: 'deployment',
        owner: 'server',
        secret: false,
      });
    }
    expect(entries.map((entry) => entry?.since)).toEqual([
      '0.2.0',
      '0.2.0',
      '0.2.0',
      '0.2.0',
      '0.4.1',
    ]);
    expect(entries.map((entry) => entry?.name)).toEqual(
      SERVER_CONFIG_KEYS.filter((key) => key.name.startsWith('ADMIN_API_')).map(
        (key) => key.name
      )
    );
  });

  it('gives each the default its schema falls back to: none, off, loopback, 3002, no proxy', () => {
    const parsed = adminApiEnvSchema.parse({});
    expect(parsed.ADMIN_API_BASE_URL).toBeUndefined();
    expect(entries.map((entry) => entry?.default)).toEqual([
      null,
      String(parsed.ADMIN_API_ENABLED),
      parsed.ADMIN_API_HOST,
      String(parsed.ADMIN_API_PORT),
      String(parsed.ADMIN_API_TRUST_PROXY),
    ]);
    expect(entries.map((entry) => entry?.default)).toEqual([
      null,
      'false',
      '127.0.0.1',
      '3002',
      'false',
    ]);
  });
});
