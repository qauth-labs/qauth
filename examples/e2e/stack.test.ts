import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  composeIsRecentEnough,
  EXAMPLES_DIR,
  retarget,
  secretOf,
} from './stack.js';

describe('secretOf', () => {
  const report = [
    '',
    'Seeded realm "master": 2 created, 0 rotated, 0 skipped.',
    '',
    '  examples-api-caller',
    '    secret:      first-secret',
    '    fingerprint: abc',
    '    action:      created',
    '  examples-bff',
    '    secret:      second-secret',
    '    fingerprint: def',
    '    action:      created',
    '',
  ].join('\n');

  it('reads the secret printed under the client id', () => {
    expect(secretOf(report, 'examples-api-caller')).toBe('first-secret');
    expect(secretOf(report, 'examples-bff')).toBe('second-secret');
  });

  it('throws for a client with no secret, naming the client only', () => {
    expect(() => secretOf(report, 'examples-other')).toThrow(
      'the seed printed no secret for examples-other'
    );
  });
});

describe('the examples’ seed manifest', () => {
  it('names the default ports, which retarget moves to the ports of a run', async () => {
    const manifest = await readFile(
      join(EXAMPLES_DIR, 'stack/clients.json'),
      'utf8'
    );
    const moved = JSON.parse(
      retarget(manifest, 'http://localhost:51000', 'http://localhost:51001')
    ) as {
      clients: Record<string, unknown>[];
    };
    expect(JSON.stringify(moved)).not.toMatch(/localhost:400[01]/);
    const bff = moved.clients.find(
      (client) => client['client_id'] === 'examples-bff'
    );
    expect(bff?.['redirect_uris']).toEqual(['http://localhost:51001/callback']);
    expect(bff?.['audience']).toEqual([
      'examples-bff',
      'http://localhost:51000',
    ]);
    // Its users make their accounts on the hosted pages.
    expect(bff?.['hosted_flows']).toEqual(['register']);
    // Token exchange is for agent clients only.
    expect(bff?.['is_agent']).toBe(true);
  });
});

describe('composeIsRecentEnough', () => {
  it('takes Compose 2.24.4 and later, with or without the v', () => {
    for (const version of [
      '2.24.4',
      'v2.24.4',
      '2.24.10',
      '2.25.0',
      '2.40.3-desktop.1',
      '3.0.0\n',
    ]) {
      expect(composeIsRecentEnough(version), version).toBe(true);
    }
  });

  it('refuses an older Compose, and output it cannot read', () => {
    for (const version of [
      '2.24.3',
      'v2.23.9',
      '1.29.2',
      '',
      'Docker Compose version',
    ]) {
      expect(composeIsRecentEnough(version), version).toBe(false);
    }
  });
});
