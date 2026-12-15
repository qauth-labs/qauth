import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { EXAMPLES_DIR, retarget, secretOf } from './stack.js';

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
    const manifest = await readFile(join(EXAMPLES_DIR, 'stack/clients.json'), 'utf8');
    const moved = JSON.parse(
      retarget(manifest, 'http://localhost:51000', 'http://localhost:51001')
    ) as {
      clients: Record<string, unknown>[];
    };
    expect(JSON.stringify(moved)).not.toMatch(/localhost:400[01]/);
    const bff = moved.clients.find((client) => client['client_id'] === 'examples-bff');
    expect(bff?.['redirect_uris']).toEqual(['http://localhost:51001/callback']);
    expect(bff?.['audience']).toEqual(['examples-bff', 'http://localhost:51000']);
    // Token exchange is for agent clients only.
    expect(bff?.['is_agent']).toBe(true);
  });
});
