import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { composeImage } from './compose-image';

const COMPOSE_FILE = resolve(
  __dirname,
  '..',
  '..',
  '..',
  '..',
  '..',
  'docker-compose.yml'
);

describe('composeImage', () => {
  let dir: string;
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'compose-image-'));
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  const compose = (text: string): string => {
    const file = join(dir, 'docker-compose.yml');
    writeFileSync(file, text);
    return file;
  };

  it('reads the image of the service it is asked for, past comments', () => {
    const file = compose(
      [
        'services:',
        '  # redis:',
        '  postgres:',
        '    # The database.',
        '    image: postgres:18-alpine@sha256:aa',
        '  redis:',
        '    image: redis:7-alpine@sha256:bb',
        '',
      ].join('\n')
    );

    expect(composeImage('postgres', file)).toBe('postgres:18-alpine@sha256:aa');
    expect(composeImage('redis', file)).toBe('redis:7-alpine@sha256:bb');
  });

  it('refuses a service with no image, and takes none of the next service', () => {
    const file = compose(
      [
        'services:',
        '  postgres:',
        '    build: .',
        '  redis:',
        '    image: redis:7',
        '',
      ].join('\n')
    );

    expect(() => composeImage('postgres', file)).toThrow(
      /no image for the service postgres/
    );
  });

  it.each(['postgres', 'redis'] as const)(
    'finds a pinned %s in the committed file',
    (service) => {
      expect(composeImage(service, COMPOSE_FILE)).toMatch(
        new RegExp(`^${service}:[\\w.-]+@sha256:[0-9a-f]{64}$`)
      );
    }
  );
});
