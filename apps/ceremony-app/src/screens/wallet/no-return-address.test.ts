import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

/**
 * No wallet page carries a return address (#620, ADR-019 Decision 5): the URL
 * holds the interaction's id, and the auth server knows where the sign-in
 * goes. The pages the auth server drew itself used `return_to` and
 * `/ui/resume`.
 */
const SCREENS = import.meta.dirname;
const SOURCES = [
  ...readdirSync(SCREENS).filter((name) => !name.includes('.test.')),
  '../../enhance/wallet.js',
];

describe('the sources of the wallet pages', () => {
  it('are the screens and their script', () => {
    expect(SOURCES.length).toBeGreaterThan(5);
  });

  it.each(SOURCES)('%s names no return address', (path) => {
    expect(readFileSync(join(SCREENS, path), 'utf8')).not.toMatch(
      /return_?to|\/ui\/resume/i
    );
  });
});
