import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

/**
 * Wallet sign-in and wallet link take no return address from a browser (#620,
 * ADR-019 Decision 5): the interaction holds the request they are for. The
 * pages the auth server drew itself used `return_to` and `/ui/resume`.
 */
const APP = join(import.meta.dirname, '..');
const SOURCES = ['helpers', 'routes', 'routes/auth', 'routes/ui']
  .flatMap((folder) => readdirSync(join(APP, folder)).map((name) => join(folder, name)))
  .filter((path) => /wallet[^/]*\.ts$/.test(path) && !path.endsWith('.test.ts'));

describe('the sources of wallet sign-in and wallet link', () => {
  it('are the interaction’s, and no page under /ui/', () => {
    expect(SOURCES).toContain('helpers/wallet-interaction.ts');
    expect(SOURCES).toContain('routes/interaction-wallet.ts');
    expect(SOURCES.filter((path) => path.startsWith('routes/ui'))).toEqual([]);
  });

  it.each(SOURCES)('%s names no return address and none of the old pages', (path) => {
    expect(readFileSync(join(APP, path), 'utf8')).not.toMatch(
      /return_to|\/ui\/resume|\/ui\/wallet-/
    );
  });
});
