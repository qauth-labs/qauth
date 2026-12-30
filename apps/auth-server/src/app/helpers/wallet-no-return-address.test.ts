import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

/**
 * Wallet sign-in and wallet link take no return address from a browser (#620,
 * ADR-019 Decision 5): the interaction holds the request they are for.
 */
const APP = join(__dirname, '..');
const SOURCES = ['helpers', 'routes', 'routes/auth']
  .flatMap((folder) =>
    readdirSync(join(APP, folder)).map((name) => join(folder, name))
  )
  .filter(
    (path) => /wallet[^/]*\.ts$/.test(path) && !path.endsWith('.test.ts')
  );

describe('the sources of wallet sign-in and wallet link', () => {
  it('are the interaction’s', () => {
    expect(SOURCES).toContain('helpers/wallet-interaction.ts');
    expect(SOURCES).toContain('routes/interaction-wallet.ts');
  });

  it.each(SOURCES)(
    '%s names no return address and no page under /ui/ of its own',
    (path) => {
      expect(readFileSync(join(APP, path), 'utf8')).not.toMatch(
        /return_to|\/ui\/resume|\/ui\/wallet-/
      );
    }
  );
});
