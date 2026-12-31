import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

import { describe, expect, it } from 'vitest';

/**
 * The commands that make a signing key pick the ML-DSA-65 backend first, as
 * `main.ts` does (#1197): `keys:create`, `keys:retire` and break-glass
 * `retire-key`, which creates the retired key's replacement. Without the step
 * the registry hands them the TypeScript backend, even in the image whose
 * native binding the server signs with. Each is told it makes keys
 * (`holdsSigner: true`), so without the binding it refuses unless
 * ML_DSA_BACKEND=typescript allows the TypeScript backend.
 *
 * Source-level on purpose: each entry point runs at module scope.
 */
function resolveSource(relative: string): string {
  let dir = process.cwd();
  for (let depth = 0; depth < 8; depth += 1) {
    for (const candidate of [
      join(dir, relative),
      join(dir, 'apps', 'auth-server', relative),
    ]) {
      if (existsSync(candidate)) return candidate;
    }
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  throw new Error(
    `Could not locate apps/auth-server/${relative} from cwd ${process.cwd()}`
  );
}

/** The file's code, without its comments. */
function codeOf(relative: string): string {
  return readFileSync(resolveSource(relative), 'utf8')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/^\s*\/\/.*$/gm, '');
}

const BOOT =
  /bootMlDsaBackend\(\{[^}]*holdsSigner: true,[^}]*setting: env\.ML_DSA_BACKEND,[^}]*\}\)/;

describe('the commands that make a signing key pick the ML-DSA-65 backend (#1197)', () => {
  it.each([
    ['src/keys-create.ts', 'createRecordedRealmKey('],
    ['src/keys-retire.ts', 'runKeysRetire('],
  ])('%s runs the step as a key maker, before %s', (file, generates) => {
    const code = codeOf(file);
    const boot = code.search(BOOT);

    expect(boot).toBeGreaterThan(-1);
    expect(boot).toBeLessThan(code.indexOf(generates));
  });

  it('break-glass retire-key runs the step as a key maker, before the command runs', () => {
    const code = codeOf('src/app/helpers/break-glass-host.ts');
    const boot = code.search(BOOT);

    expect(boot).toBeGreaterThan(code.indexOf("command.name === 'retire-key'"));
    expect(boot).toBeLessThan(code.indexOf('runBreakGlass('));
  });
});
