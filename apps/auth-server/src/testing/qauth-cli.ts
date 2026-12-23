import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

/**
 * TEST SUPPORT — the operator CLI (#532) in process, for the suites that run
 * it: against the server they started (`cli-realm-file.integration.test.ts`),
 * or offline, for the realm file `qauth migrate keycloak` makes of an export.
 */

const REPO_ROOT = join(__dirname, '..', '..', '..', '..');

/** The exports of Keycloak the CLI's own tests convert (#1337). */
export const KEYCLOAK_EXPORTS = join(REPO_ROOT, 'apps', 'cli', 'fixtures', 'keycloak');

/** The CLI's runtime (`apps/cli/src/runtime.ts`). */
export interface CliRuntime {
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly fetch: typeof fetch;
  readonly stdout: (text: string) => void;
  readonly stderr: (text: string) => void;
  readonly stdoutIsTerminal: boolean;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
}

export type RunCli = (argv: readonly string[], runtime: CliRuntime) => Promise<number>;

/** `runCli` of `apps/cli/src/cli.ts`, loaded by its path: no project imports an application. */
export async function loadCli(): Promise<RunCli> {
  const path = join(REPO_ROOT, 'apps', 'cli', 'src', 'cli.ts');
  const module = (await import(/* @vite-ignore */ pathToFileURL(path).href)) as {
    runCli: RunCli;
  };
  return module.runCli;
}
