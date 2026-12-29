import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { E2E_REALM_NAME } from './e2e-harness';

/** Who the suites run `db:import-users` as. */
export const IMPORT_OPERATOR = Object.freeze({
  name: 'import-operator',
  uid: 4343,
  loginUid: 1000,
  sudoUser: null,
  host: 'db-host-1',
});

/** What one run of the import answered. */
export interface UserImportRun {
  readonly code: number;
  /** Everything it printed. */
  readonly output: string;
  readonly reportPath: string;
  /** The report, one entry per record. */
  readonly report: unknown[];
}

let files = 0;

/**
 * TEST SUPPORT — run `db:import-users` as its process runs it
 * (`runImportProcess`) over `records`, in the harness's realm unless `flags`
 * name another, two accounts to a batch, and read its report. `environ` is the
 * process's whole environment. The files go to `directory`, and are deleted
 * with the run when none is given.
 */
export async function runUserImport(
  records: readonly Readonly<Record<string, unknown>>[],
  environ: Record<string, string | undefined>,
  options: {
    readonly directory?: string;
    readonly flags?: readonly string[];
  } = {}
): Promise<UserImportRun> {
  // Imported after the boot, as the harness imports the app.
  const { runImportProcess } =
    await import('../app/helpers/import-users-command');
  const directory =
    options.directory ?? mkdtempSync(path.join(tmpdir(), 'qauth-import-'));
  files += 1;
  const file = path.join(directory, `users-${files}.jsonl`);
  const reportPath = path.join(directory, `report-${files}.jsonl`);
  try {
    writeFileSync(
      file,
      records.map((record) => `${JSON.stringify(record)}\n`).join('')
    );
    const output: string[] = [];
    const print = (line: string) => output.push(line);
    const code = await runImportProcess(
      [
        `--realm=${E2E_REALM_NAME}`,
        `--file=${file}`,
        `--report=${reportPath}`,
        ...(options.flags ?? []),
      ],
      environ,
      { out: print, err: print },
      { operator: () => IMPORT_OPERATOR, batchSize: 2 }
    );
    const report = readFileSync(reportPath, 'utf8')
      .split('\n')
      .filter((line) => line !== '')
      .map((line) => JSON.parse(line) as unknown);
    return { code, output: output.join('\n'), reportPath, report };
  } finally {
    if (options.directory === undefined)
      rmSync(directory, { recursive: true, force: true });
  }
}
