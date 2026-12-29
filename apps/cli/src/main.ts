/**
 * `qauth`, QAuth's operator command line (issue #532).
 *
 * Built by `nx run cli:build` into one file, `dist/apps/cli/qauth.js`, that
 * Node runs alone. The command line is `cli.ts`; this file wires it to the
 * process and sets the exit code ({@link EXIT}).
 */
import { runCli } from './cli';
import { EXIT } from './exit-codes';
import { processRuntime } from './runtime';

runCli(process.argv.slice(2), processRuntime()).then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    process.stderr.write(
      `qauth: ${(error as Error)?.message ?? String(error)}\n`
    );
    process.exitCode = EXIT.error;
  }
);
