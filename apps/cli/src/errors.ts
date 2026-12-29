import { EXIT, type ExitCode } from './exit-codes';

/**
 * The arguments are wrong: `qauth` prints the message and the command's
 * usage, and exits {@link EXIT.usage}. Nothing was sent.
 */
export class UsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UsageError';
  }
}

/**
 * The command failed: `qauth` prints the message and exits with `exitCode`,
 * {@link EXIT.error} unless the failure has a code of its own.
 */
export class CliError extends Error {
  readonly exitCode: ExitCode;

  constructor(message: string, exitCode: ExitCode = EXIT.error) {
    super(message);
    this.exitCode = exitCode;
    this.name = 'CliError';
  }
}
