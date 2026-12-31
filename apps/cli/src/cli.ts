import { version } from '../package.json';
import { COMMAND_GROUPS } from './commands';
import {
  type Command,
  type CommandGroup,
  groupUsage,
} from './commands/command';
import { CliError, UsageError } from './errors';
import { EXIT, type ExitCode } from './exit-codes';
import type { Runtime } from './runtime';
import { printable } from './text';

/**
 * THE `qauth` COMMAND LINE (#532, ADR-018 §5, ADR-019 Decision 7, ADR-020
 * fork G): `qauth <group> <command> [flags]`. `main.ts` only wires it to the
 * process; a test runs {@link runCli} in process with a runtime of its own.
 *
 * In remote mode the CLI is a client of the admin API, as any other: every
 * call is authorized, approved and audited as another caller's would be. It
 * holds no key of QAuth's; a service account's key stays on the caller's
 * machine, and a workload token in the caller's environment.
 *
 * Exit codes ({@link EXIT}): 0 success, 1 error, 2 usage, 3 approval needed,
 * 4 changes pending (`realm diff --exit-code`,
 * `realm check-authority-tree --exit-code`), 5 migration incomplete
 * (`migrate keycloak --strict`).
 */

const HELP = new Set(['--help', '-h', 'help']);

/**
 * The QAuth release this command line is from (#1513): `0.0.0` in the
 * repository, and the tag's version in a release, whose workflow writes it
 * into the package before it builds the file.
 */
export const CLI_VERSION: string = version;

/** The top-level usage: the groups, one line each. */
export function cliUsage(
  groups: readonly CommandGroup[] = COMMAND_GROUPS
): string {
  const width = Math.max(...groups.map((group) => group.name.length));
  return [
    'Usage: qauth <group> <command> [flags]',
    '       qauth --version',
    '',
    "QAuth's operator command line.",
    '',
    'Command groups:',
    ...groups.map((group) => `  ${group.name.padEnd(width)}  ${group.summary}`),
    '',
    'Run qauth <group> --help for its commands.',
    'Exit codes: 0 success, 1 error, 2 usage, 3 approval needed, 4 changes pending,',
    '5 migration incomplete.',
  ].join('\n');
}

/** Run `command` with `args`, and turn what it throws into an exit code. */
async function runCommand(
  command: Command,
  args: readonly string[],
  runtime: Runtime
): Promise<ExitCode> {
  try {
    return await command.run(args, runtime);
  } catch (error) {
    if (error instanceof UsageError) {
      runtime.stderr(
        `qauth: ${printable(error.message)}\n\n${command.usage}\n`
      );
      return EXIT.usage;
    }
    if (error instanceof CliError) {
      runtime.stderr(`qauth: ${error.message}\n`);
      return error.exitCode;
    }
    runtime.stderr(
      `qauth: ${printable((error as Error)?.message ?? String(error))}\n`
    );
    return EXIT.error;
  }
}

/**
 * Run `qauth` with `argv`, the arguments after the program's name, and
 * answer its exit code.
 */
export async function runCli(
  argv: readonly string[],
  runtime: Runtime,
  groups: readonly CommandGroup[] = COMMAND_GROUPS
): Promise<ExitCode> {
  const [groupName, commandName, ...args] = argv;
  if (groupName === undefined) {
    runtime.stderr(`${cliUsage(groups)}\n`);
    return EXIT.usage;
  }
  if (HELP.has(groupName)) {
    runtime.stdout(`${cliUsage(groups)}\n`);
    return EXIT.ok;
  }
  if (groupName === '--version') {
    runtime.stdout(`${CLI_VERSION}\n`);
    return EXIT.ok;
  }
  const group = groups.find((candidate) => candidate.name === groupName);
  if (group === undefined) {
    runtime.stderr(
      `qauth: no command group ${printable(groupName)}.\n\n${cliUsage(groups)}\n`
    );
    return EXIT.usage;
  }
  if (commandName === undefined) {
    runtime.stderr(`${groupUsage(group)}\n`);
    return EXIT.usage;
  }
  if (HELP.has(commandName)) {
    runtime.stdout(`${groupUsage(group)}\n`);
    return EXIT.ok;
  }
  const command = group.commands.find(
    (candidate) => candidate.name === commandName
  );
  if (command === undefined) {
    runtime.stderr(
      `qauth: no command ${printable(commandName)} in ${group.name}.\n\n${groupUsage(group)}\n`
    );
    return EXIT.usage;
  }
  if (args.includes('--help') || args.includes('-h')) {
    runtime.stdout(`${command.usage}\n`);
    return EXIT.ok;
  }
  return runCommand(command, args, runtime);
}
