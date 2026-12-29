import type { ExitCode } from '../exit-codes';
import type { Runtime } from '../runtime';

/**
 * A command of `qauth`: `qauth <group> <command> [flags]`. Each group is its
 * own module and is listed in `./index.ts`, so a group added later, such as
 * the local break-glass commands, does not touch another.
 */
export interface Command {
  readonly name: string;
  /** One line, for the group's usage. */
  readonly summary: string;
  /** The command's whole usage: its synopsis and every flag. */
  readonly usage: string;
  /**
   * Run the command with the arguments after its name. It answers its exit
   * code, or throws a `UsageError` or a `CliError`.
   */
  run(args: readonly string[], runtime: Runtime): Promise<ExitCode>;
}

/** A group of commands: `qauth <group> …`. */
export interface CommandGroup {
  readonly name: string;
  /** One line, for the top-level usage. */
  readonly summary: string;
  readonly commands: readonly Command[];
}

/** The usage of `group`: its commands, one line each. */
export function groupUsage(group: CommandGroup): string {
  const width = Math.max(
    ...group.commands.map((command) => command.name.length)
  );
  return [
    `Usage: qauth ${group.name} <command> [flags]`,
    '',
    group.summary,
    '',
    'Commands:',
    ...group.commands.map(
      (command) => `  ${command.name.padEnd(width)}  ${command.summary}`
    ),
    '',
    `Run qauth ${group.name} <command> --help for a command's flags.`,
  ].join('\n');
}
