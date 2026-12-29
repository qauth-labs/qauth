import { parseArgs, type ParseArgsOptionsConfig } from 'node:util';

import { UsageError } from './errors';

/**
 * A command's flags, parsed with `node:util`'s `parseArgs`: strict (an
 * unknown flag, a missing value or a stray argument is a usage error), with
 * no positional arguments, or with exactly those a command names.
 */

/** The flag specification of a command. */
export type FlagSpec = ParseArgsOptionsConfig;

/** The parsed flags of a command, by name. */
export type FlagValues = Readonly<Record<string, string | boolean | undefined>>;

/**
 * Parse `args` against `flags`.
 *
 * @throws UsageError on an unknown flag, a flag without its value, a value
 *   given to a switch, or a positional argument
 */
export function parseFlags(
  args: readonly string[],
  flags: FlagSpec
): FlagValues {
  try {
    const { values } = parseArgs({
      args: [...args],
      options: flags,
      strict: true,
      allowPositionals: false,
    });
    return values as FlagValues;
  } catch (error) {
    throw new UsageError((error as Error).message);
  }
}

/** A command line of flags and a fixed number of positional arguments. */
export interface CommandLine {
  readonly values: FlagValues;
  readonly positionals: readonly string[];
}

/**
 * Parse `args` against `flags`, taking exactly the positional arguments
 * `names` names, in order, such as `qauth cimd validate <url>`.
 *
 * @throws UsageError as {@link parseFlags} does, and on a missing or an extra
 *   positional argument
 */
export function parseCommandLine(
  args: readonly string[],
  flags: FlagSpec,
  names: readonly string[]
): CommandLine {
  let parsed: { values: unknown; positionals: string[] };
  try {
    parsed = parseArgs({
      args: [...args],
      options: flags,
      strict: true,
      allowPositionals: true,
    });
  } catch (error) {
    throw new UsageError((error as Error).message);
  }
  if (parsed.positionals.length < names.length) {
    throw new UsageError(`Give ${names[parsed.positionals.length]}.`);
  }
  if (parsed.positionals.length > names.length) {
    throw new UsageError(
      `Unexpected argument: ${parsed.positionals[names.length]}.`
    );
  }
  return {
    values: parsed.values as FlagValues,
    positionals: parsed.positionals,
  };
}

/** The value of the string flag `name`, if it was given; an empty value is a usage error. */
export function stringFlag(
  values: FlagValues,
  name: string
): string | undefined {
  const value = values[name];
  if (value === undefined) return undefined;
  if (typeof value !== 'string' || value === '') {
    throw new UsageError(`--${name} needs a value.`);
  }
  return value;
}

/** The value of the string flag `name`, which the command needs. */
export function requiredFlag(
  values: FlagValues,
  name: string,
  what: string
): string {
  const value = stringFlag(values, name);
  if (value === undefined) throw new UsageError(`Give ${what}: --${name}.`);
  return value;
}

/** Whether the switch `name` was given. */
export function switchFlag(values: FlagValues, name: string): boolean {
  return values[name] === true;
}

/** A UUID, as the admin API's ids are. */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Whether `value` is a UUID. */
export const isUuid = (value: string): boolean => UUID.test(value);

/** The UUID flag `name`, which the command needs, in lower case. */
export function uuidFlag(
  values: FlagValues,
  name: string,
  what: string
): string {
  const value = requiredFlag(values, name, what);
  if (!isUuid(value))
    throw new UsageError(`--${name} must be a UUID: ${what}.`);
  return value.toLowerCase();
}
