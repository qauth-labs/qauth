import type { CommandGroup } from '../command';
import { diffCommand } from './diff';
import { exportCommand } from './export';
import { importCommand } from './import';

/**
 * `qauth realm …` (#532): a realm's configuration as a realm file
 * (`urn:qauth:realm-file:v1-rc.0`), through the admin API, in remote mode.
 */
export const realmGroup: CommandGroup = {
  name: 'realm',
  summary:
    "A realm's configuration as a realm file, through the admin API: export it, diff a file against it, import a file.",
  commands: [exportCommand, diffCommand, importCommand],
};
