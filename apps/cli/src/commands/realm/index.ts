import type { CommandGroup } from '../command';
import { checkAuthorityTreeCommand } from './check-authority-tree';
import { diffCommand } from './diff';
import { exportCommand } from './export';
import { importCommand } from './import';
import { splitCommand } from './split';

/**
 * `qauth realm …` (#532): a realm's configuration as a realm file
 * (`urn:qauth:realm-file:v1-rc.0`), through the admin API, in remote mode;
 * the operator-realm split (ADR-019 Decision 1), and the report before the
 * Authority Tree is turned on (#1660).
 */
export const realmGroup: CommandGroup = {
  name: 'realm',
  summary:
    "A realm's configuration as a realm file, through the admin API: export it, diff a file against it, import a file; the operator-realm split; and a check before the Authority Tree is turned on.",
  commands: [
    exportCommand,
    diffCommand,
    importCommand,
    splitCommand,
    checkAuthorityTreeCommand,
  ],
};
