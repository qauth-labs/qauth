import { cimdGroup } from './cimd';
import type { CommandGroup } from './command';
import { migrateGroup } from './migrate';
import { realmGroup } from './realm';

/**
 * The command groups of `qauth`, in the order the usage lists them. Each
 * group is a module of its own under this directory; a new group (such as
 * the local break-glass commands) is added here and touches no other.
 */
export const COMMAND_GROUPS: readonly CommandGroup[] = Object.freeze([
  realmGroup,
  cimdGroup,
  migrateGroup,
]);
