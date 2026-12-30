import type { CommandGroup } from '../command';
import { keycloakCommand } from './keycloak/command';

/**
 * `qauth migrate` (#1336): another identity server's realm as a realm file
 * of QAuth. A command of the group works offline, on an export the operator
 * holds: it calls neither server.
 */
export const migrateGroup: CommandGroup = {
  name: 'migrate',
  summary:
    'Move a realm from another identity server: convert its export, without a server.',
  commands: [keycloakCommand],
};
