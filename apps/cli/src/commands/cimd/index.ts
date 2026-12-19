import type { CommandGroup } from '../command';
import { validateCommand } from './validate';

/**
 * `qauth cimd` (#604): a client's Client ID Metadata Document (CIMD), the
 * document an MCP client publishes at the URL it sends as its `client_id`.
 */
export const cimdGroup: CommandGroup = {
  name: 'cimd',
  summary:
    "A client's metadata document (CIMD): validate it, with a server's realm or without a server.",
  commands: [validateCommand],
};
