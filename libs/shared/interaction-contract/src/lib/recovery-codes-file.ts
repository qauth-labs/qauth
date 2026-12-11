import { INTERACTION_API_PREFIX } from './identifiers';

/**
 * The download of a new recovery-code set (#650; ADR-017 Decision 8): the
 * codes of the current `recovery_codes` step as a text file, for a page that
 * runs no script. `GET …/{interactionId}/recovery-codes`
 * (`interactions.recoveryCodes.get`) answers it; it shares one take with the
 * personal read, so the first of the two gets the codes.
 *
 * The file is the codes and nothing else, one per line: typed data from the
 * auth server's own record, as every answer of the Interaction API is
 * (ADR-019 Decision 6). It carries no prose, and no HTML; the page that links
 * to it says what the codes are for.
 */

/** The file's name, as `Content-Disposition` gives it. */
export const RECOVERY_CODES_FILE_NAME = 'recovery-codes.txt';

/** The download's `Content-Disposition`: the browser saves the file, and never shows it. */
export const RECOVERY_CODES_CONTENT_DISPOSITION = `attachment; filename="${RECOVERY_CODES_FILE_NAME}"`;

/** One code as the server shows it: 80 bits of base32, in four groups. */
const CODE = '[a-z2-7]{4}-[a-z2-7]{4}-[a-z2-7]{4}-[a-z2-7]{4}';

/** The whole file: the ten codes, each on its own line ended by a line feed. */
export const RECOVERY_CODES_FILE_PATTERN = `^(?:${CODE}\\n){10}$`;

/** The file's length: ten codes of 19 characters, each with its line feed. */
export const RECOVERY_CODES_FILE_LENGTH = 200;

/** The download of the interaction `interactionId`, on the realm origin. */
export function recoveryCodesPath(interactionId: string): string {
  return `${INTERACTION_API_PREFIX}/${interactionId}/recovery-codes`;
}

/** The file: the codes, one per line. */
export function recoveryCodesFile(codes: readonly string[]): string {
  return codes.map((code) => `${code}\n`).join('');
}
