import { isUtf8 } from 'node:buffer';
import {
  closeSync,
  constants,
  fstatSync,
  openSync,
  readFileSync,
} from 'node:fs';

import type { KekWarning } from '@qauth-labs/server-keys/custody';
import { InvalidConfigurationError } from '@qauth-labs/shared-errors';

/** Mode bits that let group or others read, write or run a file. */
const OPEN_TO_OTHERS = 0o077;

/** The longest file a PIN is read from, in bytes. */
const MAX_PIN_FILE_BYTES = 4096;

/** The longest PIN, in bytes; no token takes a longer one. */
const MAX_PIN_BYTES = 256;

/** Whitespace around the PIN, such as the newline an editor adds. */
const SPACE = new Set([0x09, 0x0a, 0x0d, 0x20]);

/**
 * Read the token's user PIN from the file `variable` names (ADR-019
 * Decision 9, #579).
 *
 * The file is read again at every login, so an orchestrator that rewrites it
 * hands the signer the new PIN. The PIN comes back as bytes the caller zeroes
 * after the login. No message or detail ever carries the file's content, and
 * nothing here logs it.
 *
 * @param warn - receives a warning when group or others can read the file;
 *   pass it at boot only, so the warning is logged once
 * @throws InvalidConfigurationError naming the variable when the file is
 *   missing, unreadable, not a regular file, empty, too large, or holds a
 *   control character inside the PIN or bytes that are not UTF-8
 */
export function readPinFile(
  path: string,
  variable: string,
  warn?: (warning: KekWarning) => void
): Buffer {
  let fd: number;
  try {
    // Non-blocking, so a FIFO at the path cannot hold the event loop until a
    // writer comes; the check below refuses it. A regular file reads as usual.
    fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    throw new InvalidConfigurationError(
      code === 'ENOENT'
        ? `The file ${variable} names does not exist.`
        : code === 'EACCES'
          ? `The file ${variable} names cannot be read: permission denied.`
          : `The file ${variable} names could not be opened. See this error's "details" for the reason.`,
      { variable, path, code }
    );
  }

  let bytes: Buffer | undefined;
  try {
    // Checked on the open descriptor, so the file checked is the file read.
    const stat = fstatSync(fd);
    if (!stat.isFile()) {
      throw new InvalidConfigurationError(
        `${variable} must name a regular file.`,
        {
          variable,
          path,
        }
      );
    }
    if (stat.size > MAX_PIN_FILE_BYTES) {
      throw new InvalidConfigurationError(
        `The file ${variable} names is larger than ${MAX_PIN_FILE_BYTES} bytes; it must hold only the PIN.`,
        { variable, path }
      );
    }
    if (
      warn !== undefined &&
      process.platform !== 'win32' &&
      (stat.mode & OPEN_TO_OTHERS) !== 0
    ) {
      warn({
        variable,
        message: `${variable} names a file that group or others can read or write (mode ${(stat.mode & 0o777).toString(8)}). Restrict it to its owner, for example with \`chmod 600\`.`,
      });
    }
    bytes = readFileSync(fd);
  } finally {
    closeSync(fd);
  }

  let start = 0;
  let end = bytes.length;
  while (start < end && SPACE.has(bytes.readUInt8(start))) start++;
  while (end > start && SPACE.has(bytes.readUInt8(end - 1))) end--;
  const pin = Buffer.from(bytes.subarray(start, end));
  bytes.fill(0);

  const problem =
    pin.length === 0
      ? `The file ${variable} names is empty.`
      : pin.length > MAX_PIN_BYTES
        ? `The file ${variable} names holds a PIN longer than ${MAX_PIN_BYTES} bytes.`
        : pin.some((byte) => byte < 0x20 || byte === 0x7f)
          ? `The file ${variable} names must hold the PIN on one line, with no control characters inside it.`
          : !isUtf8(pin)
            ? `The file ${variable} names must hold the PIN as UTF-8 text.`
            : undefined;
  if (problem !== undefined) {
    pin.fill(0);
    throw new InvalidConfigurationError(problem, { variable, path });
  }
  return pin;
}
