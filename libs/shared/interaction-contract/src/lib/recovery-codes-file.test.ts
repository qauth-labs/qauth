import { describe, expect, it } from 'vitest';

import {
  RECOVERY_CODES_CONTENT_DISPOSITION,
  RECOVERY_CODES_FILE_LENGTH,
  RECOVERY_CODES_FILE_PATTERN,
  recoveryCodesFile,
  recoveryCodesPath,
} from './recovery-codes-file';
import { stepNamed } from './steps';

/** The download of a new recovery-code set (#650). */
describe('the recovery codes file (#650)', () => {
  const codes = (
    stepNamed('recovery_codes').example.personal as { codes: string[] }
  ).codes;

  it('is the ten codes, one per line, and nothing else', () => {
    const file = recoveryCodesFile(codes);
    expect(file).toBe(`${codes.join('\n')}\n`);
    expect(file).toHaveLength(RECOVERY_CODES_FILE_LENGTH);
    expect(new RegExp(RECOVERY_CODES_FILE_PATTERN, 'u').test(file)).toBe(true);
  });

  it('matches no file that holds anything but the codes', () => {
    const pattern = new RegExp(RECOVERY_CODES_FILE_PATTERN, 'u');
    for (const file of [
      recoveryCodesFile(codes.slice(1)),
      `${recoveryCodesFile(codes)}x`,
      recoveryCodesFile(['<b>-code-of-a-set', ...codes.slice(1)]),
      codes.join('\n'),
      `Recovery codes\n${recoveryCodesFile(codes.slice(1))}`,
    ]) {
      expect(pattern.test(file), JSON.stringify(file)).toBe(false);
    }
  });

  it('is saved as an attachment, at the path of the interaction', () => {
    expect(RECOVERY_CODES_CONTENT_DISPOSITION).toBe(
      'attachment; filename="recovery-codes.txt"'
    );
    expect(recoveryCodesPath('a'.repeat(43))).toBe(
      `/interaction/v1-rc.0/${'a'.repeat(43)}/recovery-codes`
    );
  });
});
