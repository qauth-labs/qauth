import { afterEach, describe, expect, it, vi } from 'vitest';

import { processRuntime } from './runtime';

/** Whether the CLI may print a secret (#532): only where nothing keeps what it prints. */

const CI_VARIABLES = [
  'CI',
  'BUILDKITE',
  'JENKINS_URL',
  'TEAMCITY_VERSION',
  'TF_BUILD',
  'CODEBUILD_BUILD_ID',
] as const;

/** `stdoutIsTerminal` with `isTTY` and only these CI variables set. */
function terminalWith(
  isTTY: boolean | undefined,
  env: Readonly<Record<string, string>> = {}
) {
  for (const name of CI_VARIABLES) vi.stubEnv(name, env[name]);
  vi.spyOn(process, 'stdout', 'get').mockReturnValue({
    isTTY,
  } as typeof process.stdout);
  return processRuntime().stdoutIsTerminal;
}

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe('stdoutIsTerminal', () => {
  it('is what standard output says outside a CI job', () => {
    expect(terminalWith(true)).toBe(true);
    expect(terminalWith(undefined)).toBe(false);
  });

  it.each(CI_VARIABLES)(
    'is false in a CI job that gives its steps a terminal: %s',
    (name) => {
      expect(terminalWith(true, { [name]: 'true' })).toBe(false);
    }
  );

  it.each(['', '0', 'false', 'FALSE'])('reads CI=%j as no CI job', (value) => {
    expect(terminalWith(true, { CI: value })).toBe(true);
  });
});
