import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { REPO_ROOT } from './workspace';

/**
 * The pull request template asks for the graph of a flow or a screen (#569, ADR-021 Decision 4: a
 * flow's pull request does not merge without its graph).
 */

/** The definition-of-done line, as every issue that adds or changes a flow or a screen copies it. */
const DEFINITION_OF_DONE =
  '- [ ] Graph (CI): the graph of every flow or screen this change adds or alters is in graphs/ in the same pull request, and the graph checks pass.';

describe('the pull request template', () => {
  const template = readFileSync(join(REPO_ROOT, '.github/pull_request_template.md'), 'utf8');

  it('has the definition-of-done line of a flow or a screen', () => {
    expect(template.split('\n')).toContain(DEFINITION_OF_DONE);
  });

  it('shows the line that says a graph stays, in a comment alone', () => {
    const line = template.indexOf('\nGraph: unchanged — ');

    expect(line).toBeGreaterThan(-1);
    expect(template.lastIndexOf('Graph: unchanged')).toBe(line + 1);
    // The nearest comment mark before the line opens a comment, and one after it closes it.
    expect(template.lastIndexOf('<!--', line)).toBeGreaterThan(template.lastIndexOf('-->', line));
    expect(template.indexOf('-->', line)).toBeGreaterThan(line);
  });
});
