import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { REPO_ROOT } from './workspace';

/**
 * The pull request template asks for the graph of a flow or a screen (#569, ADR-021 Decision 4: a
 * flow's pull request does not merge without its graph), in the words CONTRIBUTING.md gives the
 * writers of issues (#570).
 */

/**
 * The definition-of-done line, as #570 fixed it and every issue that adds or changes a flow or a
 * screen copies it. Issues have the line already, so a new wording leaves theirs behind.
 */
const DEFINITION_OF_DONE =
  '- [ ] Graph (CI): the graph of every flow or screen this change adds or alters is in graphs/ in the same pull request, and the graph checks pass.';

describe('CONTRIBUTING.md', () => {
  const contributing = readFileSync(join(REPO_ROOT, 'CONTRIBUTING.md'), 'utf8');

  it('gives the definition-of-done line to copy, in the section on flows and screens', () => {
    const section = contributing
      .split(/^## /m)
      .find((part) => part.startsWith('Flows and screens'));

    expect(section?.split('\n')).toContain(DEFINITION_OF_DONE);
  });

  it('has that line once', () => {
    expect(contributing.split('Graph (CI)')).toHaveLength(2);
  });
});

describe('the pull request template', () => {
  const template = readFileSync(
    join(REPO_ROOT, '.github/pull_request_template.md'),
    'utf8'
  );

  it('has the definition-of-done line of a flow or a screen', () => {
    expect(template.split('\n')).toContain(DEFINITION_OF_DONE);
  });

  it('shows the line that says a graph stays, in a comment alone', () => {
    const line = template.indexOf('\nGraph: unchanged — ');

    expect(line).toBeGreaterThan(-1);
    expect(template.lastIndexOf('Graph: unchanged')).toBe(line + 1);
    // The nearest comment mark before the line opens a comment, and one after it closes it.
    expect(template.lastIndexOf('<!--', line)).toBeGreaterThan(
      template.lastIndexOf('-->', line)
    );
    expect(template.indexOf('-->', line)).toBeGreaterThan(line);
  });
});
