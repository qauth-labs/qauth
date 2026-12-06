import { describe, expect, it } from 'vitest';

import { checkSdk, findSdkProjects } from './sdks';
import { findRepositoryRoot } from './validate';

/**
 * The SDK vector job (#597, ADR-018 §6): every SDK in this repository runs
 * the vector families it claims in its `vectors/claims.json`, through its own
 * adapter, and passes every case. An SDK without a claims file, one that
 * claims a family its adapter has no function for, and one in a language
 * with no runner here each fail it. CI's repository-wide unit run runs this
 * file on every pull request.
 */
const root = findRepositoryRoot();
const projects = findSdkProjects(root);

describe('the SDKs of this repository', () => {
  it('include resource-guard', () => {
    expect(projects.map((p) => p.name)).toContain('resource-guard');
  });

  it.each(projects.map((project) => [project.name, project] as const))(
    '%s passes every vector family it claims',
    async (_name, project) => {
      const { failures } = await checkSdk(project, { root });
      expect(failures).toEqual([]);
    },
    // Every case of every family it claims, some in several deliveries: more
    // than the default 5 s on a loaded runner.
    30_000
  );
});
