/**
 * graphs/commands-and-jobs.yaml against the code (ADR-021 §1): every command an operator runs, every
 * background job and every kind of event delivery has one entry, and no entry is for something gone.
 * delurio's registry, graphs/claims.yaml, reads OpenAPI documents and route trees alone.
 */
import { globSync, readFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';

import { readYaml } from '@delurio/cli/yaml';
import { describe, expect, it } from 'vitest';

// oxlint-disable-next-line qauth/enforce-module-boundaries -- scripts/ is no Nx project, and no package exports this file
import { BREAK_GLASS_COMMANDS } from '../../apps/auth-server/src/app/helpers/break-glass.ts';
// oxlint-disable-next-line qauth/enforce-module-boundaries -- scripts/ is no Nx project, and no package exports this file
import { SERVICE_ACCOUNTS_USAGE } from '../../apps/auth-server/src/app/helpers/service-accounts-command.ts';
// oxlint-disable-next-line qauth/enforce-module-boundaries -- scripts/ is no Nx project, and no package exports this file
import { SERVER_JOBS } from '../../apps/auth-server/src/app/jobs/index.ts';
// oxlint-disable-next-line qauth/enforce-module-boundaries -- scripts/ is no Nx project, and no package exports this file
import { COMMAND_GROUPS } from '../../apps/cli/src/commands/index.ts';
// oxlint-disable-next-line qauth/enforce-module-boundaries -- scripts/ is no Nx project, and no package exports this file
import { RUNNER_USAGE } from '../../apps/migration-runner/src/cli.ts';

const ROOT = join(import.meta.dirname, '../..');
const read = (path: string) => readFileSync(join(ROOT, path), 'utf8');
const files = (pattern: string) =>
  globSync(pattern, { cwd: ROOT, exclude: ['**/node_modules/**'] }).sort();

/** What the code has, by name, each with the start of the paths a graph of it cites. */
type Listed = Record<string, string>;

const jobs: Listed = Object.fromEntries(
  SERVER_JOBS.map(({ name }) => [
    name,
    `apps/auth-server/src/app/jobs/${name}.ts`,
  ])
);

const deliveries: Listed = Object.fromEntries(
  files('libs/server/*/src/**/*.ts').flatMap((file) =>
    [...read(file).matchAll(/ \w+_DELIVERY_KIND = '(\w+)'/g)].map(
      ([, kind = '']) => [kind, `${file.split('/').slice(0, 3).join('/')}/`]
    )
  )
);

interface Project {
  readonly targets?: Record<
    string,
    {
      readonly executor?: string;
      readonly options?: {
        readonly script?: string;
        readonly additionalEntryPoints?: string[];
      };
    }
  >;
}

/** The programs whose commands are named in their own code. */
const SUBCOMMANDS: Record<string, readonly string[]> = {
  'break-glass': Object.keys(BREAK_GLASS_COMMANDS),
  'service-accounts': [
    ...SERVICE_ACCOUNTS_USAGE.matchAll(/^.* service-accounts ([a-z-]+)/gm),
  ].map(([, command = '']) => command),
};

/** The targets of these projects that run a script are for developers and CI. */
const DEVELOPER_TOOLS = ['graphs', 'apps/ui-checks'];

function programs(): Listed {
  const found = new Map<string, string>();
  for (const file of files('{apps,libs/**,graphs,tools}/**/project.json')) {
    const folder = dirname(file);
    if (DEVELOPER_TOOLS.includes(folder)) continue;
    const { targets = {} } = JSON.parse(read(file)) as Project;
    for (const [target, { executor, options }] of Object.entries(targets)) {
      // The server's image ships each of these beside main.js.
      for (const entry of options?.additionalEntryPoints ?? [])
        found.set(entry, basename(entry, '.ts'));
      if (executor !== './tools/operator-tool:run') continue;
      const script = join(folder, options?.script ?? '');
      // The migration runner's target runs what was built: its commands are below.
      if (folder === 'apps/migration-runner') continue;
      if (script.startsWith('apps/auth-server/'))
        found.set(script, basename(script, '.ts'));
      else found.set(script, target);
    }
  }
  return Object.fromEntries(
    [...found].flatMap(([source, name]) =>
      (SUBCOMMANDS[name] ?? ['']).map((command) => [
        `${name} ${command}`.trim(),
        source,
      ])
    )
  );
}

const commands: Listed = {
  ...Object.fromEntries(
    COMMAND_GROUPS.flatMap((group) =>
      group.commands.map(({ name }) => [
        // The converters of `migrate` are named for the platform each reads, and share one entry.
        `qauth ${group.name} ${group.name === 'migrate' ? '<platform>' : name}`,
        `apps/cli/src/commands/${group.name}/`,
      ])
    )
  ),
  ...programs(),
  ...Object.fromEntries(
    [...RUNNER_USAGE.matchAll(/node main\.js(?: ([a-z][a-z-]*))?/g)].map(
      ([, command = '']) => [
        `migration-runner ${command}`.trim(),
        'apps/migration-runner/src/',
      ]
    )
  ),
};

const registry = readYaml(read('graphs/commands-and-jobs.yaml')) as Record<
  string,
  Record<string, Record<string, unknown>>
>;

const graphs = new Map(
  files('graphs/flows/**/flow.yaml').map((file) => {
    const text = read(file);
    return [/^id: (\S+)$/m.exec(text)?.[1], text];
  })
);

describe('graphs/commands-and-jobs.yaml', () => {
  it('has the three lists', () => {
    expect(Object.keys(registry)).toEqual(['jobs', 'deliveries', 'commands']);
  });

  it.each([
    ['jobs', jobs, 'key-rotation'],
    ['deliveries', deliveries, 'ssf'],
    ['commands', commands, 'break-glass enrol-admin'],
  ])('has an entry for each of the %s and no other', (list, listed, known) => {
    expect(Object.keys(listed)).toContain(known);
    expect(Object.keys(registry[list] ?? {}).sort()).toEqual(
      Object.keys(listed).sort()
    );
  });

  it('gives each entry one class, with its flows or a reason', () => {
    const wrong = Object.values(registry)
      .flatMap((entries) => Object.entries(entries))
      .filter(([, entry]) => {
        const [[kind, value] = [], ...more] = Object.entries(entry);
        const said =
          kind === 'flows'
            ? Array.isArray(value) && value.length > 0
            : (kind === 'noGraph' || kind === 'pending') &&
              typeof value === 'string' &&
              value.length >= 10;
        return more.length > 0 || !said;
      })
      .map(([name]) => name);

    expect(wrong).toEqual([]);
  });

  it('names flows that cite the code they draw', () => {
    const sources = { jobs, deliveries, commands };
    const uncited = Object.entries(sources).flatMap(([list, listed]) =>
      Object.entries(registry[list] ?? {}).flatMap(([name, { flows = [] }]) =>
        (flows as string[])
          .filter(
            (flow) => !graphs.get(flow)?.includes(`source: ${listed[name]}`)
          )
          .map((flow) => `${name}: ${flow}`)
      )
    );

    expect(uncited).toEqual([]);
  });

  // A job is started only through SERVER_JOBS, so a job file it leaves out runs nowhere.
  it('reads every job the server defines', () => {
    const defined = files('apps/auth-server/src/app/jobs/*.ts').filter(
      (file) => !file.endsWith('.test.ts') && /\bdefineJob\(\{/.test(read(file))
    );

    expect(defined).toEqual(Object.values(jobs).sort());
  });
});
