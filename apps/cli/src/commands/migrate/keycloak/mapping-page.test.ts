import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';

import { beforeAll, describe, expect, it } from 'vitest';

import {
  type MappingSection,
  mappingSections,
  renderMapping,
  ruleOutcomes,
  withMapping,
} from '../../../testing/keycloak-mapping';
import { convertKeycloakRealm } from './convert';
import { clientModel, realmModel } from './export-model';
import { readKeycloakExport } from './read-export';
import type { ReportLine } from './report';
import { dropped, OFF, UNKNOWN_MEMBER, unless, whenSet } from './rules';

/**
 * The mapping table of the docs page `operate/keycloak-migration.md` (#1345) is
 * generated from the converter (#1337). This test is the generator: when a rule
 * changes, `pnpm nx test cli -- -u` rewrites the table, and without `-u` the
 * test fails until the committed page matches. The rest of the page is written
 * by hand, and stays as it is.
 *
 * The page goes through Oxfmt first, so the formatter never rewrites it.
 */

const REPO_ROOT = join(__dirname, '..', '..', '..', '..', '..', '..');
const PAGE_PATH = join(
  REPO_ROOT,
  'apps/docs-site/src/content/docs/operate/keycloak-migration.md'
);
const FIXTURES = join(
  __dirname,
  '..',
  '..',
  '..',
  '..',
  'fixtures',
  'keycloak'
);

/** Oxfmt's command line, which formats with the repository's `.oxfmtrc.json`. */
const OXFMT = join(
  dirname(createRequire(__filename).resolve('oxfmt/package.json')),
  'bin',
  'oxfmt'
);

/** `text` as Oxfmt formats the file at `path`. */
function formatAs(path: string, text: string): string {
  return execFileSync(process.execPath, [OXFMT, `--stdin-filepath=${path}`], {
    cwd: REPO_ROOT,
    input: text,
    encoding: 'utf8',
  });
}

/** The members of the realm and of a client that `realm-file.md` describes. */
const DESCRIBED_ELSEWHERE = new Set([
  'clientScopeMappings',
  'clientScopes',
  'defaultGroups',
  'defaultRole',
  'federatedUsers',
  'groups',
  'protocolMappers',
  'roles',
  'scopeMappings',
  'users',
]);

/** What the table does not say: it is of a setting that has no meaning for the client. */
const LEFT_OUT = new Set([
  'Nobody signs in to this client, so nobody is asked.',
]);

/** Those whose own members have the rows, and what the report's head has. */
const WITHOUT_A_ROW = new Set([
  'attributes',
  'clients',
  'keycloakVersion',
  'passwordPolicy',
]);

/** The setting of the table that `element`, as a report names it, is a value of. */
function settingOf(element: string): string {
  const within =
    /^(?:attributes|passwordPolicy)\["(.+?)"\](?:\[\d+\])?$/.exec(element) ??
    /^smtpServer\.(.+)$/.exec(element) ??
    /^identityProviders\["[^"]+"\]\.(.+)$/.exec(element);
  if (within?.[1] !== undefined) return within[1];
  if (element.startsWith('components['))
    return element.replace(/^(components\["[^"]+"\]).*$/, '$1');
  return element.replace(/\[[^\]]*\]$/, '');
}

/** Whether the row of `setting` is `name`'s: a setting with a `*` stands for many names. */
const isFor = (setting: string, name: string): boolean =>
  setting === name ||
  (setting.endsWith('*') && name.startsWith(setting.slice(0, -1)));

let sections: MappingSection[] = [];
beforeAll(async () => {
  sections = await mappingSections();
});

/** The outcomes of the realm's tables, or of the clients'. */
const outcomesOf = (what: 'realm' | 'client') =>
  sections
    .filter(
      ({ heading }) => heading.endsWith('of a client') === (what === 'client')
    )
    .flatMap(({ outcomes }) => outcomes);

describe('the mapping table of the Keycloak guide (#1345)', () => {
  it('is what the converter does (regenerate with `pnpm nx test cli -- -u`)', async () => {
    const page = withMapping(
      readFileSync(PAGE_PATH, 'utf8'),
      renderMapping(sections)
    );
    await expect(formatAs(PAGE_PATH, page)).toMatchFileSnapshot(PAGE_PATH);
  });

  it.each([
    ['realm', realmModel],
    ['client', clientModel],
  ] as const)(
    'has every setting of a %s that the converter reads',
    (what, model) => {
      const settings = new Set(outcomesOf(what).map(({ setting }) => setting));
      const missing = Object.keys(model.shape).filter(
        (member) =>
          !settings.has(member) &&
          !DESCRIBED_ELSEWHERE.has(member) &&
          !WITHOUT_A_ROW.has(member)
      );
      expect(missing).toEqual([]);
    }
  );

  it.each([
    'keycloak-24.json',
    'keycloak-25',
    'keycloak-26.json',
    'keycloak-26-partial.json',
    'sample-realm/export.json',
  ])('has each outcome that the export %s has', async (fixture) => {
    const { report } = await convertKeycloakRealm(
      await readKeycloakExport(join(FIXTURES, fixture), 'acme')
    );
    const missing = (
      what: 'realm' | 'client',
      lines: readonly ReportLine[]
    ): string[] =>
      lines
        .filter(
          ({ element, detail }) =>
            !DESCRIBED_ELSEWHERE.has(element.split(/[.[]/)[0] ?? '') &&
            ![OFF.detail, UNKNOWN_MEMBER.detail].includes(detail) &&
            !LEFT_OUT.has(detail) &&
            // Its line in the realm's `attributes` points at the one that says what became of it.
            !detail.startsWith('Keycloak writes this setting twice')
        )
        .filter(
          ({ element, status, detail }) =>
            !outcomesOf(what).some(
              ({ setting, finding }) =>
                finding.status === status &&
                // The guide needs a full export: a partial one has its secrets masked.
                finding.detail ===
                  detail.replace(
                    'The export masks it.',
                    'It stays in the export.'
                  ) &&
                isFor(setting, settingOf(element))
            )
        )
        .map(
          ({ element, status, detail }) => `${element}: ${status}: ${detail}`
        );
    expect(missing('realm', report.realm)).toEqual([]);
    const converted = report.clients.filter((client) => client.converted);
    expect(converted.flatMap(({ lines }) => missing('client', lines))).toEqual(
      []
    );
  });
});

describe('the rows of a rule table', () => {
  const theme = whenSet({ status: 'dropped', detail: 'No themes.' });
  const change = {
    status: 'changed',
    target: 'policies.a',
    detail: 'Works differently.',
  } as const;
  const rules = {
    theme,
    logo: theme,
    id: dropped('Made by Keycloak.'),
    secure: unless([true], 'The same.', change),
    never: () => OFF,
  };
  const table = (...args: Parameters<typeof ruleOutcomes>) =>
    renderMapping([
      { heading: 'Settings', intro: 'Some.', outcomes: ruleOutcomes(...args) },
    ])
      .split('\n')
      .slice(6);

  it('say what the rules say, what needs a hand first, in one row where they say the same', () => {
    expect(table(rules)).toEqual([
      '| `secure`: other than `true` | changed | `policies.a`: Works differently. |',
      '| `theme`, `logo` | dropped | No themes. |',
      '| `id` | dropped | Made by Keycloak. |',
      '| `secure`: `true` | dropped | The same. |',
    ]);
  });

  it('change with a rule, and with a new one', () => {
    const issue = {
      status: 'unsupported',
      issue: 7,
      detail: 'Not yet.',
    } as const;
    expect(table({ ...rules, theme: whenSet(issue), font: theme })).toEqual([
      '| `theme` | unsupported | Not yet. ([#7](https://github.com/qauth-labs/qauth/issues/7)) |',
      '| `secure`: other than `true` | changed | `policies.a`: Works differently. |',
      '| `logo`, `font` | dropped | No themes. |',
      '| `id` | dropped | Made by Keycloak. |',
      '| `secure`: `true` | dropped | The same. |',
    ]);
  });

  it('name the condition of each setting that has one', () => {
    const same = dropped('The same.');
    const either = { a: unless(['on'], 'The same.', change), b: same, c: same };
    expect(table(either)).toContain(
      '| `a`: `on`; `b`, `c` | dropped | The same. |'
    );
  });

  it('are the rest of a setting that has cases', () => {
    const outcome = { setting: 'logo', when: '`svg`', finding: change };
    expect(table({ logo: theme }, [outcome])).toEqual([
      '| `logo`: any other case | dropped | No themes. |',
    ]);
  });
});

describe('the place of the table on the page', () => {
  it('is between the markers, and nothing else changes', () => {
    const page =
      'Before.\n\n<!-- mapping:start by a test -->\n\nold\n\n<!-- mapping:end -->\n\nAfter.\n';
    expect(withMapping(page, 'new')).toBe(page.replace('old', 'new'));
  });

  it.each([
    'No marker.',
    '<!-- mapping:start -->',
    '<!-- mapping:end --> <!-- mapping:start -->',
  ])('must be on the page once: %s', (page) => {
    expect(() => withMapping(page, 'new')).toThrow('mapping:start');
  });
});
