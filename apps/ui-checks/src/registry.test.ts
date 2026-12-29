import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { assert, describe, expect, it } from 'vitest';

import {
  type AllowlistEntry,
  answersAsRegistered,
  applyAllowlist,
  BASELINE_APP,
  entriesAt,
  hasBaseline,
  loadAllowlist,
  loadPages,
  parseAllowlist,
  parsePages,
  selectApps,
  servedApps,
  staleEntries,
  targetsOf,
  UI_CHECKS_ROOT,
  WORKSPACE_ROOT,
} from './registry.js';

interface ProjectJson {
  name: string;
  targets?: Record<
    string,
    { inputs?: unknown[]; options?: { env?: Record<string, string> } }
  >;
}

/** Every project.json under apps/ and libs/, by project name. */
function projects(): Map<string, ProjectJson> {
  const found = new Map<string, ProjectJson>();
  const walk = (dir: string, depth: number) => {
    const file = join(dir, 'project.json');
    if (existsSync(file)) {
      const project = JSON.parse(readFileSync(file, 'utf8')) as ProjectJson;
      found.set(project.name, project);
    }
    if (depth === 0) return;
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (
        entry.isDirectory() &&
        entry.name !== 'node_modules' &&
        !entry.name.startsWith('.')
      ) {
        walk(join(dir, entry.name), depth - 1);
      }
    }
  };
  for (const top of ['apps', 'libs']) walk(join(WORKSPACE_ROOT, top), 4);
  return found;
}

const app = (overrides: Record<string, unknown> = {}) => ({
  project: 'gallery',
  description: 'A gallery.',
  server: { command: 'serve', cwd: 'libs/x', url: 'http://127.0.0.1:4410' },
  pages: [{ id: 'index', path: '/' }],
  ...overrides,
});
const file = (...apps: unknown[]) => JSON.stringify({ apps });

describe('pages.json', () => {
  it('parses, and every app is an Nx project with a ui-checks target', () => {
    const pages = loadPages();
    expect(pages.apps.length).toBeGreaterThan(0);
    const all = projects();
    for (const registered of pages.apps) {
      const project = all.get(registered.project);
      expect(project, registered.project).toBeDefined();
      expect(
        project?.targets?.['ui-checks']?.options?.env?.['UI_CHECKS_APP']
      ).toBe(registered.project);
      // An app served beside it changes what the run checks, so Nx must know of it.
      for (const served of registered.alsoServes ?? []) {
        expect(
          project?.targets?.['ui-checks']?.inputs,
          registered.project
        ).toContain(`{workspaceRoot}/apps/${served}/**/*`);
      }
    }
  });

  it('gives each page and state a URL on the app origin', () => {
    const [first] = loadPages().apps;
    assert.isDefined(first);
    const targets = targetsOf(first);
    expect(targets.map((target) => target.id)).toContain(
      `${first.project}/index`
    );
    for (const target of targets) {
      expect(new URL(target.url).origin).toBe(new URL(first.server.url).origin);
    }
  });

  it('refuses a server off the loopback address, or without a port', () => {
    for (const url of [
      'http://localhost:4410',
      'http://0.0.0.0:4410',
      'http://127.0.0.1',
    ]) {
      expect(() =>
        parsePages(file(app({ server: { command: 'x', cwd: 'a', url } })))
      ).toThrow(/127\.0\.0\.1/);
    }
  });

  it('starts the servers of the apps a named app also serves, and checks their pages in no run but their own', () => {
    const pages = parsePages(
      file(
        app({ alsoServes: ['portal'] }),
        app({
          project: 'portal',
          server: { command: 'x', cwd: 'a', url: 'http://127.0.0.1:4411' },
        })
      )
    );
    const served = (selection: string) =>
      servedApps(pages, selectApps(pages, selection)).map(
        (each) => each.project
      );
    expect(served('gallery')).toEqual(['gallery', 'portal']);
    expect(served('gallery,portal')).toEqual(['gallery', 'portal']);
    expect(served('portal')).toEqual(['portal']);
    expect(selectApps(pages, 'gallery').map((each) => each.project)).toEqual([
      'gallery',
    ]);
    for (const name of ['gallery', 'nobody']) {
      expect(() => parsePages(file(app({ alsoServes: [name] })))).toThrow(
        /also serves/
      );
    }
  });

  it('refuses paths that leave the origin or the repository', () => {
    expect(() =>
      parsePages(file(app({ pages: [{ id: 'a', path: '//evil.test/' }] })))
    ).toThrow();
    expect(() =>
      parsePages(file(app({ pages: [{ id: 'a', path: '/x/../y' }] })))
    ).toThrow();
    expect(() =>
      parsePages(file(app({ pages: [{ id: 'a', path: '/\\example.com/x' }] })))
    ).toThrow(/backslash/);
    expect(() =>
      parsePages(
        file(
          app({
            server: {
              command: 'x',
              cwd: '../elsewhere',
              url: 'http://127.0.0.1:1',
            },
          })
        )
      )
    ).toThrow(/repository/);
  });

  it('refuses a page, a path, a state, a project or a port listed twice', () => {
    const page = { id: 'a', path: '/a' };
    expect(() =>
      parsePages(file(app({ pages: [page, { ...page, path: '/b' }] })))
    ).toThrow(/lists the page a twice/);
    expect(() =>
      parsePages(file(app({ pages: [page, { id: 'b', path: '/a' }] })))
    ).toThrow(/registers the path \/a twice/);
    expect(() =>
      parsePages(
        file(
          app({
            pages: [{ ...page, states: [{ name: 'default', path: '/a/x' }] }],
          })
        )
      )
    ).toThrow(/names the state default twice/);
    expect(() => parsePages(file(app(), app()))).toThrow(
      /lists the project gallery twice/
    );
    expect(() => parsePages(file(app(), app({ project: 'other' })))).toThrow(
      /port 4410 twice/
    );
  });

  it('takes a state in another language, and a path once per language', () => {
    const page = {
      id: 'error',
      path: '/ui/error',
      states: [{ name: 'pseudo-locale', path: '/ui/error', locale: 'en-XA' }],
    };
    const [parsed] = parsePages(file(app({ pages: [page] }))).apps;
    assert.isDefined(parsed);
    const [target, inLocale] = targetsOf(parsed);
    expect(target).not.toHaveProperty('locale');
    expect(inLocale).toMatchObject({
      id: 'gallery/error/pseudo-locale',
      locale: 'en-XA',
    });

    const twice = {
      ...page,
      states: [...page.states, { ...page.states[0], name: 'again' }],
    };
    expect(() => parsePages(file(app({ pages: [twice] })))).toThrow(
      /registers the path \/ui\/error in en-XA twice/
    );
    for (const locale of ['', 'english', 'en_US', 'en-', '<b>']) {
      const bad = { ...page, states: [{ ...page.states[0], locale }] };
      expect(() => parsePages(file(app({ pages: [bad] }))), locale).toThrow(
        /BCP 47/
      );
    }
  });

  it('holds a state to the status it names, and every other page to 2xx', () => {
    const states = [{ name: 'missing', path: '/missing', status: 404 }];
    const pages = parsePages(
      file(app({ pages: [{ id: 'index', path: '/', states }] }))
    );
    const answers = (path: string, status: number) =>
      answersAsRegistered(pages, `http://127.0.0.1:4410${path}`, status);
    expect(answers('/missing', 404)).toBe(true);
    expect(answers('/missing', 200)).toBe(false);
    expect(answers('/missing', 500)).toBe(false);
    expect(answers('/', 200)).toBe(true);
    expect(answers('/', 404)).toBe(false);
    expect(answers('/elsewhere', 404)).toBe(false);
    const success = [{ name: 'ok', path: '/ok', status: 200 }];
    expect(() =>
      parsePages(
        file(app({ pages: [{ id: 'index', path: '/', states: success }] }))
      )
    ).toThrow();
  });

  it('selects the apps UI_CHECKS_APP names, none when it is unset, and refuses an unknown one', () => {
    const pages = parsePages(
      file(
        app(),
        app({
          project: 'portal',
          server: { command: 'x', cwd: 'a', url: 'http://127.0.0.1:4411' },
        })
      )
    );
    expect(selectApps(pages, undefined)).toEqual([]);
    expect(selectApps(pages, '')).toEqual([]);
    expect(selectApps(pages, 'portal').map((a) => a.project)).toEqual([
      'portal',
    ]);
    expect(selectApps(pages, 'gallery, portal')).toHaveLength(2);
    expect(() => selectApps(pages, 'galery')).toThrow(/does not list/);
  });
});

describe('the allowlist', () => {
  const reason = 'A reason of a full sentence.';
  const entry = (overrides: Partial<AllowlistEntry> = {}): AllowlistEntry => ({
    page: 'ui/tokens',
    rule: 'color-contrast',
    reason,
    ...overrides,
  });

  it('parses the repository file, and every entry names a registered page', () => {
    const ids = new Set(
      loadPages()
        .apps.flatMap(targetsOf)
        .map((target) => target.id)
    );
    for (const listed of loadAllowlist()) expect(ids).toContain(listed.page);
  });

  it('refuses an entry without a reason', () => {
    expect(() =>
      parseAllowlist(
        JSON.stringify({
          entries: [{ page: 'ui/a', rule: 'label', reason: '' }],
        })
      )
    ).toThrow(/reason/);
  });

  it('covers a finding by rule, or by rule and element', () => {
    const used = new Set<AllowlistEntry>();
    const byRule = entry();
    const byTarget = entry({ rule: 'label', target: '#email' });
    const remaining = applyAllowlist(
      [
        { rule: 'color-contrast', targets: ['p', 'h1'] },
        { rule: 'label', targets: ['#email', '#name'] },
      ],
      [byRule, byTarget, entry({ page: 'ui/other', rule: 'label' })],
      'ui/tokens',
      used
    );
    expect(remaining).toEqual([{ rule: 'label', targets: ['#name'] }]);
    expect([...used]).toEqual([byRule, byTarget]);
  });

  it('calls an entry stale when its rule ran and it covered nothing', () => {
    const covered = entry();
    const idle = entry({ rule: 'image-alt' });
    const notRun = entry({ rule: 'target-size' });
    expect(
      staleEntries(
        [covered, idle, notRun],
        'ui/tokens',
        new Set(['color-contrast', 'image-alt']),
        new Set([covered])
      )
    ).toEqual([idle]);
  });

  it('keeps the desktop scan and each phone width apart', () => {
    const desktop = entry();
    const phone = entry({ rule: 'target-size', width: 320 });
    expect(entriesAt([desktop, phone], undefined)).toEqual([desktop]);
    expect(entriesAt([desktop, phone], 320)).toEqual([phone]);
    expect(entriesAt([desktop, phone], 360)).toEqual([]);
  });
});

describe('the baselines', () => {
  it('are kept of the component gallery alone, and of no state in another language', () => {
    const pages = [
      {
        id: 'a',
        path: '/a',
        states: [{ name: 'pseudo-locale', path: '/a', locale: 'en-XA' }],
      },
    ];
    const compared = (project: string) =>
      parsePages(file(app({ project, pages })))
        .apps.flatMap(targetsOf)
        .filter(hasBaseline)
        .map((target) => target.id);
    expect(compared(BASELINE_APP)).toEqual([`${BASELINE_APP}/a`]);
    expect(compared('admin-console')).toEqual([]);
    expect(loadPages().apps.map((each) => each.project)).toContain(
      BASELINE_APP
    );
  });

  it('are exactly one per page, state, colour scheme and width', () => {
    const expected = loadPages()
      .apps.flatMap(targetsOf)
      .filter(hasBaseline)
      .flatMap((target) =>
        ['light', 'dark'].flatMap((scheme) =>
          [360, 1280].map((width) => {
            const state = target.state === 'default' ? '' : `--${target.state}`;
            return `${target.app}/${target.page}${state}-${scheme}-${width}.png`;
          })
        )
      )
      .sort();
    const root = join(UI_CHECKS_ROOT, 'snapshots');
    const onDisk = readdirSync(root, { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      .flatMap((dir) =>
        readdirSync(join(root, dir.name)).map((name) => `${dir.name}/${name}`)
      )
      .sort();
    expect(onDisk).toEqual(expected);
  });
});

describe('the Playwright image', () => {
  it('that update-snapshots runs is the version the catalog pins', () => {
    const script = readFileSync(
      join(UI_CHECKS_ROOT, 'scripts/update-snapshots.mjs'),
      'utf8'
    );
    const image =
      /mcr\.microsoft\.com\/playwright:v(\d+\.\d+\.\d+)-noble@sha256:[0-9a-f]{64}/.exec(
        script
      );
    const catalog = readFileSync(
      join(WORKSPACE_ROOT, 'pnpm-workspace.yaml'),
      'utf8'
    );
    const pin = /^\s+'@playwright\/test': '(\d+\.\d+\.\d+)'$/m.exec(catalog);
    expect(image?.[1]).toBeDefined();
    expect(image?.[1]).toBe(pin?.[1]);
  });

  it('is the version the unit suite’s browser tests run on (vitest.browser.mts)', () => {
    const catalog = readFileSync(
      join(WORKSPACE_ROOT, 'pnpm-workspace.yaml'),
      'utf8'
    );
    const pins = [
      ...catalog.matchAll(
        /^\s+'?(@playwright\/test|playwright)'?: '([^']+)'$/gm
      ),
    ];
    expect(pins.map(([, name]) => name).sort()).toEqual([
      '@playwright/test',
      'playwright',
    ]);
    expect(new Set(pins.map(([, , version]) => version)).size).toBe(1);
  });
});
